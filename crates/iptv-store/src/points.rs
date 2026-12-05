//! 积分（v0.1.14：播放直接按绑定用户扣费）。
//!
//! 首个成功分片的扣费在单个事务内完成：锁播放租约行 → 查已扣状态 →
//! 写 `point_charge` 凭据（scope=`playback:<instance_uid>`）→ 原子扣减
//! 余额 → 标记租约/会话已扣。余额不足整事务回滚，不留占位、不送分片；
//! 并发首分片被租约行锁串行化，不重复扣、不因唯一键冲突 500。
// 作者: Passwd Word

use super::playback::PLAYBACK_IDLE_WINDOW_SECS;
use super::*;

impl Store {
    /// 占位：该 `scope_key` 未扣过时写一行并返回 true；已存在返回 false。
    /// 并发唯一键冲突也返回 false（已占位），不抛 500。
    pub async fn claim_point_charge(
        &self,
        scope_key: &str,
        user_id: i64,
        amount: i64,
    ) -> anyhow::Result<bool> {
        let now = Utc::now();
        let result = sqlx::query(&ph(
            "INSERT INTO point_charge (scope_key, user_id, amount, created_at) SELECT ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM point_charge WHERE scope_key = ?)",
            self.dialect,
        ))
        .bind(scope_key)
        .bind(user_id)
        .bind(amount)
        .bind(epoch(now))
        .bind(scope_key)
        .execute(&self.pool)
        .await;
        match result {
            Ok(done) => Ok(done.rows_affected() > 0),
            Err(e) => {
                let err = anyhow::Error::from(e);
                if is_unique_violation_error(&err) {
                    Ok(false)
                } else {
                    Err(err)
                }
            }
        }
    }

    /// 删占位行（扣减失败时调用：本路尚未扣费，下次重试仍可扣）。
    pub async fn release_point_charge(&self, scope_key: &str) -> anyhow::Result<()> {
        sqlx::query(&ph(
            "DELETE FROM point_charge WHERE scope_key = ?",
            self.dialect,
        ))
        .bind(scope_key)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// 原子扣减：余额够时减 `amount` 并返回 true；余额不足返回 false
    ///（不扣、不透支）。`amount <= 0` 时不写库，直接返回 true。
    pub async fn deduct_points(&self, user_id: i64, amount: i64) -> anyhow::Result<bool> {
        if amount <= 0 {
            return Ok(true);
        }
        let n = sqlx::query(&ph(
            "UPDATE app_user SET points_balance = points_balance - ? WHERE id = ? AND points_balance >= ?",
            self.dialect,
        ))
        .bind(amount)
        .bind(user_id)
        .bind(amount)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(n > 0)
    }

    /// 首个成功分片扣费（事务版，见模块头）。`now` 为请求开始时间，
    /// 用于 120 秒活动窗口判定；上游失败时调用方根本不调本方法。
    #[allow(clippy::too_many_arguments)]
    pub async fn charge_playback_instance(
        &self,
        instance_uid: &str,
        user_id: i64,
        channel_id: i64,
        subscription_token_version: i64,
        amount: i64,
        now: DateTime<Utc>,
    ) -> anyhow::Result<ChargeOutcome> {
        let scope_key = format!("playback:{instance_uid}");
        let mut conn = self.pool.acquire().await?;
        begin_write_tx(&mut conn, self.dialect).await?;
        let result = async {
            let row = sqlx::query(&ph(
                &format!(
                    "SELECT user_id, channel_id, subscription_token_version, status, last_activity_at, charged_at, charged_amount FROM playback_lease WHERE instance_uid = ?{}",
                    for_update(self.dialect)
                ),
                self.dialect,
            ))
            .bind(instance_uid)
            .fetch_optional(&mut *conn)
            .await?;
            let Some(row) = row else {
                return Ok(ChargeOutcome::NotFound);
            };
            if r_i64(&row, "user_id")? != user_id
                || r_i64(&row, "channel_id")? != channel_id
                || r_i64(&row, "subscription_token_version")? != subscription_token_version
            {
                return Ok(ChargeOutcome::NotFound);
            }
            if r_string(&row, "status")? != "active" {
                return Ok(ChargeOutcome::StaleInstance);
            }
            let last_activity = r_i64(&row, "last_activity_at")?;
            if epoch(now) - last_activity > PLAYBACK_IDLE_WINDOW_SECS {
                return Ok(ChargeOutcome::StaleInstance);
            }
            if r_opt_i64(&row, "charged_at")?.is_some() {
                Self::touch_lease_tx(&mut conn, self.dialect, instance_uid, now).await?;
                return Ok(ChargeOutcome::AlreadyCharged);
            }
            // 已有扣费凭据但租约未标记（旧流程残留/手工修复）：同步标记，
            // 不重复扣。
            let existing: i64 = sqlx::query_scalar(&ph(
                "SELECT COUNT(*) FROM point_charge WHERE scope_key = ?",
                self.dialect,
            ))
            .bind(&scope_key)
            .fetch_one(&mut *conn)
            .await?;
            if existing > 0 {
                Self::mark_charged_tx(
                    &mut conn,
                    self.dialect,
                    instance_uid,
                    amount.max(0),
                    now,
                )
                .await?;
                return Ok(ChargeOutcome::AlreadyCharged);
            }
            sqlx::query(&ph(
                "INSERT INTO point_charge (scope_key, user_id, amount, created_at) VALUES (?, ?, ?, ?)",
                self.dialect,
            ))
            .bind(&scope_key)
            .bind(user_id)
            .bind(amount.max(0))
            .bind(epoch(now))
            .execute(&mut *conn)
            .await?;
            if amount > 0 {
                let deducted = sqlx::query(&ph(
                    "UPDATE app_user SET points_balance = points_balance - ?, updated_at = ? WHERE id = ? AND points_balance >= ?",
                    self.dialect,
                ))
                .bind(amount)
                .bind(epoch(now))
                .bind(user_id)
                .bind(amount)
                .execute(&mut *conn)
                .await?
                .rows_affected();
                if deducted == 0 {
                    // 整事务回滚：凭据行随之消失，下次重试仍可扣。
                    return Ok(ChargeOutcome::InsufficientPoints);
                }
            }
            Self::mark_charged_tx(&mut conn, self.dialect, instance_uid, amount.max(0), now)
                .await?;
            Ok(ChargeOutcome::Charged)
        }
        .await;
        match result {
            Ok(ChargeOutcome::InsufficientPoints) => {
                sqlx::query("ROLLBACK").execute(&mut *conn).await?;
                Ok(ChargeOutcome::InsufficientPoints)
            }
            Ok(outcome) => {
                sqlx::query("COMMIT").execute(&mut *conn).await?;
                Ok(outcome)
            }
            Err(e) => {
                let _ = sqlx::query("ROLLBACK").execute(&mut *conn).await;
                if is_unique_violation_error(&e) {
                    // 租约行锁之外的唯一冲突（同 scope 凭据已被并发写入）：
                    // 回读租约，已扣则放行，未扣则报余额不足语义由调用方重试。
                    if let Some(lease) = self.get_playback_lease(instance_uid).await? {
                        if lease.charged_at.is_some() {
                            return Ok(ChargeOutcome::AlreadyCharged);
                        }
                    }
                    return Ok(ChargeOutcome::InsufficientPoints);
                }
                Err(e)
            }
        }
    }

    async fn touch_lease_tx(
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
        dialect: Dialect,
        instance_uid: &str,
        now: DateTime<Utc>,
    ) -> anyhow::Result<()> {
        sqlx::query(&ph(
            "UPDATE playback_lease SET last_activity_at = ?, updated_at = ? WHERE instance_uid = ?",
            dialect,
        ))
        .bind(epoch(now))
        .bind(epoch(now))
        .bind(instance_uid)
        .execute(&mut **conn)
        .await?;
        sqlx::query(&ph(
            "UPDATE playback_session SET last_heartbeat_at = ? WHERE session_uid = ? AND status = 'active'",
            dialect,
        ))
        .bind(epoch(now))
        .bind(instance_uid)
        .execute(&mut **conn)
        .await?;
        Ok(())
    }

    async fn mark_charged_tx(
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
        dialect: Dialect,
        instance_uid: &str,
        amount: i64,
        now: DateTime<Utc>,
    ) -> anyhow::Result<()> {
        sqlx::query(&ph(
            "UPDATE playback_lease SET charged_at = ?, charged_amount = ?, last_activity_at = ?, updated_at = ? WHERE instance_uid = ?",
            dialect,
        ))
        .bind(epoch(now))
        .bind(amount)
        .bind(epoch(now))
        .bind(epoch(now))
        .bind(instance_uid)
        .execute(&mut **conn)
        .await?;
        sqlx::query(&ph(
            "UPDATE playback_session SET charged_at = ?, charged_amount = ?, last_heartbeat_at = ? WHERE session_uid = ?",
            dialect,
        ))
        .bind(epoch(now))
        .bind(amount)
        .bind(epoch(now))
        .bind(instance_uid)
        .execute(&mut **conn)
        .await?;
        Ok(())
    }

    /// 批量分发：给全部用户各加 `amount` 点，返回受影响用户数。
    /// 调用方保证 `amount > 0`（见 admin handler 的校验）。
    pub async fn distribute_points(&self, amount: i64) -> anyhow::Result<u64> {
        let n = sqlx::query(&ph(
            "UPDATE app_user SET points_balance = points_balance + ?",
            self.dialect,
        ))
        .bind(amount)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(n)
    }
}
