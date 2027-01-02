//! 积分（v0.1.14：播放直接按绑定用户扣费）。
//!
//! 首个成功分片的扣费在单个事务内完成：先锁 app_user 行、再锁
//! 播放租约行（H-5 统一锁序「用户 → 租约」，与 acquire/bump/
//! 吊销事务一致，PG/MySQL 不再反序死锁）→ 查已扣状态 →
//! 写 `point_charge` 凭据（scope=`playback:<instance_uid>`）→ 原子扣减
//! 余额 → 标记租约/会话已扣。余额不足整事务回滚，不留占位、不送分片；
//! 并发首分片被租约行锁串行化，不重复扣、不因唯一键冲突 500。
// 作者: Passwd Word

use super::playback::PLAYBACK_IDLE_WINDOW_SECS;
use super::*;

impl Store {
    /// 原子增量调分（v0.1.17）：`delta` 可正可负；余额不得小于 0，
    /// 守卫不满足时不写库，返回 `None`（用户不存在时也返回 `None`，
    /// 调用方须先确认用户存在再区分“余额不足”与“用户不存在”）。
    /// 成功返回 `Some(新余额)`。单条 UPDATE，禁止绝对值回写覆盖并发扣费。
    pub async fn adjust_points(&self, user_id: i64, delta: i64) -> anyhow::Result<Option<i64>> {
        // M-G（v0.1.19）：store 层守卫（handler 已限幅，这里防其他
        // 调用方）——`|delta|` 超限直接 Err，绝不让
        // `points_balance + i64::MAX` 在 SQLite 静默转 REAL 损坏余额。
        if !(-MAX_POINTS_DELTA..=MAX_POINTS_DELTA).contains(&delta) {
            anyhow::bail!("points delta out of range: {delta}");
        }
        // 中15/24：事务内锁用户行 → 守卫更新 → 同连接回读新
        // 余额（旧版更新后另查，读到的可能是并发增量叠加后的
        // 值）；死锁/SQLite BUSY 有界重试。
        for attempt in 0..4 {
            let mut tx = match WriteTx::begin(&self.pool, self.dialect).await {
                Ok(tx) => tx,
                Err(e) if is_deadlock_error(&e) && attempt < 3 => {
                    tokio::time::sleep(std::time::Duration::from_millis(50 * (attempt as u64 + 1)))
                        .await;
                    continue;
                }
                Err(e) => return Err(e),
            };
            let result = async {
                let row = sqlx::query(&ph(
                    &format!(
                        "SELECT points_balance FROM app_user WHERE id = ?{}",
                        for_update(self.dialect)
                    ),
                    self.dialect,
                ))
                .bind(user_id)
                .fetch_optional(&mut *tx)
                .await?;
                let Some(row) = row else {
                    return Ok(None);
                };
                // B42-L1：NULL 余额自愈为 0——旧版 adjust/
                // 扣费恒失败、delta=0 返回 Some(0) 假成功。
                let balance_opt = r_opt_i64(&row, "points_balance")?;
                let balance = balance_opt.unwrap_or(0);
                if delta == 0 {
                    if balance_opt.is_none() {
                        sqlx::query(&ph(
                            "UPDATE app_user SET points_balance = 0 WHERE id = ?",
                            self.dialect,
                        ))
                        .bind(user_id)
                        .execute(&mut *tx)
                        .await?;
                    }
                    return Ok(Some(balance));
                }
                // 余额接近 i64::MAX 时正增量同样溢出转 REAL：
                // 守卫在 WHERE 里，超限/余额不足不写、返回 None。
                let balance_cap = i64::MAX - delta.max(0);
                let n = sqlx::query(&ph(
                    "UPDATE app_user SET points_balance = COALESCE(points_balance, 0) + ?, updated_at = ? WHERE id = ? AND COALESCE(points_balance, 0) >= ? AND COALESCE(points_balance, 0) <= ?",
                    self.dialect,
                ))
                .bind(delta)
                .bind(epoch(Utc::now()))
                .bind(user_id)
                .bind(-delta)
                .bind(balance_cap)
                .execute(&mut *tx)
                .await?
                .rows_affected();
                if n == 0 {
                    return Ok(None);
                }
                let new_balance: i64 = sqlx::query_scalar::<_, Option<i64>>(&ph(
                    "SELECT points_balance FROM app_user WHERE id = ?",
                    self.dialect,
                ))
                .bind(user_id)
                .fetch_one(&mut *tx)
                .await?
                .unwrap_or(0);
                Ok::<Option<i64>, anyhow::Error>(Some(new_balance))
            }
            .await;
            match result {
                Ok(v) => {
                    // 低8（v0.1.27）：commit 阶段死锁/BUSY 同样
                    // 有界重试整事务（旧版直接上抛）。调分非
                    // 幂等：commit 报错时事务可能已提交——PG/
                    // MySQL 死锁回滚发生在提交期即整事务未落，
                    // SQLite BUSY 在 COMMIT 时事务仍开着可回滚；
                    // 两类都保证未提交，重试不重复调分。
                    match tx.commit().await {
                        Ok(()) => return Ok(v),
                        Err(e) if is_deadlock_error(&e) && attempt < 3 => {
                            tokio::time::sleep(std::time::Duration::from_millis(
                                50 * (attempt as u64 + 1),
                            ))
                            .await;
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                }
                Err(e) => {
                    let _ = tx.rollback().await;
                    if is_deadlock_error(&e) && attempt < 3 {
                        tokio::time::sleep(std::time::Duration::from_millis(
                            50 * (attempt as u64 + 1),
                        ))
                        .await;
                        continue;
                    }
                    return Err(e);
                }
            }
        }
        unreachable!("adjust_points retry loop always returns")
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
        // 低25：扣费入参 store 守卫——负数此前被 max(0) 免费
        // 标记已扣，超限金额同理拒绝，不进快查/事务。
        if !(0..=MAX_POINTS_DELTA).contains(&amount) {
            anyhow::bail!("charge amount out of range: {amount}");
        }
        // v0.1.17 写放大节流：已扣实例先读快查，不开写事务。
        // v0.1.18 H3：快查命中已扣时刷新租约活动时间（30 秒节流在
        // `touch_playback_lease` 内）——只刷变体清单的分片请求同样
        // 续租约，不再 120 秒断流。
        if self
            .already_charged_fast_path(
                instance_uid,
                user_id,
                channel_id,
                subscription_token_version,
                now,
            )
            .await?
        {
            // 中17：touch 返回 false（租约已被吊销/过期）不再
            // 放行本分片——落到下面事务判定（Stale/NotFound）。
            if self.touch_playback_lease(instance_uid, now).await?
                // B42-L3：touch 后再复核吊销状态——复核与
                // touch 间封号/改 Token 不再放行本分片，
                // 落到事务判定 Stale。
                && self
                    .already_charged_fast_path(
                        instance_uid,
                        user_id,
                        channel_id,
                        subscription_token_version,
                        now,
                    )
                    .await?
            {
                return Ok(ChargeOutcome::AlreadyCharged);
            }
        }
        let scope_key = format!("playback:{instance_uid}");
        // v0.1.18 M10：唯一冲突重试；v0.1.20 H-5：死锁/锁等待
        // 超时同样有界重试（最多 4 次尝试，退避递增）。
        for attempt in 0..4 {
            let mut conn = WriteTx::begin(&self.pool, self.dialect).await?;
            let result = async {
            // H-5：先锁 app_user 行（锁序：用户 → 租约）。用户行
            // 不存在时不报错、继续走租约判定（NotFound 语义不变）；
            // 余额扣减 UPDATE 在同一事务内复用这把行锁。
            let user_lock = sqlx::query(&ph(
                &format!(
                    "SELECT status, expires_at, COALESCE(subscription_token_version, 1) AS subscription_token_version FROM app_user WHERE id = ?{}",
                    for_update(self.dialect)
                ),
                self.dialect,
            ))
            .bind(user_id)
            .fetch_optional(&mut *conn)
            .await?;
            // 低25：用户已删时 amount=0 也不放行（旧逻辑继续走
            // 租约判定，免费标记已扣）。
            let Some(user_row) = user_lock else {
                return Ok(ChargeOutcome::NotFound);
            };
            // B37-L13：扣费事务内复核用户现状态——封号/
            // 过期/改 Token（版本递增）后旧租约首分片不再
            // 扣费放行（旧版只锁行不看 status/version，
            // 与租约行上的旧版本比对必然通过）。
            if r_string(&user_row, "status")? != "active"
                || r_opt_i64(&user_row, "expires_at")?
                    .is_some_and(|exp| exp <= epoch(now))
                || r_i64(&user_row, "subscription_token_version")?
                    != subscription_token_version
            {
                return Ok(ChargeOutcome::StaleInstance);
            }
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
                // 已扣：直接返回，不再 touch 写库（写放大节流；快查已
                // 挡住绝大多数重复分片请求，此处是竞态下的兜底）。
                return Ok(ChargeOutcome::AlreadyCharged);
            }
            // 已有扣费凭据但租约未标记（旧流程残留/手工修复）：同步标记，
            // 不重复扣。
            // 低14（v0.1.27）：已有凭据须校验 user_id/amount
            // 与本次一致才标记已扣（scope 含随机 instance_uid
            // 实际不可达，防御性收紧：不一致按未扣继续走
            // INSERT 撞唯一键回滚，不免费放行）。
            // B-L5（v0.1.31 审计）：凭据已存在但金额与本次单价
            // 不一致（单价中途改过/旧流程残留）时，钱已经扣过
            // ——按凭据真实金额标记已扣放行，不再落到 INSERT
            // 撞唯一键误报余额不足、永不标记。凭据 user 不符
            // 说明数据损坏，按 Stale 拒绝（不免费放行）。
            let existing = sqlx::query(&ph(
                "SELECT user_id, amount FROM point_charge WHERE scope_key = ?",
                self.dialect,
            ))
            .bind(&scope_key)
            .fetch_optional(&mut *conn)
            .await?;
            if let Some(row) = existing {
                if r_i64(&row, "user_id")? != user_id {
                    return Ok(ChargeOutcome::StaleInstance);
                }
                let charged_amount = r_i64(&row, "amount")?.max(0);
                Self::mark_charged_tx(&mut conn, self.dialect, instance_uid, charged_amount, from_epoch(epoch(now).max(last_activity))) // B42-L15 不回退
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
                    "UPDATE app_user SET points_balance = COALESCE(points_balance, 0) - ?, updated_at = ? WHERE id = ? AND COALESCE(points_balance, 0) >= ?",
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
            Self::mark_charged_tx(&mut conn, self.dialect, instance_uid, amount.max(0), from_epoch(epoch(now).max(last_activity)))
                .await?;
            Ok(ChargeOutcome::Charged)
        }
        .await;
            match result {
                Ok(ChargeOutcome::InsufficientPoints) => {
                    conn.rollback().await?;
                    return Ok(ChargeOutcome::InsufficientPoints);
                }
                Ok(outcome) => {
                    // 低8：commit 阶段死锁/BUSY 重试整事务——
                    // 扣费凭据唯一键+charged_at 双保险保证
                    // 已提交时重试走 AlreadyCharged 不重复扣。
                    if let Err(e) = conn.commit().await {
                        if is_deadlock_error(&e) && attempt < 3 {
                            tokio::time::sleep(std::time::Duration::from_millis(
                                50 * (attempt as u64 + 1),
                            ))
                            .await;
                            continue;
                        }
                        return Err(e);
                    }
                    // v0.1.18 H3：事务内走 AlreadyCharged 的路径（竞态兜底 /
                    // 旧凭据同步标记）同样刷新活动时间，30 秒节流在 touch 内。
                    // 注意：touch 内部要从池里再取连接，commit 已消费
                    // guard 归还连接，否则 16 路并发首分片会在池满
                    // （5 连接）时互相等死。
                    if outcome == ChargeOutcome::AlreadyCharged
                        && !self.touch_playback_lease(instance_uid, now).await?
                    {
                        // 中17：已扣但租约已被吊销/过期，不放行分片。
                        return Ok(ChargeOutcome::StaleInstance);
                    }
                    return Ok(outcome);
                }
                Err(e) => {
                    // rollback 消费 guard 并归还/关闭连接：回读另取池
                    // 连接，sleep 期间也不占连接，否则并发冲突时池被
                    // 占满等死。ROLLBACK 失败时 guard 关连接。
                    let _ = conn.rollback().await;
                    if is_deadlock_error(&e) && attempt < 3 {
                        // H-5：死锁一方已被 DB 回滚，退避后整事务重试
                        // （扣费凭据/标记随回滚消失，重试不重复扣）。
                        tokio::time::sleep(std::time::Duration::from_millis(
                            50 * (attempt as u64 + 1),
                        ))
                        .await;
                        continue;
                    }
                    if is_unique_violation_error(&e) {
                        // 租约行锁之外的唯一冲突（同 scope 凭据已被并发写入）。
                        // v0.1.18 M10：A 的 INSERT 已执行但事务未提交时，B
                        // 回读租约看不到已扣状态，会误报 InsufficientPoints；
                        // 第一次冲突先 sleep 75ms 等 A 提交后重试一次，
                        // 第二次仍冲突才按旧逻辑回读判定。
                        if attempt == 0 {
                            tokio::time::sleep(std::time::Duration::from_millis(75)).await;
                            continue;
                        }
                        if let Some(lease) = self.get_playback_lease(instance_uid).await? {
                            if lease.charged_at.is_some() {
                                if self.touch_playback_lease(instance_uid, now).await? {
                                    return Ok(ChargeOutcome::AlreadyCharged);
                                }
                                return Ok(ChargeOutcome::StaleInstance);
                            }
                        }
                        return Ok(ChargeOutcome::InsufficientPoints);
                    }
                    return Err(e);
                }
            }
        }
        unreachable!("charge retry loop always returns")
    }

    /// 已扣快查（v0.1.17）：读租约一行，实例匹配、仍 active、新鲜
    /// （120 秒窗口内）且 `charged_at` 有值时返回 true。`charged_at`
    /// 一经写入不再清除，快查结果不受并发影响；其余情况返回 false，
    /// 调用方走原事务流程判定 NotFound/Stale/Insufficient。
    /// A37-L6：已扣费实例吊销复核（供代理层已审计快速
    /// 放行用）——租约仍 active/新鲜/已扣，且用户现状态
    /// active、未到期、订阅版本未变才 true。`freshness_now`
    /// 为请求开始时刻（活动窗口判定与扣费事务同口径，
    /// 上游慢拉不误杀）；`revocation_now` 为复核当下时刻
    /// （拉取期间到期/封号/改 Token 在此被拦）。false 时
    /// 调用方不得放行分片。
    #[allow(clippy::too_many_arguments)]
    pub async fn charged_instance_still_valid(
        &self,
        instance_uid: &str,
        user_id: i64,
        channel_id: i64,
        subscription_token_version: i64,
        freshness_now: DateTime<Utc>,
        revocation_now: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        self.already_charged_fast_path_at(
            instance_uid,
            user_id,
            channel_id,
            subscription_token_version,
            freshness_now,
            revocation_now,
        )
        .await
    }

    async fn already_charged_fast_path(
        &self,
        instance_uid: &str,
        user_id: i64,
        channel_id: i64,
        subscription_token_version: i64,
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        self.already_charged_fast_path_at(
            instance_uid,
            user_id,
            channel_id,
            subscription_token_version,
            now,
            now,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn already_charged_fast_path_at(
        &self,
        instance_uid: &str,
        user_id: i64,
        channel_id: i64,
        subscription_token_version: i64,
        freshness_now: DateTime<Utc>,
        revocation_now: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        // B37-L13：快查同样复核用户现状态/版本——封号/
        // 改 Token 后已扣实例不再走快查放行，落到事务
        // 路径判 Stale。
        let row = sqlx::query(&ph(
            "SELECT l.user_id, l.channel_id, l.subscription_token_version, l.status, l.last_activity_at, l.charged_at, u.status AS user_status, u.expires_at AS user_expires_at, COALESCE(u.subscription_token_version, 1) AS user_token_version FROM playback_lease l JOIN app_user u ON u.id = l.user_id WHERE l.instance_uid = ?",
            self.dialect,
        ))
        .bind(instance_uid)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(false);
        };
        if r_i64(&row, "user_id")? != user_id
            || r_i64(&row, "channel_id")? != channel_id
            || r_i64(&row, "subscription_token_version")? != subscription_token_version
        {
            return Ok(false);
        }
        if r_string(&row, "status")? != "active" {
            return Ok(false);
        }
        if r_string(&row, "user_status")? != "active"
            || r_opt_i64(&row, "user_expires_at")?.is_some_and(|exp| exp <= epoch(revocation_now))
            || r_i64(&row, "user_token_version")? != subscription_token_version
        {
            return Ok(false);
        }
        if epoch(freshness_now) - r_i64(&row, "last_activity_at")? > PLAYBACK_IDLE_WINDOW_SECS {
            return Ok(false);
        }
        Ok(r_opt_i64(&row, "charged_at")?.is_some())
    }

    async fn mark_charged_tx(
        conn: &mut AnyConn,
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
        .execute(&mut *conn)
        .await?;
        sqlx::query(&ph(
            "UPDATE playback_session SET charged_at = ?, charged_amount = ?, last_heartbeat_at = ? WHERE session_uid = ?",
            dialect,
        ))
        .bind(epoch(now))
        .bind(amount)
        .bind(epoch(now))
        .bind(instance_uid)
        .execute(&mut *conn)
        .await?;
        Ok(())
    }

    /// 批量分发：给全部用户各加 `amount` 点，返回受影响用户数。
    /// M-G（v0.1.19）：`amount` 须在 `1..=MAX_POINTS_DELTA`（store
    /// 层守卫，不只靠 handler）；任一用户余额接近 i64::MAX 时整批
    /// 拒绝（不写），防溢出转 REAL 污染全表。UPDATE 的 WHERE 再带
    /// 余额上限兜并发竞态（竞态下个别用户被跳过、计数如实反映）。
    /// 低2（v0.1.27）：该播放实例的扣费凭据金额（无凭据
    /// 返回 None）——补审计时取真实扣费额而非当前单价。
    pub async fn point_charge_amount(&self, instance_uid: &str) -> anyhow::Result<Option<i64>> {
        let row = sqlx::query(&ph(
            "SELECT amount AS amount FROM point_charge WHERE scope_key = ?",
            self.dialect,
        ))
        .bind(format!("playback:{instance_uid}"))
        .fetch_optional(&self.pool)
        .await?;
        // B-L8：不用 r.get 直接解码（类型不符 panic），走
        // r_opt_i64 的容错解码。
        match row {
            Some(r) => r_opt_i64(&r, "amount"),
            None => Ok(None),
        }
    }

    /// 低2（v0.1.27）：该实例是否已有 points.charge 审计
    /// （after_json 含 instance_uid）。
    /// B35-L4/L5：改子串精确匹配，不再 LIKE——旧版转义符
    /// `\` 与 ESCAPE '!' 不一致（uid 含 `_` 时通配符未
    /// 转义、误判已有审计），且 LIKE 大小写三方言不一致
    /// （PG 敏感、MySQL/SQLite 不敏感）。instr/strpos
    /// 三方言均为字节精确子串。
    pub async fn has_points_charge_audit(
        &self,
        instance_uid: &str,
        user_id: i64,
        since_epoch: i64,
    ) -> anyhow::Result<bool> {
        let needle = format!("\"instance_uid\":\"{instance_uid}\"");
        // A-L2：object/created_at 窗口走 idx_audit_action
        // 范围，不再对全部 points.charge 审计全表扫。
        let contains = match self.dialect {
            Dialect::Postgres => "strpos(after_json, ?) > 0",
            // MySQL INSTR 随列排序规则大小写不敏感，BINARY
            // 强制字节精确；SQLite instr 本就精确。
            Dialect::MySql => "instr(BINARY after_json, BINARY ?) > 0",
            Dialect::Sqlite => "instr(after_json, ?) > 0",
        };
        let sql = format!(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'points.charge' \
             AND object_type = 'user' AND object_id = ? AND created_at >= ? \
             AND {contains}"
        );
        let count: i64 = sqlx::query_scalar(&ph(&sql, self.dialect))
            .bind(user_id.to_string())
            .bind(since_epoch)
            .bind(needle)
            .fetch_one(&self.pool)
            .await?;
        Ok(count > 0)
    }

    pub async fn distribute_points(&self, amount: i64) -> anyhow::Result<u64> {
        self.distribute_points_inner(amount, None).await
    }

    /// B45-M4：生产路径版——分发 + `points.distribute`
    /// 审计同一事务。旧版 API 层自带一份分发 SQL，
    /// B42-L1/L2 与 B44-L2 的修复（NULL 自愈、总数
    /// 核对、commit 不确定、死锁重试）只进了本
    /// store 版、生产未走；现 API 改调本方法删重复
    /// SQL。`audit` 为 (actor, actor_role, ip_address)，
    /// after_json 与旧 API 版同形 {amount, distributed_to}。
    pub async fn distribute_points_with_audit(
        &self,
        amount: i64,
        audit: (String, Option<String>, Option<String>),
    ) -> anyhow::Result<u64> {
        self.distribute_points_inner(amount, Some(audit)).await
    }

    async fn distribute_points_inner(
        &self,
        amount: i64,
        audit: Option<(String, Option<String>, Option<String>)>,
    ) -> anyhow::Result<u64> {
        if !(1..=MAX_POINTS_DELTA).contains(&amount) {
            anyhow::bail!("validation: distribute amount out of range: {amount}");
        }
        let balance_cap = i64::MAX - amount;
        // B42-L1/L2：检查+分发同事务全有全无——旧版
        // 检查与 UPDATE 非同事务，竞态下个别用户被
        // WHERE 跳过静默少发、返回值易误读全员；NULL
        // 余额被静默跳过；不更新 updated_at。现在事务
        // 内计数→超限检查→UPDATE（COALESCE 自愈
        // NULL）→核对受影响数==总数，不一致整批回滚
        // 重试（并发新建用户/余额跨 cap），重试耗尽
        // 明确报错不部分分发。
        let mut attempt = 0;
        loop {
            let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
            let result = async {
                let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM app_user")
                    .fetch_one(&mut *tx)
                    .await?;
                let over: i64 = sqlx::query_scalar(&ph(
                    "SELECT COUNT(*) FROM app_user WHERE COALESCE(points_balance, 0) > ?",
                    self.dialect,
                ))
                .bind(balance_cap)
                .fetch_one(&mut *tx)
                .await?;
                if over > 0 {
                    anyhow::bail!("distribute refused: {over} user(s) balance near i64 max");
                }
                let n = sqlx::query(&ph(
                    "UPDATE app_user SET points_balance = COALESCE(points_balance, 0) + ?, updated_at = ? WHERE COALESCE(points_balance, 0) <= ?",
                    self.dialect,
                ))
                .bind(amount)
                .bind(epoch(Utc::now()))
                .bind(balance_cap)
                .execute(&mut *tx)
                .await?
                .rows_affected();
                if n != total as u64 {
                    anyhow::bail!(
                        "distribute raced: {n} of {total} users updated, rolled back"
                    );
                }
                // B45-M4：审计与分发同事务——审计写失败
                // 整批回滚（fail-closed），重试时审计
                // 随事务重写不重复（回滚已撤销）。
                if let Some((actor, actor_role, ip)) = &audit {
                    sqlx::query(&ph(
                        "INSERT INTO audit_log (actor, actor_role, action, object_type, object_id, before_json, after_json, ip_address, created_at) VALUES (?, ?, 'points.distribute', 'user', 'all', NULL, ?, ?, ?)",
                        self.dialect,
                    ))
                    .bind(actor)
                    .bind(actor_role)
                    .bind(
                        serde_json::json!({ "amount": amount, "distributed_to": n }).to_string(),
                    )
                    .bind(ip)
                    .bind(epoch(Utc::now()))
                    .execute(&mut *tx)
                    .await?;
                }
                Ok::<u64, anyhow::Error>(n)
            }
            .await;
            match result {
                Ok(n) => match tx.commit().await {
                    Ok(()) => return Ok(n),
                    // B44-L2：commit 阶段错误不重试——
                    // 落库不确定时整批重跑会双发积分；
                    // 明确报错由管理员核对余额后决定
                    // 是否重发。语句阶段死锁（事务确定
                    // 回滚）仍走下方重试。
                    Err(e) => {
                        return Err(anyhow::anyhow!(
                            "distribute commit uncertain, verify balances before retrying: {e}"
                        ))
                    }
                },
                Err(e) => {
                    let _ = tx.rollback().await;
                    let raced = e.to_string().contains("distribute raced");
                    if (raced || is_deadlock_error(&e)) && attempt < 3 {
                        attempt += 1;
                        tokio::time::sleep(deadlock_backoff(attempt as u64)).await;
                        continue;
                    }
                    return Err(e);
                }
            }
        }
    }
}
