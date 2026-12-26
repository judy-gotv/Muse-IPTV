//! 播放实例、租约与事件（v0.1.14）。
//!
//! 一次播放 = 同 user + channel + 客户端指纹（IP+UA 哈希）在 120 秒
//! 活动窗口内的持续清单/分片活动。`playback_lease` 以 lease_key 唯一行
//! 串行化并发清单请求，避免建出两个可扣费实例；`playback_session`
//! 是同一实例的用户可见会话记录，session_uid 即 instance_uid。
// 作者: Passwd Word

use super::*;

/// 一次播放的空闲窗口（秒）：超过后再次播放算新一次。
pub const PLAYBACK_IDLE_WINDOW_SECS: i64 = 120;

pub(crate) fn row_to_playback(row: &AnyRow) -> anyhow::Result<PlaybackSession> {
    Ok(PlaybackSession {
        id: r_i64(row, "id")?,
        session_uid: r_string(row, "session_uid")?,
        user_id: r_opt_i64(row, "user_id")?.unwrap_or(0),
        channel_id: r_i64(row, "channel_id")?,
        device_id: r_string(row, "device_id")?,
        ip_address: r_opt_string(row, "ip_address")?,
        quality: r_opt_string(row, "quality")?,
        started_at: r_ts(row, "started_at")?,
        last_heartbeat_at: r_ts(row, "last_heartbeat_at")?,
        ended_at: r_opt_ts(row, "ended_at")?,
        status: r_string(row, "status")?,
        charged_at: r_opt_ts(row, "charged_at")?,
        charged_amount: r_opt_i64(row, "charged_amount")?.unwrap_or(0),
    })
}

pub(crate) fn row_to_event(row: &AnyRow) -> anyhow::Result<PlaybackEvent> {
    Ok(PlaybackEvent {
        id: r_i64(row, "id")?,
        session_uid: r_string(row, "session_uid")?,
        user_id: r_opt_i64(row, "user_id")?.unwrap_or(0),
        channel_id: r_i64(row, "channel_id")?,
        event_type: r_string(row, "event_type")?,
        detail: r_json(row, "detail"),
        created_at: r_ts(row, "created_at")?,
    })
}

fn row_to_lease(row: &AnyRow, created: bool) -> anyhow::Result<PlaybackLease> {
    Ok(PlaybackLease {
        instance_uid: r_string(row, "instance_uid")?,
        user_id: r_i64(row, "user_id")?,
        channel_id: r_i64(row, "channel_id")?,
        client_fingerprint: r_string(row, "client_fingerprint")?,
        subscription_token_version: r_i64(row, "subscription_token_version")?,
        status: r_string(row, "status")?,
        started_at: r_ts(row, "started_at")?,
        last_activity_at: r_ts(row, "last_activity_at")?,
        ended_at: r_opt_ts(row, "ended_at")?,
        charged_at: r_opt_ts(row, "charged_at")?,
        charged_amount: r_i64(row, "charged_amount")?,
        created,
    })
}

const PLAYBACK_COLS: &str = "id, session_uid, user_id, channel_id, device_id, ip_address, quality, started_at, last_heartbeat_at, ended_at, status, charged_at, charged_amount";
const EVENT_COLS: &str = "id, session_uid, user_id, channel_id, event_type, detail, created_at";
const LEASE_COLS: &str = "instance_uid, user_id, channel_id, client_fingerprint, subscription_token_version, status, started_at, last_activity_at, ended_at, charged_at, charged_amount";

fn lease_key(user_id: i64, channel_id: i64, fingerprint: &str) -> String {
    format!("u:{user_id}:ch:{channel_id}:fp:{fingerprint}")
}

impl Store {
    /// 创建或续接播放实例。并发请求同一租约时靠唯一行 + 行锁/BEGIN
    /// IMMEDIATE 串行化，只会得到同一个 instance_uid。
    /// 唯一冲突（并发首建撞 lease_key）循环重试最多 5 次（v0.1.17，
    /// 原 Box::pin 递归无上限），超限返回 Err，不再无界递归。
    #[allow(clippy::too_many_arguments)]
    pub async fn acquire_playback_lease(
        &self,
        user_id: i64,
        channel_id: i64,
        client_fingerprint: &str,
        subscription_token_version: i64,
        quality: Option<&str>,
        device_id: &str,
        ip: Option<&str>,
        user_agent: Option<&str>,
        now: DateTime<Utc>,
    ) -> anyhow::Result<PlaybackLease> {
        // 无期望版本时保持旧签名语义；验签路径走 checked 版。
        self.acquire_playback_lease_checked(
            user_id,
            channel_id,
            client_fingerprint,
            subscription_token_version,
            None,
            quality,
            device_id,
            ip,
            user_agent,
            now,
        )
        .await?
        .ok_or_else(|| anyhow::anyhow!("acquire playback lease: user not playable"))
    }

    /// 带期望播放凭据版本的租约获取（M-A，v0.1.19）：事务内锁
    /// app_user 行复核版本（及 status/expires_at）——验签与建租约
    /// 之间若改密/封号/logout-all 已递增版本，旧地址在此被拒
    /// （返回 `Ok(None)`），不再新建 active 租约续命。版本列缺失
    /// （V14 未落地）时按版本 1 复核。
    #[allow(clippy::too_many_arguments)]
    pub async fn acquire_playback_lease_checked(
        &self,
        user_id: i64,
        channel_id: i64,
        client_fingerprint: &str,
        subscription_token_version: i64,
        expected_play_credential_version: Option<i64>,
        quality: Option<&str>,
        device_id: &str,
        ip: Option<&str>,
        user_agent: Option<&str>,
        now: DateTime<Utc>,
    ) -> anyhow::Result<Option<PlaybackLease>> {
        let mut last_err = None;
        for _ in 0..5 {
            match self
                .acquire_playback_lease_attempt(
                    user_id,
                    channel_id,
                    client_fingerprint,
                    subscription_token_version,
                    expected_play_credential_version,
                    quality,
                    device_id,
                    ip,
                    user_agent,
                    now,
                )
                .await
            {
                Ok(lease) => return Ok(lease),
                // H-5：死锁/锁等待超时与唯一冲突同款有界重试
                // （锁序已统一，此为极端交错兜底）。
                Err(e) if is_deadlock_error(&e) => {
                    last_err = Some(e);
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                }
                Err(e) if is_unique_violation_error(&e) => {
                    // PG/MySQL 并发首建同一 lease_key 时唯一冲突：重试，
                    // 下一轮回读现有租约并续接，避免并发清单建出两个实例。
                    last_err = Some(e);
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            anyhow::anyhow!("acquire playback lease: 唯一冲突重试 5 次仍未成功")
        }))
    }

    /// 单次租约获取尝试（事务内：查现租约 → 新鲜续接 / 过期换新 /
    /// 首建）。唯一冲突由调用方 `acquire_playback_lease` 循环重试。
    #[allow(clippy::too_many_arguments)]
    async fn acquire_playback_lease_attempt(
        &self,
        user_id: i64,
        channel_id: i64,
        client_fingerprint: &str,
        subscription_token_version: i64,
        expected_play_credential_version: Option<i64>,
        quality: Option<&str>,
        device_id: &str,
        ip: Option<&str>,
        user_agent: Option<&str>,
        now: DateTime<Utc>,
    ) -> anyhow::Result<Option<PlaybackLease>> {
        let key = lease_key(user_id, channel_id, client_fingerprint);
        let mut conn = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            // M-A：先锁 app_user 行复核（锁序：用户行 → 租约行，
            // 与 bump+结束租约的事务一致）。期望版本不符、非
            // Active、已过期、用户不存在都返回 None 不建租约。
            if let Some(expected) = expected_play_credential_version {
                let has_version_col = self
                    .column_exists(conn.conn_mut(), "app_user", "play_credential_version")
                    .await?;
                let version_expr = if has_version_col {
                    "COALESCE(play_credential_version, 1)"
                } else {
                    "1"
                };
                let row = sqlx::query(&ph(
                    &format!(
                        "SELECT status, expires_at, {version_expr} AS play_credential_version FROM app_user WHERE id = ?{}",
                        for_update(self.dialect)
                    ),
                    self.dialect,
                ))
                .bind(user_id)
                .fetch_optional(&mut *conn)
                .await?;
                let Some(row) = row else {
                    return Ok(None);
                };
                if r_string(&row, "status")? != "active"
                    || r_opt_i64(&row, "expires_at")?
                        .is_some_and(|exp| exp <= epoch(now))
                    || r_i64(&row, "play_credential_version")? != expected
                {
                    return Ok(None);
                }
            }
            let existing = sqlx::query(&ph(
                &format!(
                    "SELECT {LEASE_COLS} FROM playback_lease WHERE lease_key = ?{}",
                    for_update(self.dialect)
                ),
                self.dialect,
            ))
            .bind(&key)
            .fetch_optional(&mut *conn)
            .await?;
            if let Some(row) = existing {
                let lease = row_to_lease(&row, false)?;
                let fresh = lease.status == "active"
                    && epoch(now) - epoch(lease.last_activity_at) <= PLAYBACK_IDLE_WINDOW_SECS;
                if fresh {
                    // 清单续接节流：30 秒内重复续接直接返回现有租约，
                    // 不写库（播放器每几秒刷一次清单时不再每刷一写）。
                    if epoch(now) - epoch(lease.last_activity_at) < 30 {
                        return Ok(Some(lease));
                    }
                    sqlx::query(&ph(
                        "UPDATE playback_lease SET last_activity_at = ?, subscription_token_version = ?, quality = ?, device_id = ?, ip_address = ?, user_agent = ?, updated_at = ? WHERE lease_key = ?",
                        self.dialect,
                    ))
                    .bind(epoch(now))
                    .bind(subscription_token_version)
                    .bind(quality)
                    .bind(device_id)
                    .bind(ip)
                    .bind(user_agent)
                    .bind(epoch(now))
                    .bind(&key)
                    .execute(&mut *conn)
                    .await?;
                    sqlx::query(&ph(
                        "UPDATE playback_session SET last_heartbeat_at = ?, quality = ?, device_id = ?, ip_address = ?, user_agent = ? WHERE session_uid = ? AND status = 'active'",
                        self.dialect,
                    ))
                    .bind(epoch(now))
                    .bind(quality)
                    .bind(device_id)
                    .bind(ip)
                    .bind(user_agent)
                    .bind(&lease.instance_uid)
                    .execute(&mut *conn)
                    .await?;
                    let row = sqlx::query(&ph(
                        &format!("SELECT {LEASE_COLS} FROM playback_lease WHERE lease_key = ?"),
                        self.dialect,
                    ))
                    .bind(&key)
                    .fetch_one(&mut *conn)
                    .await?;
                    return row_to_lease(&row, false).map(Some);
                }
                // 已结束或超过 120 秒无活动：旧实例收尾，换新 instance。
                if lease.status == "active" {
                    sqlx::query(&ph(
                        "UPDATE playback_session SET status = 'expired', ended_at = ? WHERE session_uid = ? AND status = 'active'",
                        self.dialect,
                    ))
                    .bind(epoch(lease.last_activity_at) + PLAYBACK_IDLE_WINDOW_SECS)
                    .bind(&lease.instance_uid)
                    .execute(&mut *conn)
                    .await?;
                }
                let instance_uid = uuid_like();
                sqlx::query(&ph(
                    "UPDATE playback_lease SET instance_uid = ?, subscription_token_version = ?, status = 'active', quality = ?, device_id = ?, ip_address = ?, user_agent = ?, started_at = ?, last_activity_at = ?, ended_at = NULL, charged_at = NULL, charged_amount = 0, updated_at = ? WHERE lease_key = ?",
                    self.dialect,
                ))
                .bind(&instance_uid)
                .bind(subscription_token_version)
                .bind(quality)
                .bind(device_id)
                .bind(ip)
                .bind(user_agent)
                .bind(epoch(now))
                .bind(epoch(now))
                .bind(epoch(now))
                .bind(&key)
                .execute(&mut *conn)
                .await?;
                self.insert_playback_session_tx(
                    &mut conn,
                    &instance_uid,
                    user_id,
                    channel_id,
                    client_fingerprint,
                    quality,
                    device_id,
                    ip,
                    user_agent,
                    now,
                )
                .await?;
                let row = sqlx::query(&ph(
                    &format!("SELECT {LEASE_COLS} FROM playback_lease WHERE lease_key = ?"),
                    self.dialect,
                ))
                .bind(&key)
                .fetch_one(&mut *conn)
                .await?;
                return row_to_lease(&row, true).map(Some);
            }

            let instance_uid = uuid_like();
            sqlx::query(&ph(
                "INSERT INTO playback_lease (lease_key, user_id, channel_id, client_fingerprint, instance_uid, subscription_token_version, status, quality, device_id, ip_address, user_agent, started_at, last_activity_at, ended_at, charged_at, charged_amount, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, NULL, NULL, 0, ?, ?)",
                self.dialect,
            ))
            .bind(&key)
            .bind(user_id)
            .bind(channel_id)
            .bind(client_fingerprint)
            .bind(&instance_uid)
            .bind(subscription_token_version)
            .bind(quality)
            .bind(device_id)
            .bind(ip)
            .bind(user_agent)
            .bind(epoch(now))
            .bind(epoch(now))
            .bind(epoch(now))
            .bind(epoch(now))
            .execute(&mut *conn)
            .await?;
            self.insert_playback_session_tx(
                &mut conn,
                &instance_uid,
                user_id,
                channel_id,
                client_fingerprint,
                quality,
                device_id,
                ip,
                user_agent,
                now,
            )
            .await?;
            let row = sqlx::query(&ph(
                &format!("SELECT {LEASE_COLS} FROM playback_lease WHERE lease_key = ?"),
                self.dialect,
            ))
            .bind(&key)
            .fetch_one(&mut *conn)
            .await?;
            row_to_lease(&row, true).map(Some)
        }
        .await;
        match result {
            Ok(lease) => {
                conn.commit().await?;
                Ok(lease)
            }
            Err(e) => {
                // ROLLBACK 失败时 guard 关连接；原错误优先。
                let _ = conn.rollback().await;
                Err(e)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn insert_playback_session_tx(
        &self,
        conn: &mut AnyConn,
        instance_uid: &str,
        user_id: i64,
        channel_id: i64,
        client_fingerprint: &str,
        quality: Option<&str>,
        device_id: &str,
        ip: Option<&str>,
        user_agent: Option<&str>,
        now: DateTime<Utc>,
    ) -> anyhow::Result<()> {
        sqlx::query(&ph(
            "INSERT INTO playback_session (session_uid, user_id, channel_id, client_fingerprint, device_id, ip_address, user_agent, quality, started_at, last_heartbeat_at, ended_at, status, charged_at, charged_amount) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 'active', NULL, 0)",
            self.dialect,
        ))
        .bind(instance_uid)
        .bind(user_id)
        .bind(channel_id)
        .bind(client_fingerprint)
        .bind(device_id)
        .bind(ip)
        .bind(user_agent)
        .bind(quality)
        .bind(epoch(now))
        .bind(epoch(now))
        .execute(&mut *conn)
        .await?;
        Ok(())
    }

    pub async fn get_playback_lease(
        &self,
        instance_uid: &str,
    ) -> anyhow::Result<Option<PlaybackLease>> {
        let row = sqlx::query(&ph(
            &format!("SELECT {LEASE_COLS} FROM playback_lease WHERE instance_uid = ?"),
            self.dialect,
        ))
        .bind(instance_uid)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| row_to_lease(&r, false)).transpose()
    }

    /// 清单/分片活动续接：只更新仍在 120 秒窗口内的 active 实例。
    pub async fn touch_playback_lease(
        &self,
        instance_uid: &str,
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        let cutoff = epoch(now) - PLAYBACK_IDLE_WINDOW_SECS;
        // 不用 UPDATE 的 rows_affected 判存活：MySQL 默认只数真正改动
        // 的行，同一秒内 heartbeat 写入相同时间戳时返回 0，会把活租约
        // 误判为已失效。先查状态，再无条件刷新活动时间。
        let Some(lease) = self.get_playback_lease(instance_uid).await? else {
            return Ok(false);
        };
        if lease.status != "active" || epoch(lease.last_activity_at) < cutoff {
            return Ok(false);
        }
        // v0.1.17 写放大节流：30 秒内已 touch 过直接返回，不写库。
        if epoch(now) - epoch(lease.last_activity_at) < 30 {
            return Ok(true);
        }
        sqlx::query(&ph(
            "UPDATE playback_lease SET last_activity_at = ?, updated_at = ? WHERE instance_uid = ? AND status = 'active' AND last_activity_at >= ?",
            self.dialect,
        ))
        .bind(epoch(now))
        .bind(epoch(now))
        .bind(instance_uid)
        .bind(cutoff)
        .execute(&self.pool)
        .await?;
        sqlx::query(&ph(
            "UPDATE playback_session SET last_heartbeat_at = ? WHERE session_uid = ? AND status = 'active'",
            self.dialect,
        ))
        .bind(epoch(now))
        .bind(instance_uid)
        .execute(&self.pool)
        .await?;
        Ok(true)
    }

    pub async fn get_playback_session(
        &self,
        session_uid: &str,
    ) -> anyhow::Result<Option<PlaybackSession>> {
        let row = sqlx::query(&ph(
            &format!("SELECT {PLAYBACK_COLS} FROM playback_session WHERE session_uid = ?"),
            self.dialect,
        ))
        .bind(session_uid)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| row_to_playback(&r)).transpose()
    }

    pub async fn list_active_playback_sessions(
        &self,
        q: &PageQuery,
    ) -> anyhow::Result<Paged<PlaybackSession>> {
        let (limit, offset) = page_bounds(q);
        let total: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM playback_session WHERE status = 'active'")
                .fetch_one(&self.pool)
                .await?;
        let rows = sqlx::query(&ph(&format!(
            "SELECT {PLAYBACK_COLS} FROM playback_session WHERE status = 'active' ORDER BY started_at DESC, id DESC LIMIT ? OFFSET ?"
        ), self.dialect))
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        let mut items = Vec::with_capacity(rows.len());
        for r in &rows {
            items.push(row_to_playback(r)?);
        }
        Ok(Paged {
            items,
            total: total as u64,
            page: q.page.max(1),
            page_size: q.page_size.clamp(1, 100),
        })
    }

    /// heartbeat 只更新活动时间，不做并发限制；超过 120 秒无活动的
    /// 实例不再被 heartbeat 复活，调用方应重新 start。
    pub async fn heartbeat_session(
        &self,
        user_id: i64,
        session_uid: &str,
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        let Some(lease) = self.get_playback_lease(session_uid).await? else {
            return Ok(false);
        };
        if lease.user_id != user_id {
            return Ok(false);
        }
        self.touch_playback_lease(session_uid, now).await
    }

    /// stop 只结束本人实例；stop 后同一指纹再播会建新实例。
    pub async fn end_session(
        &self,
        user_id: i64,
        session_uid: &str,
        now: DateTime<Utc>,
        status: &str,
    ) -> anyhow::Result<bool> {
        let mut conn = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            let n = sqlx::query(&ph(
                "UPDATE playback_lease SET status = ?, ended_at = ?, updated_at = ? WHERE instance_uid = ? AND user_id = ? AND status = 'active'",
                self.dialect,
            ))
            .bind(status)
            .bind(epoch(now))
            .bind(epoch(now))
            .bind(session_uid)
            .bind(user_id)
            .execute(&mut *conn)
            .await?
            .rows_affected();
            if n > 0 {
                sqlx::query(&ph(
                    "UPDATE playback_session SET status = ?, ended_at = ? WHERE session_uid = ? AND user_id = ? AND status = 'active'",
                    self.dialect,
                ))
                .bind(status)
                .bind(epoch(now))
                .bind(session_uid)
                .bind(user_id)
                .execute(&mut *conn)
                .await?;
            }
            Ok::<bool, anyhow::Error>(n > 0)
        }
        .await;
        match result {
            Ok(v) => {
                conn.commit().await?;
                Ok(v)
            }
            Err(e) => {
                let _ = conn.rollback().await;
                Err(e)
            }
        }
    }

    /// 管理员结束任一播放实例（Sessions 页下线）。
    pub async fn end_session_admin(
        &self,
        session_uid: &str,
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        let Some(session) = self.get_playback_session(session_uid).await? else {
            return Ok(false);
        };
        if session.user_id > 0 {
            return self
                .end_session(session.user_id, session_uid, now, "ended")
                .await;
        }
        let n = sqlx::query(&ph(
            "UPDATE playback_session SET status = 'ended', ended_at = ? WHERE session_uid = ? AND status = 'active'",
            self.dialect,
        ))
        .bind(epoch(now))
        .bind(session_uid)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(n > 0)
    }

    pub async fn active_sessions_for_user(
        &self,
        user_id: i64,
    ) -> anyhow::Result<Vec<PlaybackSession>> {
        let rows = sqlx::query(&ph(&format!(
            "SELECT {PLAYBACK_COLS} FROM playback_session WHERE user_id = ? AND status = 'active' ORDER BY started_at ASC"
        ), self.dialect))
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            out.push(row_to_playback(r)?);
        }
        Ok(out)
    }

    /// Worker：超过空闲窗口的 active 实例标 expired。
    pub async fn expire_stale_sessions(&self, cutoff: DateTime<Utc>) -> anyhow::Result<u64> {
        let now = Utc::now();
        let leases = sqlx::query(&ph(
            "UPDATE playback_lease SET status = 'expired', ended_at = ?, updated_at = ? WHERE status = 'active' AND last_activity_at < ?",
            self.dialect,
        ))
        .bind(epoch(cutoff))
        .bind(epoch(now))
        .bind(epoch(cutoff))
        .execute(&self.pool)
        .await?
        .rows_affected();
        sqlx::query(&ph(
            "UPDATE playback_session SET status = 'expired', ended_at = ? WHERE status = 'active' AND last_heartbeat_at < ?",
            self.dialect,
        ))
        .bind(epoch(cutoff))
        .bind(epoch(cutoff))
        .execute(&self.pool)
        .await?;
        Ok(leases)
    }

    /// v0.1.17：改密 / 管理员重置 / logout-all 时同步结束该用户全部
    /// active 播放租约与播放会话（租约与会话 status 改 `expired`、
    /// `ended_at` = now）。返回结束的租约数。
    pub async fn end_active_playback_leases(&self, user_id: i64) -> anyhow::Result<u64> {
        let now = Utc::now();
        let leases = sqlx::query(&ph(
            "UPDATE playback_lease SET status = 'expired', ended_at = ?, updated_at = ? WHERE user_id = ? AND status = 'active'",
            self.dialect,
        ))
        .bind(epoch(now))
        .bind(epoch(now))
        .bind(user_id)
        .execute(&self.pool)
        .await?
        .rows_affected();
        sqlx::query(&ph(
            "UPDATE playback_session SET status = 'expired', ended_at = ? WHERE user_id = ? AND status = 'active'",
            self.dialect,
        ))
        .bind(epoch(now))
        .bind(user_id)
        .execute(&self.pool)
        .await?;
        Ok(leases)
    }

    pub async fn playback_history(
        &self,
        user_id: i64,
        q: &PageQuery,
    ) -> anyhow::Result<Paged<PlaybackEvent>> {
        let (limit, offset) = page_bounds(q);
        let total: i64 = sqlx::query_scalar(&ph(
            "SELECT COUNT(*) FROM playback_event WHERE user_id = ?",
            self.dialect,
        ))
        .bind(user_id)
        .fetch_one(&self.pool)
        .await?;
        let rows = sqlx::query(&ph(&format!(
            "SELECT {EVENT_COLS} FROM playback_event WHERE user_id = ? ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
        ), self.dialect))
        .bind(user_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        let mut items = Vec::with_capacity(rows.len());
        for r in &rows {
            items.push(row_to_event(r)?);
        }
        Ok(Paged {
            items,
            total: total as u64,
            page: q.page.max(1),
            page_size: q.page_size.clamp(1, 100),
        })
    }

    pub async fn record_event(&self, ev: &NewPlaybackEvent) -> anyhow::Result<()> {
        let now = Utc::now();
        sqlx::query(
            &ph("INSERT INTO playback_event (session_uid, user_id, channel_id, event_type, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)", self.dialect),
        )
        .bind(&ev.session_uid)
        .bind(ev.user_id)
        .bind(ev.channel_id)
        .bind(&ev.event_type)
        .bind(json_text(&ev.detail))
        .bind(epoch(now))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// worker 清理：保留期外的扣费凭据、已结束播放实例/会话与门户会话。
    /// 保留期由调用方保证长于 7 天播放签名（现为 30 天）。
    /// M1（v0.1.18）：另按 `log_cutoff`（`log_retention_days` 设置，
    /// 默认 90 天）清理 `playback_event` 与 `sync_log`——此前两表无
    /// 清理、无界增长。两表都分批删（按 id 每 1000 一窗），避免单条
    /// 大 DELETE 长时间持 SQLite 写锁；`sync_log` 每个源另保留最近
    /// 5 行（started_at DESC, id DESC）供排障，不随保留期删。
    pub async fn cleanup_expired_records(
        &self,
        retention_cutoff: DateTime<Utc>,
        log_cutoff: DateTime<Utc>,
    ) -> anyhow::Result<CleanupOutcome> {
        let cutoff = epoch(retention_cutoff);
        let point_charges = sqlx::query(&ph(
            "DELETE FROM point_charge WHERE created_at < ?",
            self.dialect,
        ))
        .bind(cutoff)
        .execute(&self.pool)
        .await?
        .rows_affected();
        let playback_leases = sqlx::query(&ph(
            "DELETE FROM playback_lease WHERE status <> 'active' AND last_activity_at < ?",
            self.dialect,
        ))
        .bind(cutoff)
        .execute(&self.pool)
        .await?
        .rows_affected();
        let playback_sessions = sqlx::query(&ph(
            "DELETE FROM playback_session WHERE status <> 'active' AND COALESCE(ended_at, started_at) < ?",
            self.dialect,
        ))
        .bind(cutoff)
        .execute(&self.pool)
        .await?
        .rows_affected();
        let portal_sessions = sqlx::query(&ph(
            "DELETE FROM portal_session WHERE expires_at < ? OR (revoked_at IS NOT NULL AND revoked_at < ?)",
            self.dialect,
        ))
        .bind(cutoff)
        .bind(cutoff)
        .execute(&self.pool)
        .await?
        .rows_affected();
        let playback_events = self.delete_old_playback_events(log_cutoff).await?;
        let sync_logs = self.delete_old_sync_logs(log_cutoff).await?;
        Ok(CleanupOutcome {
            point_charges,
            playback_leases,
            playback_sessions,
            portal_sessions,
            playback_events,
            sync_logs,
        })
    }

    /// M1：`playback_event` 按 `created_at < cutoff` 分批删（按 id
    /// 每 1000 一窗，每窗一 DELETE，避免长写锁）。
    async fn delete_old_playback_events(&self, cutoff: DateTime<Utc>) -> anyhow::Result<u64> {
        self.delete_old_rows_batched("playback_event", "created_at", epoch(cutoff), None)
            .await
    }

    /// M1：`sync_log` 按 `started_at < cutoff` 分批删，但每个源保留
    /// 最近 5 行（started_at DESC, id DESC）供排障——保留集在 Rust
    /// 里先算出（源数量少，一天一次可接受），再按 id 排除。
    async fn delete_old_sync_logs(&self, cutoff: DateTime<Utc>) -> anyhow::Result<u64> {
        let source_ids: Vec<i64> =
            sqlx::query_scalar("SELECT DISTINCT source_id FROM sync_log ORDER BY source_id ASC")
                .fetch_all(&self.pool)
                .await?;
        let mut keep: Vec<i64> = Vec::new();
        for source_id in source_ids {
            let ids: Vec<i64> = sqlx::query_scalar(&ph(
                "SELECT id FROM sync_log WHERE source_id = ? ORDER BY started_at DESC, id DESC LIMIT ?",
                self.dialect,
            ))
            .bind(source_id)
            .bind(5i64)
            .fetch_all(&self.pool)
            .await?;
            keep.extend(ids);
        }
        self.delete_old_rows_batched("sync_log", "started_at", epoch(cutoff), Some(&keep))
            .await
    }

    /// 分批删通用实现：`{time_col} < cutoff`（且 id 不在 `keep` 里，
    /// 有则排除）的行，按 id 每 1000 一窗删；返回删除行数。
    /// `table` / `time_col` 是内部常量，非用户输入。
    async fn delete_old_rows_batched(
        &self,
        table: &str,
        time_col: &str,
        cutoff: i64,
        keep: Option<&[i64]>,
    ) -> anyhow::Result<u64> {
        let range: (Option<i64>, Option<i64>) = sqlx::query(&ph(
            &format!(
                "SELECT MIN(id) AS min_id, MAX(id) AS max_id FROM {table} WHERE {time_col} < ?"
            ),
            self.dialect,
        ))
        .bind(cutoff)
        .fetch_one(&self.pool)
        .await
        .map(|row| {
            (
                r_opt_i64(&row, "min_id").unwrap_or(None),
                r_opt_i64(&row, "max_id").unwrap_or(None),
            )
        })?;
        let (Some(mut start), Some(max_id)) = range else {
            return Ok(0);
        };
        let mut total: u64 = 0;
        while start <= max_id {
            let end = start.saturating_add(1000);
            let mut sql =
                format!("DELETE FROM {table} WHERE {time_col} < ? AND id >= ? AND id < ?");
            if let Some(keep) = keep.filter(|k| !k.is_empty()) {
                push_in_list(&mut sql, " AND id NOT IN (", keep.len());
            }
            let sql = ph(&sql, self.dialect);
            let mut q = sqlx::query(&sql).bind(cutoff).bind(start).bind(end);
            if let Some(keep) = keep.filter(|k| !k.is_empty()) {
                for id in keep {
                    q = q.bind(*id);
                }
            }
            total += q.execute(&self.pool).await?.rows_affected();
            start = end;
        }
        Ok(total)
    }
}

/// 播放实例 uid：随机 128 bit hex 分组，不依赖 uuid crate 进 store。
fn uuid_like() -> String {
    let value = iptv_core::generate_session_value();
    format!(
        "{}-{}-{}-{}-{}",
        &value[0..8],
        &value[8..12],
        &value[12..16],
        &value[16..20],
        &value[20..32]
    )
}

impl Store {
    /// `end_active_playback_leases` 的事务内版（M-A，v0.1.19）：
    /// 与凭据递增同事务——bump 与结束租约要么都生效要么都回滚，
    /// 不留「版本已递增但旧租约还能出分片」的半吊销状态。
    pub(crate) async fn end_active_playback_leases_tx(
        &self,
        conn: &mut AnyConn,
        user_id: i64,
    ) -> anyhow::Result<u64> {
        let now = epoch(Utc::now());
        let leases = sqlx::query(&ph(
            "UPDATE playback_lease SET status = 'expired', ended_at = ?, updated_at = ? WHERE user_id = ? AND status = 'active'",
            self.dialect,
        ))
        .bind(now)
        .bind(now)
        .bind(user_id)
        .execute(&mut *conn)
        .await?
        .rows_affected();
        sqlx::query(&ph(
            "UPDATE playback_session SET status = 'expired', ended_at = ? WHERE user_id = ? AND status = 'active'",
            self.dialect,
        ))
        .bind(now)
        .bind(user_id)
        .execute(&mut *conn)
        .await?;
        Ok(leases)
    }
}
