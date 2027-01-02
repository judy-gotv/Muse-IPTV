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

/// A-M3（v0.1.31 审计）：单用户新鲜活跃播放实例上限，与每
/// 用户代理并发对齐。上限判定在 acquire 事务内（锁用户行
/// 后计数），清单/start 共用；同指纹新鲜续接不新增实例、
/// 不受上限影响，同频道换指纹算新实例照样计数。
pub const MAX_ACTIVE_PLAYBACK_INSTANCES: i64 = 32;

/// acquire 撞活跃上限的错误标记（API 层映射 429）。
pub const PLAYBACK_INSTANCE_LIMIT_MARKER: &str = "playback instance limit reached";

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
            // M-A/A-M3：先锁 app_user 行复核（锁序：
            // 用户行 → 租约行）。B42-L17：无期望版本
            // 时也校验——旧版 expected=None 时用户不
            // 存在/封号照常建孤儿租约。用户不存在、非
            // Active、已过期、订阅版本不符、期望凭据
            // 版本不符都返回 None 不建租约。
            {
                let has_version_col = self
                    .has_play_credential_column(conn.conn_mut())
                    .await?;
                let version_expr = if has_version_col {
                    "COALESCE(play_credential_version, 1)"
                } else {
                    "1"
                };
                let row = sqlx::query(&ph(
                    &format!(
                        "SELECT status, expires_at, {version_expr} AS play_credential_version, COALESCE(subscription_token_version, 1) AS subscription_token_version FROM app_user WHERE id = ?{}",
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
                    || expected_play_credential_version
                        .is_some_and(|expected| {
                            r_i64(&row, "play_credential_version")
                                .map(|v| v != expected)
                                .unwrap_or(true)
                        })
                    // 订阅版本只在 checked 路径复核（无期望
                    // 版本的旧签名语义保留，B42-L17 只补
                    // 不存在/封号/过期）。
                    || (expected_play_credential_version.is_some()
                        && r_i64(&row, "subscription_token_version")?
                            != subscription_token_version)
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
                    // A32-L7：续接也查上限——存量超额（上限
                    // 调低/历史超发）实例续接被拒直至回落到
                    // 上限内，不再无限续命超额。
                    self.ensure_instance_slot_tx(&mut conn, user_id, &key, now)
                        .await?;
                    // 清单续接节流：30 秒内重复续接直接返回现有租约，
                    // 不写库（播放器每几秒刷一次清单时不再每刷一写）。
                    // A35-L8：版本已变（改 Token 后新订阅清单在
                    // 30 秒内进来）不得节流返回旧版本租约——
                    // 清单会签旧版本分片、逐个 401；落到下方
                    // UPDATE 把租约版本刷到新版本再返回。
                    if epoch(now) - epoch(lease.last_activity_at) < 30
                        && lease.subscription_token_version == subscription_token_version
                    {
                        return Ok(Some(lease));
                    }
                    // B42-L15：活动时刻不回退（注入过去
                    // now 不把 last_activity 写回去）。
                    let activity_e = epoch(now).max(epoch(lease.last_activity_at));
                    sqlx::query(&ph(
                        "UPDATE playback_lease SET last_activity_at = ?, subscription_token_version = ?, quality = ?, device_id = ?, ip_address = ?, user_agent = ?, updated_at = ? WHERE lease_key = ?",
                        self.dialect,
                    ))
                    .bind(activity_e)
                    .bind(subscription_token_version)
                    .bind(quality)
                    .bind(device_id)
                    .bind(ip)
                    .bind(user_agent)
                    .bind(activity_e)
                    .bind(&key)
                    .execute(&mut *conn)
                    .await?;
                    sqlx::query(&ph(
                        "UPDATE playback_session SET last_heartbeat_at = ?, quality = ?, device_id = ?, ip_address = ?, user_agent = ? WHERE session_uid = ? AND status = 'active'",
                        self.dialect,
                    ))
                    .bind(activity_e)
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
                // A-M3：换新 instance 前查活跃上限（本 lease_key
                // 的旧实例已不新鲜、不计入；其余新鲜实例达上限
                // 即拒，不再同频道整体放行）。
                self.ensure_instance_slot_tx(&mut conn, user_id, &key, now)
                    .await?;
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

            // A-M3：首建新实例同样查活跃上限（清单路径此前
            // 无上限，轮换 UA 可批量刷租约）。
            self.ensure_instance_slot_tx(&mut conn, user_id, &key, now)
                .await?;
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

    /// A-M3：事务内活跃实例上限判定。调用方已锁 app_user 行
    /// （或 SQLite 写事务串行），计数与随后新建实例原子。
    /// 只数新鲜（120 秒窗口内）active 租约、排除本 lease_key。
    async fn ensure_instance_slot_tx(
        &self,
        conn: &mut WriteTx,
        user_id: i64,
        key: &str,
        now: DateTime<Utc>,
    ) -> anyhow::Result<()> {
        let cutoff = epoch(now) - PLAYBACK_IDLE_WINDOW_SECS;
        let n: i64 = sqlx::query_scalar(&ph(
            "SELECT COUNT(*) FROM playback_lease WHERE user_id = ? AND status = 'active' AND last_activity_at >= ? AND lease_key <> ?",
            self.dialect,
        ))
        .bind(user_id)
        .bind(cutoff)
        .bind(key)
        .fetch_one(&mut **conn)
        .await?;
        if n >= MAX_ACTIVE_PLAYBACK_INSTANCES {
            anyhow::bail!("{PLAYBACK_INSTANCE_LIMIT_MARKER}: {n} active instances");
        }
        Ok(())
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
    /// 中17（v0.1.26）：单条条件 UPDATE 原子判定（status=active
    /// 且活动在窗口内且距上次满 30 秒节流）——旧版先读后判，
    /// 读与写之间被吊销仍返回 true 放行分片；写入时刻取完成
    /// 时刻（max(请求时刻, 现在)），上游慢时不再写旧时间戳
    /// 让租约照样过期。UPDATE 未命中时一次回查区分「节流期内
    /// 仍活着」（true）与「不存在/已结束/已过期」（false）。
    pub async fn touch_playback_lease(
        &self,
        instance_uid: &str,
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        // B37-L14：续租时刻取 DB 时钟（完成时刻），不再
        // 用调用方进程时钟——多实例时钟偏差下租约活动
        // 时间统一时基；`now` 仅作请求开始参考不再决定
        // 写入值（DB 时钟查询失败时回退进程时钟不挡播放）。
        let _ = now;
        let now_e = self
            .db_now_epoch()
            .await
            .unwrap_or_else(|_| epoch(Utc::now()));
        let cutoff = now_e - PLAYBACK_IDLE_WINDOW_SECS;
        let throttle_before = now_e - 30;
        let n = sqlx::query(&ph(
            "UPDATE playback_lease SET last_activity_at = ?, updated_at = ? WHERE instance_uid = ? AND status = 'active' AND last_activity_at >= ? AND last_activity_at < ?",
            self.dialect,
        ))
        .bind(now_e)
        .bind(now_e)
        .bind(instance_uid)
        .bind(cutoff)
        .bind(throttle_before)
        .execute(&self.pool)
        .await?
        .rows_affected();
        if n > 0 {
            // 低7（v0.1.27）：会话心跳更新失败只记日志不否决
            // ——租约已续，已扣费分片不应被第二步失败拒绝；
            // 心跳下轮 touch/expire 自愈。
            if let Err(e) = sqlx::query(&ph(
                "UPDATE playback_session SET last_heartbeat_at = ? WHERE session_uid = ? AND status = 'active'",
                self.dialect,
            ))
            .bind(now_e)
            .bind(instance_uid)
            .execute(&self.pool)
            .await
            {
                tracing::warn!("touch playback_session heartbeat {instance_uid} failed: {e}");
            }
            return Ok(true);
        }
        // 未命中：节流期内（last_activity 在 30 秒内）仍活着，
        // 其余（不存在/非 active/超窗口）为 false。MySQL 同值
        // 更新 rows_affected=0 的误判也由此回查兜住（中25）。
        let row = sqlx::query(&ph(
            "SELECT status, last_activity_at FROM playback_lease WHERE instance_uid = ?",
            self.dialect,
        ))
        .bind(instance_uid)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(false);
        };
        Ok(r_string(&row, "status")? == "active" && r_i64(&row, "last_activity_at")? >= cutoff)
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
            total: clamp_u64(total),
            page: q.page.max(1),
            page_size: q.page_size.clamp(1, 100),
        })
    }

    /// heartbeat 只更新会话心跳时间，不做并发限制；超过
    /// 120 秒无清单/分片活动的实例不再被 heartbeat 续命，
    /// 调用方应重新 start。
    /// A35-L9：旧版 heartbeat 直接 touch 租约活动时间——
    /// 已扣费实例靠心跳无限续命、暂停任意久回来仍免费
    /// 续播，绕 120 秒空闲计费语义。现在租约活动只由
    /// 清单/分片 touch 刷新，心跳只证明页面还开着。
    pub async fn heartbeat_session(
        &self,
        user_id: i64,
        session_uid: &str,
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        let Some(lease) = self.get_playback_lease(session_uid).await? else {
            return Ok(false);
        };
        if lease.user_id != user_id || lease.status != "active" {
            return Ok(false);
        }
        if epoch(now) - epoch(lease.last_activity_at) > PLAYBACK_IDLE_WINDOW_SECS {
            return Ok(false);
        }
        // B42-L15：心跳写入时刻钳在租约活动窗内且不
        // 回退到活动时刻之前——注入未来 now 不再把
        // last_heartbeat 写到未来延迟过期判定，过去
        // now 不把心跳写回退。
        let heartbeat_e = epoch(now).clamp(
            epoch(lease.last_activity_at),
            epoch(lease.last_activity_at) + PLAYBACK_IDLE_WINDOW_SECS,
        );
        let n = sqlx::query(&ph(
            "UPDATE playback_session SET last_heartbeat_at = ? WHERE session_uid = ? AND user_id = ? AND status = 'active'",
            self.dialect,
        ))
        .bind(heartbeat_e)
        .bind(session_uid)
        .bind(user_id)
        .execute(&self.pool)
        .await?
        .rows_affected();
        // MySQL 同值更新计 0：会话行存在且 active 即算活着
        // （租约判定已在上面通过），回查兜底。
        if n > 0 {
            return Ok(true);
        }
        let exists: i64 = sqlx::query_scalar(&ph(
            "SELECT COUNT(*) FROM playback_session WHERE session_uid = ? AND user_id = ? AND status = 'active'",
            self.dialect,
        ))
        .bind(session_uid)
        .bind(user_id)
        .fetch_one(&self.pool)
        .await?;
        Ok(exists > 0)
    }

    /// A35-L11：按主键直查活跃播放会话（管理员踢会话用，
    /// 不再逐页扫前 2000 条）。
    pub async fn get_active_playback_session_by_id(
        &self,
        id: i64,
    ) -> anyhow::Result<Option<PlaybackSession>> {
        let row = sqlx::query(&ph(
            &format!(
                "SELECT {PLAYBACK_COLS} FROM playback_session WHERE id = ? AND status = 'active'"
            ),
            self.dialect,
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| row_to_playback(&r)).transpose()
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
        // B42-L16：legacy 会话 user_id NULL/0 时同事务
        // 结束对应租约——旧版只结束会话，租约仍 active
        // 继续出分片。
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            sqlx::query(&ph(
                "UPDATE playback_lease SET status = 'ended', ended_at = ?, updated_at = ? WHERE instance_uid = ? AND status = 'active'",
                self.dialect,
            ))
            .bind(epoch(now))
            .bind(epoch(now))
            .bind(session_uid)
            .execute(&mut *tx)
            .await?;
            let n = sqlx::query(&ph(
                "UPDATE playback_session SET status = 'ended', ended_at = ? WHERE session_uid = ? AND status = 'active'",
                self.dialect,
            ))
            .bind(epoch(now))
            .bind(session_uid)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            Ok::<bool, anyhow::Error>(n > 0)
        }
        .await;
        match result {
            Ok(v) => {
                tx.commit().await?;
                Ok(v)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    /// A37-L7：余额不足时同频道已扣费实例能否续播——
    /// 以租约 `last_activity_at`（清单/分片活动）判定，
    /// 不看会话 `last_heartbeat_at`：心跳只证明页面开着、
    /// 不续租约（A35-L9），暂停页心跳新鲜但租约已过期时
    /// 旧口径误判可续播（随后 acquire 换新未扣实例再被
    /// 余额拒，白建租约）；反之分片在播但会话心跳写入
    /// 节流/失败滞后时旧口径误拒已扣费续播。
    pub async fn has_resumable_charged_lease(
        &self,
        user_id: i64,
        channel_id: i64,
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        let cutoff = epoch(now) - PLAYBACK_IDLE_WINDOW_SECS;
        let n: i64 = sqlx::query_scalar(&ph(
            "SELECT COUNT(*) FROM playback_lease WHERE user_id = ? AND channel_id = ? AND status = 'active' AND charged_at IS NOT NULL AND last_activity_at >= ?",
            self.dialect,
        ))
        .bind(user_id)
        .bind(channel_id)
        .bind(cutoff)
        .fetch_one(&self.pool)
        .await?;
        Ok(n > 0)
    }

    pub async fn active_sessions_for_user(
        &self,
        user_id: i64,
    ) -> anyhow::Result<Vec<PlaybackSession>> {
        // B42-L20：(started_at, id) 游标分页全量。
        // B44-L7：分页走只读快照，started_at 并发
        // 改动不漏行/重复。
        let mut snapshot = self.begin_read_snapshot().await?;
        let result = self
            .active_sessions_for_user_snapshot(user_id, &mut snapshot)
            .await;
        self.end_read_snapshot(snapshot).await;
        result
    }

    async fn active_sessions_for_user_snapshot(
        &self,
        user_id: i64,
        snapshot: &mut ConnGuard,
    ) -> anyhow::Result<Vec<PlaybackSession>> {
        let mut out = Vec::new();
        let mut after: Option<(i64, i64)> = None;
        loop {
            let rows = match after {
                None => {
                    sqlx::query(&ph(
                        &format!(
                            "SELECT {PLAYBACK_COLS} FROM playback_session WHERE user_id = ? AND status = 'active' ORDER BY started_at ASC, id ASC LIMIT 1000"
                        ),
                        self.dialect,
                    ))
                    .bind(user_id)
                    .fetch_all(&mut ***snapshot)
                    .await?
                }
                Some((started, id)) => {
                    sqlx::query(&ph(
                        &format!(
                            "SELECT {PLAYBACK_COLS} FROM playback_session WHERE user_id = ? AND status = 'active' AND (started_at > ? OR (started_at = ? AND id > ?)) ORDER BY started_at ASC, id ASC LIMIT 1000"
                        ),
                        self.dialect,
                    ))
                    .bind(user_id)
                    .bind(started)
                    .bind(started)
                    .bind(id)
                    .fetch_all(&mut ***snapshot)
                    .await?
                }
            };
            if rows.is_empty() {
                break;
            }
            for r in &rows {
                let session = row_to_playback(r)?;
                after = Some((epoch(session.started_at), session.id));
                out.push(session);
            }
            if rows.len() < 1000 {
                break;
            }
        }
        Ok(out)
    }

    /// Worker：超过空闲窗口的 active 实例标 expired。
    /// B-M5（v0.1.31 审计）：按 id 分批 1000 短事务（旧版两条
    /// 无界 UPDATE 同事务：全表扫+批量行锁，积压大时 PG 撞
    /// statement_timeout 反复失败、与 charge 锁序交叉死锁无
    /// 重试）。每批先选 id 再按 id 更新租约+会话，死锁整批
    /// 有界重试；批间放锁。返回标 expired 的租约数。
    pub async fn expire_stale_sessions(&self, cutoff: DateTime<Utc>) -> anyhow::Result<u64> {
        // B37-L14：ended_at 取 DB 时钟，与租约活动时间
        // 同时基（cutoff 仍由调用方按窗口算）。
        let now = from_epoch(
            self.db_now_epoch()
                .await
                .unwrap_or_else(|_| epoch(Utc::now())),
        );
        let mut total: u64 = 0;
        loop {
            // 选一批过期租约 id（走 idx_playback_lease_activity）。
            let ids: Vec<i64> = sqlx::query_scalar(&ph(
                "SELECT id FROM playback_lease WHERE status = 'active' AND last_activity_at < ? ORDER BY id ASC LIMIT 1000",
                self.dialect,
            ))
            .bind(epoch(cutoff))
            .fetch_all(&self.pool)
            .await?;
            if ids.is_empty() {
                // 租约已清完后，再分批清无租约对应的过期会话
                // （历史残留/租约已结束但会话仍 active）。
                self.expire_stale_session_rows(cutoff, now).await?;
                break;
            }
            let mut attempt = 0;
            let batch = loop {
                match self.expire_lease_batch(&ids, cutoff, now).await {
                    Ok(n) => break n,
                    Err(e) if is_deadlock_error(&e) && attempt < 3 => {
                        attempt += 1;
                        tokio::time::sleep(std::time::Duration::from_millis(50 * attempt as u64))
                            .await;
                    }
                    Err(e) => return Err(e),
                }
            };
            total += batch;
            if ids.len() < 1000 {
                self.expire_stale_session_rows(cutoff, now).await?;
                break;
            }
        }
        Ok(total)
    }

    async fn expire_lease_batch(
        &self,
        ids: &[i64],
        cutoff: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> anyhow::Result<u64> {
        let marks = vec!["?"; ids.len()].join(",");
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            // 先按 instance_uid 对齐会话：选出本批 uid 再更新
            // 两表，同事务不留一半 expired。
            // B32-M4：选 uid 时 FOR UPDATE 锁租约行——
            // 续活事务（先锁租约行更新活动时间）与本批
            // 串行，不再选出后被续活仍误过期会话。
            let raw = format!(
                "SELECT instance_uid FROM playback_lease WHERE id IN ({marks}) AND status = 'active' AND last_activity_at < ?{}",
                for_update(self.dialect)
            );
            let uid_sql = ph(&raw, self.dialect);
            let mut q = sqlx::query_scalar::<_, String>(&uid_sql);
            for id in ids {
                q = q.bind(id);
            }
            let uids: Vec<String> = q.bind(epoch(cutoff)).fetch_all(&mut *tx).await?;
            if uids.is_empty() {
                return Ok::<u64, anyhow::Error>(0);
            }
            let raw = format!("UPDATE playback_lease SET status = 'expired', ended_at = ?, updated_at = ? WHERE id IN ({marks}) AND status = 'active' AND last_activity_at < ?");
            let lease_sql = ph(&raw, self.dialect);
            let mut q = sqlx::query(&lease_sql).bind(epoch(cutoff)).bind(epoch(now));
            for id in ids {
                q = q.bind(id);
            }
            let leases = q
                .bind(epoch(cutoff))
                .execute(&mut *tx)
                .await?
                .rows_affected();
            let uid_marks = vec!["?"; uids.len()].join(",");
            // B35-L3：会话随租约同判过期，不再带 heartbeat
            // 复核——租约行已 FOR UPDATE 锁定且活动时间仍
            // 过期（分片 touch 与本批串行，续活者已被上面
            // 的 last_activity 复核排除）；心跳不再续租约
            // （A35-L9），只刷心跳的会话留 active 是分叉
            // 僵尸（看板可见、start 误判可续播）。
            let raw = format!("UPDATE playback_session SET status = 'expired', ended_at = ? WHERE session_uid IN ({uid_marks}) AND status = 'active'");
            let sess_sql = ph(&raw, self.dialect);
            let mut q = sqlx::query(&sess_sql).bind(epoch(cutoff));
            for uid in &uids {
                q = q.bind(uid);
            }
            q.execute(&mut *tx).await?;
            Ok(leases)
        }
        .await;
        match result {
            Ok(v) => {
                tx.commit().await?;
                Ok(v)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    /// 无对应活跃租约的过期会话行分批清理（B-M5 尾段）。
    async fn expire_stale_session_rows(
        &self,
        cutoff: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> anyhow::Result<u64> {
        let _ = now;
        let mut total: u64 = 0;
        // B35-L3：尾段不清仍有新鲜活跃租约的会话——touch
        // 的会话心跳更新失败（只记日志）时心跳陈旧但分片
        // 还在播，旧版把会话误过期、租约却还活着（分叉）。
        const NO_FRESH_LEASE: &str = "NOT EXISTS (SELECT 1 FROM playback_lease WHERE playback_lease.instance_uid = playback_session.session_uid AND playback_lease.status = 'active' AND playback_lease.last_activity_at >= ?)";
        loop {
            let ids: Vec<i64> = sqlx::query_scalar(&ph(
                &format!(
                    "SELECT id FROM playback_session WHERE status = 'active' AND last_heartbeat_at < ? AND {NO_FRESH_LEASE} ORDER BY id ASC LIMIT 1000"
                ),
                self.dialect,
            ))
            .bind(epoch(cutoff))
            .bind(epoch(cutoff))
            .fetch_all(&self.pool)
            .await?;
            if ids.is_empty() {
                break;
            }
            let marks = vec!["?"; ids.len()].join(",");
            let mut attempt = 0;
            loop {
                let raw = format!("UPDATE playback_session SET status = 'expired', ended_at = ? WHERE id IN ({marks}) AND status = 'active' AND last_heartbeat_at < ? AND {NO_FRESH_LEASE}");
                let sql = ph(&raw, self.dialect);
                let mut q = sqlx::query(&sql).bind(epoch(cutoff));
                for id in &ids {
                    q = q.bind(id);
                }
                match q
                    .bind(epoch(cutoff))
                    .bind(epoch(cutoff))
                    .execute(&self.pool)
                    .await
                {
                    Ok(r) => {
                        total += r.rows_affected();
                        break;
                    }
                    Err(e) => {
                        let e = anyhow::Error::from(e);
                        if is_deadlock_error(&e) && attempt < 3 {
                            attempt += 1;
                            tokio::time::sleep(std::time::Duration::from_millis(
                                50 * attempt as u64,
                            ))
                            .await;
                        } else {
                            return Err(e);
                        }
                    }
                }
            }
            if ids.len() < 1000 {
                break;
            }
        }
        Ok(total)
    }

    /// v0.1.17：改密 / 管理员重置 / logout-all 时同步结束该用户全部
    /// active 播放租约与播放会话（租约与会话 status 改 `expired`、
    /// `ended_at` = now）。返回结束的租约数。
    pub async fn end_active_playback_leases(&self, user_id: i64) -> anyhow::Result<u64> {
        let now = Utc::now();
        // 低7：租约+会话同事务。锁序用户行在前（与扣费一致，
        // 防与 charge 反序死锁）：先锁 app_user 再改租约。
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            sqlx::query(&ph(
                &format!(
                    "SELECT id FROM app_user WHERE id = ?{}",
                    for_update(self.dialect)
                ),
                self.dialect,
            ))
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
            let leases = sqlx::query(&ph(
                "UPDATE playback_lease SET status = 'expired', ended_at = ?, updated_at = ? WHERE user_id = ? AND status = 'active'",
                self.dialect,
            ))
            .bind(epoch(now))
            .bind(epoch(now))
            .bind(user_id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            sqlx::query(&ph(
                "UPDATE playback_session SET status = 'expired', ended_at = ? WHERE user_id = ? AND status = 'active'",
                self.dialect,
            ))
            .bind(epoch(now))
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
            Ok::<u64, anyhow::Error>(leases)
        }
        .await;
        match result {
            Ok(v) => {
                tx.commit().await?;
                Ok(v)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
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
            total: clamp_u64(total),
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
        // B42-L13：单轮清理时长预算 120 秒——积压百万
        // 行时不再单轮长占，预算耗尽返回已清计数，
        // 下一轮续清。
        // B44-L8：120 秒预算按表分子预算（累积
        // 截止点）——旧版前表积压每轮吃满预算，
        // 后表长期不清可无限期饿死；前表提前清完
        // 时剩余预算顺延给后表（截止点只增不减）。
        // B45-M1：子预算非工作守恒——只有靠前表
        // 积压时每轮只删约 17 秒、后表无积压的
        // 剩余预算不回流，每日一轮下积压永不追平。
        // 改两趟制：第一趟按子预算保证每表份额，
        // 第二趟把剩余总预算按原顺序再分给第一趟
        // 未排空（drained=false）的表，总时长仍
        // 不超过 120 秒（单批 DELETE 本身不可中断，
        // 与旧版同口径）。
        let budget_start = std::time::Instant::now();
        let table_deadline =
            |idx: u32| budget_start + std::time::Duration::from_secs(120 * u64::from(idx + 1) / 7);
        let total_deadline = budget_start + std::time::Duration::from_secs(120);
        // 中16：前四表同样分批删（id IN (SELECT id ... LIMIT
        // 1000) 循环）——旧版无界单条 DELETE 长持写锁；keep
        // 保留集不再拼 NOT IN 全量绑定（见 delete_old_sync_logs）。
        // 每项 (已删, 是否排空)；第二趟只续未排空项。
        let mut point_charges = self
            .delete_batched_where(
                "point_charge",
                "created_at < ?",
                &[cutoff],
                table_deadline(0),
            )
            .await?;
        let mut playback_leases = self
            .delete_batched_where(
                "playback_lease",
                "status <> 'active' AND last_activity_at < ?",
                &[cutoff],
                table_deadline(1),
            )
            .await?;
        let mut playback_sessions = self
            .delete_batched_where(
                "playback_session",
                // 中4（v0.1.27）：COALESCE 条件无索引可用，改
                // 双分支走 (status, ended_at)/(status, started_at)。
                "status <> 'active' AND (ended_at < ? OR (ended_at IS NULL AND started_at < ?))",
                &[cutoff, cutoff],
                table_deadline(2),
            )
            .await?;
        let mut portal_sessions = self
            .delete_batched_where(
                "portal_session",
                "expires_at < ? OR (revoked_at IS NOT NULL AND revoked_at < ?)",
                &[cutoff, cutoff],
                table_deadline(3),
            )
            .await?;
        // 低21：EPG 节目过期清理（此前只增不删）——stop_at 过
        // 保留期（30 天，远超节目单窗口）分批删。
        let mut epg_programs = self
            .delete_batched_where("epg_program", "stop_at < ?", &[cutoff], table_deadline(4))
            .await?;
        let mut playback_events = self
            .delete_old_playback_events(log_cutoff, table_deadline(5))
            .await?;
        let mut sync_logs = self
            .delete_old_sync_logs(log_cutoff, table_deadline(6))
            .await?;
        // B45-M1 第二趟：剩余总预算回流未排空表（原顺序）。
        // 后表已在第一趟拿到份额，此处靠前表吃满剩余
        // 不再饿死后表；全部排空或预算已耗尽时整段跳过。
        if std::time::Instant::now() < total_deadline {
            if !point_charges.1 {
                let (n, drained) = self
                    .delete_batched_where(
                        "point_charge",
                        "created_at < ?",
                        &[cutoff],
                        total_deadline,
                    )
                    .await?;
                point_charges = (point_charges.0 + n, drained);
            }
            if !playback_leases.1 && std::time::Instant::now() < total_deadline {
                let (n, drained) = self
                    .delete_batched_where(
                        "playback_lease",
                        "status <> 'active' AND last_activity_at < ?",
                        &[cutoff],
                        total_deadline,
                    )
                    .await?;
                playback_leases = (playback_leases.0 + n, drained);
            }
            if !playback_sessions.1 && std::time::Instant::now() < total_deadline {
                let (n, drained) = self
                    .delete_batched_where(
                        "playback_session",
                        "status <> 'active' AND (ended_at < ? OR (ended_at IS NULL AND started_at < ?))",
                        &[cutoff, cutoff],
                        total_deadline,
                    )
                    .await?;
                playback_sessions = (playback_sessions.0 + n, drained);
            }
            if !portal_sessions.1 && std::time::Instant::now() < total_deadline {
                let (n, drained) = self
                    .delete_batched_where(
                        "portal_session",
                        "expires_at < ? OR (revoked_at IS NOT NULL AND revoked_at < ?)",
                        &[cutoff, cutoff],
                        total_deadline,
                    )
                    .await?;
                portal_sessions = (portal_sessions.0 + n, drained);
            }
            if !epg_programs.1 && std::time::Instant::now() < total_deadline {
                let (n, drained) = self
                    .delete_batched_where("epg_program", "stop_at < ?", &[cutoff], total_deadline)
                    .await?;
                epg_programs = (epg_programs.0 + n, drained);
            }
            if !playback_events.1 && std::time::Instant::now() < total_deadline {
                let (n, drained) = self
                    .delete_old_playback_events(log_cutoff, total_deadline)
                    .await?;
                playback_events = (playback_events.0 + n, drained);
            }
            if !sync_logs.1 && std::time::Instant::now() < total_deadline {
                let (n, drained) = self
                    .delete_old_sync_logs(log_cutoff, total_deadline)
                    .await?;
                sync_logs = (sync_logs.0 + n, drained);
            }
        }
        Ok(CleanupOutcome {
            point_charges: point_charges.0,
            playback_leases: playback_leases.0,
            playback_sessions: playback_sessions.0,
            portal_sessions: portal_sessions.0,
            playback_events: playback_events.0,
            sync_logs: sync_logs.0,
            epg_programs: epg_programs.0,
        })
    }

    /// 中16：分批删通用实现——每轮 `DELETE ... WHERE id IN
    /// (SELECT id FROM t WHERE <cond> LIMIT 1000)`（MySQL 不许
    /// DELETE 的子查询直接引用目标表，用派生表包一层三方言
    /// 通用），删满一批继续、不足一批停。`table`/`cond` 是
    /// 内部常量，绑定值全是 i64 时间戳。
    async fn delete_batched_where(
        &self,
        table: &str,
        cond: &str,
        binds: &[i64],
        deadline: std::time::Instant,
    ) -> anyhow::Result<(u64, bool)> {
        // B45-M1：返回 (已删, 是否排空)——末批不足
        // 1000 才算排空；预算耗尽停手时可能仍有
        // 积压，第二趟据此回流剩余总预算。
        let mut total: u64 = 0;
        loop {
            if std::time::Instant::now() >= deadline {
                tracing::warn!("cleanup budget exceeded deleting {table}, {total} rows so far");
                return Ok((total, false));
            }
            let sql = format!(
                "DELETE FROM {table} WHERE id IN (SELECT id FROM (SELECT id FROM {table} WHERE {cond} LIMIT 1000) AS batch_ids)"
            );
            // B42-L13：单批死锁有界重试（整句回滚未落，
            // 重试不重复删）。
            let n = self.execute_delete_batched(&sql, binds).await?;
            total += n;
            if n < 1000 {
                return Ok((total, true));
            }
        }
    }

    async fn execute_delete_batched(&self, sql: &str, binds: &[i64]) -> anyhow::Result<u64> {
        let sql = ph(sql, self.dialect);
        let mut attempt = 0;
        loop {
            let mut q = sqlx::query(&sql);
            for b in binds {
                q = q.bind(*b);
            }
            match q.execute(&self.pool).await {
                Ok(r) => return Ok(r.rows_affected()),
                Err(e) => {
                    let e = anyhow::Error::from(e);
                    if is_deadlock_error(&e) && attempt < 3 {
                        attempt += 1;
                        tokio::time::sleep(std::time::Duration::from_millis(50 * attempt as u64))
                            .await;
                        continue;
                    }
                    return Err(e);
                }
            }
        }
    }

    /// M1：`playback_event` 按 `created_at < cutoff` 分批删（按 id
    /// 每 1000 一窗，每窗一 DELETE，避免长写锁）。
    async fn delete_old_playback_events(
        &self,
        cutoff: DateTime<Utc>,
        deadline: std::time::Instant,
    ) -> anyhow::Result<(u64, bool)> {
        self.delete_old_rows_batched(
            "playback_event",
            "created_at",
            epoch(cutoff),
            None,
            deadline,
        )
        .await
    }

    /// M1：`sync_log` 按 `started_at < cutoff` 分批删，但每个源保留
    /// 最近 5 行（started_at DESC, id DESC）供排障。
    /// 中16：逐源删（每源 keep 只有 5 个绑定）——旧版把全部
    /// 源的保留集拼进一条 NOT IN，源多时超绑定上限整轮失败；
    /// 源已删的孤儿日志按无保留集分批删。
    async fn delete_old_sync_logs(
        &self,
        cutoff: DateTime<Utc>,
        deadline: std::time::Instant,
    ) -> anyhow::Result<(u64, bool)> {
        let cutoff_e = epoch(cutoff);
        let source_ids: Vec<i64> =
            sqlx::query_scalar("SELECT DISTINCT source_id FROM sync_log ORDER BY source_id ASC")
                .fetch_all(&self.pool)
                .await?;
        let mut total: u64 = 0;
        for source_id in source_ids {
            if std::time::Instant::now() >= deadline {
                tracing::warn!("cleanup budget exceeded deleting sync_log, {total} rows so far");
                return Ok((total, false));
            }
            let keep: Vec<i64> = sqlx::query_scalar(&ph(
                "SELECT id FROM sync_log WHERE source_id = ? ORDER BY started_at DESC, id DESC LIMIT ?",
                self.dialect,
            ))
            .bind(source_id)
            .bind(5i64)
            .fetch_all(&self.pool)
            .await?;
            // 逐源条件删：started_at < cutoff 且不在本源保留集。
            loop {
                let mut cond = String::from("source_id = ? AND started_at < ?");
                let mut binds: Vec<i64> = vec![source_id, cutoff_e];
                if !keep.is_empty() {
                    cond.push_str(" AND id NOT IN (");
                    for (i, id) in keep.iter().enumerate() {
                        if i > 0 {
                            cond.push_str(", ");
                        }
                        cond.push('?');
                        binds.push(*id);
                    }
                    cond.push(')');
                }
                if std::time::Instant::now() >= deadline {
                    tracing::warn!(
                        "cleanup budget exceeded deleting sync_log, {total} rows so far"
                    );
                    return Ok((total, false));
                }
                let sql = format!(
                    "DELETE FROM sync_log WHERE id IN (SELECT id FROM (SELECT id FROM sync_log WHERE {cond} LIMIT 1000) AS batch_ids)"
                );
                let n = self.execute_delete_batched(&sql, &binds).await?;
                total += n;
                if n < 1000 {
                    break;
                }
            }
        }
        Ok((total, true))
    }

    /// 分批删（中16）：`{time_col} < cutoff` 的行按
    /// `id IN (SELECT ... LIMIT 1000)` 循环删；`keep` 保留集
    /// 改走 `NOT EXISTS` 派生表判定——旧版把 keep 全量拼进
    /// NOT IN 绑定（源多时超绑定上限、清理整轮失败），且按
    /// id 窗口扫描稀疏 id 时数万轮空删。keep 分块 500 一组
    /// 以 OR 连接 NOT EXISTS 子句，绑定数有界；keep 超过
    /// 5000（1000+ 源）时退化为逐源保留语义由调用方保证
    /// （见 delete_old_sync_logs 的分源删除）。
    /// `table` / `time_col` 是内部常量，非用户输入。
    async fn delete_old_rows_batched(
        &self,
        table: &str,
        time_col: &str,
        cutoff: i64,
        keep: Option<&[i64]>,
        deadline: std::time::Instant,
    ) -> anyhow::Result<(u64, bool)> {
        let keep = keep.filter(|k| !k.is_empty());
        if let Some(keep) = keep {
            if keep.len() > 5000 {
                // 保留集过大：先把保留行的时间戳刷新到 cutoff
                // 之后不可行（改语义）；改走逐块 NOT IN 分批删
                // 并在每块后复查——此处直接按 500 一组拼
                // NOT EXISTS，绑定上限内分多轮执行条件子集：
                // 每轮只排除一组会误删其他组保留行，故不可行。
                // 实际源数远低于此（每源保留 5 行，5000=1000 源），
                // 超限时报错让清理轮次可见失败而非误删。
                anyhow::bail!("delete_old_rows_batched keep set too large: {}", keep.len());
            }
        }
        let mut total: u64 = 0;
        loop {
            if std::time::Instant::now() >= deadline {
                tracing::warn!("cleanup budget exceeded deleting {table}, {total} rows so far");
                return Ok((total, false));
            }
            let mut cond = format!("{time_col} < ?");
            let mut binds: Vec<i64> = vec![cutoff];
            if let Some(keep) = keep {
                for chunk in keep.chunks(500) {
                    cond.push_str(" AND id NOT IN (");
                    for (i, id) in chunk.iter().enumerate() {
                        if i > 0 {
                            cond.push_str(", ");
                        }
                        cond.push('?');
                        binds.push(*id);
                    }
                    cond.push(')');
                }
            }
            let sql = format!(
                "DELETE FROM {table} WHERE id IN (SELECT id FROM (SELECT id FROM {table} WHERE {cond} LIMIT 1000) AS batch_ids)"
            );
            let n = self.execute_delete_batched(&sql, &binds).await?;
            total += n;
            if n < 1000 {
                return Ok((total, true));
            }
        }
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
