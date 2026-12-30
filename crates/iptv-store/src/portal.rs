//! 门户会话（`portal_session`，v0.1.14 只绑定 user_id）。
//! 会话 Cookie 值只存 SHA-256；device_id 只是展示标签，不做设备绑定或限制。
// 作者: Passwd Word

use super::*;

pub(crate) fn row_to_portal_session(row: &AnyRow) -> anyhow::Result<PortalSession> {
    Ok(PortalSession {
        id: r_i64(row, "id")?,
        user_id: r_opt_i64(row, "user_id")?.unwrap_or(0),
        device_id: r_string(row, "device_id")?,
        ip_address: r_opt_string(row, "ip_address")?,
        user_agent: r_opt_string(row, "user_agent")?,
        created_at: r_ts(row, "created_at")?,
        last_seen_at: r_ts(row, "last_seen_at")?,
        expires_at: r_ts(row, "expires_at")?,
        revoked_at: r_opt_ts(row, "revoked_at")?,
    })
}

const PORTAL_COLS: &str = "id, user_id, device_id, ip_address, user_agent, created_at, last_seen_at, expires_at, revoked_at";

impl Store {
    pub async fn create_portal_session(
        &self,
        user_id: i64,
        device_id: &str,
        session_hash: &[u8; 32],
        ip: Option<&str>,
        ua: Option<&str>,
        expires_at: DateTime<Utc>,
    ) -> anyhow::Result<PortalSession> {
        // 中18：事务内锁用户行复核 status/expires——登录校验与
        // 建会话之间封号/删号/过期时不再建会话、不留孤儿行；
        // 与 logout_all 的锁序一致（先 app_user 行），并发
        // logout_all 要么在本会话之前（本函数复核失败拒绝），
        // 要么之后（把本会话一并吊销），不再有新会话存活窗口。
        // 复核失败返回 Err（消息含 "not active"），handler 应
        // 映射为 401 而非 500。
        let now = Utc::now();
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            let row = sqlx::query(&ph(
                &format!(
                    "SELECT status, expires_at FROM app_user WHERE id = ?{}",
                    for_update(self.dialect)
                ),
                self.dialect,
            ))
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
            let Some(row) = row else {
                anyhow::bail!("portal session user not active: user {user_id} not found");
            };
            if r_string(&row, "status")? != "active"
                || r_opt_i64(&row, "expires_at")?.is_some_and(|exp| exp <= epoch(now))
            {
                anyhow::bail!("portal session user not active: user {user_id}");
            }
            sqlx::query(&ph(
                "INSERT INTO portal_session (session_hash, user_id, device_id, ip_address, user_agent, created_at, last_seen_at, expires_at, revoked_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                self.dialect,
            ))
            .bind(session_hash.to_vec())
            .bind(user_id)
            .bind(device_id)
            .bind(ip)
            .bind(ua)
            .bind(epoch(now))
            .bind(epoch(now))
            .bind(epoch(expires_at))
            .bind(None::<i64>)
            .execute(&mut *tx)
            .await?;
            Ok::<(), anyhow::Error>(())
        }
        .await;
        match result {
            Ok(()) => tx.commit().await?,
            Err(e) => {
                let _ = tx.rollback().await;
                return Err(e);
            }
        }
        self.find_portal_session_by_hash(session_hash)
            .await?
            .ok_or_else(|| anyhow::anyhow!("新建门户会话后回查失败 user={user_id}"))
    }

    pub async fn find_portal_session_by_hash(
        &self,
        hash: &[u8; 32],
    ) -> anyhow::Result<Option<PortalSession>> {
        let row = sqlx::query(&ph(
            &format!("SELECT {PORTAL_COLS} FROM portal_session WHERE session_hash = ?"),
            self.dialect,
        ))
        .bind(hash.to_vec())
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| row_to_portal_session(&r)).transpose()
    }

    pub async fn revoke_portal_session(&self, id: i64) -> anyhow::Result<bool> {
        let now = Utc::now();
        let n = sqlx::query(&ph(
            "UPDATE portal_session SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
            self.dialect,
        ))
        .bind(epoch(now))
        .bind(id)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(n > 0)
    }

    /// 只吊销属于该用户的一条会话（设备页下线用，防越权）。
    pub async fn revoke_portal_session_for_user(
        &self,
        user_id: i64,
        id: i64,
    ) -> anyhow::Result<bool> {
        let n = sqlx::query(&ph(
            "UPDATE portal_session SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
            self.dialect,
        ))
        .bind(epoch(Utc::now()))
        .bind(id)
        .bind(user_id)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(n > 0)
    }

    pub async fn revoke_all_portal_sessions(
        &self,
        user_id: i64,
        except_id: Option<i64>,
    ) -> anyhow::Result<u64> {
        let now = Utc::now();
        let n = match except_id {
            Some(except) => {
                sqlx::query(
                    &ph("UPDATE portal_session SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL AND id <> ?", self.dialect),
                )
                .bind(epoch(now))
                .bind(user_id)
                .bind(except)
                .execute(&self.pool)
                .await?
                .rows_affected()
            }
            None => {
                sqlx::query(
                    &ph("UPDATE portal_session SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL", self.dialect),
                )
                .bind(epoch(now))
                .bind(user_id)
                .execute(&self.pool)
                .await?
                .rows_affected()
            }
        };
        Ok(n)
    }

    pub async fn list_portal_sessions(&self, user_id: i64) -> anyhow::Result<Vec<PortalSession>> {
        self.list_portal_sessions_page(user_id, 1000, 0).await
    }

    /// A35-L11：分页版——会话超 1000 时更旧的也可列出/
    /// 下线（旧版截断后不可管理）。limit 钳 1..=1000。
    pub async fn list_portal_sessions_page(
        &self,
        user_id: i64,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<Vec<PortalSession>> {
        let rows = sqlx::query(&ph(&format!(
            "SELECT {PORTAL_COLS} FROM portal_session WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ? ORDER BY last_seen_at DESC, id DESC LIMIT ? OFFSET ?"
        ), self.dialect))
        .bind(user_id)
        .bind(epoch(Utc::now()))
        .bind(limit.clamp(1, 1000))
        .bind(offset.max(0))
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            out.push(row_to_portal_session(r)?);
        }
        Ok(out)
    }

    pub async fn touch_portal_session(
        &self,
        id: i64,
        now: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> anyhow::Result<()> {
        sqlx::query(
            // 低24：已过期会话不被 touch 复活（expires_at 必须
            // 仍在未来才滑动续期）。
            &ph("UPDATE portal_session SET last_seen_at = ?, expires_at = ? WHERE id = ? AND revoked_at IS NULL AND expires_at > ?", self.dialect),
        )
        .bind(epoch(now))
        .bind(epoch(expires_at))
        .bind(id)
        .bind(epoch(now))
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

impl Store {
    /// `revoke_all_portal_sessions` 的事务内版（M-A，v0.1.19）：
    /// 与凭据递增/改密同事务执行，任一步失败整批回滚。
    pub(crate) async fn revoke_all_portal_sessions_tx(
        &self,
        conn: &mut AnyConn,
        user_id: i64,
        except_id: Option<i64>,
    ) -> anyhow::Result<u64> {
        let now = epoch(Utc::now());
        let n = match except_id {
            Some(except) => sqlx::query(&ph(
                "UPDATE portal_session SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL AND id <> ?",
                self.dialect,
            ))
            .bind(now)
            .bind(user_id)
            .bind(except)
            .execute(&mut *conn)
            .await?
            .rows_affected(),
            None => sqlx::query(&ph(
                "UPDATE portal_session SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
                self.dialect,
            ))
            .bind(now)
            .bind(user_id)
            .execute(&mut *conn)
            .await?
            .rows_affected(),
        };
        Ok(n)
    }
}
