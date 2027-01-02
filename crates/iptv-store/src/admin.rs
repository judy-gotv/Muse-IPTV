//! 管理员、审计与仪表盘统计（开发文档 §3.2 / §5.1 / §5.3 / §13）。
// 作者: Passwd Word

use super::*;

pub(crate) fn row_to_admin(row: &AnyRow) -> anyhow::Result<AdminUser> {
    Ok(AdminUser {
        id: r_i64(row, "id")?,
        username: r_string(row, "username")?,
        role: match r_string(row, "role")?.as_str() {
            "super_admin" => AdminRole::SuperAdmin,
            "operator" => AdminRole::Operator,
            "support" => AdminRole::Support,
            _ => AdminRole::Readonly,
        },
        totp_enabled: r_bool(row, "totp_enabled")?,
        totp_required: r_bool(row, "totp_required")?,
        totp_provisioned: r_bool(row, "totp_provisioned")?,
        created_at: r_ts(row, "created_at")?,
    })
}

pub(crate) fn admin_role_str(role: &AdminRole) -> &'static str {
    match role {
        AdminRole::SuperAdmin => "super_admin",
        AdminRole::Operator => "operator",
        AdminRole::Support => "support",
        AdminRole::Readonly => "readonly",
    }
}

pub(crate) fn row_to_audit(row: &AnyRow) -> anyhow::Result<AuditLog> {
    Ok(AuditLog {
        id: r_i64(row, "id")?,
        actor: r_string(row, "actor")?,
        actor_role: r_opt_string(row, "actor_role")?,
        action: r_string(row, "action")?,
        object_type: r_string(row, "object_type")?,
        object_id: r_string(row, "object_id")?,
        before_json: r_opt_json(row, "before_json"),
        after_json: r_opt_json(row, "after_json"),
        ip_address: r_opt_string(row, "ip_address")?,
        created_at: r_ts(row, "created_at")?,
    })
}

/// 注意：`totp_provisioned` 是计算列（`CASE WHEN ... THEN 0 ELSE 1 END`，
/// 三方言都返回整数；不用 `IS NOT NULL` 直接当列，PG 会返回 boolean 类型，
/// `r_bool` 按 i64 读会失败）。
const ADMIN_COLS: &str = "id, username, role, totp_enabled, totp_required, CASE WHEN totp_secret IS NULL THEN 0 ELSE 1 END AS totp_provisioned, created_at";
const AUDIT_COLS: &str = "id, actor, actor_role, action, object_type, object_id, before_json, after_json, ip_address, created_at";

impl Store {
    pub async fn create_admin(
        &self,
        username: &str,
        password_hash: &str,
        role: AdminRole,
        totp_required: bool,
    ) -> anyhow::Result<AdminUser> {
        let now = Utc::now();
        // B45-L5：插入 + 回读同事务随提交返回——旧版
        // 插入后另查，并发删除时 fetch_one 报错 500
        // 诱发重试撞唯一冲突。
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            let id: i64 = match self.dialect {
                Dialect::Postgres => {
                    sqlx::query_scalar(&ph(
                        "INSERT INTO admin_user (username, password_hash, role, totp_secret, totp_enabled, totp_required, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
                        self.dialect,
                    ))
                    .bind(username)
                    .bind(password_hash)
                    .bind(admin_role_str(&role))
                    .bind(None::<String>)
                    .bind(0i64)
                    .bind(i64::from(totp_required))
                    .bind(epoch(now))
                    .bind(epoch(now))
                    .fetch_one(&mut *tx)
                    .await?
                }
                _ => {
                    sqlx::query(
                        "INSERT INTO admin_user (username, password_hash, role, totp_secret, totp_enabled, totp_required, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    )
                    .bind(username)
                    .bind(password_hash)
                    .bind(admin_role_str(&role))
                    .bind(None::<String>)
                    .bind(0i64)
                    .bind(i64::from(totp_required))
                    .bind(epoch(now))
                    .bind(epoch(now))
                    .execute(&mut *tx)
                    .await?;
                    let last_sql = if self.dialect == Dialect::MySql {
                        "SELECT LAST_INSERT_ID()"
                    } else {
                        "SELECT last_insert_rowid()"
                    };
                    sqlx::query_scalar(last_sql).fetch_one(&mut *tx).await?
                }
            };
            let row = sqlx::query(&ph(
                &format!("SELECT {ADMIN_COLS} FROM admin_user WHERE id = ?"),
                self.dialect,
            ))
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
            row_to_admin(&row)
        }
        .await;
        match result {
            Ok(admin) => {
                tx.commit()
                    .await
                    .map_err(|e| commit_uncertain("create_admin", e))?;
                Ok(admin)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    /// 返回 (管理员, 密码哈希, TOTP 密钥)：登录校验需要哈希与密钥，
    /// 它们不进 `AdminUser` DTO。
    pub async fn find_admin_by_username(
        &self,
        username: &str,
    ) -> anyhow::Result<Option<(AdminUser, String, Option<String>)>> {
        let row = sqlx::query(&ph(
            &format!(
            "SELECT {ADMIN_COLS}, password_hash, totp_secret FROM admin_user WHERE username = ?"
        ),
            self.dialect,
        ))
        .bind(username)
        .fetch_optional(&self.pool)
        .await?;
        match row {
            Some(r) => {
                let admin = row_to_admin(&r)?;
                let hash = r_string(&r, "password_hash")?;
                let secret = r_opt_string(&r, "totp_secret")?;
                Ok(Some((admin, hash, secret)))
            }
            None => Ok(None),
        }
    }

    pub async fn list_admins(&self) -> anyhow::Result<Vec<AdminUser>> {
        // B42-L20：游标分页全量，不再 1000 截断静默缺项；
        // 游标从 i64::MIN 起，id<=0 的手工行也不漏。
        // B44-L7：分页走只读快照不漏行/重复。
        let mut snapshot = self.begin_read_snapshot().await?;
        let result = self.list_admins_snapshot(&mut snapshot).await;
        self.end_read_snapshot(snapshot).await;
        result
    }

    async fn list_admins_snapshot(
        &self,
        snapshot: &mut ConnGuard,
    ) -> anyhow::Result<Vec<AdminUser>> {
        let mut out = Vec::new();
        let mut after: i64 = i64::MIN;
        loop {
            let rows = sqlx::query(&ph(
                &format!(
                    "SELECT {ADMIN_COLS} FROM admin_user WHERE id > ? ORDER BY id ASC LIMIT 1000"
                ),
                self.dialect,
            ))
            .bind(after)
            .fetch_all(&mut ***snapshot)
            .await?;
            if rows.is_empty() {
                break;
            }
            for r in &rows {
                let admin = row_to_admin(r)?;
                after = admin.id;
                out.push(admin);
            }
            if rows.len() < 1000 {
                break;
            }
        }
        Ok(out)
    }

    pub async fn set_admin_totp(&self, id: i64, secret: &str) -> anyhow::Result<()> {
        sqlx::query(&ph(
            "UPDATE admin_user SET totp_secret = ?, totp_enabled = 1 WHERE id = ?",
            self.dialect,
        ))
        .bind(secret)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// 配给 TOTP 密钥（待验证态）：只存密钥，不启用。用户首次登录用
    /// 验证器 App 的码校验通过后，由登录流程调 `set_admin_totp` 启用。
    /// 密钥一旦配给即不再可读（只返回给调用方一次），丢了只能重新配给。
    pub async fn stage_admin_totp_secret(&self, id: i64, secret: &str) -> anyhow::Result<()> {
        sqlx::query(&ph(
            "UPDATE admin_user SET totp_secret = ?, totp_enabled = 0, updated_at = ? WHERE id = ?",
            self.dialect,
        ))
        .bind(secret)
        .bind(epoch(Utc::now()))
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn get_admin_by_id(&self, id: i64) -> anyhow::Result<Option<AdminUser>> {
        let row = sqlx::query(&ph(
            &format!("SELECT {ADMIN_COLS} FROM admin_user WHERE id = ?"),
            self.dialect,
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        match row {
            Some(r) => Ok(Some(row_to_admin(&r)?)),
            None => Ok(None),
        }
    }

    /// 更新管理员角色 / 是否强制 TOTP（仅超管调）。只 SET 提供列。
    /// B42-M1：末位超管护栏事务内锁行判定——旧版
    /// 单语句子查询 COUNT>1 不锁其他超管行，PG/MySQL 下
    /// 两超管并发互降各读 count=2 都通过、零超管锁死
    /// 后台（SQLite BEGIN IMMEDIATE 本就串行）。
    /// B44-L10：只有降级超管时才按 id 序锁全部行判定，
    /// totp_required 等普通更新只锁目标行（旧版全表
    /// FOR UPDATE，MySQL RR gap 锁挡 create_admin）；
    /// 先锁目标再锁全表与 delete 全表锁序可能交叉，
    /// 死锁有界重试。B44-L5：回读在事务内随提交
    /// 返回，并发删除不再成功却误 404。
    pub async fn update_admin(
        &self,
        id: i64,
        role: Option<AdminRole>,
        totp_required: Option<bool>,
    ) -> anyhow::Result<Option<AdminUser>> {
        let mut last_err = None;
        for attempt in 0..3 {
            match self.update_admin_once(id, &role, totp_required).await {
                Ok(v) => return Ok(v),
                Err(e) if attempt < 2 && is_deadlock_error(&e) && !is_commit_uncertain(&e) => {
                    last_err = Some(e);
                    tokio::time::sleep(deadlock_backoff(attempt as u64)).await;
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("update_admin retry exhausted")))
    }

    async fn update_admin_once(
        &self,
        id: i64,
        role: &Option<AdminRole>,
        totp_required: Option<bool>,
    ) -> anyhow::Result<Option<AdminUser>> {
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            let row = sqlx::query(&ph(
                &format!(
                    "SELECT {ADMIN_COLS} FROM admin_user WHERE id = ?{}",
                    for_update(self.dialect)
                ),
                self.dialect,
            ))
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
            let Some(row) = row else {
                return Ok::<Option<AdminUser>, anyhow::Error>(None);
            };
            let target = row_to_admin(&row)?;
            if role.as_ref().is_some_and(|r| *r != AdminRole::SuperAdmin)
                && target.role == AdminRole::SuperAdmin
            {
                // 降级超管：锁全部行数超管，判定与写入
                // 同事务（并发互降串行化）。
                let rows = sqlx::query(&ph(
                    &format!(
                        "SELECT role FROM admin_user ORDER BY id ASC{}",
                        for_update(self.dialect)
                    ),
                    self.dialect,
                ))
                .fetch_all(&mut *tx)
                .await?;
                let super_count = rows
                    .iter()
                    .filter(|r| r_string(r, "role").ok().as_deref() == Some("super_admin"))
                    .count();
                if super_count <= 1 {
                    anyhow::bail!("cannot demote the last super admin");
                }
            }
            let mut sets: Vec<&str> = Vec::new();
            if role.is_some() {
                sets.push("role = ?");
            }
            if totp_required.is_some() {
                sets.push("totp_required = ?");
            }
            sets.push("updated_at = ?");
            let sql = format!("UPDATE admin_user SET {} WHERE id = ?", sets.join(", "));
            let sql = ph(&sql, self.dialect);
            let mut q = sqlx::query(&sql);
            if let Some(v) = role {
                q = q.bind(admin_role_str(v));
            }
            if let Some(v) = totp_required {
                q = q.bind(i64::from(v));
            }
            q.bind(epoch(Utc::now())).bind(id).execute(&mut *tx).await?;
            let row = sqlx::query(&ph(
                &format!("SELECT {ADMIN_COLS} FROM admin_user WHERE id = ?"),
                self.dialect,
            ))
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
            Ok::<Option<AdminUser>, anyhow::Error>(Some(row_to_admin(&row)?))
        }
        .await;
        match result {
            Ok(v) => {
                tx.commit()
                    .await
                    .map_err(|e| commit_uncertain("admin update/delete", e))?;
                Ok(v)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    /// 删除管理员。调用方负责不删自己；末位超管护栏
    /// B42-M1 同 update_admin：删超管时事务内按 id 序
    /// 锁全部管理员行后判定，并发双删/一降一删不再
    /// 同时通过；删非超管只锁目标行（B44-L10）。
    pub async fn delete_admin(&self, id: i64) -> anyhow::Result<bool> {
        let mut last_err = None;
        for attempt in 0..3 {
            match self.delete_admin_once(id).await {
                Ok(v) => return Ok(v),
                Err(e) if attempt < 2 && is_deadlock_error(&e) && !is_commit_uncertain(&e) => {
                    last_err = Some(e);
                    tokio::time::sleep(deadlock_backoff(attempt as u64)).await;
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("delete_admin retry exhausted")))
    }

    async fn delete_admin_once(&self, id: i64) -> anyhow::Result<bool> {
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            let row = sqlx::query(&ph(
                &format!(
                    "SELECT role FROM admin_user WHERE id = ?{}",
                    for_update(self.dialect)
                ),
                self.dialect,
            ))
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
            let Some(row) = row else {
                return Ok::<bool, anyhow::Error>(false);
            };
            if r_string(&row, "role")? == "super_admin" {
                let rows = sqlx::query(&ph(
                    &format!(
                        "SELECT role FROM admin_user ORDER BY id ASC{}",
                        for_update(self.dialect)
                    ),
                    self.dialect,
                ))
                .fetch_all(&mut *tx)
                .await?;
                let super_count = rows
                    .iter()
                    .filter(|r| r_string(r, "role").ok().as_deref() == Some("super_admin"))
                    .count();
                if super_count <= 1 {
                    anyhow::bail!("cannot delete the last super admin");
                }
            }
            let n = sqlx::query(&ph("DELETE FROM admin_user WHERE id = ?", self.dialect))
                .bind(id)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            Ok::<bool, anyhow::Error>(n > 0)
        }
        .await;
        match result {
            Ok(v) => {
                tx.commit()
                    .await
                    .map_err(|e| commit_uncertain("admin update/delete", e))?;
                Ok(v)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    pub async fn count_super_admins(&self) -> anyhow::Result<i64> {
        let n: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM admin_user WHERE role = 'super_admin'")
                .fetch_one(&self.pool)
                .await?;
        Ok(n)
    }

    pub async fn write_audit(&self, log: &NewAuditLog) -> anyhow::Result<i64> {
        let now = Utc::now();
        insert_id!(
            self,
            "INSERT INTO audit_log (actor, actor_role, action, object_type, object_id, before_json, after_json, ip_address, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            &log.actor,
            log.actor_role.clone(),
            &log.action,
            &log.object_type,
            &log.object_id,
            log.before_json.as_ref().map(json_text),
            log.after_json.as_ref().map(json_text),
            log.ip_address.clone(),
            epoch(now)
        )
    }

    pub async fn list_audit(
        &self,
        actor: Option<&str>,
        action: Option<&str>,
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
        q: &PageQuery,
    ) -> anyhow::Result<Paged<AuditLog>> {
        let (limit, offset) = page_bounds(q);
        // 不用 sqlx::QueryBuilder：Any 的 push_bind 在 PG 下仍写 `?`
        // （见 lib.rs `ph`），这里手拼字符串 + `ph()` + 按顺序 `.bind()`。
        let mut count_sql = String::from("SELECT COUNT(*) FROM audit_log WHERE 1 = 1");
        let mut list_sql = format!("SELECT {AUDIT_COLS} FROM audit_log WHERE 1 = 1");
        if actor.is_some() {
            count_sql.push_str(" AND actor = ?");
            list_sql.push_str(" AND actor = ?");
        }
        if action.is_some() {
            count_sql.push_str(" AND action = ?");
            list_sql.push_str(" AND action = ?");
        }
        if from.is_some() {
            count_sql.push_str(" AND created_at >= ?");
            list_sql.push_str(" AND created_at >= ?");
        }
        if to.is_some() {
            count_sql.push_str(" AND created_at <= ?");
            list_sql.push_str(" AND created_at <= ?");
        }
        let count_sql = ph(&count_sql, self.dialect);
        let mut cq = sqlx::query_scalar::<_, i64>(&count_sql);
        if let Some(a) = actor {
            cq = cq.bind(a);
        }
        if let Some(a) = action {
            cq = cq.bind(a);
        }
        if let Some(f) = from {
            cq = cq.bind(epoch(f));
        }
        if let Some(t) = to {
            cq = cq.bind(epoch(t));
        }
        let total: i64 = cq.fetch_one(&self.pool).await?;
        list_sql.push_str(" ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?");
        let list_sql = ph(&list_sql, self.dialect);
        let mut lq = sqlx::query(&list_sql);
        if let Some(a) = actor {
            lq = lq.bind(a);
        }
        if let Some(a) = action {
            lq = lq.bind(a);
        }
        if let Some(f) = from {
            lq = lq.bind(epoch(f));
        }
        if let Some(t) = to {
            lq = lq.bind(epoch(t));
        }
        let rows = lq.bind(limit).bind(offset).fetch_all(&self.pool).await?;
        let mut items = Vec::with_capacity(rows.len());
        for r in &rows {
            items.push(row_to_audit(r)?);
        }
        Ok(Paged {
            items,
            total: clamp_u64(total),
            page: q.page.max(1),
            page_size: q.page_size.clamp(1, 100),
        })
    }

    /// A37-L12：审计导出游标分页（keyset）——按
    /// (created_at DESC, id DESC) 逐批取，`cursor` 为
    /// 上批末行 (created_at epoch, id)。旧版导出走
    /// offset 分页且每页重跑 COUNT(*)：并发写审计时
    /// 页间漂移重复/漏行，大表每页全量计数。游标口径
    /// 下导出期间新写入的行（更新）不进本次导出，
    /// 既有行不重复不漏。
    pub async fn list_audit_cursor(
        &self,
        actor: Option<&str>,
        action: Option<&str>,
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
        cursor: Option<(i64, i64)>,
        limit: i64,
    ) -> anyhow::Result<Vec<AuditLog>> {
        let mut sql = format!("SELECT {AUDIT_COLS} FROM audit_log WHERE 1 = 1");
        if actor.is_some() {
            sql.push_str(" AND actor = ?");
        }
        if action.is_some() {
            sql.push_str(" AND action = ?");
        }
        if from.is_some() {
            sql.push_str(" AND created_at >= ?");
        }
        if to.is_some() {
            sql.push_str(" AND created_at <= ?");
        }
        if cursor.is_some() {
            sql.push_str(" AND (created_at < ? OR (created_at = ? AND id < ?))");
        }
        sql.push_str(" ORDER BY created_at DESC, id DESC LIMIT ?");
        let sql = ph(&sql, self.dialect);
        let mut q = sqlx::query(&sql);
        if let Some(a) = actor {
            q = q.bind(a);
        }
        if let Some(a) = action {
            q = q.bind(a);
        }
        if let Some(f) = from {
            q = q.bind(epoch(f));
        }
        if let Some(t) = to {
            q = q.bind(epoch(t));
        }
        if let Some((created_at, id)) = cursor {
            q = q.bind(created_at).bind(created_at).bind(id);
        }
        let rows = q.bind(limit.clamp(1, 1000)).fetch_all(&self.pool).await?;
        let mut items = Vec::with_capacity(rows.len());
        for r in &rows {
            items.push(row_to_audit(r)?);
        }
        Ok(items)
    }

    /// 审计保留 180 天（§13）：删掉 `before` 之前的审计，返回删除条数。
    pub async fn delete_old_audit(&self, before: DateTime<Utc>) -> anyhow::Result<u64> {
        // 中16：分批删（每批 1000），不长持写锁。
        let mut total: u64 = 0;
        loop {
            let n = sqlx::query(&ph(
                "DELETE FROM audit_log WHERE id IN (SELECT id FROM (SELECT id FROM audit_log WHERE created_at < ? LIMIT 1000) AS batch_ids)",
                self.dialect,
            ))
            .bind(epoch(before))
            .execute(&self.pool)
            .await?
            .rows_affected();
            total += n;
            if n < 1000 {
                return Ok(total);
            }
        }
    }

    /// 仪表盘聚合（§5.1）：全部取自真实查询，不返回写死数字。
    pub async fn stats_overview(&self) -> anyhow::Result<StatsOverview> {
        let now = Utc::now();
        let now_e = epoch(now);
        // B42-L22：全部计数走同一只读快照（旧版 9 查询
        // 各自取连接，计数互不一致）；last_sync 的
        // status 走 r_opt_string 双路解码，不再 query_as
        // String 在 MySQL BLOB 上报时解码失败。
        let mut snapshot = self.begin_read_snapshot().await?;
        let result = async {
        let online_users: i64 = sqlx::query_scalar(
            &ph("SELECT COUNT(DISTINCT user_id) FROM portal_session WHERE revoked_at IS NULL AND expires_at > ?", self.dialect),
        )
        .bind(now_e)
        .fetch_one(&mut **snapshot)
        .await?;
        let active_sessions: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM playback_session WHERE status = 'active'")
                .fetch_one(&mut **snapshot)
                .await?;
        let total_channels: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM channel")
            .fetch_one(&mut **snapshot)
            .await?;
        let available_channels: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM channel WHERE status = 'active' AND (last_available IS NULL OR last_available = 1)",
        )
        .fetch_one(&mut **snapshot)
        .await?;
        let total_users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM app_user")
            .fetch_one(&mut **snapshot)
            .await?;
        let active_users: i64 = sqlx::query_scalar(
            &ph("SELECT COUNT(*) FROM app_user WHERE status = 'active' AND (expires_at IS NULL OR expires_at > ?)", self.dialect),
        )
        .bind(now_e)
        .fetch_one(&mut **snapshot)
        .await?;
        let last_sync = sqlx::query(
            "SELECT finished_at, status FROM sync_log ORDER BY id DESC LIMIT 1",
        )
        .fetch_optional(&mut **snapshot)
        .await?;
        let (last_sync_at, last_sync_status) = match last_sync {
            Some(row) => (
                r_opt_i64(&row, "finished_at")?.map(from_epoch),
                r_opt_string(&row, "status")?,
            ),
            None => (None, None),
        };
        // 告警：同步失败的订阅源（真实数据）。
        let failed: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM playlist_source WHERE last_status = 'failed' LIMIT 100",
        )
        .fetch_all(&mut **snapshot)
        .await?;
        let alerts: Vec<String> = failed
            .iter()
            .map(|n| format!("订阅源 {n} 同步失败"))
            .collect();
        Ok(StatsOverview {
            online_users,
            active_sessions,
            total_channels,
            available_channels,
            total_users,
            active_users,
            last_sync_at,
            last_sync_status,
            alerts,
        })
        }
        .await;
        self.end_read_snapshot(snapshot).await;
        result
    }
}
