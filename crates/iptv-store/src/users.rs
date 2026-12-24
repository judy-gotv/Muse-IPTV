//! 用户账号（`app_user`，v0.1.14）。
//!
//! 对外 `AppUser` 只带订阅 Token 脱敏值与是否有密码；密码哈希和订阅
//! Token 明文只经 `UserAccount` 内部视图返回，绝不进列表或审计。
// 作者: Passwd Word

use super::*;

pub(crate) fn row_to_user(row: &AnyRow) -> anyhow::Result<AppUser> {
    let username = r_opt_string(row, "username")?;
    let has_password = r_opt_string(row, "password_hash")?
        .map(|v| !v.is_empty())
        .unwrap_or(false);
    let subscription_token = r_opt_string(row, "subscription_token")?.unwrap_or_default();
    Ok(AppUser {
        id: r_i64(row, "id")?,
        account_setup_required: username.is_none() || !has_password,
        username,
        display_name: r_string(row, "display_name")?,
        email: r_opt_string(row, "email")?,
        phone: r_opt_string(row, "phone")?,
        plan_id: r_opt_i64(row, "plan_id")?,
        status: match r_string(row, "status")?.as_str() {
            "suspended" => UserStatus::Suspended,
            "expired" => UserStatus::Expired,
            _ => UserStatus::Active,
        },
        locale: r_string(row, "locale")?,
        theme: r_opt_string(row, "theme")?.unwrap_or_else(|| "system".to_string()),
        remark: r_opt_string(row, "remark")?,
        expires_at: r_opt_ts(row, "expires_at")?,
        points_balance: r_opt_i64(row, "points_balance")?.unwrap_or(0),
        has_password,
        subscription_token_masked: iptv_core::mask_subscription_token(&subscription_token),
        subscription_token_version: r_opt_i64(row, "subscription_token_version")?.unwrap_or(1),
        // v0.1.18 H1：列由 V14 迁移添加；USER_COLS 未选该列时
        // try_get 报错，这里按 1 处理，真实值由 get_user_account 等
        // 入口经 load_play_credential_version 另查回填。
        play_credential_version: row
            .try_get::<Option<i64>, _>("play_credential_version")
            .ok()
            .flatten()
            .unwrap_or(1),
        created_at: r_ts(row, "created_at")?,
        updated_at: r_ts(row, "updated_at")?,
    })
}

fn row_to_account(row: &AnyRow) -> anyhow::Result<UserAccount> {
    Ok(UserAccount {
        user: row_to_user(row)?,
        password_hash: r_opt_string(row, "password_hash")?,
        subscription_token: r_opt_string(row, "subscription_token")?.unwrap_or_default(),
    })
}

pub(crate) fn status_str(s: &UserStatus) -> &'static str {
    match s {
        UserStatus::Active => "active",
        UserStatus::Suspended => "suspended",
        UserStatus::Expired => "expired",
    }
}

const USER_COLS: &str = "id, username, password_hash, subscription_token, subscription_token_version, display_name, email, phone, plan_id, status, locale, theme, remark, expires_at, points_balance, created_at, updated_at";

fn normalize_email(email: Option<&str>) -> Option<String> {
    email
        .map(|e| e.trim().to_ascii_lowercase())
        .filter(|e| !e.is_empty())
}

/// v0.1.18 H1 兼容兜底：`play_credential_version` 列由 V14 迁移添加
///（见 `repair_v14`）；以下读写把“列不存在”当作版本 1 / 递增 no-op，
/// 防止尚未跑完 V14 迁移的库在改密等路径上 500。
fn is_missing_play_credential_column(e: &anyhow::Error) -> bool {
    let msg = e.to_string();
    msg.contains("no such column") // SQLite
        || msg.contains("Unknown column") // MySQL
        || msg.contains("does not exist") // PostgreSQL
}

impl Store {
    /// 创建用户并自动生成随机订阅 Token。`password_hash` 由调用方用
    /// Argon2id 生成；DTO 里的明文密码不进 store。
    pub async fn create_user(
        &self,
        req: &CreateUserRequest,
        password_hash: Option<&str>,
    ) -> anyhow::Result<AppUser> {
        let now = Utc::now();
        let username = req
            .username
            .as_deref()
            .map(iptv_core::normalize_username)
            .filter(|v| !v.is_empty());
        let email = req
            .email
            .as_deref()
            .map(|e| e.trim().to_string())
            .filter(|e| !e.is_empty());
        let email_normalized = normalize_email(email.as_deref());
        let mut last_err = None;
        for _ in 0..16 {
            let subscription_token = iptv_core::generate_subscription_token();
            let result = insert_id!(
                self,
                "INSERT INTO app_user (username, password_hash, subscription_token, subscription_token_version, display_name, email, email_normalized, phone, plan_id, status, locale, theme, remark, expires_at, points_balance, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                username.clone(),
                password_hash,
                subscription_token,
                1_i64,
                &req.display_name,
                email.clone(),
                email_normalized.clone(),
                req.phone.clone(),
                req.plan_id,
                "active",
                req.locale.clone().unwrap_or_else(|| "zh-Hans-CN".to_string()),
                "system",
                req.remark.clone(),
                req.expires_at.map(epoch),
                req.points_balance.unwrap_or(0),
                epoch(now),
                epoch(now)
            );
            match result {
                Ok(id) => {
                    return self
                        .get_user(id)
                        .await?
                        .ok_or_else(|| anyhow::anyhow!("新建用户后回查失败 id={id}"));
                }
                Err(e) if is_unique_violation_error(&e) => {
                    // 可能是随机订阅 Token 撞键，也可能是 username/email
                    // 冲突；重试后仍冲突则原样返回，由 API 映射 409。
                    last_err = Some(e);
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("创建用户失败")))
    }

    pub async fn get_user(&self, id: i64) -> anyhow::Result<Option<AppUser>> {
        Ok(self.get_user_account(id).await?.map(|a| a.user))
    }

    pub async fn get_user_account(&self, id: i64) -> anyhow::Result<Option<UserAccount>> {
        let row = sqlx::query(&ph(
            &format!("SELECT {USER_COLS} FROM app_user WHERE id = ?"),
            self.dialect,
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let account = row_to_account(&row)?;
        Ok(Some(self.hydrate_play_credential_version(account).await?))
    }

    /// v0.1.18 H1：读用户当前播放凭据版本；列不存在（V14 未落地）
    /// 时返回 1。调用方（验签）以此为准，旧地址随版本递增失效。
    pub async fn load_play_credential_version(&self, user_id: i64) -> anyhow::Result<i64> {
        match sqlx::query_scalar::<_, Option<i64>>(&ph(
            "SELECT play_credential_version FROM app_user WHERE id = ?",
            self.dialect,
        ))
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        {
            Ok(v) => Ok(v.flatten().unwrap_or(1)),
            Err(e) => {
                let e = anyhow::Error::new(e);
                if is_missing_play_credential_column(&e) {
                    Ok(1)
                } else {
                    Err(e)
                }
            }
        }
    }

    /// v0.1.18 H1：播放凭据版本 +1，使此前签发的播放地址全部失效。
    /// 列不存在（V14 未落地）时返回 `Ok(false)`、不报错；用户存在
    /// 且列存在时返回 `Ok(true)`。
    pub async fn bump_play_credential_version(&self, user_id: i64) -> anyhow::Result<bool> {
        match sqlx::query(&ph(
            "UPDATE app_user SET play_credential_version = play_credential_version + 1, updated_at = ? WHERE id = ?",
            self.dialect,
        ))
        .bind(epoch(Utc::now()))
        .bind(user_id)
        .execute(&self.pool)
        .await
        {
            Ok(r) => Ok(r.rows_affected() > 0),
            Err(e) => {
                let e = anyhow::Error::new(e);
                if is_missing_play_credential_column(&e) {
                    Ok(false)
                } else {
                    Err(e)
                }
            }
        }
    }

    async fn hydrate_play_credential_version(
        &self,
        mut account: UserAccount,
    ) -> anyhow::Result<UserAccount> {
        account.user.play_credential_version =
            self.load_play_credential_version(account.user.id).await?;
        Ok(account)
    }

    pub async fn find_user_by_username(
        &self,
        username: &str,
    ) -> anyhow::Result<Option<UserAccount>> {
        let username = iptv_core::normalize_username(username);
        let row = sqlx::query(&ph(
            &format!("SELECT {USER_COLS} FROM app_user WHERE username = ?"),
            self.dialect,
        ))
        .bind(username)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let account = row_to_account(&row)?;
        Ok(Some(self.hydrate_play_credential_version(account).await?))
    }

    /// 按邮箱精确查找（大小写不敏感）。登录走 `email_normalized` 唯一列；
    /// 注册查重另用 `email_exists` 覆盖存量重复邮箱的非首行。
    pub async fn find_user_by_email(&self, email: &str) -> anyhow::Result<Option<AppUser>> {
        Ok(self
            .find_user_account_by_email(email)
            .await?
            .map(|a| a.user))
    }

    pub async fn find_user_account_by_email(
        &self,
        email: &str,
    ) -> anyhow::Result<Option<UserAccount>> {
        let Some(email_normalized) = normalize_email(Some(email)) else {
            return Ok(None);
        };
        let row = sqlx::query(&ph(
            &format!("SELECT {USER_COLS} FROM app_user WHERE email_normalized = ?"),
            self.dialect,
        ))
        .bind(email_normalized)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let account = row_to_account(&row)?;
        Ok(Some(self.hydrate_play_credential_version(account).await?))
    }

    /// 邮箱是否已被任一用户使用（大小写不敏感，含存量重复邮箱行）。
    pub async fn email_exists(
        &self,
        email: &str,
        except_user_id: Option<i64>,
    ) -> anyhow::Result<bool> {
        let Some(email_normalized) = normalize_email(Some(email)) else {
            return Ok(false);
        };
        let n: i64 = match except_user_id {
            Some(id) => {
                sqlx::query_scalar(&ph(
                    "SELECT COUNT(*) FROM app_user WHERE LOWER(TRIM(email)) = ? AND id <> ?",
                    self.dialect,
                ))
                .bind(email_normalized)
                .bind(id)
                .fetch_one(&self.pool)
                .await?
            }
            None => {
                sqlx::query_scalar(&ph(
                    "SELECT COUNT(*) FROM app_user WHERE LOWER(TRIM(email)) = ?",
                    self.dialect,
                ))
                .bind(email_normalized)
                .fetch_one(&self.pool)
                .await?
            }
        };
        Ok(n > 0)
    }

    /// 只用于订阅获取：按订阅 Token 查账号。调用方绝不记录 Token 明文。
    pub async fn find_user_by_subscription_token(
        &self,
        token: &str,
    ) -> anyhow::Result<Option<UserAccount>> {
        if !iptv_core::validate_subscription_token(token) {
            return Ok(None);
        }
        let row = sqlx::query(&ph(
            &format!("SELECT {USER_COLS} FROM app_user WHERE subscription_token = ?"),
            self.dialect,
        ))
        .bind(token)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let account = row_to_account(&row)?;
        Ok(Some(self.hydrate_play_credential_version(account).await?))
    }

    pub async fn list_users(
        &self,
        q: &PageQuery,
        status: Option<UserStatus>,
    ) -> anyhow::Result<Paged<AppUser>> {
        let (limit, offset) = page_bounds(q);
        let pat = like_pattern(&q.q);
        let mut count_sql = String::from("SELECT COUNT(*) FROM app_user WHERE 1 = 1");
        let mut list_sql = format!("SELECT {USER_COLS} FROM app_user WHERE 1 = 1");
        if status.is_some() {
            count_sql.push_str(" AND status = ?");
            list_sql.push_str(" AND status = ?");
        }
        if pat.is_some() {
            let esc = like_escape(self.dialect);
            count_sql.push_str(&format!(
                " AND (display_name LIKE ?{esc} OR email LIKE ?{esc} OR username LIKE ?{esc})"
            ));
            list_sql.push_str(&format!(
                " AND (display_name LIKE ?{esc} OR email LIKE ?{esc} OR username LIKE ?{esc})"
            ));
        }
        let count_sql = ph(&count_sql, self.dialect);
        let mut cq = sqlx::query_scalar::<_, i64>(&count_sql);
        if let Some(s) = &status {
            cq = cq.bind(status_str(s));
        }
        if let Some(p) = &pat {
            cq = cq.bind(p).bind(p).bind(p);
        }
        let total: i64 = cq.fetch_one(&self.pool).await?;
        list_sql.push_str(" ORDER BY id DESC LIMIT ? OFFSET ?");
        let list_sql = ph(&list_sql, self.dialect);
        let mut lq = sqlx::query(&list_sql);
        if let Some(s) = &status {
            lq = lq.bind(status_str(s));
        }
        if let Some(p) = &pat {
            lq = lq.bind(p).bind(p).bind(p);
        }
        let rows = lq.bind(limit).bind(offset).fetch_all(&self.pool).await?;
        let mut items = Vec::with_capacity(rows.len());
        for r in &rows {
            items.push(row_to_user(r)?);
        }
        Ok(Paged {
            items,
            total: total as u64,
            page: q.page.max(1),
            page_size: q.page_size.clamp(1, 100),
        })
    }

    /// 删用户：先吊销其全部门户会话并结束播放实例，再删用户行。
    /// 历史表保留，不再用旧 Token 做任何运行时处理。
    pub async fn delete_user(&self, id: i64) -> anyhow::Result<bool> {
        let now = Utc::now();
        sqlx::query(&ph(
            "UPDATE portal_session SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
            self.dialect,
        ))
        .bind(epoch(now))
        .bind(id)
        .execute(&self.pool)
        .await?;
        sqlx::query(&ph(
            "UPDATE playback_lease SET status = 'ended', ended_at = ?, updated_at = ? WHERE user_id = ? AND status = 'active'",
            self.dialect,
        ))
        .bind(epoch(now))
        .bind(epoch(now))
        .bind(id)
        .execute(&self.pool)
        .await?;
        sqlx::query(&ph(
            "UPDATE playback_session SET status = 'ended', ended_at = ? WHERE user_id = ? AND status = 'active'",
            self.dialect,
        ))
        .bind(epoch(now))
        .bind(id)
        .execute(&self.pool)
        .await?;
        let n = sqlx::query(&ph("DELETE FROM app_user WHERE id = ?", self.dialect))
            .bind(id)
            .execute(&self.pool)
            .await?
            .rows_affected();
        Ok(n > 0)
    }

    /// 只更新请求里提供的字段（动态 SET，未提供列绝不回写快照，
    /// 避免并发扣费后被旧积分余额覆盖）。username 规范化小写；
    /// email 同步维护 `email_normalized`。密码与订阅 Token 走专用方法。
    pub async fn update_user(
        &self,
        id: i64,
        req: &UpdateUserRequest,
    ) -> anyhow::Result<Option<AppUser>> {
        let Some(cur) = self.get_user(id).await? else {
            return Ok(None);
        };
        let username = req
            .username
            .as_deref()
            .map(iptv_core::normalize_username)
            .filter(|v| !v.is_empty());
        let email = req
            .email
            .as_deref()
            .map(|e| e.trim().to_string())
            .filter(|e| !e.is_empty());
        // 存量重复邮箱迁移时只有首行保留 email_normalized，其余为 NULL。
        // 邮箱未变时保留现值，否则无关编辑也会撞唯一索引。
        let email_normalized = match &email {
            Some(e) if Some(e) == cur.email.as_ref() => sqlx::query_scalar(&ph(
                "SELECT email_normalized FROM app_user WHERE id = ?",
                self.dialect,
            ))
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
            .flatten(),
            Some(e) => normalize_email(Some(e)),
            None => None,
        };
        let mut sets: Vec<&str> = Vec::new();
        if username.is_some() {
            sets.push("username = ?");
        }
        if req.display_name.is_some() {
            sets.push("display_name = ?");
        }
        if email.is_some() {
            sets.push("email = ?");
            sets.push("email_normalized = ?");
        }
        if req.phone.is_some() {
            sets.push("phone = ?");
        }
        if req.plan_id.is_some() {
            sets.push("plan_id = ?");
        }
        if req.status.is_some() {
            sets.push("status = ?");
        }
        if req.locale.is_some() {
            sets.push("locale = ?");
        }
        if req.theme.is_some() {
            sets.push("theme = ?");
        }
        if req.remark.is_some() {
            sets.push("remark = ?");
        }
        if req.expires_at.is_some() {
            sets.push("expires_at = ?");
        }
        sets.push("updated_at = ?");
        let sql = format!("UPDATE app_user SET {} WHERE id = ?", sets.join(", "));
        let sql = ph(&sql, self.dialect);
        let mut q = sqlx::query(&sql);
        if let Some(v) = username {
            q = q.bind(v);
        }
        if let Some(v) = &req.display_name {
            q = q.bind(v.clone());
        }
        if let Some(v) = email {
            q = q.bind(v);
            q = q.bind(email_normalized);
        }
        if let Some(v) = &req.phone {
            q = q.bind(v.clone());
        }
        if let Some(v) = req.plan_id {
            q = q.bind(v);
        }
        if let Some(v) = &req.status {
            q = q.bind(status_str(v));
        }
        if let Some(v) = &req.locale {
            q = q.bind(v.clone());
        }
        if let Some(v) = &req.theme {
            q = q.bind(v.clone());
        }
        if let Some(v) = &req.remark {
            q = q.bind(v.clone());
        }
        if let Some(v) = req.expires_at {
            q = q.bind(epoch(v));
        }
        q.bind(epoch(Utc::now()))
            .bind(id)
            .execute(&self.pool)
            .await?;
        // v0.1.18 M2/H1：状态改为非 Active 时吊销该用户全部门户会话、
        // 结束播放租约、递增播放凭据版本（已签发播放地址随之失效）。
        if let Some(new_status) = &req.status {
            if *new_status != UserStatus::Active {
                self.revoke_all_portal_sessions(id, None).await?;
                self.end_active_playback_leases(id).await?;
                self.bump_play_credential_version(id).await?;
            }
        }
        self.get_user(id).await
    }

    /// 存量账号补设用户名与密码。用户名与现值相同或省略时保留现值。
    pub async fn setup_account(
        &self,
        user_id: i64,
        username: Option<&str>,
        password_hash: &str,
    ) -> anyhow::Result<Option<UserAccount>> {
        let Some(cur) = self.get_user_account(user_id).await? else {
            return Ok(None);
        };
        let username = username
            .map(iptv_core::normalize_username)
            .filter(|v| !v.is_empty())
            .or(cur.user.username);
        // 守卫：仅 account_setup_required（username 或密码缺失）时可用，
        // 条件写在 UPDATE 里防并发重复补设覆盖已设密码。
        let n = sqlx::query(&ph(
            "UPDATE app_user SET username = ?, password_hash = ?, updated_at = ? WHERE id = ? AND (username IS NULL OR password_hash IS NULL)",
            self.dialect,
        ))
        .bind(username)
        .bind(password_hash)
        .bind(epoch(Utc::now()))
        .bind(user_id)
        .execute(&self.pool)
        .await?
        .rows_affected();
        if n == 0 {
            return Ok(None);
        }
        // v0.1.18 H1/M3：补设密码即新凭据生效，递增播放凭据版本，
        // 使补设前签发的播放地址失效；租约结束由 API 层补调
        // `end_active_playback_leases`（见 handlers/me.rs）。
        self.bump_play_credential_version(user_id).await?;
        self.get_user_account(user_id).await
    }

    pub async fn set_user_password_hash(
        &self,
        user_id: i64,
        password_hash: &str,
    ) -> anyhow::Result<bool> {
        let n = sqlx::query(&ph(
            "UPDATE app_user SET password_hash = ?, updated_at = ? WHERE id = ?",
            self.dialect,
        ))
        .bind(password_hash)
        .bind(epoch(Utc::now()))
        .bind(user_id)
        .execute(&self.pool)
        .await?
        .rows_affected();
        // v0.1.18 H1：改密/管理员重置即递增播放凭据版本，使旧播放
        // 地址失效（调用方另行吊销会话、结束租约）。
        if n > 0 {
            self.bump_play_credential_version(user_id).await?;
        }
        Ok(n > 0)
    }

    /// 自定义订阅 Token：递增 version，使旧订阅与已签发播放地址失效。
    /// 唯一冲突原样返回，由 API 映射 409；绝不记录 Token 明文。
    pub async fn set_subscription_token(
        &self,
        user_id: i64,
        token: &str,
    ) -> anyhow::Result<Option<UserAccount>> {
        let n = sqlx::query(&ph(
            "UPDATE app_user SET subscription_token = ?, subscription_token_version = subscription_token_version + 1, updated_at = ? WHERE id = ?",
            self.dialect,
        ))
        .bind(token)
        .bind(epoch(Utc::now()))
        .bind(user_id)
        .execute(&self.pool)
        .await?
        .rows_affected();
        if n == 0 {
            return Ok(None);
        }
        self.get_user_account(user_id).await
    }

    /// 随机重置订阅 Token（同样递增 version）。
    pub async fn reset_subscription_token(
        &self,
        user_id: i64,
    ) -> anyhow::Result<Option<UserAccount>> {
        let mut last_err = None;
        for _ in 0..16 {
            let token = iptv_core::generate_subscription_token();
            match self.set_subscription_token(user_id, &token).await {
                Ok(account) => return Ok(account),
                Err(e) if is_unique_violation_error(&e) => last_err = Some(e),
                Err(e) => return Err(e),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("重置订阅 Token 失败")))
    }
}
