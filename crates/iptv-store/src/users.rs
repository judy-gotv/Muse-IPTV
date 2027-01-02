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
        account_setup_required: username.as_deref().is_none_or(|u| u.trim().is_empty())
            || !has_password,
        username,
        display_name: r_string(row, "display_name")?,
        email: r_opt_string(row, "email")?,
        phone: r_opt_string(row, "phone")?,
        plan_id: r_opt_i64(row, "plan_id")?,
        // M-B（v0.1.19）：未知 status 按 Suspended 处理——脏状态值
        // 不得默认 Active 绕过登录/门户/播放的状态检查。
        status: match r_string(row, "status")?.as_str() {
            "active" => UserStatus::Active,
            "expired" => UserStatus::Expired,
            _ => UserStatus::Suspended,
        },
        locale: r_string(row, "locale")?,
        theme: r_opt_string(row, "theme")?.unwrap_or_else(|| "system".to_string()),
        remark: r_opt_string(row, "remark")?,
        expires_at: r_opt_ts(row, "expires_at")?,
        points_balance: r_opt_i64(row, "points_balance")?.unwrap_or(0),
        has_password,
        subscription_token_masked: iptv_core::mask_subscription_token(&subscription_token),
        subscription_token_version: r_opt_i64(row, "subscription_token_version")?.unwrap_or(1),
        // 中14（v0.1.26）：play_credential_version 已并入
        // USER_COLS，热路径不再每请求 +1 查询回填；try_get
        // 兜底只为手工拼列的内部查询保留。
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

const USER_COLS: &str = "id, username, password_hash, subscription_token, subscription_token_version, play_credential_version, display_name, email, phone, plan_id, status, locale, theme, remark, expires_at, points_balance, created_at, updated_at";

fn normalize_email(email: Option<&str>) -> Option<String> {
    email
        .map(|e| e.trim().to_ascii_lowercase())
        .filter(|e| !e.is_empty())
}

/// v0.1.18 H1 兼容兜底：`play_credential_version` 列由 V14 迁移添加
///（见 `repair_v14`）；以下读写把“列不存在”当作版本 1 / 递增 no-op，
/// 防止尚未跑完 V14 迁移的库在改密等路径上 500。
fn is_missing_play_credential_column(e: &anyhow::Error) -> bool {
    // 中14：判定收紧——错误信息必须点名该列本身。旧判定只看
    // "does not exist" 子串，PG 表不存在（relation "app_user"
    // does not exist）也会被吞成版本 1，掩盖真故障。
    let msg = e.to_string();
    msg.contains("play_credential_version")
        && (msg.contains("no such column") // SQLite
            || msg.contains("Unknown column") // MySQL
            || msg.contains("does not exist")) // PostgreSQL
}

impl Store {
    /// 创建用户并自动生成随机订阅 Token。`password_hash` 由调用方用
    /// Argon2id 生成；DTO 里的明文密码不进 store。
    pub async fn create_user(
        &self,
        req: &CreateUserRequest,
        password_hash: Option<&str>,
    ) -> anyhow::Result<AppUser> {
        // B42-L19：积分入参超限显式报错，不再静默 clamp。
        if let Some(points) = req.points_balance {
            if !(0..=MAX_POINTS_DELTA).contains(&points) {
                anyhow::bail!("points_balance out of range: {points}");
            }
        }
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
            // B42-L5/L11：插入+回读同事务（提交后回查
            // 被删不再误报失败诱发重试建重复用户），
            // 挂套餐时锁套餐行验存在不留悬空 plan_id。
            let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
            let result = async {
                if let Some(plan_id) = req.plan_id {
                    let plan_exists: Option<i64> = sqlx::query_scalar(&ph(
                        &format!(
                            "SELECT id FROM plan WHERE id = ?{}",
                            for_update(self.dialect)
                        ),
                        self.dialect,
                    ))
                    .bind(plan_id)
                    .fetch_optional(&mut *tx)
                    .await?;
                    if plan_exists.is_none() {
                        anyhow::bail!("validation: plan not found: {plan_id}");
                    }
                }
                let insert_sql = "INSERT INTO app_user (username, password_hash, subscription_token, subscription_token_version, display_name, email, email_normalized, phone, plan_id, status, locale, theme, remark, expires_at, points_balance, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
                let id = match self.dialect {
                    Dialect::Postgres => {
                        sqlx::query_scalar::<_, i64>(&ph(
                            &format!("{insert_sql} RETURNING id"),
                            self.dialect,
                        ))
                        .bind(username.clone())
                        .bind(password_hash)
                        .bind(&subscription_token)
                        .bind(1_i64)
                        .bind(&req.display_name)
                        .bind(email.clone())
                        .bind(email_normalized.clone())
                        .bind(req.phone.clone())
                        .bind(req.plan_id)
                        .bind("active")
                        .bind(req.locale.clone().unwrap_or_else(|| "zh-Hans-CN".to_string()))
                        .bind("system")
                        .bind(req.remark.clone())
                        .bind(req.expires_at.map(epoch))
                        .bind(req.points_balance.unwrap_or(0))
                        .bind(epoch(now))
                        .bind(epoch(now))
                        .fetch_one(&mut *tx)
                        .await?
                    }
                    _ => {
                        sqlx::query(insert_sql)
                            .bind(username.clone())
                            .bind(password_hash)
                            .bind(&subscription_token)
                            .bind(1_i64)
                            .bind(&req.display_name)
                            .bind(email.clone())
                            .bind(email_normalized.clone())
                            .bind(req.phone.clone())
                            .bind(req.plan_id)
                            .bind("active")
                            .bind(
                                req.locale
                                    .clone()
                                    .unwrap_or_else(|| "zh-Hans-CN".to_string()),
                            )
                            .bind("system")
                            .bind(req.remark.clone())
                            .bind(req.expires_at.map(epoch))
                            .bind(req.points_balance.unwrap_or(0))
                            .bind(epoch(now))
                            .bind(epoch(now))
                            .execute(&mut *tx)
                            .await?;
                        Self::last_insert_id_on(tx.conn_mut(), self.dialect).await?
                    }
                };
                let row = sqlx::query(&ph(
                    &format!("SELECT {USER_COLS} FROM app_user WHERE id = ?"),
                    self.dialect,
                ))
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
                row_to_user(&row)
            }
            .await;
            match result {
                Ok(user) => {
                    tx.commit().await?;
                    return Ok(user);
                }
                Err(e) => {
                    let _ = tx.rollback().await;
                    if is_unique_violation_error(&e) {
                        // B-L4：回查 username/email 是否已
                        // 被占，都没占才认定 Token 撞键重试。
                        let username_taken = match &username {
                            Some(u) => self
                                .find_user_by_username(u)
                                .await
                                .map(|v| v.is_some())
                                .unwrap_or(false),
                            None => false,
                        };
                        let email_taken = match &email_normalized {
                            Some(em) => self.email_exists(em, None).await.unwrap_or(false),
                            None => false,
                        };
                        if username_taken || email_taken {
                            return Err(e);
                        }
                        last_err = Some(e);
                        continue;
                    }
                    return Err(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("创建用户失败")))
    }

    pub async fn get_user(&self, id: i64) -> anyhow::Result<Option<AppUser>> {
        Ok(self.get_user_account(id).await?.map(|a| a.user))
    }

    pub async fn get_user_account(&self, id: i64) -> anyhow::Result<Option<UserAccount>> {
        let row = match sqlx::query(&ph(
            &format!("SELECT {USER_COLS} FROM app_user WHERE id = ?"),
            self.dialect,
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        {
            Ok(row) => row,
            Err(e) => {
                let err = anyhow::Error::from(e);
                if !is_missing_play_credential_column(&err) {
                    return Err(err);
                }
                // V14 未落地：列以字面量 1 补齐（中14 并入 USER_COLS 后
                // 的兼容兜底，热路径正常库仍单查）。
                let cols =
                    USER_COLS.replace("play_credential_version", "1 AS play_credential_version");
                sqlx::query(&ph(
                    &format!("SELECT {cols} FROM app_user WHERE id = ?"),
                    self.dialect,
                ))
                .bind(id)
                .fetch_optional(&self.pool)
                .await?
            }
        };
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(row_to_account(&row)?))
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

    /// 事务内递增播放凭据版本（M-A，v0.1.19）：列存在才递增，
    /// 返回是否递增到行。先查列存在性再 UPDATE——PG 事务内
    /// 缺列错误会毒化整事务，不能靠错误重试。
    async fn bump_play_credential_version_tx(
        &self,
        tx: &mut WriteTx,
        user_id: i64,
    ) -> anyhow::Result<bool> {
        if !self.has_play_credential_column(tx.conn_mut()).await? {
            return Ok(false);
        }
        let n = sqlx::query(&ph(
            "UPDATE app_user SET play_credential_version = COALESCE(play_credential_version, 1) + 1, updated_at = ? WHERE id = ?",
            self.dialect,
        ))
        .bind(epoch(Utc::now()))
        .bind(user_id)
        .execute(&mut **tx)
        .await?
        .rows_affected();
        Ok(n > 0)
    }

    /// v0.1.18 H1：播放凭据版本 +1，使此前签发的播放地址全部失效。
    /// 列不存在（V14 未落地）时返回 `Ok(false)`、不报错；用户存在
    /// 且列存在时返回 `Ok(true)`。
    /// M-A（v0.1.19）：递增与结束 active 播放租约同事务——单独
    /// bump 不结束租约时旧租约分片仍可续命；缺列时也结束租约。
    pub async fn bump_play_credential_version(&self, user_id: i64) -> anyhow::Result<bool> {
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            let bumped = self
                .bump_play_credential_version_tx(&mut tx, user_id)
                .await?;
            self.end_active_playback_leases_tx(&mut tx, user_id).await?;
            Ok::<bool, anyhow::Error>(bumped)
        }
        .await;
        match result {
            Ok(bumped) => {
                tx.commit().await?;
                Ok(bumped)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    /// logout-all 原子版（M-A，v0.1.19）：吊销全部会话 + 结束
    /// 播放租约 + 递增凭据版本同一事务，任一步失败整批回滚，
    /// 不留半吊销。返回吊销的会话数。
    pub async fn logout_all_user(&self, user_id: i64) -> anyhow::Result<u64> {
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            // 先 bump（锁 app_user 行，与 acquire 租约的锁序一致：
            // 用户行 → 租约行），再吊销会话、结束租约。
            self.bump_play_credential_version_tx(&mut tx, user_id)
                .await?;
            let revoked = self
                .revoke_all_portal_sessions_tx(&mut tx, user_id, None)
                .await?;
            self.end_active_playback_leases_tx(&mut tx, user_id).await?;
            Ok::<u64, anyhow::Error>(revoked)
        }
        .await;
        match result {
            Ok(revoked) => {
                tx.commit().await?;
                Ok(revoked)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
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
        Ok(Some(row_to_account(&row)?))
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
        Ok(Some(row_to_account(&row)?))
    }

    /// 邮箱是否已被任一用户使用（大小写不敏感，含存量重复邮箱行）。
    /// 低25：先走 `email_normalized` 唯一索引查（正常行全覆盖）；
    /// 未命中再查存量重复邮箱行（迁移时只有首行保留
    /// email_normalized，其余为 NULL）——第二查只扫 NULL 行，
    /// 且两查都是 LIMIT 1 存在性判定，不再 COUNT 全表。
    pub async fn email_exists(
        &self,
        email: &str,
        except_user_id: Option<i64>,
    ) -> anyhow::Result<bool> {
        let Some(email_normalized) = normalize_email(Some(email)) else {
            return Ok(false);
        };
        for sql in [
            "SELECT 1 FROM app_user WHERE email_normalized = ?",
            "SELECT 1 FROM app_user WHERE email_normalized IS NULL AND LOWER(TRIM(email)) = ?",
        ] {
            let sql = if except_user_id.is_some() {
                format!("{sql} AND id <> ? LIMIT 1")
            } else {
                format!("{sql} LIMIT 1")
            };
            let sql = ph(&sql, self.dialect);
            let mut q = sqlx::query_scalar::<_, i64>(&sql).bind(&email_normalized);
            if let Some(id) = except_user_id {
                q = q.bind(id);
            }
            if q.fetch_optional(&self.pool).await?.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// 只用于订阅获取：按订阅 Token 查账号。调用方绝不记录 Token 明文。
    pub async fn find_user_by_subscription_token(
        &self,
        token: &str,
    ) -> anyhow::Result<Option<UserAccount>> {
        if !iptv_core::validate_subscription_token(token) {
            return Ok(None);
        }
        // B42-M9：MySQL 列 ci 排序下 Token 查询大小写
        // 不敏感（8 位 Token 熵少约 6 bit）——BINARY
        // 强制字节精确；其余方言本就精确。唯一索引仍
        // ci，仅大小写不同的 Token 在 MySQL 不能共存
        // （改列 collation 需新迁移，留待版本决策；
        // 查询精确后熵不再打折）。回查再做 Rust 侧
        // 精确比对兜底任何方言排序规则。
        // B44-M2：双条件——纯 BINARY 是对列的表达式，
        // uq_app_user_subscription_token 不可用、每次
        // 订阅鉴权全表扫；ci 等值先走唯一索引收窄到
        // ≤1 行，BINARY 再精确复核。
        let cond = if self.dialect == Dialect::MySql {
            "subscription_token = ? AND BINARY subscription_token = BINARY ?"
        } else {
            "subscription_token = ?"
        };
        let raw = format!("SELECT {USER_COLS} FROM app_user WHERE {cond}");
        let sql = ph(&raw, self.dialect);
        let mut q = sqlx::query(&sql).bind(token);
        if self.dialect == Dialect::MySql {
            q = q.bind(token);
        }
        let row = q.fetch_optional(&self.pool).await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let account = row_to_account(&row)?;
        if account.subscription_token != token {
            return Ok(None);
        }
        Ok(Some(account))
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
            let cond = format!(
                " AND ({} OR {} OR {})",
                like_condition(self.dialect, "display_name"),
                like_condition(self.dialect, "email"),
                like_condition(self.dialect, "username")
            );
            count_sql.push_str(&cond);
            list_sql.push_str(&cond);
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
            total: clamp_u64(total),
            page: q.page.max(1),
            page_size: q.page_size.clamp(1, 100),
        })
    }

    /// 删用户：先吊销其全部门户会话并结束播放实例，再删用户行。
    /// 历史表保留，不再用旧 Token 做任何运行时处理。
    /// 中22：四步同事务——中途失败不留「会话已吊销但用户还在」
    /// 或「用户已删但租约仍 active」的半状态。
    pub async fn delete_user(&self, id: i64) -> anyhow::Result<bool> {
        let now = epoch(Utc::now());
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            // 中1（v0.1.27）：事务首步锁用户行——全站统一锁序
            // 「用户行 → 租约/会话」（扣费/建会话/acquire 均
            // 先锁用户），旧版 delete 先锁会话/租约最后删用户
            // 行，与扣费并发反序死锁、与登录建会话并发留孤儿
            // 会话。SQLite BEGIN IMMEDIATE 已串行化，无害。
            sqlx::query(&ph(
                &format!(
                    "SELECT id FROM app_user WHERE id = ?{}",
                    for_update(self.dialect)
                ),
                self.dialect,
            ))
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
            sqlx::query(&ph(
                "UPDATE portal_session SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
                self.dialect,
            ))
            .bind(now)
            .bind(id)
            .execute(&mut *tx)
            .await?;
            sqlx::query(&ph(
                "UPDATE playback_lease SET status = 'ended', ended_at = ?, updated_at = ? WHERE user_id = ? AND status = 'active'",
                self.dialect,
            ))
            .bind(now)
            .bind(now)
            .bind(id)
            .execute(&mut *tx)
            .await?;
            sqlx::query(&ph(
                "UPDATE playback_session SET status = 'ended', ended_at = ? WHERE user_id = ? AND status = 'active'",
                self.dialect,
            ))
            .bind(now)
            .bind(id)
            .execute(&mut *tx)
            .await?;
            let n = sqlx::query(&ph("DELETE FROM app_user WHERE id = ?", self.dialect))
                .bind(id)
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

    /// 只更新请求里提供的字段（动态 SET，未提供列绝不回写快照，
    /// 避免并发扣费后被旧积分余额覆盖）。username 规范化小写；
    /// email 同步维护 `email_normalized`。密码与订阅 Token 走专用方法。
    pub async fn update_user(
        &self,
        id: i64,
        req: &UpdateUserRequest,
    ) -> anyhow::Result<Option<AppUser>> {
        // 旧签名保持忽略 points_delta（积分走 adjust_points 或
        // 下面的 update_user_with_points），避免已接线的 handler
        // 两步走时重复加分。
        match self.update_user_inner(id, req, false, None).await? {
            UpdateUserOutcome::Updated(user) => Ok(Some(*user)),
            UpdateUserOutcome::NotFound => Ok(None),
            UpdateUserOutcome::InsufficientPoints => {
                unreachable!("apply_points=false 不会余额不足")
            }
        }
    }

    /// 中15（v0.1.26）：字段更新 + `points_delta` 同事务版。
    /// handler 应改走本方法并去掉单独的 `adjust_points` 调用：
    /// 余额不足时整批回滚（字段也不生效）并返回
    /// `InsufficientPoints`，与 `NotFound` 明确区分；成功返回
    /// 更新后的用户（含新余额）。`points_delta` 为 None/0 时
    /// 与 `update_user` 等价。
    pub async fn update_user_with_points(
        &self,
        id: i64,
        req: &UpdateUserRequest,
    ) -> anyhow::Result<UpdateUserOutcome> {
        self.update_user_inner(id, req, true, None).await
    }

    /// 低2（v0.1.27）：字段+积分+points.adjust 审计同事务
    /// ——审计写失败整批回滚，不再字段生效审计缺失。
    /// `audit` 为 (actor, actor_role, ip_address)。
    pub async fn update_user_with_points_audited(
        &self,
        id: i64,
        req: &UpdateUserRequest,
        audit: (String, Option<String>, Option<String>),
    ) -> anyhow::Result<UpdateUserOutcome> {
        self.update_user_inner(id, req, true, Some(audit)).await
    }

    async fn update_user_inner(
        &self,
        id: i64,
        req: &UpdateUserRequest,
        apply_points: bool,
        points_audit: Option<(String, Option<String>, Option<String>)>,
    ) -> anyhow::Result<UpdateUserOutcome> {
        let points_delta = if apply_points {
            req.points_delta.unwrap_or(0)
        } else {
            0
        };
        if !(-MAX_POINTS_DELTA..=MAX_POINTS_DELTA).contains(&points_delta) {
            anyhow::bail!("validation: points delta out of range: {points_delta}");
        }
        // B44-L4：空串不再假清空——username/display_name/
        // locale/theme 为 NOT NULL 或登录标识，传空明确
        // 报错（旧版 username 空被 filter 静默不改、
        // 其余写空串假成功）；phone/remark 可空列传空
        // 真写 NULL 清空。
        if req.username.is_some()
            && req
                .username
                .as_deref()
                .map(iptv_core::normalize_username)
                .is_none_or(|v| v.is_empty())
        {
            anyhow::bail!("validation: username must not be empty");
        }
        for (field, value) in [
            ("display_name", &req.display_name),
            ("locale", &req.locale),
            ("theme", &req.theme),
        ] {
            if value.as_ref().is_some_and(|v| v.trim().is_empty()) {
                anyhow::bail!("validation: {field} must not be empty");
            }
        }
        let phone = req
            .phone
            .as_ref()
            .map(|v| (!v.trim().is_empty()).then(|| v.clone()));
        let remark = req
            .remark
            .as_ref()
            .map(|v| (!v.trim().is_empty()).then(|| v.clone()));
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
        // B42-L4：cur/email_normalized 改到事务内锁行后
        // 读（见下）——事务外读与并发改邮箱交错会写出
        // email 与 email_normalized 不匹配行。
        let mut sets: Vec<&str> = Vec::new();
        if username.is_some() {
            sets.push("username = ?");
        }
        if req.display_name.is_some() {
            sets.push("display_name = ?");
        }
        // F42-M2：clear_* 标志位清空写 NULL（值优先于标志）。
        if email.is_some() || req.clear_email {
            sets.push("email = ?");
            sets.push("email_normalized = ?");
        }
        if req.phone.is_some() {
            sets.push("phone = ?");
        }
        if req.plan_id.is_some() || req.clear_plan {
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
        if req.expires_at.is_some() || req.clear_expires_at {
            sets.push("expires_at = ?");
        }
        sets.push("updated_at = ?");
        // M-A（v0.1.19）：状态改非 Active、或 expires_at 改为已过期
        // 时走吊销分支——字段更新（含同 UPDATE 递增凭据版本）、
        // 吊销会话、结束租约同一事务，任一步失败整批回滚，不留
        // 半吊销；expires_at 设过去后管理员再延长，旧播放地址也
        // 已随版本递增失效、不会复活。
        let revoke_needed = matches!(&req.status, Some(st) if *st != UserStatus::Active)
            || req.expires_at.is_some_and(|exp| exp <= Utc::now());
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            // B42-L4：锁用户行后读现邮箱/normalized，
            // 与并发 update_user 串行化（锁序用户行首步，
            // 与扣费/删用户一致）。
            let cur_row = sqlx::query(&ph(
                &format!(
                    "SELECT email, email_normalized, plan_id, expires_at FROM app_user WHERE id = ?{}",
                    for_update(self.dialect)
                ),
                self.dialect,
            ))
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
            let Some(cur_row) = cur_row else {
                return Ok(UpdateUserOutcome::NotFound);
            };
            let cur_email = r_opt_string(&cur_row, "email")?;
            // B44-L4/B45-M3：解绑/换套餐/复活的在飞
            // 影响见下 expires_revive/plan_transition。
            let cur_plan_id = r_opt_i64(&cur_row, "plan_id")?;
            let cur_expires_at = r_opt_i64(&cur_row, "expires_at")?;
            // B45-M3：过渡面收全——
            // ① 复活判定改为「现值已过期且新状态
            // 未过期」，含 clear_expires_at 与把
            // expires_at 延期到未来两路（旧版只认
            // clear，延期复活不递增凭据版本，过期
            // 前签发的播放地址随复活重新生效）；
            // 未过期用户延期/清到期不动版本。
            // ② 套餐变更（解绑、clear 与 plan_id
            // 同传值优先、换档）一律结束在飞租约
            // （旧版只认真解绑，降档后在飞租约按
            // 旧套餐并发额度播到租约过期）；同套餐
            // 重设不结束。升档同样结束、按新额度
            // 重新 acquire，口径统一不比额度大小。
            let now_epoch = epoch(Utc::now());
            let cur_expired = cur_expires_at.is_some_and(|exp| exp <= now_epoch);
            let new_expires_at = if req.expires_at.is_some() {
                req.expires_at.map(epoch)
            } else if req.clear_expires_at {
                None
            } else {
                cur_expires_at
            };
            let expires_revive = cur_expired
                && new_expires_at.is_none_or(|exp| exp > now_epoch);
            let new_plan_id = if req.plan_id.is_some() || req.clear_plan {
                req.plan_id
            } else {
                cur_plan_id
            };
            let plan_transition = new_plan_id != cur_plan_id;
            // 存量重复邮箱只有首行保留 email_normalized；
            // 邮箱未变时保留现值，无关编辑不撞唯一索引。
            let email_normalized = match &email {
                Some(e) if Some(e) == cur_email.as_ref() => {
                    r_opt_string(&cur_row, "email_normalized")?
                }
                Some(e) => normalize_email(Some(e)),
                None => None,
            };
            // B42-L11：挂套餐时锁套餐行验存在，与
            // delete_plan 的锁行计数串行化，不留悬空
            // plan_id（锁序用户→套餐；delete_plan 只锁
            // 套餐不锁用户，无反序）。
            if let Some(plan_id) = req.plan_id {
                let plan_exists: Option<i64> = sqlx::query_scalar(&ph(
                    &format!(
                        "SELECT id FROM plan WHERE id = ?{}",
                        for_update(self.dialect)
                    ),
                    self.dialect,
                ))
                .bind(plan_id)
                .fetch_optional(&mut *tx)
                .await?;
                if plan_exists.is_none() {
                    anyhow::bail!("validation: plan not found: {plan_id}");
                }
            }
            if (revoke_needed || expires_revive)
                && self
                    .has_play_credential_column(tx.conn_mut())
                    .await?
            {
                sets.push("play_credential_version = COALESCE(play_credential_version, 1) + 1");
            }
            let sql = format!("UPDATE app_user SET {} WHERE id = ?", sets.join(", "));
            let sql = ph(&sql, self.dialect);
            let mut q = sqlx::query(&sql);
            if let Some(v) = username {
                q = q.bind(v);
            }
            if let Some(v) = &req.display_name {
                q = q.bind(v.clone());
            }
            if email.is_some() || req.clear_email {
                q = q.bind(email);
                q = q.bind(email_normalized);
            }
            if let Some(v) = &phone {
                q = q.bind(v.clone());
            }
            if req.plan_id.is_some() || req.clear_plan {
                q = q.bind(req.plan_id);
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
            if let Some(v) = &remark {
                q = q.bind(v.clone());
            }
            if req.expires_at.is_some() || req.clear_expires_at {
                q = q.bind(req.expires_at.map(epoch));
            }
            let n = q
                .bind(epoch(Utc::now()))
                .bind(id)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            // MySQL 同值更新 rows_affected=0 不能判不存在；以
            // 事务内回查存在性为准（用户在检查后被并发删除时
            // 字段/积分都不应生效）。
            let exists: Option<i64> = sqlx::query_scalar(&ph(
                "SELECT id FROM app_user WHERE id = ?",
                self.dialect,
            ))
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
            if exists.is_none() {
                return Ok(UpdateUserOutcome::NotFound);
            }
            let _ = n;
            if points_delta != 0 {
                // 中15：积分增量与字段同事务——余额守卫不满足
                // 返回 InsufficientPoints 由外层回滚整批。
                let balance_cap = i64::MAX - points_delta.max(0);
                let changed = sqlx::query(&ph(
                    "UPDATE app_user SET points_balance = COALESCE(points_balance, 0) + ? WHERE id = ? AND COALESCE(points_balance, 0) >= ? AND COALESCE(points_balance, 0) <= ?",
                    self.dialect,
                ))
                .bind(points_delta)
                .bind(id)
                // 低4：守卫改 points_balance >= -delta，余额近
                // i64::MAX 时旧表达式 points_balance + delta
                // 先溢出报错而非返回 0 行。
                .bind(-points_delta)
                .bind(balance_cap)
                .execute(&mut *tx)
                .await?
                .rows_affected();
                if changed == 0 {
                    return Ok(UpdateUserOutcome::InsufficientPoints);
                }
                if let Some((actor, actor_role, ip)) = &points_audit {
                    let balance: i64 = sqlx::query_scalar::<_, Option<i64>>(&ph(
                        "SELECT points_balance FROM app_user WHERE id = ?",
                        self.dialect,
                    ))
                    .bind(id)
                    .fetch_one(&mut *tx)
                    .await?
                    .unwrap_or(0);
                    sqlx::query(&ph(
                        "INSERT INTO audit_log (actor, actor_role, action, object_type, object_id, before_json, after_json, ip_address, created_at) VALUES (?, ?, 'points.adjust', 'user', ?, NULL, ?, ?, ?)",
                        self.dialect,
                    ))
                    .bind(actor)
                    .bind(actor_role)
                    .bind(id.to_string())
                    .bind(
                        serde_json::json!({"delta": points_delta, "balance": balance})
                            .to_string(),
                    )
                    .bind(ip)
                    .bind(epoch(Utc::now()))
                    .execute(&mut *tx)
                    .await?;
                }
            }
            if revoke_needed {
                self.revoke_all_portal_sessions_tx(&mut tx, id, None)
                    .await?;
                self.end_active_playback_leases_tx(&mut tx, id).await?;
            } else if plan_transition {
                // B44-L4/B45-M3：只结束租约不吊销门户
                // 会话——用户仍可登录，新播放按变更后
                // 套餐额度重新 acquire。
                self.end_active_playback_leases_tx(&mut tx, id).await?;
            }
            // B42-L5：事务内回读更新后行并随提交返回——
            // 旧版提交后另查，用户被并发删除时返回
            // NotFound，调用方重试会二次调分。
            let row = sqlx::query(&ph(
                &format!("SELECT {USER_COLS} FROM app_user WHERE id = ?"),
                self.dialect,
            ))
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
            Ok::<UpdateUserOutcome, anyhow::Error>(UpdateUserOutcome::Updated(Box::new(
                row_to_user(&row)?,
            )))
        }
        .await;
        match result {
            Ok(outcome @ UpdateUserOutcome::Updated(_)) => {
                tx.commit().await?;
                Ok(outcome)
            }
            Ok(other) => {
                // NotFound / InsufficientPoints：回滚字段更新。
                tx.rollback().await?;
                Ok(other)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    /// 存量账号补设用户名与密码。用户名与现值相同或省略时保留现值。
    /// M-A（v0.1.19）：补设与凭据版本递增同一条 UPDATE（列存在
    /// 时），不再先改密码后单独 bump（bump 失败留旧地址有效）。
    pub async fn setup_account(
        &self,
        user_id: i64,
        username: Option<&str>,
        password_hash: &str,
    ) -> anyhow::Result<Option<UserAccount>> {
        self.setup_account_inner(user_id, username, password_hash, None)
            .await
    }

    /// setup 原子版（M-A）：补设 + bump + 吊销其他会话（保留
    /// `except_session`）+ 结束租约同一事务。
    pub async fn setup_account_and_revoke(
        &self,
        user_id: i64,
        username: Option<&str>,
        password_hash: &str,
        except_session: Option<i64>,
    ) -> anyhow::Result<Option<UserAccount>> {
        self.setup_account_inner(user_id, username, password_hash, Some(except_session))
            .await
    }

    async fn setup_account_inner(
        &self,
        user_id: i64,
        username: Option<&str>,
        password_hash: &str,
        revoke_except: Option<Option<i64>>,
    ) -> anyhow::Result<Option<UserAccount>> {
        // 低23：空密码哈希直接拒绝（写进去会让
        // account_setup_required 恒真又过不了补设守卫，永久卡死）。
        if password_hash.trim().is_empty() {
            anyhow::bail!("password_hash must not be empty");
        }
        let Some(cur) = self.get_user_account(user_id).await? else {
            return Ok(None);
        };
        let username = username
            .map(iptv_core::normalize_username)
            .filter(|v| !v.is_empty())
            .or_else(|| cur.user.username.clone().filter(|v| !v.trim().is_empty()));
        // B37-L18：用户名仍为空时拒绝写密码——旧版把
        // password_hash 写进去但 username 仍 NULL，账号
        // 恒 setup_required 且守卫可重复补设覆盖密码。
        if username.is_none() {
            anyhow::bail!("username required for account setup");
        }
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            let bump_sql = if self
                .has_play_credential_column(tx.conn_mut())
                .await?
            {
                ", play_credential_version = COALESCE(play_credential_version, 1) + 1"
            } else {
                ""
            };
            // 守卫：仅 account_setup_required（username 或密码缺失）
            // 时可用，条件写在 UPDATE 里防并发重复补设覆盖已设密码。
            // B42-L18：username='   '（纯空白）也算未
            // 补设——旧守卫只认 NULL/''，空白用户名账号
            // 补设恒 None 卡死。
            let n = sqlx::query(&ph(
                &format!(
                    "UPDATE app_user SET username = ?, password_hash = ?, updated_at = ?{bump_sql} WHERE id = ? AND (username IS NULL OR TRIM(username) = '' OR password_hash IS NULL OR password_hash = '')"
                ),
                self.dialect,
            ))
            .bind(username.clone())
            .bind(password_hash)
            .bind(epoch(Utc::now()))
            .bind(user_id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            let mut already_done = false;
            if n == 0 {
                // B-L8：MySQL 同哈希同秒更新 rows_affected=0
                // 与守卫未命中混淆——回查：账号已补设完成且
                // username/哈希与本次一致即视为成功，否则
                // 守卫未命中返回 false。B42-L18：同哈希
                // 重跑不再重复写审计/吊销（冷却不被重置）。
                let row = sqlx::query(&ph(
                    "SELECT username, password_hash FROM app_user WHERE id = ?",
                    self.dialect,
                ))
                .bind(user_id)
                .fetch_optional(&mut *tx)
                .await?;
                let done = match row {
                    Some(r) => {
                        r_opt_string(&r, "username")? == username
                            && r_opt_string(&r, "password_hash")?.as_deref()
                                == Some(password_hash)
                    }
                    None => false,
                };
                if !done {
                    return Ok(false);
                }
                already_done = true;
            }
            if already_done {
                return Ok(true);
            }
            if let Some(except) = revoke_except {
                self.revoke_all_portal_sessions_tx(&mut tx, user_id, except)
                    .await?;
                self.end_active_playback_leases_tx(&mut tx, user_id).await?;
            }
            // A32-L4：补设审计与补设同事务——旧版 handler
            // 事后写审计，写失败则 Token 24h 冷却永不生效
            // （fail-open）。审计行即冷却判定依据，必须原子。
            sqlx::query(&ph(
                "INSERT INTO audit_log (actor, actor_role, action, object_type, object_id, before_json, after_json, ip_address, created_at) VALUES (?, 'portal', 'user.account_setup', 'user', ?, NULL, NULL, NULL, ?)",
                self.dialect,
            ))
            .bind(format!("user:{user_id}"))
            .bind(user_id.to_string())
            .bind(epoch(Utc::now()))
            .execute(&mut *tx)
            .await?;
            Ok::<bool, anyhow::Error>(true)
        }
        .await;
        match result {
            Ok(true) => tx.commit().await?,
            Ok(false) => {
                tx.rollback().await?;
                return Ok(None);
            }
            Err(e) => {
                let _ = tx.rollback().await;
                return Err(e);
            }
        }
        self.get_user_account(user_id).await
    }

    /// 改密/管理员重置：密码与凭据版本递增同一条 UPDATE（M-A，
    /// v0.1.19），bump 不再单独一步失败留旧地址有效。
    pub async fn set_user_password_hash(
        &self,
        user_id: i64,
        password_hash: &str,
    ) -> anyhow::Result<bool> {
        self.set_user_password_hash_inner(user_id, password_hash, None)
            .await
    }

    /// 改密原子版（M-A）：改密 + bump + 吊销会话（保留
    /// `except_session`，管理员重置传 None）+ 结束租约同一事务。
    pub async fn set_user_password_hash_and_revoke(
        &self,
        user_id: i64,
        password_hash: &str,
        except_session: Option<i64>,
    ) -> anyhow::Result<bool> {
        self.set_user_password_hash_inner(user_id, password_hash, Some(except_session))
            .await
    }

    async fn set_user_password_hash_inner(
        &self,
        user_id: i64,
        password_hash: &str,
        revoke_except: Option<Option<i64>>,
    ) -> anyhow::Result<bool> {
        if password_hash.trim().is_empty() {
            anyhow::bail!("password_hash must not be empty");
        }
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            let bump_sql = if self.has_play_credential_column(tx.conn_mut()).await? {
                ", play_credential_version = COALESCE(play_credential_version, 1) + 1"
            } else {
                ""
            };
            let n = sqlx::query(&ph(
                &format!(
                    "UPDATE app_user SET password_hash = ?, updated_at = ?{bump_sql} WHERE id = ?"
                ),
                self.dialect,
            ))
            .bind(password_hash)
            .bind(epoch(Utc::now()))
            .bind(user_id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if n == 0 {
                // 低14（v0.1.27）：MySQL 同哈希同秒更新
                // rows_affected=0——以行存在性判定，不误报
                // 用户不存在（吊销/结束租约仍须执行）。
                let exists: Option<i64> =
                    sqlx::query_scalar(&ph("SELECT id FROM app_user WHERE id = ?", self.dialect))
                        .bind(user_id)
                        .fetch_optional(&mut *tx)
                        .await?;
                if exists.is_none() {
                    return Ok(false);
                }
            }
            if let Some(except) = revoke_except {
                self.revoke_all_portal_sessions_tx(&mut tx, user_id, except)
                    .await?;
                self.end_active_playback_leases_tx(&mut tx, user_id).await?;
            }
            Ok::<bool, anyhow::Error>(true)
        }
        .await;
        match result {
            Ok(done) => {
                if done {
                    tx.commit().await?;
                } else {
                    tx.rollback().await?;
                }
                Ok(done)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    /// 自定义订阅 Token：递增 version，使旧订阅与已签发播放地址失效。
    /// 唯一冲突原样返回，由 API 映射 409；绝不记录 Token 明文。
    /// A-L4（v0.1.31 审计）：最近一次无密码补设审计时刻
    /// （user.account_setup），Token 修改冷却期判定用。
    pub async fn latest_account_setup_at(&self, user_id: i64) -> anyhow::Result<Option<i64>> {
        let v: Option<i64> = sqlx::query_scalar(&ph(
            "SELECT MAX(created_at) FROM audit_log WHERE action = 'user.account_setup' AND object_type = 'user' AND object_id = ?",
            self.dialect,
        ))
        .bind(user_id.to_string())
        .fetch_one(&self.pool)
        .await?;
        Ok(v)
    }

    pub async fn set_subscription_token(
        &self,
        user_id: i64,
        token: &str,
    ) -> anyhow::Result<Option<UserAccount>> {
        // B42-L19：store 层校验 Token 格式，不只靠 handler。
        if !iptv_core::validate_subscription_token(token) {
            anyhow::bail!("invalid subscription token format");
        }
        // B42-L5：更新+回读同事务，提交后被删不再
        // 返回 None 诱发重试二次递增 version。
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            sqlx::query(&ph(
                "UPDATE app_user SET subscription_token = ?, subscription_token_version = COALESCE(subscription_token_version, 1) + 1, updated_at = ? WHERE id = ?",
                self.dialect,
            ))
            .bind(token)
            .bind(epoch(Utc::now()))
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
            let row = sqlx::query(&ph(
                &format!("SELECT {USER_COLS} FROM app_user WHERE id = ?"),
                self.dialect,
            ))
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
            match row {
                Some(r) => Ok(Some(row_to_account(&r)?)),
                None => Ok::<Option<UserAccount>, anyhow::Error>(None),
            }
        }
        .await;
        match result {
            Ok(account) => {
                tx.commit().await?;
                Ok(account)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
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
