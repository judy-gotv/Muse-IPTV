//! 管理后台 API（开发文档 §5.2 / §5.3 / §3.2）。
//!
//! 权限矩阵（§5.3）在服务端校验，前端仅做展示差异；所有写操作写审计日志
//! （操作者、对象、变更前后快照，§3.2）。
// 作者: Passwd Word

use crate::{masked, ok, AdminAuth, ApiError, ApiResult, AppState};
use axum::extract::{ConnectInfo, Multipart, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{Duration, Utc};
use iptv_auth::{
    generate_totp_secret, hash_password_async, verify_password_async, Argon2Outcome, Totp,
};
use iptv_core::{mirror_logo_if_configured, S3Config, LOGO_MIRROR_PER_SYNC};
use iptv_dto::{
    AdminLoginRequest, AdminRole, AdminUser, AppUser, AuditLog, BatchChannelsResult,
    BatchDeleteChannelsRequest, BatchMoveChannelsRequest, Channel, ChannelEndpoint, ChannelGroup,
    CreateAdminRequest, CreateAdminResponse, CreateChannelRequest, CreateEpgSourceRequest,
    CreateGroupRequest, CreatePlanRequest, CreateSourceRequest, CreateUserRequest,
    DistributePointsRequest, EpgSource, ErrorCode, ImportGroupsRequest, ImportGroupsResult,
    PageQuery, Paged, Plan, PlaylistSource, ResetUserPasswordRequest, SourceGroupCount,
    StatsOverview, SubscriptionTokenResponse, SyncDiff, SyncLog, SystemSetting, UpdateAdminRequest,
    UpdateChannelRequest, UpdateEpgSourceRequest, UpdateGroupRequest, UpdatePlanRequest,
    UpdateSettingsRequest, UpdateSourceRequest, UpdateUserRequest, UploadM3uRequest,
    UploadTaskCreated, UploadTaskProgress, UploadTaskStatus, MAX_BATCH_CHANNEL_IDS,
    MAX_POINTS_DELTA,
};
use iptv_store::{NewAuditLog, Store};
use std::future::Future;
use std::sync::Arc;

fn require(admin: &AdminAuth, ok_roles: &[AdminRole], what: &str) -> Result<(), ApiError> {
    if ok_roles.contains(&admin.role) {
        Ok(())
    } else {
        Err(ApiError::new(
            ErrorCode::Forbidden,
            format!("role {:?} cannot {what}", admin.role),
        ))
    }
}

/// H-2（v0.1.20）权限矩阵读侧脱敏：Support/Readonly 不可读用户
/// PII 与上游地址明文。用户列表/详情对低权限角色保留运营字段
/// （id/用户名/状态/到期），清掉邮箱/电话/备注/积分与订阅
/// Token 脱敏串；Operator 起才看明文。
fn redact_user_pii(role: &AdminRole, user: &mut AppUser) {
    if role.can_read_user_pii() {
        return;
    }
    user.email = None;
    user.phone = None;
    user.remark = None;
    user.points_balance = 0;
    user.subscription_token_masked = "****".to_string();
}

/// H-2：订阅源对无上游地址读权限的角色（Readonly；Support 本就
/// 无源读权限）脱敏 URL/EPG URL/http_headers 与可能含 URL 的
/// last_error，只留名称/状态/同步时间等运营字段。
fn redact_source_urls(role: &AdminRole, source: &mut PlaylistSource) {
    if role.can_read_upstream_urls() {
        return;
    }
    if source.url.is_some() {
        source.url = Some("***".to_string());
    }
    if source.epg_url.is_some() {
        source.epg_url = Some("***".to_string());
    }
    source.http_headers = serde_json::json!({});
    source.last_error = None;
}

/// 低5（v0.1.27）：源审计 JSON 脱敏——http_headers 值与
/// URL 内嵌凭证不进 audit_log（审计可读角色更广），只留
/// 头名与脱敏 URL。PlaylistSource/EpgSource 共用。
fn audit_source_json<T: serde::Serialize>(source: &T) -> serde_json::Value {
    let mut v = serde_json::to_value(source).unwrap_or_default();
    if let Some(obj) = v.as_object_mut() {
        if let Some(headers) = obj.get_mut("http_headers") {
            if let Some(map) = headers.as_object_mut() {
                for (_, val) in map.iter_mut() {
                    *val = serde_json::Value::String("***".to_string());
                }
            }
        }
        for key in ["url", "epg_url"] {
            if let Some(serde_json::Value::String(u)) = obj.get_mut(key) {
                *u = iptv_core::redact_url_for_log(u);
            }
        }
    }
    v
}

/// H-2：EPG 源 URL 同款脱敏。
fn redact_epg_source_url(role: &AdminRole, source: &mut EpgSource) {
    if !role.can_read_upstream_urls() {
        source.url = "***".to_string();
    }
}

/// m9 台标转存（频道创建 / M3U 上传共用）：未配置存储时直接返回；
/// 单张转存失败只记日志、保留直链；成功才写回 `logo_url` 并更新
/// 传入的频道对象（创建接口的返回体随之是转存后地址）。
async fn mirror_channel_logos(state: &Arc<AppState>, channels: &mut [Channel]) {
    let Some(cfg) = S3Config::from_env() else {
        return;
    };
    // C32-M6：并发 4 + 整批总预算 120 秒——旧版串行逐张
    // （单张最长约 110 秒）200 张可占上传许可数小时。
    // 超预算未完成的保留直链，下轮同步再转。
    // C35-M6（admin 部分）：① 同 URL 多频道只转存一次、
    // 结果回写全部频道（旧版只更新首频道，其余永久直链）；
    // ② 轮转游标——每批从上批结束位置继续选，尾部不再
    // 永远排在 200 上限之后；③ 单张 30 秒超时——前 4 张
    // 慢台标（单张上限 60 秒）不再吃光整批预算饿死尾部。
    let mut by_url: std::collections::HashMap<String, Vec<i64>> = std::collections::HashMap::new();
    let mut ordered_urls: Vec<String> = Vec::new();
    for ch in channels.iter() {
        let Some(logo_url) = ch.logo_url.clone() else {
            continue;
        };
        if logo_url.trim().is_empty() {
            continue;
        }
        let entry = by_url.entry(logo_url.clone()).or_default();
        if entry.is_empty() {
            ordered_urls.push(logo_url);
        }
        entry.push(ch.id);
    }
    if ordered_urls.is_empty() {
        return;
    }
    static LOGO_CURSOR: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let start = LOGO_CURSOR.load(std::sync::atomic::Ordering::Relaxed) % ordered_urls.len();
    let take = LOGO_MIRROR_PER_SYNC.min(ordered_urls.len());
    let mut jobs: Vec<(String, Vec<i64>)> = Vec::with_capacity(take);
    for i in 0..take {
        let url = ordered_urls[(start + i) % ordered_urls.len()].clone();
        let ids = by_url.get(&url).cloned().unwrap_or_default();
        jobs.push((url, ids));
    }
    LOGO_CURSOR.store(start + take, std::sync::atomic::Ordering::Relaxed);
    let sem = Arc::new(tokio::sync::Semaphore::new(4));
    let mut set = tokio::task::JoinSet::new();
    for (logo_url, ids) in jobs {
        let cfg = cfg.clone();
        let sem = sem.clone();
        set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            let result = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                mirror_logo_if_configured(Some(&cfg), &logo_url),
            )
            .await
            .unwrap_or_else(|_| {
                tracing::warn!("logo mirror single-logo budget exceeded, kept direct");
                Ok(None)
            });
            (logo_url, ids, result)
        });
    }
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(120);
    let mut done: std::collections::HashMap<i64, (String, String)> =
        std::collections::HashMap::new();
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            set.abort_all();
            tracing::warn!("logo mirror batch budget exceeded, remaining kept direct");
            break;
        }
        match tokio::time::timeout(remaining, set.join_next()).await {
            Ok(Some(Ok((src_url, ids, Ok(Some(new_url)))))) => {
                for id in ids {
                    done.insert(id, (src_url.clone(), new_url.clone()));
                }
            }
            Ok(Some(Ok((_, _, Ok(None))))) => {}
            Ok(Some(Ok((_, ids, Err(e))))) => {
                tracing::warn!("logo mirror channels {ids:?} failed: {e:#}");
            }
            Ok(Some(Err(e))) => {
                tracing::warn!("logo mirror task failed: {e}");
            }
            Ok(None) => break,
            Err(_) => {
                set.abort_all();
                tracing::warn!("logo mirror batch budget exceeded, remaining kept direct");
                break;
            }
        }
    }
    // C35-M6：写回段 30 秒预算——DB 慢时不无限拖住上传
    // 任务，未写回的保留直链下轮再转。
    let write_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    for ch in channels.iter_mut() {
        if let Some((src_url, new_url)) = done.get(&ch.id) {
            if tokio::time::Instant::now() >= write_deadline {
                tracing::warn!("logo mirror writeback budget exceeded, remaining kept direct");
                break;
            }
            // C37-M3：条件写回——转存期间台标已被改动
            // 则不盖回，返回体也不谎报已转存。
            match state
                .store
                .update_channel_logo_urls_if_current(&[ch.id], src_url, new_url)
                .await
            {
                Ok(n) if n > 0 => ch.logo_url = Some(new_url.clone()),
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!("update logo url channel {} failed: {e:#}", ch.id);
                }
            }
        }
    }
}

// 审计 helper 有意保留 8 个位置参数：一条审计记录的字段缺一不可，
// 调用点全部同形，改 struct 反而让 13 处调用更难读。
#[allow(clippy::too_many_arguments)]
async fn audit(
    state: &Arc<AppState>,
    admin: &AdminAuth,
    action: &str,
    object_type: &str,
    object_id: &str,
    before: Option<serde_json::Value>,
    after: Option<serde_json::Value>,
    ip: Option<&str>,
) {
    // 中1（v0.1.26）：审计写失败留日志+指标，不再静默吞。
    crate::write_audit_logged(
        state,
        &NewAuditLog {
            actor: admin.username.clone(),
            actor_role: Some(format!("{:?}", admin.role)),
            action: action.to_string(),
            object_type: object_type.to_string(),
            object_id: object_id.to_string(),
            before_json: before,
            after_json: after,
            ip_address: ip.map(|s| s.to_string()),
        },
    )
    .await;
}

/// A37-L5：带直连对端——转发头只在对端可信（内网/
/// 网关）时采信，公网直连伪造 XFF 不再进审计 IP。
fn ip_of(headers: &HeaderMap, peer: Option<std::net::SocketAddr>) -> Option<String> {
    crate::client_ip(headers, peer)
}

/// 占位符按方言改写（PG $1..$n，其余 ?）——handler 内直连 SQL
/// 用，与 store 的 `ph` 同规则。
fn ph(sql: &str, dialect: iptv_store::Dialect) -> String {
    if dialect != iptv_store::Dialect::Postgres {
        return sql.to_string();
    }
    let mut out = String::with_capacity(sql.len());
    let mut n = 0;
    for ch in sql.chars() {
        if ch == '?' {
            n += 1;
            out.push_str(&format!("${n}"));
        } else {
            out.push(ch);
        }
    }
    out
}

/// 中1：批量分发积分 + 审计同事务（同上 fail-closed）。
/// 低8（v0.1.27）：手工 BEGIN 改走 store WriteTx（SQLite
/// BUSY 总预算）；低4：分发 UPDATE 带余额 cap，任一用户
/// 余额近 i64::MAX 时整批拒绝（与 store distribute 同口径）。
async fn distribute_points_with_audit(
    state: &Arc<AppState>,
    admin: &AdminAuth,
    amount: i64,
    ip: Option<&str>,
) -> Result<u64, ApiError> {
    let dialect = state.store.dialect();
    let mut tx = iptv_store::WriteTx::begin(state.store.pool(), dialect)
        .await
        .map_err(ApiError::from)?;
    let result = async {
        let balance_cap = i64::MAX - amount;
        let over: i64 = sqlx::query_scalar(&ph(
            "SELECT COUNT(*) FROM app_user WHERE points_balance > ?",
            dialect,
        ))
        .bind(balance_cap)
        .fetch_one(&mut *tx)
        .await
        .map_err(anyhow::Error::from)?;
        if over > 0 {
            anyhow::bail!("distribute refused: {over} user(s) balance near i64 max");
        }
        let n = sqlx::query(&ph(
            "UPDATE app_user SET points_balance = points_balance + ?, updated_at = ? WHERE points_balance <= ?",
            dialect,
        ))
        .bind(amount)
        .bind(Utc::now().timestamp())
        .bind(balance_cap)
        .execute(&mut *tx)
        .await
        .map_err(anyhow::Error::from)?
        .rows_affected();
        sqlx::query(&ph(
            "INSERT INTO audit_log (actor, actor_role, action, object_type, object_id, before_json, after_json, ip_address, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            dialect,
        ))
        .bind(&admin.username)
        .bind(format!("{:?}", admin.role))
        .bind("points.distribute")
        .bind("user")
        .bind("all")
        .bind(Option::<String>::None)
        .bind(serde_json::json!({ "amount": amount, "distributed_to": n }).to_string())
        .bind(ip.map(|v| v.to_string()))
        .bind(Utc::now().timestamp())
        .execute(&mut *tx)
        .await
        .map_err(anyhow::Error::from)?;
        Ok::<u64, anyhow::Error>(n)
    }
    .await;
    match result {
        Ok(n) => {
            if let Err(e) = tx.commit().await {
                state
                    .metrics
                    .audit_write_failures
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return Err(ApiError::from(e));
            }
            Ok(n)
        }
        Err(e) => {
            let _ = tx.rollback().await;
            state
                .metrics
                .audit_write_failures
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            tracing::error!("points distribute+audit tx failed: {e:#}");
            Err(ApiError::from(e))
        }
    }
}

/// 低8（v0.1.26）：用户字符串字段长度校验（建/改共用）。
/// A44-L10：locale/theme 一并校验——旧版 update_user 的
/// locale/theme、create_user 的 locale 无长度校验，可写
/// 近 body 上限入库存审计。locale 须可规范化、theme 须
/// 为 system/light/dark（与门户 patch_settings 同口径）。
fn validate_user_field_lengths(
    display_name: Option<&str>,
    email: Option<&str>,
    phone: Option<&str>,
    remark: Option<&str>,
    locale: Option<&str>,
    theme: Option<&str>,
) -> Result<(), ApiError> {
    let too_long = |v: Option<&str>, max: usize| v.is_some_and(|s| s.chars().count() > max);
    if locale.is_some_and(|l| !l.trim().is_empty() && iptv_i18n::normalize_locale(l).is_none())
        || theme.is_some_and(|t| !matches!(t, "system" | "light" | "dark"))
    {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "locale or theme invalid",
        ));
    }
    // A42-L14：display_name 另拒控制/bidi 字符。
    if display_name.is_some_and(|n| !crate::display_name_ok(n))
        || too_long(display_name, 200)
        || too_long(email, 254)
        || too_long(phone, 32)
        || too_long(remark, 500)
        || too_long(locale, 35)
        || too_long(theme, 32)
    {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "user field too long",
        ));
    }
    Ok(())
}

/// A42-L8/L9：管理员敏感动作限流（hash 路径/Token 查看，
/// 30 次/分钟/管理员/动作类）。
fn check_admin_action_limit(
    state: &Arc<AppState>,
    admin: &AdminAuth,
    action: &str,
) -> Result<(), ApiError> {
    if state
        .admin_action_limiter
        .check(&format!("admin-action:{action}:{}", admin.admin_id))
    {
        Ok(())
    } else {
        Err(ApiError::new(ErrorCode::RateLimited, "too many requests"))
    }
}

/// 低9：邮箱规范化（trim+小写），空串视为无邮箱。
fn normalize_email(raw: Option<&str>) -> Option<String> {
    raw.map(|e| e.trim().to_ascii_lowercase())
        .filter(|e| !e.is_empty())
}

/// A37-M2：管理员建/改用户邮箱与注册同口径——限
/// ASCII、无空白/控制字符、含 @、≤254。非 ASCII
/// 变体邮箱与他人邮箱折叠碰撞，是 known-good 投毒
/// 与账号混淆源头；存量非 ASCII 邮箱不改时不受影响
/// （update 只在提交新邮箱时校验，登录照常）。
fn email_format_ok(email: &str) -> bool {
    email.len() <= 254
        && email.contains('@')
        && email.is_ascii()
        && !email.chars().any(|c| c.is_whitespace() || c.is_control())
}

// ---------------------------------------------------------------------------
// 管理员登录（§5.1：Argon2 + 强制 TOTP）
// ---------------------------------------------------------------------------

/// POST /api/v1/admin/auth/login
/// GET /api/v1/admin/me：当前管理员（N3-F9 角色刷新，UI 不再只靠
/// 登录时 Cookie 说谎）。
#[utoipa::path(get, path = "/api/v1/admin/me", tag = "admin", responses((status = 200, description = "ok")))]
pub async fn admin_me(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
) -> ApiResult<serde_json::Value> {
    let me = state
        .store
        .get_admin_by_id(admin.admin_id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(ErrorCode::Unauthorized, "admin not found"))?;
    ok(serde_json::to_value(me).unwrap_or_default())
}

#[utoipa::path(post, path = "/api/v1/admin/auth/login", tag = "admin", request_body = AdminLoginRequest, responses((status = 200, description = "ok，下发 iptv_admin_sid Cookie")))]
pub async fn login(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<AdminLoginRequest>,
) -> Result<axum::response::Response, ApiError> {
    // m25：拿不到客户端 IP 时无法按 IP 限流，直接拒绝，不落 "unknown" 桶。
    let Some(ip) = crate::client_ip(&headers, Some(peer)) else {
        return Err(ApiError::new(
            ErrorCode::RateLimited,
            "client ip unavailable",
        ));
    };
    // M2：按“账号 + IP”复合 key 计（5/分钟）+ 按 IP 聚合（30/分钟），
    // 不再三类登录共用一个 "unknown" 桶。
    // 中7（v0.1.26）：管理员入口用自己的 IP 聚合桶 + 账号失败桶。
    // 中1（v0.1.27）：账号失败桶不再硬拦截（分布式刷满可
    // 锁死超管登录+存在性预言机），只作渐进延迟依据。
    // A-L5：管理员用户名规范化（trim+小写）后查库；存量
    // 非规范名回退原样查一次，不锁死老管理员。
    // A42-H1：超长用户名不做小写拷贝/NFKD，fold 走哈希
    // 桶键且只算一次。
    let username_trimmed = req.username.trim();
    let normalized_username = if username_trimmed.len() > 254 {
        username_trimmed.to_string()
    } else {
        username_trimmed.to_ascii_lowercase()
    };
    let folded = crate::fold_login_identifier(&normalized_username);
    let acct_key = crate::account_fail_key_folded("admin", &folded);
    let exact_key = crate::known_good_exact_key("admin", &normalized_username);
    let limit_key = format!("admin-login:{folded}:{ip}");
    if !crate::check_login_limit(&state, &state.admin_login_ip_limiter, &ip, &limit_key) {
        return Err(ApiError::new(ErrorCode::RateLimited, "too many requests"));
    }
    if req.username.len() > 254 || req.password.len() > 1024 {
        let Some(_permit) =
            crate::begin_account_attempt(&state, &acct_key, &exact_key, &ip, None).await
        else {
            return Err(ApiError::new(ErrorCode::RateLimited, "too many requests"));
        };
        iptv_auth::verify_dummy_password_async(&req.password).await;
        crate::record_account_failure(&state, &acct_key).await;
        crate::audit_login_failure(&state, "admin", &normalized_username, &ip).await;
        return Err(ApiError::new(
            ErrorCode::AdminAuthFailed,
            "invalid username or password",
        ));
    }
    let mut found = state
        .store
        .find_admin_by_username(&normalized_username)
        .await
        .map_err(ApiError::from)?;
    if found.is_none() && normalized_username != req.username {
        found = state
            .store
            .find_admin_by_username(&req.username)
            .await
            .map_err(ApiError::from)?;
    }
    let Some((admin, password_hash, totp_secret)) = found else {
        let Some(_permit) =
            crate::begin_account_attempt(&state, &acct_key, &exact_key, &ip, None).await
        else {
            return Err(ApiError::new(ErrorCode::RateLimited, "too many requests"));
        };
        // 中5（v0.1.26）/A42-M5：过载时未知管理员与真实
        // 管理员同回 503 且同时长（等满 1 秒）。
        if iptv_auth::argon2_is_overloaded() {
            iptv_auth::argon2_overload_wait().await;
            return Err(crate::argon2_overloaded());
        }
        // N12：用户不存在也烧固定成本再返回，拉平与“用户存在”
        // 路径的耗时，否则可用响应时间差枚举管理员用户名。
        // M-K（v0.1.19）：不占 Argon2 许可。
        iptv_auth::verify_dummy_password_async(&req.password).await;
        // 中1：未知管理员同记失败桶同延迟。
        crate::record_account_failure(&state, &acct_key).await;
        crate::audit_login_failure(&state, "admin", &normalized_username, &ip).await;
        return Err(ApiError::new(
            ErrorCode::AdminAuthFailed,
            "invalid username or password",
        ));
    };
    // A32-M2：同 ident 桶（见 lib.rs），许可持有跨密码
    // 与 TOTP 校验。
    let Some(_attempt_permit) =
        crate::begin_account_attempt(&state, &acct_key, &exact_key, &ip, Some(admin.id)).await
    else {
        return Err(ApiError::new(ErrorCode::RateLimited, "too many requests"));
    };
    let totp_key = crate::totp_fail_id_key(admin.id);
    match verify_password_async(&password_hash, &req.password).await {
        Argon2Outcome::Ok(true) => {}
        Argon2Outcome::Ok(false) => {
            crate::record_account_failure(&state, &acct_key).await;
            crate::audit_login_failure(&state, "admin", &normalized_username, &ip).await;
            return Err(ApiError::new(
                ErrorCode::AdminAuthFailed,
                "invalid username or password",
            ));
        }
        // 信号量满：返回 503（不伪装成密码错误）。
        Argon2Outcome::Overloaded => return Err(crate::argon2_overloaded()),
    }
    // TOTP 门：以 totp_enabled（是否已启用）为准，不以 secret 是否存在为准。
    // create_admin 在 totp_required 时当场 stage 密钥，secret 从一开始就非 NULL；
    // 若仍按 secret 判 pending，刚建好的管理员在首次配给前会被码挡住而锁死。
    // A42-L12：TOTP 校验串行化（known-good 优先通道不持
    // 账号串行许可时，TOTP 猜测此前可并行）；许可持有到
    // 验码结束。待验证态带码同理，无码放行不取。
    let _totp_permit = if admin.totp_enabled
        || (admin.totp_required && req.totp_code.as_deref().is_some_and(|c| !c.is_empty()))
    {
        // A44-L13：等待队列有界。
        match crate::acquire_keyed_bounded(
            &state,
            &state.account_verify_semaphores,
            &format!("admin-totp-serial:{}", admin.id),
            1,
            std::time::Duration::from_secs(15),
        )
        .await
        {
            Some(permit) => Some(permit),
            None => return Err(ApiError::new(ErrorCode::RateLimited, "too many requests")),
        }
    } else {
        None
    };
    if admin.totp_enabled {
        // 已启用：必须校验码。
        let Some(secret) = totp_secret else {
            return Err(ApiError::new(
                ErrorCode::AdminAuthFailed,
                "invalid username or password",
            ));
        };
        let code = req.totp_code.as_deref().unwrap_or("");
        let totp = Totp::new(&secret).ok_or_else(|| {
            ApiError::new(ErrorCode::AdminAuthFailed, "invalid username or password")
        })?;
        // A-M2：TOTP 独立失败桶指数前置延迟（串行许可内）。
        crate::totp_fail_predelay(&state, &totp_key).await;
        // 低2 重放防护 + 低13 阶段不区分：TOTP 错与密码错同
        // 错误码同文案，并记账号失败桶。A-L10：重放按账号记。
        if !totp.verify_once_for(&format!("admin:{}", admin.id), code, iptv_auth::now_unix()) {
            crate::record_account_failure(&state, &totp_key).await;
            crate::record_account_failure(&state, &acct_key).await;
            crate::audit_login_failure(&state, "admin", &normalized_username, &ip).await;
            return Err(ApiError::new(
                ErrorCode::AdminAuthFailed,
                "invalid username or password",
            ));
        }
    } else if admin.totp_required {
        // 待验证态：密钥已 stage 但尚未启用。带码且校验通过 → 当场启用；
        // 不带码 → 放行密码登录并写审计（绝不锁死账号）；带错码 → 401，
        // 但密码登录本身不受影响（下次不带码即可登录）。
        match (
            totp_secret.as_deref(),
            req.totp_code.as_deref().filter(|c| !c.is_empty()),
        ) {
            (Some(secret), Some(code)) => {
                let totp = Totp::new(secret).ok_or_else(|| {
                    ApiError::new(ErrorCode::AdminAuthFailed, "invalid username or password")
                })?;
                crate::totp_fail_predelay(&state, &totp_key).await;
                // A35-L5：先消费码再启用——旧版先验不消费，
                // 并发两请求同码都过验、双双启用登录（重放
                // 竞态）。启用写库失败时码已消费，但待验证态
                // 可不带码登录或等下一码，不锁死（A32-L9 的
                // 重试便利让位于防重放）。
                if !totp.verify_once_for(
                    &format!("admin:{}", admin.id),
                    code,
                    iptv_auth::now_unix(),
                ) {
                    crate::record_account_failure(&state, &totp_key).await;
                    crate::record_account_failure(&state, &acct_key).await;
                    crate::audit_login_failure(&state, "admin", &normalized_username, &ip).await;
                    return Err(ApiError::new(
                        ErrorCode::AdminAuthFailed,
                        "invalid username or password",
                    ));
                }
                // A-L8：启用写库失败不再假成功放行——回 500
                // 让管理员重试（不带码或下一码，不锁死）。
                state
                    .store
                    .set_admin_totp(admin.id, secret)
                    .await
                    .map_err(ApiError::from)?;
            }
            _ => {
                // A42-L12：待验证态无码登录按管理员限速
                // （30 次/分钟，跨 IP 聚合）——pending 无
                // 期限本身需 staged_at 落库才能根治（store
                // 范围外），先钳频率+审计留痕。
                if !state
                    .admin_action_limiter
                    .check(&format!("admin-action:totp-pending:{}", admin.id))
                {
                    return Err(ApiError::new(ErrorCode::RateLimited, "too many requests"));
                }
                crate::write_audit_logged(
                    &state,
                    &NewAuditLog {
                        actor: req.username.clone(),
                        actor_role: Some(format!("{:?}", admin.role)),
                        action: "admin.login_totp_pending".to_string(),
                        object_type: "admin".to_string(),
                        object_id: admin.id.to_string(),
                        before_json: None,
                        after_json: Some(
                            serde_json::json!({"totp_required": admin.totp_required, "totp_provisioned": totp_secret.is_some()}),
                        ),
                        ip_address: Some(ip.clone()),
                    },
                )
                .await;
            }
        }
    }
    let exp = Utc::now() + Duration::hours(12);
    let cookie = crate::sign_admin_cookie(&state.config.admin_secret, admin.id, exp.timestamp());
    // A42-M1：known-good 登记与失败桶/复合桶清零只在提交
    // 用户名与存储用户名逐字一致时做（旧版无条件登记，
    // 变体账号登录可投毒受害者 fold 桶）。
    if normalized_username == admin.username {
        crate::reset_login_limit(&state, &limit_key);
        crate::reset_account_fail(&state, &acct_key);
        crate::mark_login_known_good(&state, &exact_key, &ip, admin.id);
    }
    crate::reset_account_fail(&state, &totp_key);
    // 低6（v0.1.26）：管理员登录成功写审计。
    audit(
        &state,
        &AdminAuth {
            admin_id: admin.id,
            username: admin.username.clone(),
            role: admin.role.clone(),
            peer: Some(peer),
        },
        "admin.login",
        "admin",
        &admin.id.to_string(),
        None,
        None,
        Some(&ip),
    )
    .await;
    let mut h = HeaderMap::new();
    h.insert(
        header::SET_COOKIE,
        // Path 必须是 /：API 在 /api/v1/admin/* 下，Path=/admin 时浏览器不会把 Cookie 发给 API。
        format!("iptv_admin_sid={cookie}; Path=/; HttpOnly; SameSite=Lax; Max-Age=43200")
            .parse()
            .unwrap(),
    );
    Ok((
        axum::http::StatusCode::OK,
        h,
        Json(iptv_dto::Envelope::ok(
            serde_json::json!({ "admin_id": admin.id, "role": admin.role }),
        )),
    )
        .into_response())
}

/// GET /api/v1/admin/stats/overview
#[utoipa::path(get, path = "/api/v1/admin/stats/overview", tag = "admin", responses((status = 200, description = "仪表盘总览（StatsOverview）")))]
pub async fn stats_overview(
    State(state): State<Arc<AppState>>,
    _admin: AdminAuth,
) -> ApiResult<StatsOverview> {
    let stats = state.store.stats_overview().await.map_err(ApiError::from)?;
    ok(stats)
}

// ---------------------------------------------------------------------------
// 用户（§3.2 / §5.1）
// ---------------------------------------------------------------------------

#[utoipa::path(get, path = "/api/v1/admin/users", tag = "admin", params(PageQuery), responses((status = 200, description = "用户列表，Paged<AppUser>")))]
pub async fn list_users(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    Query(page): Query<PageQuery>,
) -> ApiResult<Paged<AppUser>> {
    // A42-M4：后台列表同限长限流（低权限角色无限 LIKE
    // 扫此前不限流）+ page 钳制。
    if page.q.as_deref().is_some_and(|q| q.chars().count() > 64) {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "search query too long",
        ));
    }
    if !state
        .channel_search_limiter
        .check(&format!("admin-user-list:{}", admin.admin_id))
    {
        return Err(ApiError::new(ErrorCode::RateLimited, "too many requests"));
    }
    let mut users = state
        .store
        .list_users(&crate::clamp_page_query(&page), None)
        .await
        .map_err(ApiError::from)?;
    for user in &mut users.items {
        redact_user_pii(&admin.role, user);
    }
    ok(users)
}

#[utoipa::path(post, path = "/api/v1/admin/users", tag = "admin", request_body = CreateUserRequest, responses((status = 200, description = "新建用户（AppUser）")))]
pub async fn create_user(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> ApiResult<AppUser> {
    require(
        &admin,
        &[AdminRole::SuperAdmin, AdminRole::Operator],
        "create users",
    )?;
    // A44-L9：未知字段 422（传 points_delta 应为
    // points_balance 时不再静默建 0 积分用户）。
    let req: CreateUserRequest = crate::parse_body_strict(
        body,
        &[
            "username",
            "password",
            "display_name",
            "email",
            "phone",
            "plan_id",
            "points_balance",
            "locale",
            "remark",
            "expires_at",
        ],
    )?;
    let username = req
        .username
        .as_deref()
        .map(iptv_core::normalize_username)
        .filter(|v| !v.is_empty());
    if let Some(username) = &username {
        if !iptv_core::validate_username(username) {
            return Err(ApiError::with_key(
                ErrorCode::UnprocessableEntity,
                "errors.username-invalid",
                "username invalid",
                vec![],
            ));
        }
        if state
            .store
            .find_user_by_username(username)
            .await
            .map_err(ApiError::from)?
            .is_some()
        {
            return Err(ApiError::with_key(
                ErrorCode::Conflict,
                "errors.username-taken",
                "username already registered",
                vec![],
            ));
        }
    }
    if req.display_name.trim().is_empty() && username.is_none() {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "display_name required",
        ));
    }
    validate_user_field_lengths(
        Some(&req.display_name),
        req.email.as_deref(),
        req.phone.as_deref(),
        req.remark.as_deref(),
        req.locale.as_deref(),
        None,
    )?;
    // 低9：邮箱规范化后查重/入库。
    let email = normalize_email(req.email.as_deref());
    if let Some(email) = &email {
        if !email_format_ok(email) {
            return Err(ApiError::new(ErrorCode::ValidationFailed, "email invalid"));
        }
        if state
            .store
            .email_exists(email, None)
            .await
            .map_err(ApiError::from)?
        {
            return Err(ApiError::with_key(
                ErrorCode::Conflict,
                "errors.email-taken",
                "email already registered",
                vec![],
            ));
        }
    }
    let password_hash = match req.password.as_deref().filter(|p| !p.is_empty()) {
        Some(password) => {
            check_admin_action_limit(&state, &admin, "hash")?;
            if !crate::password_length_ok(password) {
                return Err(ApiError::with_key(
                    ErrorCode::UnprocessableEntity,
                    "errors.password-too-short",
                    "password must be at least 8 characters",
                    vec![],
                ));
            }
            Some(
                hash_password_async(password)
                    .await
                    .map_err(crate::argon2_error)?,
            )
        }
        None => None,
    };
    let mut req = req;
    req.username = username;
    req.email = email;
    req.phone = req
        .phone
        .as_ref()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    if req.display_name.trim().is_empty() {
        req.display_name = req.username.clone().unwrap_or_default();
    }
    req.password = None;
    // v0.1.11：积分余额不能为负（管理员建用户默认 0，除非明确设置）。
    // 低8（v0.1.26）：初始积分上限与单次增量上限一致，防天文数字入账。
    if let Some(p) = req.points_balance {
        if !(0..=MAX_POINTS_DELTA).contains(&p) {
            return Err(ApiError::new(
                ErrorCode::ValidationFailed,
                format!("points_balance must be between 0 and {MAX_POINTS_DELTA}"),
            ));
        }
    }
    let user = state
        .store
        .create_user(&req, password_hash.as_deref())
        .await
        .map_err(ApiError::from)?;
    audit(
        &state,
        &admin,
        "user.create",
        "user",
        &user.id.to_string(),
        None,
        Some(serde_json::to_value(&user).unwrap_or_default()),
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    ok(user)
}

#[utoipa::path(get, path = "/api/v1/admin/users/{id}", tag = "admin", responses((status = 200, description = "用户详情（AppUser）")))]
pub async fn get_user(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    Path(id): Path<i64>,
) -> ApiResult<AppUser> {
    let mut user = state
        .store
        .get_user(id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "user not found"))?;
    redact_user_pii(&admin.role, &mut user);
    ok(user)
}

#[utoipa::path(patch, path = "/api/v1/admin/users/{id}", tag = "admin", request_body = UpdateUserRequest, responses((status = 200, description = "更新用户（AppUser）")))]
pub async fn update_user(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(mut req): Json<UpdateUserRequest>,
) -> ApiResult<AppUser> {
    require(
        &admin,
        &[AdminRole::SuperAdmin, AdminRole::Operator],
        "update users",
    )?;
    if let Some(username) = req.username.as_deref().filter(|v| !v.trim().is_empty()) {
        let username = iptv_core::normalize_username(username);
        if !iptv_core::validate_username(&username) {
            return Err(ApiError::with_key(
                ErrorCode::UnprocessableEntity,
                "errors.username-invalid",
                "username invalid",
                vec![],
            ));
        }
        if let Some(existing) = state
            .store
            .find_user_by_username(&username)
            .await
            .map_err(ApiError::from)?
        {
            if existing.user.id != id {
                return Err(ApiError::with_key(
                    ErrorCode::Conflict,
                    "errors.username-taken",
                    "username already registered",
                    vec![],
                ));
            }
        }
    }
    validate_user_field_lengths(
        req.display_name.as_deref(),
        req.email.as_deref(),
        req.phone.as_deref(),
        req.remark.as_deref(),
        req.locale.as_deref(),
        req.theme.as_deref(),
    )?;
    // A44-L9：clear_* 与对应字段同传回 422（旧版值优先
    // 静默忽略 clear，调用方拼错仍假成功）。
    if (req.clear_email && req.email.is_some())
        || (req.clear_plan && req.plan_id.is_some())
        || (req.clear_expires_at && req.expires_at.is_some())
    {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "clear_* cannot be combined with the corresponding field",
        ));
    }
    // 低9：邮箱规范化后查重/入库（空串保持原语义：不改）。
    if let Some(email) = normalize_email(req.email.as_deref()) {
        if !email_format_ok(&email) {
            return Err(ApiError::new(ErrorCode::ValidationFailed, "email invalid"));
        }
        if state
            .store
            .email_exists(&email, Some(id))
            .await
            .map_err(ApiError::from)?
        {
            return Err(ApiError::with_key(
                ErrorCode::Conflict,
                "errors.email-taken",
                "email already registered",
                vec![],
            ));
        }
        req.email = Some(email);
    }
    // M-G（v0.1.19）：points_delta 先限幅再更新字段——超限直接
    // 400 且字段不生效（此前 adjust 在 update 之后失败会留半更新）。
    if let Some(delta) = req.points_delta {
        if !(-MAX_POINTS_DELTA..=MAX_POINTS_DELTA).contains(&delta) {
            return Err(ApiError::new(
                ErrorCode::ValidationFailed,
                format!("points_delta must be between -{MAX_POINTS_DELTA} and {MAX_POINTS_DELTA}"),
            ));
        }
    }
    let before = state.store.get_user(id).await.map_err(ApiError::from)?;
    // 中15（v0.1.26）：字段与积分增量同事务（update_user_with_points），
    // 余额不足整事务回滚，不留半更新。
    // 低2：points.adjust 审计与字段/积分同事务（delta=0 时
    // store 内不写审计）。
    let user = match state
        .store
        .update_user_with_points_audited(
            id,
            &req,
            (
                admin.username.clone(),
                Some(format!("{:?}", admin.role)),
                ip_of(&headers, admin.peer),
            ),
        )
        .await
        .map_err(ApiError::from)?
    {
        iptv_store::UpdateUserOutcome::Updated(u) => *u,
        iptv_store::UpdateUserOutcome::NotFound => {
            return Err(ApiError::new(ErrorCode::NotFound, "user not found"));
        }
        iptv_store::UpdateUserOutcome::InsufficientPoints => {
            return Err(ApiError::new(
                ErrorCode::ValidationFailed,
                "insufficient points",
            ));
        }
    };
    // A42-L4：停用/过期后订阅 known-good 缓存失效。
    if user.status != iptv_dto::UserStatus::Active {
        crate::forget_sub_token_good(&state, id);
    }
    // A44-M5：用户名/邮箱变更后失效旧标识 known-good
    // （id 绑定已挡复用，此处再清旧条目不留残余）。
    if let Some(before) = &before {
        for (old, new) in [
            (&before.username, &user.username),
            (&before.email, &user.email),
        ] {
            if old != new {
                if let Some(old) = old {
                    crate::forget_login_known_good(
                        &state,
                        &crate::known_good_exact_key("user", old),
                    );
                    crate::forget_login_known_good(
                        &state,
                        &crate::known_good_exact_key("user", &old.to_ascii_lowercase()),
                    );
                }
            }
        }
    }
    audit(
        &state,
        &admin,
        "user.update",
        "user",
        &id.to_string(),
        before.map(|u| serde_json::to_value(u).unwrap_or_default()),
        Some(serde_json::to_value(&user).unwrap_or_default()),
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    ok(user)
}

/// DELETE /api/v1/admin/users/{id}：删用户——store 层先吊销门户会话、
/// 结束播放实例，再删用户行。
#[utoipa::path(delete, path = "/api/v1/admin/users/{id}", tag = "admin", responses((status = 200, description = "ok")))]
pub async fn delete_user(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> ApiResult<serde_json::Value> {
    require(
        &admin,
        &[AdminRole::SuperAdmin, AdminRole::Operator],
        "delete users",
    )?;
    let before = state.store.get_user(id).await.map_err(ApiError::from)?;
    let deleted = state.store.delete_user(id).await.map_err(ApiError::from)?;
    if !deleted {
        return Err(ApiError::new(ErrorCode::NotFound, "user not found"));
    }
    crate::forget_sub_token_good(&state, id);
    // A44-M5：删用户失效其标识 known-good。
    if let Some(before) = &before {
        for ident in [&before.username, &before.email].into_iter().flatten() {
            crate::forget_login_known_good(&state, &crate::known_good_exact_key("user", ident));
            crate::forget_login_known_good(
                &state,
                &crate::known_good_exact_key("user", &ident.to_ascii_lowercase()),
            );
        }
    }
    audit(
        &state,
        &admin,
        "user.delete",
        "user",
        &id.to_string(),
        before.map(|u| serde_json::to_value(u).unwrap_or_default()),
        None,
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    ok(serde_json::json!({ "deleted": true }))
}

/// POST /api/v1/admin/users/points/distribute（v0.1.11）：批量分发积分——
/// 给全部用户各加 `amount` 点（不是只当前页；单用户加减改余额走
/// `PATCH /api/v1/admin/users/{id}` 的 `points_delta` 增量设定）。
/// 仅 SuperAdmin；`amount` 必须 > 0。返回 `{distributed_to, amount}`。
#[utoipa::path(post, path = "/api/v1/admin/users/points/distribute", tag = "admin", request_body = DistributePointsRequest, responses((status = 200, description = "批量分发积分（{distributed_to, amount}）")))]
pub async fn distribute_points(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> ApiResult<serde_json::Value> {
    require(&admin, &[AdminRole::SuperAdmin], "distribute points")?;
    // A44-L9：未知字段 422。
    let req: DistributePointsRequest = crate::parse_body_strict(body, &["amount"])?;
    // M-G（v0.1.19）：分发量限幅，防 i64 溢出转 REAL 污染全表。
    if !(1..=MAX_POINTS_DELTA).contains(&req.amount) {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            format!("amount must be between 1 and {MAX_POINTS_DELTA}"),
        ));
    }
    // 中1：分发+审计同事务 fail-closed（审计在事务内写）。
    let n = distribute_points_with_audit(
        &state,
        &admin,
        req.amount,
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await?;
    ok(serde_json::json!({ "distributed_to": n, "amount": req.amount }))
}

// ---------------------------------------------------------------------------
// 用户密码与订阅 Token 管理（v0.1.14；明文绝不进审计）
// ---------------------------------------------------------------------------

/// POST /api/v1/admin/users/{id}/password/reset：管理员重置用户密码。
#[utoipa::path(post, path = "/api/v1/admin/users/{id}/password/reset", tag = "admin", request_body = ResetUserPasswordRequest, responses((status = 200, description = "重置成功")))]
pub async fn reset_user_password(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(req): Json<ResetUserPasswordRequest>,
) -> ApiResult<serde_json::Value> {
    require(
        &admin,
        &[AdminRole::SuperAdmin, AdminRole::Operator],
        "reset user passwords",
    )?;
    if !crate::password_length_ok(&req.password) {
        return Err(ApiError::with_key(
            ErrorCode::UnprocessableEntity,
            "errors.password-too-short",
            "password must be at least 8 characters",
            vec![],
        ));
    }
    let Some(target_user) = state.store.get_user(id).await.map_err(ApiError::from)? else {
        return Err(ApiError::new(ErrorCode::NotFound, "user not found"));
    };
    check_admin_action_limit(&state, &admin, "hash")?;
    let password_hash = hash_password_async(&req.password)
        .await
        .map_err(crate::argon2_error)?;
    // M-A（v0.1.19）：重置 + bump + 吊销全部会话 + 结束租约
    // 同一事务。A37-L11：store 返回 false（查用户后被
    // 并发删除）不得假成功假审计、不得失效 known-good。
    let updated = state
        .store
        .set_user_password_hash_and_revoke(id, &password_hash, None)
        .await
        .map_err(ApiError::from)?;
    if !updated {
        return Err(ApiError::new(ErrorCode::NotFound, "user not found"));
    }
    // A35-L1/A42-M1：重置后失效该用户已知好 IP（精确键）。
    for ident in [&target_user.username, &target_user.email]
        .into_iter()
        .flatten()
    {
        crate::forget_login_known_good(&state, &crate::known_good_exact_key("user", ident));
        crate::forget_login_known_good(
            &state,
            &crate::known_good_exact_key("user", &ident.to_ascii_lowercase()),
        );
    }
    audit(
        &state,
        &admin,
        "user.password_reset",
        "user",
        &id.to_string(),
        None,
        None,
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    ok(serde_json::json!({ "updated": true }))
}

/// GET /api/v1/admin/users/{id}/subscription-token：有权限管理员查看
/// 订阅 Token。列表只脱敏；本接口仅 SuperAdmin/Operator。
#[utoipa::path(get, path = "/api/v1/admin/users/{id}/subscription-token", tag = "admin", responses((status = 200, description = "订阅 Token 与订阅地址")))]
pub async fn get_user_subscription_token(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> ApiResult<SubscriptionTokenResponse> {
    require(
        &admin,
        &[AdminRole::SuperAdmin, AdminRole::Operator],
        "view subscription tokens",
    )?;
    // A42-L9：Token 查看写审计限流，防灌审计表。
    check_admin_action_limit(&state, &admin, "token-view")?;
    let account = state
        .store
        .get_user_account(id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "user not found"))?;
    // 低6（v0.1.26）：明文 Token 查看写审计（只记动作，不记值）。
    audit(
        &state,
        &admin,
        "user.subscription_token_view",
        "user",
        &id.to_string(),
        None,
        None,
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    ok(super::me::subscription_response_with_peer(
        &state, &headers, &account, admin.peer,
    ))
}

/// POST /api/v1/admin/users/{id}/subscription-token/reset：随机重置。
#[utoipa::path(post, path = "/api/v1/admin/users/{id}/subscription-token/reset", tag = "admin", responses((status = 200, description = "重置后的订阅 Token 与订阅地址")))]
pub async fn reset_user_subscription_token(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> ApiResult<SubscriptionTokenResponse> {
    require(
        &admin,
        &[AdminRole::SuperAdmin, AdminRole::Operator],
        "reset subscription tokens",
    )?;
    let account = state
        .store
        .reset_subscription_token(id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "user not found"))?;
    // A42-L4：旧 Token known-good 缓存失效。
    crate::forget_sub_token_good(&state, id);
    audit(
        &state,
        &admin,
        "user.subscription_token_reset",
        "user",
        &id.to_string(),
        None,
        Some(serde_json::json!({
            "subscription_token_version": account.user.subscription_token_version
        })),
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    ok(super::me::subscription_response_with_peer(
        &state, &headers, &account, admin.peer,
    ))
}

/// TOTP 配给二维码（管理员双因素认证用）。
fn make_qr_png(url: &str) -> String {
    use qrcode::QrCode;
    let code = match QrCode::new(url.as_bytes()) {
        Ok(c) => c,
        Err(_) => return String::new(),
    };
    let image = code.render::<image::Luma<u8>>().build();
    let mut buf = Vec::new();
    if image::DynamicImage::ImageLuma8(image)
        .write_to(&mut std::io::Cursor::new(&mut buf), image::ImageFormat::Png)
        .is_err()
    {
        return String::new();
    }
    format!(
        "data:image/png;base64,{}",
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, buf)
    )
}

/// A42-L8：频道字段长度校验（旧版 create_channel 无校验，
/// 2MB 字段可入库进审计）。URL 类放宽到 2048。
fn validate_channel_field_lengths(
    name: Option<&str>,
    display_name: Option<&str>,
    tvg_id: Option<&str>,
    group_title: Option<&str>,
    logo_url: Option<&str>,
    play_url: Option<&str>,
    backup_url: Option<&str>,
) -> Result<(), ApiError> {
    let too_long = |v: Option<&str>, max: usize| v.is_some_and(|x| x.chars().count() > max);
    if too_long(name, 200)
        || too_long(display_name, 200)
        || too_long(tvg_id, 128)
        || too_long(group_title, 128)
        || too_long(logo_url, 2048)
        || too_long(play_url, 2048)
        || too_long(backup_url, 2048)
        || display_name.is_some_and(|n| !crate::display_name_ok(n))
    {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "channel field too long",
        ));
    }
    Ok(())
}

/// 后台频道列表查询：分页/关键词 + 按实际分组筛选。
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
pub struct AdminChannelListQuery {
    #[serde(default = "default_page_one")]
    pub page: u32,
    #[serde(default = "default_page_size_twenty")]
    pub page_size: u32,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub group: Option<String>,
}

fn default_page_one() -> u32 {
    1
}

fn default_page_size_twenty() -> u32 {
    20
}

#[utoipa::path(get, path = "/api/v1/admin/channels", tag = "admin", params(AdminChannelListQuery), responses((status = 200, description = "频道列表，Paged<Channel>")))]
pub async fn list_channels(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    Query(list): Query<AdminChannelListQuery>,
) -> ApiResult<Paged<Channel>> {
    // A42-M4：后台频道列表限长限流 + page 钳制（与门户同口径）。
    if list.q.as_deref().is_some_and(|q| q.chars().count() > 64)
        || list
            .group
            .as_deref()
            .is_some_and(|g| g.chars().count() > 128)
    {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "search query too long",
        ));
    }
    if !state
        .channel_search_limiter
        .check(&format!("admin-channel-list:{}", admin.admin_id))
    {
        return Err(ApiError::new(ErrorCode::RateLimited, "too many requests"));
    }
    let list = AdminChannelListQuery {
        page: list.page.clamp(1, 10_000),
        page_size: list.page_size.clamp(1, 100),
        q: list.q,
        group: list.group,
    };
    let group = list.group.as_deref().filter(|g| !g.trim().is_empty());
    // 中11（v0.1.26）：Support/Readonly 只看 active+public 频道，
    // 不再列全部频道含隐藏频道元数据；Operator 起看全量。
    if !matches!(admin.role, AdminRole::SuperAdmin | AdminRole::Operator) {
        let channels = state
            .store
            .list_public_channels(
                &PageQuery {
                    page: list.page,
                    page_size: list.page_size,
                    q: list.q,
                },
                group,
            )
            .await
            .map_err(ApiError::from)?;
        return ok(channels);
    }
    let channels = state
        .store
        .list_channels(
            &PageQuery {
                page: list.page,
                page_size: list.page_size,
                q: list.q,
            },
            group,
            None,
        )
        .await
        .map_err(ApiError::from)?;
    ok(channels)
}

#[utoipa::path(post, path = "/api/v1/admin/channels", tag = "admin", request_body = CreateChannelRequest, responses((status = 200, description = "新建频道（Channel）")))]
pub async fn create_channel(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Json(req): Json<CreateChannelRequest>,
) -> ApiResult<Channel> {
    require(
        &admin,
        &[AdminRole::SuperAdmin, AdminRole::Operator],
        "create channels",
    )?;
    if req.name.trim().is_empty() || req.play_url.trim().is_empty() {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "name and play_url required",
        ));
    }
    validate_channel_field_lengths(
        Some(&req.name),
        req.display_name.as_deref(),
        req.tvg_id.as_deref(),
        req.group_title.as_deref(),
        req.logo_url.as_deref(),
        Some(&req.play_url),
        req.backup_url.as_deref(),
    )?;
    if req
        .language
        .as_deref()
        .is_some_and(|v| v.chars().count() > 32)
        || req
            .country
            .as_deref()
            .is_some_and(|v| v.chars().count() > 32)
        || req
            .protocol
            .as_deref()
            .is_some_and(|v| v.chars().count() > 32)
        || req
            .visibility
            .as_deref()
            .is_some_and(|v| v.chars().count() > 32)
    {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "channel field too long",
        ));
    }
    // M10：建前预查 tvg_id（store 层唯一约束兜底见 From<anyhow::Error>）。
    if let Some(tvg) = req.tvg_id.as_deref().filter(|t| !t.trim().is_empty()) {
        let page = state
            .store
            .list_channels(
                &PageQuery {
                    page: 1,
                    page_size: 20,
                    q: Some(tvg.to_string()),
                },
                None,
                None,
            )
            .await
            .map_err(ApiError::from)?;
        if page.items.iter().any(|c| c.tvg_id.as_deref() == Some(tvg)) {
            return Err(ApiError::new(ErrorCode::Conflict, "tvg_id already exists"));
        }
    }
    let mut channel = state
        .store
        .create_channel(&req)
        .await
        .map_err(ApiError::from)?;
    // m9：带台标且配了对象存储时转存；失败保留直链，不影响创建。
    mirror_channel_logos(&state, std::slice::from_mut(&mut channel)).await;
    audit(
        &state,
        &admin,
        "channel.create",
        "channel",
        &channel.id.to_string(),
        None,
        Some(serde_json::to_value(&channel).unwrap_or_default()),
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    ok(channel)
}

#[utoipa::path(patch, path = "/api/v1/admin/channels/{id}", tag = "admin", request_body = UpdateChannelRequest, responses((status = 200, description = "编辑频道（Channel）")))]
pub async fn update_channel(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(req): Json<UpdateChannelRequest>,
) -> ApiResult<Channel> {
    require(
        &admin,
        &[AdminRole::SuperAdmin, AdminRole::Operator],
        "update channels",
    )?;
    // 低10（v0.1.27）：全部校验前置到写库前——旧版先写
    // 字段再验 play_url 非空，422 时字段已生效半更新。
    if req.play_url.as_ref().is_some_and(|u| u.trim().is_empty()) {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "play_url required",
        ));
    }
    if req.play_url.as_ref().is_some_and(|u| u.len() > 4096)
        || req.backup_url.as_ref().is_some_and(|u| u.len() > 4096)
    {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "play_url too long",
        ));
    }
    // A42-L8：其余字段长度校验（URL 沿用 4096 上限）。
    validate_channel_field_lengths(
        req.name.as_deref(),
        req.display_name.as_deref(),
        req.tvg_id.as_deref(),
        req.group_title.as_deref(),
        req.logo_url.as_deref(),
        None,
        None,
    )?;
    // A44-L10：visibility 同步 create 的 ≤32 校验
    // （UpdateChannelRequest 无 language/country/protocol
    // 字段，无可同步项）。
    if req
        .visibility
        .as_deref()
        .is_some_and(|v| v.chars().count() > 32)
    {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "channel field too long",
        ));
    }
    let before = state.store.get_channel(id).await.map_err(ApiError::from)?;
    // A32-L8：端点合并下沉 store 事务内（旧版事务外读旧
    // 端点再整组替换，并发编辑 lost-update；备地址与主
    // 相同/无主地址时 store 显式 validation 错误）。
    let endpoints = if req.play_url.is_some() || req.backup_url.is_some() {
        Some(iptv_store::EndpointPatch {
            play_url: req.play_url.clone(),
            backup_url: req.backup_url.clone().map(|b| {
                if b.trim().is_empty() {
                    None
                } else {
                    Some(b)
                }
            }),
        })
    } else {
        None
    };
    let mut channel = state
        .store
        .update_channel_with_endpoints(id, &req, endpoints)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "channel not found"))?;
    // m9：本次改了台标且配了对象存储时转存；失败保留直链，不影响更新。
    // 只在 logo_url 本次被改写时转存，避免改名等无关更新重复下载。
    let logo_changed = req
        .logo_url
        .as_ref()
        .is_some_and(|u| before.as_ref().and_then(|c| c.logo_url.as_ref()) != Some(u));
    if logo_changed {
        mirror_channel_logos(&state, std::slice::from_mut(&mut channel)).await;
    }
    audit(
        &state,
        &admin,
        "channel.update",
        "channel",
        &id.to_string(),
        before.map(|c| serde_json::to_value(c).unwrap_or_default()),
        Some(serde_json::to_value(&channel).unwrap_or_default()),
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    ok(channel)
}

#[utoipa::path(delete, path = "/api/v1/admin/channels/{id}", tag = "admin", responses((status = 200, description = "ok")))]
pub async fn delete_channel(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> ApiResult<serde_json::Value> {
    require(
        &admin,
        &[AdminRole::SuperAdmin, AdminRole::Operator],
        "delete channels",
    )?;
    let before = state.store.get_channel(id).await.map_err(ApiError::from)?;
    let deleted = state
        .store
        .delete_channel(id)
        .await
        .map_err(ApiError::from)?;
    if !deleted {
        return Err(ApiError::new(ErrorCode::NotFound, "channel not found"));
    }
    audit(
        &state,
        &admin,
        "channel.delete",
        "channel",
        &id.to_string(),
        before.map(|c| serde_json::to_value(c).unwrap_or_default()),
        None,
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    ok(serde_json::json!({ "deleted": true }))
}

/// v0.1.10（问题 5）：某频道的播放端点（主/备地址，行内编辑表单预填用；
/// 主地址不走 `Channel` 透传，门户侧看不到上游直链，见 `update_channel`）。
#[utoipa::path(get, path = "/api/v1/admin/channels/{id}/endpoints", tag = "admin", responses((status = 200, description = "播放端点（ChannelEndpoint[]）")))]
pub async fn list_channel_endpoints(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    Path(id): Path<i64>,
) -> ApiResult<Vec<ChannelEndpoint>> {
    // H-2：端点 URL 是上游直链（常含 token），仅 Operator 起可读；
    // Support/Readonly 直接 403（此前无角色校验，绕过源读限制）。
    require(
        &admin,
        &[AdminRole::SuperAdmin, AdminRole::Operator],
        "read channel endpoints",
    )?;
    state
        .store
        .get_channel(id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "channel not found"))?;
    let endpoints = state
        .store
        .list_endpoints(id)
        .await
        .map_err(ApiError::from)?;
    ok(endpoints)
}

/// v0.1.10（问题 5）：某订阅源里 distinct 的 `group-title` 及每组台数
///（从已入库的该源频道统计；源不存在 404；源未同步过时返回空列表，
/// 前端提示先去订阅源页同步）。
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
pub struct SourceGroupsQuery {
    pub source_id: i64,
}

#[utoipa::path(get, path = "/api/v1/admin/channels/source-groups", tag = "admin", params(SourceGroupsQuery), responses((status = 200, description = "源内分组统计（SourceGroupCount[]）")))]
pub async fn list_source_groups(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    Query(q): Query<SourceGroupsQuery>,
) -> ApiResult<Vec<SourceGroupCount>> {
    // 中11（v0.1.26）：与 list_sources 同权限，补 can_read_sources
    //（此前无校验，Support 可绕源读限制探源内分组）。
    if !admin.role.can_read_sources() {
        return Err(ApiError::new(ErrorCode::Forbidden, "cannot read sources"));
    }
    state
        .store
        .get_source(q.source_id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "source not found"))?;
    let groups = state
        .store
        .list_source_groups(q.source_id)
        .await
        .map_err(ApiError::from)?;
    ok(groups)
}

/// v0.1.10（问题 5）：批量划分组。选择器二选一（见
/// `BatchMoveChannelsRequest`）；`target_group` 必填非空。
/// 至少一个选择器非空，否则 422（防空选择器误动全表，store 层另有守卫）。
#[utoipa::path(post, path = "/api/v1/admin/channels/batch-move", tag = "admin", request_body = BatchMoveChannelsRequest, responses((status = 200, description = "实际划动的台数（BatchChannelsResult）")))]
pub async fn batch_move_channels(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Json(req): Json<BatchMoveChannelsRequest>,
) -> ApiResult<BatchChannelsResult> {
    require(
        &admin,
        &[AdminRole::SuperAdmin, AdminRole::Operator],
        "update channels",
    )?;
    if req.target_group.trim().is_empty() {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "target_group required",
        ));
    }
    validate_batch_selector(&req.channel_ids, &req.group_title, &req.source_id, &req.q)?;
    let affected = state
        .store
        .batch_move_channels(&req)
        .await
        .map_err(ApiError::from)?;
    audit(
        &state,
        &admin,
        "channel.batch_move",
        "channel",
        "batch",
        None,
        Some(serde_json::json!({
            "affected": affected,
            "target_group": req.target_group,
            "selector": {
                "channel_ids_count": req.channel_ids.len(),
                "group_title": req.group_title,
                "source_id": req.source_id,
                "q": req.q,
            }
        })),
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    ok(BatchChannelsResult { affected })
}

/// v0.1.10（问题 5）：批量删除（与批量划分组同款选择器）。
#[utoipa::path(post, path = "/api/v1/admin/channels/batch-delete", tag = "admin", request_body = BatchDeleteChannelsRequest, responses((status = 200, description = "实际删除的台数（BatchChannelsResult）")))]
pub async fn batch_delete_channels(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Json(req): Json<BatchDeleteChannelsRequest>,
) -> ApiResult<BatchChannelsResult> {
    require(
        &admin,
        &[AdminRole::SuperAdmin, AdminRole::Operator],
        "delete channels",
    )?;
    validate_batch_selector(&req.channel_ids, &req.group_title, &req.source_id, &req.q)?;
    let affected = state
        .store
        .batch_delete_channels(&req)
        .await
        .map_err(ApiError::from)?;
    audit(
        &state,
        &admin,
        "channel.batch_delete",
        "channel",
        "batch",
        None,
        Some(serde_json::json!({
            "affected": affected,
            "selector": {
                "channel_ids_count": req.channel_ids.len(),
                "group_title": req.group_title,
                "source_id": req.source_id,
                "q": req.q,
            }
        })),
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    ok(BatchChannelsResult { affected })
}

/// 批量选择器校验（问题 5）：`channel_ids` 与过滤器至少其一非空，
/// 否则 422（空选择器在 store 层会匹配全表，两处都拦）。
fn validate_batch_selector(
    channel_ids: &[i64],
    group_title: &Option<String>,
    source_id: &Option<i64>,
    q: &Option<String>,
) -> Result<(), ApiError> {
    if channel_ids.is_empty()
        && group_title.as_ref().is_none_or(|g| g.trim().is_empty())
        && source_id.is_none()
        && q.as_ref().is_none_or(|v| v.trim().is_empty())
    {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "batch selector required",
        ));
    }
    // v0.1.20（批量 ID 上限）：ID 列表超限直接拒绝，引导改用
    // 分组/源/关键词选择器（服务端执行）；上限内 store 分块执行。
    if channel_ids.len() > MAX_BATCH_CHANNEL_IDS {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            format!(
                "channel_ids exceeds limit {MAX_BATCH_CHANNEL_IDS}; use group/source/keyword selector"
            ),
        ));
    }
    Ok(())
}

/// v0.1.10（问题 5）：从订阅导入分组。逐个所选源分组做两件事：
/// (a) 目标分组名写入分组表（不存在才新建，`ensure_group`，排序往后排）；
/// (b) 该源下 `group_title` 等于源分组名的台批量划到目标分组。
/// `target_group` 为空时按同名处理。返回新进分组表的名字、总划动台数、
/// 每组划动台数。
#[utoipa::path(post, path = "/api/v1/admin/channels/import-groups", tag = "admin", request_body = ImportGroupsRequest, responses((status = 200, description = "导入结果（ImportGroupsResult）")))]
pub async fn import_source_groups(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Json(req): Json<ImportGroupsRequest>,
) -> ApiResult<ImportGroupsResult> {
    require(
        &admin,
        &[AdminRole::SuperAdmin, AdminRole::Operator],
        "update channels",
    )?;
    // 中12（v0.1.26）：groups 上限 500 + 全部先校验再逐项执行
    //（此前无上限逐项全表操作，中途校验失败留半成品且无审计）。
    if req.groups.is_empty() || req.groups.len() > 500 {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "groups must contain 1 to 500 items",
        ));
    }
    let mut items: Vec<(String, String)> = Vec::with_capacity(req.groups.len());
    let mut seen = std::collections::HashSet::new();
    for item in &req.groups {
        let source_group = item.source_group.trim().to_string();
        let target = if item.target_group.trim().is_empty() {
            source_group.clone()
        } else {
            item.target_group.trim().to_string()
        };
        if source_group.is_empty()
            || source_group.chars().count() > 200
            || target.chars().count() > 200
        {
            return Err(ApiError::new(
                ErrorCode::ValidationFailed,
                "source_group/target_group invalid",
            ));
        }
        if seen.insert(source_group.clone()) {
            items.push((source_group, target));
        }
    }
    state
        .store
        .get_source(req.source_id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "source not found"))?;
    let mut existing: std::collections::HashSet<String> = state
        .store
        .list_groups()
        .await
        .map_err(ApiError::from)?
        .into_iter()
        .map(|g| g.name)
        .collect();
    let mut created_groups = Vec::new();
    let mut moved = 0u64;
    let mut per_group = Vec::new();
    // 中途 DB 失败：已执行部分写审计（partial）再返回错误，不静默。
    let mut failure: Option<ApiError> = None;
    for (source_group, target) in &items {
        if !existing.contains(target) {
            match state.store.ensure_group(target).await {
                Ok(_) => {
                    existing.insert(target.clone());
                    created_groups.push(target.clone());
                }
                Err(e) => {
                    failure = Some(ApiError::from(e));
                    break;
                }
            }
        }
        match state
            .store
            .batch_move_channels(&BatchMoveChannelsRequest {
                channel_ids: vec![],
                group_title: Some(source_group.clone()),
                source_id: Some(req.source_id),
                q: None,
                target_group: target.clone(),
            })
            .await
        {
            Ok(n) => {
                moved += n;
                per_group.push(SourceGroupCount {
                    group_title: source_group.clone(),
                    count: n,
                });
            }
            Err(e) => {
                failure = Some(ApiError::from(e));
                break;
            }
        }
    }
    audit(
        &state,
        &admin,
        "channel.import_groups",
        "channel",
        &req.source_id.to_string(),
        None,
        Some(serde_json::json!({
            "created_groups": created_groups,
            "moved": moved,
            "groups_requested": items.len(),
            "partial": failure.is_some(),
        })),
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    if let Some(e) = failure {
        return Err(e);
    }
    ok(ImportGroupsResult {
        created_groups,
        moved,
        per_group,
    })
}

// ---------------------------------------------------------------------------
// 订阅源（§7）
// ---------------------------------------------------------------------------

#[utoipa::path(get, path = "/api/v1/admin/sources", tag = "admin", responses((status = 200, description = "订阅源列表，PlaylistSource[]")))]
pub async fn list_sources(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
) -> ApiResult<Vec<PlaylistSource>> {
    if !admin.role.can_read_sources() {
        return Err(ApiError::new(ErrorCode::Forbidden, "cannot read sources"));
    }
    let mut sources = state.store.list_sources().await.map_err(ApiError::from)?;
    for source in &mut sources {
        redact_source_urls(&admin.role, source);
    }
    ok(sources)
}

#[utoipa::path(post, path = "/api/v1/admin/sources", tag = "admin", request_body = CreateSourceRequest, responses((status = 200, description = "新建订阅源（PlaylistSource）")))]
pub async fn create_source(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Json(req): Json<CreateSourceRequest>,
) -> ApiResult<PlaylistSource> {
    require(&admin, &[AdminRole::SuperAdmin], "create sources")?;
    // 中29 的 handler 侧（v0.1.26）：http_headers 入库校验
    //（数量/长度/CRLF/hop-by-hop），与播放代理同一份规则。
    if let Some(headers) = &req.http_headers {
        crate::proxy::validate_http_headers(headers)
            .map_err(|e| ApiError::new(ErrorCode::ValidationFailed, e))?;
    }
    if req.name.chars().count() > 200
        || req.url.as_ref().is_some_and(|u| u.len() > 4096)
        || req.epg_url.as_ref().is_some_and(|u| u.len() > 4096)
    {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "source field too long",
        ));
    }
    if let Some(interval) = req.sync_interval_sec {
        // N10：同步周期上限 30 天（2592000 秒），超大值会在 `Duration::seconds`
        // 换算时 panic；下限 300 秒不变。
        if !(300..=2_592_000).contains(&interval) {
            return Err(ApiError::new(
                ErrorCode::ValidationFailed,
                "sync_interval_sec must be between 300 and 2592000",
            ));
        }
    }
    let source = state
        .store
        .create_source(&req)
        .await
        .map_err(ApiError::from)?;
    audit(
        &state,
        &admin,
        "source.create",
        "source",
        &source.id.to_string(),
        None,
        Some(audit_source_json(&source)),
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    ok(source)
}

/// PATCH /api/v1/admin/sources/{id}（M19c）：改订阅源（仅超管）。
#[utoipa::path(patch, path = "/api/v1/admin/sources/{id}", tag = "admin", request_body = UpdateSourceRequest, responses((status = 200, description = "更新订阅源（PlaylistSource）")))]
pub async fn update_source(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(req): Json<UpdateSourceRequest>,
) -> ApiResult<PlaylistSource> {
    require(&admin, &[AdminRole::SuperAdmin], "update sources")?;
    if let Some(headers) = &req.http_headers {
        crate::proxy::validate_http_headers(headers)
            .map_err(|e| ApiError::new(ErrorCode::ValidationFailed, e))?;
    }
    if req.name.as_ref().is_some_and(|n| n.chars().count() > 200)
        || req.url.as_ref().is_some_and(|u| u.len() > 4096)
        || req.epg_url.as_ref().is_some_and(|u| u.len() > 4096)
    {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "source field too long",
        ));
    }
    if let Some(interval) = req.sync_interval_sec {
        // N10：同步周期上限 30 天（2592000 秒），下限 300 秒不变。
        if !(300..=2_592_000).contains(&interval) {
            return Err(ApiError::new(
                ErrorCode::ValidationFailed,
                "sync_interval_sec must be between 300 and 2592000",
            ));
        }
    }
    let before = state.store.get_source(id).await.map_err(ApiError::from)?;
    let source = state
        .store
        .update_source(id, &req)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "source not found"))?;
    audit(
        &state,
        &admin,
        "source.update",
        "source",
        &id.to_string(),
        before.as_ref().map(audit_source_json),
        Some(audit_source_json(&source)),
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    ok(source)
}

/// DELETE /api/v1/admin/sources/{id}（M19c）：删订阅源（仅超管；同步日志
/// 随源清理，该源同步出的频道保留）。
#[utoipa::path(delete, path = "/api/v1/admin/sources/{id}", tag = "admin", responses((status = 200, description = "ok")))]
pub async fn delete_source(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> ApiResult<serde_json::Value> {
    require(&admin, &[AdminRole::SuperAdmin], "delete sources")?;
    let before = state.store.get_source(id).await.map_err(ApiError::from)?;
    let deleted = state
        .store
        .delete_source(id)
        .await
        .map_err(ApiError::from)?;
    if !deleted {
        return Err(ApiError::new(ErrorCode::NotFound, "source not found"));
    }
    audit(
        &state,
        &admin,
        "source.delete",
        "source",
        &id.to_string(),
        before.as_ref().map(audit_source_json),
        None,
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    ok(serde_json::json!({ "deleted": true }))
}

/// POST /api/v1/admin/sources/upload：本地 M3U 上传。
///
/// **不限大小**（用户 2026-11-25 亲口批准，与文档 §7.1 的 20 MB 相悖，
/// 见 README；远程订阅拉取仍限 20 MB）。安全兜底是流式：multipart field
/// 按 chunk 落临时文件（不整包进内存）。
///
/// M16（§7.1 异步解析）：本接口只收文件、注册任务后立即返回
/// `{ task_id }`；解析 + 入库在后台 tokio 任务里做，进度见
/// GET /api/v1/admin/upload-tasks/{id}。旧的同步返回体
/// `M3uImportReport`（total_lines / channels_parsed / channels_imported /
/// errors）不再由此接口返回，终态数字改从进度接口的同名字段读。
#[utoipa::path(post, path = "/api/v1/admin/sources/upload", tag = "admin", request_body(content = UploadM3uRequest, content_type = "multipart/form-data"), responses((status = 200, description = "上传 M3U（multipart，异步解析，返回任务 id），UploadTaskCreated")))]
pub async fn upload_m3u(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> ApiResult<UploadTaskCreated> {
    require(&admin, &[AdminRole::SuperAdmin], "upload sources")?;
    use tokio::io::AsyncWriteExt;
    // 中20（v0.1.26）：并发上传护栏——同时最多 2 个落盘中，
    // 超限 429，不无限占磁盘/任务（大小仍不限，用户已批）。
    // 低9（v0.1.27）：与 paste 导入共用 AppState 信号量。
    // A-L7：许可移交后台任务全程持有（旧版只罩接收段，
    // 后台解析/入库无并发上限，与 paste 口径统一）。
    let upload_permit = state
        .upload_semaphore
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::new(ErrorCode::RateLimited, "too many concurrent uploads"))?;
    // 临时文件 RAII：任何提前返回都删文件，成功移交后台任务才解除。
    struct TmpGuard(Option<std::path::PathBuf>);
    impl Drop for TmpGuard {
        fn drop(&mut self) {
            if let Some(path) = &self.0 {
                let _ = std::fs::remove_file(path);
            }
        }
    }
    let mut tmp_guard = TmpGuard(None);
    let mut tmp_path: Option<std::path::PathBuf> = None;
    let mut filename = "upload.m3u".to_string();
    let mut source_id: Option<i64> = None;
    // v0.1.17：骤降守卫放行确认（multipart `force` 字段，缺省 false）。
    let mut force = false;
    while let Some(mut field) = multipart
        .next_field()
        .await
        .map_err(|_| ApiError::new(ErrorCode::BadRequest, "bad multipart"))?
    {
        let name = field.name().unwrap_or("").to_string();
        if name == "file" {
            filename = field.file_name().unwrap_or("upload.m3u").to_string();
            // 多 file 字段：旧临时文件先删，不泄漏（中20）。
            if let Some(old) = tmp_guard.0.take() {
                let _ = tokio::fs::remove_file(&old).await;
            }
            // 流式落盘：chunk 边读边写临时文件，文件多大内存都不涨。
            // 随机名 + O_EXCL，不跟随预置 symlink（中20）。
            let path =
                std::env::temp_dir().join(format!("iptv-upload-{}.m3u", uuid::Uuid::new_v4()));
            let mut file = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .await
                .map_err(|_| ApiError::new(ErrorCode::Internal, "create temp file failed"))?;
            tmp_guard.0 = Some(path.clone());
            loop {
                match field.chunk().await {
                    Ok(Some(chunk)) => {
                        if file.write_all(&chunk).await.is_err() {
                            let _ = tokio::fs::remove_file(&path).await;
                            return Err(ApiError::new(
                                ErrorCode::Internal,
                                "write temp file failed",
                            ));
                        }
                    }
                    Ok(None) => break,
                    Err(_) => {
                        let _ = tokio::fs::remove_file(&path).await;
                        return Err(ApiError::new(ErrorCode::BadRequest, "read upload failed"));
                    }
                }
            }
            if file.flush().await.is_err() {
                let _ = tokio::fs::remove_file(&path).await;
                return Err(ApiError::new(ErrorCode::Internal, "write temp file failed"));
            }
            drop(file);
            tmp_path = Some(path);
        } else if name == "source_id" || name == "force" {
            // 中20：文本字段限读 1KiB，不整读无上限。
            let mut buf = Vec::new();
            while let Ok(Some(chunk)) = field.chunk().await {
                if buf.len() + chunk.len() > 1024 {
                    return Err(ApiError::new(ErrorCode::BadRequest, "field too large"));
                }
                buf.extend_from_slice(&chunk);
            }
            let v = String::from_utf8_lossy(&buf).into_owned();
            if name == "source_id" {
                // A-L7：给了 source_id 但解析失败明确 400，
                // 不再静默新建源（频道导入错源）。
                let v = v.trim();
                if !v.is_empty() {
                    source_id =
                        Some(v.parse().map_err(|_| {
                            ApiError::new(ErrorCode::BadRequest, "invalid source_id")
                        })?);
                }
            } else {
                // v0.1.17：骤降守卫放行确认（见 run_upload_task）。
                force = matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes");
            }
        } else {
            // 未知字段：流式丢弃，不整读进内存。
            while let Ok(Some(_)) = field.chunk().await {}
        }
    }
    let tmp_path =
        tmp_path.ok_or_else(|| ApiError::new(ErrorCode::BadRequest, "missing file field"))?;
    // M16：只注册任务、起后台任务，立即返回任务 id，不等解析完成。
    // m-uptask：任务行落库（V8 `upload_task` 表），重启后仍可查进度。
    let task_id = uuid::Uuid::new_v4().to_string();
    // A-L7：任务注册成功后才解除 RAII——注册失败临时文件
    // 由 guard 删除，不泄漏。
    state
        .upload_tasks
        .create_queued(task_id.clone(), filename.clone(), source_id)
        .await
        .map_err(ApiError::from)?;
    tmp_guard.0 = None;
    let bg_state = state.clone();
    let bg_admin = AdminAuth {
        admin_id: admin.admin_id,
        username: admin.username.clone(),
        role: admin.role,
        peer: admin.peer,
    };
    let bg_ip = ip_of(&headers, admin.peer);
    let bg_task_id = task_id.clone();
    tokio::spawn(async move {
        let _permit = upload_permit;
        run_upload_task(
            bg_state,
            bg_task_id,
            UploadTaskInput::File(tmp_path),
            filename,
            source_id,
            bg_admin,
            bg_ip,
            "source.upload",
            force,
        )
        .await;
    });
    ok(UploadTaskCreated { task_id })
}

/// GET /api/v1/admin/upload-tasks/{id}（M16）：查异步上传任务进度。
/// 未知 id 回 404；m-uptask：任务落库，重启后仍可查；已过期终态任务也 404。
#[utoipa::path(get, path = "/api/v1/admin/upload-tasks/{id}", tag = "admin", responses((status = 200, description = "上传任务进度（UploadTaskProgress）")))]
pub async fn get_upload_task(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    Path(id): Path<String>,
) -> ApiResult<UploadTaskProgress> {
    require(&admin, &[AdminRole::SuperAdmin], "read upload tasks")?;
    match state.upload_tasks.get(&id).await.map_err(ApiError::from)? {
        Some(p) => ok(p),
        None => Err(ApiError::new(ErrorCode::NotFound, "upload task not found")),
    }
}

/// N8：后台导入任务的输入——文件上传落盘后的临时文件，或粘贴的
/// M3U 文本。两种输入走同一解析器（`parse_m3u_reader_progress`，
/// 共用 `M3uParser` 状态机）与同一任务执行体，不复制解析逻辑。
#[derive(Debug)]
pub(crate) enum UploadTaskInput {
    File(std::path::PathBuf),
    Text(String),
}

/// M16：后台上传任务——解析（阻塞线程跑，边解析边上报进度）→ 建源/取源
/// → upsert 入库 → 台标转存 → 审计 → 置 done；任一步失败置 failed 并记错。
/// 解析完即删临时文件；入库是单次 `upsert_channels` 全量调用（与同步版
/// 完全一致的语义），故入库阶段进度停在“已解析终态、已入库 0”，完成后
/// 一次跳到终态数字——不把 upsert 拆批，避免每批重读全源频道导致二次方开销。
/// N8：粘贴导入复用本任务（`UploadTaskInput::Text`）；`audit_action`
/// 区分审计动作（上传 `source.upload`、粘贴 `source.paste`）。
/// M-D（v0.1.19）：上传认领租约（与 Worker `SourceSyncClaim` 同款）：
/// token 版认领 + 后台心跳（5 分钟续租）+ 带 token 条件释放。
/// 此前上传用 bool 版认领、无心跳（upsert 超 15 分钟被 worker
/// 接管双跑）、释放无条件覆盖接管者状态、出错分支不释放卡满
/// 15 分钟。心跳续租返回 false（被接管）置 `token_lost`，主流程
/// 检查点读到即中止且不再写回。
struct UploadClaim {
    store: Arc<Store>,
    source_id: i64,
    token: String,
    sync_interval: Duration,
    token_lost: Arc<std::sync::atomic::AtomicBool>,
    heartbeat_task: Option<tokio::task::AbortHandle>,
}

impl UploadClaim {
    fn new(store: Arc<Store>, source_id: i64, token: String, sync_interval: Duration) -> Self {
        Self::with_heartbeat(
            store,
            source_id,
            token,
            sync_interval,
            std::time::Duration::from_secs(300),
        )
    }

    fn with_heartbeat(
        store: Arc<Store>,
        source_id: i64,
        token: String,
        sync_interval: Duration,
        heartbeat: std::time::Duration,
    ) -> Self {
        let token_lost = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let task = {
            let store = store.clone();
            let token = token.clone();
            let token_lost = token_lost.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(heartbeat).await;
                    match store
                        .update_source_sync_claimed(
                            source_id,
                            &token,
                            Utc::now() + sync_interval,
                            "syncing",
                            None,
                        )
                        .await
                    {
                        Ok(true) => {}
                        Ok(false) => {
                            tracing::warn!(
                                "upload claim heartbeat: token lost for source {source_id}"
                            );
                            token_lost.store(true, std::sync::atomic::Ordering::SeqCst);
                            return;
                        }
                        Err(e) => {
                            tracing::warn!(
                                "upload claim heartbeat for source {source_id} failed: {e:#}"
                            );
                        }
                    }
                }
            })
            .abort_handle()
        };
        Self {
            store,
            source_id,
            token,
            sync_interval,
            token_lost,
            heartbeat_task: Some(task),
        }
    }

    fn token_lost(&self) -> bool {
        self.token_lost.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// 条件释放（带退避重试）：先停心跳；token 已丢时条件写回
    /// 自然不命中（不覆盖接管者），只记 warn。
    async fn finish(&mut self, status: &str, error: Option<&str>) {
        if let Some(handle) = self.heartbeat_task.take() {
            handle.abort();
        }
        let store = self.store.clone();
        let source_id = self.source_id;
        let token = self.token.clone();
        let next = Utc::now() + self.sync_interval;
        let status = status.to_string();
        let error = error.map(|e| e.to_string());
        retry_terminal_write("upload claim finish", || {
            let store = store.clone();
            let token = token.clone();
            let status = status.clone();
            let error = error.clone();
            async move {
                match store
                    .update_source_sync_claimed(source_id, &token, next, &status, error.as_deref())
                    .await
                {
                    Ok(true) => Ok(()),
                    Ok(false) => {
                        tracing::warn!(
                            "upload claim token lost for source {source_id}, status {status} not written back"
                        );
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            }
        })
        .await;
    }
}

impl Drop for UploadClaim {
    fn drop(&mut self) {
        if let Some(handle) = self.heartbeat_task.take() {
            handle.abort();
        }
    }
}

/// 终态写库带退避重试（3 次）：任务终态与源同步状态写失败时不得静默
/// 丢弃，否则任务永久卡在 running（v0.1.6 收尾验证：磁盘满时终态更新
/// 的 `let _ =` 吞掉错误，任务停在 running 无恢复）。最终失败记 error
/// 日志（调用方继续走原流程，任务行以最后一次成功写为准）。
async fn retry_terminal_write<F, Fut>(label: &str, mut attempt: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = anyhow::Result<()>>,
{
    let mut delay = std::time::Duration::from_millis(100);
    for i in 1..=3 {
        match attempt().await {
            Ok(()) => return,
            Err(e) if i < 3 => {
                tracing::warn!("{label} 第 {i}/3 次写失败，{delay:?} 后重试：{e:#}");
                tokio::time::sleep(delay).await;
                delay *= 2;
            }
            Err(e) => {
                tracing::error!("{label} 3 次重试均失败（终态可能未落库）：{e:#}");
            }
        }
    }
}

/// v0.1.17：上传/粘贴骤降守卫（与 Worker `source_sync_rejection`
/// 同款纯函数；API 不能依赖 worker crate，故在此复刻逻辑，两边用
/// 同一组测试向量约束一致）——拉到 0 台一律拒绝；原有 >=100 台且
/// 新量不足一半拒绝本轮、保留旧数据（上游错误页/截断不许清空频道库）。
/// 返回 `Some(原因)` 表示拒绝，`None` 表示放行。
pub(crate) fn upload_sync_rejection(existing: i64, fetched: i64) -> Option<String> {
    if fetched <= 0 {
        return Some(format!(
            "订阅源拉取结果为 0 台，拒绝本轮同步并保留原有 {existing} 台"
        ));
    }
    if existing >= 100 && fetched * 2 < existing {
        return Some(format!(
            "订阅源频道骤降（原有 {existing} 台，本轮仅 {fetched} 台），拒绝本轮同步并保留旧数据"
        ));
    }
    None
}

/// 9 参数是上传任务的固有输入（状态/任务/输入/文件名/源/操作者/IP/审计
/// 动作/骤降放行），两处调用点（上传、粘贴）共用同一签名，故放行。
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_upload_task(
    state: Arc<AppState>,
    task_id: String,
    input: UploadTaskInput,
    filename: String,
    source_id: Option<i64>,
    admin: AdminAuth,
    ip: Option<String>,
    audit_action: &'static str,
    // v0.1.17：骤降守卫放行确认（管理员显式确认后才入库，放行记审计）。
    force: bool,
) {
    let tasks = state.upload_tasks.clone();
    let _ = tasks
        .update(&task_id, |p| p.status = UploadTaskStatus::Running)
        .await;
    // 解析：阻塞线程跑（纯 CPU 活），每 2000 行回写一次进度。
    let parse_tasks = tasks.clone();
    let parse_id = task_id.clone();
    // C32-L13：上传解析带 10 分钟 deadline 主动退出，
    // 不再无界占 blocking 线程+上传许可。
    let parse_deadline = std::time::Instant::now() + std::time::Duration::from_secs(600);
    let parsed = tokio::task::spawn_blocking(move || {
        // 解析回调跑在 spawn_blocking 线程内：用阻塞版行级 UPDATE
        // 写库（见 UploadTaskRegistry::update_progress_blocking）。
        let mut report = |l: usize, c: usize, e: usize| {
            parse_tasks.update_progress_blocking(&parse_id, l, c, e);
        };
        match input {
            UploadTaskInput::File(tmp_path) => {
                // A-L7：打开失败也删临时文件。
                let file = match std::fs::File::open(&tmp_path) {
                    Ok(f) => f,
                    Err(e) => {
                        let _ = std::fs::remove_file(&tmp_path);
                        return Err(e);
                    }
                };
                let out = iptv_m3u::parse_m3u_reader_progress_deadline(
                    std::io::BufReader::new(file),
                    &mut report,
                    Some(parse_deadline),
                )
                .and_then(|o| {
                    o.ok_or_else(|| {
                        std::io::Error::new(std::io::ErrorKind::TimedOut, "m3u parse deadline")
                    })
                });
                let _ = std::fs::remove_file(&tmp_path);
                out
            }
            // 文本经 Cursor 走同一流式解析器（BOM 只剥首行、进度回调
            // 每 2000 行触发，与文件路径行为一致）。
            UploadTaskInput::Text(text) => iptv_m3u::parse_m3u_reader_progress_deadline(
                std::io::BufReader::new(std::io::Cursor::new(text.into_bytes())),
                &mut report,
                Some(parse_deadline),
            )
            .and_then(|o| {
                o.ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "m3u parse deadline")
                })
            }),
        }
    })
    .await;
    let outcome = match parsed {
        Ok(Ok(o)) => o,
        Ok(Err(_)) => {
            retry_terminal_write("upload task fail: read upload failed", || async {
                tasks
                    .fail(&task_id, "read upload failed".to_string())
                    .await
                    .map(|_| ())
            })
            .await;
            return;
        }
        Err(_) => {
            retry_terminal_write("upload task fail: parse upload failed", || async {
                tasks
                    .fail(&task_id, "parse upload failed".to_string())
                    .await
                    .map(|_| ())
            })
            .await;
            return;
        }
    };
    let _ = tasks
        .update(&task_id, |p| {
            p.total_lines = outcome.total_lines;
            p.channels_parsed = outcome.channels.len();
            p.error_count = outcome.errors.len();
        })
        .await;
    let source = match source_id {
        Some(id) => match state.store.get_source(id).await {
            Ok(Some(s)) => s,
            Ok(None) => {
                retry_terminal_write("upload task fail: source not found", || async {
                    tasks
                        .fail(&task_id, "source not found".to_string())
                        .await
                        .map(|_| ())
                })
                .await;
                return;
            }
            Err(e) => {
                let msg = format!("read source failed: {e}");
                retry_terminal_write("upload task fail: read source failed", || async {
                    tasks.fail(&task_id, msg.clone()).await.map(|_| ())
                })
                .await;
                return;
            }
        },
        None => match state
            .store
            .create_source(&CreateSourceRequest {
                name: filename.clone(),
                url: None,
                sync_interval_sec: None,
                http_headers: None,
                epg_url: outcome.x_tvg_url.clone(),
                on_missing: None,
                auto_enable_new: None,
                enabled: Some(true),
            })
            .await
        {
            Ok(s) => s,
            Err(e) => {
                let msg = format!("create source failed: {e}");
                retry_terminal_write("upload task fail: create source failed", || async {
                    tasks.fail(&task_id, msg.clone()).await.map(|_| ())
                })
                .await;
                return;
            }
        },
    };
    let _ = tasks
        .update(&task_id, |p| p.source_id = Some(source.id))
        .await;
    // N10：同步周期须能换算成 Duration——库里若是旧的超大值（限幅前写入），
    // 任务直接失败写明原因，不 panic（后台任务 panic 会让任务永远卡在 running）。
    let sync_interval = match Duration::try_seconds(source.sync_interval_sec) {
        Some(d) => d,
        None => {
            let msg = format!(
                "sync_interval_sec out of range: {}",
                source.sync_interval_sec
            );
            retry_terminal_write("upload task fail: sync interval out of range", || async {
                tasks.fail(&task_id, msg.clone()).await.map(|_| ())
            })
            .await;
            return;
        }
    };
    // M-D（v0.1.6）：上传与 Worker 同步共用同一认领（与 Worker
    // `sync_source` 同一个原子 UPDATE）。认领窗口只包住下面的
    // `upsert_channels`：解析（可能数分钟）与台标转存不占锁。
    // M-D（v0.1.19）：token 版认领 + 后台心跳 + 条件释放
    // （`UploadClaim`），所有出错分支都释放认领。
    // 未认领到说明 Worker 正在同步该源、或另一次上传在跑：任务直接失败，
    // 原因写进任务的 `error` 字段，不静默丢弃、不排队（排队会让任务长时
    // 间挂在 running，调用方无法区分卡住与进行中；重试由调用方发起）。
    let next_sync_at = Utc::now() + sync_interval;
    let (claimed, claim_token) = match state
        .store
        .claim_source_sync_token(source.id, next_sync_at)
        .await
    {
        Ok(v) => v,
        Err(e) => {
            let msg = format!("claim source failed: {e}");
            retry_terminal_write("upload task fail: claim source failed", || async {
                tasks.fail(&task_id, msg.clone()).await.map(|_| ())
            })
            .await;
            return;
        }
    };
    if !claimed {
        retry_terminal_write("upload task fail: source already syncing", || async {
            tasks
                .fail(
                    &task_id,
                    "source is already syncing (another upload or worker sync is running)"
                        .to_string(),
                )
                .await
                .map(|_| ())
        })
        .await;
        return;
    }
    let Some(claim_token) = claim_token else {
        retry_terminal_write("upload task fail: claim without token", || async {
            tasks
                .fail(&task_id, "claim source failed: no token".to_string())
                .await
                .map(|_| ())
        })
        .await;
        return;
    };
    let mut claim = UploadClaim::new(state.store.clone(), source.id, claim_token, sync_interval);
    // v0.1.17：骤降守卫（与 Worker 同款规则，见 `upload_sync_rejection`）：
    // 认领成功后、upsert 前校验——0 台或原有 >=100 且新量不足一半时拒绝
    // 本轮、保留旧数据；认领随即条件释放（写回 failed）。
    // 管理员显式 `force=true` 时放行，并记一条警告日志 + 审计备注。
    let fetched = outcome.channels.len() as i64;
    match state.store.count_channels_for_source(source.id).await {
        Ok(existing) => {
            if let Some(reason) = upload_sync_rejection(existing, fetched) {
                if force {
                    tracing::warn!(
                        "upload task {task_id}: 骤降守卫被管理员显式放行（source={}）：{reason}",
                        source.id
                    );
                } else {
                    claim.finish("failed", Some(&reason)).await;
                    let msg = reason.clone();
                    retry_terminal_write("upload task fail: source sync rejected", || async {
                        tasks.fail(&task_id, msg.clone()).await.map(|_| ())
                    })
                    .await;
                    return;
                }
            }
        }
        Err(e) => {
            // M-D（v0.1.19）：出错分支补释放认领（此前直接 return
            // 卡 syncing 满 15 分钟）。
            let msg = format!("count existing channels failed: {e}");
            claim.finish("failed", Some(&msg)).await;
            retry_terminal_write("upload task fail: count channels failed", || async {
                tasks.fail(&task_id, msg.clone()).await.map(|_| ())
            })
            .await;
            return;
        }
    }
    if claim.token_lost() {
        retry_terminal_write("upload task fail: claim token lost", || async {
            tasks
                .fail(
                    &task_id,
                    "source sync claim lost to another holder".to_string(),
                )
                .await
                .map(|_| ())
        })
        .await;
        return;
    }
    // C-M5：解析截断（dropped>0）跳过 missing 判定，尾部
    // 频道不被误判消失；截断数记日志+审计。
    if outcome.dropped_channels > 0 {
        tracing::warn!(
            "upload task {task_id}: m3u truncated, {} channels dropped; missing check skipped",
            outcome.dropped_channels
        );
    }
    let sync = match state
        .store
        .upsert_channels_with_options(
            source.id,
            outcome.channels.clone(),
            outcome.dropped_channels > 0,
        )
        .await
    {
        Ok(s) => {
            claim.finish("ok", None).await;
            s
        }
        Err(e) => {
            claim.finish("failed", Some(&e.to_string())).await;
            let msg = format!("import channels failed: {e}");
            retry_terminal_write("upload task fail: import channels failed", || async {
                tasks.fail(&task_id, msg.clone()).await.map(|_| ())
            })
            .await;
            return;
        }
    };
    // m9：新增/变更频道的台标转存对象存储；未配置存储或转存失败时
    // 保留直链，不影响导入结果。
    let mut to_mirror: Vec<Channel> = sync
        .added_channels
        .iter()
        .chain(sync.metadata_changed.iter())
        .chain(sync.url_changed.iter())
        .cloned()
        .collect();
    mirror_channel_logos(&state, &mut to_mirror).await;
    audit(
        &state,
        &admin,
        audit_action,
        "source",
        &source.id.to_string(),
        None,
        Some(serde_json::json!({ "added": sync.added, "updated": sync.updated, "force": force, "dropped_channels": outcome.dropped_channels })),
        ip.as_deref(),
    )
    .await;
    retry_terminal_write("upload task done", || async {
        tasks
            .update(&task_id, |p| {
                p.status = UploadTaskStatus::Done;
                p.channels_imported = (sync.added + sync.updated) as usize;
                p.error_count = outcome.errors.len();
            })
            .await
            .map(|_| ())
    })
    .await;
}

/// POST /api/v1/admin/sources/{id}/sync：立即同步（把 next_sync_at 置为现在，worker 拾取）。
/// M-D（v0.1.6）：源正被上传/Worker 认领同步中时回 409（`is_source_syncing`，
/// 与 `claim_source_sync` 同一条 15 分钟陈旧规则），不再无条件把状态置为
/// pending——旧写法会让手动触发与飞行中的上传互相覆盖认领状态。
#[utoipa::path(post, path = "/api/v1/admin/sources/{id}/sync", tag = "admin", responses((status = 200, description = "triggered")))]
pub async fn trigger_sync(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> ApiResult<serde_json::Value> {
    require(&admin, &[AdminRole::SuperAdmin], "trigger sync")?;
    let _ = state
        .store
        .get_source(id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "source not found"))?;
    if state
        .store
        .is_source_syncing(id)
        .await
        .map_err(ApiError::from)?
    {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "source is already syncing",
        ));
    }
    state
        .store
        .update_source_sync(id, Utc::now(), "pending", None)
        .await
        .map_err(ApiError::from)?;
    state
        .metrics
        .sync_triggers
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    // 低6（v0.1.26）：手动触发同步写审计。
    audit(
        &state,
        &admin,
        "source.trigger_sync",
        "source",
        &id.to_string(),
        None,
        None,
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    ok(serde_json::json!({ "triggered": true }))
}

#[utoipa::path(get, path = "/api/v1/admin/sources/{id}/diff", tag = "admin", responses((status = 200, description = "同步差异（新增/变更/失效），SyncDiff")))]
pub async fn source_diff(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    Path(id): Path<i64>,
) -> ApiResult<SyncDiff> {
    // m4：订阅源读按 §5.3 权限矩阵——客服无订阅源权限（与 list_sources 一致）。
    if !admin.role.can_read_sources() {
        return Err(ApiError::new(ErrorCode::Forbidden, "cannot read sources"));
    }
    let diff = state
        .store
        .get_sync_diff(id)
        .await
        .map_err(ApiError::from)?;
    ok(diff)
}

#[utoipa::path(get, path = "/api/v1/admin/sources/{id}/logs", tag = "admin", params(PageQuery), responses((status = 200, description = "同步日志，Paged<SyncLog>")))]
pub async fn source_logs(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    Path(id): Path<i64>,
    Query(page): Query<PageQuery>,
) -> ApiResult<Paged<SyncLog>> {
    if !admin.role.can_read_sources() {
        return Err(ApiError::new(ErrorCode::Forbidden, "cannot read sources"));
    }
    let mut logs = state
        .store
        .list_sync_logs(id, &page)
        .await
        .map_err(ApiError::from)?;
    // H-2：同步日志 error 可能嵌上游 URL，低权限角色清掉。
    if !admin.role.can_read_upstream_urls() {
        for log in &mut logs.items {
            log.error = None;
        }
    }
    ok(logs)
}

// ---------------------------------------------------------------------------
// 分组 / EPG / 会话 / 套餐 / 管理员 / 审计 / 设置
// ---------------------------------------------------------------------------

#[utoipa::path(get, path = "/api/v1/admin/groups", tag = "admin", responses((status = 200, description = "频道分组，ChannelGroup[]")))]
pub async fn list_groups(
    State(state): State<Arc<AppState>>,
    _admin: AdminAuth,
) -> ApiResult<Vec<ChannelGroup>> {
    let groups = state.store.list_groups().await.map_err(ApiError::from)?;
    ok(groups)
}

#[utoipa::path(post, path = "/api/v1/admin/groups", tag = "admin", request_body = CreateGroupRequest, responses((status = 200, description = "新建分组（ChannelGroup）")))]
pub async fn create_group(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Json(req): Json<CreateGroupRequest>,
) -> ApiResult<ChannelGroup> {
    require(
        &admin,
        &[AdminRole::SuperAdmin, AdminRole::Operator],
        "create groups",
    )?;
    // M10：建前预查分组名（store 层唯一约束兜底见 From<anyhow::Error>）。
    let groups = state.store.list_groups().await.map_err(ApiError::from)?;
    if groups.iter().any(|g| g.name == req.name) {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "group name already exists",
        ));
    }
    let group = state
        .store
        .create_group(&req)
        .await
        .map_err(ApiError::from)?;
    audit(
        &state,
        &admin,
        "group.create",
        "group",
        &group.id.to_string(),
        None,
        Some(serde_json::to_value(&group).unwrap_or_default()),
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    ok(group)
}

/// PATCH /api/v1/admin/groups/{id}（M19e）：改分组。
#[utoipa::path(patch, path = "/api/v1/admin/groups/{id}", tag = "admin", request_body = UpdateGroupRequest, responses((status = 200, description = "更新分组（ChannelGroup）")))]
pub async fn update_group(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(req): Json<UpdateGroupRequest>,
) -> ApiResult<ChannelGroup> {
    require(
        &admin,
        &[AdminRole::SuperAdmin, AdminRole::Operator],
        "update groups",
    )?;
    // 改名时与建分组同款预查：重名 → 409（store 层唯一约束兜底）。
    if let Some(name) = &req.name {
        let groups = state.store.list_groups().await.map_err(ApiError::from)?;
        if groups.iter().any(|g| g.name == *name && g.id != id) {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "group name already exists",
            ));
        }
    }
    let before = state.store.get_group(id).await.map_err(ApiError::from)?;
    let group = state
        .store
        .update_group(id, &req)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "group not found"))?;
    audit(
        &state,
        &admin,
        "group.update",
        "group",
        &id.to_string(),
        before.map(|g| serde_json::to_value(g).unwrap_or_default()),
        Some(serde_json::to_value(&group).unwrap_or_default()),
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    ok(group)
}

/// DELETE /api/v1/admin/groups/{id}（M19e）：删分组——`channel_group_map`
/// 里的映射随分组清理（频道本身保留）。
#[utoipa::path(delete, path = "/api/v1/admin/groups/{id}", tag = "admin", responses((status = 200, description = "ok")))]
pub async fn delete_group(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> ApiResult<serde_json::Value> {
    require(
        &admin,
        &[AdminRole::SuperAdmin, AdminRole::Operator],
        "delete groups",
    )?;
    let before = state.store.get_group(id).await.map_err(ApiError::from)?;
    let deleted = state.store.delete_group(id).await.map_err(ApiError::from)?;
    if !deleted {
        return Err(ApiError::new(ErrorCode::NotFound, "group not found"));
    }
    audit(
        &state,
        &admin,
        "group.delete",
        "group",
        &id.to_string(),
        before.map(|g| serde_json::to_value(g).unwrap_or_default()),
        None,
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    ok(serde_json::json!({ "deleted": true }))
}

#[utoipa::path(get, path = "/api/v1/admin/epg/sources", tag = "admin", responses((status = 200, description = "EPG 源列表，EpgSource[]")))]
pub async fn list_epg_sources(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
) -> ApiResult<Vec<EpgSource>> {
    // m4：EPG 源是订阅源的一类，读权限与订阅源一致（客服无权）。
    if !admin.role.can_read_sources() {
        return Err(ApiError::new(ErrorCode::Forbidden, "cannot read sources"));
    }
    let mut sources = state
        .store
        .list_epg_sources()
        .await
        .map_err(ApiError::from)?;
    for source in &mut sources {
        redact_epg_source_url(&admin.role, source);
    }
    ok(sources)
}

#[utoipa::path(post, path = "/api/v1/admin/epg/sources", tag = "admin", request_body = CreateEpgSourceRequest, responses((status = 200, description = "新建 EPG 源（EpgSource）")))]
pub async fn create_epg_source(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Json(req): Json<CreateEpgSourceRequest>,
) -> ApiResult<EpgSource> {
    require(&admin, &[AdminRole::SuperAdmin], "create epg sources")?;
    // m-openapi：typed DTO 已保证 name/url 存在；空串仍按原校验报 422。
    let name = req.name;
    let url = req.url;
    if name.is_empty() || url.is_empty() {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "name and url required",
        ));
    }
    let source = state
        .store
        .create_epg_source(&name, &url)
        .await
        .map_err(ApiError::from)?;
    // M20：建 EPG 源是写操作，写审计。
    audit(
        &state,
        &admin,
        "epg_source.create",
        "epg_source",
        &source.id.to_string(),
        None,
        Some(audit_source_json(&source)),
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    ok(source)
}

/// PATCH /api/v1/admin/epg/sources/{id}（M19f）：改 EPG 源（仅超管）。
#[utoipa::path(patch, path = "/api/v1/admin/epg/sources/{id}", tag = "admin", request_body = UpdateEpgSourceRequest, responses((status = 200, description = "更新 EPG 源（EpgSource）")))]
pub async fn update_epg_source(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(req): Json<UpdateEpgSourceRequest>,
) -> ApiResult<EpgSource> {
    require(&admin, &[AdminRole::SuperAdmin], "update epg sources")?;
    let before = state
        .store
        .get_epg_source(id)
        .await
        .map_err(ApiError::from)?;
    let source = state
        .store
        .update_epg_source(id, &req)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "epg source not found"))?;
    audit(
        &state,
        &admin,
        "epg_source.update",
        "epg_source",
        &id.to_string(),
        before.as_ref().map(audit_source_json),
        Some(audit_source_json(&source)),
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    ok(source)
}

/// DELETE /api/v1/admin/epg/sources/{id}（M19f）：删 EPG 源（仅超管；
/// `epg_channel_map` 里的节目映射随源清理，已生成的节目行保留）。
#[utoipa::path(delete, path = "/api/v1/admin/epg/sources/{id}", tag = "admin", responses((status = 200, description = "ok")))]
pub async fn delete_epg_source(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> ApiResult<serde_json::Value> {
    require(&admin, &[AdminRole::SuperAdmin], "delete epg sources")?;
    let before = state
        .store
        .get_epg_source(id)
        .await
        .map_err(ApiError::from)?;
    let deleted = state
        .store
        .delete_epg_source(id)
        .await
        .map_err(ApiError::from)?;
    if !deleted {
        return Err(ApiError::new(ErrorCode::NotFound, "epg source not found"));
    }
    audit(
        &state,
        &admin,
        "epg_source.delete",
        "epg_source",
        &id.to_string(),
        before.as_ref().map(audit_source_json),
        None,
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    ok(serde_json::json!({ "deleted": true }))
}

#[utoipa::path(get, path = "/api/v1/admin/sessions", tag = "admin", params(PageQuery), responses((status = 200, description = "实时会话看板，Paged<PlaybackSession>")))]
pub async fn list_sessions(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    Query(page): Query<PageQuery>,
) -> ApiResult<Paged<iptv_dto::PlaybackSession>> {
    if !admin.role.can_kick_session() {
        return Err(ApiError::new(ErrorCode::Forbidden, "cannot list sessions"));
    }
    let mut sessions = state
        .store
        .list_active_playback_sessions(&page)
        .await
        .map_err(ApiError::from)?;
    // H-2：会话 IP 是用户 PII，Support（可踢会话）只看脱敏 IP。
    if !admin.role.can_read_user_pii() {
        for session in &mut sessions.items {
            session.ip_address = Some(masked(session.ip_address.as_deref()));
        }
    }
    ok(sessions)
}

#[utoipa::path(delete, path = "/api/v1/admin/sessions/{id}", tag = "admin", responses((status = 200, description = "ok")))]
pub async fn kick_session(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> ApiResult<serde_json::Value> {
    if !admin.role.can_kick_session() {
        return Err(ApiError::new(ErrorCode::Forbidden, "cannot kick sessions"));
    }
    // id 在这里是 playback_session 的主键。A35-L11：
    // 按 id 直查（旧版逐页扫前 2000 条，超出的活跃会话
    // 不可见也踢不掉）。
    let Some(session) = state
        .store
        .get_active_playback_session_by_id(id)
        .await
        .map_err(ApiError::from)?
    else {
        return Err(ApiError::new(ErrorCode::NotFound, "session not found"));
    };
    // M20：踢会话是写操作，写审计（before 为踢前的会话快照）。
    let before = serde_json::to_value(&session).unwrap_or_default();
    state
        .store
        .end_session_admin(&session.session_uid, Utc::now())
        .await
        .map_err(ApiError::from)?;
    audit(
        &state,
        &admin,
        "session.kick",
        "playback_session",
        &id.to_string(),
        Some(before),
        Some(serde_json::json!({"kicked": true, "ended_reason": "kicked"})),
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    ok(serde_json::json!({ "kicked": true }))
}

#[utoipa::path(get, path = "/api/v1/admin/plans", tag = "admin", responses((status = 200, description = "套餐列表，Plan[]")))]
pub async fn list_plans(
    State(state): State<Arc<AppState>>,
    _admin: AdminAuth,
) -> ApiResult<Vec<Plan>> {
    let plans = state.store.list_plans().await.map_err(ApiError::from)?;
    ok(plans)
}

#[utoipa::path(post, path = "/api/v1/admin/plans", tag = "admin", request_body = CreatePlanRequest, responses((status = 200, description = "新建套餐（Plan）")))]
pub async fn create_plan(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Json(req): Json<CreatePlanRequest>,
) -> ApiResult<Plan> {
    require(&admin, &[AdminRole::SuperAdmin], "create plans")?;
    // M10：建前预查套餐名（store 层唯一约束兜底见 From<anyhow::Error>）。
    let plans = state.store.list_plans().await.map_err(ApiError::from)?;
    if plans.iter().any(|p| p.name == req.name) {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "plan name already exists",
        ));
    }
    let plan = state
        .store
        .create_plan(&req)
        .await
        .map_err(ApiError::from)?;
    audit(
        &state,
        &admin,
        "plan.create",
        "plan",
        &plan.id.to_string(),
        None,
        Some(serde_json::to_value(&plan).unwrap_or_default()),
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    ok(plan)
}

/// PATCH /api/v1/admin/plans/{id}（M19d）：改套餐（仅超管）。
#[utoipa::path(patch, path = "/api/v1/admin/plans/{id}", tag = "admin", request_body = UpdatePlanRequest, responses((status = 200, description = "更新套餐（Plan）")))]
pub async fn update_plan(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(req): Json<UpdatePlanRequest>,
) -> ApiResult<Plan> {
    require(&admin, &[AdminRole::SuperAdmin], "update plans")?;
    // 改名时与建套餐同款预查：重名 → 409（store 层唯一约束兜底）。
    if let Some(name) = &req.name {
        let plans = state.store.list_plans().await.map_err(ApiError::from)?;
        if plans.iter().any(|p| p.name == *name && p.id != id) {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "plan name already exists",
            ));
        }
    }
    let before = state.store.get_plan(id).await.map_err(ApiError::from)?;
    let plan = state
        .store
        .update_plan(id, &req)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "plan not found"))?;
    audit(
        &state,
        &admin,
        "plan.update",
        "plan",
        &id.to_string(),
        before.map(|p| serde_json::to_value(p).unwrap_or_default()),
        Some(serde_json::to_value(&plan).unwrap_or_default()),
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    ok(plan)
}

/// DELETE /api/v1/admin/plans/{id}（M19d）：删套餐（仅超管）；仍有用户
/// 引用该套餐时拒绝（409）并明示人数。
#[utoipa::path(delete, path = "/api/v1/admin/plans/{id}", tag = "admin", responses((status = 200, description = "ok")))]
pub async fn delete_plan(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> ApiResult<serde_json::Value> {
    require(&admin, &[AdminRole::SuperAdmin], "delete plans")?;
    let before = state.store.get_plan(id).await.map_err(ApiError::from)?;
    let n_users = state
        .store
        .count_users_with_plan(id)
        .await
        .map_err(ApiError::from)?;
    if n_users > 0 {
        // N1：被引用文案走 FTL（`errors.plan-in-use`，$n 为引用人数），
        // 不再拼英文；code 仍为 40900，message 由序列化层按 locale 渲染。
        return Err(ApiError::with_key(
            ErrorCode::Conflict,
            "errors.plan-in-use",
            format!("plan is in use by {n_users} user(s); reassign them first"),
            vec![("n".to_string(), serde_json::json!(n_users))],
        ));
    }
    let deleted = state.store.delete_plan(id).await.map_err(ApiError::from)?;
    if !deleted {
        return Err(ApiError::new(ErrorCode::NotFound, "plan not found"));
    }
    audit(
        &state,
        &admin,
        "plan.delete",
        "plan",
        &id.to_string(),
        before.map(|p| serde_json::to_value(p).unwrap_or_default()),
        None,
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    ok(serde_json::json!({ "deleted": true }))
}

/// 中3（v0.1.26）：最后超管守卫同事务实现——此前 count 检查与
/// 写不同事务，两超管并发互降/互删可至零超管。事务内先按 id
/// 序锁全部 super_admin 行（PG/MySQL FOR UPDATE；SQLite
/// BEGIN IMMEDIATE 串行化写者），再以 WHERE 守卫执行降级/删除
/// （守卫子查询用派生表避 MySQL 同表限制）。
/// 中3（v0.1.27）：所有角色变更/删除一律走本函数，不再按
/// 陈旧 before 角色分流（before 非超管、并发被提为超管后
/// 降级曾绕过守卫）；新角色为超管时不带守卫子句。n=0 时
/// 事务内回查行存在性/角色/超管数区分被拦/不存在/MySQL
/// 同值更新。事务走 store WriteTx（BUSY 总预算）。
enum GuardedOutcome {
    Done,
    Blocked,
    NotFound,
}

async fn guarded_admin_write(
    state: &Arc<AppState>,
    sql_template: &str,
    binds: Vec<AdminBind>,
    target_id: i64,
    is_delete: bool,
) -> Result<GuardedOutcome, ApiError> {
    let dialect = state.store.dialect();
    let mut tx = iptv_store::WriteTx::begin(state.store.pool(), dialect)
        .await
        .map_err(ApiError::from)?;
    let result = async {
        if dialect != iptv_store::Dialect::Sqlite {
            // 按 id 序锁全部超管行：并发互降/互删在此串行化，
            // 后到者重读计数看到已降至 1 而被 WHERE 守卫拦下。
            sqlx::query(
                "SELECT id FROM admin_user WHERE role = 'super_admin' ORDER BY id FOR UPDATE",
            )
            .fetch_all(&mut *tx)
            .await
            .map_err(anyhow::Error::from)?;
            // 目标行本身也锁（非超管目标不在上锁集合内）。
            sqlx::query(&ph(
                "SELECT id FROM admin_user WHERE id = ? FOR UPDATE",
                dialect,
            ))
            .bind(target_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(anyhow::Error::from)?;
        }
        let sql = ph(sql_template, dialect);
        let mut q = sqlx::query(&sql);
        for bind in binds {
            q = match bind {
                AdminBind::Text(v) => q.bind(v),
                AdminBind::Int(v) => q.bind(v),
            };
        }
        let n = q
            .execute(&mut *tx)
            .await
            .map_err(anyhow::Error::from)?
            .rows_affected();
        if n > 0 {
            return Ok::<GuardedOutcome, anyhow::Error>(GuardedOutcome::Done);
        }
        // n=0：回查判定（同一事务、已锁行，结论可信）。
        let role: Option<String> =
            sqlx::query_scalar(&ph("SELECT role FROM admin_user WHERE id = ?", dialect))
                .bind(target_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(anyhow::Error::from)?;
        let Some(role) = role else {
            return Ok(GuardedOutcome::NotFound);
        };
        if is_delete {
            // 行还在 = 被最后超管守卫拦下。
            return Ok(GuardedOutcome::Blocked);
        }
        if role == "super_admin" {
            let supers: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM admin_user WHERE role = 'super_admin'")
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(anyhow::Error::from)?;
            if supers <= 1 {
                return Ok(GuardedOutcome::Blocked);
            }
        }
        // MySQL 同值更新 rows_affected=0：行存在且未被守卫
        // 拦，视为已达成目标状态。
        Ok(GuardedOutcome::Done)
    }
    .await;
    match result {
        Ok(outcome) => {
            tx.commit().await.map_err(ApiError::from)?;
            Ok(outcome)
        }
        Err(e) => {
            let _ = tx.rollback().await;
            Err(ApiError::from(e))
        }
    }
}

enum AdminBind {
    Text(String),
    Int(i64),
}

fn admin_role_str(role: &AdminRole) -> &'static str {
    match role {
        AdminRole::SuperAdmin => "super_admin",
        AdminRole::Operator => "operator",
        AdminRole::Support => "support",
        AdminRole::Readonly => "readonly",
    }
}

/// 最后超管守卫子句：目标是超管时要求超管总数 > 1。
const LAST_SUPER_GUARD: &str = "(role <> 'super_admin' OR (SELECT COUNT(*) FROM (SELECT id FROM admin_user WHERE role = 'super_admin') AS t) > 1)";

#[utoipa::path(get, path = "/api/v1/admin/admins", tag = "admin", responses((status = 200, description = "管理员列表（超管），AdminUser[]")))]
pub async fn list_admins(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
) -> ApiResult<Vec<AdminUser>> {
    require(&admin, &[AdminRole::SuperAdmin], "list admins")?;
    let admins = state.store.list_admins().await.map_err(ApiError::from)?;
    ok(admins)
}

#[utoipa::path(post, path = "/api/v1/admin/admins", tag = "admin", request_body = CreateAdminRequest, responses((status = 200, description = "新建管理员（超管），CreateAdminResponse")))]
pub async fn create_admin(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Json(req): Json<CreateAdminRequest>,
) -> ApiResult<CreateAdminResponse> {
    require(&admin, &[AdminRole::SuperAdmin], "create admins")?;
    // A-L5/A-M1：新管理员用户名规范化为小写 [a-z0-9._-]
    // 3..=64，拒冒号等特殊字符（失败桶键域隔离的纵深）。
    let username = req.username.trim().to_ascii_lowercase();
    let username_ok = (3..=64).contains(&username.chars().count())
        && username
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'));
    if !username_ok || !crate::password_length_ok(&req.password) {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "username required and password must be >= 8 chars",
        ));
    }
    // M10：建前预查用户名（store 层唯一约束兜底见 From<anyhow::Error>）。
    // A32-L5：大小写不敏感预查——存量非规范名 "Alice" 与
    // 新建规范名 "alice" 并存会成影子号（登录规范化先命中
    // 新号、老号只能原样名登录），建前一律拒。
    if state
        .store
        .list_admins()
        .await
        .map_err(ApiError::from)?
        .iter()
        .any(|a| a.username.trim().to_ascii_lowercase() == username)
    {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "username already exists",
        ));
    }
    check_admin_action_limit(&state, &admin, "hash")?;
    let hash = hash_password_async(&req.password)
        .await
        .map_err(crate::argon2_error)?;
    let created = state
        .store
        .create_admin(&username, &hash, req.role, req.totp_required)
        .await
        .map_err(ApiError::from)?;
    // totp_required 时当场配给密钥（待验证态），密钥/URI/二维码只返回一次，
    // 调用方必须立即展示给用户扫码；丢了只能由超管重新配给。
    let (totp_secret, totp_uri, qr_png) = if req.totp_required {
        let secret = generate_totp_secret();
        // A-L8：stage 失败回滚刚建的管理员，不留半成品账号
        // （旧版管理员已建、密钥没配上，响应却报错）。
        if let Err(e) = state
            .store
            .stage_admin_totp_secret(created.id, &secret)
            .await
        {
            if let Err(del_e) = state.store.delete_admin(created.id).await {
                tracing::error!(
                    "rollback admin {} after totp stage failure failed: {del_e:#}",
                    created.id
                );
            }
            return Err(ApiError::from(e));
        }
        let uri = Totp::new(&secret)
            .map(|t| t.provisioning_uri(&username, "Muse-IPTV"))
            .unwrap_or_default();
        let qr = make_qr_png(&uri);
        (Some(secret), Some(uri), Some(qr))
    } else {
        (None, None, None)
    };
    // 配给后重取：返回的 admin.totp_provisioned 须为 true。
    let created = state
        .store
        .get_admin_by_id(created.id)
        .await
        .map_err(ApiError::from)?
        .unwrap_or(created);
    audit(
        &state,
        &admin,
        "admin.create",
        "admin",
        &created.id.to_string(),
        None,
        Some(serde_json::to_value(&created).unwrap_or_default()),
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    ok(CreateAdminResponse {
        admin: created,
        totp_secret,
        totp_uri,
        qr_png,
    })
}

/// PATCH /api/v1/admin/admins/{id}：改角色 / 是否强制 TOTP（仅超管）。
#[utoipa::path(patch, path = "/api/v1/admin/admins/{id}", tag = "admin", request_body = UpdateAdminRequest, responses((status = 200, description = "更新管理员（AdminUser）")))]
pub async fn update_admin(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(body): Json<serde_json::Value>,
) -> ApiResult<AdminUser> {
    require(&admin, &[AdminRole::SuperAdmin], "update admins")?;
    // A44-L9：未知字段 422（拼错键不再走无操作更新还吊销会话）。
    let req: UpdateAdminRequest = crate::parse_body_strict(body, &["role", "totp_required"])?;
    // 不改自己的角色（否则可能把自己踢出超管）；不把最后一个超管降级。
    if admin.admin_id == id && req.role.is_some() {
        return Err(ApiError::new(
            ErrorCode::Forbidden,
            "cannot change your own role",
        ));
    }
    let before = state
        .store
        .get_admin_by_id(id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "admin not found"))?;
    // 中3（v0.1.27）：角色变更一律走同事务守卫写（不按
    // 陈旧 before 分流）；新角色为超管时不带守卫子句（提
    // 升/保持超管不受最后超管计数影响）。只改 TOTP 不涉
    // 角色，走 store 原路径。
    let updated = if req.role.is_some() || req.totp_required.is_some() {
        let mut sets: Vec<&str> = Vec::new();
        let mut binds: Vec<AdminBind> = Vec::new();
        if let Some(role) = &req.role {
            sets.push("role = ?");
            binds.push(AdminBind::Text(admin_role_str(role).to_string()));
        }
        if let Some(totp) = req.totp_required {
            sets.push("totp_required = ?");
            binds.push(AdminBind::Int(i64::from(totp)));
        }
        sets.push("updated_at = ?");
        binds.push(AdminBind::Int(Utc::now().timestamp()));
        binds.push(AdminBind::Int(id));
        let guard = if req
            .role
            .as_ref()
            .is_some_and(|r| *r != AdminRole::SuperAdmin)
        {
            format!(" AND {LAST_SUPER_GUARD}")
        } else {
            String::new()
        };
        let sql = format!(
            "UPDATE admin_user SET {} WHERE id = ?{guard}",
            sets.join(", ")
        );
        match guarded_admin_write(&state, &sql, binds, id, false).await? {
            GuardedOutcome::Done => {}
            GuardedOutcome::Blocked => {
                return Err(ApiError::new(
                    ErrorCode::Forbidden,
                    "cannot demote the last super admin",
                ));
            }
            GuardedOutcome::NotFound => {
                return Err(ApiError::new(ErrorCode::NotFound, "admin not found"));
            }
        }
        state
            .store
            .get_admin_by_id(id)
            .await
            .map_err(ApiError::from)?
            .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "admin not found"))?
    } else {
        state
            .store
            .update_admin(id, req.role, req.totp_required)
            .await
            .map_err(ApiError::from)?
            .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "admin not found"))?
    };
    // A42-L11/A44-L7：角色/TOTP 真变更才吊销旧会话——
    // 无操作 PATCH（空 body/同值）不再踢人下线（改自己
    // totp_required 同值旧版即踢自己）。
    if before.role != updated.role || before.totp_required != updated.totp_required {
        crate::revoke_admin_sessions(&state, id);
    }
    audit(
        &state,
        &admin,
        "admin.update",
        "admin",
        &id.to_string(),
        Some(serde_json::to_value(&before).unwrap_or_default()),
        Some(serde_json::to_value(&updated).unwrap_or_default()),
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    ok(updated)
}

/// DELETE /api/v1/admin/admins/{id}：删除管理员（仅超管；不删自己、
/// 不删最后一个超管）。
#[utoipa::path(delete, path = "/api/v1/admin/admins/{id}", tag = "admin", responses((status = 200, description = "ok")))]
pub async fn delete_admin(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> ApiResult<serde_json::Value> {
    require(&admin, &[AdminRole::SuperAdmin], "delete admins")?;
    if admin.admin_id == id {
        return Err(ApiError::new(
            ErrorCode::Forbidden,
            "cannot delete yourself",
        ));
    }
    let before = state
        .store
        .get_admin_by_id(id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "admin not found"))?;
    // 中3（v0.1.27）：删除一律走同事务守卫写（不按陈旧
    // before 分流，非超管并发被提超管后删除同样受守卫）。
    let sql = format!("DELETE FROM admin_user WHERE id = ? AND {LAST_SUPER_GUARD}");
    match guarded_admin_write(&state, &sql, vec![AdminBind::Int(id)], id, true).await? {
        GuardedOutcome::Done => {}
        GuardedOutcome::Blocked => {
            return Err(ApiError::new(
                ErrorCode::Forbidden,
                "cannot delete the last super admin",
            ));
        }
        GuardedOutcome::NotFound => {
            return Err(ApiError::new(ErrorCode::NotFound, "admin not found"));
        }
    }
    crate::revoke_admin_sessions(&state, id);
    // A44-M5：删管理员失效其标识 known-good。
    crate::forget_login_known_good(
        &state,
        &crate::known_good_exact_key("admin", &before.username),
    );
    crate::forget_login_known_good(
        &state,
        &crate::known_good_exact_key("admin", &before.username.to_ascii_lowercase()),
    );
    audit(
        &state,
        &admin,
        "admin.delete",
        "admin",
        &id.to_string(),
        Some(serde_json::to_value(&before).unwrap_or_default()),
        None,
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    ok(serde_json::json!({ "deleted": true }))
}

/// POST /api/v1/admin/admins/{id}/reset-totp：重新配给 TOTP 密钥（仅超管）。
/// 旧密钥立即作废，新密钥回到待验证态；密钥/URI/二维码只返回一次。
#[utoipa::path(post, path = "/api/v1/admin/admins/{id}/reset-totp", tag = "admin", responses((status = 200, description = "ok")))]
pub async fn reset_admin_totp(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> ApiResult<serde_json::Value> {
    require(&admin, &[AdminRole::SuperAdmin], "reset admin totp")?;
    let target = state
        .store
        .get_admin_by_id(id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "admin not found"))?;
    let secret = generate_totp_secret();
    state
        .store
        .stage_admin_totp_secret(id, &secret)
        .await
        .map_err(ApiError::from)?;
    let uri = Totp::new(&secret)
        .map(|t| t.provisioning_uri(&target.username, "Muse-IPTV"))
        .unwrap_or_default();
    let qr_png = make_qr_png(&uri);
    // A42-L11：TOTP 重置吊销该管理员旧会话。
    crate::revoke_admin_sessions(&state, id);
    audit(
        &state,
        &admin,
        "admin.reset_totp",
        "admin",
        &id.to_string(),
        None,
        Some(serde_json::json!({"totp_provisioned": true, "totp_enabled": false})),
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    ok(serde_json::json!({ "totp_secret": secret, "totp_uri": uri, "qr_png": qr_png }))
}

#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
pub struct AuditQuery {
    pub actor: Option<String>,
    pub action: Option<String>,
    pub from: Option<chrono::DateTime<Utc>>,
    pub to: Option<chrono::DateTime<Utc>>,
    #[serde(default = "default_page")]
    pub page: u32,
    #[serde(default = "default_page_size")]
    pub page_size: u32,
}
fn default_page() -> u32 {
    1
}
fn default_page_size() -> u32 {
    20
}

#[utoipa::path(get, path = "/api/v1/admin/audit", tag = "admin", params(AuditQuery), responses((status = 200, description = "审计检索（超管），Paged<AuditLog>")))]
pub async fn list_audit(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    Query(q): Query<AuditQuery>,
) -> ApiResult<Paged<AuditLog>> {
    if !admin.role.can_read_audit() {
        return Err(ApiError::new(ErrorCode::Forbidden, "cannot read audit"));
    }
    let page = crate::clamp_page_query(&PageQuery {
        page: q.page,
        page_size: q.page_size,
        q: None,
    });
    let logs = state
        .store
        .list_audit(q.actor.as_deref(), q.action.as_deref(), q.from, q.to, &page)
        .await
        .map_err(ApiError::from)?;
    ok(logs)
}

/// A37-L12：审计导出封顶——行数沿用旧上限 10000，
/// 另加总字节上限（单行 before/after JSON 可很大，
/// 只封行数整份 CSV 仍可达数百 MB 进内存）。
const AUDIT_EXPORT_MAX_ROWS: u64 = 10_000;
const AUDIT_EXPORT_MAX_BYTES: usize = 32 * 1024 * 1024;
const AUDIT_EXPORT_BATCH: i64 = 100;
const AUDIT_EXPORT_HEADER: &str =
    "id,created_at,actor,actor_role,action,object_type,object_id,ip_address,before_json,after_json\n";

/// A42-L9：before/after JSON 序列化封顶 64KiB（旧版整行
/// 拼好后才判 32MiB，单行可先物化数 MB）。
fn audit_json_capped(v: &Option<serde_json::Value>) -> String {
    const CAP: usize = 64 * 1024;
    let Some(v) = v else { return String::new() };
    struct LimitedWriter {
        buf: Vec<u8>,
        cap: usize,
    }
    impl std::io::Write for LimitedWriter {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            let room = self.cap.saturating_sub(self.buf.len());
            let take = room.min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            if take < data.len() {
                return Err(std::io::Error::other("capped"));
            }
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut w = LimitedWriter {
        buf: Vec::new(),
        cap: CAP,
    };
    let truncated = serde_json::to_writer(&mut w, v).is_err();
    let mut out = String::from_utf8_lossy(&w.buf).into_owned();
    if truncated {
        out.push_str("...[truncated]");
    }
    out
}

fn audit_csv_row(l: &AuditLog) -> String {
    format!(
        "{},{},{},{},{},{},{},{},{},{}\n",
        l.id,
        l.created_at.to_rfc3339(),
        csv_field(&l.actor),
        csv_field(l.actor_role.as_deref().unwrap_or("")),
        csv_field(&l.action),
        csv_field(&l.object_type),
        csv_field(&l.object_id),
        csv_field(l.ip_address.as_deref().unwrap_or("")),
        csv_field(&audit_json_capped(&l.before_json)),
        csv_field(&audit_json_capped(&l.after_json)),
    )
}

/// GET /api/v1/admin/audit/export：审计导出（m10，§5.1“审计检索与导出”）。
/// 与列表同款过滤条件，返回 CSV 文件下载。仅超管可读
/// （与列表同权限）。A37-L12：游标分页逐批流式生成
/// （旧版整份 CSV 进内存、无并发钳制、offset 分页每页
/// 重跑 COUNT 且并发写时漂移）；全局并发 2，许可持有
/// 到下载结束/断开；行数 10000 + 总字节 32MiB 双封顶，
/// 截断/未完成在导出审计的 after 里明示。
#[utoipa::path(get, path = "/api/v1/admin/audit/export", tag = "admin", params(AuditQuery), responses((status = 200, description = "审计导出（CSV 文件）")))]
pub async fn export_audit(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> Result<Response, ApiError> {
    if !admin.role.can_read_audit() {
        return Err(ApiError::new(ErrorCode::Forbidden, "cannot read audit"));
    }
    let permit = state
        .audit_export_semaphore
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::new(ErrorCode::RateLimited, "audit export busy, retry"))?;
    // 首批先取：DB 故障在发 200 前回 500，不下发半截 CSV。
    let first = state
        .store
        .list_audit_cursor(
            q.actor.as_deref(),
            q.action.as_deref(),
            q.from,
            q.to,
            None,
            AUDIT_EXPORT_BATCH,
        )
        .await
        .map_err(ApiError::from)?;
    let ip = ip_of(&headers, admin.peer);
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Vec<u8>, std::io::Error>>(4);
    let task_state = state.clone();
    tokio::spawn(async move {
        let _permit = permit;
        // A42-L9：导出总时长/慢读超时收紧（旧版慢读占许可至 600 秒）。
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(300);
        let mut rows_sent: u64 = 0;
        let mut bytes_sent: usize = 0;
        let mut truncated = false;
        let mut completed = false;
        let mut cursor: Option<(i64, i64)> = None;
        let mut batch = first;
        let mut header_pending = true;
        'outer: loop {
            if batch.is_empty() {
                completed = true;
                break;
            }
            let mut chunk = String::new();
            if header_pending {
                chunk.push_str(AUDIT_EXPORT_HEADER);
                header_pending = false;
            }
            for l in &batch {
                if rows_sent >= AUDIT_EXPORT_MAX_ROWS {
                    truncated = true;
                    break;
                }
                let row = audit_csv_row(l);
                if bytes_sent + chunk.len() + row.len() > AUDIT_EXPORT_MAX_BYTES {
                    truncated = true;
                    break;
                }
                chunk.push_str(&row);
                rows_sent += 1;
                cursor = Some((l.created_at.timestamp(), l.id));
            }
            let batch_full = batch.len() as i64 >= AUDIT_EXPORT_BATCH;
            if !chunk.is_empty() {
                bytes_sent += chunk.len();
                let send = tokio::time::timeout(
                    std::time::Duration::from_secs(30),
                    tx.send(Ok(chunk.into_bytes())),
                );
                match tokio::select! {
                    biased;
                    _ = tx.closed() => None,
                    r = send => Some(r),
                } {
                    Some(Ok(Ok(()))) => {}
                    // 客户端断开/慢读超时：停导出，审计记未完成。
                    _ => break 'outer,
                }
            }
            if truncated {
                break;
            }
            if !batch_full {
                completed = true;
                break;
            }
            if rows_sent >= AUDIT_EXPORT_MAX_ROWS {
                // 探一行判是否真截断（恰好导完不误标）。
                truncated = task_state
                    .store
                    .list_audit_cursor(
                        q.actor.as_deref(),
                        q.action.as_deref(),
                        q.from,
                        q.to,
                        cursor,
                        1,
                    )
                    .await
                    .map(|v| !v.is_empty())
                    .unwrap_or(true);
                completed = !truncated;
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            match task_state
                .store
                .list_audit_cursor(
                    q.actor.as_deref(),
                    q.action.as_deref(),
                    q.from,
                    q.to,
                    cursor,
                    AUDIT_EXPORT_BATCH,
                )
                .await
            {
                Ok(next) => batch = next,
                Err(e) => {
                    tracing::warn!("audit export fetch failed: {e:#}");
                    let _ = tx.try_send(Err(std::io::Error::other("audit export failed")));
                    break;
                }
            }
        }
        if header_pending {
            // 无任何行：只下发表头（与旧版空导出一致）。
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                tx.send(Ok(AUDIT_EXPORT_HEADER.as_bytes().to_vec())),
            )
            .await;
            bytes_sent += AUDIT_EXPORT_HEADER.len();
            completed = true;
        }
        // 低6（v0.1.26）+ A37-L12：导出本身写审计，
        // 行数/字节/截断/完成态入 after；断开也记。
        audit(
            &task_state,
            &admin,
            "audit.export",
            "audit_log",
            "export",
            None,
            Some(serde_json::json!({
                "rows": rows_sent,
                "bytes": bytes_sent,
                "truncated": truncated,
                "completed": completed,
            })),
            ip.as_deref(),
        )
        .await;
    });
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    let filename = format!("audit-{}.csv", chrono::Utc::now().format("%Y%m%d-%H%M%S"));
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/csv; charset=utf-8")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{filename}\""),
        )
        .body(axum::body::Body::from_stream(stream))
        .unwrap())
}

/// CSV 字段转义：含逗号/引号/换行时加双引号，内部双引号加倍。
/// N15：行首为 `= + - @ |` 或制表符/回车时先加前缀单引号（再走引号
/// 转义），防 Excel/Sheets 公式注入。
fn csv_field(s: &str) -> String {
    let s = if matches!(
        s.chars().next(),
        Some('=') | Some('+') | Some('-') | Some('@') | Some('|') | Some('\t') | Some('\r')
    ) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

#[utoipa::path(get, path = "/api/v1/admin/settings", tag = "admin", responses((status = 200, description = "系统设置（超管），SystemSetting[]")))]
pub async fn list_settings(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
) -> ApiResult<Vec<SystemSetting>> {
    if !admin.role.can_write_settings() {
        return Err(ApiError::new(ErrorCode::Forbidden, "cannot read settings"));
    }
    let settings = state.store.list_settings().await.map_err(ApiError::from)?;
    ok(settings)
}

#[utoipa::path(patch, path = "/api/v1/admin/settings", tag = "admin", request_body = UpdateSettingsRequest, responses((status = 200, description = "更新系统设置（超管，仅 §3.2 的键），SystemSetting[]")))]
pub async fn update_settings(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Json(req): Json<UpdateSettingsRequest>,
) -> ApiResult<Vec<SystemSetting>> {
    require(&admin, &[AdminRole::SuperAdmin], "update settings")?;
    // m-openapi：typed DTO 只含已知键 + flatten 的未知键；先把 DTO 还原
    // 成 JSON 对象，再走与原来完全相同的逐键校验/写库流程（未知键仍 422）。
    let body = serde_json::to_value(&req)
        .map_err(|_| ApiError::new(ErrorCode::ValidationFailed, "invalid settings body"))?;
    let obj = body
        .as_object()
        .ok_or_else(|| ApiError::new(ErrorCode::ValidationFailed, "object required"))?;
    // 先全量校验再逐键写入：任一键非法时整批不生效，不留半更新。
    let allowed: Vec<String> = iptv_core::default_settings()
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    for (k, v) in obj {
        // 只允许文档 §3.2 列出的键（防乱写）。
        if !allowed.iter().any(|a| a == k) {
            return Err(ApiError::new(
                ErrorCode::ValidationFailed,
                format!("unknown setting: {k}"),
            ));
        }
        // N10 + v0.1.20：全部数值键限幅。低4（v0.1.26）：类型
        // 严格校验——数值键必须是整数（字符串/浮点/布尔此前写
        // 得进、读侧静默回退默认，配置看似生效实则没有）；布尔/
        // 字符串/数组键同理校验类型与长度。
        if let Some((lo, hi)) = setting_numeric_range(k) {
            let Some(n) = v.as_i64() else {
                return Err(ApiError::new(
                    ErrorCode::ValidationFailed,
                    format!("{k} must be an integer"),
                ));
            };
            if n < lo || n > hi {
                return Err(ApiError::new(
                    ErrorCode::ValidationFailed,
                    format!("{k} must be between {lo} and {hi}"),
                ));
            }
        } else {
            validate_setting_value(k, v)?;
        }
    }
    // A-L8：全键同事务写入，中途失败整批回滚。
    let items: Vec<(String, serde_json::Value)> =
        obj.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    state
        .store
        .set_settings_batch(&items)
        .await
        .map_err(ApiError::from)?;
    audit(
        &state,
        &admin,
        "settings.update",
        "settings",
        "system",
        None,
        Some(body),
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    let settings = state.store.list_settings().await.map_err(ApiError::from)?;
    ok(settings)
}

/// 数值型系统设置的写侧限幅表（v0.1.20 补齐全部数值键，与
/// `iptv_core::default_settings` 的数值键一一对应；非数值键返回
/// `None`）。读侧同款校验见 worker 的保留期回退。
fn setting_numeric_range(key: &str) -> Option<(i64, i64)> {
    match key {
        "heartbeat_interval_sec" => Some((5, 3600)),
        "session_timeout_sec" => Some((30, 86400)),
        "play_url_ttl_sec" => Some((60, 86400)),
        "alert_threshold_failed_syncs" => Some((1, 100)),
        "portal_session_ttl_days" | "remember_device_ttl_days" => Some((1, 3650)),
        // M-N（v0.1.19）：日志保留期 1–3650 天，0/负数不再静默
        // 变成保留 1 天删日志；v0.1.20 audit 保留期同款。
        "audit_retention_days" | "log_retention_days" => Some((1, 3650)),
        // v0.1.11：积分系统——新注册默认发分 0..=1_000_000 点，
        // 每次播放消耗 0..=10_000 点（0 = 不扣费）。
        "default_registration_points" => Some((0, 1_000_000)),
        "points_cost_per_playback" => Some((0, 10_000)),
        _ => None,
    }
}

/// 低4（v0.1.26）：非数值系统设置的类型/长度校验。
fn validate_setting_value(key: &str, v: &serde_json::Value) -> Result<(), ApiError> {
    let invalid = |msg: &str| ApiError::new(ErrorCode::ValidationFailed, format!("{key}: {msg}"));
    match key {
        "allow_public_registration" => {
            if !v.is_boolean() {
                return Err(invalid("must be a boolean"));
            }
        }
        "default_locale" => {
            let Some(s) = v.as_str() else {
                return Err(invalid("must be a string"));
            };
            if iptv_i18n::normalize_locale(s).is_none() {
                return Err(invalid("unsupported locale"));
            }
        }
        "available_locales" => {
            let Some(arr) = v.as_array() else {
                return Err(invalid("must be an array"));
            };
            if arr.is_empty() || arr.len() > 16 {
                return Err(invalid("must contain 1 to 16 locales"));
            }
            // A42-L14：规范化后去重校验（重复项拒绝）。
            let mut seen = std::collections::HashSet::new();
            for item in arr {
                let Some(s) = item.as_str() else {
                    return Err(invalid("locales must be strings"));
                };
                let Some(normalized) = iptv_i18n::normalize_locale(s) else {
                    return Err(invalid("unsupported locale"));
                };
                if !seen.insert(normalized) {
                    return Err(invalid("duplicate locales"));
                }
            }
        }
        "cdn_domain" => {
            let Some(s) = v.as_str() else {
                return Err(invalid("must be a string"));
            };
            // A42-L14：cdn_domain 只许 host[:port]（旧版允许
            // 斜杠，可拼出路径注入订阅地址）。空串=未配置。
            // A44-L10：接受 IPv6 字面量 host（[::1] / [::1]:port，
            // 存量配置用 IPv6 主机时改设置不再被拒）。
            let ipv6_ok = s.len() <= 255
                && s.strip_prefix('[').is_some_and(|rest| {
                    rest.split_once(']').is_some_and(|(ip, tail)| {
                        ip.parse::<std::net::Ipv6Addr>().is_ok()
                            && (tail.is_empty()
                                || tail
                                    .strip_prefix(':')
                                    .is_some_and(|p| p.parse::<u16>().is_ok()))
                    })
                });
            let host_ok = s.is_empty()
                || ipv6_ok
                || (s.len() <= 255
                    && !s.chars().any(|c| {
                        c.is_whitespace()
                            || c.is_control()
                            || matches!(c, '@' | '#' | '?' | '/' | '\\')
                    })
                    && {
                        let (name, port) = match s.rsplit_once(':') {
                            Some((n, p))
                                if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) =>
                            {
                                (n, Some(p))
                            }
                            _ => (s, None),
                        };
                        port.is_none_or(|p| p.parse::<u16>().is_ok())
                            && !name.is_empty()
                            && name
                                .chars()
                                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
                            && !name.starts_with(['-', '.'])
                            && !name.ends_with(['-', '.'])
                            && !name.contains("..")
                    });
            if !host_ok {
                return Err(invalid("invalid domain"));
            }
        }
        _ => {
            // 其余已知键（default_settings 新增时）：至少限字符串
            // 长度，防任意大值入库。
            if let Some(s) = v.as_str() {
                if s.len() > 4096 {
                    return Err(invalid("value too long"));
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// m22：文案覆盖（§12.8 `i18n_override`）
// ---------------------------------------------------------------------------

/// 校验覆盖的 locale（须为支持语言）与 key（点分 FTL key 形）。
fn validate_override(locale: &str, key: &str, value: &str) -> Result<String, ApiError> {
    let locale = iptv_i18n::normalize_locale(locale).unwrap_or_else(|| locale.to_string());
    let supported = iptv_i18n::I18n::supported_locales();
    if !supported.contains(&locale.as_str()) && locale != "en-XA" {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            format!("unsupported locale: {locale}"),
        ));
    }
    if key.is_empty()
        || key.len() > 128
        || !key.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        || !key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            format!("invalid i18n key: {key}"),
        ));
    }
    if value.is_empty() || value.chars().count() > 4096 {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "override value must be non-empty and at most 4096 chars",
        ));
    }
    Ok(locale)
}

/// A42-L14：覆盖写后增量更新本进程覆盖表（旧版每次全量
/// 读库刷新，override key 又无限长）。多实例其他进程
/// 仍靠启动装入/各自写时更新，与旧口径一致。
///
/// m22：文案覆盖列表（与 `list_settings` 同权限：仅超管。
/// 中11，v0.1.26：此前注释称同权限但实现任意管理员可读）。
#[utoipa::path(get, path = "/api/v1/admin/i18n-overrides", tag = "admin", responses((status = 200, description = "文案覆盖列表，I18nOverride[]")))]
pub async fn list_i18n_overrides(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
) -> ApiResult<Vec<iptv_dto::I18nOverride>> {
    if !admin.role.can_write_settings() {
        return Err(ApiError::new(
            ErrorCode::Forbidden,
            "cannot read i18n overrides",
        ));
    }
    let list = state
        .store
        .list_i18n_overrides()
        .await
        .map_err(ApiError::from)?;
    ok(list)
}

/// m22：新增/修改单条覆盖（仅超管；空串不许覆盖，用 DELETE 删覆盖）。
#[utoipa::path(put, path = "/api/v1/admin/i18n-overrides", tag = "admin", request_body = iptv_dto::UpsertI18nOverrideRequest, responses((status = 200, description = "新增/改写文案覆盖，I18nOverride[]")))]
pub async fn upsert_i18n_override(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Json(req): Json<iptv_dto::UpsertI18nOverrideRequest>,
) -> ApiResult<Vec<iptv_dto::I18nOverride>> {
    require(&admin, &[AdminRole::SuperAdmin], "update i18n overrides")?;
    let locale = validate_override(&req.locale, &req.key, &req.value)?;
    state
        .store
        .upsert_i18n_override(&locale, &req.key, &req.value)
        .await
        .map_err(ApiError::from)?;
    iptv_i18n::I18n::set_override(&locale, &req.key, &req.value);
    audit(
        &state,
        &admin,
        "i18n_override.upsert",
        "i18n_override",
        &format!("{locale}:{}", req.key),
        None,
        Some(serde_json::json!({"value": req.value})),
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    let list = state
        .store
        .list_i18n_overrides()
        .await
        .map_err(ApiError::from)?;
    ok(list)
}

#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
pub struct I18nOverrideQuery {
    pub locale: String,
    pub key: String,
}

/// m22：删除单条覆盖（仅超管；不存在也返回当前列表，不报 404，
/// 与“覆盖不存在即无覆盖”语义一致）。
#[utoipa::path(delete, path = "/api/v1/admin/i18n-overrides", tag = "admin", params(I18nOverrideQuery), responses((status = 200, description = "删除文案覆盖，I18nOverride[]")))]
pub async fn delete_i18n_override(
    State(state): State<Arc<AppState>>,
    admin: AdminAuth,
    headers: HeaderMap,
    Query(q): Query<I18nOverrideQuery>,
) -> ApiResult<Vec<iptv_dto::I18nOverride>> {
    require(&admin, &[AdminRole::SuperAdmin], "delete i18n overrides")?;
    if q.key.len() > 128 || q.locale.len() > 32 {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "invalid i18n key",
        ));
    }
    let locale = iptv_i18n::normalize_locale(&q.locale).unwrap_or(q.locale.clone());
    state
        .store
        .delete_i18n_override(&locale, &q.key)
        .await
        .map_err(ApiError::from)?;
    iptv_i18n::I18n::remove_override(&locale, &q.key);
    audit(
        &state,
        &admin,
        "i18n_override.delete",
        "i18n_override",
        &format!("{locale}:{}", q.key),
        None,
        None,
        ip_of(&headers, admin.peer).as_deref(),
    )
    .await;
    let list = state
        .store
        .list_i18n_overrides()
        .await
        .map_err(ApiError::from)?;
    ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_field_escapes_formula_prefix() {
        // N15：行首危险字符加前缀单引号，正常字段不动。
        assert_eq!(csv_field("=2+5"), "'=2+5");
        assert_eq!(csv_field("+2+5"), "'+2+5");
        assert_eq!(csv_field("-2+5"), "'-2+5");
        assert_eq!(csv_field("@SUM(A1:A2)"), "'@SUM(A1:A2)");
        assert_eq!(csv_field("|calc"), "'|calc");
        assert_eq!(csv_field("\t=2+5"), "'\t=2+5");
        assert_eq!(csv_field("\r=2+5"), "\"'\r=2+5\"");
        assert_eq!(csv_field("plain"), "plain");
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("=a,b"), "\"'=a,b\"");
        assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
    }

    /// M-D：上传认领后台心跳续租 + 条件释放不覆盖接管者。
    #[tokio::test]
    async fn upload_claim_heartbeat_and_conditional_finish() {
        let path = std::env::temp_dir().join(format!(
            "iptv-api-upload-claim-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let url = format!("sqlite://{}?mode=rwc", path.display());
        let store = Arc::new(Store::connect(&url).await.unwrap());
        store.migrate().await.unwrap();
        let src = store
            .create_source(&CreateSourceRequest {
                name: "upload-claim".to_string(),
                url: None,
                sync_interval_sec: Some(3600),
                http_headers: None,
                epg_url: None,
                on_missing: None,
                auto_enable_new: None,
                enabled: Some(true),
            })
            .await
            .unwrap();
        let (claimed, token) = store
            .claim_source_sync_token(src.id, Utc::now() + Duration::seconds(3600))
            .await
            .unwrap();
        assert!(claimed);
        let mut claim = UploadClaim::with_heartbeat(
            store.clone(),
            src.id,
            token.unwrap(),
            Duration::seconds(3600),
            std::time::Duration::from_millis(50),
        );
        // 拨旧认领时间，心跳应刷回。
        let old = Utc::now().timestamp() - 1000;
        sqlx::query("UPDATE playlist_source SET sync_claimed_at = ? WHERE id = ?")
            .bind(old)
            .bind(src.id)
            .execute(store.pool())
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(220)).await;
        assert!(!claim.token_lost());
        let claimed_at: Option<i64> =
            sqlx::query_scalar("SELECT sync_claimed_at FROM playlist_source WHERE id = ?")
                .bind(src.id)
                .fetch_one(store.pool())
                .await
                .unwrap();
        assert!(claimed_at.unwrap() > old + 900);
        // 条件释放成功写回 ok 并清 token，可再次认领。
        claim.finish("ok", None).await;
        let after = store.get_source(src.id).await.unwrap().unwrap();
        assert_eq!(after.last_status.as_deref(), Some("ok"));
        // 旧持有者 finish 不覆盖接管者：新认领后用旧 token 释放。
        let (claimed2, token2) = store
            .claim_source_sync_token(src.id, Utc::now() + Duration::seconds(3600))
            .await
            .unwrap();
        assert!(claimed2);
        let mut stale = UploadClaim::with_heartbeat(
            store.clone(),
            src.id,
            "stale-token".to_string(),
            Duration::seconds(3600),
            std::time::Duration::from_secs(3600),
        );
        stale.finish("failed", Some("stale")).await;
        let after2 = store.get_source(src.id).await.unwrap().unwrap();
        assert_eq!(after2.last_status.as_deref(), Some("syncing"));
        // 真持有者仍可释放。
        assert!(store
            .update_source_sync_claimed(
                src.id,
                &token2.unwrap(),
                Utc::now() + Duration::seconds(3600),
                "ok",
                None,
            )
            .await
            .unwrap());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn upload_sync_rejection_vectors() {
        // v0.1.17：与 Worker `source_sync_rejection` 同一组测试向量，
        // 两边逻辑须一致（0 台拒、原有 >=100 且新量不足一半拒、其余放行）。
        assert!(upload_sync_rejection(2900, 0).is_some());
        assert!(upload_sync_rejection(0, 0).is_some());
        assert!(upload_sync_rejection(2900, 1000).is_some());
        assert!(upload_sync_rejection(2900, 1450).is_none());
        assert!(upload_sync_rejection(50, 10).is_none());
        assert!(upload_sync_rejection(2900, 2900).is_none());
        // 边界：恰好一半放行（fetched*2 == existing 不算不足一半）。
        assert!(upload_sync_rejection(100, 50).is_none());
        assert!(upload_sync_rejection(100, 49).is_some());
        // 原有 <100 时只拦 0 台。
        assert!(upload_sync_rejection(99, 1).is_none());
    }
}
