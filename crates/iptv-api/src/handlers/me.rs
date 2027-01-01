//! 门户「我的资料」与订阅（v0.1.14）。
//!
//! 门户接口以会话内 user_id 为准。订阅 Token 只用于
//! `GET /sub/{token}.m3u` 获取全部 active/public 频道；频道地址为
//! 7 天用户绑定签名，不含 Token，改 Token 后 version 递增使旧地址失效。
// 作者: Passwd Word

use crate::{masked, ok, ApiError, ApiResult, AppState, PortalAuth};
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use axum::Json;
use chrono::Utc;
use iptv_auth::{hash_password_async, verify_password_async, Argon2Outcome};
use iptv_core::sign_user_play_url;
use iptv_dto::{
    ChangePasswordRequest, Channel, DeviceView, ErrorCode, MePlan, MeResponse, MeSettingsPatch,
    MeUser, PageQuery, Paged, PlaybackEvent, SetupAccountRequest, SubscriptionTokenResponse,
    UpdateSubscriptionTokenRequest,
};
use iptv_store::{NewAuditLog, UserAccount};
use serde::Deserialize;
use std::sync::Arc;

#[derive(Debug, Deserialize, Default, utoipa::IntoParams)]
pub struct ChannelListQuery {
    #[serde(default = "default_page")]
    pub page: u32,
    #[serde(default = "default_page_size")]
    pub page_size: u32,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub group: Option<String>,
}
fn default_page() -> u32 {
    1
}
fn default_page_size() -> u32 {
    20
}

async fn load_account(state: &Arc<AppState>, user_id: i64) -> Result<UserAccount, ApiError> {
    state
        .store
        .get_user_account(user_id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "user not found"))
}

/// 低5（v0.1.26）：Host 头格式校验——只接受 `hostname[:port]` /
/// `[ipv6][:port]`，拒绝含 `@`、`/`、空白、控制字符的注入值
/// （此前任意 Host 直拼进订阅 URL，可生成指向攻击者域的地址）。
fn valid_host_header(raw: &str) -> Option<String> {
    let host = raw.trim();
    if host.is_empty() || host.len() > 255 {
        return None;
    }
    if host
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '@' | '/' | '\\' | '#' | '?'))
    {
        return None;
    }
    // 拆端口：[ipv6]:port 或 hostname:port。
    let (name, port) = if let Some(rest) = host.strip_prefix('[') {
        let (ip, tail) = rest.split_once(']')?;
        if ip.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        let port = if tail.is_empty() {
            None
        } else {
            Some(tail.strip_prefix(':')?)
        };
        (host, port)
    } else {
        match host.rsplit_once(':') {
            Some((name, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
                (name, Some(port))
            }
            _ => (host, None),
        }
    };
    if let Some(port) = port {
        if port.parse::<u16>().is_err() {
            return None;
        }
    }
    if !host.starts_with('[') {
        let name_ok = !name.is_empty()
            && name.len() <= 253
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
            && !name.starts_with(['-', '.'])
            && !name.ends_with(['-', '.'])
            && !name.contains("..");
        if !name_ok {
            return None;
        }
    }
    Some(host.to_string())
}

/// 对外 origin（订阅 URL / M3U 台地址用）。
pub fn public_origin(state: &AppState, headers: &HeaderMap) -> String {
    public_origin_with_peer(state, headers, None)
}

/// A37-L5：转发头只在对端为本机/内网时采信（公网对端
/// 自带 X-Forwarded-Host/Proto 可把订阅地址指向攻击者
/// 域）；公网对端只认 Host 头本身。
pub fn public_origin_with_peer(
    state: &AppState,
    headers: &HeaderMap,
    peer: Option<std::net::SocketAddr>,
) -> String {
    let trust_forwarded = crate::peer_trusts_forwarded(peer);
    let host = headers
        .get("x-forwarded-host")
        .filter(|_| trust_forwarded)
        .or_else(|| headers.get(header::HOST))
        .and_then(|v| v.to_str().ok())
        .and_then(valid_host_header);
    let scheme = headers
        .get("x-forwarded-proto")
        .filter(|_| trust_forwarded)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s == "http" || s == "https")
        .unwrap_or_else(|| "http".to_string());
    match host {
        Some(h) => format!("{scheme}://{h}"),
        None => state
            .config
            .portal_base_url
            .trim_end_matches('/')
            .to_string(),
    }
}

pub fn subscription_response(
    state: &AppState,
    headers: &HeaderMap,
    account: &UserAccount,
) -> SubscriptionTokenResponse {
    subscription_response_with_peer(state, headers, account, None)
}

pub fn subscription_response_with_peer(
    state: &AppState,
    headers: &HeaderMap,
    account: &UserAccount,
    peer: Option<std::net::SocketAddr>,
) -> SubscriptionTokenResponse {
    SubscriptionTokenResponse {
        subscription_token: account.subscription_token.clone(),
        subscription_url: format!(
            "{}/sub/{}.m3u",
            public_origin_with_peer(state, headers, peer),
            account.subscription_token
        ),
        subscription_token_version: account.user.subscription_token_version,
    }
}

async fn audit_user(
    state: &Arc<AppState>,
    user_id: i64,
    action: &str,
    headers: &HeaderMap,
    peer: std::net::SocketAddr,
) {
    // 审计只记动作与用户 id，绝不记订阅 Token 或密码相关值。
    // 中1（v0.1.26）：写失败走统一入口留日志+指标，不再静默吞。
    crate::write_audit_logged(
        state,
        &NewAuditLog {
            actor: format!("user:{user_id}"),
            actor_role: Some("portal".to_string()),
            action: action.to_string(),
            object_type: "user".to_string(),
            object_id: user_id.to_string(),
            before_json: None,
            after_json: None,
            ip_address: crate::client_ip(headers, Some(peer)),
        },
    )
    .await;
}

/// GET /api/v1/me：账号、积分、订阅地址与补设状态。
#[utoipa::path(get, path = "/api/v1/me", tag = "me", responses((status = 200, description = "我的资料聚合（MeResponse）")))]
pub async fn get_me(
    State(state): State<Arc<AppState>>,
    auth: PortalAuth,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
) -> ApiResult<MeResponse> {
    let account = load_account(&state, auth.user_id).await?;
    let user = &account.user;
    let plan = match user.plan_id {
        Some(pid) => state
            .store
            .get_plan(pid)
            .await
            .map_err(ApiError::from)?
            .map(|p| MePlan {
                name: p.name,
                expires_at: user.expires_at,
            }),
        None => None,
    };
    let channel_groups = state
        .store
        .list_public_channel_groups()
        .await
        .map_err(ApiError::from)?;
    let sub = subscription_response_with_peer(&state, &headers, &account, Some(peer));
    ok(MeResponse {
        user: MeUser {
            id: user.id,
            username: user.username.clone(),
            display_name: user.display_name.clone(),
            email: user.email.clone(),
            phone: user.phone.clone(),
            status: user.status.clone(),
            locale: user.locale.clone(),
            theme: user.theme.clone(),
            expires_at: user.expires_at,
            has_password: user.has_password,
        },
        plan,
        channel_groups,
        subscription_token: sub.subscription_token,
        subscription_url: sub.subscription_url,
        subscription_token_version: sub.subscription_token_version,
        points_balance: user.points_balance,
        points_cost_per_playback: state
            .store
            .get_setting_i64("points_cost_per_playback")
            .await
            .max(0),
        account_setup_required: user.account_setup_required,
    })
}

/// A35-M2：改密/补设尝试限流——user 5 次/分钟 + IP
/// 30 次/分钟，成功失败都计数（循环正确改密烧 Argon2
/// 此前不限速，2 账号即可占满全局许可饿死登录）。
fn check_password_change_limit(
    state: &Arc<AppState>,
    user_id: i64,
    headers: &HeaderMap,
    peer: Option<std::net::SocketAddr>,
) -> Result<(), ApiError> {
    // A37-L2：先 peek 双桶再双记——旧版顺序 check 时一桶
    // 已满仍消耗另一桶（同 NAT 他人/IP 预算连带消耗）。
    let user_key = format!("pw-change-user:{user_id}");
    // IP 桶只在能确定客户端 IP 时计（无网关头/peer 时不
    // 落全站共享 unknown 桶连带锁死）。
    let ip_key = crate::client_ip(headers, peer).map(|ip| format!("pw-change-ip:{ip}"));
    // A42-L2：双桶原子记账，不连带消耗。
    let allowed = match ip_key.as_deref() {
        Some(k) => state.password_change_user_limiter.check_pair(
            &user_key,
            &state.password_change_ip_limiter,
            k,
        ),
        None => state.password_change_user_limiter.check(&user_key),
    };
    if !allowed {
        return Err(ApiError::new(ErrorCode::RateLimited, "too many requests"));
    }
    Ok(())
}

/// A35-L1：密码变更后失效该账号已知好 IP（用户名/邮箱
/// 两种标识桶都清）。
fn forget_known_good_for_account(state: &Arc<AppState>, account: &UserAccount) {
    // A42-M1：known-good 按精确键清（登录标识为小写形，
    // 存量混合大小写一并清小写形）。
    for ident in [&account.user.username, &account.user.email]
        .into_iter()
        .flatten()
    {
        crate::forget_login_known_good(state, &crate::known_good_exact_key("user", ident));
        crate::forget_login_known_good(
            state,
            &crate::known_good_exact_key("user", &ident.to_ascii_lowercase()),
        );
    }
}

/// POST /api/v1/me/account/setup：存量已登录用户补设用户名/密码。
#[utoipa::path(post, path = "/api/v1/me/account/setup", tag = "me", request_body = SetupAccountRequest, responses((status = 200, description = "补设成功")))]
pub async fn setup_account(
    State(state): State<Arc<AppState>>,
    auth: PortalAuth,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<SetupAccountRequest>,
) -> ApiResult<serde_json::Value> {
    // A35-M2/A37-L2：补设尝试限流（成功失败都计数，进
    // Argon2 前）；带真实 peer，IP 桶不再只靠转发头。
    check_password_change_limit(&state, auth.user_id, &headers, Some(peer))?;
    let account = load_account(&state, auth.user_id).await?;
    if !account.user.account_setup_required {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "account already set up; use change password instead",
        ));
    }
    let username = req
        .username
        .as_deref()
        .map(iptv_core::normalize_username)
        .filter(|v| !v.is_empty())
        .or_else(|| account.user.username.clone());
    let Some(username) = username else {
        return Err(ApiError::with_key(
            ErrorCode::UnprocessableEntity,
            "errors.username-invalid",
            "username required",
            vec![],
        ));
    };
    if !iptv_core::validate_username(&username) {
        return Err(ApiError::with_key(
            ErrorCode::UnprocessableEntity,
            "errors.username-invalid",
            "username invalid",
            vec![],
        ));
    }
    if !crate::password_length_ok(&req.password) {
        return Err(ApiError::with_key(
            ErrorCode::UnprocessableEntity,
            "errors.password-too-short",
            "password must be at least 8 characters",
            vec![],
        ));
    }
    let password_hash = hash_password_async(&req.password)
        .await
        .map_err(crate::argon2_error)?;
    // M-A（v0.1.19）：补设 + bump + 吊销其他会话（当前保留）+
    // 结束租约同一事务。
    let updated = state
        .store
        .setup_account_and_revoke(
            auth.user_id,
            Some(&username),
            &password_hash,
            Some(auth.session_id),
        )
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "user not found"))?;
    // A32-L4：补设审计已在 store 事务内写入（冷却判定
    // 依据），此处不再重复写。
    forget_known_good_for_account(&state, &updated);
    ok(serde_json::json!({
        "username": updated.user.username,
        "account_setup_required": updated.user.account_setup_required,
    }))
}

/// POST /api/v1/me/password：改密码（已有密码时验当前密码）。
#[utoipa::path(post, path = "/api/v1/me/password", tag = "me", request_body = ChangePasswordRequest, responses((status = 200, description = "改密成功")))]
pub async fn change_password(
    State(state): State<Arc<AppState>>,
    auth: PortalAuth,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<ChangePasswordRequest>,
) -> ApiResult<serde_json::Value> {
    // A35-M2：改密尝试限流（成功失败都计数，进 Argon2 前）。
    check_password_change_limit(&state, auth.user_id, &headers, Some(peer))?;
    let account = load_account(&state, auth.user_id).await?;
    // A-L4：无密码账号只能走补设入口（写 account_setup
    // 审计供 Token 冷却判定），不再经改密绕过。
    if account.password_hash.is_none() {
        return Err(ApiError::with_key(
            ErrorCode::Forbidden,
            "errors.password-setup-required",
            "set up your account first",
            vec![],
        ));
    }
    if let Some(current_hash) = account.password_hash.as_deref() {
        // v0.1.20（改密验密限流）：验当前密码前先查失败桶（按
        // user 与按 IP 双 key，任一达上限即 429，不进 Argon2）；
        // 验密失败记一笔，成功重置 user key。窃会话者换 IP 也
        // 受 user 桶约束，不能不限速猜当前密码。
        // A-L6：无网关时用真实 peer，不再全站共享 unknown 桶。
        let ip = crate::client_ip(&headers, Some(peer)).unwrap_or_else(|| "unknown".to_string());
        // A42-L5：当前密码验密 user 桶改密/Token 共用
        // （旧版分桶合计约 15 次/分钟 oracle）；IP 桶分开。
        let user_key = format!("current-pw-user:{}", auth.user_id);
        let ip_key = format!("change-pw-ip:{ip}");
        if state.password_verify_limiter.is_limited(&user_key)
            || state.password_verify_limiter.is_limited(&ip_key)
        {
            return Err(ApiError::new(ErrorCode::RateLimited, "too many requests"));
        }
        let current = req.current_password.as_deref().unwrap_or("");
        // A42-L5：超长当前密码不进 argon2，dummy 同口径 401。
        if current.len() > 1024 {
            iptv_auth::verify_dummy_password_async(current).await;
            state.password_verify_limiter.record_failure(&user_key);
            state.password_verify_limiter.record_failure(&ip_key);
            return Err(ApiError::with_key(
                ErrorCode::Unauthorized,
                "errors.current-password-invalid",
                "current password invalid",
                vec![],
            ));
        }
        match verify_password_async(current_hash, current).await {
            Argon2Outcome::Ok(true) => {
                state.password_verify_limiter.reset(&user_key);
            }
            Argon2Outcome::Ok(false) => {
                state.password_verify_limiter.record_failure(&user_key);
                state.password_verify_limiter.record_failure(&ip_key);
                return Err(ApiError::with_key(
                    ErrorCode::Unauthorized,
                    "errors.current-password-invalid",
                    "current password invalid",
                    vec![],
                ));
            }
            // 信号量满：返回 503（不伪装成密码错误，也不记失败桶）。
            Argon2Outcome::Overloaded => return Err(crate::argon2_overloaded()),
        }
    }
    if !crate::password_length_ok(&req.new_password) {
        return Err(ApiError::with_key(
            ErrorCode::UnprocessableEntity,
            "errors.password-too-short",
            "password must be at least 8 characters",
            vec![],
        ));
    }
    let password_hash = hash_password_async(&req.new_password)
        .await
        .map_err(crate::argon2_error)?;
    // M-A（v0.1.19）：改密 + bump + 吊销其他会话（当前保留）+
    // 结束租约同一事务。
    // A37-L11：store 返回 false（用户已不存在）不得假
    // 成功假审计。
    let updated = state
        .store
        .set_user_password_hash_and_revoke(auth.user_id, &password_hash, Some(auth.session_id))
        .await
        .map_err(ApiError::from)?;
    if !updated {
        return Err(ApiError::new(ErrorCode::NotFound, "user not found"));
    }
    audit_user(&state, auth.user_id, "user.password_change", &headers, peer).await;
    forget_known_good_for_account(&state, &account);
    ok(serde_json::json!({ "updated": true }))
}

/// H-1（v0.1.26）：Token 修改请求体——在 DTO 字段外加当前密码
/// 再认证。`current_password` 只走请求体（低6：不再接受
/// x-current-password 头）；账号已设密码时必填且须验过，
/// 窃会话者不能改/重置 Token 劫持订阅。未设密码的存量
/// 账号（待补设）禁止改 Token（低5）。
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct UpdateSubscriptionTokenBody {
    pub token: String,
    #[serde(default)]
    pub current_password: Option<String>,
}

#[derive(Debug, Deserialize, Default, utoipa::ToSchema)]
pub struct ResetSubscriptionTokenBody {
    #[serde(default)]
    pub current_password: Option<String>,
}

/// H-1：Token 修改/重置共同护栏——尝试限流（user+IP 双 key，
/// 10 次/分钟，成功失败都计数，占用 oracle 与审计灌表都被钳）
/// + 当前密码再认证（验密失败另记 password_verify 失败桶）。
async fn guard_token_change(
    state: &Arc<AppState>,
    auth: &PortalAuth,
    peer: std::net::SocketAddr,
    headers: &HeaderMap,
    current_password: Option<&str>,
) -> Result<(), ApiError> {
    // A-L6：真实 peer IP 参与桶键。
    let ip = crate::client_ip(headers, Some(peer)).unwrap_or_else(|| "unknown".to_string());
    let user_key = format!("token-change-user:{}", auth.user_id);
    let ip_key = format!("token-change-ip:{ip}");
    // A42-L2：双 key 原子记账，不连带消耗。
    if !state
        .token_change_limiter
        .check_pair(&user_key, &state.token_change_limiter, &ip_key)
    {
        return Err(ApiError::new(ErrorCode::RateLimited, "too many requests"));
    }
    let account = load_account(state, auth.user_id).await?;
    // 低5（v0.1.27）：无密码存量账号补设完成前禁止改/重置
    // 订阅 Token——旧版无密码可验，窃会话即可劫持订阅。
    // A-L4：无密码存量账号补设密码后 24 小时内禁止改
    // Token——窃会话者先自设密码再改 Token 的两步绕过被
    // 冷却期挡住，给账号主人留发现/找回窗口（补设写审计）。
    // A32-L4：冷却判定 fail-closed——查审计失败回 500，
    // 不再 if-let-Ok 静默跳过冷却。
    let setup_at = state
        .store
        .latest_account_setup_at(auth.user_id)
        .await
        .map_err(ApiError::from)?;
    if let Some(setup_at) = setup_at {
        if Utc::now().timestamp() - setup_at < 24 * 3600 {
            return Err(ApiError::with_key(
                ErrorCode::Forbidden,
                "errors.password-setup-required",
                "subscription token cannot be changed within 24 hours of setting a password",
                vec![],
            ));
        }
    }
    let Some(password_hash) = account.password_hash.as_deref() else {
        return Err(ApiError::with_key(
            ErrorCode::Forbidden,
            "errors.password-setup-required",
            "set a login password before changing the subscription token",
            vec![],
        ));
    };
    // A42-L5：user 桶与改密共用 current-pw-user（oracle
    // 总量钳制）；IP 桶仍独立（token_verify_limiter）。
    let verify_user_key = format!("current-pw-user:{}", auth.user_id);
    let verify_ip_key = format!("token-verify-ip:{ip}");
    if state.password_verify_limiter.is_limited(&verify_user_key)
        || state.token_verify_limiter.is_limited(&verify_ip_key)
    {
        return Err(ApiError::new(ErrorCode::RateLimited, "too many requests"));
    }
    // 低6：当前密码只走请求体，不再接受 x-current-password
    // 头（头易被中间层日志记录；仓内前端均走 body）。
    let current = current_password.unwrap_or_default();
    if current.len() > 1024 {
        iptv_auth::verify_dummy_password_async(current).await;
        state
            .password_verify_limiter
            .record_failure(&verify_user_key);
        state.token_verify_limiter.record_failure(&verify_ip_key);
        return Err(ApiError::with_key(
            ErrorCode::Unauthorized,
            "errors.current-password-invalid",
            "current password invalid",
            vec![],
        ));
    }
    match verify_password_async(password_hash, current).await {
        Argon2Outcome::Ok(true) => {
            state.password_verify_limiter.reset(&verify_user_key);
            Ok(())
        }
        Argon2Outcome::Ok(false) => {
            state
                .password_verify_limiter
                .record_failure(&verify_user_key);
            state.token_verify_limiter.record_failure(&verify_ip_key);
            Err(ApiError::with_key(
                ErrorCode::Unauthorized,
                "errors.current-password-invalid",
                "current password invalid",
                vec![],
            ))
        }
        Argon2Outcome::Overloaded => Err(crate::argon2_overloaded()),
    }
}

/// PUT /api/v1/me/subscription-token：自定义订阅 Token。
#[utoipa::path(put, path = "/api/v1/me/subscription-token", tag = "me", request_body = UpdateSubscriptionTokenRequest, responses((status = 200, description = "自定义成功"), (status = 409, description = "Token 已被使用"), (status = 422, description = "Token 格式不合法")))]
pub async fn update_subscription_token(
    State(state): State<Arc<AppState>>,
    auth: PortalAuth,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<UpdateSubscriptionTokenBody>,
) -> ApiResult<SubscriptionTokenResponse> {
    // H-1：先限流+再认证，再验格式/占用——未过再认证者连占用
    // 与否都探不到；冲突失败同样消耗尝试桶（失败计数）。
    guard_token_change(
        &state,
        &auth,
        peer,
        &headers,
        req.current_password.as_deref(),
    )
    .await?;
    let token = req.token.trim();
    if !iptv_core::validate_subscription_token(token) {
        return Err(ApiError::with_key(
            ErrorCode::UnprocessableEntity,
            "errors.subscription-token-invalid",
            "subscription token must be 8-64 chars of letters, digits, underscore or hyphen",
            vec![],
        ));
    }
    let account = state
        .store
        .set_subscription_token(auth.user_id, token)
        .await
        .map_err(|e| {
            if iptv_store::is_unique_violation_error(&e) {
                ApiError::with_key(
                    ErrorCode::Conflict,
                    "errors.subscription-token-taken",
                    "subscription token already in use",
                    vec![],
                )
            } else {
                ApiError::from(e)
            }
        })?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "user not found"))?;
    audit_user(
        &state,
        auth.user_id,
        "user.subscription_token_update",
        &headers,
        peer,
    )
    .await;
    // A42-L4：旧 Token known-good 缓存失效。
    crate::forget_sub_token_good(&state, auth.user_id);
    ok(subscription_response_with_peer(
        &state,
        &headers,
        &account,
        Some(peer),
    ))
}

/// POST /api/v1/me/subscription-token/reset：随机重置订阅 Token。
#[utoipa::path(post, path = "/api/v1/me/subscription-token/reset", tag = "me", responses((status = 200, description = "重置成功")))]
pub async fn reset_subscription_token(
    State(state): State<Arc<AppState>>,
    auth: PortalAuth,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    body: Option<Json<ResetSubscriptionTokenBody>>,
) -> ApiResult<SubscriptionTokenResponse> {
    let current_password = body.and_then(|Json(b)| b.current_password);
    guard_token_change(&state, &auth, peer, &headers, current_password.as_deref()).await?;
    let account = state
        .store
        .reset_subscription_token(auth.user_id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "user not found"))?;
    audit_user(
        &state,
        auth.user_id,
        "user.subscription_token_reset",
        &headers,
        peer,
    )
    .await;
    crate::forget_sub_token_good(&state, auth.user_id);
    ok(subscription_response_with_peer(
        &state,
        &headers,
        &account,
        Some(peer),
    ))
}

/// GET /sub/{token}.m3u：凭订阅 Token 获取全部 active/public 频道。
/// 账号 suspended/expired/到期时直接拒绝；不看套餐、分组、设备、并发。
#[utoipa::path(get, path = "/sub/{token}.m3u", tag = "me", responses((status = 200, description = "订阅 M3U（text/plain）")))]
pub async fn subscription_m3u(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    Path(rest): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    // 中2（v0.1.27）：失败桶后置——旧版查库前按 IP 拦截，
    // 同 IP 任一攻击者刷满失败桶即连带合法订阅刷新 429。
    // A37-L3：失败桶改「预记+成功退还」——旧版 peek 后
    // 查 DB、失败再 record，并发猜测可全部越过 peek 打
    // DB；现在查 DB 前原子预记一笔（桶满直接 429 不打
    // DB），验证成功退还，净计数只记失败。known-good
    // 缓存命中的合法 Token 不预记、不受桶满影响（缓存
    // 只绕桶门不绕鉴权，撤销/停用仍即时生效）。
    let ip = crate::client_ip(&headers, Some(peer)).unwrap_or_else(|| "unknown".to_string());
    let fail_key = format!("sub-fail:{ip}");
    let not_found = |state: &Arc<AppState>| {
        state.preauth_fail_limiter.record_failure(&fail_key);
        if state.preauth_fail_limiter.is_limited(&fail_key) {
            ApiError::new(ErrorCode::RateLimited, "too many requests")
        } else {
            ApiError::new(ErrorCode::NotFound, "subscription not found")
        }
    };
    let Some(token) = rest.strip_suffix(".m3u") else {
        return Err(not_found(&state));
    };
    if token.contains('/') || !iptv_core::validate_subscription_token(token) {
        return Err(not_found(&state));
    }
    let token_hash = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(token.as_bytes()))
    };
    let known_good = state
        .sub_token_good_cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&token_hash)
        .is_some_and(|(exp, _)| *exp > std::time::Instant::now());
    // A42-L3/M2：预记令牌记实际落桶（自身/溢出）与窗口，
    // 退还精确不跨窗口误退。
    let reservation = if known_good {
        None
    } else {
        match state.preauth_fail_limiter.check_reserved(&fail_key) {
            Some(r) => Some(r),
            None => return Err(ApiError::new(ErrorCode::RateLimited, "too many requests")),
        }
    };
    let reserved = reservation.is_some();
    // 预记已记账的失败响应：桶满改 429，未满 404；
    // known-good 路径未预记，失败时补记一笔。
    let failure = |state: &Arc<AppState>| {
        if !reserved {
            state.preauth_fail_limiter.record_failure(&fail_key);
        }
        if state.preauth_fail_limiter.is_limited(&fail_key) {
            ApiError::new(ErrorCode::RateLimited, "too many requests")
        } else {
            ApiError::new(ErrorCode::NotFound, "subscription not found")
        }
    };
    // A32-L2：订阅限流前置到查 DB 前（key 用 token 哈希，
    // 合法 token 与猜测 token 不同桶不连带）——known-good
    // 缓存绕失败桶时也不能不限速打 DB。限流拒绝不是
    // Token 失败，退还预记。
    if let Err(e) =
        crate::check_playback_limit(&state.sub_limiter, &format!("sub:{ip}:{token_hash}"))
    {
        if let Some(r) = &reservation {
            state.preauth_fail_limiter.refund_reserved(r);
        }
        return Err(e);
    }
    let account = match state.store.find_user_by_subscription_token(token).await {
        Ok(Some(account)) => account,
        Ok(None) => return Err(failure(&state)),
        Err(e) => {
            if let Some(r) = &reservation {
                state.preauth_fail_limiter.refund_reserved(r);
            }
            return Err(ApiError::from(e));
        }
    };
    if iptv_core::ensure_user_can_play(&account.user, Utc::now()).is_err() {
        // A-L1：停用/过期与查无此 Token 同回 404，不再以
        // 不同错误码成有效 Token 预言机。
        return Err(failure(&state));
    }
    if let Some(r) = &reservation {
        state.preauth_fail_limiter.refund_reserved(r);
    }
    let _ = reserved;
    // A35-M3/A37-M3/A42-M3：每用户并发 2 + 全局并发 32——此前
    // 无全局钳制，多账号慢读可堆积全量 M3U（49.5 万台
    // 单次约 95MB）OOM。许可移入流式响应体，持有到
    // 下载结束/断开，不再生成完即释放。
    // A37-L3：先取许可再记每用户生成配额——旧版配额在
    // 许可前消耗，并发被拒的请求也烧 30 次/分钟预算。
    let sub_sem = AppState::keyed_semaphore_with_permits(
        &state.sub_user_semaphores,
        &format!("sub-user:{}", account.user.id),
        2,
    );
    let user_permit = sub_sem
        .try_acquire_owned()
        .map_err(|_| ApiError::new(ErrorCode::RateLimited, "too many requests"))?;
    crate::check_playback_limit(
        &state.sub_user_limiter,
        &format!("sub-user:{}", account.user.id),
    )?;
    {
        let mut cache = state
            .sub_token_good_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // A35-L3：已登记 Token 满表时也刷新过期。
        if cache.len() >= 10_000 && !cache.contains_key(&token_hash) {
            let now = std::time::Instant::now();
            cache.retain(|_, (exp, _)| *exp > now);
        }
        // A32-L2：满表不 clear 连带全部合法 token 被 429，
        // 本次不登记即可。A42-L4：带 user_id 供失效。
        if cache.len() < 10_000 || cache.contains_key(&token_hash) {
            cache.insert(
                token_hash,
                (
                    std::time::Instant::now() + std::time::Duration::from_secs(3600),
                    account.user.id,
                ),
            );
        }
    }
    // A42-M3：频道清单共享缓存（15 秒 TTL）+ 单飞加载——
    // 旧版每次订阅全量物化占 DB 池，许可罩全量加载+慢
    // 下载，2 账号慢读即全站订阅 429。现清单全站共用
    // 一份 Arc，加载不占全局许可；全局许可在加载后取得
    // 只罩流式下载（单流内存只有分块，上限放宽到 32）。
    let channels = {
        // 单飞加载等待有界：加载卡死时不无限排队占连接。
        let mut cache = match tokio::time::timeout(
            std::time::Duration::from_secs(30),
            state.sub_channels_cache.lock(),
        )
        .await
        {
            Ok(cache) => cache,
            Err(_) => {
                return Err(ApiError::new(ErrorCode::RateLimited, "too many requests"));
            }
        };
        match &*cache {
            Some((loaded_at, channels))
                if loaded_at.elapsed() < std::time::Duration::from_secs(15) =>
            {
                channels.clone()
            }
            _ => {
                let loaded = Arc::new(
                    state
                        .store
                        .list_subscription_channels()
                        .await
                        .map_err(ApiError::from)?,
                );
                *cache = Some((std::time::Instant::now(), loaded.clone()));
                loaded
            }
        }
    };
    let global_permit = state
        .sub_global_semaphore
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::new(ErrorCode::RateLimited, "too many requests"))?;
    let origin = public_origin_with_peer(&state, &headers, Some(peer));
    let exp = Utc::now().timestamp() + 7 * 86400;
    // A37-M3：流式生成（每块 512 台）——不再整份 M3U
    // 字符串进内存；许可随流状态持有到下载结束，
    // 慢读客户端占的只是 4 个全局许可之一。
    struct SubStream {
        channels: Arc<Vec<iptv_store::SubscriptionChannel>>,
        index: usize,
        header_sent: bool,
        store: Arc<iptv_store::Store>,
        last_version_check: std::time::Instant,
        origin: String,
        play_secret: String,
        user_id: i64,
        subscription_token_version: i64,
        play_credential_version: i64,
        exp: i64,
        _user_permit: tokio::sync::OwnedSemaphorePermit,
        _global_permit: tokio::sync::OwnedSemaphorePermit,
    }
    let stream_state = SubStream {
        channels,
        index: 0,
        header_sent: false,
        store: state.store.clone(),
        last_version_check: std::time::Instant::now(),
        origin,
        play_secret: state.config.play_secret.clone(),
        user_id: account.user.id,
        subscription_token_version: account.user.subscription_token_version,
        play_credential_version: account.user.play_credential_version,
        exp,
        _user_permit: user_permit,
        _global_permit: global_permit,
    };
    let stream = futures_util::stream::unfold(stream_state, |mut st| async move {
        if !st.header_sent {
            st.header_sent = true;
            return Some((
                Ok::<_, std::convert::Infallible>(bytes::Bytes::from_static(b"#EXTM3U\n")),
                st,
            ));
        }
        // A42-L4：下载中途 Token 重置/停用时终止流——每
        // 10 秒复核版本与账号状态，不再把整份旧签名地址
        // 发完。复核失败（DB 故障）不中断已开始的下载。
        if st.last_version_check.elapsed() >= std::time::Duration::from_secs(10) {
            st.last_version_check = std::time::Instant::now();
            if let Ok(Some(user)) = st.store.get_user(st.user_id).await {
                if user.subscription_token_version != st.subscription_token_version
                    || iptv_core::ensure_user_can_play(&user, Utc::now()).is_err()
                {
                    return None;
                }
            }
        }
        let mut out = String::with_capacity(512 * 192);
        let end = (st.index + 512).min(st.channels.len());
        for ch in &st.channels[st.index..end] {
            let name = ch.display_name.as_deref().unwrap_or(&ch.name);
            let url = format!(
                "{}{}",
                st.origin,
                sign_user_play_url(
                    st.play_secret.as_bytes(),
                    &format!("/p/{}.m3u8", ch.id),
                    st.user_id,
                    ch.id,
                    st.subscription_token_version,
                    st.play_credential_version,
                    st.exp,
                )
            );
            out.push_str(&format!(
                "#EXTINF:-1 tvg-id=\"{}\" tvg-name=\"{}\" group-title=\"{}\",{}\n{}\n",
                m3u_attr(ch.tvg_id.as_deref().unwrap_or_default()),
                m3u_attr(name),
                m3u_attr(ch.group_title.as_deref().unwrap_or_default()),
                m3u_title(name),
                url,
            ));
        }
        st.index = end;
        if out.is_empty() {
            None
        } else {
            Some((Ok(bytes::Bytes::from(out)), st))
        }
    });
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/x-mpegurl")
        .header(header::CACHE_CONTROL, "no-store")
        .header("referrer-policy", "no-referrer")
        .body(axum::body::Body::from_stream(stream))
        .unwrap())
}
fn m3u_attr(s: &str) -> String {
    s.replace(['"', '\r', '\n'], "")
}

fn m3u_title(s: &str) -> String {
    s.replace(['\r', '\n'], "")
}

#[derive(Debug, Deserialize, Default, utoipa::IntoParams)]
pub struct DeviceListQuery {
    #[serde(default = "default_page")]
    pub page: u32,
    /// A35-L11：默认 1000 与旧版一致；会话超 1000 时可
    /// 翻页管理更旧会话（此前截断后不可见不可下线）。
    #[serde(default = "default_device_page_size")]
    pub page_size: u32,
}
fn default_device_page_size() -> u32 {
    1000
}

/// GET /api/v1/me/devices：在线会话（IP 脱敏；只是会话列表，不做设备限制）。
#[utoipa::path(get, path = "/api/v1/me/devices", tag = "me", params(DeviceListQuery), responses((status = 200, description = "在线会话，DeviceView[]")))]
pub async fn list_devices(
    State(state): State<Arc<AppState>>,
    auth: PortalAuth,
    Query(query): Query<DeviceListQuery>,
) -> ApiResult<Vec<DeviceView>> {
    let page_size = query.page_size.clamp(1, 1000);
    let offset = (query.page.clamp(1, 10_000) - 1) as i64 * page_size as i64;
    let sessions = state
        .store
        .list_portal_sessions_page(auth.user_id, page_size as i64, offset)
        .await
        .map_err(ApiError::from)?;
    let devices = sessions
        .into_iter()
        .map(|s| DeviceView {
            session_id: s.id,
            device_id: s.device_id.clone(),
            ip_masked: masked(s.ip_address.as_deref()),
            user_agent: s.user_agent.clone(),
            last_heartbeat_at: s.last_seen_at,
            is_current: s.id == auth.session_id,
        })
        .collect();
    ok(devices)
}

/// DELETE /api/v1/me/devices/{session_id}：下线自己的会话。
#[utoipa::path(delete, path = "/api/v1/me/devices/{session_id}", tag = "me", responses((status = 200, description = "ok")))]
pub async fn kick_device(
    State(state): State<Arc<AppState>>,
    auth: PortalAuth,
    Path(session_id): Path<i64>,
) -> ApiResult<serde_json::Value> {
    let revoked = state
        .store
        .revoke_portal_session_for_user(auth.user_id, session_id)
        .await
        .map_err(ApiError::from)?;
    if !revoked {
        return Err(ApiError::new(ErrorCode::NotFound, "device not found"));
    }
    ok(serde_json::json!({ "revoked": true }))
}

/// GET /api/v1/me/channels：全部公开频道（分页/实际分组/关键词）。
#[utoipa::path(get, path = "/api/v1/me/channels", tag = "me", params(ChannelListQuery), responses((status = 200, description = "公开频道，Paged<Channel>")))]
pub async fn list_my_channels(
    State(state): State<Arc<AppState>>,
    auth: PortalAuth,
    Query(query): Query<ChannelListQuery>,
) -> ApiResult<Paged<Channel>> {
    // A37-M4：关键词搜索每用户限流（60 次/分钟）+ q/group
    // 限长——LIKE 全表扫此前不限流，单账号可饱和连接池。
    // 无关键词的普通列表浏览不限流（门户正常翻页）。
    if query.q.as_deref().is_some_and(|q| q.chars().count() > 64)
        || query
            .group
            .as_deref()
            .is_some_and(|g| g.chars().count() > 128)
    {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "search query too long",
        ));
    }
    // A42-M4：空 q/纯空白/group-only 同样计数（旧版
    // LIKE %% 全表扫不限流可绕）；page 钳制防深页扫。
    if !state
        .channel_search_limiter
        .check(&format!("channel-search:{}", auth.user_id))
    {
        return Err(ApiError::new(ErrorCode::RateLimited, "too many requests"));
    }
    let page = crate::clamp_page_query(&PageQuery {
        page: query.page,
        page_size: query.page_size,
        q: query.q,
    });
    let channels = state
        .store
        .list_public_channels(&page, query.group.as_deref())
        .await
        .map_err(ApiError::from)?;
    ok(channels)
}

/// GET /api/v1/me/channels/{id}：按 id 查单个公开频道（v0.1.19，
/// N-F1 播放页用；此前播放页只在前 200 台里找，第 201 台起直链
/// 直接报 channel not found）。可见性口径与列表一致：只回
/// active + public，其余与不存在同为 404，不泄漏隐藏频道存在性。
#[utoipa::path(get, path = "/api/v1/me/channels/{id}", tag = "me", responses((status = 200, description = "单个公开频道（Channel）")))]
pub async fn get_my_channel(
    State(state): State<Arc<AppState>>,
    _auth: PortalAuth,
    Path(id): Path<i64>,
) -> ApiResult<Channel> {
    let channel = state
        .store
        .get_channel(id)
        .await
        .map_err(ApiError::from)?
        .filter(|c| c.status == iptv_dto::ChannelStatus::Active && c.visibility == "public")
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "channel not found"))?;
    ok(channel)
}

/// GET /api/v1/me/history：播放记录。
#[utoipa::path(get, path = "/api/v1/me/history", tag = "me", params(PageQuery), responses((status = 200, description = "播放记录，Paged<PlaybackEvent>")))]
pub async fn history(
    State(state): State<Arc<AppState>>,
    auth: PortalAuth,
    Query(page): Query<PageQuery>,
) -> ApiResult<Paged<PlaybackEvent>> {
    let events = state
        .store
        .playback_history(auth.user_id, &crate::clamp_page_query(&page))
        .await
        .map_err(ApiError::from)?;
    ok(events)
}

/// GET /api/v1/me/plan：套餐只读信息（不拦截播放）。
#[utoipa::path(get, path = "/api/v1/me/plan", tag = "me", responses((status = 200, description = "套餐信息（MePlan）")))]
pub async fn plan(
    State(state): State<Arc<AppState>>,
    auth: PortalAuth,
) -> ApiResult<Option<MePlan>> {
    let account = load_account(&state, auth.user_id).await?;
    let plan = match account.user.plan_id {
        Some(pid) => state
            .store
            .get_plan(pid)
            .await
            .map_err(ApiError::from)?
            .map(|p| MePlan {
                name: p.name,
                expires_at: account.user.expires_at,
            }),
        None => None,
    };
    ok(plan)
}

/// PATCH /api/v1/me/settings：修改显示名、locale、主题。
#[utoipa::path(patch, path = "/api/v1/me/settings", tag = "me", request_body = MeSettingsPatch, responses((status = 200, description = "ok")))]
pub async fn patch_settings(
    State(state): State<Arc<AppState>>,
    auth: PortalAuth,
    Json(req): Json<MeSettingsPatch>,
) -> ApiResult<serde_json::Value> {
    if req
        .display_name
        .as_ref()
        .is_some_and(|n| !crate::display_name_ok(n))
    {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "display_name too long",
        ));
    }
    // A37-L12：非法 locale/theme 不再静默吞掉回假成功，
    // 明确 422；合法 locale 存规范化值。
    let locale = match &req.locale {
        Some(l) => Some(
            iptv_i18n::normalize_locale(l)
                .ok_or_else(|| ApiError::new(ErrorCode::ValidationFailed, "locale invalid"))?,
        ),
        None => None,
    };
    if req
        .theme
        .as_deref()
        .is_some_and(|t| !matches!(t, "system" | "light" | "dark"))
    {
        return Err(ApiError::new(ErrorCode::ValidationFailed, "theme invalid"));
    }
    if req.display_name.is_some() || req.locale.is_some() || req.theme.is_some() {
        let theme = req.theme.clone();
        let updated = state
            .store
            .update_user(
                auth.user_id,
                &iptv_dto::UpdateUserRequest {
                    username: None,
                    display_name: req.display_name.clone(),
                    email: None,
                    phone: None,
                    plan_id: None,
                    status: None,
                    locale,
                    theme,
                    remark: None,
                    expires_at: None,
                    points_delta: None,
                    clear_email: false,
                    clear_plan: false,
                    clear_expires_at: false,
                },
            )
            .await
            .map_err(ApiError::from)?;
        if updated.is_none() {
            return Err(ApiError::new(ErrorCode::NotFound, "user not found"));
        }
        return ok(serde_json::json!({ "updated": true }));
    }
    ok(serde_json::json!({ "updated": false }))
}
