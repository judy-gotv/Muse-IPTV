//! 门户账号鉴权（v0.1.14）。
//!
//! 登录身份是用户名/邮箱 + 密码；订阅 Token 不参与登录。会话 Cookie
//! `iptv_portal_sid` 只绑定 user_id，DB 只存 SHA-256 哈希。
// 作者: Passwd Word

use crate::{ok, ApiError, ApiResult, AppState, PortalAuth};
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{Duration, Utc};
use iptv_auth::{
    hash_password_async, sha256_hex, verify_password_async, Argon2Outcome, DUMMY_PASSWORD_HASH,
};
use iptv_core::generate_session_value;
use iptv_dto::{
    CreateUserRequest, Envelope, ErrorCode, LoginRequest, LoginResponse, RegisterRequest,
    RegisterResponse,
};
use iptv_store::NewAuditLog;
use serde_json::json;
use std::sync::Arc;

fn portal_cookie_header(value: &str, max_age_secs: i64) -> String {
    // 明文 HTTP 部署下不能加 Secure，否则浏览器存了也不发送；外层 TLS
    // 反代场景与既有部署保持一致，不在此擅自改变 Cookie 策略。
    format!("iptv_portal_sid={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age_secs}")
}

fn clear_portal_cookie_header() -> String {
    "iptv_portal_sid=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0".to_string()
}

pub async fn create_portal_session(
    state: &Arc<AppState>,
    user_id: i64,
    device_id: &str,
    ip: Option<&str>,
    ua: Option<&str>,
    remember: bool,
) -> Result<(String, i64), ApiError> {
    let value = generate_session_value();
    let hash = sha256_hex(value.as_bytes());
    let hash_bytes: [u8; 32] = hex::decode(&hash)
        .unwrap_or_default()
        .try_into()
        .unwrap_or([0u8; 32]);
    let days = if remember {
        state
            .store
            .get_setting_i64("remember_device_ttl_days")
            .await
    } else {
        state.store.get_setting_i64("portal_session_ttl_days").await
    };
    let ttl = Duration::try_days(days.max(1))
        .ok_or_else(|| ApiError::new(ErrorCode::Internal, "session ttl days out of range"))?;
    let expires_at = Utc::now() + ttl;
    state
        .store
        .create_portal_session(user_id, device_id, &hash_bytes, ip, ua, expires_at)
        .await
        .map_err(ApiError::from)?;
    Ok((value, days.max(1) * 86400))
}

fn json_response<T: serde::Serialize>(
    status: StatusCode,
    headers: HeaderMap,
    data: Envelope<T>,
) -> Response {
    (status, headers, Json(data)).into_response()
}

fn device_id(req_device: Option<&str>, headers: &HeaderMap) -> String {
    req_device
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| crate::client_fingerprint(headers, None)[..16].to_string())
}

/// POST /api/v1/auth/login：用户名或邮箱 + 密码。
#[utoipa::path(
    post,
    path = "/api/v1/auth/login",
    tag = "auth",
    request_body = LoginRequest,
    responses(
        (status = 200, description = "登录成功，下发 iptv_portal_sid Cookie"),
        (status = 401, description = "账号或密码错误"),
        (status = 429, description = "限流（42903）")
    )
)]
pub async fn login(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Result<Response, ApiError> {
    let Some(ip) = crate::client_ip(&headers, Some(peer)) else {
        return Err(ApiError::new(
            ErrorCode::RateLimited,
            "client ip unavailable",
        ));
    };
    let identifier = req.identifier.trim().to_ascii_lowercase();
    let limit_key = format!("user-login:{identifier}:{ip}");
    if !crate::check_login_limit(&state, &ip, &limit_key) {
        return Err(ApiError::new(ErrorCode::RateLimited, "too many requests"));
    }
    let account = if identifier.contains('@') {
        state
            .store
            .find_user_account_by_email(&identifier)
            .await
            .map_err(ApiError::from)?
    } else {
        state
            .store
            .find_user_by_username(&identifier)
            .await
            .map_err(ApiError::from)?
    };
    let Some(account) = account else {
        // 时序拉平：账号不存在也跑一次 Argon2id 校验。
        // v0.1.17：异步校验；超限也不影响 401 结论，直接返回。
        let _ = verify_password_async(DUMMY_PASSWORD_HASH, &req.password).await;
        return Err(ApiError::with_key(
            ErrorCode::Unauthorized,
            "errors.invalid-credentials",
            "invalid username or password",
            vec![],
        ));
    };
    let Some(password_hash) = account.password_hash.as_deref() else {
        let _ = verify_password_async(DUMMY_PASSWORD_HASH, &req.password).await;
        return Err(ApiError::with_key(
            ErrorCode::Unauthorized,
            "errors.invalid-credentials",
            "invalid username or password",
            vec![],
        ));
    };
    match verify_password_async(password_hash, &req.password).await {
        Argon2Outcome::Ok(true) => {}
        Argon2Outcome::Ok(false) => {
            return Err(ApiError::with_key(
                ErrorCode::Unauthorized,
                "errors.invalid-credentials",
                "invalid username or password",
                vec![],
            ));
        }
        // 信号量满：返回 503（不伪装成密码错误）。
        Argon2Outcome::Overloaded => return Err(crate::argon2_overloaded()),
    }
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok());
    let (value, max_age) = create_portal_session(
        &state,
        account.user.id,
        &device_id(req.device_fingerprint.as_deref(), &headers),
        Some(ip.as_str()),
        ua,
        req.remember_device,
    )
    .await?;
    crate::reset_login_limit(&state, &limit_key);
    let mut h = HeaderMap::new();
    h.insert(
        header::SET_COOKIE,
        portal_cookie_header(&value, max_age).parse().unwrap(),
    );
    Ok(json_response(
        StatusCode::OK,
        h,
        Envelope::ok(LoginResponse {
            user_id: account.user.id,
            username: account.user.username.clone(),
        }),
    ))
}

/// POST /api/v1/auth/register：用户名 + 密码自助注册，成功直接建会话。
#[utoipa::path(
    post,
    path = "/api/v1/auth/register",
    tag = "auth",
    request_body = RegisterRequest,
    responses(
        (status = 200, description = "注册成功并下发门户会话 Cookie"),
        (status = 403, description = "注册已关闭（40300）"),
        (status = 409, description = "用户名或邮箱已被注册（40900）"),
        (status = 429, description = "限流（42903）")
    )
)]
pub async fn register(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<RegisterRequest>,
) -> Result<Response, ApiError> {
    let Some(ip) = crate::client_ip(&headers, Some(peer)) else {
        return Err(ApiError::new(
            ErrorCode::RateLimited,
            "client ip unavailable",
        ));
    };
    if !crate::check_login_limit(&state, &ip, &format!("register:{ip}")) {
        return Err(ApiError::new(ErrorCode::RateLimited, "too many requests"));
    }
    if !state
        .store
        .get_setting_bool("allow_public_registration")
        .await
    {
        return Err(ApiError::with_key(
            ErrorCode::Forbidden,
            "errors.registration-closed",
            "registration closed",
            vec![],
        ));
    }
    let username = iptv_core::normalize_username(&req.username);
    if !iptv_core::validate_username(&username) {
        return Err(ApiError::with_key(
            ErrorCode::UnprocessableEntity,
            "errors.username-invalid",
            "username must be 3-32 chars of lowercase letters, digits, dot, underscore or hyphen",
            vec![],
        ));
    }
    if req.password.chars().count() < 8 {
        return Err(ApiError::with_key(
            ErrorCode::UnprocessableEntity,
            "errors.password-too-short",
            "password must be at least 8 characters",
            vec![],
        ));
    }
    let display_name = req
        .display_name
        .as_deref()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| username.clone());
    if display_name.len() > 200 {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "display_name too long",
        ));
    }
    let email = req
        .email
        .as_ref()
        .map(|e| e.trim().to_string())
        .filter(|e| !e.is_empty());
    if let Some(e) = &email {
        if !e.contains('@') {
            return Err(ApiError::new(ErrorCode::ValidationFailed, "email invalid"));
        }
        if state
            .store
            .email_exists(e, None)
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
    if state
        .store
        .find_user_by_username(&username)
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
    let phone = req
        .phone
        .as_ref()
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty());
    let locale = req
        .locale
        .as_deref()
        .and_then(iptv_i18n::normalize_locale)
        .unwrap_or_else(|| iptv_i18n::DEFAULT_LOCALE.to_string());
    let registration_points = state
        .store
        .get_setting_i64("default_registration_points")
        .await
        .max(0);
    let password_hash = hash_password_async(&req.password)
        .await
        .map_err(crate::argon2_error)?;
    let user = state
        .store
        .create_user(
            &CreateUserRequest {
                username: Some(username.clone()),
                password: None,
                display_name,
                email,
                phone,
                plan_id: None,
                points_balance: Some(registration_points),
                locale: Some(locale),
                remark: None,
                expires_at: None,
            },
            Some(&password_hash),
        )
        .await
        .map_err(ApiError::from)?;
    let account = state
        .store
        .get_user_account(user.id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(ErrorCode::Internal, "registered user not found"))?;
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok());
    let (value, max_age) = create_portal_session(
        &state,
        user.id,
        &device_id(req.device_fingerprint.as_deref(), &headers),
        Some(ip.as_str()),
        ua,
        false,
    )
    .await?;
    let origin = super::me::public_origin(&state, &headers);
    let mut h = HeaderMap::new();
    h.insert(
        header::SET_COOKIE,
        portal_cookie_header(&value, max_age).parse().unwrap(),
    );
    Ok(json_response(
        StatusCode::OK,
        h,
        Envelope::ok(RegisterResponse {
            user_id: user.id,
            username,
            portal_url: "/me".to_string(),
            subscription_url: format!("{origin}/sub/{}.m3u", account.subscription_token),
            points_balance: user.points_balance,
        }),
    ))
}

/// GET /api/v1/auth/register/status：注册开关是否开着。
#[utoipa::path(get, path = "/api/v1/auth/register/status", tag = "auth", responses((status = 200, description = "注册开关状态（{open: bool}）")))]
pub async fn register_status(State(state): State<Arc<AppState>>) -> ApiResult<serde_json::Value> {
    let open = state
        .store
        .get_setting_bool("allow_public_registration")
        .await;
    ok(json!({ "open": open }))
}

/// POST /api/v1/auth/logout：退出当前会话。
#[utoipa::path(post, path = "/api/v1/auth/logout", tag = "auth", responses((status = 200, description = "ok")))]
pub async fn logout(
    State(state): State<Arc<AppState>>,
    auth: PortalAuth,
) -> Result<Response, ApiError> {
    state
        .store
        .revoke_portal_session(auth.session_id)
        .await
        .map_err(ApiError::from)?;
    let mut h = HeaderMap::new();
    h.insert(
        header::SET_COOKIE,
        clear_portal_cookie_header().parse().unwrap(),
    );
    h.append(
        header::SET_COOKIE,
        "iptv_csrf=; Path=/; SameSite=Lax; Max-Age=0"
            .parse()
            .unwrap(),
    );
    Ok(json_response(
        StatusCode::OK,
        h,
        Envelope::ok(json!({ "revoked": true })),
    ))
}

/// POST /api/v1/auth/logout-all：退出该用户全部会话，含当前会话。
#[utoipa::path(post, path = "/api/v1/auth/logout-all", tag = "auth", responses((status = 200, description = "ok")))]
pub async fn logout_all(
    State(state): State<Arc<AppState>>,
    auth: PortalAuth,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let n = state
        .store
        .revoke_all_portal_sessions(auth.user_id, None)
        .await
        .map_err(ApiError::from)?;
    // v0.1.17：logout-all 同步结束该用户全部 active 播放租约。
    state
        .store
        .end_active_playback_leases(auth.user_id)
        .await
        .map_err(ApiError::from)?;
    // v0.1.18 H1：logout-all 递增播放凭据版本，使 logout 前签发的
    // 播放地址失效（只杀租约不够，清单地址可建新租约）。
    state
        .store
        .bump_play_credential_version(auth.user_id)
        .await
        .map_err(ApiError::from)?;
    let _ = state
        .store
        .write_audit(&NewAuditLog {
            actor: format!("user:{}", auth.user_id),
            actor_role: Some("portal".to_string()),
            action: "auth.logout_all".to_string(),
            object_type: "portal_session".to_string(),
            object_id: auth.user_id.to_string(),
            before_json: None,
            after_json: Some(json!({ "revoked": n })),
            ip_address: crate::client_ip(&headers, None),
        })
        .await;
    let mut h = HeaderMap::new();
    h.insert(
        header::SET_COOKIE,
        clear_portal_cookie_header().parse().unwrap(),
    );
    h.append(
        header::SET_COOKIE,
        "iptv_csrf=; Path=/; SameSite=Lax; Max-Age=0"
            .parse()
            .unwrap(),
    );
    Ok(json_response(
        StatusCode::OK,
        h,
        Envelope::ok(json!({ "revoked": n })),
    ))
}
