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
    hash_password_async, sha256_hex, verify_dummy_password_async, verify_password_async,
    Argon2Outcome,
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
    // A42-L11：device_id/UA 入库前清洗（控制/bidi 字符
    // 剔除、长度钳制），防会话列表展示伪装/灌大字段。
    let clean = |v: &str, max: usize| -> String {
        v.chars()
            .filter(|c| {
                !c.is_control()
                    && !matches!(
                        c,
                        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}'
                            | '\u{2066}'..='\u{2069}' | '\u{feff}'
                    )
            })
            .take(max)
            .collect()
    };
    let device_id = clean(device_id, 128);
    let ua = ua.map(|v| clean(v, 512));
    state
        .store
        .create_portal_session(
            user_id,
            &device_id,
            &hash_bytes,
            ip,
            ua.as_deref(),
            expires_at,
        )
        .await
        .map_err(|e| {
            // 中18（v0.1.26）：事务内复核发现账号已封/过期/删除时
            // store bail "not active"，映射 401 而非 500。
            if e.to_string().contains("not active") {
                ApiError::new(ErrorCode::Unauthorized, "account not active")
            } else {
                ApiError::from(e)
            }
        })?;
    Ok((value, days.max(1) * 86400))
}

fn json_response<T: serde::Serialize>(
    status: StatusCode,
    headers: HeaderMap,
    data: Envelope<T>,
) -> Response {
    (status, headers, Json(data)).into_response()
}

fn device_id(req_device: Option<&str>, headers: &HeaderMap, peer: std::net::SocketAddr) -> String {
    // A44-L4：指纹带真实 peer——旧版 peer=None 无条件采信
    // XFF，公网直连可自选 device_id 哈希前缀（仅展示面）。
    req_device
        .map(|s| s.trim().chars().take(128).collect::<String>())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| crate::client_fingerprint(headers, Some(peer))[..16].to_string())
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
    // A42-H1：先限长再 fold——超长标识不做小写拷贝/NFKD
    // 展开，fold 对超长走哈希桶键；fold 只算一次，复合
    // 限流 key 与失败桶共用。
    let identifier_trimmed = req.identifier.trim();
    let identifier = if identifier_trimmed.len() > 254 {
        identifier_trimmed.to_string()
    } else {
        identifier_trimmed.to_ascii_lowercase()
    };
    let folded = crate::fold_login_identifier(&identifier);
    let limit_key = format!("user-login:{folded}:{ip}");
    // 中1（v0.1.27）：账号失败桶不再验密前硬拦截（存在性
    // 预言机+锁死账号），只作失败渐进延迟依据，见 lib.rs。
    let acct_key = crate::account_fail_key_folded("user", &folded);
    // A42-M1：known-good 精确键（变体标识不绕行）。
    let exact_key = crate::known_good_exact_key("user", &identifier);
    if !crate::check_login_limit(&state, &state.user_login_ip_limiter, &ip, &limit_key) {
        return Err(ApiError::new(ErrorCode::RateLimited, "too many requests"));
    }
    // 中4/中7：超长 identifier/密码不进 DB/Argon2，dummy 后同
    // 401（不区分格式问题与密码错误）。
    if identifier.len() > 254 || req.password.len() > 1024 {
        // A-M2：串行+前置延迟（排队超时 429 同口径）。
        let Some(_permit) =
            crate::begin_account_attempt(&state, &acct_key, &exact_key, &ip, None).await
        else {
            return Err(ApiError::new(ErrorCode::RateLimited, "too many requests"));
        };
        verify_dummy_password_async(&req.password).await;
        crate::record_account_failure(&state, &acct_key).await;
        crate::audit_login_failure(&state, "user", &identifier, &ip).await;
        return Err(ApiError::with_key(
            ErrorCode::Unauthorized,
            "errors.invalid-credentials",
            "invalid username or password",
            vec![],
        ));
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
        // A-M2：未知标识同样串行+前置延迟。
        let Some(_permit) =
            crate::begin_account_attempt(&state, &acct_key, &exact_key, &ip, None).await
        else {
            return Err(ApiError::new(ErrorCode::RateLimited, "too many requests"));
        };
        // 中5（v0.1.26）：Argon2 过载时未知账号与真实账号同回
        // 503，不留存在性预言机。
        if iptv_auth::argon2_is_overloaded() {
            // A42-M5：过载 503 与已知账号等满 1 秒同口径。
            iptv_auth::argon2_overload_wait().await;
            return Err(crate::argon2_overloaded());
        }
        // 时序拉平：账号不存在也烧固定成本（M-K：不占 Argon2
        // 许可，防 dummy 洪泛占满许可让合法登录 503）。
        verify_dummy_password_async(&req.password).await;
        // 中1：未知标识同记失败桶同延迟，无存在性预言机。
        crate::record_account_failure(&state, &acct_key).await;
        crate::audit_login_failure(&state, "user", &identifier, &ip).await;
        return Err(ApiError::with_key(
            ErrorCode::Unauthorized,
            "errors.invalid-credentials",
            "invalid username or password",
            vec![],
        ));
    };
    // A32-M2：已知账号与未知标识同 ident 桶同许可，
    // 不切 id 桶（双桶时序预言机，见 lib.rs）。
    let Some(_attempt_permit) =
        crate::begin_account_attempt(&state, &acct_key, &exact_key, &ip, Some(account.user.id))
            .await
    else {
        return Err(ApiError::new(ErrorCode::RateLimited, "too many requests"));
    };
    let Some(password_hash) = account.password_hash.as_deref() else {
        if iptv_auth::argon2_is_overloaded() {
            iptv_auth::argon2_overload_wait().await;
            return Err(crate::argon2_overloaded());
        }
        verify_dummy_password_async(&req.password).await;
        crate::record_account_failure(&state, &acct_key).await;
        crate::audit_login_failure(&state, "user", &identifier, &ip).await;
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
            crate::record_account_failure(&state, &acct_key).await;
            crate::audit_login_failure(&state, "user", &identifier, &ip).await;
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
    // M-B（v0.1.19）：验密通过后再查状态/到期——封号/过期用户
    // 不再拿到 200+Cookie 却所有接口 401、反复登录堆无用会话行。
    // 放验密之后：只有密码正确者才得知账号状态，时序与错密路径
    // 同为一次 Argon2，不新增枚举面。
    if account.user.status != iptv_dto::UserStatus::Active
        || account.user.expires_at.is_some_and(|exp| exp <= Utc::now())
    {
        return Err(ApiError::new(
            ErrorCode::AccountDisabledOrExpired,
            "account disabled or expired",
        ));
    }
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok());
    let (value, max_age) = create_portal_session(
        &state,
        account.user.id,
        &device_id(req.device_fingerprint.as_deref(), &headers, peer),
        Some(ip.as_str()),
        ua,
        req.remember_device,
    )
    .await?;
    // A37-M2/A42-M1：known-good 登记与失败桶/复合桶清零只在标识与账号
    // 存储的用户名/邮箱逐字一致时做——PG/SQLite 下注册
    // 折叠碰撞的变体邮箱（admín@x 与 admin@x 不同行）
    // 登录成功后，旧版会把攻击者 IP 登记为受害者折叠桶
    // 的 known-good，绕串行许可+渐进延迟猜受害者密码，
    // 并清掉其失败计数。变体标识登录本身不受影响。
    let identifier_is_exact = account.user.username.as_deref() == Some(identifier.as_str())
        || account.user.email.as_deref() == Some(identifier.as_str());
    if identifier_is_exact {
        crate::reset_login_limit(&state, &limit_key);
        crate::reset_account_fail(&state, &acct_key);
        crate::mark_login_known_good(&state, &exact_key, &ip, account.user.id);
    }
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
    if !crate::check_login_limit(
        &state,
        &state.register_ip_limiter,
        &ip,
        &format!("register:{ip}"),
    ) {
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
    if !crate::password_length_ok(&req.password) {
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
    if !crate::display_name_ok(&display_name) {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "display_name too long",
        ));
    }
    // A42-L7：同用户名注册串行化（查重→hash→建号全程持
    // 许可）——旧版并发同名都过查重、各烧一次 argon2 才
    // 冲突；现第二个等第一个完成后在查重处直接 409。
    // A44-L13：等待队列有界（同用户名 64）。
    let _register_permit = match crate::acquire_keyed_bounded(
        &state,
        &state.account_verify_semaphores,
        &format!("register:{username}"),
        1,
        std::time::Duration::from_secs(15),
    )
    .await
    {
        Some(permit) => permit,
        None => return Err(ApiError::new(ErrorCode::RateLimited, "too many requests")),
    };
    // 低9（v0.1.26）：邮箱规范化（trim+小写）后查重/入库，
    // 大小写/空白变体不再绕唯一性；长度上限 254。
    let email = req
        .email
        .as_ref()
        .map(|e| e.trim().to_ascii_lowercase())
        .filter(|e| !e.is_empty());
    if let Some(e) = &email {
        // A37-M2：邮箱限 ASCII（无空白/控制字符）——非
        // ASCII 变体邮箱与他人邮箱折叠碰撞，是 known-good
        // 投毒与账号混淆的源头；存量非 ASCII 邮箱登录
        // 不受影响（known-good 逐字一致门另行兜底）。
        if e.len() > 254
            || !e.contains('@')
            || !e.is_ascii()
            || e.chars().any(|c| c.is_whitespace() || c.is_control())
        {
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
    if phone.as_ref().is_some_and(|p| p.len() > 32) {
        return Err(ApiError::new(ErrorCode::ValidationFailed, "phone too long"));
    }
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
        &device_id(req.device_fingerprint.as_deref(), &headers, peer),
        Some(ip.as_str()),
        ua,
        false,
    )
    .await?;
    let origin = super::me::public_origin_with_peer(&state, &headers, Some(peer));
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
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    // M-A（v0.1.19）：吊销会话 + 结束租约 + 递增凭据版本同一
    // 事务（此前三步分开，中途失败留半吊销、旧地址可建新租约）。
    let n = state
        .store
        .logout_all_user(auth.user_id)
        .await
        .map_err(ApiError::from)?;
    crate::write_audit_logged(
        &state,
        &NewAuditLog {
            actor: format!("user:{}", auth.user_id),
            actor_role: Some("portal".to_string()),
            action: "auth.logout_all".to_string(),
            object_type: "portal_session".to_string(),
            object_id: auth.user_id.to_string(),
            before_json: None,
            after_json: Some(json!({ "revoked": n })),
            ip_address: crate::client_ip(&headers, Some(peer)),
        },
    )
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
