//! 自助注册回归：用户名/密码建账号、自动订阅 Token、直接建门户会话、
//! 注册积分、限流、用户名/邮箱冲突 409、开关关闭 403 与状态端点。
//! 直接调 handler（不走 HTTP），DB 用临时文件 SQLite 库。
// 作者: Passwd Word

use axum::extract::{ConnectInfo, State};
use axum::http::HeaderMap;
use axum::Json;
use iptv_api::handlers::auth;
use iptv_api::{AppState, Config};
use iptv_dto::*;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// v0.1.17：Argon2 全局信号量默认只放 2 个并发——本文件 5 个测试并行
/// 跑时密码哈希会互相挤占、超限 503。测试内用同一把锁串行化，
/// 各测试仍独立建库、互不干扰，只是不同时哈希。
static ARGON2_SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn serial() -> tokio::sync::MutexGuard<'static, ()> {
    ARGON2_SERIAL.lock().await
}

struct Fixture {
    state: Arc<AppState>,
    path: std::path::PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

async fn setup() -> Fixture {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = std::env::temp_dir().join(format!("iptv-api-test-{}-{}.db", std::process::id(), n));
    let config = Config {
        database_url: format!("sqlite://{}?mode=rwc", path.display()),
        play_secret: "test-play-secret".to_string(),
        admin_secret: "test-admin-secret".to_string(),
        portal_base_url: "http://127.0.0.1:8081".to_string(),
        bind_addr: "127.0.0.1:0".to_string(),
        cors_origins: vec![],
    };
    let state = Arc::new(AppState::new(config).await.expect("AppState::new"));
    Fixture { state, path }
}

fn peer() -> ConnectInfo<SocketAddr> {
    ConnectInfo("127.0.0.1:50001".parse().unwrap())
}

fn reg_req(username: &str, email: Option<&str>) -> RegisterRequest {
    RegisterRequest {
        username: username.to_string(),
        password: "password-123".to_string(),
        display_name: None,
        email: email.map(|e| e.to_string()),
        phone: None,
        locale: Some("zh-Hans-CN".to_string()),
        device_fingerprint: Some("dev-web".to_string()),
    }
}

async fn register_once(
    state: &Arc<AppState>,
    username: &str,
    email: Option<&str>,
) -> Result<RegisterResponse, iptv_api::ApiError> {
    let resp = auth::register(
        State(state.clone()),
        peer(),
        HeaderMap::new(),
        Json(reg_req(username, email)),
    )
    .await?;
    assert_eq!(resp.status(), axum::http::StatusCode::OK);
    assert!(resp
        .headers()
        .get(axum::http::header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("iptv_portal_sid=")));
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let env: Envelope<RegisterResponse> = serde_json::from_slice(&bytes).unwrap();
    Ok(env.data.unwrap())
}

#[tokio::test]
async fn register_creates_account_subscription_token_and_session() {
    let _serial = serial().await;
    let fx = setup().await;
    let state = fx.state.clone();
    let res = register_once(&state, "NewUser", Some("reg1@test.example"))
        .await
        .unwrap();
    assert_eq!(res.username, "newuser");
    assert_eq!(res.portal_url, "/me");
    assert_eq!(res.points_balance, 500);
    assert!(res.subscription_url.contains("/sub/"));
    assert!(res.subscription_url.ends_with(".m3u"));

    let user = state
        .store
        .find_user_by_email("REG1@test.example")
        .await
        .unwrap()
        .expect("user created");
    assert_eq!(user.id, res.user_id);
    assert_eq!(user.username.as_deref(), Some("newuser"));
    assert_eq!(user.display_name, "newuser");
    assert!(user.has_password);
    assert!(!user.account_setup_required);
    assert_eq!(user.points_balance, 500);
    let account = state
        .store
        .get_user_account(user.id)
        .await
        .unwrap()
        .unwrap();
    assert!(res
        .subscription_url
        .ends_with(&format!("/sub/{}.m3u", account.subscription_token)));
    assert_eq!(
        state
            .store
            .list_portal_sessions(user.id)
            .await
            .unwrap()
            .len(),
        1
    );

    // 注册后可用用户名或邮箱 + 密码登录；错误密码统一 401。
    for identifier in ["newuser", "REG1@test.example"] {
        let resp = auth::login(
            State(state.clone()),
            peer(),
            HeaderMap::new(),
            Json(LoginRequest {
                identifier: identifier.to_string(),
                password: "password-123".to_string(),
                remember_device: false,
                device_fingerprint: Some("dev-web".to_string()),
            }),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
    }
    let err = auth::login(
        State(state.clone()),
        peer(),
        HeaderMap::new(),
        Json(LoginRequest {
            identifier: "newuser".to_string(),
            password: "wrong-password".to_string(),
            remember_device: false,
            device_fingerprint: None,
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::Unauthorized);
    assert_eq!(
        err.message_key.as_deref(),
        Some("errors.invalid-credentials")
    );
}

#[tokio::test]
async fn register_rate_limited_after_five_per_minute() {
    let _serial = serial().await;
    let fx = setup().await;
    let state = fx.state.clone();
    for i in 0..5 {
        let r = register_once(&state, &format!("user{i}"), None).await;
        assert!(r.is_ok(), "attempt {i} should pass");
    }
    // 第 6 次：复合桶 `register:{ip}` 5 次/分钟已满，42903。
    let err = register_once(&state, "user5", None).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::RateLimited);
}

#[tokio::test]
async fn register_duplicate_email_conflicts_not_500() {
    let _serial = serial().await;
    let fx = setup().await;
    let state = fx.state.clone();
    let _ = register_once(&state, "dup-a", Some("dup@test.example"))
        .await
        .unwrap();
    let err = register_once(&state, "dup-b", Some("dup@test.example"))
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict);
    assert_eq!(err.message_key.as_deref(), Some("errors.email-taken"));
    // 邮箱大小写不敏感：同一邮箱大写形态同样冲突。
    let err = register_once(&state, "dup-c", Some("DUP@test.example"))
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict);
}

#[tokio::test]
async fn register_rejected_when_switch_off_and_status_reflects_it() {
    let _serial = serial().await;
    let fx = setup().await;
    let state = fx.state.clone();

    // 默认开：状态端点报 open=true。
    let st = auth::register_status(State(state.clone())).await.unwrap();
    assert_eq!(st.0.data.unwrap(), serde_json::json!({ "open": true }));

    // 关掉开关：注册被拒 403（明确错误码与 key，不是 500），状态端点报关。
    state
        .store
        .set_setting("allow_public_registration", &serde_json::json!(false))
        .await
        .unwrap();
    let st = auth::register_status(State(state.clone())).await.unwrap();
    assert_eq!(st.0.data.unwrap(), serde_json::json!({ "open": false }));
    let err = register_once(&state, "closed-user", None)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Forbidden);
    assert_eq!(
        err.message_key.as_deref(),
        Some("errors.registration-closed")
    );

    // 再打开：注册恢复正常（开关持久化在 system_setting 表，重启后保持——
    // 跨进程的读由同一张表保证，本测试只验开关本身的读写往返）。
    state
        .store
        .set_setting("allow_public_registration", &serde_json::json!(true))
        .await
        .unwrap();
    let ok = register_once(&state, "open-user", None).await;
    assert!(ok.is_ok());
}

#[tokio::test]
async fn register_duplicate_username_and_invalid_input() {
    let _serial = serial().await;
    let fx = setup().await;
    let state = fx.state.clone();
    register_once(&state, "same-name", None).await.unwrap();
    let err = register_once(&state, "SAME-NAME", None).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict);
    assert_eq!(err.message_key.as_deref(), Some("errors.username-taken"));

    let mut bad = reg_req("bad name", None);
    let err = auth::register(
        State(state.clone()),
        peer(),
        HeaderMap::new(),
        Json(bad.clone()),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::UnprocessableEntity);
    assert_eq!(err.code.http_status(), 422);

    bad.username = "valid-name".to_string();
    bad.password = "short".to_string();
    let err = auth::register(State(state.clone()), peer(), HeaderMap::new(), Json(bad))
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::UnprocessableEntity);
    assert_eq!(
        err.message_key.as_deref(),
        Some("errors.password-too-short")
    );
}
