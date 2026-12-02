//! v0.1.10（问题 7）：自助注册回归——全流程（用户+Token 建出，Token 默认值
//! 与系统设置一致，票据可兑换进会话）、同一 IP 快速重复注册被限流、重复
//! 邮箱 409（不是 500）、开关关时注册被拒 403、开关状态端点。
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
        redis_url: None,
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

fn reg_req(name: &str, email: Option<&str>) -> RegisterRequest {
    RegisterRequest {
        display_name: name.to_string(),
        email: email.map(|e| e.to_string()),
        phone: None,
        locale: Some("zh-Hans-CN".to_string()),
    }
}

async fn register_once(
    state: &Arc<AppState>,
    name: &str,
    email: Option<&str>,
) -> Result<Json<iptv_dto::Envelope<RegisterResponse>>, iptv_api::ApiError> {
    auth::register(
        State(state.clone()),
        peer(),
        HeaderMap::new(),
        Json(reg_req(name, email)),
    )
    .await
}

#[tokio::test]
async fn register_creates_user_token_and_ticket() {
    let fx = setup().await;
    let state = fx.state.clone();
    let res = register_once(&state, "新用户", Some("reg1@test.example"))
        .await
        .unwrap();
    let portal_url = res.0.data.unwrap().portal_url;
    assert!(portal_url.starts_with("http://127.0.0.1:8081/t/"));

    // 用户与 Token 都建出来，Token 默认值与系统设置一致（1/1、不过期、不限分组）。
    let user = state
        .store
        .find_user_by_email("reg1@test.example")
        .await
        .unwrap()
        .expect("user created");
    assert_eq!(user.display_name, "新用户");
    assert_eq!(user.plan_id, None);
    assert_eq!(user.status, UserStatus::Active);
    let tokens = state
        .store
        .list_tokens(Some(user.id), None, &PageQuery::default())
        .await
        .unwrap();
    assert_eq!(tokens.items.len(), 1);
    let tok = &tokens.items[0];
    assert_eq!(tok.name, "新用户");
    assert_eq!(tok.device_type.as_deref(), Some("android_tv"));
    assert_eq!(tok.max_concurrent_sessions, 1);
    assert_eq!(tok.max_bound_devices, 1);
    assert!(tok.expires_at.is_none());
    assert!(tok.allowed_groups.is_empty());

    // 票据可兑换进会话（302 到 /me）。
    let ticket = portal_url.rsplit('/').next().unwrap().to_string();
    let resp = auth::ticket_exchange(
        State(state.clone()),
        peer(),
        HeaderMap::new(),
        Json(TicketExchangeRequest {
            ticket,
            device_fingerprint: "dev-web".to_string(),
        }),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::FOUND);
}

#[tokio::test]
async fn register_rate_limited_after_five_per_minute() {
    let fx = setup().await;
    let state = fx.state.clone();
    for i in 0..5 {
        let r = register_once(&state, &format!("u{i}"), None).await;
        assert!(r.is_ok(), "attempt {i} should pass");
    }
    // 第 6 次：复合桶 `register:{ip}` 5 次/分钟已满，42903。
    let err = register_once(&state, "u5", None).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::RateLimited);
}

#[tokio::test]
async fn register_duplicate_email_conflicts_not_500() {
    let fx = setup().await;
    let state = fx.state.clone();
    let _ = register_once(&state, "甲", Some("dup@test.example"))
        .await
        .unwrap();
    let err = register_once(&state, "乙", Some("dup@test.example"))
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict);
    assert_eq!(err.message_key.as_deref(), Some("errors.email-taken"));
    // 邮箱大小写不敏感：同一邮箱大写形态同样冲突。
    let err = register_once(&state, "丙", Some("DUP@test.example"))
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict);
}

#[tokio::test]
async fn register_rejected_when_switch_off_and_status_reflects_it() {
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
    let err = register_once(&state, "关时用户", None).await.unwrap_err();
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
    let ok = register_once(&state, "开时用户", None).await;
    assert!(ok.is_ok());
}
