//! N12 回归：管理员登录不存在的用户时，返回与“密码错误”完全相同的
//! 401（同一错误码、同一文案），且仍对固定假哈希跑一次校验以拉平时序。
//! 直接调 handler（不走 HTTP），DB 用临时文件 SQLite 库。
// 作者: Passwd Word

use axum::extract::{ConnectInfo, State};
use axum::http::HeaderMap;
use axum::Json;
use iptv_api::handlers::admin;
use iptv_api::{AppState, Config};
use iptv_auth::hash_password;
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
    let path = std::env::temp_dir().join(format!("iptv-api-login-{}-{}.db", std::process::id(), n));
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

/// N12：不存在的用户与密码错误的用户返回同一 401（错误码与文案一致），
/// 正确密码仍能登录（脚手架本身有效）。
#[tokio::test]
async fn unknown_user_login_matches_wrong_password_error() {
    let fx = setup().await;
    let state = fx.state.clone();
    let hash = hash_password("correct-horse").unwrap();
    state
        .store
        .create_admin("root", &hash, AdminRole::SuperAdmin, false)
        .await
        .unwrap();
    let peer = ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40003)));
    let login = |state: Arc<AppState>, username: &str, password: &str| {
        let req = AdminLoginRequest {
            username: username.to_string(),
            password: password.to_string(),
            totp_code: None,
        };
        async move { admin::login(State(state), peer, HeaderMap::new(), Json(req)).await }
    };
    // 不存在的用户：401，文案与密码错误一致。
    let err_unknown = login(state.clone(), "ghost", "whatever")
        .await
        .expect_err("unknown user must fail");
    assert_eq!(err_unknown.code, ErrorCode::AdminAuthFailed);
    assert_eq!(err_unknown.message, "invalid username or password");
    // 存在的用户、错误的密码：同一错误码、同一文案。
    let err_wrong = login(state.clone(), "root", "wrong-password")
        .await
        .expect_err("wrong password must fail");
    assert_eq!(err_wrong.code, err_unknown.code);
    assert_eq!(err_wrong.message, err_unknown.message);
    // 正确密码：登录成功（脚手架有效，且假哈希分支不影响正常登录）。
    let ok = login(state.clone(), "root", "correct-horse").await.unwrap();
    assert_eq!(ok.status(), 200);
}
