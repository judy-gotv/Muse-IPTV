//! v0.1.19 后端修复批回归（API 层）：M-B 登录/门户状态检查、
//! M-G 积分限幅、M-N log_retention_days 校验。直接调 handler。
// 作者: Passwd Word

use axum::extract::{ConnectInfo, FromRequestParts, Path, State};
use axum::http::{HeaderMap, Request};
use axum::Json;
use chrono::{Duration, Utc};
use iptv_api::handlers::{admin, auth};
use iptv_api::{AdminAuth, AppState, Config, PortalAuth};
use iptv_auth::sha256_hex;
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
    let path = std::env::temp_dir().join(format!("iptv-api-v0119-{}-{}.db", std::process::id(), n));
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

fn super_admin() -> AdminAuth {
    AdminAuth {
        admin_id: 1,
        username: "root".to_string(),
        role: AdminRole::SuperAdmin,
        peer: None,
    }
}

async fn make_user(state: &Arc<AppState>, username: &str) -> AppUser {
    let hash = iptv_auth::hash_password("password-123").unwrap();
    state
        .store
        .create_user(
            &CreateUserRequest {
                username: Some(username.to_string()),
                password: None,
                display_name: username.to_string(),
                email: None,
                phone: None,
                plan_id: None,
                locale: Some("zh-Hans-CN".to_string()),
                remark: None,
                expires_at: None,
                points_balance: Some(100),
            },
            Some(&hash),
        )
        .await
        .unwrap()
}

fn blank_update() -> UpdateUserRequest {
    UpdateUserRequest {
        username: None,
        display_name: None,
        email: None,
        phone: None,
        plan_id: None,
        status: None,
        locale: None,
        theme: None,
        remark: None,
        expires_at: None,
        points_delta: None,
        clear_email: false,
        clear_plan: false,
        clear_expires_at: false,
    }
}

async fn try_login(state: &Arc<AppState>, username: &str) -> Result<(), ErrorCode> {
    let peer = ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 41000)));
    auth::login(
        State(state.clone()),
        peer,
        HeaderMap::new(),
        Json(LoginRequest {
            identifier: username.to_string(),
            password: "password-123".to_string(),
            remember_device: false,
            device_fingerprint: None,
        }),
    )
    .await
    .map(|_| ())
    .map_err(|e| e.code)
}

/// M-B：封号/已过期用户验密通过也不发会话（40302），且不堆会话行。
#[tokio::test]
async fn login_rejects_suspended_and_expired_users() {
    let fx = setup().await;
    let state = fx.state.clone();
    let suspended = make_user(&state, "suspended-user").await;
    let mut req = blank_update();
    req.status = Some(UserStatus::Suspended);
    state.store.update_user(suspended.id, &req).await.unwrap();
    assert_eq!(
        try_login(&state, "suspended-user").await,
        Err(ErrorCode::AccountDisabledOrExpired)
    );
    assert_eq!(
        state
            .store
            .list_portal_sessions(suspended.id)
            .await
            .unwrap()
            .len(),
        0
    );

    let expired = make_user(&state, "expired-user").await;
    let mut req = blank_update();
    req.expires_at = Some(Utc::now() - Duration::hours(1));
    state.store.update_user(expired.id, &req).await.unwrap();
    assert_eq!(
        try_login(&state, "expired-user").await,
        Err(ErrorCode::AccountDisabledOrExpired)
    );
    // 正常用户仍可登录。
    let _ok = make_user(&state, "normal-user").await;
    assert!(try_login(&state, "normal-user").await.is_ok());
}

/// M-B：PortalAuth 对 expires_at 已过（status 仍 Active）拒绝。
#[tokio::test]
async fn portal_auth_rejects_expired_account() {
    let fx = setup().await;
    let state = fx.state.clone();
    let user = make_user(&state, "portal-expired").await;
    let cookie = "test-session-cookie-v0119";
    let hash_bytes: [u8; 32] = hex::decode(sha256_hex(cookie.as_bytes()))
        .unwrap()
        .try_into()
        .unwrap();
    state
        .store
        .create_portal_session(
            user.id,
            "dev",
            &hash_bytes,
            None,
            None,
            Utc::now() + Duration::days(7),
        )
        .await
        .unwrap();
    // 直接写库把 expires_at 拨到过去（绕过 update_user 的吊销，
    // 模拟自然到期：会话行还在、status 仍 Active）。
    sqlx::query("UPDATE app_user SET expires_at = ? WHERE id = ?")
        .bind((Utc::now() - Duration::hours(1)).timestamp())
        .bind(user.id)
        .execute(state.store.pool())
        .await
        .unwrap();
    let req = Request::builder()
        .uri("/api/v1/me")
        .header("cookie", format!("iptv_portal_sid={cookie}"))
        .body(())
        .unwrap();
    let (mut parts, _) = req.into_parts();
    let err = match PortalAuth::from_request_parts(&mut parts, &state).await {
        Err(e) => e,
        Ok(_) => panic!("expired account must be rejected by PortalAuth"),
    };
    assert_eq!(err.code, ErrorCode::SessionExpired);
}

/// M-G：points_delta/distribute 超限 400 且字段不生效；M-N：
/// log_retention_days 0/3651 拒绝、90 通过并写库。
#[tokio::test]
async fn points_and_log_retention_limits() {
    let fx = setup().await;
    let state = fx.state.clone();
    let user = make_user(&state, "limit-user").await;
    let mut req = blank_update();
    req.display_name = Some("should-not-stick".to_string());
    req.points_delta = Some(i64::MAX);
    let err = admin::update_user(
        State(state.clone()),
        super_admin(),
        HeaderMap::new(),
        Path(user.id),
        Json(req),
    )
    .await
    .expect_err("huge points_delta must err");
    assert_eq!(err.code, ErrorCode::ValidationFailed);
    let after = state.store.get_user(user.id).await.unwrap().unwrap();
    assert_eq!(after.display_name, "limit-user");
    assert_eq!(after.points_balance, 100);

    let err = admin::distribute_points(
        State(state.clone()),
        super_admin(),
        HeaderMap::new(),
        Json(DistributePointsRequest { amount: i64::MAX }),
    )
    .await
    .expect_err("huge distribute must err");
    assert_eq!(err.code, ErrorCode::ValidationFailed);

    for bad in [0, -1, 3651] {
        let settings = UpdateSettingsRequest {
            log_retention_days: Some(bad),
            ..Default::default()
        };
        let err = admin::update_settings(
            State(state.clone()),
            super_admin(),
            HeaderMap::new(),
            Json(settings),
        )
        .await
        .expect_err("out-of-range log_retention_days must err");
        assert_eq!(err.code, ErrorCode::ValidationFailed, "value {bad}");
    }
    let settings = UpdateSettingsRequest {
        log_retention_days: Some(90),
        ..Default::default()
    };
    let _ = admin::update_settings(
        State(state.clone()),
        super_admin(),
        HeaderMap::new(),
        Json(settings),
    )
    .await
    .expect("log_retention_days=90 must pass");
    assert_eq!(state.store.get_setting_i64("log_retention_days").await, 90);
}
