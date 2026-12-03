//! N10 回归：数值设置限幅 + 防 panic（`Duration::days/seconds` 溢出）。
//! 直接调 handler（不走 HTTP），DB 用临时文件 SQLite 库。
// 作者: Passwd Word

use axum::body::Body;
use axum::extract::{ConnectInfo, FromRequest, FromRequestParts, Multipart, Path, State};
use axum::http::{HeaderMap, Request};
use axum::Json;
use chrono::{Duration, Utc};
use iptv_api::handlers::{admin, auth};
use iptv_api::{AdminAuth, AppState, Config, PortalAuth};
use iptv_auth::sha256_hex;
use iptv_core::hash_token;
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
    let path =
        std::env::temp_dir().join(format!("iptv-api-limits-{}-{}.db", std::process::id(), n));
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

fn super_admin() -> AdminAuth {
    AdminAuth {
        admin_id: 1,
        username: "root".to_string(),
        role: AdminRole::SuperAdmin,
    }
}

fn user_req(name: &str) -> CreateUserRequest {
    CreateUserRequest {
        display_name: name.to_string(),
        email: None,
        phone: None,
        plan_id: None,
        locale: Some("zh-Hans-CN".to_string()),
        remark: None,
        expires_at: None,
        points_balance: None,
    }
}

fn token_req(user_id: i64) -> CreateTokenRequest {
    CreateTokenRequest {
        user_id,
        name: "客厅电视".to_string(),
        device_type: Some("android_tv".to_string()),
        max_concurrent_sessions: 2,
        max_bound_devices: 3,
        expires_at: Some(Utc::now() + Duration::days(365)),
        locale: Some("zh-Hans-CN".to_string()),
        allowed_groups: vec![],
        denied_channels: vec![],
        features: TokenFeatures::default(),
    }
}

/// 按 key 建只含一个数值键的 UpdateSettingsRequest。
fn req_with(key: &str, value: i64) -> UpdateSettingsRequest {
    let mut req = UpdateSettingsRequest::default();
    match key {
        "portal_session_ttl_days" => req.portal_session_ttl_days = Some(value),
        "remember_device_ttl_days" => req.remember_device_ttl_days = Some(value),
        "ticket_ttl_sec" => req.ticket_ttl_sec = Some(value),
        "play_url_ttl_sec" => req.play_url_ttl_sec = Some(value),
        _ => unreachable!("unknown test key {key}"),
    }
    req
}

/// N10：`update_settings` 按键限幅，超限回 400，边界值通过。
#[tokio::test]
async fn update_settings_rejects_out_of_range_ttl() {
    let fx = setup().await;
    let state = fx.state.clone();
    // （键，超限值，边界合法值）
    let cases: Vec<(&str, i64, i64)> = vec![
        ("portal_session_ttl_days", 0, 3650),
        ("portal_session_ttl_days", 3651, 3650),
        ("remember_device_ttl_days", 0, 3650),
        ("ticket_ttl_sec", 9, 3600),
        ("ticket_ttl_sec", 3601, 3600),
        ("play_url_ttl_sec", 59, 86400),
        ("play_url_ttl_sec", 86401, 86400),
    ];
    for (key, bad, good) in cases {
        let err = admin::update_settings(
            State(state.clone()),
            super_admin(),
            HeaderMap::new(),
            Json(req_with(key, bad)),
        )
        .await
        .expect_err("out-of-range setting must err");
        assert_eq!(
            err.code,
            ErrorCode::ValidationFailed,
            "key {key} value {bad}"
        );
        // 边界值通过且确实写库。
        let _ = admin::update_settings(
            State(state.clone()),
            super_admin(),
            HeaderMap::new(),
            Json(req_with(key, good)),
        )
        .await
        .expect("boundary setting must pass");
        assert_eq!(
            state.store.get_setting_i64(key).await,
            good,
            "key {key} not stored"
        );
    }
}

/// N10：`sync_interval_sec` 上限 30 天，下限 300 秒不变；建与改都校验。
#[tokio::test]
async fn create_and_update_source_reject_out_of_range_interval() {
    let fx = setup().await;
    let state = fx.state.clone();
    let mk = |interval: i64| CreateSourceRequest {
        name: "n10-src".to_string(),
        url: Some("https://example.com/list.m3u".to_string()),
        sync_interval_sec: Some(interval),
        http_headers: None,
        epg_url: None,
        on_missing: None,
        auto_enable_new: None,
        enabled: Some(true),
    };
    for bad in [299, 2_592_001] {
        let err = admin::create_source(
            State(state.clone()),
            super_admin(),
            HeaderMap::new(),
            Json(mk(bad)),
        )
        .await
        .expect_err("out-of-range sync_interval_sec must err");
        assert_eq!(err.code, ErrorCode::ValidationFailed, "interval {bad}");
    }
    let src = admin::create_source(
        State(state.clone()),
        super_admin(),
        HeaderMap::new(),
        Json(mk(2_592_000)),
    )
    .await
    .expect("interval 2592000 must pass")
    .0
    .data
    .unwrap();
    let err = admin::update_source(
        State(state.clone()),
        super_admin(),
        HeaderMap::new(),
        Path(src.id),
        Json(UpdateSourceRequest {
            sync_interval_sec: Some(2_592_001),
            ..Default::default()
        }),
    )
    .await
    .expect_err("update to out-of-range interval must err");
    assert_eq!(err.code, ErrorCode::ValidationFailed);
    let ok = admin::update_source(
        State(state.clone()),
        super_admin(),
        HeaderMap::new(),
        Path(src.id),
        Json(UpdateSourceRequest {
            sync_interval_sec: Some(300),
            ..Default::default()
        }),
    )
    .await
    .expect("interval 300 must pass")
    .0
    .data
    .unwrap();
    assert_eq!(ok.sync_interval_sec, 300);
}

/// N10：库里已有超大 `portal_session_ttl_days`（限幅前写入的旧值）时，
/// Token 登录返回 500 而不是 panic。
#[tokio::test]
async fn token_login_with_huge_session_ttl_returns_500() {
    let fx = setup().await;
    let state = fx.state.clone();
    // 绕过 handler 限幅直接写库，模拟限幅前已存在的旧值。
    state
        .store
        .set_setting(
            "portal_session_ttl_days",
            &serde_json::json!(1_000_000_000_000i64),
        )
        .await
        .unwrap();
    let user = state
        .store
        .create_user(&user_req("n10-user"))
        .await
        .unwrap();
    let plain = "test-token-plain-n10";
    let _token = state
        .store
        .create_token(user.id, "tk_live_", &hash_token(plain), &token_req(user.id))
        .await
        .unwrap();
    let peer = ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40002)));
    let err = auth::token_login(
        State(state.clone()),
        peer,
        HeaderMap::new(),
        Json(TokenLoginRequest {
            token: plain.to_string(),
            device_fingerprint: "fp-n10".to_string(),
            remember_device: false,
        }),
    )
    .await
    .expect_err("huge ttl must err, not panic");
    assert_eq!(err.code, ErrorCode::Internal);
}

/// N10：库里已有超大 ttl 时，PortalAuth 滑动续期返回 500 而不是 panic
///（先算 cap 的 `remember_device_ttl_days`，再算 slide 的
/// `portal_session_ttl_days`，两处逐一验证）。
#[tokio::test]
async fn portal_auth_sliding_renewal_with_huge_ttl_returns_500() {
    let fx = setup().await;
    let state = fx.state.clone();
    let user = state
        .store
        .create_user(&user_req("n10-user2"))
        .await
        .unwrap();
    let plain = "test-token-plain-n10b";
    let token = state
        .store
        .create_token(user.id, "tk_live_", &hash_token(plain), &token_req(user.id))
        .await
        .unwrap();
    // 会话 Cookie 明文与库里存的 sha256 对应（见 from_request_parts）。
    let cookie = "test-session-cookie-n10";
    let hash_hex = sha256_hex(cookie.as_bytes());
    let hash_bytes: [u8; 32] = hex::decode(&hash_hex).unwrap().try_into().unwrap();
    state
        .store
        .create_portal_session(
            token.id,
            "dev-n10",
            &hash_bytes,
            None,
            None,
            Utc::now() + Duration::days(7),
        )
        .await
        .unwrap();
    let check = |state: Arc<AppState>| async move {
        let req = Request::builder()
            .uri("/api/v1/channels")
            .header("cookie", format!("iptv_portal_sid={cookie}"))
            .body(())
            .unwrap();
        let (mut parts, _) = req.into_parts();
        PortalAuth::from_request_parts(&mut parts, &state).await
    };
    // cap 侧超大。
    state
        .store
        .set_setting(
            "remember_device_ttl_days",
            &serde_json::json!(1_000_000_000_000i64),
        )
        .await
        .unwrap();
    let err = match check(state.clone()).await {
        Err(e) => e,
        Ok(_) => panic!("huge cap ttl must err, not panic"),
    };
    assert_eq!(err.code, ErrorCode::Internal);
    // cap 恢复正常，slide 侧超大。
    state
        .store
        .set_setting("remember_device_ttl_days", &serde_json::json!(90i64))
        .await
        .unwrap();
    state
        .store
        .set_setting(
            "portal_session_ttl_days",
            &serde_json::json!(1_000_000_000_000i64),
        )
        .await
        .unwrap();
    let err = match check(state.clone()).await {
        Err(e) => e,
        Ok(_) => panic!("huge slide ttl must err, not panic"),
    };
    assert_eq!(err.code, ErrorCode::Internal);
}

/// 生成 n 个频道的 M3U 文本（与 upload_tasks.rs 同款）。
fn gen_m3u(n: usize) -> String {
    let mut s = String::from("#EXTM3U\n");
    for i in 0..n {
        s.push_str(&format!(
            "#EXTINF:-1 tvg-id=\"ch{i}\",Channel {i}\nhttps://example.com/live/ch{i}.m3u8\n"
        ));
    }
    s
}

/// 把 M3U 文本包成 multipart 请求体，调 upload_m3u handler
///（与 upload_tasks.rs 同款脚手架）。
async fn upload(
    state: &Arc<AppState>,
    body: &str,
    filename: &str,
    source_id: Option<i64>,
) -> UploadTaskCreated {
    use axum::response::IntoResponse;
    use tower::ServiceExt;
    let boundary = "----m16testboundary";
    let mut parts = String::new();
    if let Some(id) = source_id {
        parts.push_str(&format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"source_id\"\r\n\r\n{id}\r\n"
        ));
    }
    parts.push_str(&format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n{body}\r\n--{boundary}--\r\n"
    ));
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/admin/sources/upload")
        .header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(Body::from(parts))
        .unwrap();
    let state2 = state.clone();
    let svc = tower::ServiceBuilder::new()
        .layer(axum::extract::DefaultBodyLimit::disable())
        .service_fn(move |req: Request<Body>| {
            let state = state2.clone();
            async move {
                let multipart = Multipart::from_request(req, &())
                    .await
                    .expect("multipart parse");
                let res =
                    admin::upload_m3u(State(state), super_admin(), HeaderMap::new(), multipart)
                        .await;
                Ok::<_, std::convert::Infallible>(match res {
                    Ok(json) => json.into_response(),
                    Err(e) => e.into_response(),
                })
            }
        });
    let resp = svc.oneshot(req).await.unwrap();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let env: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        env.get("code").and_then(|c| c.as_i64()),
        Some(0),
        "upload failed: {env}"
    );
    UploadTaskCreated {
        task_id: env["data"]["task_id"].as_str().unwrap().to_string(),
    }
}

async fn get_task(state: &Arc<AppState>, id: &str) -> UploadTaskProgress {
    let res = admin::get_upload_task(State(state.clone()), super_admin(), Path(id.to_string()))
        .await
        .expect("get_upload_task ok");
    res.0.data.expect("progress")
}

/// 轮询直到终态（done/failed），超时则失败。
async fn poll_until_terminal(
    state: &Arc<AppState>,
    id: &str,
    timeout_ms: u64,
) -> UploadTaskProgress {
    let start = std::time::Instant::now();
    loop {
        let p = get_task(state, id).await;
        if matches!(p.status, UploadTaskStatus::Done | UploadTaskStatus::Failed) {
            return p;
        }
        assert!(
            start.elapsed().as_millis() < u128::from(timeout_ms),
            "poll upload task {id} timeout, last status {:?}",
            p.status
        );
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

/// N10：源的 `sync_interval_sec` 是库里已有的超大旧值时，上传任务直接
/// 失败写明原因，不 panic、不永远卡在 running。
#[tokio::test]
async fn upload_task_with_huge_sync_interval_fails_not_stuck() {
    let fx = setup().await;
    let state = fx.state.clone();
    // 绕过 handler 限幅直接建库，模拟限幅前已存在的旧值（i64::MAX 秒
    // 远超 chrono Duration 的毫秒上限，`try_seconds` 必为 None）。
    let src = state
        .store
        .create_source(&CreateSourceRequest {
            name: "n10-huge-src".to_string(),
            url: Some("https://example.com/list.m3u".to_string()),
            sync_interval_sec: Some(i64::MAX),
            http_headers: None,
            epg_url: None,
            on_missing: None,
            auto_enable_new: None,
            enabled: Some(true),
        })
        .await
        .unwrap();
    let body = gen_m3u(2);
    let created = upload(&fx.state, &body, "n10.m3u", Some(src.id)).await;
    let done = poll_until_terminal(&fx.state, &created.task_id, 30_000).await;
    assert_eq!(done.status, UploadTaskStatus::Failed);
    assert!(
        done.error
            .as_deref()
            .unwrap_or_default()
            .contains("sync_interval_sec"),
        "unexpected task error: {:?}",
        done.error
    );
}
