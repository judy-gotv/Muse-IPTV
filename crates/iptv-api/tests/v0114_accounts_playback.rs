//! v0.1.14 API 专项：存量补设账号、改密码、播放余额不足、
//! 上游分片失败不扣费、并发首分片只扣一次。
// 作者: Passwd Word

use axum::body::to_bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::Json;
use iptv_api::handlers::{auth, me, playback};
use iptv_api::proxy;
use iptv_api::{AppState, Config, PortalAuth};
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
        let _ = std::fs::remove_file(self.path.with_extension("db-wal"));
        let _ = std::fs::remove_file(self.path.with_extension("db-shm"));
    }
}

async fn setup() -> Fixture {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = std::env::temp_dir().join(format!("iptv-api-v0114-{}-{}.db", std::process::id(), n));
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
    ConnectInfo("127.0.0.1:50002".parse().unwrap())
}

fn portal_auth(user_id: i64) -> PortalAuth {
    PortalAuth {
        user_id,
        session_id: 0,
        device_id: "dev-web".to_string(),
        locale: "zh-Hans-CN".to_string(),
    }
}

fn headers() -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert("host", HeaderValue::from_static("127.0.0.1:8081"));
    h.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.10"));
    h.insert("user-agent", HeaderValue::from_static("TestPlayer/1.0"));
    h
}

async fn make_user(state: &Arc<AppState>, username: Option<&str>, points: i64) -> AppUser {
    state
        .store
        .create_user(
            &CreateUserRequest {
                username: username.map(|v| v.to_string()),
                password: None,
                display_name: username.unwrap_or("legacy-user").to_string(),
                email: Some(format!("{}@example.com", username.unwrap_or("legacy-user"))),
                phone: None,
                plan_id: None,
                locale: Some("zh-Hans-CN".to_string()),
                remark: None,
                expires_at: None,
                points_balance: Some(points),
            },
            None,
        )
        .await
        .unwrap()
}

async fn login(
    state: &Arc<AppState>,
    identifier: &str,
    password: &str,
) -> Result<StatusCode, iptv_api::ApiError> {
    let resp = auth::login(
        State(state.clone()),
        peer(),
        HeaderMap::new(),
        Json(LoginRequest {
            identifier: identifier.to_string(),
            password: password.to_string(),
            remember_device: false,
            device_fingerprint: Some("dev-web".to_string()),
        }),
    )
    .await?;
    Ok(resp.status())
}

async fn start_stub() -> SocketAddr {
    let app = axum::Router::new().route(
        "/live/{file}",
        axum::routing::get(|Path(file): Path<String>| async move {
            if file.ends_with(".m3u8") {
                let seg = file.replace(".m3u8", "-0.ts");
                axum::response::Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/vnd.apple.mpegurl")
                    .body(axum::body::Body::from(format!(
                        "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:10\n#EXT-X-MEDIA-SEQUENCE:0\n#EXTINF:10.0,\n{seg}\n#EXT-X-ENDLIST\n"
                    )))
                    .unwrap()
            } else if file.starts_with("fail") {
                axum::response::Response::builder()
                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                    .body(axum::body::Body::from("upstream failed"))
                    .unwrap()
            } else {
                axum::response::Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "video/mp2t")
                    .body(axum::body::Body::from("fake-ts-bytes"))
                    .unwrap()
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });
    addr
}

async fn make_channel(state: &Arc<AppState>, stub: SocketAddr, slug: &str) -> Channel {
    state
        .store
        .create_channel(&CreateChannelRequest {
            tvg_id: Some(format!("{slug}.cn")),
            name: slug.to_string(),
            display_name: None,
            logo_url: None,
            group_title: Some("测试".to_string()),
            language: None,
            country: None,
            play_url: format!("http://{stub}/live/{slug}.m3u8"),
            backup_url: None,
            protocol: None,
            sort_weight: None,
            visibility: None,
        })
        .await
        .unwrap()
}

fn clone_seg(q: &proxy::SegQuery) -> proxy::SegQuery {
    proxy::SegQuery {
        instance: q.instance.clone(),
        u: q.u,
        ch: q.ch,
        v: q.v,
        exp: q.exp,
        t: q.t.clone(),
        sig: q.sig.clone(),
    }
}

async fn manifest_segment(
    state: &Arc<AppState>,
    user: &AppUser,
    channel: &Channel,
) -> proxy::SegQuery {
    let account = state
        .store
        .get_user_account(user.id)
        .await
        .unwrap()
        .unwrap();
    let resp = me::subscription_m3u(
        State(state.clone()),
        ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 40000))),
        Path(format!("{}.m3u", account.subscription_token)),
        headers(),
    )
    .await
    .unwrap();
    let m3u = String::from_utf8(
        to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    let play_line = m3u
        .lines()
        .find(|l| l.contains(&format!("/p/{}.m3u8", channel.id)))
        .expect("channel play url")
        .to_string();
    let play_url = url::Url::parse(&play_line).unwrap();
    let query: std::collections::HashMap<String, String> =
        play_url.query_pairs().into_owned().collect();
    let manifest = proxy::proxy_manifest(
        State(state.clone()),
        ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 40000))),
        Path(format!("{}.m3u8", channel.id)),
        headers(),
        Query(proxy::PlayQuery {
            u: query["u"].parse().unwrap(),
            v: query["v"].parse().unwrap(),
            cv: query.get("cv").and_then(|v| v.parse().ok()),
            exp: query["exp"].parse().unwrap(),
            sig: query["sig"].clone(),
        }),
    )
    .await
    .unwrap();
    assert_eq!(manifest.status(), StatusCode::OK);
    let text = String::from_utf8(
        to_bytes(manifest.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    let seg_line = text
        .lines()
        .find(|l| l.contains("/p/seg?"))
        .expect("segment url")
        .to_string();
    let seg_url = url::Url::parse("http://127.0.0.1:8081")
        .unwrap()
        .join(&seg_line)
        .unwrap();
    let q: std::collections::HashMap<String, String> = seg_url.query_pairs().into_owned().collect();
    proxy::SegQuery {
        instance: q["instance"].clone(),
        u: q["u"].parse().unwrap(),
        ch: q["ch"].parse().unwrap(),
        v: q["v"].parse().unwrap(),
        exp: q["exp"].parse().unwrap(),
        t: q["t"].clone(),
        sig: q["sig"].clone(),
    }
}

/// 测试辅助：把用户余额设为绝对值 `points`（现余额与目标的差值走
/// 增量接口 `adjust_points`；绝对值设定已删除）。
async fn set_points(state: &Arc<AppState>, user_id: i64, points: i64) {
    let current = state
        .store
        .get_user(user_id)
        .await
        .unwrap()
        .unwrap()
        .points_balance;
    state
        .store
        .adjust_points(user_id, points - current)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn legacy_setup_account_change_password_and_login() {
    let fx = setup().await;
    let state = fx.state.clone();
    let user = make_user(&state, None, 5).await;
    assert!(user.username.is_none());
    assert!(!user.has_password);
    assert!(user.account_setup_required);

    let me_data = me::get_me(
        State(state.clone()),
        portal_auth(user.id),
        ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 40000))),
        headers(),
    )
    .await
    .unwrap()
    .0
    .data
    .unwrap();
    assert!(me_data.account_setup_required);
    assert!(me_data.user.username.is_none());
    assert!(!me_data.user.has_password);

    let _ = me::setup_account(
        State(state.clone()),
        portal_auth(user.id),
        ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 40000))),
        headers(),
        Json(SetupAccountRequest {
            username: Some("Legacy-User".to_string()),
            password: "legacy-pass-1".to_string(),
        }),
    )
    .await
    .unwrap();
    assert_eq!(
        login(&state, "legacy-user", "legacy-pass-1").await.unwrap(),
        StatusCode::OK
    );
    assert_eq!(
        login(&state, "LEGACY-USER@example.com", "legacy-pass-1")
            .await
            .unwrap(),
        StatusCode::OK
    );

    // 已有密码时必须验当前密码。
    let err = me::change_password(
        State(state.clone()),
        portal_auth(user.id),
        ConnectInfo("192.0.2.1:1234".parse().unwrap()),
        headers(),
        Json(ChangePasswordRequest {
            current_password: Some("wrong-pass".to_string()),
            new_password: "legacy-pass-2".to_string(),
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::Unauthorized);
    let _ = me::change_password(
        State(state.clone()),
        portal_auth(user.id),
        ConnectInfo("192.0.2.1:1234".parse().unwrap()),
        headers(),
        Json(ChangePasswordRequest {
            current_password: Some("legacy-pass-1".to_string()),
            new_password: "legacy-pass-2".to_string(),
        }),
    )
    .await
    .unwrap();
    assert_eq!(
        login(&state, "legacy-user", "legacy-pass-1")
            .await
            .unwrap_err()
            .code,
        ErrorCode::Unauthorized
    );
    assert_eq!(
        login(&state, "legacy-user", "legacy-pass-2").await.unwrap(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn segment_insufficient_upstream_failure_and_concurrent_charge() {
    std::env::set_var("IPTV_TEST_ALLOW_PRIVATE_UPSTREAMS", "1");
    std::env::set_var("NO_PROXY", "127.0.0.1,localhost");
    std::env::set_var("no_proxy", "127.0.0.1,localhost");
    let fx = setup().await;
    let state = fx.state.clone();
    let stub = start_stub().await;
    let ok_channel = make_channel(&state, stub, "ok").await;
    let fail_channel = make_channel(&state, stub, "fail").await;

    // 清单后余额变 0：首分片 40201、不送分片、不标记扣费；补分后可播并扣一次。
    let user = make_user(&state, Some("segment-user"), 1).await;
    let seg = manifest_segment(&state, &user, &ok_channel).await;
    set_points(&state, user.id, 0).await;
    let err = proxy::proxy_segment(
        State(state.clone()),
        ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 40000))),
        headers(),
        Query(clone_seg(&seg)),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::InsufficientPoints);
    assert_eq!(err.code.http_status(), 402);
    assert!(state
        .store
        .get_playback_lease(&seg.instance)
        .await
        .unwrap()
        .unwrap()
        .charged_at
        .is_none());
    set_points(&state, user.id, 1).await;
    let resp = proxy::proxy_segment(
        State(state.clone()),
        ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 40000))),
        headers(),
        Query(clone_seg(&seg)),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        &to_bytes(resp.into_body(), usize::MAX).await.unwrap()[..],
        b"fake-ts-bytes"
    );
    assert_eq!(
        state
            .store
            .get_user(user.id)
            .await
            .unwrap()
            .unwrap()
            .points_balance,
        0
    );

    // 上游分片非 2xx：透传状态且不扣费。
    let fail_user = make_user(&state, Some("fail-user"), 1).await;
    let fail_seg = manifest_segment(&state, &fail_user, &fail_channel).await;
    let resp = proxy::proxy_segment(
        State(state.clone()),
        ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 40000))),
        headers(),
        Query(clone_seg(&fail_seg)),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        state
            .store
            .get_user(fail_user.id)
            .await
            .unwrap()
            .unwrap()
            .points_balance,
        1
    );
    assert!(state
        .store
        .get_playback_lease(&fail_seg.instance)
        .await
        .unwrap()
        .unwrap()
        .charged_at
        .is_none());

    // 并发首分片：全部拿到分片，余额只扣一次，不出现 500。
    let concurrent_user = make_user(&state, Some("concurrent-api-user"), 1).await;
    let concurrent_seg = manifest_segment(&state, &concurrent_user, &ok_channel).await;
    let mut handles = Vec::new();
    for _ in 0..16 {
        let s = state.clone();
        let q = clone_seg(&concurrent_seg);
        handles.push(tokio::spawn(async move {
            let resp = proxy::proxy_segment(
                State(s),
                ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 40000))),
                headers(),
                Query(q),
            )
            .await?;
            let status = resp.status();
            let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            Ok::<_, iptv_api::ApiError>((status, bytes.to_vec()))
        }));
    }
    for h in handles {
        let (status, bytes) = h.await.unwrap().unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(bytes, b"fake-ts-bytes");
    }
    assert_eq!(
        state
            .store
            .get_user(concurrent_user.id)
            .await
            .unwrap()
            .unwrap()
            .points_balance,
        0
    );

    // 门户 start 只查余额；stop 后再 start 是新实例，heartbeat 按 user 校验。
    let portal_user = make_user(&state, Some("portal-user"), 1).await;
    let started = playback::start(
        State(state.clone()),
        portal_auth(portal_user.id),
        peer(),
        headers(),
        Json(PlaybackStartRequest {
            channel_id: ok_channel.id,
            quality: None,
            device_id: None,
        }),
    )
    .await
    .unwrap()
    .0
    .data
    .unwrap();
    assert_eq!(
        state
            .store
            .get_user(portal_user.id)
            .await
            .unwrap()
            .unwrap()
            .points_balance,
        1
    );
    let err = playback::heartbeat(
        State(state.clone()),
        portal_auth(portal_user.id + 999),
        Json(PlaybackHeartbeatRequest {
            session_uid: started.session_uid.clone(),
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::SessionExpired);
    let _ = playback::heartbeat(
        State(state.clone()),
        portal_auth(portal_user.id),
        Json(PlaybackHeartbeatRequest {
            session_uid: started.session_uid.clone(),
        }),
    )
    .await
    .unwrap();
    let _ = playback::stop(
        State(state.clone()),
        portal_auth(portal_user.id),
        Json(PlaybackStopRequest {
            session_uid: started.session_uid.clone(),
        }),
    )
    .await
    .unwrap();
    let restarted = playback::start(
        State(state.clone()),
        portal_auth(portal_user.id),
        peer(),
        headers(),
        Json(PlaybackStartRequest {
            channel_id: ok_channel.id,
            quality: None,
            device_id: None,
        }),
    )
    .await
    .unwrap()
    .0
    .data
    .unwrap();
    assert_ne!(restarted.session_uid, started.session_uid);
}

/// v0.1.16：已补设账号再次 setup 必须 409；改密吊销其他会话、保留当前。
#[tokio::test]
async fn setup_once_and_change_password_revokes_other_sessions() {
    let fx = setup().await;
    let state = fx.state.clone();
    let user = make_user(&state, None, 5).await;
    let _ = me::setup_account(
        State(state.clone()),
        portal_auth(user.id),
        ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 40000))),
        headers(),
        Json(SetupAccountRequest {
            username: Some("setup-once".to_string()),
            password: "setup-pass-1".to_string(),
        }),
    )
    .await
    .unwrap();
    let err = me::setup_account(
        State(state.clone()),
        portal_auth(user.id),
        ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 40000))),
        headers(),
        Json(SetupAccountRequest {
            username: Some("setup-twice".to_string()),
            password: "setup-pass-2".to_string(),
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict);
    assert_eq!(
        login(&state, "setup-once", "setup-pass-1").await.unwrap(),
        StatusCode::OK
    );

    let exp = chrono::Utc::now() + chrono::Duration::days(7);
    let current = state
        .store
        .create_portal_session(user.id, "dev-a", &[21u8; 32], None, None, exp)
        .await
        .unwrap();
    let _other = state
        .store
        .create_portal_session(user.id, "dev-b", &[22u8; 32], None, None, exp)
        .await
        .unwrap();
    let mut auth = portal_auth(user.id);
    auth.session_id = current.id;
    let _ = me::change_password(
        State(state.clone()),
        auth,
        ConnectInfo("192.0.2.1:1234".parse().unwrap()),
        headers(),
        Json(ChangePasswordRequest {
            current_password: Some("setup-pass-1".to_string()),
            new_password: "setup-pass-3".to_string(),
        }),
    )
    .await
    .unwrap();
    let remaining = state.store.list_portal_sessions(user.id).await.unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].id, current.id);
}
