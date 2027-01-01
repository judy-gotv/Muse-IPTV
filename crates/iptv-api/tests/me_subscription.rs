//! v0.1.14 订阅回归：`/me` 返回订阅地址；`GET /sub/{token}.m3u`
//! 返回全部公开频道，频道地址是用户绑定签名且不含订阅 Token；清单
//! 创建播放实例，首个成功分片扣积分、重复分片不重复扣；自定义
//! Token 后旧订阅与旧播放地址立即失效。
// 作者: Passwd Word

use axum::body::to_bytes;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue};
use axum::Json;
use iptv_api::handlers::me;
use iptv_api::proxy;
use iptv_api::{AppState, Config, PortalAuth};
use iptv_dto::*;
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
        play_secret: "test-play-secret".to_string(),
        admin_secret: "test-admin-secret".to_string(),
        portal_base_url: "http://127.0.0.1:8081".to_string(),
        bind_addr: "127.0.0.1:0".to_string(),
        cors_origins: vec![],
    };
    let state = Arc::new(AppState::new(config).await.expect("AppState::new"));
    Fixture { state, path }
}

fn portal_auth(user_id: i64) -> PortalAuth {
    PortalAuth {
        user_id,
        session_id: 0,
        device_id: "dev-web".to_string(),
        locale: "zh-Hans-CN".to_string(),
    }
}

async fn make_user(state: &Arc<AppState>, username: &str, points: i64) -> AppUser {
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
                points_balance: Some(points),
            },
            // v0.1.27：改订阅 Token 须当前密码再认证，用户须有密码。
            Some(&iptv_auth::hash_password("password-123").unwrap()),
        )
        .await
        .unwrap()
}

/// 进程内 stub 上游：manifest 含相对分片，分片返回假字节。
async fn start_stub() -> std::net::SocketAddr {
    let app = axum::Router::new().route(
        "/live/{file}",
        axum::routing::get(|axum::extract::Path(file): axum::extract::Path<String>| async move {
            if file.ends_with(".m3u8") {
                let seg = file.replace(".m3u8", "-0.ts");
                axum::response::Response::builder()
                    .header("content-type", "application/vnd.apple.mpegurl")
                    .body(axum::body::Body::from(format!(
                        "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:10\n#EXT-X-MEDIA-SEQUENCE:0\n#EXTINF:10.0,\n{seg}\n#EXT-X-ENDLIST\n"
                    )))
                    .unwrap()
            } else {
                axum::response::Response::builder()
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

fn headers_with_host() -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert("host", HeaderValue::from_static("127.0.0.1:8081"));
    h.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.9"));
    h.insert("user-agent", HeaderValue::from_static("TestPlayer/1.0"));
    h
}

fn play_query(url: &url::Url) -> (i64, proxy::PlayQuery) {
    let channel_id: i64 = url
        .path()
        .trim_start_matches("/p/")
        .trim_end_matches(".m3u8")
        .parse()
        .unwrap();
    let query: std::collections::HashMap<String, String> = url.query_pairs().into_owned().collect();
    (
        channel_id,
        proxy::PlayQuery {
            u: query["u"].parse().unwrap(),
            v: query["v"].parse().unwrap(),
            cv: query.get("cv").and_then(|v| v.parse().ok()),
            exp: query["exp"].parse().unwrap(),
            sig: query["sig"].clone(),
        },
    )
}

fn seg_query(line: &str) -> proxy::SegQuery {
    let url = url::Url::parse("http://127.0.0.1:8081")
        .unwrap()
        .join(line.trim())
        .unwrap();
    let query: std::collections::HashMap<String, String> = url.query_pairs().into_owned().collect();
    proxy::SegQuery {
        instance: query["instance"].clone(),
        u: query["u"].parse().unwrap(),
        ch: query["ch"].parse().unwrap(),
        v: query["v"].parse().unwrap(),
        exp: query["exp"].parse().unwrap(),
        t: query["t"].clone(),
        sig: query["sig"].clone(),
    }
}

#[tokio::test]
async fn subscription_m3u_manifest_segment_charge_and_token_change() {
    std::env::set_var("IPTV_TEST_ALLOW_PRIVATE_UPSTREAMS", "1");
    std::env::set_var("NO_PROXY", "127.0.0.1,localhost");
    std::env::set_var("no_proxy", "127.0.0.1,localhost");

    let fx = setup().await;
    let state = fx.state.clone();
    let stub = start_stub().await;
    for (slug, name, group) in [("ch1", "体育一台", "体育"), ("ch2", "新闻一台", "新闻")]
    {
        state
            .store
            .create_channel(&CreateChannelRequest {
                tvg_id: None,
                name: name.to_string(),
                display_name: None,
                logo_url: None,
                group_title: Some(group.to_string()),
                language: None,
                country: None,
                play_url: format!("http://{stub}/live/{slug}.m3u8"),
                backup_url: None,
                protocol: None,
                sort_weight: None,
                visibility: None,
            })
            .await
            .unwrap();
    }

    let user = make_user(&state, "sub-user", 2).await;
    let me_data = me::get_me(
        State(state.clone()),
        portal_auth(user.id),
        ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 40000))),
        headers_with_host(),
    )
    .await
    .unwrap()
    .0
    .data
    .unwrap();
    assert_eq!(me_data.points_balance, 2);
    assert_eq!(me_data.channel_groups.len(), 2);
    assert!(me_data
        .subscription_url
        .ends_with(&format!("/sub/{}.m3u", me_data.subscription_token)));

    let resp = me::subscription_m3u(
        State(state.clone()),
        ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 40000))),
        Path(format!("{}.m3u", me_data.subscription_token)),
        headers_with_host(),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::OK);
    let m3u = String::from_utf8(
        to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(m3u.starts_with("#EXTM3U"));
    assert_eq!(m3u.matches("#EXTINF").count(), 2);
    assert!(m3u.contains("group-title=\"体育\""));
    assert!(m3u.contains("group-title=\"新闻\""));
    assert!(
        !m3u.contains(&me_data.subscription_token),
        "play urls must not contain subscription token"
    );

    let play_line = m3u
        .lines()
        .find(|l| l.contains("/p/"))
        .expect("subscription m3u has a /p/ play url")
        .to_string();
    let play_url = url::Url::parse(&play_line).unwrap();
    let (channel_id, query) = play_query(&play_url);
    assert_eq!(query.u, user.id);
    let manifest = proxy::proxy_manifest(
        State(state.clone()),
        ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 40000))),
        Path(format!("{channel_id}.m3u8")),
        headers_with_host(),
        Query(proxy::PlayQuery {
            u: query.u,
            v: query.v,
            cv: query.cv,
            exp: query.exp,
            sig: query.sig.clone(),
        }),
    )
    .await
    .unwrap();
    assert_eq!(manifest.status(), axum::http::StatusCode::OK);
    // 清单只查余额，不扣费。
    assert_eq!(
        state
            .store
            .get_user(user.id)
            .await
            .unwrap()
            .unwrap()
            .points_balance,
        2
    );
    let manifest_text = String::from_utf8(
        to_bytes(manifest.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    let seg_line = manifest_text
        .lines()
        .find(|l| l.contains("/p/seg?"))
        .expect("manifest has segment url")
        .to_string();
    assert!(!seg_line.contains(&me_data.subscription_token));

    // 首个成功分片扣 1 点，重复同一分片不重复扣。
    for expected_balance in [1, 1] {
        let seg = proxy::proxy_segment(
            State(state.clone()),
            ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 40000))),
            headers_with_host(),
            Query(seg_query(&seg_line)),
        )
        .await
        .unwrap();
        assert_eq!(seg.status(), axum::http::StatusCode::OK);
        let bytes = to_bytes(seg.into_body(), usize::MAX).await.unwrap();
        assert_eq!(&bytes[..], b"fake-ts-bytes");
        assert_eq!(
            state
                .store
                .get_user(user.id)
                .await
                .unwrap()
                .unwrap()
                .points_balance,
            expected_balance
        );
    }

    // 自定义 Token：旧订阅与旧播放地址立即失效，新订阅仍含全部公开频道。
    let updated = me::update_subscription_token(
        State(state.clone()),
        portal_auth(user.id),
        ConnectInfo("192.0.2.1:1234".parse().unwrap()),
        headers_with_host(),
        Json(me::UpdateSubscriptionTokenBody {
            token: "my-custom-token_1".to_string(),
            current_password: Some("password-123".to_string()),
        }),
    )
    .await
    .unwrap()
    .0
    .data
    .unwrap();
    assert_eq!(updated.subscription_token, "my-custom-token_1");
    assert_eq!(
        updated.subscription_token_version,
        me_data.subscription_token_version + 1
    );
    let err = me::subscription_m3u(
        State(state.clone()),
        ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 40000))),
        Path(format!("{}.m3u", me_data.subscription_token)),
        headers_with_host(),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::NotFound);
    let err = proxy::proxy_manifest(
        State(state.clone()),
        ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 40000))),
        Path(format!("{channel_id}.m3u8")),
        headers_with_host(),
        Query(query),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::SessionExpired);

    let resp = me::subscription_m3u(
        State(state.clone()),
        ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 40000))),
        Path("my-custom-token_1.m3u".to_string()),
        headers_with_host(),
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
    assert_eq!(m3u.matches("#EXTINF").count(), 2);

    // 冲突 409、非法 422。
    let other = make_user(&state, "other-user", 0).await;
    let err = me::update_subscription_token(
        State(state.clone()),
        portal_auth(other.id),
        ConnectInfo("192.0.2.1:1234".parse().unwrap()),
        headers_with_host(),
        Json(me::UpdateSubscriptionTokenBody {
            token: "my-custom-token_1".to_string(),
            current_password: Some("password-123".to_string()),
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict);
    let err = me::update_subscription_token(
        State(state.clone()),
        portal_auth(other.id),
        ConnectInfo("192.0.2.1:1234".parse().unwrap()),
        headers_with_host(),
        Json(me::UpdateSubscriptionTokenBody {
            token: "bad token!".to_string(),
            current_password: Some("password-123".to_string()),
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::UnprocessableEntity);
    assert_eq!(err.code.http_status(), 422);

    // suspended 用户订阅本身被拒（A-L1：与查无此 Token
    // 同回 NotFound，不成有效 Token 预言机）。
    state
        .store
        .update_user(
            other.id,
            &UpdateUserRequest {
                username: None,
                display_name: None,
                email: None,
                phone: None,
                plan_id: None,
                status: Some(UserStatus::Suspended),
                locale: None,
                theme: None,
                remark: None,
                expires_at: None,
                points_delta: None,
                clear_email: false,
                clear_plan: false,
                clear_expires_at: false,
            },
        )
        .await
        .unwrap();
    let other_account = state
        .store
        .get_user_account(other.id)
        .await
        .unwrap()
        .unwrap();
    let err = me::subscription_m3u(
        State(state.clone()),
        ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 40000))),
        Path(format!("{}.m3u", other_account.subscription_token)),
        headers_with_host(),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::NotFound);
}
