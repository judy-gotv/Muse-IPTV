//! v0.1.10（问题 1）：/me 订阅 URL 回归——`get_me` 返回
//! `subscription_url`，GET 该地址返回该 Token 允许频道的合法 M3U，台地址
//! 是 Token 模式 `/p` 签名地址；用该签名地址调 `proxy_manifest` 能拿到
//! 改写后的 manifest（含 `/p/seg` 分片地址）；`allowed_groups` 限组后订阅
//! M3U 只含该组频道。直接调 handler（不走 HTTP），DB 用临时文件 SQLite
//! 库；上游 m3u8 用进程内 127.0.0.1 stub 服务。
// 作者: Passwd Word

use axum::body::to_bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue};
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

fn portal_auth(token_id: i64, user_id: i64) -> PortalAuth {
    PortalAuth {
        token_id,
        user_id,
        session_id: 0,
        device_id: "dev-web".to_string(),
        locale: "zh-Hans-CN".to_string(),
    }
}

async fn make_user_token(
    state: &Arc<AppState>,
    name: &str,
    allowed_groups: Vec<String>,
    seed: u8,
) -> (i64, i64) {
    let user = state
        .store
        .create_user(&CreateUserRequest {
            display_name: name.to_string(),
            email: None,
            phone: None,
            plan_id: None,
            locale: Some("zh-Hans-CN".to_string()),
            remark: None,
            expires_at: None,
            points_balance: None,
        })
        .await
        .unwrap();
    let token = state
        .store
        .create_token(
            user.id,
            "tk_live_",
            &[seed; 32],
            &CreateTokenRequest {
                user_id: user.id,
                name: format!("{name} 的 Token"),
                device_type: Some("android_tv".to_string()),
                max_concurrent_sessions: 1,
                max_bound_devices: 1,
                expires_at: None,
                locale: Some("zh-Hans-CN".to_string()),
                allowed_groups,
                denied_channels: vec![],
                features: TokenFeatures::default(),
            },
        )
        .await
        .unwrap();
    (user.id, token.id)
}

/// 进程内 stub 上游：任意 /live/*.m3u8 返回含一个相对分片引用的 manifest，
/// 任意 /live/*.ts 返回假分片字节。
async fn start_stub() -> std::net::SocketAddr {
    let app = axum::Router::new()
        .route(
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
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

fn headers_with_host() -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert("host", HeaderValue::from_static("127.0.0.1:8081"));
    h
}

#[tokio::test]
async fn me_subscription_m3u_and_token_proxy() {
    // 沙箱出口有代理：127.0.0.1 必须走直连，且代理开关只在测试进程内打开。
    std::env::set_var("IPTV_TEST_ALLOW_PRIVATE_UPSTREAMS", "1");
    std::env::set_var("NO_PROXY", "127.0.0.1,localhost");
    std::env::set_var("no_proxy", "127.0.0.1,localhost");

    let fx = setup().await;
    let state = fx.state.clone();
    let stub = start_stub().await;

    // 两个频道：体育组 + 新闻组，上游是 stub 的 manifest。
    let mut channel_ids = vec![];
    for (slug, name, group) in [("ch1", "体育一台", "体育"), ("ch2", "新闻一台", "新闻")]
    {
        let ch = state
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
        channel_ids.push(ch.id);
    }

    // 不限分组的 Token：/me 返回订阅 URL，GET 它得到 2 台的合法 M3U。
    let (user_id, token_id) = make_user_token(&state, "全组用户", vec![], 7).await;
    let me_resp = me::get_me(
        State(state.clone()),
        portal_auth(token_id, user_id),
        headers_with_host(),
    )
    .await
    .unwrap();
    let me_data = me_resp.0.data.unwrap();
    assert!(
        me_data
            .subscription_url
            .ends_with("/api/v1/me/subscription.m3u"),
        "subscription_url = {}",
        me_data.subscription_url
    );
    // 无到期 Token：API 层仍返回 i64::MAX 哨兵值（既有契约），“永不过期”
    // 的文案由门户渲染层翻译（`t_args_or_portal_expires`，问题 1a 的修法；
    // 本地端到端会抓 /me 的 SSR 文本核对“永不过期”且无 9223372036854775807）。
    assert_eq!(me_data.token.days_remaining, i64::MAX);

    let resp = me::subscription_m3u(
        State(state.clone()),
        portal_auth(token_id, user_id),
        headers_with_host(),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::OK);
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let m3u = String::from_utf8(body.to_vec()).unwrap();
    assert!(m3u.starts_with("#EXTM3U"));
    assert_eq!(m3u.matches("#EXTINF").count(), 2);
    assert!(m3u.contains("group-title=\"体育\""));
    assert!(m3u.contains("group-title=\"新闻\""));

    // M3U 里的台地址是 Token 模式 /p 签名地址；用它调 proxy_manifest，
    // 应返回改写后的 manifest（含 /p/seg 分片地址）。
    let play_line = m3u
        .lines()
        .find(|l| l.contains("/p/"))
        .expect("subscription m3u has a /p/ play url");
    let url = url::Url::parse(play_line).unwrap();
    let channel_id: i64 = url
        .path()
        .trim_start_matches("/p/")
        .trim_end_matches(".m3u8")
        .parse()
        .unwrap();
    let query: std::collections::HashMap<String, String> = url.query_pairs().into_owned().collect();
    let exp: i64 = query["exp"].parse().unwrap();
    let sig = query["sig"].clone();
    let tk: i64 = query["tk"].parse().unwrap();
    assert_eq!(tk, token_id);
    let manifest = proxy::proxy_manifest(
        State(state.clone()),
        Path(format!("{channel_id}.m3u8")),
        Query(proxy::PlayQuery {
            exp,
            session: None,
            tk: Some(tk),
            sig,
        }),
    )
    .await
    .unwrap();
    assert_eq!(manifest.status(), axum::http::StatusCode::OK);
    let body = to_bytes(manifest.into_body(), usize::MAX).await.unwrap();
    let manifest_text = String::from_utf8(body.to_vec()).unwrap();
    assert!(
        manifest_text.contains("/p/seg?"),
        "manifest = {manifest_text}"
    );
    assert!(manifest_text.contains("tk="), "manifest = {manifest_text}");

    // 限组 Token（只允许体育）：订阅 M3U 只含 1 台体育。
    let (user2, token2) = make_user_token(&state, "体育用户", vec!["体育".to_string()], 8).await;
    let resp = me::subscription_m3u(
        State(state.clone()),
        portal_auth(token2, user2),
        headers_with_host(),
    )
    .await
    .unwrap();
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let m3u = String::from_utf8(body.to_vec()).unwrap();
    assert_eq!(m3u.matches("#EXTINF").count(), 1);
    assert!(m3u.contains("group-title=\"体育\""));
    assert!(!m3u.contains("group-title=\"新闻\""));
}
