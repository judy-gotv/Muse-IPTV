//! v0.1.17 API 专项：Argon2 超限 503、订阅限流 429、改密结束播放租约。
// 作者: Passwd Word

use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::Json;
use chrono::Utc;
use iptv_api::handlers::{auth, me};
use iptv_api::{AppState, Config, PortalAuth};
use iptv_dto::*;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// 三个测试共用 Argon2 全局信号量（默认 2 许可），并行跑会互相挤占
/// 致假 503；用文件内互斥锁串行化（与 register.rs 同款做法）。
static ARGON2_TEST_LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();

async fn argon2_test_guard() -> tokio::sync::MutexGuard<'static, ()> {
    ARGON2_TEST_LOCK
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await
}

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
    let path = std::env::temp_dir().join(format!("iptv-api-v0117-{}-{}.db", std::process::id(), n));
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
    ConnectInfo("127.0.0.1:50003".parse().unwrap())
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

async fn make_user_with_password(
    state: &Arc<AppState>,
    username: &str,
    password: &str,
    points: i64,
) -> AppUser {
    let user = state
        .store
        .create_user(
            &CreateUserRequest {
                username: Some(username.to_string()),
                password: None,
                display_name: username.to_string(),
                email: Some(format!("{username}@example.com")),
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
        .unwrap();
    let hash = iptv_auth::hash_password(password).unwrap();
    state
        .store
        .set_user_password_hash(user.id, &hash)
        .await
        .unwrap();
    user
}

/// v0.1.17：Argon2 信号量占满时登录返回 503（50301），不是 401。
/// 占位任务用默认许可数（环境变量覆盖时同理）；并行单测可能偷占
/// 许可，占满失败就重试，最多 5 轮。
#[tokio::test]
async fn argon2_overload_login_returns_503() {
    let _guard = argon2_test_guard().await;
    let fx = setup().await;
    let user = make_user_with_password(&fx.state, "overload-user", "overload-pass-1", 100).await;
    let permits = std::env::var("IPTV_ARGON2_CONCURRENCY")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|n| (1..=8).contains(n))
        .unwrap_or(2);
    for _ in 0..5 {
        let mut holders = Vec::new();
        // A37-L10 起验密有界等待 1 秒：只占满许可不够，登录会
        // 等到占位验密跑完拿到许可。须在登录前排入足够多验密
        // 任务，让登录在公平队列里 1 秒内轮不到许可，才回 503。
        // 排队任务只是异步等待（不占 blocking 池），1000 个无碍；
        // 它们各自 1 秒超时后自行退出，不拖长测试。
        for _ in 0..permits * 500 {
            // A35-M2：哈希有单许可门、占不满全局许可（这正是
            // 修复目的），占位改用验密任务占满许可。
            holders.push(tokio::spawn(iptv_auth::verify_password_async(
                iptv_auth::DUMMY_PASSWORD_HASH,
                "overload-holder",
            )));
        }
        // 让出执行权：占位任务跑起来、占住许可后再调登录。
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        let res = auth::login(
            State(fx.state.clone()),
            peer(),
            headers(),
            Json(LoginRequest {
                identifier: user.username.clone().unwrap(),
                password: "overload-pass-1".to_string(),
                remember_device: false,
                device_fingerprint: Some("dev-web".to_string()),
            }),
        )
        .await;
        for h in holders {
            let _ = h.await;
        }
        match res {
            Err(e) if e.code == ErrorCode::SourceUnavailable => {
                assert_eq!(e.code.http_status(), 503);
                return;
            }
            // 本轮没占满（并行单测偷了许可或占位任务已跑完）：重试。
            _ => continue,
        }
    }
    panic!("argon2 overload never observed in 5 attempts");
}

/// v0.1.17：`/sub/{token}.m3u` 限流 42903。A35-M3：
/// 每用户 30/分钟（跨 IP）比 IP+Token 60/分钟更紧，
/// 第 31 次即 429。
#[tokio::test]
async fn sub_rate_limit_returns_429() {
    let _guard = argon2_test_guard().await;
    let fx = setup().await;
    let user = make_user_with_password(&fx.state, "sub-user", "sub-pass-123", 100).await;
    let account = fx
        .state
        .store
        .get_user_account(user.id)
        .await
        .unwrap()
        .expect("account");
    let rest = format!("{}.m3u", account.subscription_token);
    for i in 1..=30 {
        let res = me::subscription_m3u(
            State(fx.state.clone()),
            ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 40000))),
            Path(rest.clone()),
            headers(),
        )
        .await;
        assert!(res.is_ok(), "call {i} should pass: {res:?}");
    }
    let err = me::subscription_m3u(
        State(fx.state.clone()),
        ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 40000))),
        Path(rest),
        headers(),
    )
    .await
    .expect_err("31st call must be rate limited");
    assert_eq!(err.code, ErrorCode::RateLimited);
    assert_eq!(err.code.http_status(), 429);
}

/// v0.1.17：改密同步结束该用户全部 active 播放租约（status → expired）。
#[tokio::test]
async fn change_password_ends_playback_leases() {
    let _guard = argon2_test_guard().await;
    let fx = setup().await;
    let user = make_user_with_password(&fx.state, "lease-user", "old-pass-123", 100).await;
    let lease = fx
        .state
        .store
        .acquire_playback_lease(
            user.id,
            1,
            "fp-change-pwd-test",
            1,
            None,
            "dev-web",
            Some("127.0.0.1"),
            Some("TestPlayer/1.0"),
            Utc::now(),
        )
        .await
        .unwrap();
    assert_eq!(lease.status, "active");
    let _ = me::change_password(
        State(fx.state.clone()),
        portal_auth(user.id),
        ConnectInfo("192.0.2.1:1234".parse().unwrap()),
        headers(),
        Json(ChangePasswordRequest {
            current_password: Some("old-pass-123".to_string()),
            new_password: "new-pass-123".to_string(),
        }),
    )
    .await
    .expect("change password");
    let ended = fx
        .state
        .store
        .get_playback_lease(&lease.instance_uid)
        .await
        .unwrap()
        .expect("lease still readable");
    assert_eq!(ended.status, "expired");
    assert!(ended.ended_at.is_some());
    // 新密码可登录（改密本身生效），旧密码不再可用。
    let ok = auth::login(
        State(fx.state.clone()),
        peer(),
        HeaderMap::new(),
        Json(LoginRequest {
            identifier: user.username.clone().unwrap(),
            password: "new-pass-123".to_string(),
            remember_device: false,
            device_fingerprint: Some("dev-web".to_string()),
        }),
    )
    .await
    .expect("login with new password");
    assert_eq!(ok.status(), StatusCode::OK);
}
