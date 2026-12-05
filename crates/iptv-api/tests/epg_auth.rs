//! 回归：EPG 接口按公开频道过滤——隐藏频道返回空，全部公开分组可见，
//! `epg_now` 的 channel_ids 封顶 100。直接调 handler（不走 HTTP），
//! DB 用临时文件 SQLite 库。
// 作者: Passwd Word

use axum::extract::State;
use chrono::{Duration, Utc};
use iptv_api::handlers::public::{epg_now, epg_programs, EpgQuery, NowQuery};
use iptv_api::{AppState, Config, PortalAuth};
use iptv_dto::*;
use iptv_store::EpgProgramInput;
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
    let path = std::env::temp_dir().join(format!("iptv-api-epg-{}-{}.db", std::process::id(), n));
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

fn user_req(name: &str) -> CreateUserRequest {
    CreateUserRequest {
        username: Some(name.to_string()),
        password: None,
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

fn channel_req(name: &str, group: &str, visibility: Option<&str>) -> CreateChannelRequest {
    CreateChannelRequest {
        tvg_id: Some(format!("{name}.cn")),
        name: name.to_string(),
        display_name: None,
        logo_url: None,
        group_title: Some(group.to_string()),
        language: None,
        country: None,
        play_url: format!("https://example.com/live/{name}.m3u8"),
        backup_url: None,
        protocol: None,
        sort_weight: None,
        visibility: visibility.map(|v| v.to_string()),
    }
}

fn portal_auth(user_id: i64) -> PortalAuth {
    PortalAuth {
        user_id,
        session_id: 0,
        device_id: "test-device".to_string(),
        locale: "zh-Hans-CN".to_string(),
    }
}

/// 建 4 个频道 + 各 1 条当前节目：3 个公开频道（不同分组）与 1 个隐藏频道。
struct EpgFixture {
    state: Arc<AppState>,
    user_id: i64,
    allowed: Channel,
    denied: Channel,
    other_group: Channel,
    hidden: Channel,
}

async fn setup_epg() -> (Fixture, EpgFixture) {
    let fx = setup().await;
    let state = fx.state.clone();
    let user = state
        .store
        .create_user(&user_req("n11-user"), None)
        .await
        .unwrap();
    let allowed = state
        .store
        .create_channel(&channel_req("CCTV-1", "央视", None))
        .await
        .unwrap();
    let denied = state
        .store
        .create_channel(&channel_req("CCTV-2", "央视", None))
        .await
        .unwrap();
    let other_group = state
        .store
        .create_channel(&channel_req("地方卫视", "地方", None))
        .await
        .unwrap();
    let hidden = state
        .store
        .create_channel(&channel_req("CCTV-3", "央视", Some("hidden")))
        .await
        .unwrap();
    let now = Utc::now();
    for ch in [&allowed, &denied, &other_group, &hidden] {
        state
            .store
            .upsert_epg_programs(vec![EpgProgramInput {
                channel_id: ch.id,
                tvg_id: Some(format!("{}.cn", ch.name)),
                title: format!("{}当前节目", ch.name),
                description: None,
                category: None,
                start_at: now - Duration::minutes(10),
                stop_at: now + Duration::minutes(20),
            }])
            .await
            .unwrap();
    }
    (
        fx,
        EpgFixture {
            state,
            user_id: user.id,
            allowed,
            denied,
            other_group,
            hidden,
        },
    )
}

/// 公开频道不看分组均可查节目单；隐藏频道返回空。
#[tokio::test]
async fn epg_programs_filters_by_public_visibility() {
    let (_fx, efx) = setup_epg().await;
    // 默认窗口从 now 起算，插的节目 10 分钟前已开播会被滤掉，故传显式窗口。
    let window = || EpgQuery {
        from: Some(Utc::now() - Duration::hours(1)),
        to: Some(Utc::now() + Duration::hours(1)),
    };
    let q = window();
    // 允许的频道：1 条节目。
    let programs = epg_programs(
        State(efx.state.clone()),
        portal_auth(efx.user_id),
        axum::extract::Path(efx.allowed.id),
        axum::extract::Query(q),
    )
    .await
    .unwrap()
    .0
    .data
    .unwrap();
    assert_eq!(programs.len(), 1);
    assert_eq!(programs[0].title, "CCTV-1当前节目");
    // 其他公开分组同样可见。
    for ch in [&efx.denied, &efx.other_group] {
        let programs = epg_programs(
            State(efx.state.clone()),
            portal_auth(efx.user_id),
            axum::extract::Path(ch.id),
            axum::extract::Query(window()),
        )
        .await
        .unwrap()
        .0
        .data
        .unwrap();
        assert_eq!(
            programs.len(),
            1,
            "public channel {} must be visible",
            ch.id
        );
    }
    let open_auth = portal_auth(efx.user_id);
    let programs = epg_programs(
        State(efx.state.clone()),
        open_auth,
        axum::extract::Path(efx.hidden.id),
        axum::extract::Query(window()),
    )
    .await
    .unwrap()
    .0
    .data
    .unwrap();
    assert!(programs.is_empty(), "hidden channel must stay empty");
}

/// `epg_now` 跳过隐藏频道，返回全部公开频道；channel_ids 超 100 回 400。
#[tokio::test]
async fn epg_now_skips_hidden_and_caps_ids() {
    let (_fx, efx) = setup_epg().await;
    let auth = portal_auth(efx.user_id);
    let ids = format!(
        "{},{},{},{}",
        efx.allowed.id, efx.denied.id, efx.other_group.id, efx.hidden.id
    );
    let now = epg_now(
        State(efx.state.clone()),
        portal_auth(efx.user_id),
        axum::extract::Query(NowQuery { channel_ids: ids }),
    )
    .await
    .unwrap()
    .0
    .data
    .unwrap();
    assert_eq!(now.len(), 3, "all public channels must be returned");
    // 101 个 id 回 400。
    let many = (1..=101)
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let err = epg_now(
        State(efx.state.clone()),
        portal_auth(efx.user_id),
        axum::extract::Query(NowQuery { channel_ids: many }),
    )
    .await
    .expect_err("101 ids must err");
    assert_eq!(err.code, ErrorCode::ValidationFailed);
    // 100 个 id 通过（即使大多不存在）。
    let hundred = (1..=100)
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let now = epg_now(
        State(efx.state.clone()),
        auth,
        axum::extract::Query(NowQuery {
            channel_ids: hundred,
        }),
    )
    .await
    .unwrap()
    .0
    .data
    .unwrap();
    assert_eq!(now.len(), 3);
}
