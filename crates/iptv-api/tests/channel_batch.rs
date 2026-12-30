//! v0.1.10（问题 5）：频道批量管理回归——批量划组（按 ids / 按分组过滤）、
//! 批量删除（只删选中/筛选内）、源分组统计、从订阅导入分组、行内编辑改
//! 播放地址。直接调 handler（不走 HTTP），DB 用临时文件 SQLite 库。
// 作者: Passwd Word

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::Json;
use iptv_api::handlers::admin;
use iptv_api::{AdminAuth, AppState, Config};
use iptv_dto::*;
use iptv_m3u::NormalizedChannel;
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

fn super_admin() -> AdminAuth {
    AdminAuth {
        admin_id: 1,
        username: "root".to_string(),
        role: AdminRole::SuperAdmin,
        peer: None,
    }
}

/// 造一个源 + 3 组 6 台：体育 3 台、新闻 2 台、综艺 1 台。
/// 返回（源 id，频道 id 列表）与 id→group_title 映射。
async fn seed_source(state: &Arc<AppState>) -> (i64, Vec<(i64, String)>) {
    let src = state
        .store
        .create_source(&CreateSourceRequest {
            name: "test-src".to_string(),
            url: None,
            sync_interval_sec: None,
            http_headers: None,
            epg_url: None,
            on_missing: None,
            auto_enable_new: None,
            enabled: None,
        })
        .await
        .unwrap();
    let items = [
        ("sp1", "体育一台", "体育"),
        ("sp2", "体育二台", "体育"),
        ("sp3", "体育三台", "体育"),
        ("nw1", "新闻一台", "新闻"),
        ("nw2", "新闻二台", "新闻"),
        ("vy1", "综艺一台", "综艺"),
    ];
    let norm: Vec<NormalizedChannel> = items
        .iter()
        .map(|(tvg, name, g)| NormalizedChannel {
            tvg_id: Some(tvg.to_string()),
            name: name.to_string(),
            logo: None,
            group: Some(g.to_string()),
            url: format!("http://127.0.0.1/live/{tvg}.m3u8"),
            catchup: None,
            catchup_source: None,
            vlc_opts: Vec::new(),
            kodi_props: Vec::new(),
        })
        .collect();
    state.store.upsert_channels(src.id, norm).await.unwrap();
    let page = state
        .store
        .list_channels(
            &PageQuery {
                page: 1,
                page_size: 100,
                q: None,
            },
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(page.items.len(), 6);
    let ids = page
        .items
        .iter()
        .map(|c| (c.id, c.group_title.clone().unwrap_or_default()))
        .collect();
    (src.id, ids)
}

async fn group_of(state: &Arc<AppState>, id: i64) -> String {
    state
        .store
        .get_channel(id)
        .await
        .unwrap()
        .unwrap()
        .group_title
        .unwrap_or_default()
}

#[tokio::test]
async fn batch_move_by_ids_and_by_group_filter() {
    let fx = setup().await;
    let state = fx.state.clone();
    let (_src, ids) = seed_source(&state).await;
    let sports: Vec<i64> = ids
        .iter()
        .filter(|(_, g)| g == "体育")
        .map(|(id, _)| *id)
        .collect();
    let news: Vec<i64> = ids
        .iter()
        .filter(|(_, g)| g == "新闻")
        .map(|(id, _)| *id)
        .collect();

    // 指定某台：勾选 1 台体育台划到“电影”。
    let r = admin::batch_move_channels(
        State(state.clone()),
        super_admin(),
        HeaderMap::new(),
        Json(BatchMoveChannelsRequest {
            channel_ids: vec![sports[0]],
            group_title: None,
            source_id: None,
            q: None,
            target_group: "电影".to_string(),
        }),
    )
    .await
    .unwrap();
    assert_eq!(r.0.data.as_ref().unwrap().affected, 1);
    assert_eq!(group_of(&state, sports[0]).await, "电影");
    assert_eq!(group_of(&state, sports[1]).await, "体育");

    // 指定某个分组：按 group_title=新闻 划全部（2 台）到“资讯”。
    let r = admin::batch_move_channels(
        State(state.clone()),
        super_admin(),
        HeaderMap::new(),
        Json(BatchMoveChannelsRequest {
            channel_ids: vec![],
            group_title: Some("新闻".to_string()),
            source_id: None,
            q: None,
            target_group: "资讯".to_string(),
        }),
    )
    .await
    .unwrap();
    assert_eq!(r.0.data.as_ref().unwrap().affected, 2);
    for id in &news {
        assert_eq!(group_of(&state, *id).await, "资讯");
    }

    // 空选择器 422（防误动全表）。
    let err = admin::batch_move_channels(
        State(state.clone()),
        super_admin(),
        HeaderMap::new(),
        Json(BatchMoveChannelsRequest {
            channel_ids: vec![],
            group_title: None,
            source_id: None,
            q: None,
            target_group: "电影".to_string(),
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::ValidationFailed);
}

#[tokio::test]
async fn batch_delete_only_selected_or_filtered() {
    let fx = setup().await;
    let state = fx.state.clone();
    let (_src, ids) = seed_source(&state).await;
    let variety = ids
        .iter()
        .find(|(_, g)| g == "综艺")
        .map(|(id, _)| *id)
        .unwrap();

    // 只删勾选的 1 台综艺。
    let r = admin::batch_delete_channels(
        State(state.clone()),
        super_admin(),
        HeaderMap::new(),
        Json(BatchDeleteChannelsRequest {
            channel_ids: vec![variety],
            group_title: None,
            source_id: None,
            q: None,
        }),
    )
    .await
    .unwrap();
    assert_eq!(r.0.data.as_ref().unwrap().affected, 1);
    assert!(state.store.get_channel(variety).await.unwrap().is_none());

    // 按分组过滤删：体育组 3 台全删，剩下新闻 2 台。
    let r = admin::batch_delete_channels(
        State(state.clone()),
        super_admin(),
        HeaderMap::new(),
        Json(BatchDeleteChannelsRequest {
            channel_ids: vec![],
            group_title: Some("体育".to_string()),
            source_id: None,
            q: None,
        }),
    )
    .await
    .unwrap();
    assert_eq!(r.0.data.as_ref().unwrap().affected, 3);
    let page = state
        .store
        .list_channels(
            &PageQuery {
                page: 1,
                page_size: 100,
                q: None,
            },
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(page.items.len(), 2);
    assert!(page
        .items
        .iter()
        .all(|c| c.group_title.as_deref() == Some("新闻")));
}

#[tokio::test]
async fn source_groups_and_import_groups() {
    let fx = setup().await;
    let state = fx.state.clone();
    let (src, ids) = seed_source(&state).await;

    // 源内分组统计：体育 3、新闻 2、综艺 1。
    let groups = admin::list_source_groups(
        State(state.clone()),
        super_admin(),
        Query(admin::SourceGroupsQuery { source_id: src }),
    )
    .await
    .unwrap();
    let groups = groups.0.data.unwrap();
    assert_eq!(groups.len(), 3);
    let count = |name: &str| {
        groups
            .iter()
            .find(|g| g.group_title == name)
            .map(|g| g.count)
    };
    assert_eq!(count("体育"), Some(3));
    assert_eq!(count("新闻"), Some(2));
    assert_eq!(count("综艺"), Some(1));

    // 导入：体育→运动（改名）、综艺→同名；分组表新增“运动”“综艺”，共划 4 台。
    let r = admin::import_source_groups(
        State(state.clone()),
        super_admin(),
        HeaderMap::new(),
        Json(ImportGroupsRequest {
            source_id: src,
            groups: vec![
                ImportGroupItem {
                    source_group: "体育".to_string(),
                    target_group: "运动".to_string(),
                },
                ImportGroupItem {
                    source_group: "综艺".to_string(),
                    target_group: String::new(),
                },
            ],
        }),
    )
    .await
    .unwrap();
    let data = r.0.data.unwrap();
    assert_eq!(data.moved, 4);
    assert!(data.created_groups.contains(&"运动".to_string()));
    assert!(data.created_groups.contains(&"综艺".to_string()));
    let sports: Vec<i64> = ids
        .iter()
        .filter(|(_, g)| g == "体育")
        .map(|(id, _)| *id)
        .collect();
    for id in &sports {
        assert_eq!(group_of(&state, *id).await, "运动");
    }
    let all_groups = state.store.list_groups().await.unwrap();
    assert!(all_groups.iter().any(|g| g.name == "运动"));
    assert!(all_groups.iter().any(|g| g.name == "综艺"));

    // 再导入同一批：分组已存在不再新建，已划走的台不再匹配，moved 为 0。
    let r = admin::import_source_groups(
        State(state.clone()),
        super_admin(),
        HeaderMap::new(),
        Json(ImportGroupsRequest {
            source_id: src,
            groups: vec![ImportGroupItem {
                source_group: "体育".to_string(),
                target_group: "运动".to_string(),
            }],
        }),
    )
    .await
    .unwrap();
    let data = r.0.data.unwrap();
    assert_eq!(data.moved, 0);
    assert!(data.created_groups.is_empty());
}

#[tokio::test]
async fn row_edit_updates_play_urls() {
    let fx = setup().await;
    let state = fx.state.clone();
    let (_src, ids) = seed_source(&state).await;
    let cid = ids[0].0;

    // 行内编辑预填：主地址是入库的上游直链。
    let eps = admin::list_channel_endpoints(State(state.clone()), super_admin(), Path(cid))
        .await
        .unwrap();
    let eps = eps.0.data.unwrap();
    assert_eq!(eps.len(), 1);
    assert!(eps[0].is_primary);
    assert_eq!(eps[0].url, "http://127.0.0.1/live/sp1.m3u8");

    // 改主地址 + 加备用地址。
    let upd = |play_url: Option<String>, backup_url: Option<String>| {
        admin::update_channel(
            State(state.clone()),
            super_admin(),
            HeaderMap::new(),
            Path(cid),
            Json(UpdateChannelRequest {
                tvg_id: None,
                name: None,
                display_name: None,
                logo_url: None,
                group_title: None,
                status: None,
                visibility: None,
                sort_weight: None,
                play_url,
                backup_url,
            }),
        )
    };
    let _ = upd(
        Some("http://127.0.0.1/live/sp1-new.m3u8".to_string()),
        Some("http://127.0.0.1/live/sp1-bak.m3u8".to_string()),
    )
    .await
    .unwrap();
    let eps = admin::list_channel_endpoints(State(state.clone()), super_admin(), Path(cid))
        .await
        .unwrap()
        .0
        .data
        .unwrap();
    assert_eq!(eps.len(), 2);
    let primary = eps.iter().find(|e| e.is_primary).unwrap();
    assert_eq!(primary.url, "http://127.0.0.1/live/sp1-new.m3u8");
    let backup = eps.iter().find(|e| !e.is_primary).unwrap();
    assert_eq!(backup.url, "http://127.0.0.1/live/sp1-bak.m3u8");

    // 备用地址空串 = 清掉备用地址。
    let _ = upd(None, Some(String::new())).await.unwrap();
    let eps = admin::list_channel_endpoints(State(state.clone()), super_admin(), Path(cid))
        .await
        .unwrap()
        .0
        .data
        .unwrap();
    assert_eq!(eps.len(), 1);
    assert_eq!(eps[0].url, "http://127.0.0.1/live/sp1-new.m3u8");

    // 主地址空串 = 422。
    let err = upd(Some(String::new()), None).await.unwrap_err();
    assert_eq!(err.code, ErrorCode::ValidationFailed);

    // 改分组：划到“电影”，再清空分组。
    let _ = admin::update_channel(
        State(state.clone()),
        super_admin(),
        HeaderMap::new(),
        Path(cid),
        Json(UpdateChannelRequest {
            tvg_id: None,
            name: None,
            display_name: None,
            logo_url: None,
            group_title: Some("电影".to_string()),
            status: None,
            visibility: None,
            sort_weight: None,
            play_url: None,
            backup_url: None,
        }),
    )
    .await
    .unwrap();
    assert_eq!(group_of(&state, cid).await, "电影");
    let _ = admin::update_channel(
        State(state.clone()),
        super_admin(),
        HeaderMap::new(),
        Path(cid),
        Json(UpdateChannelRequest {
            tvg_id: None,
            name: None,
            display_name: None,
            logo_url: None,
            group_title: Some(String::new()),
            status: None,
            visibility: None,
            sort_weight: None,
            play_url: None,
            backup_url: None,
        }),
    )
    .await
    .unwrap();
    assert_eq!(group_of(&state, cid).await, "");
}
