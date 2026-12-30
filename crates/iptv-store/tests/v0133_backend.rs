//! v0.1.33 后端审计修复回归（store 层，B32-L8）：
//! 分组改名 pending 续跑/毒丸、batch_move 精确计数、
//! 端点 patch 校验、expire heartbeat 复核、同名非唯一
//! 索引自愈、LIKE `!` 转义。PG/MySQL 契约靠 CI，本地
//! SQLite 等价模拟，未实测真实 PG/MySQL。
// 作者: Passwd Word

use iptv_dto::*;
use iptv_store::{EndpointPatch, Store};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    store: Arc<Store>,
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
    let path =
        std::env::temp_dir().join(format!("iptv-store-v0133-{}-{}.db", std::process::id(), n));
    let _ = std::fs::remove_file(&path);
    let url = format!("sqlite://{}?mode=rwc", path.display());
    let store = Arc::new(Store::connect(&url).await.expect("connect sqlite"));
    store.migrate().await.expect("migrate");
    Fixture { store, path }
}

async fn make_channel(store: &Store, name: &str, group: &str) -> Channel {
    store
        .create_channel(&CreateChannelRequest {
            tvg_id: None,
            name: name.to_string(),
            display_name: None,
            logo_url: None,
            group_title: Some(group.to_string()),
            language: None,
            country: None,
            play_url: format!("http://example.com/{name}.m3u8"),
            backup_url: None,
            protocol: None,
            sort_weight: None,
            visibility: None,
        })
        .await
        .expect("create channel")
}

async fn channel_group_of(store: &Store, id: i64) -> String {
    sqlx::query_scalar("SELECT group_title FROM channel WHERE id = ?")
        .bind(id)
        .fetch_one(store.pool())
        .await
        .unwrap()
}

/// B32-M6：pending 未续跑时 create_group 先续跑级联，
/// 新建 old 名组不被误搬（级联先于建组完成）。
#[tokio::test]
async fn create_group_resumes_pending_first() {
    let fx = setup().await;
    let store = &fx.store;
    let g = store
        .create_group(&CreateGroupRequest {
            name: "Old".into(),
            sort_weight: None,
            icon: None,
            is_default: None,
        })
        .await
        .unwrap();
    let ch = make_channel(store, "c1", "Old").await;
    // 模拟改名已落库但级联中断：组名改 New + pending 记录。
    sqlx::query("UPDATE channel_group SET name = 'New' WHERE id = ?")
        .bind(g.id)
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO system_setting (setting_key, setting_value, updated_at) VALUES (?, ?, 0)",
    )
    .bind(format!("__group_rename_pending__:{}", g.id))
    .bind(r#"{"old":"Old","new":"New"}"#)
    .execute(store.pool())
    .await
    .unwrap();
    // 建 old 名新组：应先续跑（c1 → New），再建组成功。
    store
        .create_group(&CreateGroupRequest {
            name: "Old".into(),
            sort_weight: None,
            icon: None,
            is_default: None,
        })
        .await
        .unwrap();
    assert_eq!(channel_group_of(store, ch.id).await, "New");
    let pending: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM system_setting WHERE substr(setting_key,1,25)='__group_rename_pending__:'",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(pending, 0);
}

/// B32-L1：毒丸 pending（同名）被清除且不中断其余续跑。
#[tokio::test]
async fn poison_pending_cleared_others_resume() {
    let fx = setup().await;
    let store = &fx.store;
    let ch = make_channel(store, "c2", "A").await;
    for (gid, val) in [
        (9001, r#"{"old":"X","new":"X"}"#),
        (9002, r#"{"old":"A","new":"B"}"#),
        (9003, "not json"),
    ] {
        sqlx::query(
            "INSERT INTO system_setting (setting_key, setting_value, updated_at) VALUES (?, ?, 0)",
        )
        .bind(format!("__group_rename_pending__:{gid}"))
        .bind(val)
        .execute(store.pool())
        .await
        .unwrap();
    }
    store.resume_pending_group_renames().await.unwrap();
    assert_eq!(channel_group_of(store, ch.id).await, "B");
    let pending: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM system_setting WHERE substr(setting_key,1,25)='__group_rename_pending__:'",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(pending, 0);
}

/// B32-L3：batch_move 计数精确（已在目标组的也计入
/// 锁定行数口径一致，不少计）。
#[tokio::test]
async fn batch_move_exact_count() {
    let fx = setup().await;
    let store = &fx.store;
    make_channel(store, "m1", "G1").await;
    make_channel(store, "m2", "G1").await;
    make_channel(store, "m3", "G2").await;
    let n = store
        .batch_move_channels(&BatchMoveChannelsRequest {
            channel_ids: vec![],
            group_title: Some("G1".into()),
            source_id: None,
            q: None,
            target_group: "G2".into(),
        })
        .await
        .unwrap();
    assert_eq!(n, 2);
}

/// A32-L8：backup == play 显式 validation 错误。
#[tokio::test]
async fn endpoint_patch_backup_equals_play_rejected() {
    let fx = setup().await;
    let store = &fx.store;
    let ch = make_channel(store, "e1", "G").await;
    let err = store
        .update_channel_with_endpoints(
            ch.id,
            &UpdateChannelRequest {
                tvg_id: None,
                name: None,
                display_name: None,
                logo_url: None,
                group_title: None,
                status: None,
                visibility: None,
                sort_weight: None,
                play_url: None,
                backup_url: None,
            },
            Some(EndpointPatch {
                play_url: Some("http://example.com/a.m3u8".into()),
                backup_url: Some(Some("http://example.com/a.m3u8".into())),
            }),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("validation:"), "{err}");
}

/// B35-L3（取代 B32-M4 口径）：租约活动过期时会话随
/// 租约同判过期——心跳不再续租约（A35-L9），只刷心跳
/// 的会话留 active 是分叉僵尸。分片 touch 与过期批的
/// 竞态由租约行锁+活动复核串行，不靠心跳复核。
#[tokio::test]
async fn expire_keeps_fresh_heartbeat_session() {
    let fx = setup().await;
    let store = &fx.store;
    let now = chrono::Utc::now().timestamp();
    sqlx::query(
        "INSERT INTO playback_lease (lease_key, user_id, channel_id, client_fingerprint, instance_uid, subscription_token_version, status, started_at, last_activity_at, charged_amount, created_at, updated_at) VALUES ('k1', 1, 1, 'fp', 'uid-fresh', 1, 'active', ?, ?, 0, ?, ?)",
    )
    .bind(now - 1000)
    .bind(now - 1000)
    .bind(now - 1000)
    .bind(now - 1000)
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO playback_session (session_uid, channel_id, device_id, started_at, last_heartbeat_at, status) VALUES ('uid-fresh', 1, 'tv', ?, ?, 'active')",
    )
    .bind(now - 1000)
    .bind(now)
    .execute(store.pool())
    .await
    .unwrap();
    store
        .expire_stale_sessions(chrono::Utc::now() - chrono::Duration::seconds(120))
        .await
        .unwrap();
    let status: String =
        sqlx::query_scalar("SELECT status FROM playback_session WHERE session_uid='uid-fresh'")
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert_eq!(status, "expired");
}

/// B32-M2：同名非唯一索引 migrate 自愈为唯一。
#[tokio::test]
async fn nonunique_index_repaired_on_migrate() {
    let fx = setup().await;
    let store = &fx.store;
    sqlx::query("DROP INDEX uq_app_user_email_normalized")
        .execute(store.pool())
        .await
        .unwrap();
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='uq_app_user_email_normalized'",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(n, 0, "index dropped");
    sqlx::query("CREATE INDEX uq_app_user_email_normalized ON app_user(email_normalized)")
        .execute(store.pool())
        .await
        .unwrap();
    store.migrate().await.expect("migrate repairs index");
    let rows = sqlx::query("PRAGMA index_list(app_user)")
        .fetch_all(store.pool())
        .await
        .unwrap();
    use sqlx::Row;
    let unique = rows.iter().any(|r| {
        r.try_get::<String, _>("name").ok().as_deref() == Some("uq_app_user_email_normalized")
            && r.try_get::<i64, _>("unique").unwrap_or(0) != 0
    });
    assert!(unique);
}

/// B32-L5：LIKE `!` 转义——搜 `100%` 只命中字面百分号。
#[tokio::test]
async fn like_escape_bang() {
    let fx = setup().await;
    let store = &fx.store;
    make_channel(store, "100%_news", "G").await;
    make_channel(store, "100x news", "G").await;
    let page = store
        .list_channels(
            &PageQuery {
                page: 1,
                page_size: 20,
                q: Some("100%".into()),
            },
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.items[0].name, "100%_news");
}
