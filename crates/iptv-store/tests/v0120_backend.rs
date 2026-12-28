//! v0.1.20 后端修复批回归（store 层）：H-6 全新库半装误判、
//! V12 逐列补齐、sync_diff 原生 upsert、批量 ID 上限+分块。
//! MySQL 半装形态在 SQLite 上等价模拟（删表/删列 + 记录前缀），
//! 真实 MySQL 未实测（见交付说明）。
// 作者: Passwd Word

use iptv_dto::*;
use iptv_m3u::NormalizedChannel;
use iptv_store::Store;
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
        std::env::temp_dir().join(format!("iptv-store-v0120-{}-{}.db", std::process::id(), n));
    let url = format!("sqlite://{}?mode=rwc", path.display());
    let store = Arc::new(Store::connect(&url).await.expect("connect sqlite"));
    store.migrate().await.expect("migrate");
    Fixture { store, path }
}

async fn exec(store: &Store, sql: &str) {
    sqlx::query(sql).execute(store.pool()).await.unwrap();
}

async fn versions(store: &Store) -> Vec<i64> {
    sqlx::query_scalar("SELECT version FROM schema_migrations ORDER BY version")
        .fetch_all(store.pool())
        .await
        .unwrap()
}

async fn table_exists(store: &Store, table: &str) -> bool {
    let n: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?")
            .bind(table)
            .fetch_one(store.pool())
            .await
            .unwrap();
    n > 0
}

async fn column_exists(store: &Store, table: &str, column: &str) -> bool {
    let cols: Vec<String> =
        sqlx::query_scalar(&format!("SELECT name FROM pragma_table_info('{table}')"))
            .fetch_all(store.pool())
            .await
            .unwrap();
    cols.iter().any(|c| c == column)
}

async fn make_user(store: &Store, username: &str) -> AppUser {
    store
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
                points_balance: Some(7),
            },
            Some("argon2id-test-hash"),
        )
        .await
        .unwrap()
}

/// H-6：全新库装到一半被杀的等价形态——记录只剩 {1}、app_user
/// 存在，但 V3/V6/V7/V8/V9/V10/V12 的表列缺失。旧逻辑误判老库
/// 补记 2–12 不执行；新逻辑按 schema 标记判别、逐版容忍补跑，
/// 缺失表列全部补齐且已有数据不丢。
#[tokio::test]
async fn migrate_repairs_half_installed_fresh_db() {
    let fx = setup().await;
    let s = &fx.store;
    let user = make_user(s, "half-user").await;
    // 模拟 MySQL V1 后被杀：记录前缀 {1} + 后续版本表列缺失。
    exec(s, "DELETE FROM schema_migrations WHERE version > 1").await;
    for table in [
        "sync_diff",
        "upload_task",
        "point_charge",
        "channel_i18n",
        "epg_program_i18n",
        "login_ticket",
        "playback_lease",
    ] {
        exec(s, &format!("DROP TABLE {table}")).await;
    }
    exec(s, "DROP INDEX uq_app_user_username").await;
    exec(s, "DROP INDEX uq_app_user_subscription_token").await;
    exec(s, "DROP INDEX uq_app_user_email_normalized").await;
    for column in [
        "theme",
        "points_balance",
        "username",
        "subscription_token",
        "email_normalized",
    ] {
        exec(s, &format!("ALTER TABLE app_user DROP COLUMN {column}")).await;
    }

    s.migrate().await.expect("half-installed db must repair");
    assert_eq!(versions(s).await, (1..=16).collect::<Vec<_>>());
    for table in [
        "sync_diff",
        "upload_task",
        "point_charge",
        "channel_i18n",
        "epg_program_i18n",
        "login_ticket",
        "playback_lease",
    ] {
        assert!(table_exists(s, table).await, "table {table} restored");
    }
    for column in [
        "theme",
        "points_balance",
        "username",
        "subscription_token",
        "email_normalized",
    ] {
        assert!(
            column_exists(s, "app_user", column).await,
            "column {column} restored"
        );
    }
    // 已有用户行保留，订阅 Token 由 V12 收尾重新生成。
    let account = s.get_user_account(user.id).await.unwrap().unwrap();
    assert!(!account.subscription_token.is_empty());
    // 再跑一次 migrate 幂等（标记齐全走正常路径）。
    s.migrate().await.expect("second migrate idempotent");
    assert_eq!(versions(s).await, (1..=16).collect::<Vec<_>>());
}

/// H-6/L2：老库 V12 半迁移（username 已加、subscription_token
/// 未加）逐列补齐，不再 strict 重跑卡 duplicate column。
#[tokio::test]
async fn migrate_repairs_partial_v12_columns() {
    let fx = setup().await;
    let s = &fx.store;
    let user = make_user(s, "v12-user").await;
    exec(s, "DELETE FROM schema_migrations WHERE version >= 12").await;
    exec(s, "DROP INDEX uq_app_user_subscription_token").await;
    exec(s, "ALTER TABLE app_user DROP COLUMN subscription_token").await;

    s.migrate().await.expect("partial v12 must repair");
    assert_eq!(versions(s).await, (1..=16).collect::<Vec<_>>());
    assert!(column_exists(s, "app_user", "subscription_token").await);
    let account = s.get_user_account(user.id).await.unwrap().unwrap();
    assert!(!account.subscription_token.is_empty());
    assert_eq!(account.user.username.as_deref(), Some("v12-user"));
}

/// sync_diff 原生 upsert：同源多次同步（同值/改值）只留一行、
/// diff 始终是最新一次，不撞主键、不陈旧。
#[tokio::test]
async fn sync_diff_native_upsert_overwrites() {
    let fx = setup().await;
    let s = &fx.store;
    let source = s
        .create_source(&CreateSourceRequest {
            name: "diff-source".to_string(),
            url: Some("https://example.com/list.m3u".to_string()),
            sync_interval_sec: None,
            http_headers: None,
            epg_url: None,
            on_missing: Some(OnMissing::Disable),
            auto_enable_new: Some(true),
            enabled: Some(true),
        })
        .await
        .unwrap();
    let item = |name: &str| NormalizedChannel {
        tvg_id: Some("diff.cn".to_string()),
        name: name.to_string(),
        logo: None,
        group: Some("测试".to_string()),
        url: "https://example.com/diff.m3u8".to_string(),
        catchup: None,
        catchup_source: None,
        vlc_opts: Vec::new(),
        kodi_props: Vec::new(),
    };
    s.upsert_channels(source.id, vec![item("Diff台")])
        .await
        .unwrap();
    let diff1 = s.get_sync_diff(source.id).await.unwrap();
    assert_eq!(diff1.added_total, 1);
    // 同值再同步：diff 变为无新增，原生 upsert 覆盖同一行。
    s.upsert_channels(source.id, vec![item("Diff台")])
        .await
        .unwrap();
    s.upsert_channels(source.id, vec![item("Diff台")])
        .await
        .unwrap();
    let diff2 = s.get_sync_diff(source.id).await.unwrap();
    assert_eq!(diff2.added_total, 0);
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sync_diff WHERE source_id = ?")
        .bind(source.id)
        .fetch_one(s.pool())
        .await
        .unwrap();
    assert_eq!(rows, 1);
}

/// 批量 ID 上限 + 分块：超限 store 层拒绝；上限内跨块（>500）
/// 正常执行，重复/不存在 ID 不报错。
#[tokio::test]
async fn batch_channel_ids_capped_and_chunked() {
    let fx = setup().await;
    let s = &fx.store;
    let mut ids = Vec::new();
    for i in 0..3 {
        let ch = s
            .create_channel(&CreateChannelRequest {
                tvg_id: Some(format!("batch{i}.cn")),
                name: format!("Batch{i}"),
                display_name: None,
                logo_url: None,
                group_title: Some("旧组".to_string()),
                language: None,
                country: None,
                play_url: format!("https://example.com/batch{i}.m3u8"),
                backup_url: None,
                protocol: None,
                sort_weight: None,
                visibility: None,
            })
            .await
            .unwrap();
        ids.push(ch.id);
    }
    // 跨块：1200 个 ID（真实 3 台重复 + 不存在 ID 填充）。
    let mut many: Vec<i64> = ids.clone();
    many.extend((0..1197).map(|i| 1_000_000 + i));
    let affected = s
        .batch_move_channels(&BatchMoveChannelsRequest {
            channel_ids: many,
            group_title: None,
            source_id: None,
            q: None,
            target_group: "新组".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(affected, 3);
    for id in &ids {
        assert_eq!(
            s.get_channel(*id)
                .await
                .unwrap()
                .unwrap()
                .group_title
                .as_deref(),
            Some("新组")
        );
    }
    // 超限拒绝（move 与 delete 同款）。
    let over: Vec<i64> = (0..=(MAX_BATCH_CHANNEL_IDS as i64)).collect();
    assert!(s
        .batch_move_channels(&BatchMoveChannelsRequest {
            channel_ids: over.clone(),
            group_title: None,
            source_id: None,
            q: None,
            target_group: "新组".to_string(),
        })
        .await
        .is_err());
    assert!(s
        .batch_delete_channels(&BatchDeleteChannelsRequest {
            channel_ids: over,
            group_title: None,
            source_id: None,
            q: None,
        })
        .await
        .is_err());
    // 上限内分块删除正常。
    let deleted = s
        .batch_delete_channels(&BatchDeleteChannelsRequest {
            channel_ids: ids.clone(),
            group_title: None,
            source_id: None,
            q: None,
        })
        .await
        .unwrap();
    assert_eq!(deleted, 3);
}
