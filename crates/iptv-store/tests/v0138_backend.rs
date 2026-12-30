//! v0.1.38 后端审计修复回归（store B 组，工人2）：
//! pending 锚行/退避/毒丸 CAS、batch_move 交集、积分列
//! 自愈、verify 整表/索引形状、扣费复核、删源认领等。
//! PG/MySQL 契约靠 CI，本地 SQLite 等价模拟。
// 作者: Passwd Word

use chrono::Utc;
use iptv_dto::*;
use iptv_store::{ChargeOutcome, EpgProgramInput, Store};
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
        std::env::temp_dir().join(format!("iptv-store-v0138-{}-{}.db", std::process::id(), n));
    let _ = std::fs::remove_file(&path);
    let url = format!("sqlite://{}?mode=rwc", path.display());
    let store = Arc::new(Store::connect(&url).await.expect("connect sqlite"));
    store.migrate().await.expect("migrate");
    Fixture { store, path }
}

async fn exec(store: &Store, sql: &str) {
    sqlx::query(sql).execute(store.pool()).await.unwrap();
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

async fn make_group(store: &Store, name: &str) -> ChannelGroup {
    store
        .create_group(&CreateGroupRequest {
            name: name.into(),
            sort_weight: None,
            icon: None,
            is_default: None,
        })
        .await
        .unwrap()
}

async fn insert_pending(store: &Store, group_id: i64, value: String) {
    sqlx::query(
        "INSERT INTO system_setting (setting_key, setting_value, updated_at) VALUES (?, ?, 0)",
    )
    .bind(format!("__group_rename_pending__:{group_id}"))
    .bind(value)
    .execute(store.pool())
    .await
    .unwrap();
}

async fn make_user(
    store: &Store,
    username: Option<&str>,
    email: Option<&str>,
    points: i64,
) -> AppUser {
    store
        .create_user(
            &CreateUserRequest {
                username: username.map(|v| v.to_string()),
                password: None,
                display_name: username.unwrap_or("legacy").to_string(),
                email: email.map(|v| v.to_string()),
                phone: None,
                plan_id: None,
                points_balance: Some(points),
                locale: None,
                remark: None,
                expires_at: None,
            },
            Some("argon2id-test-hash"),
        )
        .await
        .unwrap()
}

/// B37-M4：batch_move 显式 id + 过滤器交集复核。
#[tokio::test]
async fn batch_move_rechecks_selector() {
    let fx = setup().await;
    let store = &fx.store;
    let a = make_channel(store, "a", "G1").await;
    let b = make_channel(store, "b", "G2").await;
    let n = store
        .batch_move_channels(&BatchMoveChannelsRequest {
            channel_ids: vec![a.id, b.id, a.id],
            group_title: Some("G1".into()),
            source_id: None,
            q: None,
            target_group: "Target".into(),
        })
        .await
        .unwrap();
    assert_eq!(n, 1);
    assert_eq!(
        store
            .get_channel(a.id)
            .await
            .unwrap()
            .unwrap()
            .group_title
            .as_deref(),
        Some("Target")
    );
    assert_eq!(
        store
            .get_channel(b.id)
            .await
            .unwrap()
            .unwrap()
            .group_title
            .as_deref(),
        Some("G2")
    );
}

/// B37-L7/L8：ensure 现名组不被 pending 误挡；同名更新
/// 可行；create 被 pending 阻塞不误报成功。
#[tokio::test]
async fn pending_fail_closed_not_too_wide() {
    let fx = setup().await;
    let store = &fx.store;
    let g = make_group(store, "New").await;
    make_channel(store, "c1", "Old").await;
    let now = Utc::now().timestamp();
    insert_pending(
        store,
        g.id,
        format!(r#"{{"old":"Old","new":"New","claim":"other-1","claimed_at":{now}}}"#),
    )
    .await;
    // ensure 现名（new）返回现组。
    let ensured = store.ensure_group("New").await.unwrap();
    assert_eq!(ensured.id, g.id);
    // ensure old 名被拦。
    assert!(store.ensure_group("Old").await.is_err());
    // 同名更新排序不被拦。
    let updated = store
        .update_group(
            g.id,
            &UpdateGroupRequest {
                name: Some("New".into()),
                sort_weight: Some(7),
                icon: None,
                is_default: None,
            },
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated.sort_weight, 7);
    // create old 名被阻塞报错，不因同名组存在误报成功：
    // 先建一个 old 名组在 pending 之外不可能（unique），
    // 用 new 名验证：create New 撞 pending 且同名组已
    // 存在、属性相同，旧版会回查认成功。
    let err = store
        .create_group(&CreateGroupRequest {
            name: "New".into(),
            sort_weight: Some(7),
            icon: None,
            is_default: None,
        })
        .await
        .expect_err("pending block must not be reported as success");
    assert!(err.to_string().contains("group-rename-pending"), "{err}");
}

/// B37-M3/L5：退避期内不重跑级联；毒丸行 CAS 清除。
#[tokio::test]
async fn pending_backoff_and_poison_cleanup() {
    let fx = setup().await;
    let store = &fx.store;
    let g = make_group(store, "New").await;
    let ch = make_channel(store, "c1", "Old").await;
    let now = Utc::now().timestamp();
    insert_pending(
        store,
        g.id,
        format!(
            r#"{{"old":"Old","new":"New","fail_count":2,"next_retry_at":{}}}"#,
            now + 600
        ),
    )
    .await;
    // 毒丸：键后缀非数字 + 畸形值。
    exec(
        store,
        "INSERT INTO system_setting (setting_key, setting_value, updated_at) VALUES ('__group_rename_pending__:abc', 'not-json', 0)",
    )
    .await;
    exec(
        store,
        "INSERT INTO system_setting (setting_key, setting_value, updated_at) VALUES ('__group_rename_pending__:999999', 'not-json', 0)",
    )
    .await;
    // 无关组操作触发 resume：毒丸被清，退避 pending 不跑级联。
    make_group(store, "Other").await;
    assert_eq!(
        store
            .get_channel(ch.id)
            .await
            .unwrap()
            .unwrap()
            .group_title
            .as_deref(),
        Some("Old"),
        "backoff pending must not rerun cascade"
    );
    let keys: Vec<String> = sqlx::query_scalar(
        "SELECT setting_key FROM system_setting WHERE substr(setting_key,1,25)='__group_rename_pending__:' ORDER BY setting_key",
    )
    .fetch_all(store.pool())
    .await
    .unwrap();
    assert_eq!(keys, vec![format!("__group_rename_pending__:{}", g.id)]);
    // 相关操作仍 fail-closed。
    assert!(store
        .create_group(&CreateGroupRequest {
            name: "Old".into(),
            sort_weight: None,
            icon: None,
            is_default: None,
        })
        .await
        .is_err());
}

/// B37-M5：记录 ≤14 且积分列整列缺失时 migrate 自愈。
#[tokio::test]
async fn migrate_repairs_missing_points_columns() {
    let fx = setup().await;
    let store = &fx.store;
    exec(store, "DELETE FROM schema_migrations WHERE version > 14").await;
    exec(store, "ALTER TABLE app_user DROP COLUMN points_balance").await;
    exec(store, "ALTER TABLE point_charge DROP COLUMN amount").await;
    store.migrate().await.expect("points columns self-heal");
    for (table, column) in [("app_user", "points_balance"), ("point_charge", "amount")] {
        let cols: Vec<String> =
            sqlx::query_scalar(&format!("SELECT name FROM pragma_table_info('{table}')"))
                .fetch_all(store.pool())
                .await
                .unwrap();
        assert!(
            cols.iter().any(|c| c == column),
            "{table}.{column} restored"
        );
    }
}

/// B37-L2：整表缺失 verify 报错点名。
#[tokio::test]
async fn migrate_verify_names_missing_table() {
    let fx = setup().await;
    let store = &fx.store;
    exec(store, "DROP TABLE channel_endpoint").await;
    let err = store.migrate().await.expect_err("missing table must fail");
    assert!(err.to_string().contains("channel_endpoint"), "{err}");
}

/// B37-L3：默认唯一缺谓词时 repair 重建为部分索引。
#[tokio::test]
async fn migrate_repairs_default_unique_shape() {
    let fx = setup().await;
    let store = &fx.store;
    // 清掉种子分组后建缺谓词的错形唯一索引。
    exec(store, "DELETE FROM channel_group").await;
    exec(store, "DROP INDEX uq_channel_group_default").await;
    exec(
        store,
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_channel_group_default ON channel_group(is_default)",
    )
    .await;
    store.migrate().await.expect("shape repair");
    // 部分索引下可再建非默认组。
    make_group(store, "Second").await;
    make_group(store, "Third").await;
}

/// B37-L4：email 索引错形时先去重再重建唯一。
#[tokio::test]
async fn migrate_repairs_email_index_after_dedup() {
    let fx = setup().await;
    let store = &fx.store;
    make_user(store, Some("u1"), Some("dup@example.com"), 0).await;
    make_user(store, Some("u2"), Some("other@example.com"), 0).await;
    exec(store, "DROP INDEX uq_app_user_email_normalized").await;
    exec(
        store,
        "CREATE INDEX IF NOT EXISTS uq_app_user_email_normalized ON app_user(email_normalized)",
    )
    .await;
    // 制造重复 normalized（非唯一索引下可写）。
    exec(
        store,
        "UPDATE app_user SET email = 'dup@example.com', email_normalized = 'dup@example.com'",
    )
    .await;
    store.migrate().await.expect("email index repair");
    let n: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM app_user WHERE email_normalized = 'dup@example.com'",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(n, 1, "dedup keeps earliest");
}

/// B37-L13：封号后扣费判 Stale；Token 版本 NULL 递增不洞。
#[tokio::test]
async fn charge_rechecks_user_and_token_version_null() {
    let fx = setup().await;
    let store = &fx.store;
    let user = make_user(store, Some("charge-user"), None, 10).await;
    let ch = make_channel(store, "pc", "G").await;
    let version = user.subscription_token_version;
    let lease = store
        .acquire_playback_lease(
            user.id,
            ch.id,
            "fp",
            version,
            None,
            "dev",
            None,
            None,
            Utc::now(),
        )
        .await
        .unwrap();
    exec(
        store,
        &format!(
            "UPDATE app_user SET status = 'suspended' WHERE id = {}",
            user.id
        ),
    )
    .await;
    assert_eq!(
        store
            .charge_playback_instance(&lease.instance_uid, user.id, ch.id, version, 1, Utc::now())
            .await
            .unwrap(),
        ChargeOutcome::StaleInstance
    );
    // 改 Token 版本递增（NULL 洞的 COALESCE 修法在
    // 老库可空列上生效；新库列 NOT NULL 无法置 NULL 模拟）。
    let account = store
        .set_subscription_token(user.id, "new-token-value-123456")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(account.user.subscription_token_version, version + 1);
}

/// B37-L18：setup 空用户名不写密码；末位超管护栏；
/// upload 计数不回退。
#[tokio::test]
async fn setup_admin_upload_guards() {
    let fx = setup().await;
    let store = &fx.store;
    let user = make_user(store, None, Some("legacy@example.com"), 0).await;
    exec(
        store,
        &format!(
            "UPDATE app_user SET password_hash = NULL WHERE id = {}",
            user.id
        ),
    )
    .await;
    assert!(store
        .setup_account(user.id, Some("  "), "hash")
        .await
        .is_err());
    let account = store.get_user_account(user.id).await.unwrap().unwrap();
    assert!(
        account.password_hash.is_none(),
        "password must not be written"
    );

    let admin = store
        .create_admin("root", "hash", AdminRole::SuperAdmin, false)
        .await
        .unwrap();
    assert!(store.delete_admin(admin.id).await.is_err());
    assert!(store
        .update_admin(admin.id, Some(AdminRole::Operator), None)
        .await
        .is_err());
    assert_eq!(
        store.get_admin_by_id(admin.id).await.unwrap().unwrap().role,
        AdminRole::SuperAdmin
    );

    let now = Utc::now();
    store
        .create_upload_task(
            &UploadTaskProgress {
                task_id: "t1".into(),
                status: UploadTaskStatus::Queued,
                filename: "a.m3u".into(),
                source_id: None,
                total_lines: 0,
                channels_parsed: 0,
                channels_imported: 0,
                error_count: 0,
                error: None,
            },
            now,
        )
        .await
        .unwrap();
    store
        .update_upload_task_progress("t1", 2000, 900, 3, now)
        .await
        .unwrap();
    store
        .update_upload_task_progress("t1", 100, 50, 1, now)
        .await
        .unwrap();
    let p = store.get_upload_task("t1", now).await.unwrap().unwrap();
    assert_eq!(
        (p.total_lines, p.channels_parsed, p.error_count),
        (2000, 900, 3)
    );
}

/// B37-L17：同步认领中删源被拒（订阅源 + EPG 源）。
#[tokio::test]
async fn delete_source_refused_while_syncing() {
    let fx = setup().await;
    let store = &fx.store;
    let src = store
        .create_source(&CreateSourceRequest {
            name: "s".into(),
            url: Some("https://example.com/list.m3u".into()),
            sync_interval_sec: None,
            http_headers: None,
            epg_url: None,
            on_missing: None,
            auto_enable_new: None,
            enabled: None,
        })
        .await
        .unwrap();
    let (claimed, _token) = store
        .claim_source_sync_token(src.id, Utc::now())
        .await
        .unwrap();
    assert!(claimed);
    assert!(store.delete_source(src.id).await.is_err());
    assert!(store.get_source(src.id).await.unwrap().is_some());

    let epg = store
        .create_epg_source("e", "https://example.com/epg.xml")
        .await
        .unwrap();
    let (claimed, _token) = store.claim_epg_source_sync(epg.id).await.unwrap();
    assert!(claimed);
    assert!(store.delete_epg_source(epg.id).await.is_err());
    assert!(store.get_epg_source(epg.id).await.unwrap().is_some());
}

/// B37-L16：设置缓存装载不被 LIMIT 1000 截断。
#[tokio::test]
async fn settings_cache_loads_beyond_1000_keys() {
    let fx = setup().await;
    let store = &fx.store;
    let items: Vec<(String, serde_json::Value)> = (0..1005)
        .map(|i| (format!("zz_key_{i:04}"), serde_json::json!(i)))
        .collect();
    store.set_settings_batch(&items).await.unwrap();
    let v = store.get_setting("zz_key_1004").await.unwrap();
    assert_eq!(v, Some(serde_json::json!(1004)));
    // 批量同键后者胜。
    store
        .set_settings_batch(&[
            ("dup_key".into(), serde_json::json!(1)),
            ("dup_key".into(), serde_json::json!(2)),
        ])
        .await
        .unwrap();
    assert_eq!(
        store.get_setting("dup_key").await.unwrap(),
        Some(serde_json::json!(2))
    );
}

/// B37-L10/L15：missing removed 不重复计；EPG 乱序 upsert。
#[tokio::test]
async fn missing_count_and_epg_order() {
    let fx = setup().await;
    let store = &fx.store;
    let src = store
        .create_source(&CreateSourceRequest {
            name: "s".into(),
            url: Some("https://example.com/list.m3u".into()),
            sync_interval_sec: None,
            http_headers: None,
            epg_url: None,
            on_missing: None,
            auto_enable_new: Some(true),
            enabled: None,
        })
        .await
        .unwrap();
    let item = iptv_m3u::NormalizedChannel {
        tvg_id: Some("a.cn".into()),
        name: "A".into(),
        logo: None,
        group: Some("G".into()),
        url: "https://example.com/a.m3u8".into(),
        catchup: None,
        catchup_source: None,
        vlc_opts: Vec::new(),
        kodi_props: Vec::new(),
    };
    let out = store.upsert_channels(src.id, vec![item]).await.unwrap();
    assert_eq!(out.added, 1);
    let ch_id = out.added_channels[0].id;
    let out = store.upsert_channels(src.id, vec![]).await.unwrap();
    assert_eq!(out.removed, 1);
    let out = store.upsert_channels(src.id, vec![]).await.unwrap();
    assert_eq!(out.removed, 0, "already disabled must not recount");

    let now = Utc::now();
    let mk = |start: i64, title: &str| EpgProgramInput {
        channel_id: ch_id,
        tvg_id: Some("a.cn".into()),
        title: title.into(),
        description: None,
        category: None,
        start_at: now + chrono::Duration::seconds(start),
        stop_at: now + chrono::Duration::seconds(start + 60),
    };
    let n = store
        .upsert_epg_programs(vec![mk(120, "c"), mk(0, "a"), mk(60, "b"), mk(0, "a2")])
        .await
        .unwrap();
    assert_eq!(n, 3);
    let cur = store
        .current_program(ch_id, now + chrono::Duration::seconds(30))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cur.title, "a2");
}

/// B37-L18：LIKE ASCII 大小写不敏感口径统一。
#[tokio::test]
async fn like_ascii_case_insensitive() {
    let fx = setup().await;
    let store = &fx.store;
    make_channel(store, "CCTV1", "News").await;
    let page = store
        .list_channels(
            &PageQuery {
                page: 1,
                page_size: 20,
                q: Some("cctv".into()),
            },
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(page.total, 1);
}
