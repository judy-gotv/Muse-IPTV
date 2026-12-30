//! v0.1.38 跨界收尾回归（工人5，store 侧）：台标真条件
//! 写回、resumable 租约口径、已扣费吊销复核、审计
//! 游标分页、删同步中源 marker。本地 SQLite；PG/MySQL
//! 靠 CI 契约（SQL 三方言同形，MySQL BINARY 分支本地
//! 无法覆盖）。
// 作者: Passwd Word

use chrono::{Duration, Utc};
use iptv_dto::*;
use iptv_store::{ChargeOutcome, NewAuditLog, Store, SOURCE_SYNC_IN_PROGRESS_MARKER};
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
    let path = std::env::temp_dir().join(format!(
        "iptv-store-v0138w5-{}-{}.db",
        std::process::id(),
        n
    ));
    let _ = std::fs::remove_file(&path);
    let url = format!("sqlite://{}?mode=rwc", path.display());
    let store = Arc::new(Store::connect(&url).await.expect("connect sqlite"));
    store.migrate().await.expect("migrate");
    Fixture { store, path }
}

async fn make_channel(store: &Store, name: &str, logo: Option<&str>) -> Channel {
    store
        .create_channel(&CreateChannelRequest {
            tvg_id: None,
            name: name.to_string(),
            display_name: None,
            logo_url: logo.map(|v| v.to_string()),
            group_title: Some("G".to_string()),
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

async fn make_user(store: &Store, username: &str, points: i64) -> AppUser {
    store
        .create_user(
            &CreateUserRequest {
                username: Some(username.to_string()),
                password: None,
                display_name: username.to_string(),
                email: None,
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

/// C37-M3：条件写回只盖仍为源直链者（含 trim 命中），
/// 管理员已改台标不被盖回。
#[tokio::test]
async fn logo_conditional_writeback() {
    let fx = setup().await;
    let store = &fx.store;
    let src = "http://cdn.example/logo.png";
    let a = make_channel(store, "a", Some(src)).await;
    let b = make_channel(store, "b", Some(&format!("  {src}  "))).await;
    let c = make_channel(store, "c", Some("http://admin.example/new.png")).await;
    let n = store
        .update_channel_logo_urls_if_current(
            &[a.id, b.id, c.id],
            src,
            "https://s3.example/logos/x.png",
        )
        .await
        .unwrap();
    assert_eq!(n, 2);
    for id in [a.id, b.id] {
        assert_eq!(
            store
                .get_channel(id)
                .await
                .unwrap()
                .unwrap()
                .logo_url
                .as_deref(),
            Some("https://s3.example/logos/x.png")
        );
    }
    assert_eq!(
        store
            .get_channel(c.id)
            .await
            .unwrap()
            .unwrap()
            .logo_url
            .as_deref(),
        Some("http://admin.example/new.png"),
        "管理员新台标不得被盖回"
    );
    // 空 ids / 已转存后再写回同源直链不命中。
    assert_eq!(
        store
            .update_channel_logo_urls_if_current(&[], src, "https://s3.example/y.png")
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .update_channel_logo_urls_if_current(&[a.id], src, "https://s3.example/y.png")
            .await
            .unwrap(),
        0
    );
}

/// A37-L7 + A37-L6：resumable 看租约活动不看会话心跳；
/// 已扣费复核拦封号/改 Token/拉取期间到期。
#[tokio::test]
async fn resumable_and_charged_validity() {
    let fx = setup().await;
    let store = &fx.store;
    let user = make_user(store, "w5-user", 5).await;
    let channel = make_channel(store, "w5-chan", None).await;
    let version = user.subscription_token_version;
    let now = Utc::now();
    let lease = store
        .acquire_playback_lease(
            user.id,
            channel.id,
            "fp-w5",
            version,
            Some("auto"),
            "device",
            None,
            None,
            now,
        )
        .await
        .unwrap();
    // 未扣费不可续播。
    assert!(!store
        .has_resumable_charged_lease(user.id, channel.id, now)
        .await
        .unwrap());
    let outcome = store
        .charge_playback_instance(&lease.instance_uid, user.id, channel.id, version, 1, now)
        .await
        .unwrap();
    assert_eq!(outcome, ChargeOutcome::Charged);
    assert!(store
        .has_resumable_charged_lease(user.id, channel.id, now)
        .await
        .unwrap());

    // 心跳新鲜但租约活动已过期（暂停页）：不可续播。
    sqlx::query("UPDATE playback_lease SET last_activity_at = ? WHERE instance_uid = ?")
        .bind(now.timestamp() - 300)
        .bind(&lease.instance_uid)
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query("UPDATE playback_session SET last_heartbeat_at = ? WHERE session_uid = ?")
        .bind(now.timestamp())
        .bind(&lease.instance_uid)
        .execute(store.pool())
        .await
        .unwrap();
    assert!(
        !store
            .has_resumable_charged_lease(user.id, channel.id, now)
            .await
            .unwrap(),
        "心跳不续租约，暂停页不得误判可续播"
    );

    // 租约新鲜但会话心跳滞后（分片在播）：可续播。
    sqlx::query("UPDATE playback_lease SET last_activity_at = ? WHERE instance_uid = ?")
        .bind(now.timestamp())
        .bind(&lease.instance_uid)
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query("UPDATE playback_session SET last_heartbeat_at = ? WHERE session_uid = ?")
        .bind(now.timestamp() - 300)
        .bind(&lease.instance_uid)
        .execute(store.pool())
        .await
        .unwrap();
    assert!(store
        .has_resumable_charged_lease(user.id, channel.id, now)
        .await
        .unwrap());

    let valid = |fresh: chrono::DateTime<Utc>, revoke: chrono::DateTime<Utc>| {
        let store = store.clone();
        let uid = lease.instance_uid.clone();
        async move {
            store
                .charged_instance_still_valid(&uid, user.id, channel.id, version, fresh, revoke)
                .await
                .unwrap()
        }
    };
    assert!(valid(now, now).await);
    // 封号后失效。
    sqlx::query("UPDATE app_user SET status = 'suspended' WHERE id = ?")
        .bind(user.id)
        .execute(store.pool())
        .await
        .unwrap();
    assert!(!valid(now, now).await, "封号后已扣费实例不得快速放行");
    sqlx::query("UPDATE app_user SET status = 'active' WHERE id = ?")
        .bind(user.id)
        .execute(store.pool())
        .await
        .unwrap();
    // 改 Token（版本递增）后失效。
    sqlx::query(
        "UPDATE app_user SET subscription_token_version = subscription_token_version + 1 WHERE id = ?",
    )
    .bind(user.id)
    .execute(store.pool())
    .await
    .unwrap();
    assert!(!valid(now, now).await, "改 Token 后旧版本实例不得快速放行");
    sqlx::query(
        "UPDATE app_user SET subscription_token_version = subscription_token_version - 1 WHERE id = ?",
    )
    .bind(user.id)
    .execute(store.pool())
    .await
    .unwrap();
    // 拉取期间到期：freshness 用请求时刻、revocation 用
    // 复核时刻，跨过到期点即失效；未跨过仍有效。
    sqlx::query("UPDATE app_user SET expires_at = ? WHERE id = ?")
        .bind(now.timestamp() + 10)
        .bind(user.id)
        .execute(store.pool())
        .await
        .unwrap();
    assert!(valid(now, now).await);
    assert!(
        !valid(now, now + Duration::seconds(20)).await,
        "拉取期间到期不得快速放行"
    );
}

/// A37-L12：审计游标分页不重复不漏（同秒多行靠 id 游标）。
#[tokio::test]
async fn audit_cursor_pagination() {
    let fx = setup().await;
    let store = &fx.store;
    for i in 0..250 {
        store
            .write_audit(&NewAuditLog {
                actor: "root".to_string(),
                actor_role: Some("SuperAdmin".to_string()),
                action: format!("w5.test.{i}"),
                object_type: "user".to_string(),
                object_id: i.to_string(),
                before_json: None,
                after_json: None,
                ip_address: None,
            })
            .await
            .unwrap();
    }
    let mut seen: Vec<i64> = Vec::new();
    let mut cursor = None;
    loop {
        let batch = store
            .list_audit_cursor(Some("root"), None, None, None, cursor, 100)
            .await
            .unwrap();
        if batch.is_empty() {
            break;
        }
        let last = batch.last().unwrap();
        cursor = Some((last.created_at.timestamp(), last.id));
        seen.extend(batch.iter().map(|l| l.id));
        if batch.len() < 100 {
            break;
        }
    }
    assert_eq!(seen.len(), 250);
    let mut dedup = seen.clone();
    dedup.sort_unstable();
    dedup.dedup();
    assert_eq!(dedup.len(), 250, "游标分页不得重复");
    // 过滤条件仍生效。
    let filtered = store
        .list_audit_cursor(None, Some("w5.test.7"), None, None, None, 100)
        .await
        .unwrap();
    assert_eq!(filtered.len(), 1);
}

/// B37-L17：删同步中源/EPG 源错误带 marker（API 映射 409）。
#[tokio::test]
async fn delete_syncing_source_marker() {
    let fx = setup().await;
    let store = &fx.store;
    let source = store
        .create_source(&CreateSourceRequest {
            name: "w5-source".to_string(),
            url: Some("https://example.com/list.m3u".to_string()),
            sync_interval_sec: None,
            http_headers: None,
            epg_url: None,
            on_missing: None,
            auto_enable_new: None,
            enabled: None,
        })
        .await
        .unwrap();
    sqlx::query(
        "UPDATE playlist_source SET last_status = 'syncing', sync_claimed_at = ? WHERE id = ?",
    )
    .bind(Utc::now().timestamp())
    .bind(source.id)
    .execute(store.pool())
    .await
    .unwrap();
    let err = store.delete_source(source.id).await.unwrap_err();
    assert!(
        err.chain()
            .any(|c| c.to_string().starts_with(SOURCE_SYNC_IN_PROGRESS_MARKER)),
        "删同步中源须带 marker: {err:#}"
    );

    let epg = store
        .create_epg_source("w5-epg", "https://example.com/epg.xml")
        .await
        .unwrap();
    sqlx::query("UPDATE epg_source SET last_status = 'syncing', sync_claimed_at = ? WHERE id = ?")
        .bind(Utc::now().timestamp())
        .bind(epg.id)
        .execute(store.pool())
        .await
        .unwrap();
    let err = store.delete_epg_source(epg.id).await.unwrap_err();
    assert!(
        err.chain()
            .any(|c| c.to_string().starts_with(SOURCE_SYNC_IN_PROGRESS_MARKER)),
        "删同步中 EPG 源须带 marker: {err:#}"
    );
}
