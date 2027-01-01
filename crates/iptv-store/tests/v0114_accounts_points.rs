//! v0.1.14 专项回归：账号/订阅 Token、播放租约、积分并发扣费、
//! 120 秒一次播放边界、worker 清理基础与 SQLite 存量迁移。
// 作者: Passwd Word

use chrono::{Duration, Utc};
use iptv_dto::*;
use iptv_store::{ChargeOutcome, Store};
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
        std::env::temp_dir().join(format!("iptv-store-v0114-{}-{}.db", std::process::id(), n));
    let url = format!("sqlite://{}?mode=rwc", path.display());
    let store = Arc::new(Store::connect(&url).await.expect("connect sqlite"));
    store.migrate().await.expect("migrate");
    Fixture { store, path }
}

async fn make_user(store: &Store, username: &str, points: i64) -> AppUser {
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
                points_balance: Some(points),
            },
            Some("argon2id-test-hash"),
        )
        .await
        .unwrap()
}

async fn make_channel(store: &Store, name: &str) -> Channel {
    store
        .create_channel(&CreateChannelRequest {
            tvg_id: Some(format!("{name}.cn")),
            name: name.to_string(),
            display_name: None,
            logo_url: None,
            group_title: Some("测试".to_string()),
            language: None,
            country: None,
            play_url: format!("https://x.example/{name}.m3u8"),
            backup_url: None,
            protocol: None,
            sort_weight: None,
            visibility: None,
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn concurrent_adjust_points_and_lease_and_charge_only_once() {
    let fx = setup().await;
    let store = fx.store.clone();
    let user = make_user(&store, "concurrent-user", 1).await;
    let channel = make_channel(&store, "ConcurrentChan").await;
    let version = user.subscription_token_version;

    // 并发 adjust_points 同一用户各扣 1 点（余额 1）：恰好一个成功，
    // 其余返回 None（余额不足），不透支、不报错。
    let adjust_user = make_user(&store, "concurrent-adjust-user", 1).await;
    let mut handles = Vec::new();
    for _ in 0..16 {
        let s = store.clone();
        let uid = adjust_user.id;
        handles.push(tokio::spawn(async move { s.adjust_points(uid, -1).await }));
    }
    let mut adjusted = 0;
    for h in handles {
        if h.await.unwrap().unwrap().is_some() {
            adjusted += 1;
        }
    }
    assert_eq!(adjusted, 1);
    assert_eq!(
        store
            .get_user(adjust_user.id)
            .await
            .unwrap()
            .unwrap()
            .points_balance,
        0
    );

    // 并发清单同 user/channel/指纹：只建一个播放实例。
    let now = Utc::now();
    let mut handles = Vec::new();
    for _ in 0..16 {
        let s = store.clone();
        handles.push(tokio::spawn(async move {
            s.acquire_playback_lease(
                user.id,
                channel.id,
                "same-fingerprint",
                version,
                Some("auto"),
                "device",
                Some("203.0.113.1"),
                Some("Player/1.0"),
                now,
            )
            .await
        }));
    }
    let mut instances = Vec::new();
    let mut created = 0;
    for h in handles {
        let lease = h.await.unwrap().unwrap();
        if lease.created {
            created += 1;
        }
        instances.push(lease.instance_uid);
    }
    instances.sort();
    instances.dedup();
    assert_eq!(instances.len(), 1, "并发清单不得建两个实例");
    assert_eq!(created, 1);
    let instance_uid = instances[0].clone();

    // 并发首分片：恰好一次 Charged，其余 AlreadyCharged，余额只扣一次。
    let mut handles = Vec::new();
    for _ in 0..16 {
        let s = store.clone();
        let uid = instance_uid.clone();
        handles.push(tokio::spawn(async move {
            s.charge_playback_instance(&uid, user.id, channel.id, version, 1, Utc::now())
                .await
        }));
    }
    let mut charged = 0;
    let mut already = 0;
    for h in handles {
        match h.await.unwrap().unwrap() {
            ChargeOutcome::Charged => charged += 1,
            ChargeOutcome::AlreadyCharged => already += 1,
            other => panic!("unexpected charge outcome: {other:?}"),
        }
    }
    assert_eq!(charged, 1);
    assert_eq!(already, 15);
    assert_eq!(
        store
            .get_user(user.id)
            .await
            .unwrap()
            .unwrap()
            .points_balance,
        0
    );
    // 已扣费实例余额变 0 后仍可续播（AlreadyCharged 放行）。
    assert_eq!(
        store
            .charge_playback_instance(&instance_uid, user.id, channel.id, version, 1, Utc::now())
            .await
            .unwrap(),
        ChargeOutcome::AlreadyCharged
    );
}

#[tokio::test]
async fn playback_identity_idle_window_and_insufficient_points() {
    let fx = setup().await;
    let store = &fx.store;
    let user = make_user(store, "idle-user", 2).await;
    let ch1 = make_channel(store, "IdleChan1").await;
    let ch2 = make_channel(store, "IdleChan2").await;
    let version = user.subscription_token_version;
    let t0 = Utc::now();

    let first = store
        .acquire_playback_lease(
            user.id, ch1.id, "fp-a", version, None, "dev", None, None, t0,
        )
        .await
        .unwrap();
    assert_eq!(
        store
            .charge_playback_instance(&first.instance_uid, user.id, ch1.id, version, 1, t0)
            .await
            .unwrap(),
        ChargeOutcome::Charged
    );
    // 120 秒内同指纹续接；不同指纹、换频道都是新实例。
    let resumed = store
        .acquire_playback_lease(
            user.id,
            ch1.id,
            "fp-a",
            version,
            None,
            "dev",
            None,
            None,
            t0 + Duration::seconds(119),
        )
        .await
        .unwrap();
    assert_eq!(resumed.instance_uid, first.instance_uid);
    let other_fp = store
        .acquire_playback_lease(
            user.id, ch1.id, "fp-b", version, None, "dev", None, None, t0,
        )
        .await
        .unwrap();
    assert_ne!(other_fp.instance_uid, first.instance_uid);
    let other_channel = store
        .acquire_playback_lease(
            user.id, ch2.id, "fp-a", version, None, "dev", None, None, t0,
        )
        .await
        .unwrap();
    assert_ne!(other_channel.instance_uid, first.instance_uid);

    // 距最后活动超过 120 秒后再次播放：新实例并再次扣费。
    let after_idle = store
        .acquire_playback_lease(
            user.id,
            ch1.id,
            "fp-a",
            version,
            None,
            "dev",
            None,
            None,
            t0 + Duration::seconds(240),
        )
        .await
        .unwrap();
    assert!(after_idle.created);
    assert_ne!(after_idle.instance_uid, first.instance_uid);
    assert_eq!(
        store
            .charge_playback_instance(
                &after_idle.instance_uid,
                user.id,
                ch1.id,
                version,
                1,
                t0 + Duration::seconds(240),
            )
            .await
            .unwrap(),
        ChargeOutcome::Charged
    );
    assert_eq!(
        store
            .get_user(user.id)
            .await
            .unwrap()
            .unwrap()
            .points_balance,
        0
    );

    // 余额不足：不扣、不标记已扣；补分后同一未过期实例可扣。
    let poor = make_user(store, "poor-user", 0).await;
    let poor_version = poor.subscription_token_version;
    let poor_lease = store
        .acquire_playback_lease(
            poor.id,
            ch1.id,
            "fp-poor",
            poor_version,
            None,
            "dev",
            None,
            None,
            Utc::now(),
        )
        .await
        .unwrap();
    assert_eq!(
        store
            .charge_playback_instance(
                &poor_lease.instance_uid,
                poor.id,
                ch1.id,
                poor_version,
                1,
                Utc::now(),
            )
            .await
            .unwrap(),
        ChargeOutcome::InsufficientPoints
    );
    assert_eq!(
        store
            .get_user(poor.id)
            .await
            .unwrap()
            .unwrap()
            .points_balance,
        0
    );
    assert!(store
        .get_playback_lease(&poor_lease.instance_uid)
        .await
        .unwrap()
        .unwrap()
        .charged_at
        .is_none());
    assert_eq!(store.adjust_points(poor.id, 1).await.unwrap(), Some(1));
    assert_eq!(
        store
            .charge_playback_instance(
                &poor_lease.instance_uid,
                poor.id,
                ch1.id,
                poor_version,
                1,
                Utc::now(),
            )
            .await
            .unwrap(),
        ChargeOutcome::Charged
    );

    // version 不匹配（改订阅 Token 后旧地址）与过期实例都不扣费。
    // B37-L13：扣费事务复核用户当前 Token 版本，参数版本
    // 与当前不一致判 StaleInstance（旧版只比租约判 NotFound）。
    let stale = store
        .acquire_playback_lease(
            user.id, ch2.id, "fp-stale", version, None, "dev", None, None, t0,
        )
        .await
        .unwrap();
    assert_eq!(
        store
            .charge_playback_instance(&stale.instance_uid, user.id, ch2.id, version + 1, 1, t0)
            .await
            .unwrap(),
        ChargeOutcome::StaleInstance
    );
    assert_eq!(
        store
            .charge_playback_instance(
                &stale.instance_uid,
                user.id,
                ch2.id,
                version,
                1,
                t0 + Duration::seconds(121),
            )
            .await
            .unwrap(),
        ChargeOutcome::StaleInstance
    );
}

#[tokio::test]
async fn cleanup_expired_records_removes_old_rows() {
    let fx = setup().await;
    let store = &fx.store;
    let user = make_user(store, "cleanup-user", 1).await;
    let channel = make_channel(store, "CleanupChan").await;
    let now = Utc::now();
    let old = now.timestamp() - 40 * 24 * 3600;

    sqlx::query(
        "INSERT INTO point_charge (scope_key, user_id, amount, created_at) VALUES ('old-scope', ?, 1, ?)",
    )
    .bind(user.id)
    .bind(old)
    .execute(store.pool())
    .await
    .unwrap();

    let portal = store
        .create_portal_session(
            user.id,
            "old-device",
            &[21u8; 32],
            None,
            None,
            now - Duration::days(40),
        )
        .await
        .unwrap();
    assert!(portal.id > 0);

    let lease = store
        .acquire_playback_lease(
            user.id,
            channel.id,
            "cleanup-fp",
            user.subscription_token_version,
            None,
            "dev",
            None,
            None,
            now - Duration::days(40),
        )
        .await
        .unwrap();
    assert!(store
        .end_session(
            user.id,
            &lease.instance_uid,
            now - Duration::days(40),
            "ended"
        )
        .await
        .unwrap());

    let outcome = store.cleanup_expired_records(now, now).await.unwrap();
    assert_eq!(outcome.point_charges, 1);
    assert_eq!(outcome.portal_sessions, 1);
    assert_eq!(outcome.playback_leases, 1);
    assert_eq!(outcome.playback_sessions, 1);
}

#[tokio::test]
async fn sqlite_legacy_v11_migrates_sessions_and_subscription_token() {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = std::env::temp_dir().join(format!(
        "iptv-store-v0114-legacy-{}-{}.db",
        std::process::id(),
        n
    ));
    let url = format!("sqlite://{}?mode=rwc", path.display());
    let store = Store::connect(&url).await.expect("connect sqlite");
    // 先只跑 V1–V11，构造真实存量库形态，再插入旧 Token 绑定数据。
    for script in [
        include_str!("../../../migrations/sqlite/V1__init.sql"),
        include_str!("../../../migrations/sqlite/V2__seed.sql"),
        include_str!("../../../migrations/sqlite/V3__i18n_tables.sql"),
        include_str!("../../../migrations/sqlite/V4__drop_max_upload_mb.sql"),
        include_str!("../../../migrations/sqlite/V5__default_locale_zh_hans.sql"),
        include_str!("../../../migrations/sqlite/V6__settings_updated_at_and_user_theme.sql"),
        include_str!("../../../migrations/sqlite/V7__login_tickets.sql"),
        include_str!("../../../migrations/sqlite/V8__upload_tasks.sql"),
        include_str!("../../../migrations/sqlite/V9__sync_diff.sql"),
        include_str!("../../../migrations/sqlite/V10__points.sql"),
        include_str!("../../../migrations/sqlite/V11__points_settings.sql"),
    ] {
        sqlx::raw_sql(script).execute(store.pool()).await.unwrap();
    }
    let now = Utc::now().timestamp();
    sqlx::query(
        "INSERT INTO app_user (display_name, email, locale, theme, points_balance, created_at, updated_at) VALUES (?, ?, 'zh-Hans-CN', 'system', 7, ?, ?)",
    )
    .bind("Legacy User")
    .bind("Legacy@Example.com")
    .bind(now)
    .bind(now)
    .execute(store.pool())
    .await
    .unwrap();
    let user_id: i64 =
        sqlx::query_scalar("SELECT id FROM app_user WHERE email = 'Legacy@Example.com'")
            .fetch_one(store.pool())
            .await
            .unwrap();
    // 存量重复邮箱：迁移不得因唯一索引失败。
    sqlx::query(
        "INSERT INTO app_user (display_name, email, locale, theme, points_balance, created_at, updated_at) VALUES (?, ?, 'zh-Hans-CN', 'system', 0, ?, ?)",
    )
    .bind("Legacy Duplicate")
    .bind("legacy@example.COM")
    .bind(now)
    .bind(now)
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO user_token (user_id, token_prefix, token_hash, name, created_at, updated_at) VALUES (?, 'tk_old_', ?, 'old token', ?, ?)",
    )
    .bind(user_id)
    .bind(vec![42u8; 32])
    .bind(now)
    .bind(now)
    .execute(store.pool())
    .await
    .unwrap();
    let token_id: i64 = sqlx::query_scalar("SELECT id FROM user_token WHERE user_id = ?")
        .bind(user_id)
        .fetch_one(store.pool())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO channel (name, group_title, status, visibility, created_at, updated_at) VALUES ('LegacyChan', '央视', 'active', 'public', ?, ?)",
    )
    .bind(now)
    .bind(now)
    .execute(store.pool())
    .await
    .unwrap();
    let channel_id: i64 = sqlx::query_scalar("SELECT id FROM channel WHERE name = 'LegacyChan'")
        .fetch_one(store.pool())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO portal_session (session_hash, token_id, device_id, created_at, last_seen_at, expires_at) VALUES (?, ?, 'legacy-tv', ?, ?, ?)",
    )
    .bind(vec![43u8; 32])
    .bind(token_id)
    .bind(now)
    .bind(now)
    .bind(now + 7 * 24 * 3600)
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO playback_session (session_uid, token_id, channel_id, device_id, started_at, last_heartbeat_at, status) VALUES ('legacy-session', ?, ?, 'legacy-tv', ?, ?, 'ended')",
    )
    .bind(token_id)
    .bind(channel_id)
    .bind(now)
    .bind(now)
    .execute(store.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO playback_event (session_uid, token_id, channel_id, event_type, detail, created_at) VALUES ('legacy-session', ?, ?, 'start', '{}', ?)",
    )
    .bind(token_id)
    .bind(channel_id)
    .bind(now)
    .execute(store.pool())
    .await
    .unwrap();

    store.migrate().await.expect("V12 migrate legacy db");
    // 幂等：API 与 worker 先后启动都会重跑。
    store.migrate().await.expect("V12 migrate again");

    let account = store.get_user_account(user_id).await.unwrap().unwrap();
    assert!(account.user.username.is_none());
    assert!(!account.user.has_password);
    assert!(account.user.account_setup_required);
    assert_eq!(account.user.points_balance, 7);
    assert_eq!(account.subscription_token.len(), 32);
    assert_eq!(
        store
            .find_user_by_subscription_token(&account.subscription_token)
            .await
            .unwrap()
            .unwrap()
            .user
            .id,
        user_id
    );
    assert!(store
        .email_exists("LEGACY@example.com", None)
        .await
        .unwrap());
    // 重复邮箱的非首行 email_normalized 为 NULL；编辑无关字段不得撞唯一索引。
    let duplicate_id: i64 =
        sqlx::query_scalar("SELECT id FROM app_user WHERE display_name = 'Legacy Duplicate'")
            .fetch_one(store.pool())
            .await
            .unwrap();
    let updated_duplicate = store
        .update_user(
            duplicate_id,
            &UpdateUserRequest {
                username: None,
                display_name: Some("Legacy Duplicate Renamed".to_string()),
                email: None,
                phone: None,
                plan_id: None,
                status: None,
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
        .unwrap()
        .unwrap();
    // 存量重复用户余额为 0（见上文原始 SQL），增量 +9。
    assert_eq!(store.adjust_points(duplicate_id, 9).await.unwrap(), Some(9));
    assert_eq!(
        store
            .get_user(duplicate_id)
            .await
            .unwrap()
            .unwrap()
            .points_balance,
        9
    );
    assert_eq!(
        updated_duplicate.email.as_deref(),
        Some("legacy@example.COM")
    );

    let sessions = store.list_portal_sessions(user_id).await.unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].device_id, "legacy-tv");
    assert_eq!(
        store
            .get_playback_session("legacy-session")
            .await
            .unwrap()
            .unwrap()
            .user_id,
        user_id
    );
    assert_eq!(
        store
            .playback_history(user_id, &PageQuery::default())
            .await
            .unwrap()
            .total,
        1
    );

    // 已登录存量会话补设账号后，username 可查、密码哈希已存。
    let setup = store
        .setup_account(user_id, Some("Legacy-User"), "argon2id-legacy-hash")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(setup.user.username.as_deref(), Some("legacy-user"));
    assert!(setup.user.has_password);
    assert!(!setup.user.account_setup_required);
    assert_eq!(
        store
            .find_user_by_username("legacy-user")
            .await
            .unwrap()
            .unwrap()
            .password_hash
            .as_deref(),
        Some("argon2id-legacy-hash")
    );

    drop(store);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("db-wal"));
    let _ = std::fs::remove_file(path.with_extension("db-shm"));
}
