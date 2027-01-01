//! v0.1.18 回归：H1 播放凭据版本、H3 已扣刷新活动时间、M2 封号吊销、
//! M11 认领陈旧判定用 `sync_claimed_at`。
// 作者: Passwd Word

use chrono::{Duration, Utc};
use iptv_core::{sign_user_play_url, verify_user_play_url};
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
        std::env::temp_dir().join(format!("iptv-store-v0118-{}-{}.db", std::process::id(), n));
    let url = format!("sqlite://{}?mode=rwc", path.display());
    let store = Arc::new(Store::connect(&url).await.expect("connect sqlite"));
    store.migrate().await.expect("migrate");
    // 列由 V14 迁移添加；若 V14 尚未合入，测试自备该列以便覆盖 H1
    // 的读写路径（与 V14 的 DDL 一致）。
    ensure_play_credential_column(&store).await;
    Fixture { store, path }
}

async fn ensure_play_credential_column(store: &Store) {
    let cols: Vec<String> = sqlx::query_scalar("SELECT name FROM pragma_table_info('app_user')")
        .fetch_all(store.pool())
        .await
        .unwrap();
    if !cols.iter().any(|c| c == "play_credential_version") {
        sqlx::query(
            "ALTER TABLE app_user ADD COLUMN play_credential_version BIGINT NOT NULL DEFAULT 1",
        )
        .execute(store.pool())
        .await
        .unwrap();
    }
}

async fn drop_play_credential_column(store: &Store) {
    sqlx::query("ALTER TABLE app_user DROP COLUMN play_credential_version")
        .execute(store.pool())
        .await
        .unwrap();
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

/// H1：列缺失（V14 未落地）时读版本为 1、递增为 no-op，改密不 500。
#[tokio::test]
async fn play_credential_version_missing_column_is_tolerant() {
    let fx = setup().await;
    let s = &fx.store;
    let user = make_user(s, "nocol-user", 10).await;
    drop_play_credential_column(s).await;
    assert_eq!(s.load_play_credential_version(user.id).await.unwrap(), 1);
    assert!(!s.bump_play_credential_version(user.id).await.unwrap());
    assert_eq!(
        s.get_user_account(user.id)
            .await
            .unwrap()
            .unwrap()
            .user
            .play_credential_version,
        1
    );
    // 改密路径（set_user_password_hash 内递增）缺列时仍成功。
    assert!(s
        .set_user_password_hash(user.id, "argon2id-new-hash")
        .await
        .unwrap());
}

/// H1：签发 → 递增凭据版本 → 旧地址被拒；新版本签发的地址可用。
/// 同时覆盖 store 层：改密（set_user_password_hash）自动递增版本。
#[tokio::test]
async fn play_credential_bump_invalidates_old_play_url() {
    let fx = setup().await;
    let s = &fx.store;
    let user = make_user(s, "cred-user", 10).await;
    let ch = make_channel(s, "cred-ch").await;
    let secret = b"test-secret";
    let exp = Utc::now().timestamp() + 3600;

    let account = s.get_user_account(user.id).await.unwrap().unwrap();
    assert_eq!(account.user.play_credential_version, 1);
    let url = sign_user_play_url(
        secret,
        "/p/12.m3u8",
        user.id,
        ch.id,
        account.user.subscription_token_version,
        account.user.play_credential_version,
        exp,
    );
    let sig = url.rsplit("sig=").next().unwrap().to_string();
    assert!(verify_user_play_url(
        secret,
        user.id,
        ch.id,
        account.user.subscription_token_version,
        1,
        exp,
        &sig,
        Utc::now().timestamp()
    ));

    // 改密 → 凭据版本 1 → 2。
    assert!(s
        .set_user_password_hash(user.id, "argon2id-new-hash")
        .await
        .unwrap());
    let account = s.get_user_account(user.id).await.unwrap().unwrap();
    assert_eq!(account.user.play_credential_version, 2);
    // 旧地址用新版本验签被拒。
    assert!(!verify_user_play_url(
        secret,
        user.id,
        ch.id,
        account.user.subscription_token_version,
        account.user.play_credential_version,
        exp,
        &sig,
        Utc::now().timestamp()
    ));
    // 新版本签发的地址可用。
    let url2 = sign_user_play_url(
        secret,
        "/p/12.m3u8",
        user.id,
        ch.id,
        account.user.subscription_token_version,
        account.user.play_credential_version,
        exp,
    );
    let sig2 = url2.rsplit("sig=").next().unwrap();
    assert!(verify_user_play_url(
        secret,
        user.id,
        ch.id,
        account.user.subscription_token_version,
        2,
        exp,
        sig2,
        Utc::now().timestamp()
    ));
}

/// H1/M3：setup_account 补设密码同样递增凭据版本。
#[tokio::test]
async fn setup_account_bumps_play_credential_version() {
    let fx = setup().await;
    let s = &fx.store;
    // 存量无账号用户：create_user 不带 username/password_hash。
    let user = s
        .create_user(
            &CreateUserRequest {
                username: None,
                password: None,
                display_name: "legacy".to_string(),
                email: Some("legacy@example.com".to_string()),
                phone: None,
                plan_id: None,
                locale: None,
                remark: None,
                expires_at: None,
                points_balance: Some(5),
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(s.load_play_credential_version(user.id).await.unwrap(), 1);
    let updated = s
        .setup_account(user.id, Some("legacy-user"), "argon2id-hash")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated.user.play_credential_version, 2);
}

/// H3：AlreadyCharged 路径刷新租约 last_activity_at（30 秒节流内
/// 只写一次；此处把活动时间先拨到 60 秒前，再次扣费应把它刷回现在）。
#[tokio::test]
async fn already_charged_refreshes_last_activity() {
    let fx = setup().await;
    let s = &fx.store;
    let user = make_user(s, "h3-user", 10).await;
    let ch = make_channel(s, "h3-ch").await;
    let now = Utc::now();
    let lease = s
        .acquire_playback_lease(
            user.id,
            ch.id,
            "fp-h3",
            1,
            None,
            "device-h3",
            None,
            None,
            now,
        )
        .await
        .unwrap();
    assert_eq!(
        s.charge_playback_instance(&lease.instance_uid, user.id, ch.id, 1, 1, now)
            .await
            .unwrap(),
        ChargeOutcome::Charged
    );
    // 模拟只刷变体清单 60 秒：活动时间拨旧，但仍在 120 秒窗口内。
    let stale = Utc::now() - Duration::seconds(60);
    sqlx::query("UPDATE playback_lease SET last_activity_at = ? WHERE instance_uid = ?")
        .bind(stale.timestamp())
        .bind(&lease.instance_uid)
        .execute(s.pool())
        .await
        .unwrap();
    assert_eq!(
        s.charge_playback_instance(&lease.instance_uid, user.id, ch.id, 1, 1, Utc::now())
            .await
            .unwrap(),
        ChargeOutcome::AlreadyCharged
    );
    let lease = s
        .get_playback_lease(&lease.instance_uid)
        .await
        .unwrap()
        .unwrap();
    assert!(
        lease.last_activity_at >= stale + Duration::seconds(30),
        "AlreadyCharged 应刷新 last_activity_at，实际 {:?}（拨旧值 {:?}）",
        lease.last_activity_at,
        stale
    );
    assert!(
        Utc::now()
            .signed_duration_since(lease.last_activity_at)
            .num_seconds()
            < 10,
        "刷新后活动时间应接近现在，实际 {:?}",
        lease.last_activity_at
    );
}

/// M11（订阅源）：认领后把 `sync_claimed_at` 拨到 16 分钟前，再由
/// 管理员编辑源（刷新 `updated_at`）——旧判定会把认领“续命”而拒绝
/// 新认领；新判定按 `sync_claimed_at` 应允许认领，`is_source_syncing`
/// 在陈旧状态下也应为 false。
#[tokio::test]
async fn claim_staleness_uses_sync_claimed_at() {
    let fx = setup().await;
    let s = &fx.store;
    let src = s
        .create_source(&CreateSourceRequest {
            name: "m11-src".to_string(),
            url: Some("https://x.example/list.m3u".to_string()),
            sync_interval_sec: None,
            http_headers: None,
            epg_url: None,
            on_missing: None,
            auto_enable_new: None,
            enabled: None,
        })
        .await
        .unwrap();
    let next = Utc::now() + Duration::seconds(3600);
    assert!(s.claim_source_sync_token(src.id, next).await.unwrap().0);
    assert!(s.is_source_syncing(src.id).await.unwrap());
    // 持有者崩溃 16 分钟：只拨 sync_claimed_at，updated_at 保持新鲜
    // 是不够的——再模拟一次管理员编辑（updated_at 刷到现在）。
    let stale = Utc::now() - Duration::seconds(16 * 60);
    sqlx::query("UPDATE playlist_source SET sync_claimed_at = ? WHERE id = ?")
        .bind(stale.timestamp())
        .bind(src.id)
        .execute(s.pool())
        .await
        .unwrap();
    s.update_source(
        src.id,
        &UpdateSourceRequest {
            name: Some("m11-src-renamed".to_string()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(!s.is_source_syncing(src.id).await.unwrap());
    assert!(s.claim_source_sync_token(src.id, next).await.unwrap().0);
}

/// M11（EPG）：同款——`update_epg_source_sync` 刷新 `last_sync_at`
/// 不得续命崩溃持有者的认领。
#[tokio::test]
async fn claim_epg_staleness_uses_sync_claimed_at() {
    let fx = setup().await;
    let s = &fx.store;
    let src = s
        .create_epg_source("m11-epg", "https://x.example/epg.xml")
        .await
        .unwrap();
    assert!(s.claim_epg_source_sync(src.id).await.unwrap().0);
    let stale = Utc::now() - Duration::seconds(16 * 60);
    sqlx::query("UPDATE epg_source SET sync_claimed_at = ? WHERE id = ?")
        .bind(stale.timestamp())
        .bind(src.id)
        .execute(s.pool())
        .await
        .unwrap();
    s.update_epg_source_sync(src.id, "syncing").await.unwrap();
    assert!(s.claim_epg_source_sync(src.id).await.unwrap().0);
}

/// M2（store 层）：update_user 把状态改为 Suspended 时吊销门户会话、
/// 结束播放租约、递增播放凭据版本。
#[tokio::test]
async fn update_user_suspend_revokes_sessions_and_leases() {
    let fx = setup().await;
    let s = &fx.store;
    let user = make_user(s, "m2-user", 10).await;
    let ch = make_channel(s, "m2-ch").await;
    let hash = [7u8; 32];
    s.create_portal_session(
        user.id,
        "device-m2",
        &hash,
        None,
        None,
        Utc::now() + Duration::days(7),
    )
    .await
    .unwrap();
    let lease = s
        .acquire_playback_lease(
            user.id,
            ch.id,
            "fp-m2",
            1,
            None,
            "device-m2",
            None,
            None,
            Utc::now(),
        )
        .await
        .unwrap();
    assert_eq!(s.list_portal_sessions(user.id).await.unwrap().len(), 1);

    let updated = s
        .update_user(
            user.id,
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
        .unwrap()
        .unwrap();
    assert_eq!(updated.status, UserStatus::Suspended);
    assert_eq!(updated.play_credential_version, 2);
    assert!(s.list_portal_sessions(user.id).await.unwrap().is_empty());
    let lease = s
        .get_playback_lease(&lease.instance_uid)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(lease.status, "active");
}
