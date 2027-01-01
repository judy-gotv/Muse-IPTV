//! v0.1.19 后端修复批回归（store 层）：H-B 迁移残缺记录、
//! M-G 积分限幅、M-E 原生 upsert 同值、M-A 凭据版本/租约复核、
//! M-B 未知 status。
// 作者: Passwd Word

use chrono::{Duration, Utc};
use iptv_dto::*;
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
        std::env::temp_dir().join(format!("iptv-store-v0119-{}-{}.db", std::process::id(), n));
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

fn blank_update() -> UpdateUserRequest {
    UpdateUserRequest {
        username: None,
        display_name: None,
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
    }
}

/// H-B：schema_migrations 残缺（引导期被杀）+ app_user 已存在时
/// 补记缺失 ≤12 版本，不严格重跑 V1..；空记录同理。
#[tokio::test]
async fn migrate_repairs_partial_and_empty_version_records() {
    let fx = setup().await;
    let s = &fx.store;
    let user = make_user(s, "hb-user", 7).await;
    // 残缺：只剩 1、2、13（模拟记到一半被杀）。
    sqlx::query("DELETE FROM schema_migrations WHERE version NOT IN (1, 2, 13)")
        .execute(s.pool())
        .await
        .unwrap();
    s.migrate().await.expect("partial records must bootstrap");
    let versions: Vec<i64> =
        sqlx::query_scalar("SELECT version FROM schema_migrations ORDER BY version")
            .fetch_all(s.pool())
            .await
            .unwrap();
    assert_eq!(versions, (1..=16).collect::<Vec<_>>());
    // 数据未被重跑脚本破坏。
    assert_eq!(
        s.get_user(user.id).await.unwrap().unwrap().points_balance,
        7
    );
    // 空记录（建表后、记版本前被杀）。
    sqlx::query("DELETE FROM schema_migrations")
        .execute(s.pool())
        .await
        .unwrap();
    s.migrate().await.expect("empty records must bootstrap");
    let versions: Vec<i64> =
        sqlx::query_scalar("SELECT version FROM schema_migrations ORDER BY version")
            .fetch_all(s.pool())
            .await
            .unwrap();
    assert_eq!(versions, (1..=16).collect::<Vec<_>>());
    assert!(s.get_user(user.id).await.unwrap().is_some());
}

/// M-G：超限 delta/distribute 在 store 层被拒，余额保持整数不损坏；
/// 边界值可用。
#[tokio::test]
async fn points_delta_and_distribute_are_capped() {
    let fx = setup().await;
    let s = &fx.store;
    let user = make_user(s, "points-user", 500).await;
    assert!(s.adjust_points(user.id, i64::MAX).await.is_err());
    assert!(s.adjust_points(user.id, -i64::MAX).await.is_err());
    assert!(s
        .adjust_points(user.id, MAX_POINTS_DELTA + 1)
        .await
        .is_err());
    assert!(s.distribute_points(i64::MAX).await.is_err());
    assert!(s.distribute_points(0).await.is_err());
    assert!(s.distribute_points(-5).await.is_err());
    // 余额未被转 REAL 损坏，仍可按 i64 读出原值。
    assert_eq!(
        s.get_user(user.id).await.unwrap().unwrap().points_balance,
        500
    );
    let typeof_balance: String =
        sqlx::query_scalar("SELECT typeof(points_balance) FROM app_user WHERE id = ?")
            .bind(user.id)
            .fetch_one(s.pool())
            .await
            .unwrap();
    assert_eq!(typeof_balance, "integer");
    // 边界值通过。
    assert_eq!(
        s.adjust_points(user.id, MAX_POINTS_DELTA).await.unwrap(),
        Some(500 + MAX_POINTS_DELTA)
    );
    assert_eq!(s.distribute_points(1).await.unwrap(), 1);
}

/// M-E：同值 upsert 不撞唯一键（MySQL rows_affected 同值误判的
/// SQLite 等价回归：原生 upsert 两次同值 + 一次改值都成功）。
#[tokio::test]
async fn upsert_same_value_twice_succeeds() {
    let fx = setup().await;
    let s = &fx.store;
    let epg = s
        .create_epg_source("epg", "https://example.com/epg.xml")
        .await
        .unwrap();
    let ch = s
        .create_channel(&CreateChannelRequest {
            tvg_id: Some("cctv1.cn".to_string()),
            name: "CCTV1".to_string(),
            display_name: None,
            logo_url: None,
            group_title: None,
            language: None,
            country: None,
            play_url: "https://x.example/cctv1.m3u8".to_string(),
            backup_url: None,
            protocol: None,
            sort_weight: None,
            visibility: None,
        })
        .await
        .unwrap();
    let m1 = s
        .upsert_epg_channel_map(epg.id, "cctv1.cn", ch.id)
        .await
        .unwrap();
    let m2 = s
        .upsert_epg_channel_map(epg.id, "cctv1.cn", ch.id)
        .await
        .unwrap();
    assert_eq!(m1.id, m2.id);
    assert_eq!(m2.channel_id, Some(ch.id));
    s.upsert_i18n_override("zh-Hans-CN", "admin.title", "标题")
        .await
        .unwrap();
    s.upsert_i18n_override("zh-Hans-CN", "admin.title", "标题")
        .await
        .unwrap();
    s.upsert_i18n_override("zh-Hans-CN", "admin.title", "新标题")
        .await
        .unwrap();
    assert_eq!(
        s.get_i18n_override("zh-Hans-CN", "admin.title")
            .await
            .unwrap()
            .unwrap()
            .value,
        "新标题"
    );
}

/// M-A：list_users 回填真实凭据版本；expires_at 改已过期走吊销
/// （bump + 会话吊销 + 租约结束）；acquire checked 版本不符拒绝。
#[tokio::test]
async fn credential_version_list_expiry_revoke_and_lease_check() {
    let fx = setup().await;
    let s = &fx.store;
    let user = make_user(s, "cred-user", 10).await;
    let ch = s
        .create_channel(&CreateChannelRequest {
            tvg_id: Some("cred.cn".to_string()),
            name: "Cred".to_string(),
            display_name: None,
            logo_url: None,
            group_title: None,
            language: None,
            country: None,
            play_url: "https://x.example/cred.m3u8".to_string(),
            backup_url: None,
            protocol: None,
            sort_weight: None,
            visibility: None,
        })
        .await
        .unwrap();
    let now = Utc::now();
    let account = s.get_user_account(user.id).await.unwrap().unwrap();
    let lease = s
        .acquire_playback_lease_checked(
            user.id,
            ch.id,
            "fp-1",
            account.user.subscription_token_version,
            Some(account.user.play_credential_version),
            None,
            "dev",
            None,
            None,
            now,
        )
        .await
        .unwrap()
        .expect("matching version acquires");
    // 期望版本不符（验签后 bump 已落入）→ 拒绝建/续租约。
    let rejected = s
        .acquire_playback_lease_checked(
            user.id,
            ch.id,
            "fp-1",
            account.user.subscription_token_version,
            Some(account.user.play_credential_version + 99),
            None,
            "dev",
            None,
            None,
            now,
        )
        .await
        .unwrap();
    assert!(rejected.is_none());
    // 门户会话一条，供吊销断言。
    let hash = [7u8; 32];
    s.create_portal_session(user.id, "dev", &hash, None, None, now + Duration::days(7))
        .await
        .unwrap();
    assert_eq!(s.list_portal_sessions(user.id).await.unwrap().len(), 1);
    // expires_at 改为已过期（status 仍 Active）→ 吊销分支。
    let mut req = blank_update();
    req.expires_at = Some(now - Duration::hours(1));
    let updated = s.update_user(user.id, &req).await.unwrap().unwrap();
    assert_eq!(updated.status, UserStatus::Active);
    assert_eq!(
        updated.play_credential_version,
        account.user.play_credential_version + 1
    );
    assert_eq!(s.list_portal_sessions(user.id).await.unwrap().len(), 0);
    let ended = s
        .get_playback_lease(&lease.instance_uid)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(ended.status, "active");
    // list_users 回填真实版本（不再恒 1）。
    let page = s.list_users(&PageQuery::default(), None).await.unwrap();
    let listed = page.items.iter().find(|u| u.id == user.id).unwrap();
    assert_eq!(
        listed.play_credential_version,
        account.user.play_credential_version + 1
    );
}

/// M-A：改密 and_revoke 同事务 bump+吊销+结束租约；logout_all 同理。
#[tokio::test]
async fn password_change_and_logout_all_revoke_atomically() {
    let fx = setup().await;
    let s = &fx.store;
    let user = make_user(s, "atomic-user", 10).await;
    let now = Utc::now();
    for i in 0..2u8 {
        s.create_portal_session(
            user.id,
            "dev",
            &[i + 1; 32],
            None,
            None,
            now + Duration::days(7),
        )
        .await
        .unwrap();
    }
    let v0 = s.load_play_credential_version(user.id).await.unwrap();
    assert!(s
        .set_user_password_hash_and_revoke(user.id, "argon2id-new", None)
        .await
        .unwrap());
    assert_eq!(
        s.load_play_credential_version(user.id).await.unwrap(),
        v0 + 1
    );
    assert_eq!(s.list_portal_sessions(user.id).await.unwrap().len(), 0);
    // logout_all：再建会话后一次吊销 + bump。
    s.create_portal_session(
        user.id,
        "dev",
        &[9u8; 32],
        None,
        None,
        now + Duration::days(7),
    )
    .await
    .unwrap();
    assert_eq!(s.logout_all_user(user.id).await.unwrap(), 1);
    assert_eq!(
        s.load_play_credential_version(user.id).await.unwrap(),
        v0 + 2
    );
    assert_eq!(s.list_portal_sessions(user.id).await.unwrap().len(), 0);
}

/// M-B：未知 status 按 Suspended 读出，不默认 Active。
#[tokio::test]
async fn unknown_status_reads_as_suspended() {
    let fx = setup().await;
    let s = &fx.store;
    let user = make_user(s, "dirty-user", 0).await;
    sqlx::query("UPDATE app_user SET status = 'weird' WHERE id = ?")
        .bind(user.id)
        .execute(s.pool())
        .await
        .unwrap();
    assert_eq!(
        s.get_user(user.id).await.unwrap().unwrap().status,
        UserStatus::Suspended
    );
}
