//! v0.1.46 W2 后端 B 回归：B45-M3/M4 与低项
//! （延期复活、换套餐结束租约、distribute audited
//! NULL 自愈、validation 前缀）。本地 SQLite；
//! PG/MySQL 靠 CI 契约。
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
        let _ = std::fs::remove_file(format!("{}-wal", self.path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", self.path.display()));
    }
}

async fn setup() -> Fixture {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = std::env::temp_dir().join(format!(
        "iptv-store-v0146w2-{}-{}.db",
        std::process::id(),
        n
    ));
    let _ = std::fs::remove_file(&path);
    let url = format!("sqlite://{}?mode=rwc", path.display());
    let store = Arc::new(Store::connect(&url).await.expect("connect sqlite"));
    store.migrate().await.expect("migrate");
    Fixture { store, path }
}

fn empty_update() -> UpdateUserRequest {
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

async fn make_channel(store: &Store, name: &str) -> Channel {
    store
        .create_channel(&CreateChannelRequest {
            tvg_id: None,
            name: name.to_string(),
            display_name: None,
            logo_url: None,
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
        .unwrap()
}

/// B45-M4：生产 distribute audited 版——NULL 余额
/// 自愈到账、总数核对、审计同事务落一行。
#[tokio::test]
async fn distribute_audited_heals_null_and_writes_audit() {
    let fx = setup().await;
    let store = &fx.store;
    let a = make_user(store, "da", 5).await;
    let b = make_user(store, "db", 0).await;
    // SQLite points_balance NOT NULL，NULL 自愈只
    // PG/MySQL 存量库可达（COALESCE 口径与 store
    // 版共用同一 inner，代码覆盖）；此处验计数
    // 核对 + 审计同事务。
    let n = store
        .distribute_points_with_audit(
            10,
            (
                "root".to_string(),
                Some("SuperAdmin".to_string()),
                Some("127.0.0.1".to_string()),
            ),
        )
        .await
        .unwrap();
    assert_eq!(n, 2, "全员到账计数准确");
    assert_eq!(
        store.get_user(a.id).await.unwrap().unwrap().points_balance,
        15
    );
    assert_eq!(
        store.get_user(b.id).await.unwrap().unwrap().points_balance,
        10,
        "零余额到账"
    );
    let audit: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'points.distribute' AND actor = 'root'",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(audit, 1);
}

/// B45-M3①：自然过期后延期到未来（非 clear）复活
/// 同样递增凭据版本；未过期延期不动版本。
#[tokio::test]
async fn extend_expires_revive_bumps_credential_version() {
    let fx = setup().await;
    let store = &fx.store;
    let user = make_user(store, "carol", 100).await;
    // 直接写已过期（模拟自然过期，无吊销递增）。
    sqlx::query("UPDATE app_user SET expires_at = ? WHERE id = ?")
        .bind((Utc::now() - Duration::days(1)).timestamp())
        .bind(user.id)
        .execute(store.pool())
        .await
        .unwrap();
    let version_before = store
        .get_user_account(user.id)
        .await
        .unwrap()
        .unwrap()
        .user
        .play_credential_version;
    let mut req = empty_update();
    req.expires_at = Some(Utc::now() + Duration::days(30));
    store.update_user(user.id, &req).await.unwrap().unwrap();
    let version_revived = store
        .get_user_account(user.id)
        .await
        .unwrap()
        .unwrap()
        .user
        .play_credential_version;
    assert!(
        version_revived > version_before,
        "延期复活应递增版本，旧播放地址不复活"
    );
    // 未过期再延期不动版本。
    let mut req = empty_update();
    req.expires_at = Some(Utc::now() + Duration::days(60));
    store.update_user(user.id, &req).await.unwrap().unwrap();
    let version_again = store
        .get_user_account(user.id)
        .await
        .unwrap()
        .unwrap()
        .user
        .play_credential_version;
    assert_eq!(version_again, version_revived);
}

/// B45-M3②：换套餐（降档/clear+值同传）结束在飞
/// 租约；同套餐重设不结束。
#[tokio::test]
async fn plan_change_ends_lease_same_plan_keeps() {
    let fx = setup().await;
    let store = &fx.store;
    let plan_a = store
        .create_plan(&CreatePlanRequest {
            name: "plan-a".to_string(),
            duration_days: 30,
            price_cents: 200,
            currency: None,
        })
        .await
        .unwrap();
    let plan_b = store
        .create_plan(&CreatePlanRequest {
            name: "plan-b".to_string(),
            duration_days: 30,
            price_cents: 100,
            currency: None,
        })
        .await
        .unwrap();
    let user = make_user(store, "dave", 100).await;
    let mut req = empty_update();
    req.plan_id = Some(plan_a.id);
    store.update_user(user.id, &req).await.unwrap().unwrap();
    let ch = make_channel(store, "ch1").await;
    let account = store.get_user_account(user.id).await.unwrap().unwrap();
    let lease = store
        .acquire_playback_lease(
            user.id,
            ch.id,
            "fp-dave",
            account.user.subscription_token_version,
            Some("auto"),
            "dev",
            Some("127.0.0.1"),
            Some("Player"),
            Utc::now(),
        )
        .await
        .unwrap();
    assert!(lease.created);
    // 同套餐重设不结束租约。
    let mut req = empty_update();
    req.plan_id = Some(plan_a.id);
    store.update_user(user.id, &req).await.unwrap().unwrap();
    assert_eq!(
        store.active_sessions_for_user(user.id).await.unwrap().len(),
        1,
        "同套餐重设不应结束租约"
    );
    // clear_plan 与 plan_id 同传（值优先）换档结束租约。
    let mut req = empty_update();
    req.clear_plan = true;
    req.plan_id = Some(plan_b.id);
    let updated = store.update_user(user.id, &req).await.unwrap().unwrap();
    assert_eq!(updated.plan_id, Some(plan_b.id));
    assert!(
        store
            .active_sessions_for_user(user.id)
            .await
            .unwrap()
            .is_empty(),
        "换套餐后在飞租约应结束"
    );
}

/// B45-L4：store 校验错误带 validation: 前缀，
/// API 层据此映射 422 而非 500。
#[tokio::test]
async fn validation_errors_carry_prefix() {
    let fx = setup().await;
    let store = &fx.store;
    let user = make_user(store, "erin", 0).await;
    let mut req = empty_update();
    req.display_name = Some(String::new());
    let err = store.update_user(user.id, &req).await.unwrap_err();
    assert!(err.to_string().starts_with("validation: "), "实际: {err}");
    let mut req = empty_update();
    req.plan_id = Some(999_999);
    let err = store.update_user(user.id, &req).await.unwrap_err();
    assert!(err.to_string().starts_with("validation: "), "实际: {err}");
}
