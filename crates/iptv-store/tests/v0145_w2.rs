//! v0.1.45 W2 后端 B 回归：B44-M1..M3 与低项
//! （清空语义、分组大小写、batch 精确、email fold
//! 去重、admin 锁行收窄、distribute）。本地 SQLite；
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
        "iptv-store-v0145w2-{}-{}.db",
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
                password: Some("password-123".to_string()),
                display_name: username.to_string(),
                email: Some(format!("{username}@example.com")),
                phone: Some("13800000000".to_string()),
                plan_id: None,
                points_balance: Some(points),
                locale: None,
                remark: Some("note".to_string()),
                expires_at: None,
            },
            Some("argon2id-test-hash"),
        )
        .await
        .unwrap()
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
        .unwrap()
}

/// B44-L4：phone/remark 空串真清 NULL；username/
/// display_name/locale/theme 空串明确报错不假成功。
#[tokio::test]
async fn empty_string_clear_semantics() {
    let fx = setup().await;
    let store = &fx.store;
    let user = make_user(store, "alice", 10).await;
    let mut req = empty_update();
    req.phone = Some(String::new());
    req.remark = Some("  ".to_string());
    let updated = store.update_user(user.id, &req).await.unwrap().unwrap();
    assert!(updated.phone.is_none(), "phone 空串应真清 NULL");
    assert!(updated.remark.is_none(), "remark 空白应真清 NULL");

    for mutate in [
        |r: &mut UpdateUserRequest| r.username = Some(String::new()),
        |r: &mut UpdateUserRequest| r.display_name = Some(String::new()),
        |r: &mut UpdateUserRequest| r.locale = Some(" ".to_string()),
        |r: &mut UpdateUserRequest| r.theme = Some(String::new()),
    ] {
        let mut req = empty_update();
        mutate(&mut req);
        assert!(
            store.update_user(user.id, &req).await.is_err(),
            "NOT NULL/标识字段传空应报错"
        );
    }
    // 报错后原值不变。
    let after = store.get_user(user.id).await.unwrap().unwrap();
    assert_eq!(after.username.as_deref(), Some("alice"));
    assert_eq!(after.display_name, "alice");
}

/// B44-L4：clear_plan 真解绑结束在飞租约；
/// clear_expires_at 复活已过期用户递增凭据版本，
/// 未过期用户清到期不动版本。
#[tokio::test]
async fn clear_plan_ends_lease_and_clear_expires_revive_bumps_version() {
    let fx = setup().await;
    let store = &fx.store;
    let plan = store
        .create_plan(&CreatePlanRequest {
            name: "plan-a".to_string(),
            duration_days: 30,
            price_cents: 100,
            currency: None,
        })
        .await
        .unwrap();
    let user = make_user(store, "bob", 100).await;
    let mut req = empty_update();
    req.plan_id = Some(plan.id);
    store.update_user(user.id, &req).await.unwrap().unwrap();
    let ch = make_channel(store, "ch1", "G").await;
    let account = store.get_user_account(user.id).await.unwrap().unwrap();
    let lease = store
        .acquire_playback_lease(
            user.id,
            ch.id,
            "fp-bob",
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
    assert_eq!(
        store.active_sessions_for_user(user.id).await.unwrap().len(),
        1
    );

    let mut req = empty_update();
    req.clear_plan = true;
    let updated = store.update_user(user.id, &req).await.unwrap().unwrap();
    assert!(updated.plan_id.is_none());
    assert!(
        store
            .active_sessions_for_user(user.id)
            .await
            .unwrap()
            .is_empty(),
        "解绑后在飞租约应结束"
    );

    // 已过期 → 清到期复活，凭据版本递增。
    let version_before = store
        .get_user_account(user.id)
        .await
        .unwrap()
        .unwrap()
        .user
        .play_credential_version;
    let mut req = empty_update();
    req.expires_at = Some(Utc::now() - Duration::days(1));
    store.update_user(user.id, &req).await.unwrap().unwrap();
    let version_expired = store
        .get_user_account(user.id)
        .await
        .unwrap()
        .unwrap()
        .user
        .play_credential_version;
    assert!(version_expired > version_before, "设过期应递增版本");
    let mut req = empty_update();
    req.clear_expires_at = true;
    let updated = store.update_user(user.id, &req).await.unwrap().unwrap();
    assert!(updated.expires_at.is_none());
    let version_revived = store
        .get_user_account(user.id)
        .await
        .unwrap()
        .unwrap()
        .user
        .play_credential_version;
    assert!(
        version_revived > version_expired,
        "复活已过期用户应再递增版本，旧播放地址不复活"
    );
    // 未过期（已清）再清一次不动版本。
    let mut req = empty_update();
    req.clear_expires_at = true;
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

/// B44-M2：分组列表大小写变体不合并；batch 按组
/// 选择器字节精确不连带变体组。
#[tokio::test]
async fn group_case_variants_not_merged() {
    let fx = setup().await;
    let store = &fx.store;
    make_channel(store, "a", "News").await;
    make_channel(store, "b", "news").await;
    make_channel(store, "c", "News").await;
    let groups = store.list_public_channel_groups().await.unwrap();
    assert!(groups.contains(&"News".to_string()));
    assert!(groups.contains(&"news".to_string()));

    let moved = store
        .batch_move_channels(&BatchMoveChannelsRequest {
            channel_ids: Vec::new(),
            group_title: Some("News".to_string()),
            source_id: None,
            q: None,
            target_group: "Moved".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(moved, 2, "只搬 News 不连带 news");
    let groups = store.list_public_channel_groups().await.unwrap();
    assert!(groups.contains(&"news".to_string()));
    assert!(groups.contains(&"Moved".to_string()));
    assert!(!groups.contains(&"News".to_string()));
}

/// B44-L3：email ci fold 去重——é/e、Ä/ä 变体在
/// repair/finish 后只保留首行 email_normalized。
#[tokio::test]
async fn email_ci_fold_dedup_on_repair() {
    let fx = setup().await;
    let store = &fx.store;
    let u1 = make_user(store, "u1", 0).await;
    let u2 = make_user(store, "u2", 0).await;
    let u3 = make_user(store, "u3", 0).await;
    let u4 = make_user(store, "u4", 0).await;
    // 直接写存量变体邮箱并把唯一索引降为非唯一，
    // 触发 migrate repair -> finish 去重。
    for (id, email) in [
        (u1.id, "é@x.example"),
        (u2.id, "e@x.example"),
        (u3.id, "Ä@x.example"),
        (u4.id, "ä@x.example"),
    ] {
        sqlx::query("UPDATE app_user SET email = ?, email_normalized = ? WHERE id = ?")
            .bind(email)
            .bind(email)
            .bind(id)
            .execute(store.pool())
            .await
            .unwrap();
    }
    sqlx::query("DROP INDEX uq_app_user_email_normalized")
        .execute(store.pool())
        .await
        .unwrap();
    sqlx::query("CREATE INDEX uq_app_user_email_normalized ON app_user(email_normalized)")
        .execute(store.pool())
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let kept: Vec<Option<String>> =
        sqlx::query_scalar("SELECT email_normalized FROM app_user ORDER BY id")
            .fetch_all(store.pool())
            .await
            .unwrap();
    assert_eq!(kept.len(), 4);
    assert!(kept[0].is_some(), "首行保留");
    assert!(kept[1].is_none(), "é/e 变体后行清 NULL");
    assert!(kept[2].is_some(), "Ä 首行保留");
    assert!(kept[3].is_none(), "Ä/ä 变体后行清 NULL");
}

/// B44-L10/L5：admin 普通更新/删除与末位超管护栏；
/// update 返回事务内最新值。
#[tokio::test]
async fn admin_lock_narrowing_and_guard() {
    let fx = setup().await;
    let store = &fx.store;
    let root = store
        .create_admin("root", "hash", AdminRole::SuperAdmin, false)
        .await
        .unwrap();
    let op = store
        .create_admin("op", "hash", AdminRole::Operator, false)
        .await
        .unwrap();
    let updated = store
        .update_admin(op.id, None, Some(true))
        .await
        .unwrap()
        .unwrap();
    assert!(updated.totp_required);
    // 末位超管降级/删除仍被拦。
    assert!(store
        .update_admin(root.id, Some(AdminRole::Operator), None)
        .await
        .is_err());
    assert!(store.delete_admin(root.id).await.is_err());
    // 第二超管在位后可降级。
    let root2 = store
        .create_admin("root2", "hash", AdminRole::SuperAdmin, false)
        .await
        .unwrap();
    let demoted = store
        .update_admin(root.id, Some(AdminRole::Operator), None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(demoted.role, AdminRole::Operator);
    assert!(store.delete_admin(root2.id).await.is_err(), "又成末位超管");
    assert!(store.delete_admin(op.id).await.unwrap());
    assert!(store
        .update_admin(999_999, None, Some(true))
        .await
        .unwrap()
        .is_none());
}

/// B44-L2：distribute 全员到账计数准确。
#[tokio::test]
async fn distribute_points_counts() {
    let fx = setup().await;
    let store = &fx.store;
    let a = make_user(store, "da", 5).await;
    let b = make_user(store, "db", 7).await;
    let n = store.distribute_points(3).await.unwrap();
    assert_eq!(n, 2);
    assert_eq!(
        store.get_user(a.id).await.unwrap().unwrap().points_balance,
        8
    );
    assert_eq!(
        store.get_user(b.id).await.unwrap().unwrap().points_balance,
        10
    );
}

/// B44-L6：纯同名 update_group 在 pending 未完成时
/// 报错；附带排序的同名更新不误挡。
#[tokio::test]
async fn update_group_same_name_pending() {
    let fx = setup().await;
    let store = &fx.store;
    let g = store
        .create_group(&CreateGroupRequest {
            name: "New".to_string(),
            sort_weight: None,
            icon: None,
            is_default: None,
        })
        .await
        .unwrap();
    // 手工植入未完成 pending（认领新鲜，resume 跳过）。
    let now = Utc::now().timestamp();
    sqlx::query(
        "INSERT INTO system_setting (setting_key, setting_value, updated_at) VALUES (?, ?, ?)",
    )
    .bind(format!("__group_rename_pending__:{}", g.id))
    .bind(format!(
        r#"{{"old":"Old","new":"New","claim":"other-1","claimed_at":{now}}}"#
    ))
    .bind(now)
    .execute(store.pool())
    .await
    .unwrap();
    // 纯同名（改名重试）应报 pending 未完成。
    assert!(store
        .update_group(
            g.id,
            &UpdateGroupRequest {
                name: Some("New".to_string()),
                ..Default::default()
            },
        )
        .await
        .is_err());
    // 附带排序的同名更新不误挡（B37-L7）。
    let updated = store
        .update_group(
            g.id,
            &UpdateGroupRequest {
                name: Some("New".to_string()),
                sort_weight: Some(9),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated.sort_weight, 9);
    assert_eq!(updated.name, "New");
}
