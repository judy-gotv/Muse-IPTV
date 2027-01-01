//! v0.1.43 W2 后端B 回归：末位超管、pending 重定向、
//! 积分 NULL、未来认领、空白用户名补设等。本地 SQLite；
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
        "iptv-store-v0143w2-{}-{}.db",
        std::process::id(),
        n
    ));
    let _ = std::fs::remove_file(&path);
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

/// B42-M1：末位超管不可降/删；两超管降一个后另一个受护栏。
#[tokio::test]
async fn last_super_admin_guard() {
    let fx = setup().await;
    let s = &fx.store;
    let a = s
        .create_admin("root-a", "hash", AdminRole::SuperAdmin, false)
        .await
        .unwrap();
    assert!(s
        .update_admin(a.id, Some(AdminRole::Operator), None)
        .await
        .is_err());
    assert!(s.delete_admin(a.id).await.is_err());
    let b = s
        .create_admin("root-b", "hash", AdminRole::SuperAdmin, false)
        .await
        .unwrap();
    assert!(s
        .update_admin(a.id, Some(AdminRole::Operator), None)
        .await
        .unwrap()
        .is_some());
    assert!(s.delete_admin(b.id).await.is_err());
    assert_eq!(s.count_super_admins().await.unwrap(), 1);
}

/// B42-M4/M6：改名后按 old 名建频道落 new 名；同名
/// 更新不回滚组名。
#[tokio::test]
async fn pending_rename_redirect_and_no_revert() {
    let fx = setup().await;
    let s = &fx.store;
    let group = s
        .create_group(&CreateGroupRequest {
            name: "旧组".to_string(),
            sort_weight: None,
            icon: None,
            is_default: None,
        })
        .await
        .unwrap();
    let ch = make_channel(s, "ch1", "旧组").await;
    // 手工写 pending（模拟级联在飞）：组名已改、pending 未清。
    sqlx::query("UPDATE channel_group SET name = '新组' WHERE id = ?")
        .bind(group.id)
        .execute(s.pool())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO system_setting (setting_key, setting_value, updated_at) VALUES (?, ?, 0)",
    )
    .bind(format!("__group_rename_pending__:{}", group.id))
    .bind(serde_json::json!({"old": "旧组", "new": "新组"}).to_string())
    .execute(s.pool())
    .await
    .unwrap();
    let created = make_channel(s, "ch2", "旧组").await;
    assert_eq!(created.group_title.as_deref(), Some("新组"));
    // batch_move 目标 old 名同样重定向。
    s.batch_move_channels(&BatchMoveChannelsRequest {
        channel_ids: vec![ch.id],
        group_title: None,
        source_id: None,
        q: None,
        target_group: "旧组".to_string(),
    })
    .await
    .unwrap();
    assert_eq!(
        s.get_channel(ch.id)
            .await
            .unwrap()
            .unwrap()
            .group_title
            .as_deref(),
        Some("新组")
    );
    // 清 pending 后同名（旧名）更新排序不回滚组名：
    // update_group 先续跑 pending（级联完成清记录），
    // name=旧组 与现名不同会被当改名——这里用现名同名更新。
    let updated = s
        .update_group(
            group.id,
            &UpdateGroupRequest {
                name: Some("新组".to_string()),
                sort_weight: Some(9),
                icon: None,
                is_default: None,
            },
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated.name, "新组");
    assert_eq!(updated.sort_weight, 9);
}

/// B42-L1/L2：NULL 余额自愈；分发全员到账含 NULL 用户。
#[tokio::test]
async fn points_null_heals_and_distribute() {
    let fx = setup().await;
    let s = &fx.store;
    let u1 = make_user(s, "p1", 5).await;
    let u2 = make_user(s, "p2", 0).await;
    // SQLite points_balance NOT NULL，NULL 自愈只
    // PG/MySQL 存量库可达（COALESCE 口径代码覆盖）。
    assert_eq!(s.adjust_points(u2.id, 0).await.unwrap(), Some(0));
    let n = s.distribute_points(10).await.unwrap();
    assert_eq!(n, 2);
    assert_eq!(s.get_user(u1.id).await.unwrap().unwrap().points_balance, 15);
    assert_eq!(s.get_user(u2.id).await.unwrap().unwrap().points_balance, 10);
}

/// B42-M8/L14：未来认领时间戳可接管；无 token 回写
/// 不绕鲜活认领。
#[tokio::test]
async fn future_claim_takeover() {
    let fx = setup().await;
    let s = &fx.store;
    let src = s
        .create_source(&CreateSourceRequest {
            name: "src".to_string(),
            url: Some("https://example.com/list.m3u".to_string()),
            sync_interval_sec: None,
            http_headers: None,
            epg_url: None,
            on_missing: None,
            auto_enable_new: Some(true),
            enabled: None,
        })
        .await
        .unwrap();
    let next = Utc::now() + Duration::seconds(3600);
    assert!(s.claim_source_sync_token(src.id, next).await.unwrap().0);
    assert!(s.is_source_syncing(src.id).await.unwrap());
    // 无 token 回写不得改状态。
    s.update_source_sync(src.id, next, "pending", None)
        .await
        .unwrap();
    assert_eq!(
        s.get_source(src.id)
            .await
            .unwrap()
            .unwrap()
            .last_status
            .as_deref(),
        Some("syncing")
    );
    // 认领时间戳推到远未来：视为过期，可接管、is_syncing 假。
    sqlx::query("UPDATE playlist_source SET sync_claimed_at = ? WHERE id = ?")
        .bind(Utc::now().timestamp() + 86400)
        .bind(src.id)
        .execute(s.pool())
        .await
        .unwrap();
    assert!(!s.is_source_syncing(src.id).await.unwrap());
    assert!(s.claim_source_sync_token(src.id, next).await.unwrap().0);
}

/// B42-L18/L19/L17/L11：空白用户名补设、内部设置键、
/// 不存在用户建租约、被引用套餐不可删。
#[tokio::test]
async fn misc_guards() {
    let fx = setup().await;
    let s = &fx.store;
    let user = make_user(s, "blanky", 0).await;
    sqlx::query("UPDATE app_user SET username = '   ', password_hash = NULL WHERE id = ?")
        .bind(user.id)
        .execute(s.pool())
        .await
        .unwrap();
    let done = s
        .setup_account(user.id, Some("blanky2"), "argon2id-new-hash")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(done.user.username.as_deref(), Some("blanky2"));
    // 同哈希重跑不重复审计。
    let audits_before: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE action = 'user.account_setup'")
            .fetch_one(s.pool())
            .await
            .unwrap();
    let _ = s
        .setup_account(user.id, Some("blanky2"), "argon2id-new-hash")
        .await
        .unwrap();
    let audits_after: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE action = 'user.account_setup'")
            .fetch_one(s.pool())
            .await
            .unwrap();
    assert_eq!(audits_before, audits_after);

    assert!(s
        .set_setting("__group_rename_mutex__", &serde_json::json!("x"))
        .await
        .is_err());
    assert!(s
        .batch_move_channels(&BatchMoveChannelsRequest {
            channel_ids: vec![1],
            group_title: None,
            source_id: None,
            q: None,
            target_group: "  ".to_string(),
        })
        .await
        .is_err());

    let ch = make_channel(s, "lease-ch", "G").await;
    assert!(s
        .acquire_playback_lease(999_999, ch.id, "fp", 1, None, "dev", None, None, Utc::now(),)
        .await
        .is_err());

    let plan = s
        .create_plan(&CreatePlanRequest {
            name: "plan-x".to_string(),
            duration_days: 30,
            price_cents: 100,
            currency: None,
        })
        .await
        .unwrap();
    sqlx::query("UPDATE app_user SET plan_id = ? WHERE id = ?")
        .bind(plan.id)
        .bind(user.id)
        .execute(s.pool())
        .await
        .unwrap();
    assert!(s.delete_plan(plan.id).await.is_err());
}

/// B42-L11：删频道清 map/epg 引用并结束租约。
#[tokio::test]
async fn delete_channel_cleans_refs() {
    let fx = setup().await;
    let s = &fx.store;
    let user = make_user(s, "del-user", 10).await;
    let ch = make_channel(s, "del-ch", "G").await;
    let group = s
        .create_group(&CreateGroupRequest {
            name: "del-group".to_string(),
            sort_weight: None,
            icon: None,
            is_default: None,
        })
        .await
        .unwrap();
    sqlx::query("INSERT INTO channel_group_map (channel_id, group_id) VALUES (?, ?)")
        .bind(ch.id)
        .bind(group.id)
        .execute(s.pool())
        .await
        .unwrap();
    let lease = s
        .acquire_playback_lease(
            user.id,
            ch.id,
            "fp-del",
            user.subscription_token_version,
            None,
            "dev",
            None,
            None,
            Utc::now(),
        )
        .await
        .unwrap();
    assert!(s.delete_channel(ch.id).await.unwrap());
    let maps: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM channel_group_map WHERE channel_id = ?")
            .bind(ch.id)
            .fetch_one(s.pool())
            .await
            .unwrap();
    assert_eq!(maps, 0);
    assert_eq!(
        s.get_playback_lease(&lease.instance_uid)
            .await
            .unwrap()
            .unwrap()
            .status,
        "ended"
    );
}
