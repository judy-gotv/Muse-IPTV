//! v0.1.36 后端审计修复回归（store 层，W1）：
//! pending 认领阻塞 fail-closed、batch_delete 选择器
//! 复核、心跳不续租约、扣费审计子串精确匹配。
//! PG/MySQL 契约靠 CI，本地 SQLite 等价模拟。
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
        std::env::temp_dir().join(format!("iptv-store-v0136-{}-{}.db", std::process::id(), n));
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

/// B35-M2：他进程鲜活认领的 pending 阻塞同组改名/删组/
/// 按 old 名建组（fail-closed），不覆盖 pending。
#[tokio::test]
async fn claimed_pending_blocks_related_group_ops() {
    let fx = setup().await;
    let store = &fx.store;
    let g = store
        .create_group(&CreateGroupRequest {
            name: "New".into(),
            sort_weight: None,
            icon: None,
            is_default: None,
        })
        .await
        .unwrap();
    make_channel(store, "c1", "Old").await;
    let now = Utc::now().timestamp();
    sqlx::query(
        "INSERT INTO system_setting (setting_key, setting_value, updated_at) VALUES (?, ?, 0)",
    )
    .bind(format!("__group_rename_pending__:{}", g.id))
    .bind(format!(
        r#"{{"old":"Old","new":"New","claim":"other-1","claimed_at":{now}}}"#
    ))
    .execute(store.pool())
    .await
    .unwrap();
    // 同组再改名被拦。
    assert!(store
        .update_group(
            g.id,
            &UpdateGroupRequest {
                name: Some("Third".into()),
                sort_weight: None,
                icon: None,
                is_default: None,
            },
        )
        .await
        .is_err());
    // 按 old 名建组被拦。
    assert!(store
        .create_group(&CreateGroupRequest {
            name: "Old".into(),
            sort_weight: None,
            icon: None,
            is_default: None,
        })
        .await
        .is_err());
    // 删组被拦，pending 保留。
    assert!(store.delete_group(g.id).await.is_err());
    let pending: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM system_setting WHERE substr(setting_key,1,25)='__group_rename_pending__:'",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    assert_eq!(pending, 1);
    // 无关组操作不受影响。
    store
        .create_group(&CreateGroupRequest {
            name: "Other".into(),
            sort_weight: None,
            icon: None,
            is_default: None,
        })
        .await
        .unwrap();
}

/// B35-M4：batch_delete 带过滤器复核——id 命中但已移出
/// 目标组的频道不删；纯过滤器删除正常。
#[tokio::test]
async fn batch_delete_rechecks_selector() {
    let fx = setup().await;
    let store = &fx.store;
    let a = make_channel(store, "a", "G1").await;
    let b = make_channel(store, "b", "G2").await;
    // ids + group=G1：只有 a 符合复核。
    let n = store
        .batch_delete_channels(&BatchDeleteChannelsRequest {
            channel_ids: vec![a.id, b.id],
            group_title: Some("G1".into()),
            source_id: None,
            q: None,
        })
        .await
        .unwrap();
    assert_eq!(n, 1);
    assert!(store.get_channel(a.id).await.unwrap().is_none());
    assert!(store.get_channel(b.id).await.unwrap().is_some());
    // 纯过滤器删除 b。
    let n = store
        .batch_delete_channels(&BatchDeleteChannelsRequest {
            channel_ids: vec![],
            group_title: Some("G2".into()),
            source_id: None,
            q: None,
        })
        .await
        .unwrap();
    assert_eq!(n, 1);
    assert!(store.get_channel(b.id).await.unwrap().is_none());
}

/// A35-L9：心跳不续租约活动时间——119 秒心跳成功，
/// 121 秒后即使刚心跳过也过期（空闲以分片活动为准）。
#[tokio::test]
async fn heartbeat_does_not_extend_lease() {
    let fx = setup().await;
    let store = &fx.store;
    let user = store
        .create_user(
            &CreateUserRequest {
                username: Some("hb-user".into()),
                password: None,
                display_name: "hb".into(),
                email: None,
                phone: None,
                plan_id: None,
                points_balance: Some(10),
                locale: None,
                remark: None,
                expires_at: None,
            },
            None,
        )
        .await
        .unwrap();
    let account = store.get_user_account(user.id).await.unwrap().unwrap();
    let ch = make_channel(store, "hb-ch", "G").await;
    let t0 = Utc::now();
    let lease = store
        .acquire_playback_lease(
            user.id,
            ch.id,
            "fp-hb",
            account.user.subscription_token_version,
            None,
            "dev",
            None,
            None,
            t0,
        )
        .await
        .unwrap();
    assert!(store
        .heartbeat_session(user.id, &lease.instance_uid, t0 + Duration::seconds(119))
        .await
        .unwrap());
    assert!(!store
        .heartbeat_session(user.id, &lease.instance_uid, t0 + Duration::seconds(121))
        .await
        .unwrap());
}

/// B35-L4/L5：扣费审计判定子串精确——uid 含下划线时
/// 不再被 LIKE 通配误判为已有审计。
#[tokio::test]
async fn points_charge_audit_exact_match() {
    let fx = setup().await;
    let store = &fx.store;
    sqlx::query(
        "INSERT INTO audit_log (actor, actor_role, action, object_type, object_id, before_json, after_json, ip_address, created_at) VALUES ('system', NULL, 'points.charge', 'user', '7', NULL, ?, NULL, ?)",
    )
    .bind(r#"{"instance_uid":"abcXdef","amount":1}"#)
    .bind(Utc::now().timestamp())
    .execute(store.pool())
    .await
    .unwrap();
    // 下划线通配旧版会把 abc_def 误判命中 abcXdef。
    assert!(!store
        .has_points_charge_audit("abc_def", 7, 0)
        .await
        .unwrap());
    assert!(store
        .has_points_charge_audit("abcXdef", 7, 0)
        .await
        .unwrap());
}

/// A35-L8：改 Token 后 30 秒内新版本清单续接租约，
/// 租约版本必须刷到新版本（旧版节流直接返回旧版本
/// 租约，清单签旧版本分片逐个 401）；旧版本 checked
/// 续接在事务内被拒。
#[tokio::test]
async fn lease_refreshes_subscription_version_within_throttle_window() {
    let fx = setup().await;
    let store = &fx.store;
    let user = store
        .create_user(
            &CreateUserRequest {
                username: Some("l8-user".into()),
                password: None,
                display_name: "l8".into(),
                email: None,
                phone: None,
                plan_id: None,
                points_balance: Some(10),
                locale: None,
                remark: None,
                expires_at: None,
            },
            None,
        )
        .await
        .unwrap();
    let ch = make_channel(store, "l8-ch", "G").await;
    let account = store.get_user_account(user.id).await.unwrap().unwrap();
    let v_old = account.user.subscription_token_version;
    let cv = account.user.play_credential_version;
    let t0 = Utc::now();
    let lease = store
        .acquire_playback_lease_checked(
            user.id,
            ch.id,
            "fp-l8",
            v_old,
            Some(cv),
            None,
            "dev",
            None,
            None,
            t0,
        )
        .await
        .unwrap()
        .expect("initial lease");
    assert_eq!(lease.subscription_token_version, v_old);
    // 改 Token：版本递增。
    let account = store
        .set_subscription_token(user.id, "l8-new-token-0123456789")
        .await
        .unwrap()
        .unwrap();
    let v_new = account.user.subscription_token_version;
    assert_eq!(v_new, v_old + 1);
    // 30 秒节流窗内新版本续接：同实例、版本已刷。
    let lease2 = store
        .acquire_playback_lease_checked(
            user.id,
            ch.id,
            "fp-l8",
            v_new,
            Some(cv),
            None,
            "dev",
            None,
            None,
            t0 + Duration::seconds(5),
        )
        .await
        .unwrap()
        .expect("new version lease");
    assert_eq!(lease2.instance_uid, lease.instance_uid);
    assert_eq!(lease2.subscription_token_version, v_new);
    // 旧版本 checked 续接被拒（事务内复核）。
    let stale = store
        .acquire_playback_lease_checked(
            user.id,
            ch.id,
            "fp-l8",
            v_old,
            Some(cv),
            None,
            "dev",
            None,
            None,
            t0 + Duration::seconds(6),
        )
        .await
        .unwrap();
    assert!(stale.is_none());
}
