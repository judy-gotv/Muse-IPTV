//! iptv-store SQLite 集成测试：建表、账号/订阅 Token、upsert 三态、
//! 用户绑定播放租约、审计/设置、门户会话、统计/EPG/地址、公开频道。
//! 用临时文件库（`sqlite::memory:` 在连接池下每个连接是独立的库，不可用）。
// 作者: Passwd Word

use chrono::{Duration, Utc};
use iptv_core::default_settings;
use iptv_dto::*;
use iptv_m3u::NormalizedChannel;
use iptv_store::{EpgProgramInput, NewAuditLog, NewPlaybackEvent, Store};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    store: Store,
    path: std::path::PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

async fn setup() -> Fixture {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let path =
        std::env::temp_dir().join(format!("iptv-store-test-{}-{}.db", std::process::id(), n));
    let url = format!("sqlite://{}?mode=rwc", path.display());
    let store = Store::connect(&url).await.expect("connect sqlite");
    assert_eq!(store.dialect(), iptv_store::Dialect::Sqlite);
    store.migrate().await.expect("migrate");
    Fixture { store, path }
}

fn user_req(name: &str) -> CreateUserRequest {
    CreateUserRequest {
        username: Some(name.to_string()),
        password: None,
        display_name: name.to_string(),
        email: Some(format!("{name}@example.com")),
        phone: None,
        plan_id: None,
        locale: Some("zh-Hans-CN".to_string()),
        remark: None,
        expires_at: None,
        points_balance: None,
    }
}

fn channel_req(name: &str, group: &str, url: &str) -> CreateChannelRequest {
    CreateChannelRequest {
        tvg_id: Some(format!("{name}.cn")),
        name: name.to_string(),
        display_name: None,
        logo_url: None,
        group_title: Some(group.to_string()),
        language: None,
        country: None,
        play_url: url.to_string(),
        backup_url: None,
        protocol: None,
        sort_weight: None,
        visibility: None,
    }
}

#[tokio::test]
async fn migrate_is_idempotent() {
    // B1 回归：API 与 Worker 启动都调 migrate()，同一库上重复执行必须成功。
    let fx = setup().await;
    fx.store.migrate().await.expect("second migrate");
    fx.store.migrate().await.expect("third migrate");
}

#[tokio::test]
async fn user_account_and_subscription_token_roundtrip() {
    let fx = setup().await;
    let s = &fx.store;
    let user = s
        .create_user(&user_req("alice"), Some("argon2id-alice-hash"))
        .await
        .unwrap();
    assert_eq!(user.display_name, "alice");
    assert_eq!(user.username.as_deref(), Some("alice"));
    assert_eq!(user.status, UserStatus::Active);
    assert!(user.has_password);
    assert!(!user.account_setup_required);
    assert_eq!(s.get_user(user.id).await.unwrap().unwrap().id, user.id);

    let account = s.get_user_account(user.id).await.unwrap().unwrap();
    assert_eq!(
        account.password_hash.as_deref(),
        Some("argon2id-alice-hash")
    );
    assert_eq!(account.subscription_token.len(), 32);
    assert_ne!(user.subscription_token_masked, account.subscription_token);
    assert_eq!(
        s.find_user_by_username("ALICE")
            .await
            .unwrap()
            .unwrap()
            .user
            .id,
        user.id
    );
    assert_eq!(
        s.find_user_account_by_email("Alice@EXAMPLE.com")
            .await
            .unwrap()
            .unwrap()
            .user
            .id,
        user.id
    );
    assert_eq!(
        s.find_user_by_subscription_token(&account.subscription_token)
            .await
            .unwrap()
            .unwrap()
            .user
            .id,
        user.id
    );

    // 自定义订阅 Token：版本递增，旧值立即查不到。
    let custom = s
        .set_subscription_token(user.id, "alice-custom-token")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(custom.subscription_token, "alice-custom-token");
    assert_eq!(
        custom.user.subscription_token_version,
        account.user.subscription_token_version + 1
    );
    assert!(s
        .find_user_by_subscription_token(&account.subscription_token)
        .await
        .unwrap()
        .is_none());

    // 随机重置同样递增版本并生成新值。
    let reset = s.reset_subscription_token(user.id).await.unwrap().unwrap();
    assert_ne!(reset.subscription_token, "alice-custom-token");
    assert_eq!(
        reset.user.subscription_token_version,
        custom.user.subscription_token_version + 1
    );

    let users = s
        .list_users(&PageQuery::default(), Some(UserStatus::Active))
        .await
        .unwrap();
    assert_eq!(users.total, 1);
    let upd_user = s
        .update_user(
            user.id,
            &UpdateUserRequest {
                username: None,
                display_name: Some("alice2".to_string()),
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
    assert_eq!(upd_user.display_name, "alice2");
}

#[tokio::test]
async fn consecutive_sync_failures_from_log() {
    // M18：连续失败计数以 sync_log 为准，worker 重启后可恢复。
    let fx = setup().await;
    let s = &fx.store;
    let src = s
        .create_source(&CreateSourceRequest {
            name: "失败计数源".to_string(),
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
    assert_eq!(s.consecutive_sync_failures(src.id).await.unwrap(), 0);
    async fn finish_log(s: &Store, source_id: i64, status: &str) {
        let log_id = s.create_sync_log(source_id).await.unwrap();
        s.finish_sync_log(log_id, status, 0, 0, 0, None)
            .await
            .unwrap();
    }
    finish_log(s, src.id, "failed").await;
    finish_log(s, src.id, "failed").await;
    assert_eq!(s.consecutive_sync_failures(src.id).await.unwrap(), 2);
    // 孤儿 running 行（认领失败遗留）不中断计数。
    s.create_sync_log(src.id).await.unwrap();
    assert_eq!(s.consecutive_sync_failures(src.id).await.unwrap(), 2);
    finish_log(s, src.id, "failed").await;
    assert_eq!(s.consecutive_sync_failures(src.id).await.unwrap(), 3);
    // 一次成功即清零；此后的失败重新累计。
    finish_log(s, src.id, "ok").await;
    assert_eq!(s.consecutive_sync_failures(src.id).await.unwrap(), 0);
    finish_log(s, src.id, "failed").await;
    assert_eq!(s.consecutive_sync_failures(src.id).await.unwrap(), 1);
}

#[tokio::test]
async fn upsert_channels_add_update_missing() {
    let fx = setup().await;
    let s = &fx.store;
    let src = s
        .create_source(&CreateSourceRequest {
            name: "测试源".to_string(),
            url: Some("https://example.com/list.m3u".to_string()),
            sync_interval_sec: Some(100), // 小于最小值 300，应被钳制
            http_headers: None,
            epg_url: None,
            on_missing: None,
            auto_enable_new: None,
            enabled: None,
        })
        .await
        .unwrap();
    assert_eq!(src.sync_interval_sec, 300);
    assert_eq!(src.on_missing, OnMissing::Disable);

    let ch = |tvg: &str, name: &str, url: &str| NormalizedChannel {
        tvg_id: Some(tvg.to_string()),
        name: name.to_string(),
        logo: None,
        group: Some("央视".to_string()),
        url: url.to_string(),
        catchup: None,
        catchup_source: None,
        vlc_opts: Vec::new(),
        kodi_props: Vec::new(),
    };
    let out = s
        .upsert_channels(
            src.id,
            vec![
                ch("cctv1.cn", "CCTV-1", "https://x.example/cctv1.m3u8"),
                ch("cctv5.cn", "CCTV-5", "https://x.example/cctv5.m3u8"),
            ],
        )
        .await
        .unwrap();
    assert_eq!((out.added, out.updated, out.removed), (2, 0, 0));

    // 元数据变更（改名）+ URL 变更（改地址）各一条。
    let out = s
        .upsert_channels(
            src.id,
            vec![
                ch("cctv1.cn", "CCTV-1", "https://x.example/cctv1-new.m3u8"),
                ch("cctv5.cn", "CCTV-5 体育", "https://x.example/cctv5.m3u8"),
            ],
        )
        .await
        .unwrap();
    assert_eq!((out.added, out.updated, out.removed), (0, 2, 0));
    assert_eq!(out.url_changed.len(), 1);
    assert_eq!(out.metadata_changed.len(), 1);
    // 无变化时再次同步应全部为 0。
    let out = s
        .upsert_channels(
            src.id,
            vec![
                ch("cctv1.cn", "CCTV-1", "https://x.example/cctv1-new.m3u8"),
                ch("cctv5.cn", "CCTV-5 体育", "https://x.example/cctv5.m3u8"),
            ],
        )
        .await
        .unwrap();
    assert_eq!((out.added, out.updated, out.removed), (0, 0, 0));

    // 消失一条：默认 on_missing=disable，应被停用而非删除。
    let out = s
        .upsert_channels(
            src.id,
            vec![ch("cctv1.cn", "CCTV-1", "https://x.example/cctv1-new.m3u8")],
        )
        .await
        .unwrap();
    assert_eq!((out.added, out.updated, out.removed), (0, 0, 1));
    let cctv5 = out
        .missing
        .iter()
        .find(|c| c.tvg_id.as_deref() == Some("cctv5.cn"))
        .unwrap();
    assert_eq!(
        s.get_channel(cctv5.id).await.unwrap().unwrap().status,
        ChannelStatus::Disabled
    );

    let diff = s.get_sync_diff(src.id).await.unwrap();
    assert_eq!(diff.missing.len(), 1);

    // 同步日志：创建 -> 完成。
    let log_id = s.create_sync_log(src.id).await.unwrap();
    s.finish_sync_log(log_id, "ok", 2, 2, 1, None)
        .await
        .unwrap();
    let logs = s
        .list_sync_logs(src.id, &PageQuery::default())
        .await
        .unwrap();
    assert_eq!(logs.total, 1);
    assert_eq!(logs.items[0].status, "ok");
}

#[tokio::test]
async fn upsert_matches_manual_channel_by_tvg_id() {
    // 中21（v0.1.26）：手动建的频道（source_id 为 NULL）被订阅
    // 同步同 tvg_id 命中时整条跳过记警告——不改写手工频道、
    // 不新增撞 uq_channel_tvg。
    let fx = setup().await;
    let s = &fx.store;
    let src = s
        .create_source(&CreateSourceRequest {
            name: "回归源".to_string(),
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
    let manual = s
        .create_channel(&channel_req(
            "CCTV-1",
            "央视",
            "https://x.example/cctv1.m3u8",
        ))
        .await
        .unwrap();
    assert!(manual.source_id.is_none());
    let out = s
        .upsert_channels(
            src.id,
            vec![NormalizedChannel {
                tvg_id: Some("CCTV-1.cn".to_string()),
                name: "CCTV-1 综合".to_string(),
                logo: None,
                group: Some("央视".to_string()),
                url: "https://x.example/cctv1.m3u8".to_string(),
                catchup: None,
                catchup_source: None,
                vlc_opts: Vec::new(),
                kodi_props: Vec::new(),
            }],
        )
        .await
        .unwrap();
    assert_eq!((out.added, out.updated, out.removed), (0, 0, 0));
    assert!(out.metadata_changed.is_empty());
    // 手工频道原样保留（名称未被订阅改写）。
    let after = s.get_channel(manual.id).await.unwrap().unwrap();
    assert_eq!(after.name, "CCTV-1");
    assert!(after.source_id.is_none());
    let eps = s.list_endpoints(manual.id).await.unwrap();
    assert_eq!(eps.len(), 1);
}

#[tokio::test]
async fn upsert_logo_only_change_updates_logo_url() {
    // m9 回归：content_hash 不含 logo，仅台标变化时也须更新 logo_url
    // 并记入 metadata_changed（否则 worker 的 mirror_logos 永远看不到它）。
    let fx = setup().await;
    let s = &fx.store;
    let src = s
        .create_source(&CreateSourceRequest {
            name: "台标源".to_string(),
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
    let ch = |logo: &str| NormalizedChannel {
        tvg_id: Some("cctv1.cn".to_string()),
        name: "CCTV-1".to_string(),
        logo: Some(logo.to_string()),
        group: Some("央视".to_string()),
        url: "https://x.example/cctv1.m3u8".to_string(),
        catchup: None,
        catchup_source: None,
        vlc_opts: Vec::new(),
        kodi_props: Vec::new(),
    };
    let first = s
        .upsert_channels(src.id, vec![ch("https://cdn.example.com/old.png")])
        .await
        .unwrap();
    assert_eq!((first.added, first.updated, first.removed), (1, 0, 0));
    // 仅换台标，其余字段全同：应算 1 次元数据变更，logo_url 落库。
    let out = s
        .upsert_channels(src.id, vec![ch("https://cdn.example.com/new.png")])
        .await
        .unwrap();
    assert_eq!((out.added, out.updated, out.removed), (0, 1, 0));
    assert_eq!(out.metadata_changed.len(), 1);
    assert_eq!(
        out.metadata_changed[0].logo_url.as_deref(),
        Some("https://cdn.example.com/new.png")
    );
    let stored = s
        .get_channel(out.metadata_changed[0].id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.logo_url.as_deref(),
        Some("https://cdn.example.com/new.png")
    );
    // 台标不变再同步一次：应全部为 0，不重复记变更。
    let out = s
        .upsert_channels(src.id, vec![ch("https://cdn.example.com/new.png")])
        .await
        .unwrap();
    assert_eq!((out.added, out.updated, out.removed), (0, 0, 0));
}

#[tokio::test]
async fn playback_lease_lifecycle_and_expiry() {
    let fx = setup().await;
    let s = &fx.store;
    let user = s.create_user(&user_req("bob"), None).await.unwrap();
    let account = s.get_user_account(user.id).await.unwrap().unwrap();
    let ch = s
        .create_channel(&channel_req(
            "CCTV-5",
            "体育",
            "https://x.example/cctv5.m3u8",
        ))
        .await
        .unwrap();

    let lease = s
        .acquire_playback_lease(
            user.id,
            ch.id,
            "fingerprint-1",
            account.user.subscription_token_version,
            Some("1080p"),
            "dev-1",
            Some("192.168.1.2"),
            Some("Player/1.0"),
            Utc::now(),
        )
        .await
        .unwrap();
    assert!(lease.created);
    assert_eq!(lease.status, "active");
    // 同 user/channel/指纹在 120 秒内续接同一实例。
    let resumed = s
        .acquire_playback_lease(
            user.id,
            ch.id,
            "fingerprint-1",
            account.user.subscription_token_version,
            Some("1080p"),
            "dev-1",
            Some("192.168.1.2"),
            Some("Player/1.0"),
            Utc::now(),
        )
        .await
        .unwrap();
    assert!(!resumed.created);
    assert_eq!(resumed.instance_uid, lease.instance_uid);
    // heartbeat 按 user 校验：别人不能续活。
    assert!(!s
        .heartbeat_session(user.id + 999, &lease.instance_uid, Utc::now())
        .await
        .unwrap());
    assert!(s
        .heartbeat_session(user.id, &lease.instance_uid, Utc::now())
        .await
        .unwrap());
    assert_eq!(s.active_sessions_for_user(user.id).await.unwrap().len(), 1);
    assert_eq!(
        s.list_active_playback_sessions(&PageQuery::default())
            .await
            .unwrap()
            .total,
        1
    );

    s.record_event(&NewPlaybackEvent {
        session_uid: lease.instance_uid.clone(),
        user_id: user.id,
        channel_id: ch.id,
        event_type: "start".to_string(),
        detail: serde_json::json!({"quality": "1080p"}),
    })
    .await
    .unwrap();
    assert_eq!(
        s.playback_history(user.id, &PageQuery::default())
            .await
            .unwrap()
            .total,
        1
    );

    // cutoff 在未来时，旧活动实例过期且不能被 heartbeat 复活。
    let expired = s
        .expire_stale_sessions(Utc::now() + Duration::seconds(3600))
        .await
        .unwrap();
    assert_eq!(expired, 1);
    assert_eq!(
        s.get_playback_session(&lease.instance_uid)
            .await
            .unwrap()
            .unwrap()
            .status,
        "expired"
    );
    assert_eq!(
        s.list_active_playback_sessions(&PageQuery::default())
            .await
            .unwrap()
            .total,
        0
    );
    assert!(!s
        .heartbeat_session(user.id, &lease.instance_uid, Utc::now())
        .await
        .unwrap());

    // 过期后同指纹再播是新实例；stop 后再播也是新实例。
    let lease2 = s
        .acquire_playback_lease(
            user.id,
            ch.id,
            "fingerprint-1",
            account.user.subscription_token_version,
            None,
            "dev-1",
            None,
            None,
            Utc::now(),
        )
        .await
        .unwrap();
    assert!(lease2.created);
    assert_ne!(lease2.instance_uid, lease.instance_uid);
    assert!(s
        .end_session(user.id, &lease2.instance_uid, Utc::now(), "ended")
        .await
        .unwrap());
    let lease3 = s
        .acquire_playback_lease(
            user.id,
            ch.id,
            "fingerprint-1",
            account.user.subscription_token_version,
            None,
            "dev-1",
            None,
            None,
            Utc::now(),
        )
        .await
        .unwrap();
    assert!(lease3.created);
    assert_ne!(lease3.instance_uid, lease2.instance_uid);
}

#[tokio::test]
async fn audit_and_settings() {
    let fx = setup().await;
    let s = &fx.store;
    // V2 种子：default_settings 的每个键都已存在且值一致。
    let seeded = s.list_settings().await.unwrap();
    for (k, v) in default_settings() {
        let found = seeded.iter().find(|st| st.key == k);
        assert!(found.is_some(), "缺少种子设置 {k}");
        assert_eq!(found.unwrap().value, v, "种子设置 {k} 值不一致");
    }
    s.set_setting("cdn_domain", &serde_json::json!("https://cdn.example.com"))
        .await
        .unwrap();
    assert_eq!(
        s.get_setting("cdn_domain").await.unwrap().unwrap(),
        serde_json::json!("https://cdn.example.com")
    );
    assert!(s.get_setting("不存在的键").await.unwrap().is_none());

    let id = s
        .write_audit(&NewAuditLog {
            actor: "admin".to_string(),
            actor_role: Some("super_admin".to_string()),
            action: "user.subscription_token_reset".to_string(),
            object_type: "app_user".to_string(),
            object_id: "8821".to_string(),
            before_json: None,
            after_json: Some(
                serde_json::json!({"name": "客厅电视", "subscription_token_version": 2}),
            ),
            ip_address: Some("127.0.0.1".to_string()),
        })
        .await
        .unwrap();
    assert!(id > 0);
    let page = s
        .list_audit(
            Some("admin"),
            Some("user.subscription_token_reset"),
            None,
            None,
            &PageQuery::default(),
        )
        .await
        .unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(
        page.items[0].after_json.as_ref().unwrap()["name"],
        "客厅电视"
    );
    // 审计保留 180 天：删掉 cutoff 之前的记录。
    let deleted = s
        .delete_old_audit(Utc::now() + Duration::days(1))
        .await
        .unwrap();
    assert_eq!(deleted, 1);
    assert_eq!(
        s.list_audit(None, None, None, None, &PageQuery::default())
            .await
            .unwrap()
            .total,
        0
    );
}

#[tokio::test]
async fn portal_session_bound_to_user_without_device_limit() {
    let fx = setup().await;
    let s = &fx.store;
    let user = s.create_user(&user_req("carol"), None).await.unwrap();
    let exp = Utc::now() + Duration::days(7);
    let ps = s
        .create_portal_session(
            user.id,
            "dev-tv",
            &[9u8; 32],
            Some("10.0.0.1"),
            Some("TV/1.0"),
            exp,
        )
        .await
        .unwrap();
    assert_eq!(ps.user_id, user.id);
    assert_eq!(
        s.find_portal_session_by_hash(&[9u8; 32])
            .await
            .unwrap()
            .unwrap()
            .id,
        ps.id
    );
    // device_id 只是展示标签：同设备多会话、新设备都不受绑定上限拦截。
    s.create_portal_session(user.id, "dev-tv", &[10u8; 32], None, None, exp)
        .await
        .unwrap();
    s.create_portal_session(user.id, "dev-phone", &[11u8; 32], None, None, exp)
        .await
        .unwrap();
    assert_eq!(s.list_portal_sessions(user.id).await.unwrap().len(), 3);

    s.touch_portal_session(ps.id, Utc::now(), Utc::now() + Duration::days(7))
        .await
        .unwrap();
    // 按 user 校验下线：别人不能踢， 本人可以。
    assert!(!s
        .revoke_portal_session_for_user(user.id + 999, ps.id)
        .await
        .unwrap());
    assert!(s
        .revoke_portal_session_for_user(user.id, ps.id)
        .await
        .unwrap());
    assert!(!s.revoke_portal_session(ps.id).await.unwrap());
    assert_eq!(s.list_portal_sessions(user.id).await.unwrap().len(), 2);
    let n = s.revoke_all_portal_sessions(user.id, None).await.unwrap();
    assert_eq!(n, 2);
    assert!(s.list_portal_sessions(user.id).await.unwrap().is_empty());
}

#[tokio::test]
async fn stats_epg_and_endpoints() {
    let fx = setup().await;
    let s = &fx.store;
    // V2 种子分组与套餐。
    let groups = s.list_groups().await.unwrap();
    assert_eq!(groups.len(), 6);
    assert!(groups.iter().any(|g| g.name == "央视" && g.is_default));
    let plans = s.list_plans().await.unwrap();
    assert!(plans.iter().any(|p| p.name == "家庭版"));
    assert!(s.get_plan(plans[0].id).await.unwrap().is_some());

    let _user = s.create_user(&user_req("dave"), None).await.unwrap();
    let mut req = channel_req("CCTV-1", "央视", "https://x.example/cctv1.m3u8");
    req.backup_url = Some("https://backup.example/cctv1.m3u8".to_string());
    let ch = s.create_channel(&req).await.unwrap();
    // create_channel 同步写 channel_endpoint：主 + 备。
    let eps = s.list_endpoints(ch.id).await.unwrap();
    assert_eq!(eps.len(), 2);
    assert!(eps[0].is_primary);
    assert_eq!(eps[0].protocol, "hls");
    assert!(!eps[1].is_primary);
    assert_eq!(eps[1].priority, 1);

    // EPG：源、写入、当前节目、时段查询。
    let epg_src = s
        .create_epg_source("测试EPG", "https://example.com/epg.xml")
        .await
        .unwrap();
    assert_eq!(s.list_epg_sources().await.unwrap().len(), 1);
    let _ = epg_src;
    let now = Utc::now();
    let n = s
        .upsert_epg_programs(vec![
            EpgProgramInput {
                channel_id: ch.id,
                tvg_id: Some("cctv1.cn".to_string()),
                title: "新闻联播".to_string(),
                description: None,
                category: Some("新闻".to_string()),
                start_at: now - Duration::minutes(10),
                stop_at: now + Duration::minutes(20),
            },
            EpgProgramInput {
                channel_id: ch.id,
                tvg_id: Some("cctv1.cn".to_string()),
                title: "天气预报".to_string(),
                description: None,
                category: None,
                start_at: now + Duration::minutes(20),
                stop_at: now + Duration::minutes(30),
            },
        ])
        .await
        .unwrap();
    assert_eq!(n, 2);
    assert_eq!(
        s.current_program(ch.id, now).await.unwrap().unwrap().title,
        "新闻联播"
    );
    assert_eq!(
        s.programs_for_channel(ch.id, now - Duration::hours(1), now + Duration::hours(1))
            .await
            .unwrap()
            .len(),
        2
    );
    // 同一 (channel, start_at) 重复写入去重后仍为 2 条。
    let n = s
        .upsert_epg_programs(vec![EpgProgramInput {
            channel_id: ch.id,
            tvg_id: Some("cctv1.cn".to_string()),
            title: "新闻联播（重播）".to_string(),
            description: None,
            category: None,
            start_at: now - Duration::minutes(10),
            stop_at: now + Duration::minutes(20),
        }])
        .await
        .unwrap();
    assert_eq!(n, 1);
    assert_eq!(
        s.programs_for_channel(ch.id, now - Duration::hours(1), now + Duration::hours(1))
            .await
            .unwrap()
            .len(),
        2
    );

    // 管理员：创建、按用户名查（返回哈希与 TOTP 密钥）、列表、设 TOTP。
    let admin = s
        .create_admin("root", "argon2:hash", AdminRole::SuperAdmin, true)
        .await
        .unwrap();
    assert!(admin.totp_required);
    let (found, hash, secret) = s.find_admin_by_username("root").await.unwrap().unwrap();
    assert_eq!(found.id, admin.id);
    assert_eq!(hash, "argon2:hash");
    assert!(secret.is_none());
    s.set_admin_totp(admin.id, "JBSWY3DPEHPK3PXP")
        .await
        .unwrap();
    assert!(s
        .find_admin_by_username("root")
        .await
        .unwrap()
        .unwrap()
        .2
        .is_some());
    assert_eq!(s.list_admins().await.unwrap().len(), 1);

    // 统计：真实聚合。
    let stats = s.stats_overview().await.unwrap();
    assert_eq!(stats.total_channels, 1);
    assert_eq!(stats.available_channels, 1);
    assert_eq!(stats.total_users, 1);
    assert_eq!(stats.active_users, 1);
    assert_eq!(stats.active_sessions, 0);
    assert!(stats.alerts.is_empty());
}

#[tokio::test]
async fn public_channels_ignore_groups_and_visibility_rules() {
    let fx = setup().await;
    let s = &fx.store;
    let _user = s.create_user(&user_req("eve"), None).await.unwrap();
    let sports = s
        .create_channel(&channel_req(
            "CCTV-5",
            "体育",
            "https://x.example/cctv5.m3u8",
        ))
        .await
        .unwrap();
    let news = s
        .create_channel(&channel_req(
            "CCTV-1",
            "央视",
            "https://x.example/cctv1.m3u8",
        ))
        .await
        .unwrap();
    let mut hidden_req = channel_req("Hidden", "央视", "https://x.example/hidden.m3u8");
    hidden_req.visibility = Some("hidden".to_string());
    let hidden = s.create_channel(&hidden_req).await.unwrap();

    // 全部 active/public 频道都可见，不按用户套餐或分组授权过滤。
    let page = s
        .list_public_channels(
            &PageQuery {
                page: 1,
                page_size: 20,
                q: None,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(page.total, 2);
    assert!(page.items.iter().any(|c| c.id == sports.id));
    assert!(page.items.iter().any(|c| c.id == news.id));
    assert_eq!(s.list_all_public_channels().await.unwrap().len(), 2);
    let groups = s.list_public_channel_groups().await.unwrap();
    assert_eq!(groups.len(), 2);
    assert!(groups.iter().any(|g| g == "央视"));
    assert!(groups.iter().any(|g| g == "体育"));
    // group 参数只是筛选实际 group_title。
    let page = s
        .list_public_channels(&PageQuery::default(), Some("体育"))
        .await
        .unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.items[0].id, sports.id);
    assert!(s.get_public_channel(sports.id).await.unwrap().is_some());
    assert!(s.get_public_channel(hidden.id).await.unwrap().is_none());

    // 频道删除：端点一并删除。
    assert!(s.delete_channel(sports.id).await.unwrap());
    assert!(s.list_endpoints(sports.id).await.unwrap().is_empty());
    assert!(!s.delete_channel(sports.id).await.unwrap());
}

#[tokio::test]
async fn v5_migration_updates_existing_default_locale() {
    // V5：线上旧库的 default_locale 是 V2 种子写死的 zh-Hant-TW；
    // 全新库 migrate 时 V5 把它改成 zh-Hans-CN。
    // v0.1.17 版本化迁移：V5 只跑一次。已记录版本后再次 migrate
    // 不再重跑 V5——手动改回旧值不会被“修复”（与旧版全量重跑不同，
    // 旧测试断言的重跑修复行为已被版本化取代）；管理员改成 en 后
    // 重跑 migrate 也不得覆写。
    // 注意：migrate() 直接跑 SQL，不清 settings 缓存，故这里用
    // list_settings()（直读表）断言，不用带缓存的 get_setting()。
    async fn db_value(s: &Store, key: &str) -> serde_json::Value {
        s.list_settings()
            .await
            .unwrap()
            .into_iter()
            .find(|r| r.key == key)
            .unwrap()
            .value
    }
    let f = setup().await;
    let s = &f.store;
    assert_eq!(
        db_value(s, "default_locale").await,
        serde_json::json!("zh-Hans-CN"),
        "新库种子应为简体中文"
    );
    // 模拟线上旧库：改回旧值，再跑一次 migrate——版本化后 V5 不重跑。
    s.set_setting("default_locale", &serde_json::json!("zh-Hant-TW"))
        .await
        .unwrap();
    assert_eq!(
        db_value(s, "default_locale").await,
        serde_json::json!("zh-Hant-TW")
    );
    s.migrate().await.expect("re-migrate");
    assert_eq!(
        db_value(s, "default_locale").await,
        serde_json::json!("zh-Hant-TW"),
        "V5 已记录版本，重跑 migrate 不得再改写"
    );
    // 再跑一次：幂等。
    s.migrate().await.expect("re-migrate again");
    assert_eq!(
        db_value(s, "default_locale").await,
        serde_json::json!("zh-Hant-TW")
    );
    // 管理员已改默认语言：重跑 migrate 不得覆写。
    s.set_setting("default_locale", &serde_json::json!("en"))
        .await
        .unwrap();
    s.migrate().await.expect("re-migrate after admin change");
    assert_eq!(db_value(s, "default_locale").await, serde_json::json!("en"));
}

#[tokio::test]
async fn v6_user_theme_persists_and_setting_updated_at_rewritten() {
    // m17：主题默认 system，PATCH 后持久化；M13：V6 迁移把种子 updated_at=0 改写为迁移时间。
    let fx = setup().await;
    let s = &fx.store;
    let user = s.create_user(&user_req("theme-user"), None).await.unwrap();
    assert_eq!(user.theme, "system");
    let upd = s
        .update_user(
            user.id,
            &UpdateUserRequest {
                username: None,
                display_name: None,
                email: None,
                phone: None,
                plan_id: None,
                status: None,
                locale: None,
                theme: Some("dark".to_string()),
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
    assert_eq!(upd.theme, "dark");
    let again = s.get_user(user.id).await.unwrap().unwrap();
    assert_eq!(again.theme, "dark");
    for st in s.list_settings().await.unwrap() {
        assert_ne!(st.updated_at.timestamp(), 0, "setting {} still 0", st.key);
    }
    // V6 幂等：migrate() 每次启动都全量重跑，ALTER ADD COLUMN 第二次必须被容忍。
    s.migrate().await.unwrap();
    let again2 = s.get_user(user.id).await.unwrap().unwrap();
    assert_eq!(again2.theme, "dark");
}

/// v0.1.14：point_charge claim/release/deduct 与 worker 清理的 store 基础。
#[tokio::test]
async fn adjust_points_atomic_and_no_overdraft_and_cleanup() {
    let fx = setup().await;
    let s = &fx.store;
    let mut req = user_req("points-user");
    req.points_balance = Some(3);
    let user = s.create_user(&req, None).await.unwrap();

    // 增量扣 2 点 → 1；再扣 2 点余额不足，返回 None 且不透支。
    assert_eq!(s.adjust_points(user.id, -2).await.unwrap(), Some(1));
    assert_eq!(s.adjust_points(user.id, -2).await.unwrap(), None);
    assert_eq!(
        s.get_user(user.id).await.unwrap().unwrap().points_balance,
        1
    );
    // 加 5 点 → 6；delta 0 只读不写，返回当前余额。
    assert_eq!(s.adjust_points(user.id, 5).await.unwrap(), Some(6));
    assert_eq!(s.adjust_points(user.id, 0).await.unwrap(), Some(6));

    // 清理保留期外的 point_charge；cutoff 在未来时旧记录被删。
    let old = Utc::now().timestamp() - 40 * 24 * 3600;
    sqlx::query(
        "INSERT INTO point_charge (scope_key, user_id, amount, created_at) VALUES ('scope-1', ?, 1, ?)",
    )
    .bind(user.id)
    .bind(old)
    .execute(s.pool())
    .await
    .unwrap();
    let outcome = s
        .cleanup_expired_records(
            Utc::now() + Duration::days(1),
            Utc::now() + Duration::days(1),
        )
        .await
        .unwrap();
    assert_eq!(outcome.point_charges, 1);
}

#[tokio::test]
async fn i18n_override_crud() {
    // m22：i18n_override 表接上读取——增/改/查/列/删全链路（SQLite 方言）。
    let fx = setup().await;
    let s = &fx.store;
    assert!(s
        .get_i18n_override("zh-Hans-CN", "admin.settings")
        .await
        .unwrap()
        .is_none());
    s.upsert_i18n_override("zh-Hans-CN", "admin.settings", "系统设置（覆盖）")
        .await
        .unwrap();
    let got = s
        .get_i18n_override("zh-Hans-CN", "admin.settings")
        .await
        .unwrap()
        .expect("upsert 后可读");
    assert_eq!(got.value, "系统设置（覆盖）");
    assert_eq!(got.locale, "zh-Hans-CN");
    // 同 key 改值走 UPDATE（不新增行）。
    s.upsert_i18n_override("zh-Hans-CN", "admin.settings", "系统设置（改）")
        .await
        .unwrap();
    assert_eq!(
        s.get_i18n_override("zh-Hans-CN", "admin.settings")
            .await
            .unwrap()
            .unwrap()
            .value,
        "系统设置（改）"
    );
    // 不同 locale 的同 key 互不干扰；map 形式供 I18n 装入用。
    s.upsert_i18n_override("en", "admin.settings", "System Settings (override)")
        .await
        .unwrap();
    let map = s.i18n_overrides_map().await.unwrap();
    assert_eq!(map.len(), 2);
    assert_eq!(
        map.get(&("en".to_string(), "admin.settings".to_string()))
            .unwrap(),
        "System Settings (override)"
    );
    let list = s.list_i18n_overrides().await.unwrap();
    assert_eq!(list.len(), 2);
    // 删除：存在返回 true，再删返回 false，删后读不到。
    assert!(s
        .delete_i18n_override("en", "admin.settings")
        .await
        .unwrap());
    assert!(!s
        .delete_i18n_override("en", "admin.settings")
        .await
        .unwrap());
    assert!(s
        .get_i18n_override("en", "admin.settings")
        .await
        .unwrap()
        .is_none());
    assert_eq!(s.list_i18n_overrides().await.unwrap().len(), 1);
}

/// v0.1.17：`update_user` 不再接受绝对值积分；`points_delta` 只由
/// API 层经 `adjust_points` 应用，store 层忽略该字段——备注编辑不
/// 回写积分余额，`points_delta` 也不会被 store 层误写。
#[tokio::test]
async fn update_user_does_not_rewrite_points_snapshot() {
    let fx = setup().await;
    let s = &fx.store;
    let mut req = user_req("points-user");
    req.points_balance = Some(499);
    let user = s.create_user(&req, None).await.unwrap();
    let blank = UpdateUserRequest {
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
        points_delta: Some(100),
        clear_email: false,
        clear_plan: false,
        clear_expires_at: false,
    };
    let upd = s.update_user(user.id, &blank).await.unwrap().unwrap();
    assert_eq!(upd.points_balance, 499);
    let mut remark_only = blank.clone();
    remark_only.points_delta = None;
    remark_only.remark = Some("备注".to_string());
    let upd = s.update_user(user.id, &remark_only).await.unwrap().unwrap();
    assert_eq!(upd.points_balance, 499);
    assert_eq!(upd.remark.as_deref(), Some("备注"));
}

/// v0.1.18：版本化迁移——重复 migrate 成功，`schema_migrations` 恰好
/// 14 行（版本 1–14），V13 的认领列与新索引存在。
#[tokio::test]
async fn migrate_twice_records_sixteen_versions() {
    let fx = setup().await;
    let s = &fx.store;
    s.migrate().await.unwrap();
    s.migrate().await.unwrap();
    let versions: Vec<i64> =
        sqlx::query_scalar("SELECT version FROM schema_migrations ORDER BY version ASC")
            .fetch_all(s.pool())
            .await
            .unwrap();
    assert_eq!(versions, (1..=16).collect::<Vec<_>>());
    // V13 认领列存在。
    let col: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM pragma_table_info('playlist_source') WHERE name = 'sync_claim_token'",
    )
    .fetch_one(s.pool())
    .await
    .unwrap();
    assert_eq!(col, 1);
    let col: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM pragma_table_info('epg_source') WHERE name = 'sync_claimed_at'",
    )
    .fetch_one(s.pool())
    .await
    .unwrap();
    assert_eq!(col, 1);
    // V13 新索引存在。
    for index in [
        "idx_audit_log_created_at",
        "idx_channel_status_vis_weight",
        "idx_playback_session_status_started",
    ] {
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?",
        )
        .bind(index)
        .fetch_one(s.pool())
        .await
        .unwrap();
        assert_eq!(n, 1, "索引 {index} 缺失");
    }
}

/// v0.1.18：老库引导——剥掉 V13 产物（版本表、认领列、新索引）模拟
/// 旧版库，再 migrate：只补 V13 与 V14，不丢已有用户/订阅源数据。
#[tokio::test]
async fn legacy_bootstrap_keeps_data_and_applies_v13_and_v14() {
    let fx = setup().await;
    let s = &fx.store;
    let user = s.create_user(&user_req("legacy-user"), None).await.unwrap();
    let src = s
        .create_source(&CreateSourceRequest {
            name: "引导源".to_string(),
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
    // 剥掉 V13 产物，模拟旧版（V1–V12）库。
    sqlx::query("DROP TABLE schema_migrations")
        .execute(s.pool())
        .await
        .unwrap();
    for stmt in [
        "ALTER TABLE playlist_source DROP COLUMN sync_claim_token",
        "ALTER TABLE playlist_source DROP COLUMN sync_claimed_at",
        "ALTER TABLE epg_source DROP COLUMN sync_claim_token",
        "ALTER TABLE epg_source DROP COLUMN sync_claimed_at",
        "DROP INDEX idx_audit_log_created_at",
        "DROP INDEX idx_channel_status_vis_weight",
        "DROP INDEX idx_playback_session_status_started",
    ] {
        sqlx::query(stmt).execute(s.pool()).await.unwrap();
    }
    s.migrate().await.unwrap();
    // 数据完好，版本表恢复 14 行。
    assert_eq!(
        s.get_user(user.id).await.unwrap().unwrap().display_name,
        "legacy-user"
    );
    assert_eq!(s.get_source(src.id).await.unwrap().unwrap().name, "引导源");
    let versions: Vec<i64> =
        sqlx::query_scalar("SELECT version FROM schema_migrations ORDER BY version ASC")
            .fetch_all(s.pool())
            .await
            .unwrap();
    assert_eq!(versions, (1..=16).collect::<Vec<_>>());
}

async fn search_channel_names(s: &Store, q: &str) -> Vec<String> {
    s.list_channels(
        &PageQuery {
            page: 1,
            page_size: 20,
            q: Some(q.to_string()),
        },
        None,
        None,
    )
    .await
    .unwrap()
    .items
    .into_iter()
    .map(|c| c.name)
    .collect()
}

/// v0.1.17：LIKE 转义——`%`/`_`/`\` 只作字面量，不作通配符。
#[tokio::test]
async fn like_query_escapes_wildcards() {
    let fx = setup().await;
    let s = &fx.store;
    for (name, tvg) in [
        ("100%live", "pct.cn"),
        ("100Xlive", "x.cn"),
        ("100_live", "under.cn"),
        ("100Xlive2", "x2.cn"),
        ("100\\live", "bs.cn"),
    ] {
        s.create_channel(&channel_req(
            name,
            "测试",
            &format!("https://x.example/{tvg}"),
        ))
        .await
        .unwrap();
    }
    // "%" 不展开：只命中字面含 "100%" 的一台。
    assert_eq!(
        search_channel_names(s, "100%").await,
        vec!["100%live".to_string()]
    );
    // "_" 不展开：只命中字面含 "100_" 的一台。
    assert_eq!(
        search_channel_names(s, "100_").await,
        vec!["100_live".to_string()]
    );
    // 反斜杠本身也是字面量。
    assert_eq!(
        search_channel_names(s, "100\\").await,
        vec!["100\\live".to_string()]
    );
    // 用户搜索同款：用户名含 "_" 不被当通配符。
    s.create_user(&user_req("a_b"), None).await.unwrap();
    s.create_user(&user_req("axb"), None).await.unwrap();
    let users = s
        .list_users(
            &PageQuery {
                page: 1,
                page_size: 20,
                q: Some("a_b".to_string()),
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(users.total, 1);
    assert_eq!(users.items[0].username.as_deref(), Some("a_b"));
}

/// v0.1.17：同步认领 token——认领成功发 token，错 token 不回写，
/// 对 token 回写成功并清 token；EPG 源同款。
#[tokio::test]
async fn sync_claim_token_flow() {
    let fx = setup().await;
    let s = &fx.store;
    let src = s
        .create_source(&CreateSourceRequest {
            name: "认领源".to_string(),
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
    let (claimed, token) = s
        .claim_source_sync_token(src.id, Utc::now() + Duration::seconds(3600))
        .await
        .unwrap();
    assert!(claimed);
    let token = token.unwrap();
    assert_eq!(token.len(), 32);
    // 已认领时第二次认领失败。
    assert!(
        !s.claim_source_sync_token(src.id, Utc::now() + Duration::seconds(3600))
            .await
            .unwrap()
            .0
    );
    // 错 token 不回写。
    assert!(!s
        .update_source_sync_claimed(
            src.id,
            "wrong-token",
            Utc::now() + Duration::seconds(3600),
            "ok",
            None,
        )
        .await
        .unwrap());
    // 对 token 回写成功；回写后可再次认领。
    assert!(s
        .update_source_sync_claimed(
            src.id,
            &token,
            Utc::now() + Duration::seconds(3600),
            "ok",
            None,
        )
        .await
        .unwrap());
    assert!(
        s.claim_source_sync_token(src.id, Utc::now() + Duration::seconds(3600))
            .await
            .unwrap()
            .0
    );

    // EPG 源同款。
    let epg = s
        .create_epg_source("认领 EPG", "https://example.com/epg.xml")
        .await
        .unwrap();
    let (claimed, token) = s.claim_epg_source_sync(epg.id).await.unwrap();
    assert!(claimed);
    let token = token.unwrap();
    assert!(!s
        .update_epg_source_sync_claimed(epg.id, "wrong-token", "ok")
        .await
        .unwrap());
    assert!(s
        .update_epg_source_sync_claimed(epg.id, &token, "ok")
        .await
        .unwrap());
    assert!(s.claim_epg_source_sync(epg.id).await.unwrap().0);
}

/// v0.1.17：并发租约获取（循环重试路径）只建一个实例。
/// 自建 Arc<Store>（Fixture 的 Store 不能移出带 Drop 的 Fixture）。
#[tokio::test]
async fn concurrent_acquire_lease_yields_single_instance() {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = std::env::temp_dir().join(format!(
        "iptv-store-test-lease-{}-{}.db",
        std::process::id(),
        n
    ));
    let url = format!("sqlite://{}?mode=rwc", path.display());
    let s = std::sync::Arc::new(Store::connect(&url).await.unwrap());
    s.migrate().await.unwrap();
    let user = s.create_user(&user_req("lease-user"), None).await.unwrap();
    let channel = s
        .create_channel(&channel_req(
            "LeaseChan",
            "测试",
            "https://x.example/lease.m3u8",
        ))
        .await
        .unwrap();
    let version = user.subscription_token_version;
    let now = Utc::now();
    let mut handles = Vec::new();
    for _ in 0..16 {
        let store = s.clone();
        let (uid, cid) = (user.id, channel.id);
        handles.push(tokio::spawn(async move {
            store
                .acquire_playback_lease(uid, cid, "fp-1", version, None, "dev", None, None, now)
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
    assert_eq!(instances.len(), 1);
    assert_eq!(created, 1);
    let _ = std::fs::remove_file(&path);
}

/// v0.1.18 H2：半迁移的 V13（MySQL 上中途被杀的形态：4 列只加了 1 列、
/// 3 索引一个没建，版本 13 未记录）上 `migrate()` 必须成功——V13 幂等
/// 重跑 + V14 修复补齐，记 13、14；第二遍 `migrate()` 是空操作。
#[tokio::test]
async fn v14_repairs_half_applied_v13() {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = std::env::temp_dir().join(format!(
        "iptv-store-v14-half-v13-{}-{}.db",
        std::process::id(),
        n
    ));
    let url = format!("sqlite://{}?mode=rwc", path.display());
    let store = Store::connect(&url).await.expect("connect sqlite");
    // 最小形态的半迁移库：版本表已建、1–12 已记；V13 只加了 1 列。
    sqlx::query(
        "CREATE TABLE schema_migrations (version BIGINT PRIMARY KEY, applied_at BIGINT NOT NULL)",
    )
    .execute(store.pool())
    .await
    .unwrap();
    for v in 1..=12i64 {
        sqlx::query("INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)")
            .bind(v)
            .bind(1i64)
            .execute(store.pool())
            .await
            .unwrap();
    }
    for ddl in [
        // v0.1.27 schema 标记断言要求 V12 关键件在位（真实
        // 1-12 已记的库必然有），fixture 同步补齐。
        "CREATE TABLE app_user (id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT, subscription_token TEXT, subscription_token_version BIGINT, email TEXT, email_normalized TEXT)",
        "CREATE UNIQUE INDEX uq_app_user_username ON app_user(username)",
        "CREATE UNIQUE INDEX uq_app_user_subscription_token ON app_user(subscription_token)",
        "CREATE TABLE playback_lease (id INTEGER PRIMARY KEY, user_id BIGINT, channel_id BIGINT, status TEXT, instance_uid TEXT, last_activity_at BIGINT)",
        "CREATE TABLE playlist_source (id INTEGER PRIMARY KEY)",
        "CREATE TABLE epg_source (id INTEGER PRIMARY KEY)",
        "CREATE TABLE audit_log (id INTEGER PRIMARY KEY, actor TEXT, action TEXT, created_at BIGINT NOT NULL)",
        "CREATE TABLE channel (id INTEGER PRIMARY KEY, status TEXT, visibility TEXT, sort_weight BIGINT, source_id BIGINT, group_title TEXT)",
        "CREATE TABLE playback_session (id INTEGER PRIMARY KEY, status TEXT, started_at BIGINT, token_id BIGINT, user_id BIGINT, client_fingerprint TEXT, charged_at BIGINT, charged_amount BIGINT, ended_at BIGINT, last_heartbeat_at BIGINT)",
        // B37-L2：verify 整表覆盖后 fixture 补齐其余表
        // （真实 1–12 已记的库必然有这些表）。
        "CREATE TABLE admin_permission (id INTEGER PRIMARY KEY, resource TEXT)",
        "CREATE TABLE admin_role (id INTEGER PRIMARY KEY)",
        "CREATE TABLE admin_user (id INTEGER PRIMARY KEY)",
        "CREATE TABLE channel_endpoint (id INTEGER PRIMARY KEY, channel_id BIGINT)",
        "CREATE TABLE channel_group (id INTEGER PRIMARY KEY)",
        "CREATE TABLE channel_group_map (id INTEGER PRIMARY KEY)",
        "CREATE TABLE channel_i18n (id INTEGER PRIMARY KEY)",
        "CREATE TABLE device_binding (id INTEGER PRIMARY KEY)",
        "CREATE TABLE epg_channel_map (id INTEGER PRIMARY KEY)",
        "CREATE TABLE epg_program (id INTEGER PRIMARY KEY, channel_id BIGINT, start_at BIGINT, stop_at BIGINT)",
        "CREATE TABLE epg_program_i18n (id INTEGER PRIMARY KEY)",
        "CREATE TABLE i18n_override (id INTEGER PRIMARY KEY)",
        "CREATE TABLE login_ticket (id INTEGER PRIMARY KEY)",
        "CREATE TABLE plan (id INTEGER PRIMARY KEY)",
        "CREATE TABLE playback_event (id INTEGER PRIMARY KEY, token_id BIGINT, user_id BIGINT, created_at BIGINT)",
        "CREATE TABLE point_charge (id INTEGER PRIMARY KEY, user_id BIGINT, created_at BIGINT)",
        "CREATE TABLE portal_session (id INTEGER PRIMARY KEY, token_id BIGINT, user_id BIGINT, expires_at BIGINT, revoked_at BIGINT)",
        "CREATE TABLE subscription (id INTEGER PRIMARY KEY, user_id BIGINT)",
        "CREATE TABLE sync_diff (id INTEGER PRIMARY KEY)",
        "CREATE TABLE sync_job (id INTEGER PRIMARY KEY, source_id BIGINT, status TEXT)",
        "CREATE TABLE sync_log (id INTEGER PRIMARY KEY, source_id BIGINT, started_at BIGINT)",
        "CREATE TABLE system_setting (setting_key TEXT PRIMARY KEY, setting_value TEXT, updated_at BIGINT)",
        "CREATE TABLE upload_task (id INTEGER PRIMARY KEY)",
        "CREATE TABLE user_token (id INTEGER PRIMARY KEY, user_id BIGINT)",
    ] {
        sqlx::query(ddl).execute(store.pool()).await.unwrap();
    }
    sqlx::query("ALTER TABLE playlist_source ADD COLUMN sync_claim_token VARCHAR(64)")
        .execute(store.pool())
        .await
        .unwrap();

    store
        .migrate()
        .await
        .expect("migrate repairs half-applied V13");
    // V13 的 4 列 + H1 列全部就位。
    for (table, column) in [
        ("playlist_source", "sync_claim_token"),
        ("playlist_source", "sync_claimed_at"),
        ("epg_source", "sync_claim_token"),
        ("epg_source", "sync_claimed_at"),
        ("app_user", "play_credential_version"),
    ] {
        assert!(
            sqlite_column_exists(&store, table, column).await,
            "V14 repair should have added {table}.{column}"
        );
    }
    // V13 的 3 个索引全部就位。
    for idx in [
        "idx_audit_log_created_at",
        "idx_channel_status_vis_weight",
        "idx_playback_session_status_started",
    ] {
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?",
        )
        .bind(idx)
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert_eq!(n, 1, "index {idx} should exist after V14 repair");
    }
    // H1 列带 NOT NULL DEFAULT 1：新行不写该列即得 1。
    sqlx::query("INSERT INTO app_user (id) VALUES (1)")
        .execute(store.pool())
        .await
        .unwrap();
    let v: i64 = sqlx::query_scalar("SELECT play_credential_version FROM app_user WHERE id = 1")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(v, 1);
    // 13、14 已记；第二遍 migrate 是空操作。
    let versions: Vec<i64> =
        sqlx::query_scalar("SELECT version FROM schema_migrations ORDER BY version ASC")
            .fetch_all(store.pool())
            .await
            .unwrap();
    assert!(versions.contains(&13));
    assert!(versions.contains(&14));
    store.migrate().await.expect("second migrate after V14");
    let _ = std::fs::remove_file(&path);
}

async fn sqlite_column_exists(store: &Store, table: &str, column: &str) -> bool {
    use sqlx::Row;
    let rows = sqlx::query(&format!("PRAGMA table_info({table})"))
        .fetch_all(store.pool())
        .await
        .unwrap();
    rows.iter()
        .any(|r| r.try_get::<String, _>("name").ok().as_deref() == Some(column))
}

/// v0.1.18 M1：`cleanup_expired_records` 按保留期清理 playback_event
/// 与 sync_log（分批删）；sync_log 每个源保留最近 5 行供排障。
#[tokio::test]
async fn cleanup_expired_records_cleans_logs_with_keep_recent() {
    let fx = setup().await;
    let s = &fx.store;
    let old = Utc::now() - Duration::days(100);
    let now = Utc::now();
    // playback_event：3 行 100 天前 → 全删。
    for i in 0..3i64 {
        sqlx::query(
            "INSERT INTO playback_event (session_uid, user_id, channel_id, event_type, detail, created_at) VALUES (?, ?, ?, 'start', '{}', ?)",
        )
        .bind(format!("sess-{i}"))
        .bind(1i64)
        .bind(1i64)
        .bind(old.timestamp())
        .execute(s.pool())
        .await
        .unwrap();
    }
    // sync_log 源 1：7 行 100 天前 + 1 行现在 → 保留最近 5 行，
    // 删最旧的 3 行；源 2：1 行 100 天前 → 是该源最新 1 行，保留。
    for i in 0..7i64 {
        sqlx::query(
            "INSERT INTO sync_log (source_id, started_at, finished_at, status, added, updated, removed, error) VALUES (?, ?, ?, 'ok', 0, 0, 0, NULL)",
        )
        .bind(1i64)
        .bind(old.timestamp() + i)
        .bind(old.timestamp() + i)
        .execute(s.pool())
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO sync_log (source_id, started_at, finished_at, status, added, updated, removed, error) VALUES (1, ?, ?, 'ok', 0, 0, 0, NULL)",
    )
    .bind(now.timestamp())
    .bind(now.timestamp())
    .execute(s.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO sync_log (source_id, started_at, finished_at, status, added, updated, removed, error) VALUES (2, ?, ?, 'ok', 0, 0, 0, NULL)",
    )
    .bind(old.timestamp())
    .bind(old.timestamp())
    .execute(s.pool())
    .await
    .unwrap();

    let outcome = s
        .cleanup_expired_records(now, now - Duration::days(90))
        .await
        .unwrap();
    assert_eq!(outcome.playback_events, 3);
    assert_eq!(outcome.sync_logs, 3);
    let events: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM playback_event")
        .fetch_one(s.pool())
        .await
        .unwrap();
    assert_eq!(events, 0);
    let logs1: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sync_log WHERE source_id = 1")
        .fetch_one(s.pool())
        .await
        .unwrap();
    assert_eq!(logs1, 5);
    let logs2: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sync_log WHERE source_id = 2")
        .fetch_one(s.pool())
        .await
        .unwrap();
    assert_eq!(logs2, 1);
}
