//! Store 契约测试（开发文档 §16 数据库验收）：同一套 Store 方法在
//! PostgreSQL / MySQL 上跑通。由 CI 的 contract-postgres / contract-mysql
//! job 触发（DATABASE_URL 由 job 注入）；本地跑：
//!   DATABASE_URL=postgres://iptv:iptv@127.0.0.1:5432/iptv cargo test -p iptv-store --test contract
//!
//! v0.1.14 覆盖账号、订阅 Token、公开频道、用户绑定播放租约与首分片
//! 积分扣费。单个测试内顺序执行（多测试并行会共享同一库，互相干扰）。
// 作者: Passwd Word
use chrono::Utc;
use iptv_dto::{
    CreateChannelRequest, CreateSourceRequest, CreateUserRequest, OnMissing, PageQuery,
};
use iptv_store::{ChargeOutcome, Store};

fn channel_req(name: &str, group: &str, url: &str) -> CreateChannelRequest {
    CreateChannelRequest {
        tvg_id: Some(name.to_string()),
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
async fn contract_core() {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        eprintln!("跳过 contract 测试：未设置 DATABASE_URL（CI 的 contract job 会注入）");
        return;
    };
    let store = Store::connect(&url).await.expect("connect");
    store.migrate().await.expect("migrate");
    // 契约库可能被重复使用；唯一后缀避免 username/email/tvg 撞键。
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let username = format!("contract{suffix}");

    // 账号 + 订阅 Token 往返：列表视图脱敏，内部账号视图才有明文。
    let user = store
        .create_user(
            &CreateUserRequest {
                username: Some(username.clone()),
                password: None,
                display_name: "Contract User".to_string(),
                email: Some(format!("{username}@example.com")),
                phone: None,
                plan_id: None,
                locale: Some("zh-Hans-CN".to_string()),
                remark: None,
                expires_at: None,
                points_balance: Some(2),
            },
            Some("argon2id-contract-hash"),
        )
        .await
        .unwrap();
    assert_eq!(user.username.as_deref(), Some(username.as_str()));
    assert!(user.has_password);
    assert!(!user.account_setup_required);
    assert!(!user.subscription_token_masked.is_empty());
    let account = store.get_user_account(user.id).await.unwrap().unwrap();
    assert_eq!(
        account.password_hash.as_deref(),
        Some("argon2id-contract-hash")
    );
    assert_eq!(account.subscription_token.len(), 32);
    assert_ne!(user.subscription_token_masked, account.subscription_token);
    assert_eq!(
        store
            .find_user_by_username(&username.to_uppercase())
            .await
            .unwrap()
            .unwrap()
            .user
            .id,
        user.id
    );
    assert_eq!(
        store
            .find_user_account_by_email(&format!("{}@EXAMPLE.COM", username.to_uppercase()))
            .await
            .unwrap()
            .unwrap()
            .user
            .id,
        user.id
    );
    assert_eq!(
        store
            .find_user_by_subscription_token(&account.subscription_token)
            .await
            .unwrap()
            .unwrap()
            .user
            .id,
        user.id
    );

    // 订阅源 + 频道 upsert：新增 → 元数据变更（同 URL 改名）。
    let source = store
        .create_source(&CreateSourceRequest {
            name: format!("contract-{suffix}"),
            url: Some(format!("https://x.example/{suffix}.m3u")),
            sync_interval_sec: None,
            http_headers: None,
            epg_url: None,
            on_missing: Some(OnMissing::Disable),
            auto_enable_new: Some(true),
            enabled: Some(true),
        })
        .await
        .unwrap();
    let channel_name = format!("CCTV-{suffix}");
    let channel_url = format!("https://x.example/{suffix}.m3u8");
    let c1 = store
        .create_channel(&channel_req(&channel_name, "央视", &channel_url))
        .await
        .unwrap();
    let outcome = store
        .upsert_channels(
            source.id,
            vec![iptv_m3u::NormalizedChannel {
                tvg_id: Some(channel_name.clone()),
                name: format!("{channel_name} 综合"),
                logo: None,
                group: Some("央视".into()),
                url: channel_url,
                catchup: None,
                catchup_source: None,
                vlc_opts: Vec::new(),
                kodi_props: Vec::new(),
            }],
        )
        .await
        .unwrap();
    // 中21：手工频道被订阅同 tvg_id 命中整条跳过，不改写。
    assert_eq!(
        (outcome.added, outcome.updated, outcome.removed),
        (0, 0, 0),
        "跨源/手工频道应跳过不改写"
    );

    // 订阅/频道列表只看 active/public，不看套餐、分组授权或订阅 Token。
    let page = store
        .list_public_channels(&PageQuery::default(), None)
        .await
        .unwrap();
    assert!(page.total >= 1, "公开频道列表为空");
    assert!(page.items.iter().any(|c| c.id == c1.id));
    assert!(store.get_public_channel(c1.id).await.unwrap().is_some());

    // 用户绑定播放租约：同指纹续接同一实例，首分片只扣一次。
    let now = Utc::now();
    let lease = store
        .acquire_playback_lease(
            user.id,
            c1.id,
            "contract-fingerprint",
            account.user.subscription_token_version,
            Some("auto"),
            "contract-device",
            Some("127.0.0.1"),
            Some("ContractPlayer/1.0"),
            now,
        )
        .await
        .unwrap();
    assert!(lease.created);
    let resumed = store
        .acquire_playback_lease(
            user.id,
            c1.id,
            "contract-fingerprint",
            account.user.subscription_token_version,
            Some("auto"),
            "contract-device",
            Some("127.0.0.1"),
            Some("ContractPlayer/1.0"),
            now,
        )
        .await
        .unwrap();
    assert!(!resumed.created);
    assert_eq!(resumed.instance_uid, lease.instance_uid);
    assert_eq!(
        store
            .charge_playback_instance(
                &lease.instance_uid,
                user.id,
                c1.id,
                account.user.subscription_token_version,
                1,
                Utc::now(),
            )
            .await
            .unwrap(),
        ChargeOutcome::Charged
    );
    assert_eq!(
        store
            .charge_playback_instance(
                &lease.instance_uid,
                user.id,
                c1.id,
                account.user.subscription_token_version,
                1,
                Utc::now(),
            )
            .await
            .unwrap(),
        ChargeOutcome::AlreadyCharged
    );
    assert_eq!(
        store
            .get_user(user.id)
            .await
            .unwrap()
            .unwrap()
            .points_balance,
        1
    );
    assert!(store
        .heartbeat_session(user.id, &lease.instance_uid, Utc::now())
        .await
        .unwrap());
    assert!(store
        .end_session(user.id, &lease.instance_uid, Utc::now(), "ended")
        .await
        .unwrap());
    assert!(store
        .get_playback_session(&lease.instance_uid)
        .await
        .unwrap()
        .unwrap()
        .ended_at
        .is_some());

    // 审计 + 设置往返。
    store
        .write_audit(&iptv_store::NewAuditLog {
            actor: format!("user:{}", user.id),
            actor_role: None,
            action: "contract.check".into(),
            object_type: "channel".into(),
            object_id: c1.id.to_string(),
            before_json: None,
            after_json: None,
            ip_address: None,
        })
        .await
        .unwrap();
    assert!(!store
        .list_audit(None, None, None, None, &PageQuery::default())
        .await
        .unwrap()
        .items
        .is_empty());
    assert_eq!(
        store.get_setting("default_locale").await.unwrap().unwrap(),
        serde_json::json!("zh-Hans-CN")
    );
}
