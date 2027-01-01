//! v0.1.20 后端修复批回归（API 层）：H-2 角色×端点权限矩阵、
//! H-3 清单预认证限流/统一错误、H-4 订阅 Token 失败限流、
//! audit_retention_days 等数值键限幅、改密验密限流、批量 ID 上限。
//! 直接调 handler（同 v0119_backend 模式）。
// 作者: Passwd Word

use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue};
use axum::Json;
use chrono::Utc;
use iptv_api::handlers::{admin, me};
use iptv_api::proxy::{self, PlayQuery};
use iptv_api::{AdminAuth, AppState, Config, PortalAuth};
use iptv_dto::*;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    state: Arc<AppState>,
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
    let path = std::env::temp_dir().join(format!("iptv-api-v0120-{}-{}.db", std::process::id(), n));
    let config = Config {
        database_url: format!("sqlite://{}?mode=rwc", path.display()),
        play_secret: "test-play-secret".to_string(),
        admin_secret: "test-admin-secret".to_string(),
        portal_base_url: "http://127.0.0.1:8081".to_string(),
        bind_addr: "127.0.0.1:0".to_string(),
        cors_origins: vec![],
    };
    let state = Arc::new(AppState::new(config).await.expect("AppState::new"));
    Fixture { state, path }
}

fn admin(role: AdminRole) -> AdminAuth {
    AdminAuth {
        admin_id: 1,
        username: "tester".to_string(),
        role,
        peer: None,
    }
}

fn headers_ip(ip: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert("x-forwarded-for", HeaderValue::from_str(ip).unwrap());
    h
}

async fn make_user(state: &Arc<AppState>, username: &str) -> AppUser {
    let hash = iptv_auth::hash_password("password-123").unwrap();
    state
        .store
        .create_user(
            &CreateUserRequest {
                username: Some(username.to_string()),
                password: None,
                display_name: username.to_string(),
                email: Some(format!("{username}@example.com")),
                phone: Some("13800000000".to_string()),
                plan_id: None,
                locale: Some("zh-Hans-CN".to_string()),
                remark: Some("内部备注".to_string()),
                expires_at: None,
                points_balance: Some(100),
            },
            Some(&hash),
        )
        .await
        .unwrap()
}

/// H-2：角色×端点矩阵——Support/Readonly 不可读 PII 与上游 URL，
/// Operator/SuperAdmin 可读；Support 无源读权限（403）。
#[tokio::test]
async fn role_matrix_pii_and_upstream_urls() {
    let fx = setup().await;
    let state = fx.state.clone();
    let user = make_user(&state, "matrix-user").await;
    let channel = state
        .store
        .create_channel(&CreateChannelRequest {
            tvg_id: Some("matrix.cn".to_string()),
            name: "Matrix".to_string(),
            display_name: None,
            logo_url: None,
            group_title: None,
            language: None,
            country: None,
            play_url: "https://upstream.example/live.m3u8?token=upstream-secret".to_string(),
            backup_url: None,
            protocol: None,
            sort_weight: None,
            visibility: None,
        })
        .await
        .unwrap();
    state
        .store
        .create_source(&CreateSourceRequest {
            name: "matrix-source".to_string(),
            url: Some("https://source.example/list.m3u?token=source-secret".to_string()),
            sync_interval_sec: None,
            http_headers: Some(serde_json::json!({"Authorization": "Bearer header-secret"})),
            epg_url: Some("https://source.example/epg.xml?token=epg-secret".to_string()),
            on_missing: Some(OnMissing::Disable),
            auto_enable_new: Some(true),
            enabled: Some(true),
        })
        .await
        .unwrap();
    state
        .store
        .create_epg_source("matrix-epg", "https://epg.example/x.xml?token=epg-secret")
        .await
        .unwrap();

    for role in [
        AdminRole::SuperAdmin,
        AdminRole::Operator,
        AdminRole::Support,
        AdminRole::Readonly,
    ] {
        let privileged = matches!(role, AdminRole::SuperAdmin | AdminRole::Operator);
        // 用户列表/详情 PII。
        let page = admin::list_users(
            State(state.clone()),
            admin(role.clone()),
            Query(PageQuery {
                page: 1,
                page_size: 20,
                q: None,
            }),
        )
        .await
        .unwrap()
        .0
        .data
        .unwrap();
        let listed = page.items.iter().find(|u| u.id == user.id).unwrap();
        let detail = admin::get_user(State(state.clone()), admin(role.clone()), Path(user.id))
            .await
            .unwrap()
            .0
            .data
            .unwrap();
        for u in [listed, &detail] {
            if privileged {
                assert_eq!(
                    u.email.as_deref(),
                    Some("matrix-user@example.com"),
                    "{role:?}"
                );
                assert_eq!(u.phone.as_deref(), Some("13800000000"), "{role:?}");
                assert_eq!(u.remark.as_deref(), Some("内部备注"), "{role:?}");
                assert_eq!(u.points_balance, 100, "{role:?}");
            } else {
                assert_eq!(u.email, None, "{role:?} must not read email");
                assert_eq!(u.phone, None, "{role:?} must not read phone");
                assert_eq!(u.remark, None, "{role:?} must not read remark");
                assert_eq!(u.points_balance, 0, "{role:?} must not read points");
                assert_eq!(u.subscription_token_masked, "****", "{role:?}");
            }
        }
        // 频道端点 URL：低权限 403，高权限明文。
        let endpoints = admin::list_channel_endpoints(
            State(state.clone()),
            admin(role.clone()),
            Path(channel.id),
        )
        .await;
        if privileged {
            let eps = endpoints.unwrap().0.data.unwrap();
            assert!(
                eps.iter().any(|e| e.url.contains("upstream-secret")),
                "{role:?}"
            );
        } else {
            assert_eq!(
                endpoints.expect_err("low role endpoints").code,
                ErrorCode::Forbidden,
                "{role:?}"
            );
        }
        // 订阅源：Support 403；Readonly 脱敏；Operator+ 明文。
        let sources = admin::list_sources(State(state.clone()), admin(role.clone())).await;
        match role {
            AdminRole::Support => {
                assert_eq!(
                    sources.expect_err("support sources").code,
                    ErrorCode::Forbidden
                );
            }
            AdminRole::Readonly => {
                let list = sources.unwrap().0.data.unwrap();
                let src = &list[0];
                assert_eq!(src.url.as_deref(), Some("***"));
                assert_eq!(src.epg_url.as_deref(), Some("***"));
                assert_eq!(src.http_headers, serde_json::json!({}));
            }
            _ => {
                let list = sources.unwrap().0.data.unwrap();
                assert!(list[0].url.as_deref().unwrap().contains("source-secret"));
                assert!(list[0].http_headers.to_string().contains("header-secret"));
            }
        }
        // EPG 源同款。
        let epg_sources = admin::list_epg_sources(State(state.clone()), admin(role.clone())).await;
        match role {
            AdminRole::Support => {
                assert_eq!(
                    epg_sources.expect_err("support epg").code,
                    ErrorCode::Forbidden
                );
            }
            AdminRole::Readonly => {
                assert_eq!(epg_sources.unwrap().0.data.unwrap()[0].url, "***");
            }
            _ => {
                assert!(epg_sources.unwrap().0.data.unwrap()[0]
                    .url
                    .contains("epg-secret"));
            }
        }
        // 会话列表：Readonly 无权，Support 可看（IP 脱敏路径）。
        let sessions = admin::list_sessions(
            State(state.clone()),
            admin(role.clone()),
            Query(PageQuery {
                page: 1,
                page_size: 20,
                q: None,
            }),
        )
        .await;
        if role == AdminRole::Readonly {
            assert_eq!(
                sessions.expect_err("readonly sessions").code,
                ErrorCode::Forbidden
            );
        } else {
            assert!(sessions.is_ok(), "{role:?} sessions");
        }
    }
}

/// audit_retention_days 同款校验 + 限幅表补齐数值键 + 整批先校验。
#[tokio::test]
async fn settings_numeric_ranges_cover_all_keys() {
    let fx = setup().await;
    let state = fx.state.clone();
    let super_admin = || admin(AdminRole::SuperAdmin);
    for (name, req) in [
        (
            "audit 0",
            UpdateSettingsRequest {
                audit_retention_days: Some(0),
                ..Default::default()
            },
        ),
        (
            "audit -1",
            UpdateSettingsRequest {
                audit_retention_days: Some(-1),
                ..Default::default()
            },
        ),
        (
            "audit 3651",
            UpdateSettingsRequest {
                audit_retention_days: Some(3651),
                ..Default::default()
            },
        ),
        (
            "heartbeat 0",
            UpdateSettingsRequest {
                heartbeat_interval_sec: Some(0),
                ..Default::default()
            },
        ),
        (
            "heartbeat huge",
            UpdateSettingsRequest {
                heartbeat_interval_sec: Some(i64::MAX),
                ..Default::default()
            },
        ),
        (
            "session 0",
            UpdateSettingsRequest {
                session_timeout_sec: Some(0),
                ..Default::default()
            },
        ),
        (
            "alert 0",
            UpdateSettingsRequest {
                alert_threshold_failed_syncs: Some(0),
                ..Default::default()
            },
        ),
        (
            "alert 101",
            UpdateSettingsRequest {
                alert_threshold_failed_syncs: Some(101),
                ..Default::default()
            },
        ),
    ] {
        let err = admin::update_settings(
            State(state.clone()),
            super_admin(),
            HeaderMap::new(),
            Json(req),
        )
        .await
        .expect_err(name);
        assert_eq!(err.code, ErrorCode::ValidationFailed, "{name}");
    }
    // 合法值通过并写库。
    let _ = admin::update_settings(
        State(state.clone()),
        super_admin(),
        HeaderMap::new(),
        Json(UpdateSettingsRequest {
            audit_retention_days: Some(365),
            heartbeat_interval_sec: Some(30),
            session_timeout_sec: Some(90),
            alert_threshold_failed_syncs: Some(3),
            ..Default::default()
        }),
    )
    .await
    .unwrap();
    assert_eq!(
        state.store.get_setting_i64("audit_retention_days").await,
        365
    );
    // 整批先校验：合法键 + 非法键同批时合法键也不生效。
    let err = admin::update_settings(
        State(state.clone()),
        super_admin(),
        HeaderMap::new(),
        Json(UpdateSettingsRequest {
            audit_retention_days: Some(30),
            log_retention_days: Some(0),
            ..Default::default()
        }),
    )
    .await
    .expect_err("mixed batch must fail");
    assert_eq!(err.code, ErrorCode::ValidationFailed);
    assert_eq!(
        state.store.get_setting_i64("audit_retention_days").await,
        365,
        "valid key in rejected batch must not stick"
    );
}

/// 批量 ID 上限：handler 层超限 422。
#[tokio::test]
async fn batch_channel_ids_capped_at_handler() {
    let fx = setup().await;
    let state = fx.state.clone();
    let over: Vec<i64> = (0..=(MAX_BATCH_CHANNEL_IDS as i64)).collect();
    let err = admin::batch_move_channels(
        State(state.clone()),
        admin(AdminRole::Operator),
        HeaderMap::new(),
        Json(BatchMoveChannelsRequest {
            channel_ids: over.clone(),
            group_title: None,
            source_id: None,
            q: None,
            target_group: "组".to_string(),
        }),
    )
    .await
    .expect_err("over-limit move");
    assert_eq!(err.code, ErrorCode::ValidationFailed);
    let err = admin::batch_delete_channels(
        State(state.clone()),
        admin(AdminRole::Operator),
        HeaderMap::new(),
        Json(BatchDeleteChannelsRequest {
            channel_ids: over,
            group_title: None,
            source_id: None,
            q: None,
        }),
    )
    .await
    .expect_err("over-limit delete");
    assert_eq!(err.code, ErrorCode::ValidationFailed);
}

/// H-4/中2（v0.1.27）：无效订阅 Token 记 IP 失败桶，桶满
/// 后失败响应 429（合法 Token 不受桶拦截）；换 IP 不受影响。
#[tokio::test]
async fn subscription_token_failures_are_rate_limited() {
    let fx = setup().await;
    let state = fx.state.clone();
    for i in 0..29 {
        let err = me::subscription_m3u(
            State(state.clone()),
            ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 40000))),
            Path(format!("badtoken{i}.m3u")),
            headers_ip("203.0.113.7"),
        )
        .await
        .expect_err("invalid token");
        assert_eq!(err.code, ErrorCode::NotFound, "attempt {i}");
    }
    let err = me::subscription_m3u(
        State(state.clone()),
        ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 40000))),
        Path("badtoken-final.m3u".to_string()),
        headers_ip("203.0.113.7"),
    )
    .await
    .expect_err("rate limited");
    assert_eq!(err.code, ErrorCode::RateLimited);
    // 另一 IP 仍可尝试（失败桶按 IP 隔离）。
    let err = me::subscription_m3u(
        State(state.clone()),
        ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 40000))),
        Path("badtoken-other.m3u".to_string()),
        headers_ip("203.0.113.8"),
    )
    .await
    .expect_err("other ip invalid token");
    assert_eq!(err.code, ErrorCode::NotFound);
}

/// H-3：清单验签失败统一错误防枚举（不存在用户/停用用户/坏签名
/// 同码同文案），失败达上限后预认证 429。
#[tokio::test]
async fn manifest_preauth_unified_error_and_limit() {
    let fx = setup().await;
    let state = fx.state.clone();
    let suspended = make_user(&state, "suspended-manifest").await;
    state
        .store
        .update_user(
            suspended.id,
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
        .unwrap();
    let exp = Utc::now().timestamp() + 300;
    let attempt = |u: i64, cv: Option<i64>, ip: &'static str| {
        let state = state.clone();
        async move {
            proxy::proxy_manifest(
                State(state),
                ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 40000))),
                Path("1.m3u8".to_string()),
                headers_ip(ip),
                Query(PlayQuery {
                    u,
                    v: 1,
                    cv,
                    exp,
                    sig: "00".repeat(32),
                }),
            )
            .await
            .expect_err("invalid manifest must fail")
        }
    };
    // 带 cv：纯验签失败，不区分用户是否存在。
    let e_missing = attempt(999_999, Some(1), "198.51.100.1").await;
    let e_suspended = attempt(suspended.id, Some(1), "198.51.100.2").await;
    assert_eq!(e_missing.code, ErrorCode::SessionExpired);
    assert_eq!(e_missing.code, e_suspended.code);
    assert_eq!(e_missing.message, e_suspended.message);
    // 旧地址无 cv：查库失败同样统一（不存在 vs 停用不可区分）。
    let e_legacy_missing = attempt(999_999, None, "198.51.100.3").await;
    let e_legacy_suspended = attempt(suspended.id, None, "198.51.100.4").await;
    assert_eq!(e_legacy_missing.code, e_legacy_suspended.code);
    assert_eq!(e_legacy_missing.message, e_legacy_suspended.message);
    // 同 IP 失败达上限后 429（预认证桶在查库前拦截旧地址）。
    for _ in 0..30 {
        let _ = attempt(999_999, None, "198.51.100.9").await;
    }
    let e_limited = attempt(999_999, None, "198.51.100.9").await;
    assert_eq!(e_limited.code, ErrorCode::RateLimited);
}

/// 改密验密限流：错当前密码达上限后，连正确密码也被 429 挡在
/// Argon2 之前（per-user 桶）。
#[tokio::test]
async fn change_password_verify_is_rate_limited() {
    let fx = setup().await;
    let state = fx.state.clone();
    let user = make_user(&state, "pw-limit-user").await;
    let auth = || PortalAuth {
        user_id: user.id,
        session_id: 1,
        device_id: "dev".to_string(),
        locale: "zh-Hans-CN".to_string(),
    };
    // v0.1.36 A35-M2：改密尝试限流 user 5/分钟，先于验密失败桶触发。
    for i in 0..5 {
        let err = me::change_password(
            State(state.clone()),
            auth(),
            ConnectInfo("192.0.2.1:1234".parse().unwrap()),
            headers_ip("192.0.2.55"),
            Json(ChangePasswordRequest {
                current_password: Some(format!("wrong-{i}")),
                new_password: "new-password-123".to_string(),
            }),
        )
        .await
        .expect_err("wrong current password");
        assert_eq!(err.code, ErrorCode::Unauthorized, "attempt {i}");
    }
    let err = me::change_password(
        State(state.clone()),
        auth(),
        ConnectInfo("192.0.2.1:1234".parse().unwrap()),
        headers_ip("192.0.2.55"),
        Json(ChangePasswordRequest {
            current_password: Some("password-123".to_string()),
            new_password: "new-password-123".to_string(),
        }),
    )
    .await
    .expect_err("rate limited even with correct password");
    assert_eq!(err.code, ErrorCode::RateLimited);
}
