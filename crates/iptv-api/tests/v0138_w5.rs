//! v0.1.38 跨界收尾回归（工人5，API 侧）：管理员建/改
//! 用户邮箱 ASCII、删同步中源 409、审计导出流式、
//! admin 审计 IP 带 peer 不采信公网伪造转发头。
//! 直接调 handler，DB 用临时文件 SQLite 库。
// 作者: Passwd Word

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::Json;
use iptv_api::handlers::admin;
use iptv_api::{AdminAuth, AppState, Config};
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
    let path =
        std::env::temp_dir().join(format!("iptv-api-v0138w5-{}-{}.db", std::process::id(), n));
    let _ = std::fs::remove_file(&path);
    let config = Config {
        database_url: format!("sqlite://{}?mode=rwc", path.display()),
        play_secret: "test-play-secret-0123456789abcdef".to_string(),
        admin_secret: "test-admin-secret-0123456789abcdef".to_string(),
        portal_base_url: "http://127.0.0.1:8081".to_string(),
        bind_addr: "127.0.0.1:0".to_string(),
        cors_origins: vec![],
    };
    let state = Arc::new(AppState::new(config).await.expect("AppState::new"));
    Fixture { state, path }
}

fn super_admin(peer: Option<std::net::SocketAddr>) -> AdminAuth {
    AdminAuth {
        admin_id: 1,
        username: "root".to_string(),
        role: AdminRole::SuperAdmin,
        peer,
    }
}

fn user_req(name: &str, email: Option<&str>) -> CreateUserRequest {
    CreateUserRequest {
        username: Some(name.to_string()),
        password: None,
        display_name: name.to_string(),
        email: email.map(|v| v.to_string()),
        phone: None,
        plan_id: None,
        locale: None,
        remark: None,
        expires_at: None,
        points_balance: None,
    }
}

/// A37-M2：管理员建/改用户非 ASCII 邮箱拒绝，ASCII 放行。
#[tokio::test]
async fn admin_user_email_ascii_only() {
    let fx = setup().await;
    let state = fx.state.clone();
    let err = admin::create_user(
        State(state.clone()),
        super_admin(None),
        HeaderMap::new(),
        Json(serde_json::to_value(user_req("w5-non-ascii", Some("admịn@example.com"))).unwrap()),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::ValidationFailed);

    let user = admin::create_user(
        State(state.clone()),
        super_admin(None),
        HeaderMap::new(),
        Json(serde_json::to_value(user_req("w5-ascii", Some("admin@example.com"))).unwrap()),
    )
    .await
    .unwrap()
    .0
    .data
    .unwrap();

    let err = admin::update_user(
        State(state.clone()),
        super_admin(None),
        HeaderMap::new(),
        Path(user.id),
        Json(UpdateUserRequest {
            username: None,
            display_name: None,
            email: Some("admịn@example.com".to_string()),
            phone: None,
            plan_id: None,
            status: None,
            locale: None,
            remark: None,
            expires_at: None,
            points_delta: None,
            clear_email: false,
            clear_plan: false,
            clear_expires_at: false,
            theme: None,
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::ValidationFailed);
}

/// B37-L17：删同步中源回 409 Conflict，不再 500。
#[tokio::test]
async fn delete_syncing_source_conflict() {
    let fx = setup().await;
    let state = fx.state.clone();
    let source = state
        .store
        .create_source(&CreateSourceRequest {
            name: "w5-source".to_string(),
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
    sqlx::query(
        "UPDATE playlist_source SET last_status = 'syncing', sync_claimed_at = ? WHERE id = ?",
    )
    .bind(chrono::Utc::now().timestamp())
    .bind(source.id)
    .execute(state.store.pool())
    .await
    .unwrap();
    let err = admin::delete_source(
        State(state.clone()),
        super_admin(None),
        HeaderMap::new(),
        Path(source.id),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::Conflict);
    assert_eq!(err.code.http_status(), 409);
}

/// A37-L12：审计导出流式逐批下发，行数完整且导出审计落库。
#[tokio::test]
async fn audit_export_streaming() {
    let fx = setup().await;
    let state = fx.state.clone();
    for i in 0..250 {
        state
            .store
            .write_audit(&iptv_store::NewAuditLog {
                actor: "root".to_string(),
                actor_role: Some("SuperAdmin".to_string()),
                action: format!("w5.export.{i}"),
                object_type: "user".to_string(),
                object_id: i.to_string(),
                before_json: None,
                after_json: None,
                ip_address: None,
            })
            .await
            .unwrap();
    }
    let resp = admin::export_audit(
        State(state.clone()),
        super_admin(None),
        HeaderMap::new(),
        Query(admin::AuditQuery {
            actor: Some("root".to_string()),
            action: None,
            from: None,
            to: None,
            page: 1,
            page_size: 20,
        }),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024 * 1024)
        .await
        .unwrap();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(text.starts_with("id,created_at,actor,"));
    assert_eq!(text.lines().count(), 251, "表头 + 250 行");
    // 导出审计在流任务收尾写，轮询等落库。
    let mut total = 0;
    for _ in 0..50 {
        total = state
            .store
            .list_audit(
                None,
                Some("audit.export"),
                None,
                None,
                &PageQuery::default(),
            )
            .await
            .unwrap()
            .total;
        if total >= 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(total, 1, "导出本身须写审计");
}

/// A37-L5：公网对端伪造 XFF 不进 admin 审计 IP。
#[tokio::test]
async fn admin_audit_ip_uses_peer() {
    let fx = setup().await;
    let state = fx.state.clone();
    let peer: std::net::SocketAddr = "203.0.113.9:12345".parse().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert("x-forwarded-for", "1.2.3.4".parse().unwrap());
    let _ = admin::create_user(
        State(state.clone()),
        super_admin(Some(peer)),
        headers,
        Json(serde_json::to_value(user_req("w5-peer", None)).unwrap()),
    )
    .await
    .unwrap();
    let logs = state
        .store
        .list_audit(None, Some("user.create"), None, None, &PageQuery::default())
        .await
        .unwrap();
    assert_eq!(logs.items.len(), 1);
    assert_eq!(
        logs.items[0].ip_address.as_deref(),
        Some("203.0.113.9"),
        "公网对端转发头不得伪造审计 IP"
    );
}
