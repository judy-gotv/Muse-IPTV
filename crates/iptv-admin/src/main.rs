//! 管理后台二进制（开发文档 §5）。
//!
//! Leptos SSR + hydrate：`leptos_routes` + `shell()`；hydrate 产物由
//! cargo-leptos 构建（见 Dockerfile / release.yml），打进镜像与 Release
//! 包的 `site/`，运行时由 `LEPTOS_SITE_ROOT` 指向（默认 `target/site`）。
//! 输出名 `iptv-admin` 见 `crates/iptv-admin/Cargo.toml` 的
//! `[package.metadata.leptos]`（此前缺失导致 shell 引用空名的 /pkg/.js）。
//! 变更处理器是纯 Axum POST，无 hydrate 也能工作：管理员登录（Argon2 +
//! TOTP，服务端校验）、退出、语言切换、各资源的创建 / 删除 / 同步 / 下线；
//! 用户订阅 Token 仅经有权限管理员的专用页面查看。
//!
//! 登录成功后除转发后端 `iptv_admin_sid`（Path=/admin）外，另写一份 Path=/
//! 的同值 Cookie，供 hydrate 后的 server fn 请求使用（请求走 `/api/...`
//! 路径，否则带 Path=/admin 的 Cookie 不会被浏览器发送）；角色另写
//! `iptv_admin_role` Cookie，仅作前端展示用，服务端另行校验。
//!
//! 监听地址由 Leptos 配置决定（`LEPTOS_SITE_ADDR`，默认 127.0.0.1:3000）；
//! 后端地址 `IPTV_API_BASE`，默认 http://127.0.0.1:8080。
// 作者: Passwd Word

use axum::{
    extract::{Form, Multipart, Path, Query, RawForm, Request},
    http::{header, HeaderMap, Method, StatusCode},
    middleware::Next,
    response::{Html, IntoResponse, Json, Redirect, Response},
    routing::{get, post},
    Router,
};
use iptv_admin::{api_base, cookie_value, shell, App};
use iptv_design::design_tokens_css;
use leptos_axum::{generate_route_list, LeptosRoutes};
use serde::Deserialize;

#[tokio::main]
async fn main() {
    // 先读工作目录的 .env（不存在则忽略；已有环境变量优先，不会被覆盖）。
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    // m22：启动时读库装入 i18n 覆盖（与 API main.rs 同款；后台此前只在
    // 访问覆盖页的 server fn 里惰性装入，重启后失效。读库失败只记警告，
    // 不阻塞启动；无覆盖时 FTL 兜底）。
    load_i18n_overrides().await;
    // F42-L11/L10：覆盖表与系统语言设置周期刷新——后台
    // 改覆盖/默认语言后本进程 60 秒内生效，不再等重启。
    tokio::spawn(async {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            load_i18n_overrides().await;
        }
    });
    sweep_stale_temp_uploads();
    let conf = leptos::config::get_configuration(None).expect("leptos config");
    let leptos_options = conf.leptos_options;
    // 单端口部署时用专属变量定内部监听地址（.env 里门户/后台各写一行）；
    // 没设则回落到 Leptos 的 LEPTOS_SITE_ADDR（默认 127.0.0.1:3000）。
    let addr = std::env::var("IPTV_ADMIN_ADDR")
        .ok()
        .and_then(|s| s.parse::<std::net::SocketAddr>().ok())
        .unwrap_or(leptos_options.site_addr);
    let routes = generate_route_list(App);
    let app = Router::new()
        .route("/design.css", get(design_css))
        .route("/healthz", get(|| async { "ok" }))
        .route("/admin/login", post(login))
        .route("/admin/logout", post(logout))
        .route("/admin/locale", post(set_locale))
        .route("/admin/users", post(create_user))
        .route("/admin/users/{id}/update", post(update_user))
        .route("/admin/users/{id}/delete", post(delete_user))
        // v0.1.11：批量分发积分（给全部用户各加指定点数）。
        .route("/admin/users/points/distribute", post(distribute_points))
        .route(
            "/admin/users/{id}/password/reset",
            post(reset_user_password),
        )
        .route(
            "/admin/users/{id}/subscription-token/view",
            post(view_user_subscription_token),
        )
        .route(
            "/admin/users/{id}/subscription-token/reset",
            post(reset_user_subscription_token),
        )
        .route("/admin/channels", post(create_channel))
        .route("/admin/channels/{id}/update", post(update_channel))
        .route("/admin/channels/{id}/delete", post(delete_channel))
        .route("/admin/channels/batch-move", post(batch_move_channels))
        .route("/admin/channels/batch-delete", post(batch_delete_channels))
        .route("/admin/channels/import-groups", post(import_groups))
        .route("/admin/sources", post(create_source))
        // N-G3：本地 M3U 上传不限大小——axum Multipart 默认体限 2MB，
        // 不关掉时 >2MB 文件被截断成空/残缺还报成功；与 API 直连
        // 上传路由同款 disable。
        .route(
            "/admin/sources/upload",
            post(upload_m3u).layer(axum::extract::DefaultBodyLimit::disable()),
        )
        // M16：上传进度查询代理（浏览器轮询用，见 upload_task_status）。
        .route("/admin/upload-tasks/{id}", get(upload_task_status))
        .route("/admin/upload-progress/{id}", get(upload_progress_get))
        .route("/admin/sources/paste", post(paste_m3u))
        .route("/admin/sources/{id}/sync", post(trigger_sync))
        .route("/admin/sources/{id}/update", post(update_source))
        .route("/admin/sources/{id}/delete", post(delete_source))
        .route("/admin/groups", post(create_group))
        .route("/admin/groups/{id}/update", post(update_group))
        .route("/admin/groups/{id}/delete", post(delete_group))
        .route("/admin/epg/sources", post(create_epg_source))
        .route("/admin/epg/sources/{id}/update", post(update_epg_source))
        .route("/admin/epg/sources/{id}/delete", post(delete_epg_source))
        .route("/admin/epg/maps", post(upsert_epg_channel_map))
        .route("/admin/epg/maps/{id}/delete", post(delete_epg_channel_map))
        .route("/admin/sessions/{id}/kick", post(kick_session))
        .route("/admin/plans", post(create_plan))
        .route("/admin/plans/{id}/update", post(update_plan))
        .route("/admin/plans/{id}/delete", post(delete_plan))
        .route("/admin/admins", post(create_admin))
        .route("/admin/admins/{id}/update", post(update_admin))
        .route("/admin/admins/{id}/delete", post(delete_admin))
        .route("/admin/admins/{id}/reset-totp", post(reset_admin_totp))
        .route("/admin/settings", post(update_settings))
        .route(
            "/admin/settings/registration",
            post(update_registration_toggle),
        )
        .route("/admin/i18n-overrides", post(upsert_i18n_override))
        .route("/admin/i18n-overrides/delete", post(delete_i18n_override))
        .leptos_routes(&leptos_options, routes, {
            let leptos_options = leptos_options.clone();
            move || shell(leptos_options.clone())
        })
        // B4：leptos_routes 只注册 leptos 路由与 server fn，不带静态文件
        // 服务；/pkg/*.js 与 /pkg/*.wasm 必须由这个 fallback 经 ServeDir
        // 从 LEPTOS_SITE_ROOT 指出，否则 hydrate 产物永远 404（空体）。
        // N2-G2：自写 static_fallback 透传条件头让 304 生效（见下）。
        .fallback(static_fallback)
        // m14：所有 POST 先过 CSRF 中间件（浏览器→SSR 的第一道防线，
        // 见 `csrf_middleware`）；再由各 handler 把 token 转发给 API。
        .layer(axum::middleware::from_fn(csrf_middleware))
        .with_state(leptos_options);
    tracing::info!("admin listening on {addr}");
    let listener = tokio::net::TcpListener::bind(&addr).await.unwrap();
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await
    .unwrap();
}

/// 静态文件 fallback（N2-G2）：leptos_axum 的 `file_and_error_handler`
/// 只转发 `Accept-Encoding`、丢弃 `If-Modified-Since`/`If-None-Match`/
/// `Range`，wasm（14–20MB）过期后永远换不来 304、每次全量重下。
/// 自写 fallback：GET/HEAD 先经 ServeDir 透传全部请求头（条件头/
/// Range 原样），命中（含 304/206/416）直接回；未命中（404）或
/// 非 GET/HEAD 再走 ErrorHandler 渲染 shell 404 页，行为与原
/// `file_and_error_handler` 一致。
async fn static_fallback(
    axum::extract::State(options): axum::extract::State<leptos::config::LeptosOptions>,
    req: Request,
) -> Response {
    if matches!(*req.method(), Method::GET | Method::HEAD) {
        if let Some(res) =
            try_serve_static(&options.site_root, req.method(), req.uri(), req.headers()).await
        {
            return res;
        }
    }
    let handler = leptos_axum::ErrorHandler::new(shell, options);
    match tower::ServiceExt::oneshot(handler, req).await {
        Ok(res) => res.into_response(),
        Err(err) => match err {},
    }
}

/// ServeDir 透传全部请求头尝试静态文件（N2-G2）：命中（含
/// 304/206/416）回 Some，未命中 404 回 None 交 shell 渲染。
async fn try_serve_static(
    site_root: &str,
    method: &Method,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
) -> Option<Response> {
    let mut builder = axum::http::Request::builder()
        .method(method.clone())
        .uri(uri.clone());
    for (name, value) in headers.iter() {
        builder = builder.header(name, value);
    }
    let static_req = builder.body(axum::body::Body::empty()).ok()?;
    let svc = tower_http::services::ServeDir::new(site_root)
        .precompressed_gzip()
        .precompressed_br();
    let res = tower::ServiceExt::oneshot(svc, static_req).await.ok()?;
    if res.status() == StatusCode::NOT_FOUND {
        None
    } else {
        Some(res.into_response())
    }
}

/// m22：启动时把 `i18n_override` 表装入进程内覆盖表（与 API main.rs
/// 同款；`DATABASE_URL` 未设时默认 `sqlite://iptv.db`，与 API 的
/// `Config::from_env` 一致）。读库/连库失败只记警告，不阻塞启动。
async fn load_i18n_overrides() {
    let database_url =
        std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite://iptv.db".to_string());
    load_i18n_overrides_from(&database_url).await;
}

/// m22：`load_i18n_overrides` 的可测形态（单测传临时库 URL）。
async fn load_i18n_overrides_from(database_url: &str) {
    // F44-L9：复用 Store 连接池（此前每 60 秒新建池
    // 全量重读）；按 URL 缓存单例，测试传不同临时库时换池。
    type StoreSlot = std::sync::OnceLock<
        tokio::sync::Mutex<Option<(String, std::sync::Arc<iptv_store::Store>)>>,
    >;
    static STORE: StoreSlot = std::sync::OnceLock::new();
    let slot = STORE.get_or_init(|| tokio::sync::Mutex::new(None));
    let store = {
        let mut guard = slot.lock().await;
        match &*guard {
            Some((url, store)) if url == database_url => store.clone(),
            _ => match iptv_store::Store::connect(database_url).await {
                Ok(store) => {
                    let store = std::sync::Arc::new(store);
                    *guard = Some((database_url.to_string(), store.clone()));
                    store
                }
                Err(e) => {
                    tracing::warn!("failed to connect database for i18n overrides: {e}");
                    return;
                }
            },
        }
    };
    // F44-L9：读失败保留旧镜像——此前 get_setting_string
    // 回落代码默认值并覆盖进程镜像，DB 瞬时故障把系统
    // 默认语言/可用表打回默认（覆盖表 Err 保留旧值，
    // 两处口径不一致）。Ok(None)=设置不存在才回落默认。
    match store.get_setting("default_locale").await {
        Ok(Some(v)) => {
            if let Some(loc) = v.as_str() {
                iptv_i18n::I18n::set_system_default_locale(Some(loc));
            }
        }
        Ok(None) => iptv_i18n::I18n::set_system_default_locale(None),
        Err(e) => tracing::warn!("failed to load default_locale, keeping previous: {e}"),
    }
    match store.get_setting("available_locales").await {
        Ok(Some(v)) => {
            if let Some(arr) = v.as_array() {
                iptv_i18n::I18n::set_available_locales(
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect(),
                );
            }
        }
        Ok(None) => iptv_i18n::I18n::set_available_locales(Vec::new()),
        Err(e) => tracing::warn!("failed to load available_locales, keeping previous: {e}"),
    }
    match store.i18n_overrides_map().await {
        Ok(map) => {
            let n = map.len();
            iptv_i18n::I18n::set_overrides(map);
            // F44-L9：周期刷新日志降 debug，不每分钟刷屏。
            tracing::debug!("loaded {n} i18n overrides");
        }
        Err(e) => tracing::warn!("failed to load i18n overrides: {e}"),
    }
}

async fn design_css() -> ([(header::HeaderName, &'static str); 1], &'static str) {
    ([(header::CONTENT_TYPE, "text/css")], design_tokens_css())
}

/// 进程级复用客户端（连接池）；构建失败直接退出，不静默降级
/// 为默认客户端丢禁重定向+超时（登录 303 被吃、Set-Cookie
/// 丢，与网关同口径）。
fn client() -> reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| {
            match reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(30))
                // 与门户 http_client 同理：绝不能跟随重定向，否则 API 返回的 302
                // 会被跟到不存在的路径、Set-Cookie 也丢了。
                .redirect(reqwest::redirect::Policy::none())
                .build()
            {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("admin: refusing to start: cannot build HTTP client: {e}");
                    std::process::exit(1);
                }
            }
        })
        .clone()
}

/// N-G3：M3U 上传转发专用客户端——不设总超时（大文件慢上行时
/// 30 秒总超时会把转发截断，与“本地 M3U 上传不限大小”相悖），
/// 只设连接超时；重定向同样不跟随。
fn upload_client() -> reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| {
            match reqwest::Client::builder()
                .connect_timeout(std::time::Duration::from_secs(10))
                // N2-G1：读空闲超时（每次读之间 60 秒无数据即断），
                // 不设总超时，大文件转发不受影响、上游挂死不无限等。
                .read_timeout(UPLOAD_IDLE_TIMEOUT)
                .redirect(reqwest::redirect::Policy::none())
                .build()
            {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("admin: refusing to start: cannot build upload HTTP client: {e}");
                    std::process::exit(1);
                }
            }
        })
        .clone()
}

/// 上传空闲超时（N2-G1）：读 multipart 时每个 chunk 之间、
/// 转发读响应时，60 秒无数据即断；不设总超时（不限大小）。
const UPLOAD_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

fn cookie_header(headers: &HeaderMap) -> Option<String> {
    // F44-L7：扫全部 Cookie 头（h2 可拆多个）与 API
    // request_cookie 同口径——会话/csrf 在第二个头时
    // 此前 SSR 判无会话。同名异值由 cookie_value 拒绝。
    let parts: Vec<&str> = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("; "))
    }
}

fn admin_sid(headers: &HeaderMap) -> Option<String> {
    cookie_header(headers).and_then(|h| cookie_value(&h, "iptv_admin_sid"))
}

/// m14：入站请求里的双提交 token（`iptv_csrf` Cookie 值），供转发给 API 用。
fn csrf_token(headers: &HeaderMap) -> Option<String> {
    // F37-L1：空值 iptv_csrf 视为没有（中间件补发自愈，
    // 转发不带空 token），与门户同口径。
    cookie_header(headers)
        .and_then(|h| cookie_value(&h, "iptv_csrf"))
        .filter(|v| !v.trim().is_empty())
}

/// m14：签发一个随机双提交 token（256 bit 随机，hex 编码）。
fn new_csrf_token() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    let mut s = String::with_capacity(64);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Origin/Host 比对归一：小写、去尾点域名、去默认端口
/// （`Example.COM.:443` 与 `example.com` 同源不再误 403）。
fn normalize_host_for_origin(host: &str, scheme: &str) -> String {
    let host = host.trim().trim_end_matches('/').to_ascii_lowercase();
    let (name, port) = if let Some(rest) = host.strip_prefix('[') {
        match rest.split_once("]:") {
            Some((name, port)) => (format!("[{name}]"), Some(port.to_string())),
            None => (host.clone(), None),
        }
    } else {
        match host.rsplit_once(':') {
            Some((name, port)) if port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() => {
                (name.to_string(), Some(port.to_string()))
            }
            _ => (host.clone(), None),
        }
    };
    let name = name.trim_end_matches('.').to_string();
    // F44-L7：端口前导零归一（:0443 与 :443 同源不误拒）。
    let port = port.map(|p| p.parse::<u32>().map(|n| n.to_string()).unwrap_or(p));
    let is_default_port = matches!(
        (scheme, port.as_deref()),
        ("http", Some("80")) | ("https", Some("443"))
    );
    match port {
        Some(p) if !is_default_port => format!("{name}:{p}"),
        _ => name,
    }
}

/// 无双提交头时的 CSRF 判定（纯函数）：返回 true 表示拒绝。
/// - Sec-Fetch-Site cross-site / same-site 一律拒（含无会话的
///   登录/注册/语言端点，防同站子域 login CSRF；本站页面为
///   same-origin 不受影响）；
/// - Origin: null（不透明源）一律拒；
/// - Origin 与 Host/X-Forwarded-Host 归一后必须一致；网关
///   声明 https（X-Forwarded-Proto）时 Origin 为 http 的
///   降级请求拒；
/// - 带会话且 Origin 与 Sec-Fetch-Site 两头皆无拒（老 WebView/
///   剥头环境下 same-site 子域表单的 fail-open 边角）；无会话
///   两头皆无仍放行（老浏览器登录表单）。
fn csrf_origin_rejected(headers: &HeaderMap, has_session: bool, trust_forwarded: bool) -> bool {
    let sec_fetch = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim().to_ascii_lowercase());
    if sec_fetch
        .as_deref()
        .is_some_and(|v| v == "cross-site" || v == "same-site")
    {
        return true;
    }
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim().to_string());
    match origin {
        Some(origin) => {
            if origin.eq_ignore_ascii_case("null") {
                return true;
            }
            let Some((scheme, origin_host)) = origin.split_once("://") else {
                return true;
            };
            let scheme = scheme.to_ascii_lowercase();
            let origin_host = origin_host.split('/').next().unwrap_or("");
            if origin_host.is_empty() {
                return true;
            }
            // 降级：入口是 https 而 Origin 是 http，不是本站
            // https 页面发出的请求。
            if scheme == "http"
                && trust_forwarded
                && headers
                    .get("x-forwarded-proto")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|p| {
                        p.rsplit(',')
                            .next()
                            .is_some_and(|last| last.trim().eq_ignore_ascii_case("https"))
                    })
            {
                return true;
            }
            // F44-L7：X-Forwarded-Host 只在对端 loopback
            // （网关同机转发）时采信，SSR 直连暴露时伪造
            // XFH 不能把跨源 Origin 洗成同源。
            let host = if trust_forwarded {
                headers
                    .get("x-forwarded-host")
                    .and_then(|v| v.to_str().ok())
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| s.trim().to_string())
            } else {
                None
            }
            .or_else(|| {
                headers
                    .get(header::HOST)
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string())
            });
            match host {
                Some(host) => {
                    normalize_host_for_origin(origin_host, &scheme)
                        != normalize_host_for_origin(&host, &scheme)
                }
                None => true,
            }
        }
        // F-L1：无 Origin 时只放行 same-origin 与无会话的
        // 两头皆缺失；Sec-Fetch-Site 为 none/未知值一律拒。
        None => match sec_fetch.as_deref() {
            Some("same-origin") => false,
            None => has_session,
            Some(_) => true,
        },
    }
}

/// G45-M4/F45-L4：转发头按对端 gating 消毒（纯函数，
/// 就地改写请求头）——只有 loopback 对端（单端口网关
/// 同机转发，网关已覆写单值 XFF/XFH/XFP）才采信入站
/// 转发头；非 loopback 直连暴露时客户端自带的
/// X-Forwarded-* / X-Real-IP 一律不可信：XFF/X-Real-IP
/// 改写为直连对端 IP，XFH 回落 Host，XFP 及其余
/// x-forwarded-* 家族剥除。下游 handler/server fn 的
/// backend 转发读到的即消毒后值，API 按 IP 限流分桶/
/// 审计 IP/订阅 URL host 不再可伪造（与 CSRF 侧
/// trust_forwarded 同口径）。无 ConnectInfo 时同样
/// 不信任（peer=None：转发头全剥，不写 XFF）。
fn sanitize_forwarded_headers(headers: &mut HeaderMap, peer: Option<std::net::IpAddr>) {
    if peer.is_some_and(|ip| ip.is_loopback()) {
        return;
    }
    let host = headers.get(header::HOST).cloned();
    let names: Vec<header::HeaderName> = headers
        .keys()
        .filter(|name| {
            name.as_str().starts_with("x-forwarded-")
                || name.as_str() == "x-real-ip"
                || name.as_str() == "forwarded"
        })
        .cloned()
        .collect();
    for name in names {
        headers.remove(&name);
    }
    if let Some(ip) = peer {
        if let Ok(v) = header::HeaderValue::from_str(&ip.to_string()) {
            headers.insert("x-forwarded-for", v.clone());
            headers.insert("x-real-ip", v);
        }
    }
    if let Some(host) = host {
        headers.insert("x-forwarded-host", host);
    }
}

/// m14 双提交 Cookie（§13）：与门户 `main.rs` 的 `csrf_middleware` 同款，
/// 差别只在会话 Cookie 名（`iptv_admin_sid`）；`iptv_csrf` 与门户共用
/// 同名同有效期（90 天，API 双提交契约），一端登出清掉后另一端
/// 下次响应自动补发。浏览器→SSR 的纯 Axum POST 表单（全部后台 CRUD）发不
/// 出自定义头，故走 Origin 比对 + `Sec-Fetch-Site: cross-site` 直接拒；
/// 带 `X-CSRF-Token` 头的请求走双提交比对；响应时给有会话无 token 的
/// 浏览器补发 token（旧会话无需重新登录）。退出时 `logout` 清掉该 Cookie。
async fn csrf_middleware(mut req: Request, next: Next) -> Response {
    // G45-M4：先按对端消毒转发头（非 loopback 不采信
    // 入站 XFF/XFH/XFP），CSRF 判定与下游 backend
    // 转发读同一份消毒后请求头。
    let peer_ip = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|ci| ci.0.ip());
    sanitize_forwarded_headers(req.headers_mut(), peer_ip);
    let headers = req.headers().clone();
    // F44-L7：转发头只信任 loopback 对端（单端口网关
    // 同机转发）；无 ConnectInfo 时不信任。
    let trust_forwarded = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .is_some_and(|ci| ci.0.ip().is_loopback());
    if matches!(
        *req.method(),
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        if let Some(token) = headers.get("x-csrf-token").and_then(|v| v.to_str().ok()) {
            // F-M1：带 token 头也不能跳过 Origin/Sec-Fetch 校验
            // ——子域 cookie tossing 可投毒已知 iptv_csrf 值，
            // 双提交比对随之失效；cross-site/same-site 请求
            // 一律拒（F37-M1 起 API 侧同口径，唯一差异见门户
            // main.rs 注释）。同源 fetch 带 Origin/same-origin
            // 不受影响。
            let has_session = admin_sid(&headers).is_some_and(|v| !v.trim().is_empty());
            if csrf_origin_rejected(&headers, has_session, trust_forwarded) {
                return (StatusCode::FORBIDDEN, "cross-site write rejected").into_response();
            }
            let ok = csrf_token(&headers).is_some_and(|c| {
                !token.is_empty() && {
                    let (a, b) = (token.as_bytes(), c.as_bytes());
                    a.len() == b.len()
                        && a.iter()
                            .zip(b.iter())
                            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
                            == 0
                }
            });
            if !ok {
                return (StatusCode::FORBIDDEN, "cross-site write rejected").into_response();
            }
        } else {
            let has_session = admin_sid(&headers).is_some_and(|v| !v.trim().is_empty());
            if csrf_origin_rejected(&headers, has_session, trust_forwarded) {
                return (StatusCode::FORBIDDEN, "cross-site write rejected").into_response();
            }
        }
    }
    let had_session = cookie_header(&headers)
        .and_then(|c| cookie_value(&c, "iptv_admin_sid"))
        .is_some_and(|v| !v.trim().is_empty());
    let had_csrf = csrf_token(&headers).is_some();
    let mut resp = next.run(req).await;
    if had_session && !had_csrf {
        let token = new_csrf_token();
        if let Ok(v) = header::HeaderValue::from_str(&format!(
            "iptv_csrf={token}; Path=/; SameSite=Lax; Max-Age=7776000"
        )) {
            resp.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    resp
}

struct BackendResult {
    ok: bool,
    data: serde_json::Value,
    set_cookie: Option<String>,
    error: Option<String>,
}

/// 从入站请求头取原始客户端 IP（网关写好的 X-Forwarded-For 首项，或
/// X-Real-IP），调 API 时原样转发，API 才能按真实 IP 做限流分桶（M2）。
fn forwarded_for(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            headers
                .get("x-real-ip")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
}

/// m14：`csrf` 为入站请求的 `iptv_csrf` Cookie 值：有则同时以
/// `X-CSRF-Token` 头 + `Cookie` 头里的 `iptv_csrf` 发给 API，走双提交
/// 比对；无则只发会话 Cookie，API 退回 Origin 兜底（管理员登录尚无
/// token 时就是这个形态）。
/// m22：另转发浏览器的 `iptv_locale` Cookie 与 `Accept-Language`，API
/// 的错误本地化中间件才能按管理员真实语言渲染 message（此前只转
/// 发会话/Cookie，API 一律回退系统默认简体中文）。
async fn backend_json(
    method: reqwest::Method,
    path: &str,
    body: Option<serde_json::Value>,
    sid: Option<&str>,
    xff: Option<&str>,
    csrf: Option<&str>,
    headers: &HeaderMap,
) -> BackendResult {
    let url = format!("{}{path}", api_base());
    let mut req = client().request(method, &url);
    if let Some(b) = body {
        req = req.json(&b);
    }
    let mut cookie = String::new();
    if let Some(s) = sid {
        cookie.push_str(&format!("iptv_admin_sid={s}"));
    }
    // F37-L1：空 token 不转发。
    if let Some(c) = csrf.filter(|v| !v.trim().is_empty()) {
        if !cookie.is_empty() {
            cookie.push_str("; ");
        }
        cookie.push_str(&format!("iptv_csrf={c}"));
        req = req.header("x-csrf-token", c);
    }
    // m22：语言转发（Cookie 优先，Accept-Language 兜底；API 中间件按
    // Cookie `iptv_locale` → Accept-Language → 默认的顺序协商）。
    let locale = cookie_header(headers)
        .and_then(|h| cookie_value(&h, "iptv_locale"))
        .and_then(|l| iptv_i18n::normalize_locale(&l));
    if let Some(l) = &locale {
        if !cookie.is_empty() {
            cookie.push_str("; ");
        }
        cookie.push_str(&format!("iptv_locale={l}"));
    }
    if let Some(al) = headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.trim().is_empty())
    {
        req = req.header(header::ACCEPT_LANGUAGE, al);
    }
    if !cookie.is_empty() {
        req = req.header("Cookie", cookie);
    }
    if let Some(x) = xff {
        req = req.header("X-Forwarded-For", x);
    }
    if let Some(ua) = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.trim().is_empty())
    {
        req = req.header(header::USER_AGENT, ua);
    }
    if let Some(xfh) = headers
        .get("x-forwarded-host")
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.trim().is_empty())
        .or_else(|| headers.get(header::HOST).and_then(|v| v.to_str().ok()))
    {
        req = req.header("X-Forwarded-Host", xfh);
    }
    if let Some(xfp) = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.trim().is_empty())
    {
        req = req.header("X-Forwarded-Proto", xfp);
    }
    let Ok(res) = req.send().await else {
        return BackendResult {
            ok: false,
            data: serde_json::Value::Null,
            set_cookie: None,
            error: Some("backend unreachable".to_string()),
        };
    };
    let set_cookie = res
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let env: serde_json::Value = res.json().await.unwrap_or(serde_json::Value::Null);
    let code = env.get("code").and_then(|c| c.as_i64()).unwrap_or(-1);
    if code != 0 {
        let msg = env
            .get("message")
            .and_then(|m| m.as_str())
            .unwrap_or("error")
            .to_string();
        return BackendResult {
            ok: false,
            data: serde_json::Value::Null,
            set_cookie,
            error: Some(msg),
        };
    }
    BackendResult {
        ok: true,
        data: env.get("data").cloned().unwrap_or(serde_json::Value::Null),
        set_cookie,
        error: None,
    }
}

fn redirect_with_cookies(to: &str, cookies: &[String]) -> (HeaderMap, Redirect) {
    let mut h = HeaderMap::new();
    for c in cookies {
        if let Ok(v) = c.parse() {
            h.append(header::SET_COOKIE, v);
        }
    }
    (h, Redirect::to(to))
}

/// flash 提示 Cookie（F-L3）：操作结果经短时效 Cookie 回显，
/// 不再拼 `?error=`/`?saved=` 查询串（链接可塞任意文案）。
fn flash_redirect(to: &str, error: Option<&str>) -> (HeaderMap, Redirect) {
    redirect_with_cookies(
        to,
        &[format!(
            "iptv_flash_admin={}; Path=/; SameSite=Lax; Max-Age=90",
            iptv_ui::flash_cookie_value_for(error, to)
        )],
    )
}

fn pct_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        let c = *b as char;
        if c.is_ascii_alphanumeric() || "-_.~".contains(c) {
            out.push(c);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// m22：`?error=` 跳转前用当前 locale 把 SSR 自产 / 任务英文串翻成
/// 本地文案（API 已本地化的 message 原样透传，见 `localize_backend_error`）。
fn ok_redirect(base: &str, r: &BackendResult, headers: &HeaderMap) -> (HeaderMap, Redirect) {
    match &r.error {
        Some(e) => {
            let locale = locale_from_headers(headers);
            let e = localize_backend_error(&locale, e);
            flash_redirect(base, Some(&e))
        }
        None => flash_redirect(base, None),
    }
}

fn opt_str(s: &Option<String>) -> Option<String> {
    s.as_ref().filter(|v| !v.trim().is_empty()).cloned()
}

/// F37-L5：可清空字段——字段在场时原样送达（空串 = 清空，
/// 与 group_title/backup_url 既有口径一致），缺失才是不改。
fn clearable_str(s: &Option<String>) -> Option<String> {
    s.as_ref().map(|v| v.trim().to_string())
}

/// F45-M2：行内编辑 diff 提交判定（与用户编辑 F44-M3 同款）——
/// 表单带 hidden orig_* 初始值快照时，只把与快照不同的字段
/// 发给 API（缺失 = 不改），陈旧页保存不再把他人刚改的字段
/// 覆盖回旧快照。无快照（旧缓存页）回落全字段绝对值提交。
/// `has_snapshot` 由各表单的新增 orig 哨兵字段判定。
fn field_changed(cur: &Option<String>, orig: &Option<String>, has_snapshot: bool) -> bool {
    !has_snapshot || cur.as_deref().unwrap_or("").trim() != orig.as_deref().unwrap_or("").trim()
}

/// F45-M2：checkbox/Toggle 字段 diff——orig 快照为 "true"/"false"，
/// 当前值由字段在场且为 "true" 判定（未勾选不提交）。
fn bool_field_changed(cur: bool, orig: &Option<String>, has_snapshot: bool) -> bool {
    !has_snapshot || cur != (orig.as_deref().map(str::trim) == Some("true"))
}

/// F37-L5：可选数值字段严格解析——空/缺失 = 不改（None），
/// 非空但解析失败 = Err，调用方报错不提交（此前一律
/// `.parse().ok()` 把非法输入当不改、flash 已保存假成功）。
fn parse_opt_i64(s: &Option<String>) -> Result<Option<i64>, ()> {
    match s.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(v) => v.parse::<i64>().map(Some).map_err(|_| ()),
    }
}

fn parse_opt_i32(s: &Option<String>) -> Result<Option<i32>, ()> {
    match s.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(v) => v.parse::<i32>().map(Some).map_err(|_| ()),
    }
}

/// 多值表单解析：axum `Form<T>` 背后的 `serde_urlencoded` 无法把重复键
/// 反序列化为 `Vec<T>`——
/// `MapDeserializer` 把重复键当重复字段，且首个值是单个字符串，
/// `Vec` 字段直接报 422（端到端实测）。含多值字段的表单统一用
/// `RawForm` + `FormPairs` 取键；全不勾时字段缺失 → `all` 返回空
/// Vec。
struct FormPairs(Vec<(String, String)>);

impl FormPairs {
    fn parse(raw: &str) -> Self {
        Self(serde_urlencoded::from_str::<Vec<(String, String)>>(raw).unwrap_or_default())
    }
    /// 首个值（单值字段）。
    fn one(&self, key: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
    /// 全部值（多值字段，重复键按出现顺序收集）。
    fn all(&self, key: &str) -> Vec<String> {
        self.0
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
            .collect()
    }
    /// 空串按缺失处理（与 `opt_str` 同款）。
    fn opt(&self, key: &str) -> Option<String> {
        self.one(key)
            .filter(|v| !v.trim().is_empty())
            .map(|v| v.to_string())
    }
    fn req_i64(&self, key: &str) -> Option<i64> {
        self.one(key).and_then(|v| v.parse().ok())
    }
    fn req_i32(&self, key: &str) -> Option<i32> {
        self.one(key).and_then(|v| v.parse().ok())
    }
    fn all_i64(&self, key: &str) -> Vec<i64> {
        self.all(key)
            .into_iter()
            .filter_map(|v| v.parse().ok())
            .collect()
    }
}

/// 表单必填字段缺失/非法时的统一错误结果（供 `ok_redirect` 走 `?error=` 回列表页）。
fn form_parse_error() -> BackendResult {
    BackendResult {
        ok: false,
        data: serde_json::Value::Null,
        set_cookie: None,
        error: Some("invalid form".to_string()),
    }
}

/// 到期时间解析（问题 3，v0.1.10）：表单提交的 `expires_at` 有两种形态，
/// 统一换算成 UTC 的 RFC3339 字符串再发给后端 API：
/// - RFC3339（含时区后缀，如 `2027-06-01T04:00:00Z`）：浏览器端 JS
///   换算后的形态，直接透传；
/// - 裸 `YYYY-MM-DDTHH:MM[:SS]`（无时区）：无 JS 时（或 JS 换算失败时）
///   的回退形态。`datetime-local` 的值是浏览器本地时间，没有时区；
///   不要把它当 UTC 存，也不要猜服务器时区——按展示时区
///   `DEFAULT_TIMEZONE`（Asia/Taipei，与列表 `fmt_dt` 的显示时区一致）
///   解析为 UTC。JS 换算与本回退用同一时区时列表显示一致
///   （浏览器本地 12:00 → 04:00 UTC → 列表显示 12:00）。
///
/// 空串 → `None`（= 永不过期）。两档都解析失败时原样返回，交给后端
/// API 报 422（走现有错误页）。
fn parse_expires_at(s: &Option<String>) -> Option<String> {
    let v = opt_str(s)?;
    if v.parse::<chrono::DateTime<chrono::Utc>>().is_ok() {
        return Some(v);
    }
    use chrono::TimeZone;
    let tz = iptv_i18n::I18n::parse_timezone(iptv_i18n::DEFAULT_TIMEZONE);
    // F37-L12：裸值带毫秒（datetime-local step=0.001）也解析。
    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M",
    ] {
        if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(&v, fmt) {
            return Some(tz.from_local_datetime(&naive).single().map_or_else(
                || naive.and_utc().to_rfc3339(),
                |dt| dt.with_timezone(&chrono::Utc).to_rfc3339(),
            ));
        }
    }
    Some(v)
}

/// 从请求头 Cookie 读 `iptv_locale`，非法/缺失时回退 `DEFAULT_LOCALE`（m13）。
/// F-M1：返回规范化值而非 Cookie 原值——`en-…` 任意后缀都判
/// Some，原值直拼订阅 Token 页 lang 属性可被子域投毒 XSS。
fn locale_from_headers(headers: &HeaderMap) -> String {
    // F-L8：Cookie 缺失时按 Accept-Language 协商（同门户）。
    let cookie = cookie_header(headers).and_then(|h| cookie_value(&h, "iptv_locale"));
    let accept = headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok());
    iptv_i18n::I18n::negotiate(None, cookie.as_deref(), accept)
}

/// N1：main.rs 内的文案走 FTL（与 lib.rs 的 `t_or` 同 key 体系；此处无
/// `LocaleCtx`，locale 由调用方从 Cookie 取后传入）。缺 key 时回退英文
/// 兜底并打警告（与 `iptv-ui::t_or` 同规则）；`cargo xtask i18n-check`
/// 的扫描器覆盖本文件的 `t_or(`/`t_args_or(` 调用（locale 在首参）。
fn t_or(locale: &str, key: &str, fallback: &str) -> String {
    let v = iptv_i18n::I18n::new().t_simple(locale, key);
    if v == key {
        tracing::warn!("i18n 缺 key：`{key}`（locale `{locale}`），回退英文兜底");
        fallback.to_string()
    } else {
        v
    }
}

/// N1：带参数的文案（同 `t_or`，`args` 为 `($name, value)` 对）。
fn t_args_or(locale: &str, key: &str, args: &[(&str, String)], fallback: String) -> String {
    let i18n = iptv_i18n::I18n::new();
    let mut fa = fluent_bundle::FluentArgs::new();
    for (k, v) in args {
        fa.set(*k, v.clone());
    }
    let v = i18n.t(locale, key, Some(&fa));
    if v == key {
        tracing::warn!("i18n 缺 key：`{key}`（locale `{locale}`），回退英文兜底");
        fallback
    } else {
        v
    }
}

/// N1：`backend_json` 在拿不到后端 message 时填的英文哨兵（`backend
/// unreachable` 等）在展示时翻成本地文案；其余 message 已由 API 的
/// 本地化中间件翻过，原样透传。
/// m22：覆盖面从 7 串扩到全量——新增上传任务 `p.error` 的 6 条英文串
/// （`run_upload_task` 的失败分支，见 `upload_task_status` 的 SSR 侧
/// 映射；`handlers/admin.rs` 里的错误串本身不动）。带 `: {detail}` 后
/// 缀的三条走前缀匹配，detail 原样保留在 `$detail` 占位符里。
/// 注意：key 必须写字面量（不走 `(key, fallback)` 元组），`cargo xtask
/// i18n-check` 的引用扫描只认字面量 key。
fn localize_backend_error(locale: &str, msg: &str) -> String {
    // 带 detail 后缀的三条：前缀匹配（精确串里没有这三条的全形）。
    if let Some(detail) = msg.strip_prefix("read source failed: ") {
        return t_args_or(
            locale,
            "admin.upload-task-read-source-failed",
            &[("detail", detail.to_string())],
            format!("Failed to read source: {detail}"),
        );
    }
    if let Some(detail) = msg.strip_prefix("create source failed: ") {
        return t_args_or(
            locale,
            "admin.upload-task-create-source-failed",
            &[("detail", detail.to_string())],
            format!("Failed to create source: {detail}"),
        );
    }
    if let Some(detail) = msg.strip_prefix("import channels failed: ") {
        return t_args_or(
            locale,
            "admin.upload-task-import-failed",
            &[("detail", detail.to_string())],
            format!("Failed to import channels: {detail}"),
        );
    }
    match msg {
        "backend unreachable" => t_or(
            locale,
            "admin.onetime-error-backend-unreachable",
            "Backend unreachable",
        ),
        "login failed" => t_or(locale, "admin.onetime-error-login-failed", "Sign-in failed"),
        "reset totp failed" => t_or(
            locale,
            "admin.onetime-error-reset-totp-failed",
            "Failed to reset TOTP",
        ),
        "upload failed" => t_or(locale, "admin.onetime-error-upload-failed", "Upload failed"),
        "read upload failed" => t_or(
            locale,
            "admin.upload-task-read-failed",
            "Failed to read upload",
        ),
        "parse upload failed" => t_or(
            locale,
            "admin.upload-task-parse-failed",
            "Failed to parse upload",
        ),
        "source not found" => t_or(
            locale,
            "admin.upload-task-source-not-found",
            "Source not found",
        ),
        "error" => t_or(locale, "errors.e50000", "Internal server error"),
        _ => msg.to_string(),
    }
}

/// F45-L6：手写敏感页统一响应头——no-store 防 TOTP 密钥/
/// Token 页进浏览器缓存/bfcache（退出后后退仍可见），
/// Referrer-Policy same-origin 防 design.css 请求带完整
/// Referer（进度页 URL 含 task_id）。单端口网关对带
/// Cookie 请求已补 no-store，此为 SSR 直连/外层反代兜底；
/// 各页 head 另带 referrer meta 双保险。
fn no_store_html(body: String) -> (HeaderMap, Html<String>) {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("same-origin"),
    );
    (headers, Html(body))
}

/// N1：错误页（message + 返回链接，文案走 FTL；`back_key` 如
/// `common.back`，`back_href` 为返回路径）。
fn error_page(
    locale: &str,
    msg: &str,
    back_href: &str,
    back_key: &str,
    back_fallback: &str,
) -> (HeaderMap, Html<String>) {
    let back = t_or(locale, back_key, back_fallback);
    // 全部字段转义：msg 含后端 detail（文件名/源 URL 回显），
    // 未转义直拼是管理员同源会话下的反射 XSS。
    no_store_html(format!(
        "<!DOCTYPE html><html lang=\"{}\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><meta name=\"referrer\" content=\"same-origin\"><link rel=\"stylesheet\" href=\"/design.css\"></head><body><div class=\"page\"><div class=\"card\"><p>{}</p><p><a class=\"btn btn-filled\" href=\"{}\">{}</a></p></div></div></body></html>",
        html_escape(locale),
        html_escape(msg),
        html_escape(back_href),
        html_escape(&back),
    ))
}

/// 一次性展示页（TOTP 密钥只显示一次）。
/// `back` 为返回链接（路径，文案）。
fn onetime_page(
    title: &str,
    rows: &[(String, String)],
    qr_png: Option<&str>,
    back: (&str, &str),
    locale: &str,
) -> (HeaderMap, Html<String>) {
    // N1：警告语与二维码 alt 文案走 FTL（标题/行标签/返回链接由调用方
    // 在传参前翻好）。
    let warning = t_or(
        locale,
        "admin.onetime-secret-warning",
        "This secret is shown only once. Save it now.",
    );
    let qr_alt = t_or(locale, "admin.onetime-qr-code", "QR code");
    // 全部字段转义（username/totp_uri/qr src 等）：与
    // subscription_token_page 同口径，防存储/属性破出 XSS。
    let title = html_escape(title);
    let mut body = format!(
        "<!DOCTYPE html><html lang=\"{}\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><meta name=\"referrer\" content=\"same-origin\"><link rel=\"stylesheet\" href=\"/design.css\"><title>{title}</title></head><body><div class=\"page\"><div class=\"card\"><h1>{title}</h1><p style=\"color:var(--c-destructive)\">{}</p>",
        html_escape(locale),
        html_escape(&warning),
    );
    for (k, v) in rows {
        body.push_str(&format!(
            "<p><strong>{}:</strong> <span class=\"mono\">{}</span></p>",
            html_escape(k),
            html_escape(v)
        ));
    }
    if let Some(qr) = qr_png {
        body.push_str(&format!(
            "<p><img class=\"qr-img\" src=\"{}\" alt=\"{}\"></p>",
            html_escape(qr),
            html_escape(&qr_alt)
        ));
    }
    body.push_str(&format!(
        "<p><a class=\"btn btn-filled\" href=\"{}\">{}</a></p></div></div></body></html>",
        html_escape(back.0),
        html_escape(back.1)
    ));
    no_store_html(body)
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// JSON 串安全嵌入 `<script>`：serde_json 不转义 `/`，文案含
/// `</script>` 会破出 script 块（i18n override 存储 XSS）；
/// `<`/`>`/`&` 转 unicode 转义，JS 解析结果不变。
fn json_for_script(json: &str) -> String {
    json.replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
}

/// 有权限管理员查看用户订阅 Token/地址的专用页；不写日志、不进 URL。
fn subscription_token_page(
    title: &str,
    rows: &[(String, String)],
    back: (&str, &str),
    locale: &str,
) -> (HeaderMap, Html<String>) {
    let title = html_escape(title);
    // F-M1 纵深：locale 同样转义（调用方已规范化）。
    let locale = html_escape(locale);
    let mut body = format!(
        "<!DOCTYPE html><html lang=\"{locale}\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><meta name=\"referrer\" content=\"same-origin\"><link rel=\"stylesheet\" href=\"/design.css\"><title>{title}</title></head><body><div class=\"page\"><div class=\"card\"><h1>{title}</h1>"
    );
    for (k, v) in rows {
        body.push_str(&format!(
            "<p><strong>{}:</strong> <span class=\"mono\" style=\"overflow-wrap:anywhere\">{}</span></p>",
            html_escape(k),
            html_escape(v)
        ));
    }
    body.push_str(&format!(
        "<p><a class=\"btn btn-filled\" href=\"{}\">{}</a></p></div></div></body></html>",
        html_escape(back.0),
        html_escape(back.1)
    ));
    no_store_html(body)
}

// ---------------------------------------------------------------------------
// 登录 / 退出 / 语言
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
    totp_code: Option<String>,
}

async fn login(headers: HeaderMap, Form(form): Form<LoginForm>) -> (HeaderMap, Redirect) {
    let body = serde_json::json!({
        "username": form.username,
        "password": form.password,
        "totp_code": opt_str(&form.totp_code),
    });
    let r = backend_json(
        reqwest::Method::POST,
        "/api/v1/admin/auth/login",
        Some(body),
        None,
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    if !r.ok {
        // N1：登录失败的兜底文案走 FTL（后端 message 已由 API 本地化
        // 中间件翻过，原样透传；只有哨兵才在这里翻）。
        let locale = locale_from_headers(&headers);
        let e = r
            .error
            .map(|e| localize_backend_error(&locale, &e))
            .unwrap_or_else(|| {
                t_or(
                    &locale,
                    "admin.onetime-error-login-failed",
                    "Sign-in failed",
                )
            });
        return flash_redirect("/admin/login", Some(&e));
    }
    let role = r
        .data
        .get("role")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut cookies = Vec::new();
    if let Some(sc) = r.set_cookie {
        cookies.push(sc.clone());
        // 同值写一份 Path=/ 的 Cookie，供 hydrate 后的 server fn 请求使用。
        if let Some(value) = sc.split(';').next().and_then(|kv| kv.split_once('=')) {
            cookies.push(format!(
                "{}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age=43200",
                value.0, value.1
            ));
        }
    }
    if !role.is_empty() {
        cookies.push(format!(
            "iptv_admin_role={role}; Path=/admin; SameSite=Lax; Max-Age=43200"
        ));
    }
    redirect_with_cookies("/admin", &cookies)
}

/// F37-L6：后台会话是无状态 HMAC cookie，登出只清本机
/// cookie、无服务端吊销——被截获的 cookie 在 12 小时有效
/// 期内仍可用。界面在登出按钮 title 明示（admin lib.rs
/// `admin.logout-stateless-note`）；真吊销需服务端名单，
/// 属后端范围，未在此假装已吊销。
async fn logout() -> (HeaderMap, Redirect) {
    redirect_with_cookies(
        "/admin/login",
        &[
            "iptv_admin_sid=; Path=/admin; HttpOnly; SameSite=Lax; Max-Age=0".to_string(),
            "iptv_admin_sid=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0".to_string(),
            "iptv_admin_role=; Path=/admin; SameSite=Lax; Max-Age=0".to_string(),
            "iptv_csrf=; Path=/; SameSite=Lax; Max-Age=0".to_string(),
        ],
    )
}

/// 站内跳转校验共用 iptv-ui 单份实现（G-L12/F-L2）。
fn safe_redirect(to: &str, fallback: &str) -> String {
    iptv_ui::safe_redirect(to, fallback)
}

#[derive(Deserialize)]
struct LocaleForm {
    locale: String,
    redirect_to: Option<String>,
}

async fn set_locale(headers: HeaderMap, Form(form): Form<LocaleForm>) -> (HeaderMap, Redirect) {
    // F37-L4：非法 locale 报错不写 cookie（此前静默回落
    // 简体，等于把界面语言重置）。
    if !iptv_i18n::I18n::supported_locales().contains(&form.locale.as_str()) {
        let locale = locale_from_headers(&headers);
        let e = t_or(
            &locale,
            "errors.request-failed",
            "Request failed, please try again",
        );
        let to = safe_redirect(form.redirect_to.as_deref().unwrap_or("/admin"), "/admin");
        return flash_redirect(&to, Some(&e));
    }
    let loc = form.locale.clone();
    let to = safe_redirect(form.redirect_to.as_deref().unwrap_or("/admin"), "/admin");
    redirect_with_cookies(
        &to,
        &[format!(
            "iptv_locale={loc}; Path=/; SameSite=Lax; Max-Age=31536000"
        )],
    )
}

// ---------------------------------------------------------------------------
// 资源创建 / 操作
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct UserForm {
    username: Option<String>,
    password: Option<String>,
    display_name: Option<String>,
    email: Option<String>,
    phone: Option<String>,
    plan_id: Option<String>,
    locale: Option<String>,
    remark: Option<String>,
    // v0.1.11：新建用户时明确设置的初始积分（留空即 0）。
    points_balance: Option<String>,
}

async fn create_user(headers: HeaderMap, Form(f): Form<UserForm>) -> (HeaderMap, Redirect) {
    // F37-L5：数值非法/积分为负报错不提交。
    let (Ok(plan_id), Ok(points_balance)) =
        (parse_opt_i64(&f.plan_id), parse_opt_i64(&f.points_balance))
    else {
        return ok_redirect("/admin/users", &form_parse_error(), &headers);
    };
    if points_balance.is_some_and(|v| v < 0) {
        return ok_redirect("/admin/users", &form_parse_error(), &headers);
    }
    let body = serde_json::json!({
        "username": opt_str(&f.username),
        "password": f.password.filter(|v| !v.is_empty()),
        "display_name": f.display_name.unwrap_or_default(),
        "email": opt_str(&f.email),
        "phone": opt_str(&f.phone),
        "plan_id": plan_id,
        "locale": opt_str(&f.locale),
        "remark": opt_str(&f.remark),
        "points_balance": points_balance,
    });
    let r = backend_json(
        reqwest::Method::POST,
        "/api/v1/admin/users",
        Some(body),
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/users", &r, &headers)
}

/// M19a：行内编辑表单提交 → PATCH /api/v1/admin/users/{id}。
/// F37-L5：display_name/phone/remark 可清空（空串原样
/// 送达）；username/status 空串按不改；数值非法报错。
/// F42-M1：积分改增量输入发 points_delta（绝对值字段
/// 已删，旧表单发 points_balance 被 DTO 静默吞假成功）。
/// F42-M2：email/plan/expires 清空发 clear_* 标志位。
#[derive(Deserialize)]
struct UserUpdateForm {
    username: Option<String>,
    display_name: Option<String>,
    email: Option<String>,
    phone: Option<String>,
    remark: Option<String>,
    plan_id: Option<String>,
    status: Option<String>,
    expires_at: Option<String>,
    // F42-M1：积分增量（可正可负；空串即不改）。
    points_delta: Option<String>,
    // F44-M3：字段初始值快照（hidden orig_*）——服务端
    // 只提交与快照不同的字段，陈旧页保存不再覆盖他人
    // 刚改的值、空字段不再误清。旧表单无快照时回落
    // 全字段绝对值提交（兼容）。
    orig_username: Option<String>,
    orig_display_name: Option<String>,
    orig_email: Option<String>,
    orig_phone: Option<String>,
    orig_remark: Option<String>,
    orig_plan_id: Option<String>,
    orig_status: Option<String>,
    orig_expires_at: Option<String>,
}

async fn update_user(
    headers: HeaderMap,
    Path(id): Path<i64>,
    Form(f): Form<UserUpdateForm>,
) -> (HeaderMap, Redirect) {
    let (Ok(plan_id), Ok(points_delta)) =
        (parse_opt_i64(&f.plan_id), parse_opt_i64(&f.points_delta))
    else {
        return ok_redirect("/admin/users", &form_parse_error(), &headers);
    };
    // F44-L2：已有用户名被清空是明确错误，不假成功
    // （username 无 clear 语义，空串此前按不改报已保存）。
    let orig_username = f.orig_username.as_deref().unwrap_or("").trim();
    if !orig_username.is_empty() && f.username.as_deref().unwrap_or("").trim().is_empty() {
        return ok_redirect("/admin/users", &form_parse_error(), &headers);
    }
    let has_snapshot = f.orig_username.is_some()
        || f.orig_email.is_some()
        || f.orig_plan_id.is_some()
        || f.orig_expires_at.is_some();
    // F44-M3：diff 提交——与快照相同的字段不进 body
    // （API 侧缺失=不改），陈旧页只调积分时不再把他人
    // 刚改的邮箱/套餐/到期覆盖回旧值或清空。
    let changed = |cur: &Option<String>, orig: &Option<String>| -> bool {
        !has_snapshot || cur.as_deref().unwrap_or("").trim() != orig.as_deref().unwrap_or("").trim()
    };
    let mut body = serde_json::Map::new();
    if changed(&f.username, &f.orig_username) {
        if let Some(v) = opt_str(&f.username) {
            body.insert("username".into(), v.into());
        }
    }
    if changed(&f.display_name, &f.orig_display_name) {
        body.insert("display_name".into(), clearable_str(&f.display_name).into());
    }
    if changed(&f.email, &f.orig_email) {
        let email = clearable_str(&f.email);
        let clear_email = email.as_deref().is_some_and(|v| v.is_empty());
        body.insert(
            "email".into(),
            if clear_email {
                serde_json::Value::Null
            } else {
                email.into()
            },
        );
        body.insert("clear_email".into(), clear_email.into());
    }
    if changed(&f.phone, &f.orig_phone) {
        body.insert("phone".into(), clearable_str(&f.phone).into());
    }
    if changed(&f.remark, &f.orig_remark) {
        body.insert("remark".into(), clearable_str(&f.remark).into());
    }
    let orig_plan_id = parse_opt_i64(&f.orig_plan_id).unwrap_or(None);
    if !has_snapshot || plan_id != orig_plan_id {
        body.insert("plan_id".into(), plan_id.into());
        body.insert(
            "clear_plan".into(),
            (plan_id.is_none() && f.plan_id.is_some()).into(),
        );
    }
    if changed(&f.status, &f.orig_status) {
        if let Some(v) = opt_str(&f.status) {
            body.insert("status".into(), v.into());
        }
    }
    // 到期按瞬间比对：JS 换算形态与快照 RFC3339 同一
    // 瞬间即未改动（DST 重复小时未改动保存不偏移，
    // F44-L6 服务端侧；JS 侧另有 dirty 直交原值）。
    let expires_at = parse_expires_at(&f.expires_at);
    let orig_expires = f
        .orig_expires_at
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty());
    let expires_changed = if !has_snapshot {
        true
    } else {
        match (expires_at.as_deref(), orig_expires) {
            (None, None) => false,
            (Some(cur), Some(orig)) => {
                match (
                    cur.parse::<chrono::DateTime<chrono::Utc>>(),
                    orig.parse::<chrono::DateTime<chrono::Utc>>(),
                ) {
                    (Ok(a), Ok(b)) => a != b,
                    _ => cur != orig,
                }
            }
            _ => true,
        }
    };
    if expires_changed {
        body.insert("expires_at".into(), expires_at.clone().into());
        body.insert(
            "clear_expires_at".into(),
            (expires_at.is_none() && f.expires_at.is_some()).into(),
        );
    }
    if points_delta.is_some() {
        body.insert("points_delta".into(), points_delta.into());
    }
    let r = backend_json(
        reqwest::Method::PATCH,
        &format!("/api/v1/admin/users/{id}"),
        Some(serde_json::Value::Object(body)),
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/users", &r, &headers)
}

async fn delete_user(headers: HeaderMap, Path(id): Path<i64>) -> (HeaderMap, Redirect) {
    let r = backend_json(
        reqwest::Method::DELETE,
        &format!("/api/v1/admin/users/{id}"),
        None,
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/users", &r, &headers)
}

/// v0.1.11：批量分发积分表单 → POST /api/v1/admin/users/points/distribute
///（给全部用户各加指定点数；空串/非法值按后端 400 走 `?error=`）。
#[derive(Deserialize)]
struct DistributePointsForm {
    amount: Option<String>,
}

async fn distribute_points(
    headers: HeaderMap,
    Form(f): Form<DistributePointsForm>,
) -> (HeaderMap, Redirect) {
    // F37-L5：amount 必须为正整数（后端同口径），非法/
    // 负数/空在 SSR 层先报错，不送后端碰运气。
    let amount = match parse_opt_i64(&f.amount) {
        Ok(Some(v)) if v > 0 => v,
        _ => return ok_redirect("/admin/users", &form_parse_error(), &headers),
    };
    let body = serde_json::json!({ "amount": amount });
    let r = backend_json(
        reqwest::Method::POST,
        "/api/v1/admin/users/points/distribute",
        Some(body),
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/users", &r, &headers)
}

#[derive(Deserialize)]
struct ResetUserPasswordForm {
    password: String,
}

async fn reset_user_password(
    headers: HeaderMap,
    Path(id): Path<i64>,
    Form(f): Form<ResetUserPasswordForm>,
) -> (HeaderMap, Redirect) {
    let body = serde_json::json!({ "password": f.password });
    let r = backend_json(
        reqwest::Method::POST,
        &format!("/api/v1/admin/users/{id}/password/reset"),
        Some(body),
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/users", &r, &headers)
}

async fn view_user_subscription_token(
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> (HeaderMap, Html<String>) {
    let locale = locale_from_headers(&headers);
    let r = backend_json(
        reqwest::Method::GET,
        &format!("/api/v1/admin/users/{id}/subscription-token"),
        None,
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    if !r.ok {
        let e = r
            .error
            .map(|e| localize_backend_error(&locale, &e))
            .unwrap_or_else(|| t_or(&locale, "errors.e50000", "Internal server error"));
        return error_page(&locale, &e, "/admin/users", "common.back", "Back");
    }
    let token = r
        .data
        .get("subscription_token")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let url = r
        .data
        .get("subscription_url")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    subscription_token_page(
        &t_or(
            &locale,
            "admin.subscription-token-title",
            "Subscription token",
        ),
        &[
            (
                t_or(
                    &locale,
                    "portal.subscription-token-label",
                    "Subscription token",
                ),
                token,
            ),
            (
                t_or(&locale, "portal.subscription-title", "Subscription URL"),
                url,
            ),
        ],
        (
            "/admin/users",
            &t_or(&locale, "admin.back-users", "Back to Users"),
        ),
        &locale,
    )
}

async fn reset_user_subscription_token(
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> (HeaderMap, Redirect) {
    let r = backend_json(
        reqwest::Method::POST,
        &format!("/api/v1/admin/users/{id}/subscription-token/reset"),
        Some(serde_json::json!({})),
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/users", &r, &headers)
}

#[derive(Deserialize)]
struct ChannelForm {
    tvg_id: Option<String>,
    name: String,
    display_name: Option<String>,
    logo_url: Option<String>,
    group_title: Option<String>,
    language: Option<String>,
    country: Option<String>,
    play_url: String,
    backup_url: Option<String>,
    protocol: Option<String>,
    sort_weight: Option<String>,
    visibility: Option<String>,
}

async fn create_channel(headers: HeaderMap, Form(f): Form<ChannelForm>) -> (HeaderMap, Redirect) {
    let Ok(sort_weight) = parse_opt_i32(&f.sort_weight) else {
        return ok_redirect("/admin/channels", &form_parse_error(), &headers);
    };
    let body = serde_json::json!({
        "tvg_id": opt_str(&f.tvg_id),
        "name": f.name,
        "display_name": opt_str(&f.display_name),
        "logo_url": opt_str(&f.logo_url),
        "group_title": opt_str(&f.group_title),
        "language": opt_str(&f.language),
        "country": opt_str(&f.country),
        "play_url": f.play_url,
        "backup_url": opt_str(&f.backup_url),
        "protocol": opt_str(&f.protocol),
        "sort_weight": sort_weight,
        "visibility": opt_str(&f.visibility),
    });
    let r = backend_json(
        reqwest::Method::POST,
        "/api/v1/admin/channels",
        Some(body),
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/channels", &r, &headers)
}

/// M19c：行内编辑表单提交 → PATCH /api/v1/admin/sources/{id}。
/// enabled 是 checkbox：未勾选即不提交，proxy 按 false 送（表单按当前值预选）。
#[derive(Deserialize)]
struct SourceUpdateForm {
    name: Option<String>,
    url: Option<String>,
    // F44-L2：原 URL 快照——原有 URL 被清空明确报错
    // （上传型源原 URL 为空，空提交照常放行）。
    orig_url: Option<String>,
    sync_interval_sec: Option<String>,
    epg_url: Option<String>,
    on_missing: Option<String>,
    enabled: Option<String>,
    // F45-M2：其余字段初始值快照，diff 提交（orig_name
    // 为快照哨兵：旧表单只有 orig_url，按无快照回落）。
    orig_name: Option<String>,
    orig_sync_interval_sec: Option<String>,
    orig_epg_url: Option<String>,
    orig_on_missing: Option<String>,
    orig_enabled: Option<String>,
}

async fn update_source(
    headers: HeaderMap,
    Path(id): Path<i64>,
    Form(f): Form<SourceUpdateForm>,
) -> (HeaderMap, Redirect) {
    let Ok(sync_interval_sec) = parse_opt_i64(&f.sync_interval_sec) else {
        return ok_redirect("/admin/sources", &form_parse_error(), &headers);
    };
    if f.orig_url.as_deref().is_some_and(|v| !v.trim().is_empty())
        && f.url.as_deref().unwrap_or("").trim().is_empty()
    {
        return ok_redirect("/admin/sources", &form_parse_error(), &headers);
    }
    // F45-M2：diff 提交——未改字段不进 body，陈旧页只改
    // 一项不再把他人刚停用的源重新启用/覆盖 URL 等。
    let has_snapshot = f.orig_name.is_some();
    let mut body = serde_json::Map::new();
    if field_changed(&f.name, &f.orig_name, has_snapshot) {
        if let Some(v) = opt_str(&f.name) {
            body.insert("name".into(), v.into());
        }
    }
    if field_changed(&f.url, &f.orig_url, has_snapshot) {
        if let Some(v) = opt_str(&f.url) {
            body.insert("url".into(), v.into());
        }
    }
    let orig_sync_interval_sec = parse_opt_i64(&f.orig_sync_interval_sec).unwrap_or(None);
    if !has_snapshot || sync_interval_sec != orig_sync_interval_sec {
        body.insert("sync_interval_sec".into(), sync_interval_sec.into());
    }
    if field_changed(&f.epg_url, &f.orig_epg_url, has_snapshot) {
        // F37-L5：epg_url 可清空（空串原样送达）。
        body.insert("epg_url".into(), clearable_str(&f.epg_url).into());
    }
    if field_changed(&f.on_missing, &f.orig_on_missing, has_snapshot) {
        if let Some(v) = opt_str(&f.on_missing) {
            body.insert("on_missing".into(), v.into());
        }
    }
    let enabled = f.enabled.as_deref() == Some("true");
    if bool_field_changed(enabled, &f.orig_enabled, has_snapshot) {
        body.insert("enabled".into(), enabled.into());
    }
    let body = serde_json::Value::Object(body);
    let r = backend_json(
        reqwest::Method::PATCH,
        &format!("/api/v1/admin/sources/{id}"),
        Some(body),
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/sources", &r, &headers)
}

async fn delete_source(headers: HeaderMap, Path(id): Path<i64>) -> (HeaderMap, Redirect) {
    let r = backend_json(
        reqwest::Method::DELETE,
        &format!("/api/v1/admin/sources/{id}"),
        None,
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/sources", &r, &headers)
}

async fn delete_channel(headers: HeaderMap, Path(id): Path<i64>) -> (HeaderMap, Redirect) {
    let r = backend_json(
        reqwest::Method::DELETE,
        &format!("/api/v1/admin/channels/{id}"),
        None,
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/channels", &r, &headers)
}

/// v0.1.10（问题 5 新版）：行内编辑表单提交 → PATCH /api/v1/admin/channels/{id}。
/// 字段：名称、分组、播放链接、备用链接、状态。
/// `group_title` 不能用 `opt_str`：选“无分组”时提交空串，空串必须原样
/// 透传（`Some("")` = 清空分组；`None` 在后端是“不改”，清不掉）。
/// `play_url` 用 `opt_str`（空串 = 不改；主地址不允许清空，后端空串报 422）。
/// `backup_url` 空串原样透传 `Some("")`（= 清掉备用地址），缺失 = 不改。
/// `status` 用 `opt_str`（空串 = 不改；值由下拉限定为 `active` / `disabled`）。
#[derive(Deserialize)]
struct ChannelUpdateForm {
    name: Option<String>,
    group_title: Option<String>,
    play_url: Option<String>,
    backup_url: Option<String>,
    status: Option<String>,
    // F45-M2：初始值快照，diff 提交（orig_name 为哨兵；
    // noscript 表单无 play/backup 字段与快照，两者皆缺失
    // 判未改不发送）。
    orig_name: Option<String>,
    orig_group_title: Option<String>,
    orig_play_url: Option<String>,
    orig_backup_url: Option<String>,
    orig_status: Option<String>,
}

async fn update_channel(
    headers: HeaderMap,
    Path(id): Path<i64>,
    Form(f): Form<ChannelUpdateForm>,
) -> (HeaderMap, Redirect) {
    // F45-M2：diff 提交——陈旧页只改一项不再覆盖他人刚改
    // 的分组/状态/端点。group_title/backup_url 清空语义
    // 保留（与快照不同且为空串时原样发送）。
    let has_snapshot = f.orig_name.is_some();
    let mut body = serde_json::Map::new();
    if field_changed(&f.name, &f.orig_name, has_snapshot) {
        if let Some(v) = opt_str(&f.name) {
            body.insert("name".into(), v.into());
        }
    }
    if field_changed(&f.group_title, &f.orig_group_title, has_snapshot) {
        body.insert(
            "group_title".into(),
            f.group_title.as_ref().map(|v| v.trim().to_string()).into(),
        );
    }
    if field_changed(&f.play_url, &f.orig_play_url, has_snapshot) {
        if let Some(v) = opt_str(&f.play_url) {
            body.insert("play_url".into(), v.into());
        }
    }
    if field_changed(&f.backup_url, &f.orig_backup_url, has_snapshot) {
        body.insert(
            "backup_url".into(),
            f.backup_url.as_ref().map(|v| v.trim().to_string()).into(),
        );
    }
    if field_changed(&f.status, &f.orig_status, has_snapshot) {
        if let Some(v) = opt_str(&f.status) {
            body.insert("status".into(), v.into());
        }
    }
    let body = serde_json::Value::Object(body);
    let r = backend_json(
        reqwest::Method::PATCH,
        &format!("/api/v1/admin/channels/{id}"),
        Some(body),
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/channels", &r, &headers)
}

/// v0.1.10（问题 5）：批量划组 / 批量删除。
/// `scope=filtered` 时按筛选条件（group/q）在服务端执行（表有 7000+ 台，
/// 只处理当前页的勾选不够）；否则按勾选的 `channel_ids`（可跨页勾选）。
/// 两档互斥：按 ids 时不发 group/q（否则勾选为空会误动整组），按筛选时
/// 不发 ids。重定向回频道页时保留 group/q 参数。
/// `channel_ids` 是行复选框多值提交，走 `RawForm`（见 `FormPairs`）。
struct ChannelBatchForm {
    target_group: Option<String>,
    scope: Option<String>,
    channel_ids: Vec<i64>,
    group: Option<String>,
    q: Option<String>,
}

impl ChannelBatchForm {
    fn from_pairs(p: &FormPairs) -> Self {
        Self {
            target_group: p.opt("target_group"),
            scope: p.opt("scope"),
            channel_ids: p.all_i64("channel_ids"),
            group: p.opt("group"),
            q: p.opt("q"),
        }
    }
}

fn batch_query_suffix(f: &ChannelBatchForm) -> String {
    let mut parts = Vec::new();
    if let Some(g) = opt_str(&f.group) {
        parts.push(format!("group={}", pct_encode(&g)));
    }
    if let Some(q) = opt_str(&f.q) {
        parts.push(format!("q={}", pct_encode(&q)));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("?{}", parts.join("&"))
    }
}

async fn batch_move_channels(headers: HeaderMap, RawForm(raw): RawForm) -> (HeaderMap, Redirect) {
    let f = ChannelBatchForm::from_pairs(&FormPairs::parse(&String::from_utf8_lossy(&raw)));
    let filtered = f.scope.as_deref() == Some("filtered");
    let (channel_ids, group_title, q) = if filtered {
        (Vec::new(), opt_str(&f.group), opt_str(&f.q))
    } else {
        (f.channel_ids.clone(), None, None)
    };
    let body = serde_json::json!({
        "channel_ids": channel_ids,
        "group_title": group_title,
        "q": q,
        "target_group": f.target_group.as_ref().map(|v| v.trim().to_string()),
    });
    let r = backend_json(
        reqwest::Method::POST,
        "/api/v1/admin/channels/batch-move",
        Some(body),
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect(
        &format!("/admin/channels{}", batch_query_suffix(&f)),
        &r,
        &headers,
    )
}

async fn batch_delete_channels(headers: HeaderMap, RawForm(raw): RawForm) -> (HeaderMap, Redirect) {
    let f = ChannelBatchForm::from_pairs(&FormPairs::parse(&String::from_utf8_lossy(&raw)));
    let filtered = f.scope.as_deref() == Some("filtered");
    let (channel_ids, group_title, q) = if filtered {
        (Vec::new(), opt_str(&f.group), opt_str(&f.q))
    } else {
        (f.channel_ids.clone(), None, None)
    };
    let body = serde_json::json!({
        "channel_ids": channel_ids,
        "group_title": group_title,
        "q": q,
    });
    let r = backend_json(
        reqwest::Method::POST,
        "/api/v1/admin/channels/batch-delete",
        Some(body),
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect(
        &format!("/admin/channels{}", batch_query_suffix(&f)),
        &r,
        &headers,
    )
}

/// v0.1.10（问题 5）：从订阅导入分组。
/// 表单每行三件套（按文档顺序提交，重复字段名按顺序收集）：隐藏字段
/// `all_groups`（全部行源分组名）、复选框 `group_indexes`（勾选
/// 行下标）、下拉 `targets`（每行目标分组，空串 = 同名）。按下标
/// 配对（旧 F8：按组名匹配时重名分组会两行一起被导入）。
/// 三个字段都是重复键多值提交，走 `RawForm`（见 `FormPairs`）。
struct ImportGroupsForm {
    source_id: i64,
    all_groups: Vec<String>,
    group_indexes: Vec<String>,
    targets: Vec<String>,
}

impl ImportGroupsForm {
    fn from_pairs(p: &FormPairs) -> Option<Self> {
        Some(Self {
            source_id: p.req_i64("source_id")?,
            all_groups: p.all("all_groups"),
            group_indexes: p.all("group_indexes"),
            targets: p.all("targets"),
        })
    }
}

async fn import_groups(headers: HeaderMap, RawForm(raw): RawForm) -> (HeaderMap, Redirect) {
    let Some(f) = ImportGroupsForm::from_pairs(&FormPairs::parse(&String::from_utf8_lossy(&raw)))
    else {
        return ok_redirect("/admin/channels", &form_parse_error(), &headers);
    };
    let selected: std::collections::HashSet<usize> = f
        .group_indexes
        .iter()
        .filter_map(|v| v.parse::<usize>().ok())
        .collect();
    let groups: Vec<serde_json::Value> = f
        .all_groups
        .iter()
        .enumerate()
        .filter(|(i, _)| selected.contains(i))
        .map(|(i, g)| {
            serde_json::json!({
                "source_group": g,
                "target_group": f.targets.get(i).cloned().unwrap_or_default(),
            })
        })
        .collect();
    let body = serde_json::json!({
        "source_id": f.source_id,
        "groups": groups,
    });
    let r = backend_json(
        reqwest::Method::POST,
        "/api/v1/admin/channels/import-groups",
        Some(body),
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/channels", &r, &headers)
}

#[derive(Deserialize)]
struct SourceForm {
    name: String,
    url: String,
    sync_interval_sec: Option<String>,
    epg_url: Option<String>,
}

async fn create_source(headers: HeaderMap, Form(f): Form<SourceForm>) -> (HeaderMap, Redirect) {
    let Ok(sync_interval_sec) = parse_opt_i64(&f.sync_interval_sec) else {
        return ok_redirect("/admin/sources", &form_parse_error(), &headers);
    };
    let body = serde_json::json!({
        "name": f.name,
        "url": f.url,
        "sync_interval_sec": sync_interval_sec,
        "epg_url": opt_str(&f.epg_url),
    });
    let r = backend_json(
        reqwest::Method::POST,
        "/api/v1/admin/sources",
        Some(body),
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/sources", &r, &headers)
}

/// POST /admin/sources/paste：粘贴 M3U 文本导入（m18，表单字段见
/// `lib.rs` 的粘贴表单：`name`/`content`），转发给后端
/// `POST /api/v1/admin/sources/paste`。
/// 注：m14 修复时补——路由与表单已在工作树里，handler 缺失导致
/// `iptv-admin` 整个编不过；此处只按 `create_source` 同款补一个
/// 最小转发，m18 的展示/文案仍归原负责人。
/// N8（v0.1.6）：后端粘贴已改为异步（与上传同款 `{ task_id }`），
/// 故成功时不再 `ok_redirect` 回源列表，而是走 `m3u_report_page`
///（其 task_id 分支出上传进度页，JS 轮询任务进度）；失败时出本地化
/// 错误页（与上传 handler 同款）。
#[derive(Deserialize)]
struct PasteForm {
    name: Option<String>,
    content: String,
}

async fn paste_m3u(headers: HeaderMap, Form(f): Form<PasteForm>) -> (HeaderMap, Html<String>) {
    let body = serde_json::json!({
        "name": opt_str(&f.name),
        "content": f.content,
    });
    let r = backend_json(
        reqwest::Method::POST,
        "/api/v1/admin/sources/paste",
        Some(body),
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    if let Some(e) = &r.error {
        let locale = locale_from_headers(&headers);
        let msg = localize_backend_error(&locale, e);
        return error_page(&locale, &msg, "/admin/sources", "common.back", "Back");
    }
    // `backend_json` 已把信封的 `data` 拆出，`m3u_report_page` 要的是
    // 整个信封，在此包回 `{ data }`（与上传 handler 传整信封一致）。
    let env = serde_json::json!({ "data": r.data });
    m3u_report_page(&headers, &env)
}

/// 上传前验管理员会话（N2-G1）：读 multipart body 之前先调
/// API 的超管端点 `GET /api/v1/admin/admins`（与上传同为
/// SuperAdmin 权限）确认 `iptv_admin_sid` 有效。未登录/会话
/// 过期/非超管直接错误页，body 一字节不读不缓冲——旧实现先把
/// 任意大 body 全量缓冲进内存、转发时才由 API 鉴权，未登录
/// 攻击者无 Origin 即可打爆内存。API 不可达同样先失败。
async fn verify_admin_session(headers: &HeaderMap) -> Result<(), (HeaderMap, Html<String>)> {
    let locale = locale_from_headers(headers);
    let session_error = |locale: &str| {
        let msg = t_or(
            locale,
            "errors.e40101",
            "Session expired, please sign in again",
        );
        error_page(locale, &msg, "/admin/login", "common.back", "Back")
    };
    let Some(sid) = admin_sid(headers).filter(|v| !v.trim().is_empty()) else {
        return Err(session_error(&locale));
    };
    let url = format!("{}/api/v1/admin/admins", api_base());
    let res = client()
        .get(&url)
        .header("Cookie", format!("iptv_admin_sid={sid}"))
        .send()
        .await;
    match res {
        Ok(res) if res.status().is_success() => Ok(()),
        Ok(res)
            if matches!(
                res.status(),
                reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN
            ) =>
        {
            Err(session_error(&locale))
        }
        _ => {
            let msg = t_or(
                &locale,
                "admin.onetime-error-backend-unreachable",
                "Backend unreachable",
            );
            Err(error_page(
                &locale,
                &msg,
                "/admin/sources",
                "common.back",
                "Back",
            ))
        }
    }
}

/// 逐 chunk 读一个 multipart 字段（N2-G1 空闲超时）：每个
/// chunk 之间 60 秒无数据即失败；`buf` 为 None 时丢弃不缓冲
/// （未知字段只排空，不进内存）。
async fn read_upload_field(
    field: &mut axum::extract::multipart::Field<'_>,
    mut buf: Option<&mut Vec<u8>>,
    max_len: usize,
) -> Result<(), String> {
    // 边读边截断：超限立即失败，不先全量缓冲进内存再判
    //（name 字段此前可任意大）。丢弃模式同样计数设上限。
    let mut seen = 0usize;
    loop {
        match tokio::time::timeout(UPLOAD_IDLE_TIMEOUT, field.chunk()).await {
            Ok(Ok(Some(chunk))) => {
                seen += chunk.len();
                if seen > max_len {
                    return Err("upload field too large".to_string());
                }
                if let Some(buf) = buf.as_deref_mut() {
                    buf.extend_from_slice(&chunk);
                }
            }
            Ok(Ok(None)) => return Ok(()),
            Ok(Err(e)) => return Err(e.to_string()),
            Err(_) => return Err("upload idle timeout".to_string()),
        }
    }
}

/// 把 file 字段逐 chunk 落临时文件（G-L3：此前整包进内存，
/// 不限大小上传可把后台进程内存打满）。空闲超时同
/// `read_upload_field`；写盘失败显式报错。
async fn spool_upload_field(
    field: &mut axum::extract::multipart::Field<'_>,
    path: &std::path::Path,
) -> Result<(), String> {
    use tokio::io::AsyncWriteExt;
    // create_new + 0600：M3U 内含源凭据，多用户机上不让同机
    // 他人读；文件名含随机 token，create_new 防预置符号链接。
    let mut opts = tokio::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts.open(path).await.map_err(|e| e.to_string())?;
    loop {
        match tokio::time::timeout(UPLOAD_IDLE_TIMEOUT, field.chunk()).await {
            Ok(Ok(Some(chunk))) => {
                file.write_all(&chunk).await.map_err(|e| e.to_string())?;
            }
            Ok(Ok(None)) => {
                file.flush().await.map_err(|e| e.to_string())?;
                return Ok(());
            }
            Ok(Err(e)) => return Err(e.to_string()),
            Err(_) => return Err("upload idle timeout".to_string()),
        }
    }
}

/// 启动时清扫崩溃残留的上传临时文件（>6 小时，上传总上限
/// 同量级，不误删其他实例正在写的）。
fn sweep_stale_temp_uploads() {
    let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with("iptv-admin-upload-") {
            continue;
        }
        let stale = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age > std::time::Duration::from_secs(6 * 60 * 60));
        if stale {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

fn remove_temp_upload(path: &Option<std::path::PathBuf>) {
    if let Some(path) = path {
        let _ = std::fs::remove_file(path);
    }
}

/// POST /admin/sources/upload：multipart 转发给后端（§7.1 本地 M3U 上传）。
/// N-G3：字段读取错误显式报错（此前全吞，>2MB 被体限截断后仍以
/// 空/残缺文件转发建任务，用户看到“上传成功但 0 频道”）；缺 file
/// 字段同样报错，不再转发空文件。
/// N2-G1：先验 admin 会话再读 body（见 verify_admin_session），
/// 逐 chunk 读带 60 秒空闲超时，未知字段丢弃不缓冲。
async fn upload_m3u(headers: HeaderMap, mut multipart: Multipart) -> (HeaderMap, Html<String>) {
    if let Err(page) = verify_admin_session(&headers).await {
        return page;
    }
    let sid = admin_sid(&headers);
    let mut name = "upload".to_string();
    // G-L3：file 字段落临时文件转发，不整包进内存。
    let mut file_path: Option<std::path::PathBuf> = None;
    let mut filename = "upload.m3u".to_string();
    let mut seen_file = false;
    // 读取失败统一错误页（文案走 FTL，与上传任务 read-failed 同 key）。
    let read_failed = |headers: &HeaderMap| {
        let locale = locale_from_headers(headers);
        let msg = t_or(
            &locale,
            "admin.upload-task-read-failed",
            "Failed to read upload",
        );
        error_page(&locale, &msg, "/admin/sources", "common.back", "Back")
    };
    loop {
        let field = match tokio::time::timeout(UPLOAD_IDLE_TIMEOUT, multipart.next_field()).await {
            Ok(Ok(Some(field))) => field,
            Ok(Ok(None)) => break,
            Ok(Err(e)) => {
                tracing::warn!("admin upload: multipart read failed: {e}");
                remove_temp_upload(&file_path);
                return read_failed(&headers);
            }
            Err(_) => {
                tracing::warn!("admin upload: multipart idle timeout");
                remove_temp_upload(&file_path);
                return read_failed(&headers);
            }
        };
        let mut field = field;
        let fname = field.name().unwrap_or("").to_string();
        if fname == "name" {
            let mut buf = Vec::new();
            match read_upload_field(&mut field, Some(&mut buf), 64 * 1024).await {
                Ok(()) if buf.len() <= 64 * 1024 => {
                    name = String::from_utf8_lossy(&buf).into_owned()
                }
                Ok(()) => {
                    tracing::warn!("admin upload: name field too large");
                    remove_temp_upload(&file_path);
                    return read_failed(&headers);
                }
                Err(e) => {
                    tracing::warn!("admin upload: name field read failed: {e}");
                    remove_temp_upload(&file_path);
                    return read_failed(&headers);
                }
            }
        } else if fname == "file" {
            filename = field.file_name().unwrap_or("upload.m3u").to_string();
            remove_temp_upload(&file_path);
            let path = std::env::temp_dir().join(format!(
                "iptv-admin-upload-{}-{}.m3u",
                std::process::id(),
                new_csrf_token()
            ));
            match spool_upload_field(&mut field, &path).await {
                Ok(()) => {
                    seen_file = true;
                    file_path = Some(path);
                }
                Err(e) => {
                    tracing::warn!("admin upload: file field read failed: {e}");
                    let _ = std::fs::remove_file(&path);
                    return read_failed(&headers);
                }
            }
        } else {
            // 未知字段排空丢弃（不缓冲）并显式报错截断信号。
            if let Err(e) = read_upload_field(&mut field, None, 1024 * 1024).await {
                tracing::warn!("admin upload: field {fname} read failed: {e}");
                remove_temp_upload(&file_path);
                return read_failed(&headers);
            }
        }
    }
    if !seen_file {
        tracing::warn!("admin upload: missing file field");
        remove_temp_upload(&file_path);
        return read_failed(&headers);
    }
    let Some(spooled) = file_path.clone() else {
        return read_failed(&headers);
    };
    let part = match reqwest::multipart::Part::file(&spooled).await {
        Ok(part) => part.file_name(filename),
        Err(e) => {
            tracing::warn!("admin upload: open spooled file failed: {e}");
            remove_temp_upload(&file_path);
            return read_failed(&headers);
        }
    };
    let form = reqwest::multipart::Form::new()
        .text("name", name)
        .part("file", part);
    let url = format!("{}/api/v1/admin/sources/upload", api_base());
    let mut req = upload_client().post(&url).multipart(form);
    // m14：multipart 转发也带双提交（与 backend_json 同款）。
    // m22：同 backend_json，另转发 `iptv_locale` Cookie 与 Accept-Language。
    let mut cookie = String::new();
    if let Some(s) = sid {
        cookie.push_str(&format!("iptv_admin_sid={s}"));
    }
    if let Some(c) = csrf_token(&headers) {
        if !cookie.is_empty() {
            cookie.push_str("; ");
        }
        cookie.push_str(&format!("iptv_csrf={c}"));
        req = req.header("x-csrf-token", c);
    }
    if let Some(l) = cookie_header(&headers)
        .and_then(|h| cookie_value(&h, "iptv_locale"))
        .and_then(|l| iptv_i18n::normalize_locale(&l))
    {
        if !cookie.is_empty() {
            cookie.push_str("; ");
        }
        cookie.push_str(&format!("iptv_locale={l}"));
    }
    if let Some(al) = headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.trim().is_empty())
    {
        req = req.header(header::ACCEPT_LANGUAGE, al);
    }
    if !cookie.is_empty() {
        req = req.header("Cookie", cookie);
    }
    let send_result = req.send().await;
    remove_temp_upload(&file_path);
    let Ok(res) = send_result else {
        // N1：同款 backend unreachable 错误页（文案走 FTL）。
        let locale = locale_from_headers(&headers);
        let msg = t_or(
            &locale,
            "admin.onetime-error-backend-unreachable",
            "Backend unreachable",
        );
        return error_page(&locale, &msg, "/admin/sources", "common.back", "Back");
    };
    let env: serde_json::Value = res.json().await.unwrap_or(serde_json::Value::Null);
    let code = env.get("code").and_then(|c| c.as_i64()).unwrap_or(-1);
    if code != 0 {
        let locale = locale_from_headers(&headers);
        let msg = env
            .get("message")
            .and_then(|m| m.as_str())
            .map(|m| localize_backend_error(&locale, m))
            .unwrap_or_else(|| {
                t_or(
                    &locale,
                    "admin.onetime-error-upload-failed",
                    "Upload failed",
                )
            });
        return error_page(&locale, &msg, "/admin/sources", "common.back", "Back");
    }
    m3u_report_page(&headers, &env)
}

/// m18：M3U 导入报告页（上传与粘贴共用；标题/行文案/返回链接走 FTL）。
/// `env` 为后端信封：文件上传（M16）与粘贴导入（m18，N8 起异步）均
/// 为异步 `{ data: { task_id } }`，走进度页分支；同步
/// `{ data: M3uImportReport }` 分支仅作兼容保留（现无调用方返回该形）。
fn m3u_report_page(headers: &HeaderMap, env: &serde_json::Value) -> (HeaderMap, Html<String>) {
    let d = env.get("data").cloned().unwrap_or(serde_json::Value::Null);
    // M16/N8：上传与粘贴均走异步任务（data 含 task_id）→ 进度页；
    // 同步 M3uImportReport 形仅作兼容保留。
    if let Some(task_id) = d.get("task_id").and_then(|v| v.as_str()) {
        return upload_progress_page(headers, task_id);
    }
    let parsed = d
        .get("channels_parsed")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let imported = d
        .get("channels_imported")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let errors = d
        .get("errors")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    // N1：M3U 导入报告页（标题/行文案/返回链接走 FTL）。
    let locale = locale_from_headers(headers);
    let title = t_or(
        &locale,
        "admin.onetime-m3u-report-title",
        "M3U import report",
    );
    let report = t_args_or(
        &locale,
        "admin.onetime-m3u-report",
        &[
            ("parsed", parsed.to_string()),
            ("imported", imported.to_string()),
            ("errors", errors.to_string()),
        ],
        format!("parsed {parsed} · imported {imported} · line errors {errors}"),
    );
    let back = t_or(&locale, "admin.onetime-back-sources", "Back to Sources");
    // F45-L6：同步报告分支补 charset/viewport/referrer
    // （此前 head 只有 stylesheet，中文靠浏览器猜编码、
    // 手机端不缩放）。
    no_store_html(format!(
        "<!DOCTYPE html><html lang=\"{}\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><meta name=\"referrer\" content=\"same-origin\"><link rel=\"stylesheet\" href=\"/design.css\"></head><body><div class=\"page\"><div class=\"card\"><h1>{}</h1><p>{}</p><p><a class=\"btn btn-filled\" href=\"/admin/sources\">{}</a></p></div></div></body></html>",
        html_escape(&locale),
        html_escape(&title),
        html_escape(&report),
        html_escape(&back),
    ))
}

/// M16：异步上传进度页（任务 id 已定；数字由 JS 轮询
/// GET /admin/upload-tasks/{id} 后拼接片段 key 展示）。
fn upload_progress_page(headers: &HeaderMap, task_id: &str) -> (HeaderMap, Html<String>) {
    upload_progress_page_n(headers, task_id, 0, None)
}

/// F42-L2：上传任务终态（服务端渲染用，noscript 也能
/// 看到 done/failed 结果，不再恒「排队中」）。
enum UploadTerminal {
    Done(serde_json::Value),
    Failed(String),
    /// 任务不存在/未登录/后端无 data——明确失败态停刷，
    /// 不再判非终态刷满 120 次跳源列表。
    Unknown,
}

/// F37-L7：无 JS 时 meta refresh 跳到本页 GET 版
/// （/admin/upload-progress/{id}?n=计数），服务端先查任务
/// 状态：done/failed 渲染终态且不再 refresh；计数上限
/// 120 次（约 10 分钟）后停刷，避免永久整页刷新。
fn upload_progress_page_n(
    headers: &HeaderMap,
    task_id: &str,
    refresh_count: u32,
    terminal: Option<UploadTerminal>,
) -> (HeaderMap, Html<String>) {
    // N1：上传进度页（标题/文案/返回链接走 FTL；数字由 JS 轮询
    // GET /admin/upload-tasks/{id} 后拼接片段 key 展示，见下）。
    let locale = locale_from_headers(headers);
    let title = t_or(
        &locale,
        "admin.onetime-m3u-report-title",
        "M3U import report",
    );
    let back = t_or(&locale, "admin.onetime-back-sources", "Back to Sources");
    let labels = [
        (
            "queued",
            t_or(
                &locale,
                "admin.upload-task-queued",
                "Queued, waiting to parse…",
            ),
        ),
        (
            "running",
            t_or(&locale, "admin.upload-task-running", "Parsing…"),
        ),
        ("done", t_or(&locale, "admin.upload-task-done", "Done")),
        (
            "failed",
            t_or(
                &locale,
                "admin.onetime-error-upload-failed",
                "Upload failed",
            ),
        ),
        (
            "lines",
            t_or(&locale, "admin.upload-task-lines", "lines read"),
        ),
        (
            "channels",
            t_or(&locale, "admin.upload-task-channels", "channels parsed"),
        ),
        (
            "imported",
            t_or(&locale, "admin.upload-task-imported", "imported"),
        ),
        (
            "errors",
            t_or(&locale, "admin.upload-task-errors", "line errors"),
        ),
        (
            "still",
            t_or(
                &locale,
                "admin.upload-task-still-processing",
                "Still processing — this is taking longer than usual. Keep this page open or check the Sources page later.",
            ),
        ),
        (
            "noscript",
            t_or(
                &locale,
                "admin.upload-task-noscript",
                "JavaScript is disabled: this page refreshes every 5 seconds; the final result is on the Sources page.",
            ),
        ),
    ];
    let mut labels_json = String::from("{");
    for (i, (k, v)) in labels.iter().enumerate() {
        if i > 0 {
            labels_json.push(',');
        }
        labels_json.push_str(&serde_json::to_string(k).unwrap_or_default());
        labels_json.push(':');
        labels_json.push_str(&serde_json::to_string(v).unwrap_or_default());
    }
    labels_json.push('}');
    // F42-L2：终态文案与进度服务端直出（noscript 可见）。
    // F45-L7：刷满 120 次仍无终态不再按 Unknown 失败渲染
    // ——长任务可能仍在跑/已成功，报失败会诱发重复上传；
    // 改「仍在处理」文案，JS 继续 poll，noscript 降频
    // 继续刷新（见下 refresh_url）。
    let capped = terminal.is_none() && refresh_count >= 120;
    let (status_text, pct) = match &terminal {
        Some(UploadTerminal::Done(d)) => {
            let num = |k: &str| d.get(k).and_then(|v| v.as_u64()).unwrap_or(0);
            (
                format!(
                    "{} — {} {} · {} {} · {} {} · {} {}",
                    labels[2].1,
                    num("total_lines"),
                    labels[4].1,
                    num("channels_parsed"),
                    labels[5].1,
                    num("channels_imported"),
                    labels[6].1,
                    num("error_count"),
                    labels[7].1,
                ),
                100,
            )
        }
        Some(UploadTerminal::Failed(e)) => (
            format!("{}: {}", labels[3].1, localize_backend_error(&locale, e)),
            100,
        ),
        Some(UploadTerminal::Unknown) => (labels[3].1.clone(), 100),
        None if capped => (labels[8].1.clone(), 50),
        None => (labels[0].1.clone(), 5),
    };
    let terminal = terminal.is_some();
    // M16：进度页模板（__TOKEN__ 由下替换；JS 每秒轮询一次进度代理）。
    // F-L10：轮询串行化——上一次完成才排下一次（setTimeout
    // 链），慢响应不再重叠乱序覆盖新进度；无 JS 时 noscript
    // meta refresh 每 5 秒整页刷新并明示结果去向。
    const PROGRESS_PAGE: &str = r##"<!DOCTYPE html><html lang="__LOCALE__"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="referrer" content="same-origin"><noscript><meta http-equiv="refresh" content="__REFRESH_SECS__;url=__REFRESH_URL__"></noscript><link rel="stylesheet" href="/design.css"><title>__TITLE__</title></head><body><div class="page"><div class="card"><h1>__TITLE__</h1><div id="upload-progress" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="__PCT__" style="border:1px solid #888;border-radius:6px;overflow:hidden"><div id="upload-bar" style="width:__PCT__%;height:12px;background:#2f7cf6"></div></div><p id="upload-status">__STATUS_TEXT__</p><noscript><p>__NOSCRIPT__</p></noscript><p><a class="btn btn-filled" href="/admin/sources">__BACK__</a></p></div></div><script>const TASK_ID = __TASK_ID_JSON__; const L = __LABELS_JSON__; const bar = document.getElementById('upload-bar'); const prog = document.getElementById('upload-progress'); const statusEl = document.getElementById('upload-status'); function setPct(pct) { bar.style.width = pct + '%'; prog.setAttribute('aria-valuenow', String(pct)); } let stopped = __STOPPED__; function fmt(p) { return p.total_lines + ' ' + L.lines + ' · ' + p.channels_parsed + ' ' + L.channels + ' · ' + p.channels_imported + ' ' + L.imported + ' · ' + p.error_count + ' ' + L.errors; } let transientFails = 0; function retryOrFail(msg) { transientFails += 1; if (transientFails > 10) { statusEl.textContent = L.failed + ': ' + msg; stopped = true; return; } setTimeout(poll, 1000); } async function poll() { if (stopped) { return; } let res; const ctl = new AbortController(); const timer = setTimeout(() => ctl.abort(), 10000); try { res = await fetch('/admin/upload-tasks/' + encodeURIComponent(TASK_ID), { signal: ctl.signal }); } catch (e) { clearTimeout(timer); retryOrFail(''); return; } clearTimeout(timer); let env; try { env = await res.json(); } catch (e) { retryOrFail(''); return; } const p = env && env.data; if (!p || !res.ok) { retryOrFail(env && env.message ? env.message : ''); return; } transientFails = 0; if (p.status === 'done') { setPct(100); statusEl.textContent = L.done + ' — ' + fmt(p); stopped = true; return; } if (p.status === 'failed') { setPct(100); statusEl.textContent = L.failed + ': ' + (p.error || ''); stopped = true; return; } if (p.status === 'running') { setPct(Math.min(90, 10 + Math.floor(p.total_lines / 2000))); statusEl.textContent = L.running + ' ' + fmt(p); } else { setPct(5); statusEl.textContent = L.queued; } setTimeout(poll, 1000); } poll();</script></body></html>"##;
    // F-L4：单次扫描替换——链式 replace 会把文案内容里字面
    // 出现的占位符二次替换成 JSON 文本。替换值不再被扫描。
    let refresh_url = if terminal {
        // 终态：refresh 指向源列表且间隔拉长到一天，实际
        // 等于停刷（meta refresh 无法条件省略，模板固定
        // 带 noscript 标签）。
        "/admin/sources".to_string()
    } else if capped {
        // F45-L7：超上限未终态——noscript 降频继续刷本页
        // （计数封顶 120），终态到达即渲染结果。
        format!("/admin/upload-progress/{}?n=120", pct_encode(task_id))
    } else {
        format!(
            "/admin/upload-progress/{}?n={}",
            pct_encode(task_id),
            refresh_count + 1
        )
    };
    let replacements: [(&str, String); 11] = [
        ("__LOCALE__", html_escape(&locale)),
        ("__TITLE__", html_escape(&title)),
        ("__STATUS_TEXT__", html_escape(&status_text)),
        ("__PCT__", pct.to_string()),
        ("__BACK__", html_escape(&back)),
        (
            "__TASK_ID_JSON__",
            json_for_script(&serde_json::to_string(task_id).unwrap_or_default()),
        ),
        ("__LABELS_JSON__", json_for_script(&labels_json)),
        ("__NOSCRIPT__", html_escape(&labels[9].1)),
        ("__REFRESH_URL__", html_escape(&refresh_url)),
        // F44-L11：服务端已直出终态时 JS 不再 poll，
        // 瞬时失败不把终态文案改写成 failed。
        (
            "__STOPPED__",
            if terminal {
                "true".to_string()
            } else {
                "false".to_string()
            },
        ),
        (
            "__REFRESH_SECS__",
            if terminal {
                "86400".to_string()
            } else if capped {
                "30".to_string()
            } else {
                "5".to_string()
            },
        ),
    ];
    let mut out = String::with_capacity(PROGRESS_PAGE.len());
    let mut rest = PROGRESS_PAGE;
    while !rest.is_empty() {
        // 找最早出现的任一占位符。
        let mut best: Option<(usize, usize)> = None;
        for (idx, (token, _)) in replacements.iter().enumerate() {
            if let Some(pos) = rest.find(token) {
                if best.is_none_or(|(bp, _)| pos < bp) {
                    best = Some((pos, idx));
                }
            }
        }
        match best {
            Some((pos, idx)) => {
                out.push_str(&rest[..pos]);
                out.push_str(&replacements[idx].1);
                rest = &rest[pos + replacements[idx].0.len()..];
            }
            None => {
                out.push_str(rest);
                break;
            }
        }
    }
    no_store_html(out)
}

/// GET /admin/upload-progress/{id}?n=（F37-L7）：无 JS 进度
/// 页的 refresh 落点——先向后端查任务状态，done/failed 时
/// 渲染终态页（不再 refresh），否则带递增计数继续刷。
async fn upload_progress_get(
    headers: HeaderMap,
    Path(id): Path<String>,
    axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> (HeaderMap, Html<String>) {
    let n: u32 = q.get("n").and_then(|v| v.parse().ok()).unwrap_or(0);
    // id 白名单同 upload_task_status（直拼上游 URL 防穿越）。
    let valid = !id.is_empty()
        && id.len() <= 128
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    let mut terminal = if valid {
        None
    } else {
        Some(UploadTerminal::Unknown)
    };
    if valid {
        let url = format!("{}/api/v1/admin/upload-tasks/{id}", api_base());
        let mut req = client().get(&url);
        if let Some(s) = admin_sid(&headers) {
            req = req.header("Cookie", format!("iptv_admin_sid={s}"));
        }
        // 后端不可达（send Err）保留非终态继续 refresh，
        // 刷满上限由页面渲染 Unknown；有响应但无 data/
        // status（未登录/任务不存在）直接终态失败。
        if let Ok(res) = req.send().await {
            let v: serde_json::Value = res.json().await.unwrap_or(serde_json::Value::Null);
            let data = v.get("data").cloned().unwrap_or(serde_json::Value::Null);
            terminal = match data.get("status").and_then(|s| s.as_str()) {
                Some("done") => Some(UploadTerminal::Done(data)),
                Some("failed") => Some(UploadTerminal::Failed(
                    data.get("error")
                        .and_then(|e| e.as_str())
                        .unwrap_or_default()
                        .to_string(),
                )),
                Some(_) => None,
                None => Some(UploadTerminal::Unknown),
            };
        }
    }
    upload_progress_page_n(&headers, &id, n, terminal)
}

/// GET /admin/upload-tasks/{id}（M16）：进度查询代理——把浏览器每秒轮询
/// 转发给后端 GET /api/v1/admin/upload-tasks/{id}（带 iptv_admin_sid），
/// 信封原样回透；后端 404 时同样回透（前端据 code 展示失败）。
/// m22：`p.error` 的 6 条英文串由 API 的任务注册表原样存着（`handlers/
/// admin.rs` 的串本身不动），SSR 侧在回透前用当前 locale 调
/// `localize_backend_error` 映射，进度页 JS 展示到的即本地文案；同时
/// 转发 `iptv_locale` Cookie 与 Accept-Language，让后端按管理员语言
/// 渲染信封 message。
async fn upload_task_status(headers: HeaderMap, Path(id): Path<String>) -> Json<serde_json::Value> {
    let locale = locale_from_headers(&headers);
    // id 白名单：直拼上游 URL 时 `../` 可穿越打其他 GET 端点。
    if id.is_empty()
        || id.len() > 128
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        let msg = t_or(&locale, "errors.e40401", "Not found");
        return Json(serde_json::json!({ "code": 40401, "message": msg, "data": null }));
    }
    let url = format!("{}/api/v1/admin/upload-tasks/{id}", api_base());
    let mut req = client().get(&url);
    let mut cookie = String::new();
    if let Some(s) = admin_sid(&headers) {
        cookie.push_str(&format!("iptv_admin_sid={s}"));
    }
    if let Some(l) = cookie_header(&headers)
        .and_then(|h| cookie_value(&h, "iptv_locale"))
        .and_then(|l| iptv_i18n::normalize_locale(&l))
    {
        if !cookie.is_empty() {
            cookie.push_str("; ");
        }
        cookie.push_str(&format!("iptv_locale={l}"));
    }
    if !cookie.is_empty() {
        req = req.header("Cookie", cookie);
    }
    if let Some(al) = headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.trim().is_empty())
    {
        req = req.header(header::ACCEPT_LANGUAGE, al);
    }
    let Ok(res) = req.send().await else {
        let msg = t_or(
            &locale,
            "admin.onetime-error-backend-unreachable",
            "Backend unreachable",
        );
        return Json(serde_json::json!({ "code": 50000, "message": msg, "data": null }));
    };
    let mut v: serde_json::Value = res.json().await.unwrap_or(serde_json::Value::Null);
    // m22：SSR 侧映射任务错误串（JS 只原样展示 `p.error`，见 PROGRESS_PAGE）。
    if let Some(err) = v
        .get("data")
        .and_then(|d| d.get("error"))
        .and_then(|e| e.as_str())
        .map(|s| s.to_string())
    {
        let localized = localize_backend_error(&locale, &err);
        if let Some(data) = v.get_mut("data") {
            data["error"] = serde_json::json!(localized);
        }
    }
    Json(v)
}

/// M19e：行内编辑表单提交 → PATCH /api/v1/admin/groups/{id}。
#[derive(Deserialize)]
struct GroupUpdateForm {
    name: Option<String>,
    sort_weight: Option<String>,
    icon: Option<String>,
    is_default: Option<String>,
    // F45-M2：初始值快照，diff 提交（orig_name 为哨兵）。
    orig_name: Option<String>,
    orig_sort_weight: Option<String>,
    orig_icon: Option<String>,
    orig_is_default: Option<String>,
}

async fn update_group(
    headers: HeaderMap,
    Path(id): Path<i64>,
    Form(f): Form<GroupUpdateForm>,
) -> (HeaderMap, Redirect) {
    let Ok(sort_weight) = parse_opt_i32(&f.sort_weight) else {
        return ok_redirect("/admin/groups", &form_parse_error(), &headers);
    };
    // F45-M2：diff 提交——陈旧页保存不再把他人刚设的默认
    // 分组/排序覆盖回旧快照。
    let has_snapshot = f.orig_name.is_some();
    let mut body = serde_json::Map::new();
    if field_changed(&f.name, &f.orig_name, has_snapshot) {
        if let Some(v) = opt_str(&f.name) {
            body.insert("name".into(), v.into());
        }
    }
    let orig_sort_weight = parse_opt_i32(&f.orig_sort_weight).unwrap_or(None);
    if !has_snapshot || sort_weight != orig_sort_weight {
        body.insert("sort_weight".into(), sort_weight.into());
    }
    if field_changed(&f.icon, &f.orig_icon, has_snapshot) {
        // F37-L5：icon 可清空（空串原样送达）。
        body.insert("icon".into(), clearable_str(&f.icon).into());
    }
    let is_default = f.is_default.as_deref() == Some("true");
    if bool_field_changed(is_default, &f.orig_is_default, has_snapshot) {
        body.insert("is_default".into(), is_default.into());
    }
    let body = serde_json::Value::Object(body);
    let r = backend_json(
        reqwest::Method::PATCH,
        &format!("/api/v1/admin/groups/{id}"),
        Some(body),
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/groups", &r, &headers)
}

async fn delete_group(headers: HeaderMap, Path(id): Path<i64>) -> (HeaderMap, Redirect) {
    let r = backend_json(
        reqwest::Method::DELETE,
        &format!("/api/v1/admin/groups/{id}"),
        None,
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/groups", &r, &headers)
}

/// M19f：行内编辑表单提交 → PATCH /api/v1/admin/epg/sources/{id}。
#[derive(Deserialize)]
struct EpgSourceUpdateForm {
    name: Option<String>,
    url: Option<String>,
    // F45-M2：初始值快照，diff 提交（orig_name 为哨兵）。
    orig_name: Option<String>,
    orig_url: Option<String>,
}

async fn update_epg_source(
    headers: HeaderMap,
    Path(id): Path<i64>,
    Form(f): Form<EpgSourceUpdateForm>,
) -> (HeaderMap, Redirect) {
    // F45-M2：diff 提交——陈旧页只改一项不覆盖另一项。
    let has_snapshot = f.orig_name.is_some();
    let mut body = serde_json::Map::new();
    if field_changed(&f.name, &f.orig_name, has_snapshot) {
        if let Some(v) = opt_str(&f.name) {
            body.insert("name".into(), v.into());
        }
    }
    if field_changed(&f.url, &f.orig_url, has_snapshot) {
        if let Some(v) = opt_str(&f.url) {
            body.insert("url".into(), v.into());
        }
    }
    let body = serde_json::Value::Object(body);
    let r = backend_json(
        reqwest::Method::PATCH,
        &format!("/api/v1/admin/epg/sources/{id}"),
        Some(body),
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/epg", &r, &headers)
}

async fn delete_epg_source(headers: HeaderMap, Path(id): Path<i64>) -> (HeaderMap, Redirect) {
    let r = backend_json(
        reqwest::Method::DELETE,
        &format!("/api/v1/admin/epg/sources/{id}"),
        None,
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/epg", &r, &headers)
}

async fn trigger_sync(headers: HeaderMap, Path(id): Path<i64>) -> (HeaderMap, Redirect) {
    let r = backend_json(
        reqwest::Method::POST,
        &format!("/api/v1/admin/sources/{id}/sync"),
        Some(serde_json::json!({})),
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/sources", &r, &headers)
}

#[derive(Deserialize)]
struct GroupForm {
    name: String,
    sort_weight: Option<String>,
    icon: Option<String>,
    is_default: Option<String>,
}

async fn create_group(headers: HeaderMap, Form(f): Form<GroupForm>) -> (HeaderMap, Redirect) {
    let Ok(sort_weight) = parse_opt_i32(&f.sort_weight) else {
        return ok_redirect("/admin/groups", &form_parse_error(), &headers);
    };
    let body = serde_json::json!({
        "name": f.name,
        "sort_weight": sort_weight,
        "icon": opt_str(&f.icon),
        "is_default": f.is_default.as_deref() == Some("true"),
    });
    let r = backend_json(
        reqwest::Method::POST,
        "/api/v1/admin/groups",
        Some(body),
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/groups", &r, &headers)
}

#[derive(Deserialize)]
struct EpgSourceForm {
    name: String,
    url: String,
}

async fn create_epg_source(
    headers: HeaderMap,
    Form(f): Form<EpgSourceForm>,
) -> (HeaderMap, Redirect) {
    let body = serde_json::json!({ "name": f.name, "url": f.url });
    let r = backend_json(
        reqwest::Method::POST,
        "/api/v1/admin/epg/sources",
        Some(body),
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/epg", &r, &headers)
}

async fn kick_session(headers: HeaderMap, Path(id): Path<i64>) -> (HeaderMap, Redirect) {
    let r = backend_json(
        reqwest::Method::DELETE,
        &format!("/api/v1/admin/sessions/{id}"),
        None,
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/sessions", &r, &headers)
}

/// m19：映射表单提交 → PUT /api/v1/admin/epg/sources/{id}/maps。
#[derive(Deserialize)]
struct EpgChannelMapForm {
    epg_source_id: i64,
    tvg_id: String,
    channel_id: i64,
}

async fn upsert_epg_channel_map(
    headers: HeaderMap,
    Form(f): Form<EpgChannelMapForm>,
) -> (HeaderMap, Redirect) {
    let body = serde_json::json!({
        "tvg_id": f.tvg_id,
        "channel_id": f.channel_id,
    });
    let r = backend_json(
        reqwest::Method::PUT,
        &format!("/api/v1/admin/epg/sources/{}/maps", f.epg_source_id),
        Some(body),
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/epg", &r, &headers)
}

/// m19：映射删除 → DELETE /api/v1/admin/epg/maps/{id}。
async fn delete_epg_channel_map(headers: HeaderMap, Path(id): Path<i64>) -> (HeaderMap, Redirect) {
    let r = backend_json(
        reqwest::Method::DELETE,
        &format!("/api/v1/admin/epg/maps/{id}"),
        None,
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/epg", &r, &headers)
}

/// 套餐创建表单。
struct PlanForm {
    name: String,
    duration_days: i32,
    price_cents: i64,
    currency: Option<String>,
}

impl PlanForm {
    fn from_pairs(p: &FormPairs) -> Option<Self> {
        Some(Self {
            name: p.one("name")?.to_string(),
            duration_days: p.req_i32("duration_days")?,
            price_cents: p.req_i64("price_cents")?,
            currency: p.opt("currency"),
        })
    }
}

async fn create_plan(headers: HeaderMap, RawForm(raw): RawForm) -> (HeaderMap, Redirect) {
    let Some(f) = PlanForm::from_pairs(&FormPairs::parse(&String::from_utf8_lossy(&raw))) else {
        return ok_redirect("/admin/plans", &form_parse_error(), &headers);
    };
    let body = serde_json::json!({
        "name": f.name,
        "duration_days": f.duration_days,
        "price_cents": f.price_cents,
        "currency": opt_str(&f.currency),
    });
    let r = backend_json(
        reqwest::Method::POST,
        "/api/v1/admin/plans",
        Some(body),
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/plans", &r, &headers)
}

#[derive(Deserialize)]
struct AdminForm {
    username: String,
    password: String,
    role: String,
    totp_required: Option<String>,
}

async fn create_admin(headers: HeaderMap, Form(f): Form<AdminForm>) -> Response {
    let body = serde_json::json!({
        "username": f.username,
        "password": f.password,
        "role": f.role,
        "totp_required": f.totp_required.as_deref() == Some("true"),
    });
    let r = backend_json(
        reqwest::Method::POST,
        "/api/v1/admin/admins",
        Some(body),
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    if !r.ok {
        return ok_redirect("/admin/admins", &r, &headers).into_response();
    }
    // totp_required 时后端当场配给密钥：只显示一次（密钥 + otpauth URI + 二维码），
    // 用户须立即用验证器 App 扫码；首次登录输入一枚码后 TOTP 才启用。
    if let Some(secret) = r.data.get("totp_secret").and_then(|v| v.as_str()) {
        let locale = locale_from_headers(&headers);
        let rows = vec![
            (
                t_or(&locale, "admin.onetime-username", "Username"),
                r.data
                    .get("admin")
                    .and_then(|a| a.get("username"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            ),
            (
                t_or(
                    &locale,
                    "admin.onetime-totp-secret",
                    "TOTP secret (shown once)",
                ),
                secret.to_string(),
            ),
            (
                t_or(&locale, "admin.onetime-otpauth-uri", "otpauth URI"),
                r.data
                    .get("totp_uri")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            ),
        ];
        return onetime_page(
            &t_or(
                &locale,
                "admin.onetime-totp-provisioned",
                "TOTP provisioned",
            ),
            &rows,
            r.data.get("qr_png").and_then(|v| v.as_str()),
            (
                "/admin/admins",
                &t_or(&locale, "admin.onetime-back-admins", "Back to Admins"),
            ),
            &locale,
        )
        .into_response();
    }
    ok_redirect("/admin/admins", &r, &headers).into_response()
}

#[derive(Deserialize)]
struct AdminUpdateForm {
    role: String,
    totp_required: Option<String>,
    // F45-M2：初始值快照，diff 提交（orig_role 为哨兵）——
    // 安全字段：陈旧页只改一项不再把他人刚降级的角色/
    // 刚开启的 TOTP 要求覆盖回旧快照。
    orig_role: Option<String>,
    orig_totp_required: Option<String>,
}

async fn update_admin(
    headers: HeaderMap,
    Path(id): Path<i64>,
    Form(f): Form<AdminUpdateForm>,
) -> (HeaderMap, Redirect) {
    let has_snapshot = f.orig_role.is_some();
    let mut body = serde_json::Map::new();
    if field_changed(&Some(f.role.clone()), &f.orig_role, has_snapshot) {
        body.insert("role".into(), f.role.clone().into());
    }
    let totp_required = f.totp_required.as_deref() == Some("true");
    if bool_field_changed(totp_required, &f.orig_totp_required, has_snapshot) {
        body.insert("totp_required".into(), totp_required.into());
    }
    let body = serde_json::Value::Object(body);
    let r = backend_json(
        reqwest::Method::PATCH,
        &format!("/api/v1/admin/admins/{id}"),
        Some(body),
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/admins", &r, &headers)
}

async fn delete_admin(headers: HeaderMap, Path(id): Path<i64>) -> (HeaderMap, Redirect) {
    let r = backend_json(
        reqwest::Method::DELETE,
        &format!("/api/v1/admin/admins/{id}"),
        None,
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/admins", &r, &headers)
}

async fn reset_admin_totp(headers: HeaderMap, Path(id): Path<i64>) -> (HeaderMap, Html<String>) {
    let r = backend_json(
        reqwest::Method::POST,
        &format!("/api/v1/admin/admins/{id}/reset-totp"),
        Some(serde_json::json!({})),
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    if !r.ok {
        let locale = locale_from_headers(&headers);
        let e = r
            .error
            .map(|e| localize_backend_error(&locale, &e))
            .unwrap_or_else(|| {
                t_or(
                    &locale,
                    "admin.onetime-error-reset-totp-failed",
                    "Failed to reset TOTP",
                )
            });
        return error_page(&locale, &e, "/admin/admins", "common.back", "Back");
    }
    let locale = locale_from_headers(&headers);
    let rows = vec![
        (
            t_or(
                &locale,
                "admin.onetime-totp-secret",
                "TOTP secret (shown once)",
            ),
            r.data
                .get("totp_secret")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        ),
        (
            t_or(&locale, "admin.onetime-otpauth-uri", "otpauth URI"),
            r.data
                .get("totp_uri")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        ),
    ];
    onetime_page(
        &t_or(
            &locale,
            "admin.onetime-totp-reprovisioned",
            "TOTP re-provisioned",
        ),
        &rows,
        r.data.get("qr_png").and_then(|v| v.as_str()),
        (
            "/admin/admins",
            &t_or(&locale, "admin.onetime-back-admins", "Back to Admins"),
        ),
        &locale,
    )
}

/// 行内编辑表单提交 → PATCH /api/v1/admin/plans/{id}。
struct PlanUpdateForm {
    name: Option<String>,
    duration_days: Option<String>,
    price_cents: Option<String>,
    currency: Option<String>,
    // F45-L3：currency 原样在场值——p.opt 会把空串过滤为
    // None，使「在场清空报错」检查成死代码；原样保留再判。
    currency_raw: Option<String>,
    // F45-M2：初始值快照，diff 提交（orig_name 为哨兵）。
    orig_name: Option<String>,
    orig_duration_days: Option<String>,
    orig_price_cents: Option<String>,
    orig_currency: Option<String>,
}

impl PlanUpdateForm {
    fn from_pairs(p: &FormPairs) -> Self {
        Self {
            name: p.opt("name"),
            duration_days: p.opt("duration_days"),
            price_cents: p.opt("price_cents"),
            currency: p.opt("currency"),
            currency_raw: p.one("currency").map(|v| v.to_string()),
            orig_name: p.one("orig_name").map(|v| v.to_string()),
            orig_duration_days: p.one("orig_duration_days").map(|v| v.to_string()),
            orig_price_cents: p.one("orig_price_cents").map(|v| v.to_string()),
            orig_currency: p.one("orig_currency").map(|v| v.to_string()),
        }
    }
}

async fn update_plan(
    headers: HeaderMap,
    Path(id): Path<i64>,
    RawForm(raw): RawForm,
) -> (HeaderMap, Redirect) {
    let f = PlanUpdateForm::from_pairs(&FormPairs::parse(&String::from_utf8_lossy(&raw)));
    let (Ok(duration_days), Ok(price_cents)) = (
        parse_opt_i32(&f.duration_days),
        parse_opt_i64(&f.price_cents),
    ) else {
        return ok_redirect("/admin/plans", &form_parse_error(), &headers);
    };
    // F44-L2/F45-L3：currency 在场但清空明确报错，不假
    // 成功（判原样在场值，p.opt 过滤后的 currency 永不为空）。
    if f.currency_raw
        .as_deref()
        .is_some_and(|v| v.trim().is_empty())
    {
        return ok_redirect("/admin/plans", &form_parse_error(), &headers);
    }
    // F45-M2：diff 提交——陈旧页只改一项不再覆盖他人刚改
    // 的价格/时长/币种。
    let has_snapshot = f.orig_name.is_some();
    let mut body = serde_json::Map::new();
    if field_changed(&f.name, &f.orig_name, has_snapshot) {
        if let Some(v) = opt_str(&f.name) {
            body.insert("name".into(), v.into());
        }
    }
    let orig_duration_days = parse_opt_i32(&f.orig_duration_days).unwrap_or(None);
    if !has_snapshot || duration_days != orig_duration_days {
        body.insert("duration_days".into(), duration_days.into());
    }
    let orig_price_cents = parse_opt_i64(&f.orig_price_cents).unwrap_or(None);
    if !has_snapshot || price_cents != orig_price_cents {
        body.insert("price_cents".into(), price_cents.into());
    }
    if field_changed(&f.currency, &f.orig_currency, has_snapshot) {
        if let Some(v) = opt_str(&f.currency) {
            body.insert("currency".into(), v.into());
        }
    }
    let body = serde_json::Value::Object(body);
    let r = backend_json(
        reqwest::Method::PATCH,
        &format!("/api/v1/admin/plans/{id}"),
        Some(body),
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/plans", &r, &headers)
}

async fn delete_plan(headers: HeaderMap, Path(id): Path<i64>) -> (HeaderMap, Redirect) {
    let r = backend_json(
        reqwest::Method::DELETE,
        &format!("/api/v1/admin/plans/{id}"),
        None,
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/plans", &r, &headers)
}

#[derive(Deserialize)]
struct SettingForm {
    key: String,
    value: String,
}

async fn update_settings(headers: HeaderMap, Form(f): Form<SettingForm>) -> (HeaderMap, Redirect) {
    let value: serde_json::Value =
        serde_json::from_str(&f.value).unwrap_or_else(|_| serde_json::json!(f.value));
    let body = serde_json::json!({ f.key: value });
    let r = backend_json(
        reqwest::Method::PATCH,
        "/api/v1/admin/settings",
        Some(body),
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/settings", &r, &headers)
}

/// v0.1.10（问题 7）：注册开关——`Toggle` 未勾选时不提交该字段，
/// 按关处理（`== Some("true")` 为开，否则关；与 `SourceUpdateForm.enabled`
/// 的注释模式同款：未勾选即不提交）。
#[derive(Deserialize)]
struct RegistrationToggleForm {
    allow_public_registration: Option<String>,
}

async fn update_registration_toggle(
    headers: HeaderMap,
    Form(f): Form<RegistrationToggleForm>,
) -> (HeaderMap, Redirect) {
    let open = f.allow_public_registration.as_deref() == Some("true");
    let body = serde_json::json!({ "allow_public_registration": open });
    let r = backend_json(
        reqwest::Method::PATCH,
        "/api/v1/admin/settings",
        Some(body),
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/settings", &r, &headers)
}

/// m22：文案覆盖编辑表单 → PUT /api/v1/admin/i18n-overrides。
#[derive(Deserialize)]
struct I18nOverrideForm {
    locale: String,
    key: String,
    value: String,
}

async fn upsert_i18n_override(
    headers: HeaderMap,
    Form(f): Form<I18nOverrideForm>,
) -> (HeaderMap, Redirect) {
    let body = serde_json::json!({
        "locale": f.locale,
        "key": f.key,
        "value": f.value,
    });
    let r = backend_json(
        reqwest::Method::PUT,
        "/api/v1/admin/i18n-overrides",
        Some(body),
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/settings", &r, &headers)
}

/// m22：文案覆盖删除表单 → DELETE /api/v1/admin/i18n-overrides?locale=&key=。
/// 表单把 locale/key 放在 action 的查询串里（无 body 字段），故这里取 Query。
#[derive(Deserialize)]
struct I18nOverrideDeleteForm {
    locale: String,
    key: String,
}

async fn delete_i18n_override(
    headers: HeaderMap,
    Query(f): Query<I18nOverrideDeleteForm>,
) -> (HeaderMap, Redirect) {
    // locale/key 经后端校验（支持语言 + 点分 key 形），此处只做 URL 编码。
    let path = format!(
        "/api/v1/admin/i18n-overrides?locale={}&key={}",
        pct_encode(&f.locale),
        pct_encode(&f.key)
    );
    let r = backend_json(
        reqwest::Method::DELETE,
        &path,
        None,
        admin_sid(&headers).as_deref(),
        forwarded_for(&headers).as_deref(),
        csrf_token(&headers).as_deref(),
        &headers,
    )
    .await;
    ok_redirect("/admin/settings", &r, &headers)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// m22：`localize_backend_error` 对新增 6 条上传任务串的映射（en）。
    #[test]
    fn localize_backend_error_upload_tasks_en() {
        assert_eq!(
            localize_backend_error("en", "read upload failed"),
            "Failed to read upload"
        );
        assert_eq!(
            localize_backend_error("en", "parse upload failed"),
            "Failed to parse upload"
        );
        assert_eq!(
            localize_backend_error("en", "source not found"),
            "Source not found"
        );
        // Fluent 把 `{ $detail }` 插值包在 U+2068/U+2069 双向隔离符里
        // （与现有 `$args` 文案同款行为），断言按真实渲染值写。
        assert_eq!(
            localize_backend_error("en", "read source failed: boom"),
            "Failed to read source: \u{2068}boom\u{2069}"
        );
        assert_eq!(
            localize_backend_error("en", "create source failed: boom"),
            "Failed to create source: \u{2068}boom\u{2069}"
        );
        assert_eq!(
            localize_backend_error("en", "import channels failed: boom"),
            "Failed to import channels: \u{2068}boom\u{2069}"
        );
        assert_eq!(
            localize_backend_error("en", "backend unreachable"),
            "Backend unreachable"
        );
        // 未知串原样透传（已由 API 本地化中间件翻过的 message）。
        assert_eq!(
            localize_backend_error("en", "totally unknown"),
            "totally unknown"
        );
    }

    /// N2-G1 测试 mock API：`GET /api/v1/admin/admins` 只认
    /// `iptv_admin_sid=good`；上传端点记录收到的 body 字节数并
    /// 回 task_id。返回 (base_url, 收到的上传字节数)。
    async fn mock_api() -> (String, std::sync::Arc<std::sync::Mutex<usize>>) {
        use axum::routing::{get, post};
        let received = std::sync::Arc::new(std::sync::Mutex::new(0usize));
        let received_clone = received.clone();
        let app = Router::new()
            .route(
                "/api/v1/admin/admins",
                get(|headers: HeaderMap| async move {
                    let ok = headers
                        .get(header::COOKIE)
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|c| c.contains("iptv_admin_sid=good"));
                    if ok {
                        (StatusCode::OK, Json(serde_json::json!({"code":0,"message":"ok","data":[]})))
                    } else {
                        (
                            StatusCode::UNAUTHORIZED,
                            Json(serde_json::json!({"code":40101,"message":"unauthorized","data":null})),
                        )
                    }
                }),
            )
            .route(
                "/api/v1/admin/sources/upload",
                post(move |body: axum::body::Bytes| {
                    let received = received_clone.clone();
                    async move {
                        *received.lock().unwrap() = body.len();
                        Json(serde_json::json!({"code":0,"message":"ok","data":{"task_id":"t1"}}))
                    }
                })
                .layer(axum::extract::DefaultBodyLimit::disable()),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}"), received)
    }

    /// IPTV_API_BASE 是进程级 env，上传测试串行跑防互相覆盖。
    fn api_base_lock() -> &'static tokio::sync::Mutex<()> {
        static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
        LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
    }

    async fn multipart_from(body: Vec<u8>, boundary: &str) -> Multipart {
        use axum::extract::FromRequest;
        let mut req = Request::builder()
            .method("POST")
            .header(
                header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(axum::body::Body::from(body))
            .unwrap();
        // 与路由上挂的 layer 同款：关掉默认 2MB 体限。
        axum::extract::DefaultBodyLimit::disable().apply(&mut req);
        Multipart::from_request(req, &()).await.unwrap()
    }

    fn upload_headers(sid: Option<&str>) -> HeaderMap {
        let mut headers = HeaderMap::new();
        let cookie = match sid {
            Some(sid) => format!("iptv_locale=en; iptv_admin_sid={sid}"),
            None => "iptv_locale=en".to_string(),
        };
        headers.insert(header::COOKIE, cookie.parse().unwrap());
        headers
    }

    /// N2-G1：未登录/会话无效时读 body 前就拒绝——错误页是会话
    /// 过期文案而不是读取失败，mock 上传端点收不到任何字节。
    #[tokio::test]
    async fn upload_m3u_rejects_unauthenticated_before_reading_body() {
        let _guard = api_base_lock().lock().await;
        let (base, received) = mock_api().await;
        std::env::set_var("IPTV_API_BASE", &base);
        let boundary = "----iptvtestboundary";
        let body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"x.m3u\"\r\n\r\n#EXTM3U\r\n--{boundary}--\r\n"
        )
        .into_bytes();
        for sid in [None, Some("bad")] {
            let multipart = multipart_from(body.clone(), boundary).await;
            let (_, Html(html)) = upload_m3u(upload_headers(sid), multipart).await;
            assert!(
                html.contains("Session expired") || html.contains("sign in"),
                "sid={sid:?} 应先鉴权拒绝: {html}"
            );
            assert!(!html.contains("Failed to read upload"), "{html}");
        }
        assert_eq!(*received.lock().unwrap(), 0, "未鉴权不得转发任何 body");
        std::env::remove_var("IPTV_API_BASE");
    }

    /// N-G3 + N2-G1：已鉴权时 >2MB 的 M3U 上传在 disable 体限
    /// 后完整读入并转发（mock 收到 >3MB 即证明没被截断）。
    #[tokio::test]
    async fn upload_m3u_over_2mb_not_truncated() {
        let _guard = api_base_lock().lock().await;
        let (base, received) = mock_api().await;
        std::env::set_var("IPTV_API_BASE", &base);
        let boundary = "----iptvtestboundary";
        let mut body = Vec::new();
        body.extend_from_slice(
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\nbig\r\n")
                .as_bytes(),
        );
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"big.m3u\"\r\nContent-Type: text/plain\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(b"#EXTM3U\n");
        body.resize(body.len() + 3 * 1024 * 1024, b'x');
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let multipart = multipart_from(body, boundary).await;
        let (_, Html(html)) = upload_m3u(upload_headers(Some("good")), multipart).await;
        std::env::remove_var("IPTV_API_BASE");
        assert!(
            *received.lock().unwrap() > 3 * 1024 * 1024,
            "mock 应收到完整 >3MB body，实际 {}",
            received.lock().unwrap()
        );
        assert!(html.contains("upload-status"), "应进进度页: {html}");
    }

    /// N-G3：已鉴权但缺 file 字段显式报错，不再转发空文件建任务。
    #[tokio::test]
    async fn upload_m3u_missing_file_errors() {
        let _guard = api_base_lock().lock().await;
        let (base, _received) = mock_api().await;
        std::env::set_var("IPTV_API_BASE", &base);
        let boundary = "----iptvtestboundary";
        let body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\nx\r\n--{boundary}--\r\n"
        )
        .into_bytes();
        let multipart = multipart_from(body, boundary).await;
        let (_, Html(html)) = upload_m3u(upload_headers(Some("good")), multipart).await;
        std::env::remove_var("IPTV_API_BASE");
        assert!(html.contains("Failed to read upload"), "{html}");
    }

    /// m22：同一批串在简体中文下的映射（含 `$detail` 占位符）。
    #[test]
    fn localize_backend_error_upload_tasks_zh() {
        assert_eq!(
            localize_backend_error("zh-Hans-CN", "read upload failed"),
            "读取上传失败"
        );
        assert_eq!(
            localize_backend_error("zh-Hans-CN", "import channels failed: boom"),
            "导入频道失败：\u{2068}boom\u{2069}"
        );
        assert_eq!(
            localize_backend_error("zh-Hans-CN", "read source failed: boom"),
            "读取订阅源失败：\u{2068}boom\u{2069}"
        );
    }
    #[test]
    fn safe_redirect_rejects_backslash_and_controls() {
        assert_eq!(safe_redirect("/me?page=2", "/me"), "/me?page=2");
        assert_eq!(safe_redirect("//evil.com", "/me"), "/me");
        assert_eq!(safe_redirect("/\\evil.com", "/me"), "/me");
        assert_eq!(safe_redirect("/\t/evil.com", "/me"), "/me");
        assert_eq!(safe_redirect("/me\nSet-Cookie: x", "/me"), "/me");
        assert_eq!(safe_redirect("https://evil.com", "/me"), "/me");
    }

    #[test]
    fn g45_forwarded_headers_peer_gating() {
        // G45-M4：非 loopback 对端伪造 XFF/XFH/XFP
        // 被改写/剥除；loopback（网关）原样保留；
        // 无对端信息全剥。
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "example.com:8081".parse().unwrap());
        h.insert("x-forwarded-for", "1.2.3.4".parse().unwrap());
        h.insert("x-real-ip", "1.2.3.4".parse().unwrap());
        h.insert("x-forwarded-host", "evil.example".parse().unwrap());
        h.insert("x-forwarded-proto", "https".parse().unwrap());
        sanitize_forwarded_headers(&mut h, Some("203.0.113.7".parse().unwrap()));
        assert_eq!(h.get("x-forwarded-for").unwrap(), "203.0.113.7");
        assert_eq!(h.get("x-real-ip").unwrap(), "203.0.113.7");
        assert_eq!(h.get("x-forwarded-host").unwrap(), "example.com:8081");
        assert!(h.get("x-forwarded-proto").is_none());

        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "198.51.100.9".parse().unwrap());
        h.insert("x-forwarded-proto", "https".parse().unwrap());
        sanitize_forwarded_headers(&mut h, Some("127.0.0.1".parse().unwrap()));
        assert_eq!(h.get("x-forwarded-for").unwrap(), "198.51.100.9");
        assert_eq!(h.get("x-forwarded-proto").unwrap(), "https");

        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "1.2.3.4".parse().unwrap());
        sanitize_forwarded_headers(&mut h, None);
        assert!(h.get("x-forwarded-for").is_none());
    }

    #[test]
    fn csrf_origin_rules() {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "example.com".parse().unwrap());
        // 带会话两头皆无拒；无会话放行（老浏览器登录）。
        assert!(csrf_origin_rejected(&h, true, true));
        assert!(!csrf_origin_rejected(&h, false, true));
        // same-site / Origin:null 无会话也拒（login CSRF）。
        let mut h2 = h.clone();
        h2.insert("sec-fetch-site", "same-site".parse().unwrap());
        assert!(csrf_origin_rejected(&h2, false, true));
        let mut h3 = h.clone();
        h3.insert(header::ORIGIN, "null".parse().unwrap());
        assert!(csrf_origin_rejected(&h3, false, true));
        // 同源归一：大小写/尾点/默认端口不误拒。
        let mut h4 = h.clone();
        h4.insert(header::ORIGIN, "https://Example.COM.:443".parse().unwrap());
        assert!(!csrf_origin_rejected(&h4, true, true));
        // F-L1：无 Origin + Sec-Fetch-Site none 拒、
        // same-origin 放行。
        let mut h6 = h.clone();
        h6.insert("sec-fetch-site", "none".parse().unwrap());
        assert!(csrf_origin_rejected(&h6, true, true));
        assert!(csrf_origin_rejected(&h6, false, true));
        let mut h7 = h.clone();
        h7.insert("sec-fetch-site", "same-origin".parse().unwrap());
        assert!(!csrf_origin_rejected(&h7, true, true));
        // 跨源拒。
        let mut h5 = h.clone();
        h5.insert(header::ORIGIN, "https://evil.com".parse().unwrap());
        assert!(csrf_origin_rejected(&h5, true, true));
        // F44-L7：端口前导零归一；不信任转发头时伪造
        // XFH 不能洗白跨源 Origin，信任时才认 XFH。
        let mut h8 = h.clone();
        h8.insert(header::ORIGIN, "https://example.com:0443".parse().unwrap());
        assert!(!csrf_origin_rejected(&h8, true, true));
        let mut h9 = h.clone();
        h9.insert(header::ORIGIN, "https://evil.com".parse().unwrap());
        h9.insert("x-forwarded-host", "evil.com".parse().unwrap());
        assert!(csrf_origin_rejected(&h9, true, false));
        assert!(!csrf_origin_rejected(&h9, true, true));
    }
    #[test]
    fn cookie_value_rejects_conflicting_duplicates() {
        // F-M1: tossed duplicate with a different value -> None;
        // same-value duplicates (Path=/ + Path=/admin) pass.
        assert_eq!(
            cookie_value("iptv_csrf=abc; iptv_csrf=evil", "iptv_csrf"),
            None
        );
        assert_eq!(
            cookie_value("iptv_csrf=abc; iptv_csrf=abc", "iptv_csrf").as_deref(),
            Some("abc")
        );
        assert_eq!(
            cookie_value("a=1; iptv_csrf=abc", "iptv_csrf").as_deref(),
            Some("abc")
        );
    }

    /// F45-M2：diff 判定——有快照只认真变化（trim 后比），
    /// 无快照一律视为变化（旧表单全字段回落）；bool 快照
    /// "true"/"false" 与 checkbox 在场口径一致。
    #[test]
    fn diff_field_changed_rules() {
        let v = |s: &str| Some(s.to_string());
        assert!(!field_changed(&v("a"), &v("a"), true));
        assert!(!field_changed(&v(" a "), &v("a"), true));
        assert!(field_changed(&v("b"), &v("a"), true));
        assert!(field_changed(&v(""), &v("a"), true));
        assert!(!field_changed(&None, &v(""), true));
        assert!(field_changed(&v("a"), &v("a"), false));
        assert!(!bool_field_changed(true, &v("true"), true));
        assert!(!bool_field_changed(false, &v("false"), true));
        assert!(bool_field_changed(false, &v("true"), true));
        assert!(bool_field_changed(true, &v("false"), true));
        assert!(bool_field_changed(false, &v("false"), false));
    }

    /// F45-L3：plan currency 在场空串须原样保留供报错判定
    /// （p.opt 过滤后为 None，检查曾为死代码）。
    #[test]
    fn plan_currency_raw_preserves_empty() {
        let f = PlanUpdateForm::from_pairs(&FormPairs::parse(
            "name=x&currency=&orig_name=x&orig_currency=USD",
        ));
        assert_eq!(f.currency, None);
        assert_eq!(f.currency_raw.as_deref(), Some(""));
        assert_eq!(f.orig_currency.as_deref(), Some("USD"));
        let f = PlanUpdateForm::from_pairs(&FormPairs::parse("name=x"));
        assert_eq!(f.currency_raw, None);
    }

    /// F45-L6：手写敏感页响应带 no-store + Referrer-Policy。
    #[test]
    fn no_store_html_headers() {
        let (headers, _) = no_store_html("<p>x</p>".to_string());
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(headers[header::REFERRER_POLICY], "same-origin");
    }
}
