//! 用户端门户二进制（开发文档 §4）。
//!
//! Leptos SSR + hydrate：`leptos_routes` + `shell()`；hydrate 产物由
//! cargo-leptos 构建（见 Dockerfile / release.yml），打进镜像与 Release
//! 包的 `site/`，运行时由 `LEPTOS_SITE_ROOT` 指向（默认 `target/site`）。
//! 输出名 `iptv-portal` 见 `crates/iptv-portal/Cargo.toml` 的
//! `[package.metadata.leptos]`（此前缺失导致 shell 引用空名的 /pkg/.js）。
//! 变更处理器是纯 Axum POST，无 hydrate 也能工作，包括账号登录/注册、
//! 补设账号、改密码、订阅 Token 自定义/重置、退出、语言、设备下线与设置。
//!
//! 监听地址由 Leptos 配置决定（`LEPTOS_SITE_ADDR`，默认 127.0.0.1:3000）；
//! 后端地址 `IPTV_API_BASE`，默认 http://127.0.0.1:8080。
// 作者: Passwd Word

use axum::{
    extract::{Form, Path, Request},
    http::{header, HeaderMap, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
    Router,
};
use iptv_design::design_tokens_css;
use iptv_portal::{api_base, cookie_value, shell, App};
use leptos_axum::{generate_route_list, LeptosRoutes};
use serde::Deserialize;

#[tokio::main]
async fn main() {
    // 先读工作目录的 .env（不存在则忽略；已有环境变量优先，不会被覆盖）。
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    // m22：启动时读库装入 i18n 覆盖（与 API main.rs 同款；门户此前从不
    // 读 `i18n_override` 表，覆盖文案在门户永不生效。读库失败只记警告，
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
    let conf = leptos::config::get_configuration(None).expect("leptos config");
    let leptos_options = conf.leptos_options;
    // 单端口部署时用专属变量定内部监听地址（.env 里门户/后台各写一行）；
    // 没设则回落到 Leptos 的 LEPTOS_SITE_ADDR（默认 127.0.0.1:3000）。
    let addr = std::env::var("IPTV_PORTAL_ADDR")
        .ok()
        .and_then(|s| s.parse::<std::net::SocketAddr>().ok())
        .unwrap_or(leptos_options.site_addr);
    let routes = generate_route_list(App);
    let app = Router::new()
        .route("/design.css", get(design_css))
        .route("/vendor/hls.min.js", get(hls_vendor_js))
        .route("/healthz", get(|| async { "ok" }))
        .route("/login", post(login))
        .route("/register", post(register))
        .route("/logout", post(logout))
        .route("/logout-all", post(logout_all))
        .route("/locale", post(set_locale))
        .route("/me/account/setup", post(setup_account))
        .route("/me/password", post(change_password))
        .route("/me/subscription-token", post(update_subscription_token))
        .route(
            "/me/subscription-token/reset",
            post(reset_subscription_token),
        )
        .route("/me/devices/{session_id}/kick", post(kick_device))
        .route("/me/settings", post(save_settings))
        .route("/watch/{channel_id}/quality", post(change_quality))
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
    tracing::info!("portal listening on {addr}");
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

/// m16：`GET /vendor/hls.min.js`——hls.js 1.5.13 打进二进制（`include_bytes!`），
/// 播放器非 Safari 时经 MSE 接它；不走运行时 CDN 外链，离线部署不断链。
/// 文件在 `crates/iptv-portal/vendor/hls.min.js`（固定版本，见该目录 README）。
/// 网关把 `/{*rest}` 全量代理到门户，故经 8081 同样可达。
async fn hls_vendor_js() -> ([(header::HeaderName, &'static str); 2], &'static [u8]) {
    (
        [
            (header::CONTENT_TYPE, "text/javascript"),
            // 旧 G11：文件名无内容哈希，immutable 一年会让升级后
            // 旧 hls.js 长期滞留；与网关白名单口径一致 1 小时。
            (
                header::CACHE_CONTROL,
                "public, max-age=3600, must-revalidate",
            ),
        ],
        include_bytes!("../vendor/hls.min.js"),
    )
}

/// 进程级复用客户端（连接池）；构建失败直接退出，不静默降级
/// 为默认客户端丢超时（与网关同口径）。
fn client() -> reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| {
            match reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(15))
                .build()
            {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("portal: refusing to start: cannot build HTTP client: {e}");
                    std::process::exit(1);
                }
            }
        })
        .clone()
}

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

fn portal_sid(headers: &HeaderMap) -> Option<String> {
    cookie_header(headers).and_then(|h| cookie_value(&h, "iptv_portal_sid"))
}

/// m14：入站请求里的双提交 token（`iptv_csrf` Cookie 值），供转发给 API 用。
fn csrf_token(headers: &HeaderMap) -> Option<String> {
    // F37-L1：空值 iptv_csrf 视为没有——残留空 cookie 时
    // 中间件据此补发新 token 自愈，转发也不带空 token
    // （此前空串算有、永不补发，全部写操作恒 403）。
    cookie_header(headers)
        .and_then(|h| cookie_value(&h, "iptv_csrf"))
        .filter(|v| !v.trim().is_empty())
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
        // 两头皆缺失；Sec-Fetch-Site 为 none/未知值一律拒
        // （正常浏览器表单不会发此组合）。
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

/// m14 双提交 Cookie（§13）：浏览器写请求的第一道防线在 SSR 层。
///
/// 浏览器→SSR 的写请求分两类，都过这个中间件：
/// - 纯 Axum POST 表单（登录/退出/语言/设置/下线设备/切清晰度）与 Leptos
///   server fn POST：表单发不出自定义头，故不走双提交字段，改走
///   Origin 比对（有 Origin 时必须与 `X-Forwarded-Host` 或 `Host` 同源，
///   网关会覆盖写 XFH）+ 辅助信号 `Sec-Fetch-Site: cross-site` 直接拒。
///   现代浏览器对 POST 一定带 Origin / Sec-Fetch-Site，跨站表单 POST
///   两项全中、必然被拦；同源请求两项都过。
/// - 带 `X-CSRF-Token` 头的请求（如将来浏览器直调 API 的 fetch）：头值
///   必须与 `iptv_csrf` Cookie 等时一致，否则 403。
///
/// 另：响应时若请求带会话 Cookie 却没有 `iptv_csrf` Cookie，就签发一个
/// （256 bit 换算：uuid v4 122 bit 熵，CSRF token 够用；非 HttpOnly，
/// 供前端/SSR 读取；`SameSite=Lax`）。这样登录成功后的首个页面响应就把
/// token 交给浏览器，之后的 SSR→API 转发才能带上双提交头；旧会话
/// （部署前已登录、尚无该 Cookie）也在下一次响应里自动补发，无需重新登录。
/// 退出时由各 logout handler 清掉该 Cookie（见下）。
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
            // 一律拒（F37-M1 起 API 侧同口径；唯一差异是 API
            // 对带会话两头皆无放行以容 SSR 转发）。同源 fetch
            // 带 Origin/same-origin 不受影响。
            let has_session = portal_sid(&headers).is_some_and(|v| !v.trim().is_empty());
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
            let has_session = portal_sid(&headers).is_some_and(|v| !v.trim().is_empty());
            if csrf_origin_rejected(&headers, has_session, trust_forwarded) {
                return (StatusCode::FORBIDDEN, "cross-site write rejected").into_response();
            }
        }
    }
    let had_session = cookie_header(&headers)
        .and_then(|c| cookie_value(&c, "iptv_portal_sid"))
        .is_some_and(|v| !v.trim().is_empty());
    let had_csrf = csrf_token(&headers).is_some();
    let mut resp = next.run(req).await;
    if had_session && !had_csrf {
        let token = uuid::Uuid::new_v4().simple().to_string();
        if let Ok(v) = header::HeaderValue::from_str(&format!(
            "iptv_csrf={token}; Path=/; SameSite=Lax; Max-Age=7776000"
        )) {
            resp.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    resp
}

/// POST 后端 JSON 接口；返回 `(http_status, data, set_cookie)`。
/// `headers` 为入站请求头：会话/Cookie 与双提交 token 由此取。
/// m22：另转发浏览器的 `iptv_locale` Cookie 与 `Accept-Language`，API
/// 的错误本地化中间件才能按用户真实语言渲染 message（此前只转发会
/// 话/CSRF，API 一律回退系统默认简体中文）；后端不可达时返回
/// `{"error": "backend unreachable"}` 而非空 data，登录页才能把失败
/// 展示出来（此前静默跳去 /me）。
async fn backend_post(
    path: &str,
    body: serde_json::Value,
    headers: &HeaderMap,
) -> (
    reqwest::StatusCode,
    Option<serde_json::Value>,
    Option<String>,
) {
    backend_request(reqwest::Method::POST, path, body, headers).await
}

async fn backend_put(
    path: &str,
    body: serde_json::Value,
    headers: &HeaderMap,
) -> (
    reqwest::StatusCode,
    Option<serde_json::Value>,
    Option<String>,
) {
    backend_request(reqwest::Method::PUT, path, body, headers).await
}

async fn backend_patch(
    path: &str,
    body: serde_json::Value,
    headers: &HeaderMap,
) -> (
    reqwest::StatusCode,
    Option<serde_json::Value>,
    Option<String>,
) {
    backend_request(reqwest::Method::PATCH, path, body, headers).await
}

async fn backend_request(
    method: reqwest::Method,
    path: &str,
    body: serde_json::Value,
    headers: &HeaderMap,
) -> (
    reqwest::StatusCode,
    Option<serde_json::Value>,
    Option<String>,
) {
    let url = format!("{}{path}", api_base());
    let mut req = client().request(method, &url).json(&body);
    let sid = portal_sid(headers);
    let csrf = csrf_token(headers);
    let mut cookie = String::new();
    if let Some(s) = sid.as_deref() {
        cookie.push_str(&format!("iptv_portal_sid={s}"));
    }
    if let Some(c) = csrf.as_deref() {
        if !cookie.is_empty() {
            cookie.push_str("; ");
        }
        cookie.push_str(&format!("iptv_csrf={c}"));
        req = req.header("x-csrf-token", c);
    }
    // m22：语言转发（Cookie 优先，Accept-Language 兜底）。
    if let Some(l) = cookie_header(headers)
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
    if let Some(xff) = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
    {
        req = req.header("X-Forwarded-For", xff);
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
    if !cookie.is_empty() {
        req = req.header("Cookie", cookie);
    }
    let Ok(res) = req.send().await else {
        return (
            reqwest::StatusCode::BAD_GATEWAY,
            Some(serde_json::json!({ "error": "backend unreachable" })),
            None,
        );
    };
    let status = res.status();
    let set_cookie = res
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let env: serde_json::Value = res.json().await.unwrap_or(serde_json::Value::Null);
    let data = env.get("data").cloned();
    let code = env.get("code").and_then(|c| c.as_i64()).unwrap_or(-1);
    if code != 0 {
        let msg = env
            .get("message")
            .and_then(|m| m.as_str())
            .unwrap_or("error")
            .to_string();
        return (
            status,
            Some(serde_json::json!({ "error": msg })),
            set_cookie,
        );
    }
    (status, data, set_cookie)
}

/// DELETE 后端接口：`Ok(())` 成功，`Err(message)` 为 API
/// 信封错误文案（F-L3：此前只看 HTTP 状态且调用方丢弃，
/// 下线设备失败静默）。信封 code!=0 即失败，哪怕 HTTP 200。
async fn backend_delete(path: &str, headers: &HeaderMap) -> Result<(), String> {
    let url = format!("{}{path}", api_base());
    let mut req = client().delete(&url);
    let sid = portal_sid(headers);
    let csrf = csrf_token(headers);
    let mut cookie = String::new();
    if let Some(s) = sid.as_deref() {
        cookie.push_str(&format!("iptv_portal_sid={s}"));
    }
    if let Some(c) = csrf.as_deref() {
        if !cookie.is_empty() {
            cookie.push_str("; ");
        }
        cookie.push_str(&format!("iptv_csrf={c}"));
        req = req.header("x-csrf-token", c);
    }
    // m22：语言转发（与 backend_post 同款；DELETE 无响应体，只影响
    // API 侧的错误日志/限流文案语言）。
    if let Some(l) = cookie_header(headers)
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
    if let Some(xff) = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
    {
        req = req.header("X-Forwarded-For", xff);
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
    if !cookie.is_empty() {
        req = req.header("Cookie", cookie);
    }
    let Ok(res) = req.send().await else {
        return Err("backend unreachable".to_string());
    };
    let status = res.status();
    let env: serde_json::Value = res.json().await.unwrap_or(serde_json::Value::Null);
    let code = env.get("code").and_then(|c| c.as_i64()).unwrap_or(-1);
    if status.is_success() && code == 0 {
        Ok(())
    } else {
        Err(env
            .get("message")
            .and_then(|m| m.as_str())
            .unwrap_or("error")
            .to_string())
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

/// 站内跳转校验共用 iptv-ui 单份实现（G-L12/F-L2）。
fn safe_redirect(to: &str, fallback: &str) -> String {
    iptv_ui::safe_redirect(to, fallback)
}

/// flash 提示 Cookie（F-L3）：操作结果经短时效 Cookie 回显，
/// 不再拼 `?error=`/`?saved=` 查询串（链接可塞任意文案）。
fn flash_cookie(error: Option<&str>, target: &str) -> String {
    format!(
        "iptv_flash_portal={}; Path=/; SameSite=Lax; Max-Age=90",
        iptv_ui::flash_cookie_value_for(error, target)
    )
}

/// 带 flash 提示跳转：error 为 None 时显示「已保存」。
/// F-L1：Cookie 绑定目标路径，只在目标页展示不串页。
fn flash_redirect(to: &str, error: Option<&str>, cookies: &[String]) -> (HeaderMap, Redirect) {
    let mut all: Vec<String> = cookies.to_vec();
    all.push(flash_cookie(error, to));
    redirect_with_cookies(to, &all)
}

/// 从请求头 Cookie 读 `iptv_locale`，非法/缺失时回退 `DEFAULT_LOCALE`（m13）。
/// F-M1：返回规范化值而非 Cookie 原值——`en-…` 任意后缀都判
/// Some，原值直拼 HTML lang 属性可被子域投毒 XSS。
fn locale_from_headers(headers: &HeaderMap) -> String {
    // F-L8：Cookie 缺失时按 Accept-Language 协商（注册写库
    // locale 与错误文案此前忽略浏览器语言恒回默认简体）。
    let cookie = cookie_header(headers).and_then(|h| cookie_value(&h, "iptv_locale"));
    let accept = headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok());
    iptv_i18n::I18n::negotiate(None, cookie.as_deref(), accept)
}

/// m22：main.rs 内的文案走 FTL（与后台 main.rs 的 `t_or` 同 key 体系；
/// 缺 key 时回退英文兜底并打警告）。
fn t_or(locale: &str, key: &str, fallback: &str) -> String {
    let v = iptv_i18n::I18n::new().t_simple(locale, key);
    if v == key {
        tracing::warn!("i18n 缺 key：`{key}`（locale `{locale}`），回退英文兜底");
        fallback.to_string()
    } else {
        v
    }
}

/// m22：登录失败时 SSR 自产的英文哨兵（`backend unreachable`）在展示
/// 时翻成本地文案；API 的 message 已按转发过去的 locale 本地化过，
/// 原样透传。
fn localize_login_error(locale: &str, msg: &str) -> String {
    match msg {
        "backend unreachable" => t_or(
            locale,
            "admin.onetime-error-backend-unreachable",
            "Backend unreachable",
        ),
        _ => msg.to_string(),
    }
}

#[derive(Deserialize)]
struct LoginForm {
    identifier: String,
    password: String,
    remember_device: Option<String>,
}

/// POST /login：用户名/邮箱 + 密码登录。成功转发会话 Cookie 去 /me。
async fn login(headers: HeaderMap, Form(form): Form<LoginForm>) -> (HeaderMap, Redirect) {
    let mut cookies = Vec::new();
    let device_id = cookie_header(&headers)
        .and_then(|h| cookie_value(&h, "iptv_device_id"))
        .unwrap_or_else(|| {
            let d = format!("web-{}", uuid::Uuid::new_v4());
            cookies.push(format!(
                "iptv_device_id={d}; Path=/; HttpOnly; SameSite=Lax; Max-Age=7776000"
            ));
            d
        });
    let body = serde_json::json!({
        "identifier": form.identifier.trim(),
        "password": form.password,
        "device_fingerprint": device_id,
        "remember_device": form.remember_device.as_deref() == Some("true"),
    });
    let (_status, data, set_cookie) = backend_post("/api/v1/auth/login", body, &headers).await;
    if let Some(sc) = &set_cookie {
        cookies.push(sc.clone());
    }
    if let Some(err) = data
        .as_ref()
        .and_then(|d| d.get("error"))
        .and_then(|e| e.as_str())
    {
        let locale = locale_from_headers(&headers);
        let e = localize_login_error(&locale, err);
        return flash_redirect("/", Some(&e), &cookies);
    }
    // F42-L10：新设备登录后界面语言跟账号设置——用新
    // 会话查 /me 的 locale 落 iptv_locale Cookie（§12.2
    // 用户设置优先于浏览器语言）；查不到不阻塞登录。
    // F44-L10：设备上已明确选过语言（iptv_locale
    // Cookie 在场）时不被账号 locale 无条件覆盖。
    let has_locale_cookie = cookie_header(&headers)
        .and_then(|h| cookie_value(&h, "iptv_locale"))
        .is_some_and(|v| iptv_i18n::normalize_locale(&v).is_some());
    if !has_locale_cookie {
        if let Some(sid) = set_cookie
            .as_deref()
            .and_then(|sc| cookie_value(sc, "iptv_portal_sid"))
            .filter(|v| !v.is_empty())
        {
            if let Some(loc) = fetch_account_locale(&sid).await {
                cookies.push(format!(
                    "iptv_locale={loc}; Path=/; SameSite=Lax; Max-Age=31536000"
                ));
            }
        }
    }
    redirect_with_cookies("/me", &cookies)
}

/// F42-L10：以新会话查账号 locale（规范化后返回）。
async fn fetch_account_locale(sid: &str) -> Option<String> {
    let url = format!("{}/api/v1/me", api_base());
    // F44-L10：短超时——后端慢时登录跳转不多等 15 秒。
    let res = client()
        .get(&url)
        .timeout(std::time::Duration::from_secs(2))
        .header("Cookie", format!("iptv_portal_sid={sid}"))
        .send()
        .await
        .ok()?;
    let env: serde_json::Value = res.json().await.ok()?;
    env.get("data")?
        .get("user")?
        .get("locale")?
        .as_str()
        .and_then(iptv_i18n::normalize_locale)
}

/// POST /register：用户名/密码注册，成功直接转发门户会话 Cookie 进 /me。
#[derive(Deserialize)]
struct RegisterForm {
    username: String,
    password: String,
    confirm_password: Option<String>,
    display_name: Option<String>,
    email: Option<String>,
    phone: Option<String>,
}

async fn register(headers: HeaderMap, Form(form): Form<RegisterForm>) -> (HeaderMap, Redirect) {
    let locale = locale_from_headers(&headers);
    // 旧 F13：设密码须二次确认（服务端校验，无 JS 也生效）。
    if form.confirm_password.as_deref() != Some(form.password.as_str()) {
        let e = t_or(
            &locale,
            "portal.password-mismatch",
            "Passwords do not match",
        );
        return flash_redirect("/register", Some(&e), &[]);
    }
    let mut cookies = Vec::new();
    let device_id = cookie_header(&headers)
        .and_then(|h| cookie_value(&h, "iptv_device_id"))
        .unwrap_or_else(|| {
            let d = format!("web-{}", uuid::Uuid::new_v4());
            cookies.push(format!(
                "iptv_device_id={d}; Path=/; HttpOnly; SameSite=Lax; Max-Age=7776000"
            ));
            d
        });
    let body = serde_json::json!({
        "username": form.username.trim(),
        "password": form.password,
        "display_name": form.display_name.as_ref().map(|v| v.trim().to_string()).filter(|v| !v.is_empty()),
        "email": form.email.as_ref().map(|e| e.trim().to_string()).filter(|e| !e.is_empty()),
        "phone": form.phone.as_ref().map(|p| p.trim().to_string()).filter(|p| !p.is_empty()),
        "locale": locale,
        "device_fingerprint": device_id,
    });
    let (_status, data, set_cookie) = backend_post("/api/v1/auth/register", body, &headers).await;
    if let Some(sc) = set_cookie {
        cookies.push(sc);
    }
    if let Some(err) = data
        .as_ref()
        .and_then(|d| d.get("error"))
        .and_then(|e| e.as_str())
    {
        let e = localize_login_error(&locale, err);
        return flash_redirect("/register", Some(&e), &cookies);
    }
    // F44-L10：注册成功同登录落 iptv_locale Cookie，
    // 新账号语言跟随一致（此前只写库不落 Cookie）。
    cookies.push(format!(
        "iptv_locale={locale}; Path=/; SameSite=Lax; Max-Age=31536000"
    ));
    redirect_with_cookies("/me", &cookies)
}

fn me_redirect(data: &Option<serde_json::Value>, headers: &HeaderMap) -> (HeaderMap, Redirect) {
    if let Some(err) = data
        .as_ref()
        .and_then(|d| d.get("error"))
        .and_then(|e| e.as_str())
    {
        let locale = locale_from_headers(headers);
        let e = localize_login_error(&locale, err);
        return flash_redirect("/me", Some(&e), &[]);
    }
    flash_redirect("/me", None, &[])
}

#[derive(Deserialize)]
struct SetupAccountForm {
    username: String,
    password: String,
    confirm_password: Option<String>,
}

async fn setup_account(
    headers: HeaderMap,
    Form(form): Form<SetupAccountForm>,
) -> (HeaderMap, Redirect) {
    if form.confirm_password.as_deref() != Some(form.password.as_str()) {
        let locale = locale_from_headers(&headers);
        let e = t_or(
            &locale,
            "portal.password-mismatch",
            "Passwords do not match",
        );
        return flash_redirect("/me", Some(&e), &[]);
    }
    let body = serde_json::json!({
        "username": form.username.trim(),
        "password": form.password,
    });
    let (_status, data, _cookie) = backend_post("/api/v1/me/account/setup", body, &headers).await;
    me_redirect(&data, &headers)
}

#[derive(Deserialize)]
struct ChangePasswordForm {
    current_password: Option<String>,
    new_password: String,
    confirm_new_password: Option<String>,
}

async fn change_password(
    headers: HeaderMap,
    Form(form): Form<ChangePasswordForm>,
) -> (HeaderMap, Redirect) {
    if form.confirm_new_password.as_deref() != Some(form.new_password.as_str()) {
        let locale = locale_from_headers(&headers);
        let e = t_or(
            &locale,
            "portal.password-mismatch",
            "Passwords do not match",
        );
        return flash_redirect("/me", Some(&e), &[]);
    }
    let body = serde_json::json!({
        "current_password": form.current_password.filter(|v| !v.is_empty()),
        "new_password": form.new_password,
    });
    let (_status, data, _cookie) = backend_post("/api/v1/me/password", body, &headers).await;
    me_redirect(&data, &headers)
}

#[derive(Deserialize)]
struct SubscriptionTokenForm {
    subscription_token: String,
    // H-1（v0.1.26）：改/重置 Token 须当前密码再认证（已设密码账号）。
    current_password: Option<String>,
}

#[derive(Deserialize)]
struct ResetSubscriptionTokenForm {
    current_password: Option<String>,
}

async fn update_subscription_token(
    headers: HeaderMap,
    Form(form): Form<SubscriptionTokenForm>,
) -> (HeaderMap, Redirect) {
    let body = serde_json::json!({
        "token": form.subscription_token.trim(),
        "current_password": form.current_password.filter(|v| !v.is_empty()),
    });
    let (_status, data, _cookie) =
        backend_put("/api/v1/me/subscription-token", body, &headers).await;
    me_redirect(&data, &headers)
}

async fn reset_subscription_token(
    headers: HeaderMap,
    Form(form): Form<ResetSubscriptionTokenForm>,
) -> (HeaderMap, Redirect) {
    let (_status, data, _cookie) = backend_post(
        "/api/v1/me/subscription-token/reset",
        serde_json::json!({
            "current_password": form.current_password.filter(|v| !v.is_empty()),
        }),
        &headers,
    )
    .await;
    me_redirect(&data, &headers)
}

/// F37-L6/F42-L1：后端退出/释放是否真正失败——非 2xx
/// 且非 401 一律明示（403 CSRF 拒绝/404 时会话未吊销、
/// 旧播放会话未释放，此前只认 5xx 假成功）；401 会话
/// 已失效不算失败（本就已下线），不误报。
fn backend_logout_failed(status: reqwest::StatusCode, data: &Option<serde_json::Value>) -> bool {
    (!status.is_success() && status != reqwest::StatusCode::UNAUTHORIZED)
        || data
            .as_ref()
            .and_then(|d| d.get("error"))
            .and_then(|e| e.as_str())
            .is_some_and(|e| e == "backend unreachable")
}

/// POST /logout：调后端退出并清除会话 Cookie。后端不可达
/// 时本地 cookie 照清，但 flash 明示服务端会话可能仍有效
/// （F37-L6，不再假装已完全下线）。
async fn logout(headers: HeaderMap) -> (HeaderMap, Redirect) {
    let (status, data, _) =
        backend_post("/api/v1/auth/logout", serde_json::json!({}), &headers).await;
    let cookies = [
        "iptv_portal_sid=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0".to_string(),
        "iptv_csrf=; Path=/; SameSite=Lax; Max-Age=0".to_string(),
    ];
    if backend_logout_failed(status, &data) {
        let locale = locale_from_headers(&headers);
        let e = t_or(
            &locale,
            "errors.request-failed",
            "Request failed, please try again",
        );
        return flash_redirect("/", Some(&e), &cookies);
    }
    redirect_with_cookies("/", &cookies)
}

/// POST /logout-all：调后端吊销该用户全部会话（含当前），
/// 并清除 Cookie。失败明示（F37-L6：其他设备会话可能未
/// 吊销，不能让用户以为已全下线）。
async fn logout_all(headers: HeaderMap) -> (HeaderMap, Redirect) {
    let (status, data, _) =
        backend_post("/api/v1/auth/logout-all", serde_json::json!({}), &headers).await;
    let cookies = [
        "iptv_portal_sid=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0".to_string(),
        "iptv_csrf=; Path=/; SameSite=Lax; Max-Age=0".to_string(),
    ];
    if backend_logout_failed(status, &data) {
        let locale = locale_from_headers(&headers);
        let e = t_or(
            &locale,
            "errors.request-failed",
            "Request failed, please try again",
        );
        return flash_redirect("/", Some(&e), &cookies);
    }
    redirect_with_cookies("/", &cookies)
}

#[derive(Deserialize)]
struct LocaleForm {
    locale: String,
    redirect_to: Option<String>,
}

/// POST /locale：写 `iptv_locale` Cookie（持久化）+ PATCH 后端设置（§12.4）。
async fn set_locale(headers: HeaderMap, Form(form): Form<LocaleForm>) -> (HeaderMap, Redirect) {
    // F37-L4：非法 locale 报错不落库——此前静默回落简体并
    // 写 cookie + PATCH 账号，等于把账号语言重置。
    if !iptv_i18n::I18n::supported_locales().contains(&form.locale.as_str()) {
        let locale = locale_from_headers(&headers);
        let e = t_or(
            &locale,
            "errors.request-failed",
            "Request failed, please try again",
        );
        let to = safe_redirect(form.redirect_to.as_deref().unwrap_or("/me"), "/me");
        return flash_redirect(&to, Some(&e), &[]);
    }
    let loc = form.locale.clone();
    let cookies = vec![format!(
        "iptv_locale={loc}; Path=/; SameSite=Lax; Max-Age=31536000"
    )];
    let sid = portal_sid(&headers);
    let mut sync_error: Option<String> = None;
    if sid.is_some() {
        // F-M2：API 只注册 PATCH，此前 POST 恒 405 静默失败。
        let body = serde_json::json!({ "locale": loc });
        let (status, data, _) = backend_patch("/api/v1/me/settings", body, &headers).await;
        if !status.is_success()
            || data
                .as_ref()
                .and_then(|d| d.get("error"))
                .and_then(|e| e.as_str())
                .is_some()
        {
            // 本机 Cookie 已生效，账号级同步失败明示不假成功。
            sync_error = Some(t_or(
                &loc,
                "errors.request-failed",
                "Request failed, please try again",
            ));
        }
    }
    let to = safe_redirect(form.redirect_to.as_deref().unwrap_or("/me"), "/me");
    match sync_error {
        Some(e) => flash_redirect(&to, Some(&e), &cookies),
        None => redirect_with_cookies(&to, &cookies),
    }
}

/// POST /me/devices/{id}/kick：下线自己的会话（服务端只认本用户会话）。
async fn kick_device(headers: HeaderMap, Path(session_id): Path<i64>) -> (HeaderMap, Redirect) {
    // F-L3：失败明示，不再静默跳回设备页假装已下线。
    match backend_delete(&format!("/api/v1/me/devices/{session_id}"), &headers).await {
        Ok(()) => flash_redirect("/me/devices", None, &[]),
        Err(msg) => {
            let locale = locale_from_headers(&headers);
            let e = localize_login_error(&locale, &msg);
            flash_redirect("/me/devices", Some(&e), &[])
        }
    }
}

#[derive(Deserialize)]
struct SettingsForm {
    display_name: Option<String>,
    locale: Option<String>,
    theme: Option<String>,
}

/// POST /me/settings：PATCH 后端设置；主题写 Cookie（供 Shell 的 data-theme）。
async fn save_settings(
    headers: HeaderMap,
    Form(form): Form<SettingsForm>,
) -> (HeaderMap, Redirect) {
    let sid = portal_sid(&headers);
    let mut body = serde_json::Map::new();
    if let Some(d) = &form.display_name {
        // F-L2：清空显示名也要落库（此前空值不发送却报
        // 已保存，假成功）；API 接受空串。
        body.insert("display_name".to_string(), serde_json::json!(d.trim()));
    }
    // F37-L4：非法 locale 与 theme 同口径报错（此前静默
    // 丢弃仍 flash「已保存」）。
    let mut invalid_locale = false;
    if let Some(l) = &form.locale {
        if iptv_i18n::I18n::supported_locales().contains(&l.as_str()) {
            body.insert("locale".to_string(), serde_json::json!(l));
        } else {
            invalid_locale = true;
        }
    }
    // F-L2：theme 先校验再送 API（此前任意值直送，API
    // 静默过滤、门户仍报已保存）。
    let mut invalid_theme = false;
    if let Some(t) = &form.theme {
        if ["light", "dark", "system"].contains(&t.as_str()) {
            body.insert("theme".to_string(), serde_json::json!(t));
        } else {
            invalid_theme = true;
        }
    }
    // F-M2：PATCH 调后端并看结果——失败回 flash 错误，
    // 不再无条件报「已保存」（显示名从不落库还假成功）。
    let mut save_error: Option<String> = None;
    if invalid_theme || invalid_locale {
        let locale = locale_from_headers(&headers);
        save_error = Some(t_or(
            &locale,
            "errors.request-failed",
            "Request failed, please try again",
        ));
    } else if sid.is_none() {
        let locale = locale_from_headers(&headers);
        save_error = Some(t_or(
            &locale,
            "errors.e40101",
            "Session expired, please sign in again",
        ));
    } else if body.is_empty() {
        // F37-L4：全空提交不报「已保存」。
        let locale = locale_from_headers(&headers);
        save_error = Some(t_or(
            &locale,
            "errors.request-failed",
            "Request failed, please try again",
        ));
    } else {
        let (status, data, _) = backend_patch(
            "/api/v1/me/settings",
            serde_json::Value::Object(body),
            &headers,
        )
        .await;
        // F-L2：成功判定同时看 data.error（信封 code!=0
        // 时 backend_request 把 message 放进 data.error，
        // HTTP 状态可能是 200）。
        let data_error = data
            .as_ref()
            .and_then(|d| d.get("error"))
            .and_then(|e| e.as_str())
            .map(|e| e.to_string());
        if !status.is_success() || data_error.is_some() {
            let locale = locale_from_headers(&headers);
            let msg = data
                .as_ref()
                .and_then(|d| d.get("error"))
                .and_then(|e| e.as_str())
                .map(|e| localize_login_error(&locale, e))
                .unwrap_or_else(|| {
                    t_or(
                        &locale,
                        "errors.request-failed",
                        "Request failed, please try again",
                    )
                });
            save_error = Some(msg);
        }
    }
    let mut cookies = Vec::new();
    if let Some(t) = &form.theme {
        if ["light", "dark", "system"].contains(&t.as_str()) {
            cookies.push(format!(
                "iptv_theme={t}; Path=/; SameSite=Lax; Max-Age=31536000"
            ));
        }
    }
    if let Some(l) = &form.locale {
        if iptv_i18n::I18n::supported_locales().contains(&l.as_str()) {
            cookies.push(format!(
                "iptv_locale={l}; Path=/; SameSite=Lax; Max-Age=31536000"
            ));
        }
    }
    match save_error {
        // 保存失败时主题/语言 Cookie 也不写，避免本机与账号
        // 状态不一致掩盖失败。
        Some(e) => flash_redirect("/settings", Some(&e), &[]),
        None => flash_redirect("/settings", None, &cookies),
    }
}

#[derive(Deserialize)]
struct QualityForm {
    quality: String,
    session_uid: String,
}

/// POST /watch/{id}/quality：先释放旧会话，再 302 回播放页（带新清晰度参数）。
async fn change_quality(
    headers: HeaderMap,
    Path(channel_id): Path<i64>,
    Form(form): Form<QualityForm>,
) -> (HeaderMap, Redirect) {
    let body = serde_json::json!({ "session_uid": form.session_uid });
    let (status, data, _) = backend_post("/api/v1/playback/stop", body, &headers).await;
    let to = format!("/watch/{channel_id}?quality={}", pct_encode(&form.quality));
    // F37-L6：旧会话释放失败明示（可能撞并发/重复计费
    // 判定），不再静默跳播放页假装已切换干净。
    if backend_logout_failed(status, &data) {
        let locale = locale_from_headers(&headers);
        let e = t_or(
            &locale,
            "errors.request-failed",
            "Request failed, please try again",
        );
        return flash_redirect(&to, Some(&e), &[]);
    }
    (HeaderMap::new(), Redirect::to(&to))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// m22：登录错误本地化——SSR 自产哨兵翻成本地文案，未知串原样透传。
    #[test]
    fn backend_logout_failed_matrix() {
        // F42-L1：4xx（非 401）也算失败明示。
        use reqwest::StatusCode;
        assert!(!backend_logout_failed(StatusCode::OK, &None));
        assert!(!backend_logout_failed(StatusCode::UNAUTHORIZED, &None));
        assert!(backend_logout_failed(StatusCode::FORBIDDEN, &None));
        assert!(backend_logout_failed(StatusCode::NOT_FOUND, &None));
        assert!(backend_logout_failed(
            StatusCode::INTERNAL_SERVER_ERROR,
            &None
        ));
    }

    #[test]
    fn localize_login_error_backend_unreachable() {
        assert_eq!(
            localize_login_error("en", "backend unreachable"),
            "Backend unreachable"
        );
        assert_eq!(
            localize_login_error("zh-Hans-CN", "backend unreachable"),
            "后端无法连接"
        );
        assert_eq!(
            localize_login_error("en", "something else"),
            "something else"
        );
    }

    /// m22：改一条覆盖文案后，门户进程读库生效——临时库里写一条
    /// `common.app-name` 的 en 覆盖，调启动装入路径，`t_simple` 即返回
    /// 覆盖值（而不是 FTL 原值）；测完清空覆盖表，避免影响同进程内
    /// 其他测试。
    #[tokio::test]
    async fn portal_loads_i18n_overrides_from_db() {
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "iptv-portal-override-test-{}-{n}.db",
            std::process::id()
        ));
        let url = format!("sqlite://{}?mode=rwc", path.display());
        let store = iptv_store::Store::connect(&url)
            .await
            .expect("connect sqlite");
        store.migrate().await.expect("migrate");
        store
            .upsert_i18n_override("en", "common.app-name", "OVERRIDE-NAME")
            .await
            .expect("upsert override");
        load_i18n_overrides_from(&url).await;
        assert_eq!(
            iptv_i18n::I18n::new().t_simple("en", "common.app-name"),
            "OVERRIDE-NAME"
        );
        iptv_i18n::I18n::set_overrides(HashMap::new());
        let _ = std::fs::remove_file(&path);
    }

    /// N2-G2：静态 fallback 透传条件头——If-Modified-Since 命中
    /// 回 304、Range 回 206、缺失文件回 None 交 shell 渲染
    ///（leptos_axum 原 handler 丢条件头，wasm 每次全量重下）。
    #[tokio::test]
    async fn static_fallback_conditional_headers() {
        let dir =
            std::env::temp_dir().join(format!("iptv-portal-static-test-{}", std::process::id()));
        let pkg = dir.join("pkg");
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::write(pkg.join("iptv-portal_bg.wasm"), b"0123456789").unwrap();
        let root = dir.to_string_lossy().into_owned();
        let req = |headers: &[(&str, &str)]| {
            let mut builder = Request::builder()
                .method("GET")
                .uri("/pkg/iptv-portal_bg.wasm");
            for (name, value) in headers {
                builder = builder.header(*name, *value);
            }
            let req = builder.body(axum::body::Body::empty()).unwrap();
            (
                req.method().clone(),
                req.uri().clone(),
                req.headers().clone(),
            )
        };
        let serve = |headers: &[(&str, &str)]| {
            let (method, uri, headers) = req(headers);
            let root = root.clone();
            async move { try_serve_static(&root, &method, &uri, &headers).await }
        };
        // 无条件头：200 且带 Last-Modified（浏览器据此发条件请求）。
        let res = serve(&[]).await.expect("hit");
        assert_eq!(res.status(), StatusCode::OK);
        assert!(res.headers().contains_key(header::LAST_MODIFIED));
        // If-Modified-Since 在未来：304，不回 body 全量。
        let res = serve(&[("if-modified-since", "Wed, 01 Jan 2098 00:00:00 GMT")])
            .await
            .expect("hit");
        assert_eq!(res.status(), StatusCode::NOT_MODIFIED);
        // Range：206 部分内容。
        let res = serve(&[("range", "bytes=2-5")]).await.expect("hit");
        assert_eq!(res.status(), StatusCode::PARTIAL_CONTENT);
        // 缺失文件：None（交 ErrorHandler 渲染 shell 404）。
        let missing = Request::builder()
            .method("GET")
            .uri("/pkg/nope.js")
            .body(axum::body::Body::empty())
            .unwrap();
        assert!(
            try_serve_static(&root, missing.method(), missing.uri(), missing.headers())
                .await
                .is_none()
        );
        let _ = std::fs::remove_dir_all(&dir);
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
        // F-L1：无 Origin + Sec-Fetch-Site none/未知拒，
        // same-origin 放行（无会话亦然）。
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
}
