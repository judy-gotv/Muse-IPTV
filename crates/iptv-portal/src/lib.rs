//! 用户端门户（开发文档 §4）：Leptos SSR 应用。
//!
//! - 路由：`/`、`/register`、`/me`、`/me/devices`、`/channels`、
//!   `/watch/{channel_id}`、`/history`、`/settings`、`/help`。
//! - 数据获取：SSR 阶段由 `#[server]` 函数用 reqwest 调后端 API
//!   （`IPTV_API_BASE`，默认 `http://127.0.0.1:8080`），Cookie 自动携带；
//!   订阅 Token 只在本人 /me 页面显示，用于获取订阅。
//! - 变更（登录/退出/语言/下线设备/改设置/切清晰度）走纯 Axum POST
//!   处理器（见 `main.rs`），无 hydrate 也能工作；SSR 渲染不依赖 JS。
//! - hydrate：由 cargo-leptos 生成 `pkg/`（见 README）；没有 pkg 文件时
//!   页面仍可 SSR 渲染与表单提交，交互在 hydrate 后增强。
// 作者: Passwd Word

use iptv_design::{
    Badge, BadgeTone, EmptyState, InsetGroupedList, NavItem, Row, SearchField, SegmentedControl,
    TabBar, TextField, Toggle, Toolbar,
};
use iptv_dto::{
    Channel, DeviceView, EpgProgram, MeResponse, Paged, PlaybackEvent, PlaybackStartResponse,
};
// 只在服务端用（api_get/api_post 解 Envelope）。
#[cfg(feature = "ssr")]
use iptv_dto::Envelope;
use iptv_ui::dpad::TvRemoteHint;
use iptv_ui::{
    confirm_submit, error_text, fmt_dt, strip_flash_params, t_args_or, t_or, ChannelCard,
    DeviceRow, EpgSidebar, LanguageSwitcher, LocaleCtx, Pager, Player,
};
use leptos::prelude::*;
use leptos_meta::{provide_meta_context, MetaTags, Title};
use leptos_router::components::{Route, Router, Routes};
use leptos_router::hooks::{use_location, use_params_map, use_query_map};
use leptos_router::path;
#[cfg(feature = "ssr")]
use serde::de::DeserializeOwned;
#[cfg(feature = "ssr")]
use serde::Serialize;

// ---------------------------------------------------------------------------
// 后端 API 客户端（server fn 与 Axum 处理器共用，§4.5）
// ---------------------------------------------------------------------------

/// 后端地址：`IPTV_API_BASE`，默认 `http://127.0.0.1:8080`。
/// 只在服务端存在（main.rs 与 server fn 用；WASM 侧不接触后端地址，§4.6）。
#[cfg(feature = "ssr")]
pub fn api_base() -> String {
    std::env::var("IPTV_API_BASE").unwrap_or_else(|_| "http://127.0.0.1:8080".to_string())
}

/// 从 `Cookie:` 头取值（F-M1）：同名多值且值不一致时返回
/// `None`——子域以 `Domain=父域` + 长 Path 投毒同名
/// `iptv_csrf`/会话 Cookie 时，浏览器会把投毒值与真值一并
/// 发来，取首个匹配等于让投毒者决定会话/token；值相同的
/// 重复（后台会话 Path=/ 与 Path=/admin 双份同值）照常放行。
pub fn cookie_value(header: &str, name: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for kv in header.split(';') {
        let mut it = kv.splitn(2, '=');
        if let (Some(k), Some(v)) = (it.next(), it.next()) {
            if k.trim() == name {
                let v = v.trim().to_string();
                match &found {
                    None => found = Some(v),
                    Some(prev) if *prev == v => {}
                    Some(_) => return None,
                }
            }
        }
    }
    found
}

/// 请求上下文里的 Cookie 头（server fn 内使用）。
#[cfg(feature = "ssr")]
fn parts_cookie(name: &str) -> Option<String> {
    let parts = use_context::<axum::http::request::Parts>()?;
    // F44-L7：扫全部 Cookie 头与 main/API 同口径。
    let header = parts
        .headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect::<Vec<_>>()
        .join("; ");
    if header.is_empty() {
        return None;
    }
    cookie_value(&header, name)
}

/// WASM 侧读 Cookie：`document.cookie`。hydrate 后与 SSR 渲染的 locale /
/// 主题必须一致，否则页面会闪回默认值。
#[cfg(not(feature = "ssr"))]
fn parts_cookie(name: &str) -> Option<String> {
    // `cookie` 在 HtmlDocument 上（Document 没有这个方法）。
    use wasm_bindgen::JsCast;
    let document = web_sys::window()?.document()?;
    let html = document.dyn_into::<web_sys::HtmlDocument>().ok()?;
    let cookie = html.cookie().ok()?;
    cookie_value(&cookie, name)
}

/// 请求上下文里的 Accept-Language。
#[cfg(feature = "ssr")]
fn parts_accept_language() -> Option<String> {
    let parts = use_context::<axum::http::request::Parts>()?;
    parts
        .headers
        .get(axum::http::header::ACCEPT_LANGUAGE)?
        .to_str()
        .ok()
        .map(|s| s.to_string())
}

/// WASM 侧读浏览器语言。
#[cfg(not(feature = "ssr"))]
fn parts_accept_language() -> Option<String> {
    web_sys::window()?.navigator().language()
}

/// 请求上下文里的 User-Agent（m23：Cookie 未设置 `iptv_device` 时按 UA
/// 兜底判定电视端；见 `cookie_device`）。
#[cfg(feature = "ssr")]
fn parts_user_agent() -> Option<String> {
    let parts = use_context::<axum::http::request::Parts>()?;
    parts
        .headers
        .get(axum::http::header::USER_AGENT)?
        .to_str()
        .ok()
        .map(|s| s.to_string())
}

/// WASM 侧读浏览器 UA。
#[cfg(not(feature = "ssr"))]
fn parts_user_agent() -> Option<String> {
    web_sys::window()?.navigator().user_agent().ok()
}

/// 请求上下文里的原始客户端 IP（网关写好的 X-Forwarded-For 首项，或
/// X-Real-IP），调 API 时原样转发，API 才能按真实 IP 做限流分桶（M2）；
/// 直连门户时浏览器一般不带这两个头，返回 None，API 回落到对端 IP。
#[cfg(feature = "ssr")]
fn parts_forwarded_for() -> Option<String> {
    let parts = use_context::<axum::http::request::Parts>()?;
    parts
        .headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            parts
                .headers
                .get("x-real-ip")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
}

/// 请求上下文里的原始 Host（v0.1.10，问题 1）：网关写好的
/// `X-Forwarded-Host`（浏览器看到的网关地址），直连时取 `Host`。
/// 调 API 时原样转发，API 才能按浏览器看到的地址拼订阅 URL；不转发
/// 时 API 只看到内网 `127.0.0.1:8080`，拼出的订阅地址无法在外网用。
#[cfg(feature = "ssr")]
fn parts_forwarded_host() -> Option<String> {
    let parts = use_context::<axum::http::request::Parts>()?;
    parts
        .headers
        .get("x-forwarded-host")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            parts
                .headers
                .get(axum::http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
}

/// 请求上下文里的 `X-Forwarded-Proto`（网关缺省写 `http`，外层 TLS
/// 反代会透传 `https`），调 API 时原样转发，供订阅 URL 拼 scheme。
#[cfg(feature = "ssr")]
fn parts_forwarded_proto() -> Option<String> {
    let parts = use_context::<axum::http::request::Parts>()?;
    parts
        .headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(feature = "ssr")]
fn http_client() -> reqwest::Client {
    // F-L8：进程级复用（连接池），与 main.rs 同款；构建
    // 失败直接退出，不静默降级丢超时/禁重定向。
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| {
            match reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(15))
                // 不跟随重定向：登录/注册的 Set-Cookie 必须原样转发给浏览器。
                .redirect(reqwest::redirect::Policy::none())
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

/// GET 后端接口，返回 `Envelope<T>` 的 data；401 返回 `Ok(None)`（未登录）。
/// 返回 `(data, set_cookie)`：登录类接口需把后端 Set-Cookie 转发给浏览器。
#[cfg(feature = "ssr")]
async fn api_get<T: DeserializeOwned>(
    path: &str,
    sid: Option<&str>,
) -> Result<(Option<T>, Option<String>), String> {
    let url = format!("{}{path}", api_base());
    let mut req = http_client().get(&url);
    // m22：转发 `iptv_locale` Cookie 与 Accept-Language，API 的错误
    // 本地化中间件才能按用户真实语言渲染 `env.message`（此前 server
    // fn 请求只带会话 Cookie，错误文案一律回退系统默认简体中文）。
    let mut cookie = String::new();
    if let Some(s) = sid {
        cookie.push_str(&format!("iptv_portal_sid={s}"));
    }
    if let Some(l) = parts_cookie("iptv_locale").and_then(|l| iptv_i18n::normalize_locale(&l)) {
        if !cookie.is_empty() {
            cookie.push_str("; ");
        }
        cookie.push_str(&format!("iptv_locale={l}"));
    }
    if !cookie.is_empty() {
        req = req.header("Cookie", cookie);
    }
    if let Some(al) = parts_accept_language() {
        if !al.trim().is_empty() {
            req = req.header("Accept-Language", al);
        }
    }
    if let Some(xff) = parts_forwarded_for() {
        req = req.header("X-Forwarded-For", xff);
    }
    if let Some(ua) = parts_user_agent() {
        if !ua.trim().is_empty() {
            req = req.header("User-Agent", ua);
        }
    }
    // v0.1.10（问题 1）：转发原始 Host / Proto，API 拼订阅 URL 用。
    if let Some(xfh) = parts_forwarded_host() {
        req = req.header("X-Forwarded-Host", xfh);
    }
    if let Some(xfp) = parts_forwarded_proto() {
        req = req.header("X-Forwarded-Proto", xfp);
    }
    let res = req
        .send()
        .await
        .map_err(|_| "backend unreachable".to_string())?;
    let set_cookie = res
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    if res.status() == reqwest::StatusCode::UNAUTHORIZED {
        return Ok((None, set_cookie));
    }
    let env: Envelope<T> = res
        .json()
        .await
        .map_err(|_| "backend unreachable".to_string())?;
    if env.code != 0 {
        return Err(env.message);
    }
    Ok((env.data, set_cookie))
}

/// POST 后端接口（JSON 体），返回 data 与后端 Set-Cookie。
#[cfg(feature = "ssr")]
async fn api_post<B: Serialize, T: DeserializeOwned>(
    path: &str,
    body: &B,
    sid: Option<&str>,
) -> Result<(Option<T>, Option<String>), String> {
    let url = format!("{}{path}", api_base());
    let mut req = http_client().post(&url).json(body);
    // server fn 的内部 POST 也带双提交 CSRF token。
    let mut cookie = String::new();
    if let Some(s) = sid {
        cookie.push_str(&format!("iptv_portal_sid={s}"));
    }
    // F37-L1：空 token 不转发（API 双提交恒拒且无自愈）。
    if let Some(c) = parts_cookie("iptv_csrf").filter(|v| !v.trim().is_empty()) {
        if !cookie.is_empty() {
            cookie.push_str("; ");
        }
        cookie.push_str(&format!("iptv_csrf={c}"));
        req = req.header("x-csrf-token", c);
    }
    // m22：语言转发（与 api_get 同款）。
    if let Some(l) = parts_cookie("iptv_locale").and_then(|l| iptv_i18n::normalize_locale(&l)) {
        if !cookie.is_empty() {
            cookie.push_str("; ");
        }
        cookie.push_str(&format!("iptv_locale={l}"));
    }
    if !cookie.is_empty() {
        req = req.header("Cookie", cookie);
    }
    if let Some(al) = parts_accept_language() {
        if !al.trim().is_empty() {
            req = req.header("Accept-Language", al);
        }
    }
    if let Some(xff) = parts_forwarded_for() {
        req = req.header("X-Forwarded-For", xff);
    }
    if let Some(ua) = parts_user_agent() {
        if !ua.trim().is_empty() {
            req = req.header("User-Agent", ua);
        }
    }
    // v0.1.10（问题 1）：转发原始 Host / Proto（与 api_get 同款）。
    if let Some(xfh) = parts_forwarded_host() {
        req = req.header("X-Forwarded-Host", xfh);
    }
    if let Some(xfp) = parts_forwarded_proto() {
        req = req.header("X-Forwarded-Proto", xfp);
    }
    let res = req
        .send()
        .await
        .map_err(|_| "backend unreachable".to_string())?;
    let set_cookie = res
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    if res.status() == reqwest::StatusCode::UNAUTHORIZED {
        return Ok((None, set_cookie));
    }
    let env: Envelope<T> = res
        .json()
        .await
        .map_err(|_| "backend unreachable".to_string())?;
    if env.code != 0 {
        return Err(env.message);
    }
    Ok((env.data, set_cookie))
}

/// 门户会话 Cookie；无则为 None（页面据此显示登录提示）。
#[cfg(feature = "ssr")]
fn portal_sid() -> Option<String> {
    parts_cookie("iptv_portal_sid")
}

/// 设备指纹：复用 `iptv_device_id` Cookie，没有则生成一个并写回浏览器。
#[cfg(feature = "ssr")]
fn device_fingerprint() -> String {
    if let Some(d) = parts_cookie("iptv_device_id") {
        return d;
    }
    let d = format!("web-{}", uuid::Uuid::new_v4());
    if let Some(res) = use_context::<leptos_axum::ResponseOptions>() {
        if let Ok(v) = axum::http::HeaderValue::from_str(&format!(
            "iptv_device_id={d}; Path=/; HttpOnly; SameSite=Lax; Max-Age=7776000"
        )) {
            res.insert_header(axum::http::header::SET_COOKIE, v);
        }
    }
    d
}

// ---------------------------------------------------------------------------
// Server functions（SSR 数据获取，§4.5 / §4.6）
// ---------------------------------------------------------------------------

#[server(prefix = "/api/p")]
pub async fn api_me() -> Result<Option<MeResponse>, ServerFnError> {
    api_get::<MeResponse>("/api/v1/me", portal_sid().as_deref())
        .await
        .map(|(d, _)| d)
        .map_err(ServerFnError::new)
}

/// v0.1.10（问题 7）：注册开关是否开着（公开端点，无需会话；门户首页
/// 据此决定是否显示注册入口）。后端不可达时按关处理（fail closed：
/// 入口隐藏，注册页同样显示已关闭）。
#[cfg(feature = "ssr")]
#[derive(serde::Deserialize)]
struct RegisterStatusData {
    open: bool,
}

#[server(prefix = "/api/p")]
pub async fn portal_registration_open() -> Result<bool, ServerFnError> {
    match api_get::<RegisterStatusData>("/api/v1/auth/register/status", None).await {
        Ok((data, _)) => Ok(data.map(|d| d.open).unwrap_or(false)),
        Err(_) => Ok(false),
    }
}

#[server(prefix = "/api/p")]
pub async fn api_devices() -> Result<Option<Vec<DeviceView>>, ServerFnError> {
    api_get::<Vec<DeviceView>>("/api/v1/me/devices", portal_sid().as_deref())
        .await
        .map(|(d, _)| d)
        .map_err(ServerFnError::new)
}

#[server(prefix = "/api/p")]
pub async fn api_channels_with_now(
    q: Option<String>,
    group: Option<String>,
    page: u32,
) -> Result<Option<(Paged<Channel>, Vec<EpgProgram>)>, ServerFnError> {
    let sid = portal_sid();
    // N-F1：页码由页面 ?page= 传入（此前写死第一页，50 台以后不可达）。
    let mut url = format!("/api/v1/me/channels?page={}&page_size=50", page.max(1));
    if let Some(q) = &q {
        url.push_str(&format!("&q={}", urlencoding(q)));
    }
    if let Some(g) = &group {
        if !g.is_empty() {
            url.push_str(&format!("&group={}", urlencoding(g)));
        }
    }
    let (page, _) = api_get::<Paged<Channel>>(&url, sid.as_deref())
        .await
        .map_err(ServerFnError::new)?;
    let Some(page) = page else { return Ok(None) };
    let ids: Vec<String> = page.items.iter().map(|c| c.id.to_string()).collect();
    let mut now_programs = Vec::new();
    if !ids.is_empty() {
        // N3-F5：EPG 是次要数据，失败降级为空列表，不拖垮频道页
        //（此前 EPG 500 时整页只剩错误条，频道列表也看不到）。
        if let Ok((programs, _)) = api_get::<Vec<EpgProgram>>(
            &format!("/api/v1/epg/now?channel_ids={}", ids.join(",")),
            sid.as_deref(),
        )
        .await
        {
            now_programs = programs.unwrap_or_default();
        }
    }
    Ok(Some((page, now_programs)))
}

#[server(prefix = "/api/p")]
pub async fn api_history(page: u32) -> Result<Option<Paged<PlaybackEvent>>, ServerFnError> {
    api_get::<Paged<PlaybackEvent>>(
        &format!("/api/v1/me/history?page={}&page_size=50", page.max(1)),
        portal_sid().as_deref(),
    )
    .await
    .map(|(d, _)| d)
    .map_err(ServerFnError::new)
}

/// 播放页数据：公开频道 + 开始播放（只查积分余额）。
/// N3-F5：EPG 拆到独立 server fn `api_watch_epg`，播放器先渲染，
/// EPG 失败/慢不拖垮播放页、不让已建会话成孤儿。
#[server(prefix = "/api/p")]
pub async fn api_watch_data(
    channel_id: i64,
    quality: Option<String>,
) -> Result<Option<(Channel, PlaybackStartResponse)>, ServerFnError> {
    let sid = portal_sid();
    // N-F1：按 id 单查频道（此前拉前 200 台内存 find，第 201 台起
    // 直链/收藏直接报 channel not found，与频道是否存在无关）。
    let (channel, _) =
        api_get::<Channel>(&format!("/api/v1/me/channels/{channel_id}"), sid.as_deref())
            .await
            .map_err(ServerFnError::new)?;
    let Some(channel) = channel else {
        return Ok(None);
    };
    let device_id = device_fingerprint();
    let body = serde_json::json!({
        "channel_id": channel_id,
        "quality": quality,
        "device_id": device_id,
    });
    let (start, _) =
        api_post::<_, PlaybackStartResponse>("/api/v1/playback/start", &body, sid.as_deref())
            .await
            .map_err(ServerFnError::new)?;
    let Some(start) = start else {
        return Err(ServerFnError::new("not logged in".to_string()));
    };
    Ok(Some((channel, start)))
}

/// 播放页 EPG（次要数据，N3-F5）：失败由页面降级为空侧栏。
#[server(prefix = "/api/p")]
pub async fn api_watch_epg(
    channel_id: i64,
) -> Result<Option<(Vec<EpgProgram>, chrono::DateTime<chrono::Utc>)>, ServerFnError> {
    // F-L7：now 由服务端定死随资源下发，SSR 与 hydrate 用同一
    // 时刻划分当前/下一节目，不再两端各取 Utc::now() 闪变。
    api_get::<Vec<EpgProgram>>(
        &format!("/api/v1/epg/channels/{channel_id}/programs"),
        portal_sid().as_deref(),
    )
    .await
    .map(|(d, _)| d.map(|list| (list, chrono::Utc::now())))
    .map_err(ServerFnError::new)
}

/// 结束播放实例（Player 5 次重连失败后调用）。
#[server(prefix = "/api/p")]
pub async fn api_stop_playback(session_uid: String) -> Result<(), ServerFnError> {
    let body = serde_json::json!({ "session_uid": session_uid });
    api_post::<_, serde_json::Value>("/api/v1/playback/stop", &body, portal_sid().as_deref())
        .await
        .map_err(ServerFnError::new)?;
    Ok(())
}

/// 刷新播放签名（N-F4）：重新 `POST /api/v1/playback/start` 取
/// 新签的 `play_url`。Player 在签名到期前主动调、403/致命错误
/// 退避重试前调；未登录返回 `Ok(None)`。
#[server(prefix = "/api/p")]
pub async fn api_refresh_playback(
    channel_id: i64,
    quality: Option<String>,
) -> Result<Option<PlaybackStartResponse>, ServerFnError> {
    let sid = portal_sid();
    let device_id = device_fingerprint();
    let body = serde_json::json!({
        "channel_id": channel_id,
        "quality": quality,
        "device_id": device_id,
    });
    api_post::<_, PlaybackStartResponse>("/api/v1/playback/start", &body, sid.as_deref())
        .await
        .map(|(d, _)| d)
        .map_err(ServerFnError::new)
}

/// 查询参数百分号编码（翻页链接保留筛选条件用，SSR/hydrate 共用）。
fn pct_encode_query(s: &str) -> String {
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

/// URL 查询参数编码（按 UTF-8 字节百分号编码）。
#[cfg(feature = "ssr")]
fn urlencoding(s: &str) -> String {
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

// ---------------------------------------------------------------------------
// Shell / App（§11.6 响应式 + 电视端；§12.2 locale 协商）
// ---------------------------------------------------------------------------

/// 每请求协商 locale：Cookie `iptv_locale` → Accept-Language → 默认。
/// 同时从 `iptv_theme` / `iptv_device` Cookie 读主题与设备形态。
fn negotiated_locale() -> String {
    let cookie = parts_cookie("iptv_locale");
    let accept = parts_accept_language();
    iptv_i18n::I18n::negotiate(None, cookie.as_deref(), accept.as_deref())
}

fn cookie_theme() -> String {
    parts_cookie("iptv_theme").unwrap_or_else(|| "system".to_string())
}

fn cookie_device() -> String {
    // m23：Cookie 显式值优先；此前全仓没有任何代码写 `iptv_device`
    // Cookie，电视/盒子靠 UA 兜底，否则电视端（含 D-pad 导航）永远进不去。
    if let Some(d) = parts_cookie("iptv_device") {
        return d;
    }
    if parts_user_agent().is_some_and(|ua| iptv_ui::dpad::looks_like_tv(&ua)) {
        return "tv".to_string();
    }
    "web".to_string()
}

/// HTML 外壳（普通函数，由 main 的 `leptos_routes` 调用）。
/// LeptosOptions 由 cargo-leptos / 环境变量提供。
pub fn shell(props: leptos::config::LeptosOptions) -> impl IntoView {
    let theme = cookie_theme();
    let device = cookie_device();
    let data_theme = match theme.as_str() {
        "dark" => "dark",
        "light" => "light",
        _ => "system",
    };
    view! {
        <!DOCTYPE html>
        <html lang=negotiated_locale() data-theme=data_theme data-device=device>
            <head>
                <meta charset="utf-8"/>
                <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover"/>
                <meta name="referrer" content="same-origin"/>
                <AutoReload options=props.clone()/>
                <HydrationScripts options=props.clone()/>
                <MetaTags/>
                <link rel="stylesheet" href="/design.css"/>
                <Title text=t_or("portal.title", "IPTV Player")/>
            </head>
            <body
                // m23 电视端 D-pad：只在 data-device="tv" 时由
                // `handle_keydown` 接管方向/确认/返回键；普通 web 端不启用。
                // 监听挂在 <body> 上：焦点在页面内任何元素或 <body> 本身时
                // 按键都会冒泡到这里；SSR 渲染不输出任何属性，hydrate 后生效。
                on:keydown=move |ev| {
                    #[cfg(target_arch = "wasm32")]
                    iptv_ui::dpad::handle_keydown(&ev, "/");
                    #[cfg(not(target_arch = "wasm32"))]
                    {
                        let _ = ev;
                    }
                }
            >
                <App/>
            </body>
        </html>
    }
}

#[component]
pub fn App() -> impl IntoView {
    provide_meta_context();
    // 每请求协商 locale 并注入上下文（§12.2 / §12.4）。
    let loc = negotiated_locale();
    provide_context(LocaleCtx(loc));
    // m23：电视端在页面底部显示遥控用法提示。
    let is_tv = cookie_device() == "tv";
    view! {
        <Router>
            <TvRemoteHint is_tv=is_tv/>
            <Routes fallback=|| view! { <NotFoundPage/> }>
                <Route path=path!("/") view=LandingPage/>
                <Route path=path!("/register") view=RegisterPage/>
                <Route path=path!("/me") view=MePage/>
                <Route path=path!("/me/devices") view=DevicesPage/>
                <Route path=path!("/channels") view=ChannelsPage/>
                <Route path=path!("/watch/:channel_id") view=WatchPage/>
                <Route path=path!("/history") view=HistoryPage/>
                <Route path=path!("/settings") view=SettingsPage/>
                <Route path=path!("/help") view=HelpPage/>
            </Routes>
        </Router>
    }
}

/// 门户布局：Toolbar + TabBar（移动端底部导航，§11.5）。
#[component]
fn PortalLayout(
    #[prop(into)] title: String,
    #[prop(optional, into)] back_href: Option<String>,
    active: &'static str,
    children: Children,
) -> impl IntoView {
    let tabs = vec![
        NavItem::new(
            t_or("common.nav-me", "My Profile"),
            "/me",
            "⌂",
            active == "me",
        ),
        NavItem::new(
            t_or("common.nav-devices", "Devices"),
            "/me/devices",
            "▣",
            active == "devices",
        ),
        NavItem::new(
            t_or("common.nav-channels", "My Channels"),
            "/channels",
            "▤",
            active == "channels",
        ),
        NavItem::new(
            t_or("common.nav-history", "History"),
            "/history",
            "◷",
            active == "history",
        ),
        NavItem::new(
            t_or("common.nav-settings", "Settings"),
            "/settings",
            "⚙",
            active == "settings",
        ),
    ];
    view! {
        <Toolbar title=title back_href=back_href.unwrap_or_default() back_label=t_or("common.back", "Back")>
            <LanguageSwitcher live_redirect=true redirect_to={
                let loc = use_location();
                strip_flash_params(&format!("{}{}", loc.pathname.get_untracked(), loc.search.get_untracked()))
            }/>
            <form method="post" action="/logout" style="display:inline">
                <button class="btn btn-plain" type="submit">{t_or("common.logout", "Sign out")}</button>
            </form>
        </Toolbar>
        <div class="page">
            // F-L1：flash 提示提至布局层，全部布局页可见
            // （此前只有 /me 与 /settings 有，跳到其他页
            // 操作结果无声消失或串页误报）。
            <FlashNotice/>
            {children()}
        </div>
        <TabBar items=tabs aria_label=t_or("common.navigation", "Navigation")/>
    }
}

/// 未登录提示（§4.6：会话过期引导重新登录）。
#[component]
fn LoginPrompt() -> impl IntoView {
    view! {
        <EmptyState title=t_or("errors.e40101", "Session expired, please sign in again") icon="⚿">
            <a class="btn btn-filled" href="/">{t_or("common.login", "Sign in")}</a>
        </EmptyState>
    }
}

#[component]
fn NotFoundPage() -> impl IntoView {
    view! {
        <div class="page">
            <EmptyState title=t_or("errors.e40401", "Not found") icon="?">
                <a class="btn btn-filled" href="/">{t_or("common.nav-me", "My Profile")}</a>
            </EmptyState>
        </div>
    }
}

/// 加载骨架（§4.3：SSR 先渲染登录中骨架，无白屏）。
#[component]
fn LoadingSkeleton() -> impl IntoView {
    view! { <p role="status">{t_or("common.loading", "Loading…")}</p> }
}

/// Resource 报错提示 + 重试按钮（N3-F20：此前报错只有错误条，
/// 用户只能整页刷新）。
#[component]
fn ErrorNotice(
    #[prop(into)] message: String,
    #[prop(optional)] on_retry: Option<Callback<()>>,
) -> impl IntoView {
    view! {
        <div class="notice notice-error" role="alert">
            <p style="margin:0">{message}</p>
            {on_retry.map(|cb| view! {
                <button class="btn btn-tinted" type="button" style="margin-top:8px" on:click=move |_| cb.run(())>
                    {t_or("portal.player-retry", "Retry")}
                </button>
            })}
        </div>
    }
}

/// flash 提示（F-L3）：只读服务端写的短时效 Cookie，
/// URL `?error=`/`?saved=` 一律忽略（链接塞文案/假成功）。
/// 值在组件创建时捕获（SSR/hydrate 一致），hydrate 后
/// Effect 清 Cookie 防下次导航重复显示；无 JS 时 90 秒
/// 过期自动消失。
#[component]
fn FlashNotice() -> impl IntoView {
    // F-L1：只在 Cookie 绑定的目标路径展示；串页时不展示
    // 也不清，回到目标页（90 秒内）仍能看到。
    let pathname = use_location().pathname.get_untracked();
    let flash = parts_cookie("iptv_flash_portal")
        .and_then(|v| iptv_ui::parse_flash_cookie_for(&v, Some(&pathname)));
    let shown = flash.is_some();
    Effect::new(move |_| {
        if shown {
            #[cfg(not(feature = "ssr"))]
            {
                use wasm_bindgen::JsCast;
                if let Some(html) = web_sys::window()
                    .and_then(|w| w.document())
                    .and_then(|d| d.dyn_into::<web_sys::HtmlDocument>().ok())
                {
                    let _ = html.set_cookie("iptv_flash_portal=; Path=/; Max-Age=0");
                }
            }
        }
    });
    match flash {
        Some((true, text)) => {
            view! { <div class="notice notice-error" role="alert">{text}</div> }.into_any()
        }
        Some((false, _)) => view! {
            <div class="notice notice-success" role="status">{t_or("common.saved", "Saved")}</div>
        }
        .into_any(),
        None => view! { "" }.into_any(),
    }
}

// ---------------------------------------------------------------------------
// §4.4 门户页面
// ---------------------------------------------------------------------------

/// `/` 落地页：用户名/邮箱 + 密码登录，及注册入口。
#[component]
fn LandingPage() -> impl IntoView {
    // v0.1.10（问题 7）：注册入口只在开关开时显示。
    let reg_open =
        Resource::new_blocking(|| (), |_| async move { portal_registration_open().await });
    view! {
        <Toolbar title=t_or("common.app-name", "IPTV Platform")>
            <LanguageSwitcher redirect_to="/"/>
        </Toolbar>
        <div class="page">
            <div class="card glass" style="max-width:560px;margin:0 auto">
                <h1 style="font-size:var(--text-title1);margin-top:0">{t_or("common.app-name", "IPTV Platform")}</h1>
                <p style="color:var(--c-label-secondary)">{t_or("portal.landing-hint", "Sign in with your username or email and password.")}</p>
                <FlashNotice/>
                <form method="post" action="/login" data-guard-long="1">
                    <TextField label=t_or("portal.identifier-label", "Username or email") name="identifier" required=true autocomplete="username"/>
                    <TextField label=t_or("portal.password-label", "Password") name="password" input_type="password" required=true autocomplete="current-password"/>
                    <div style="margin-bottom:12px">
                        <Toggle label=t_or("portal.remember-device", "Remember this device (90 days)") name="remember_device"/>
                    </div>
                    <button class="btn btn-filled" type="submit" style="width:100%">{t_or("common.login", "Sign in")}</button>
                </form>
                <Suspense fallback=LoadingSkeleton>
                    {move || reg_open.get().map(|res| match res {
                        Ok(true) => view! { <p><a href="/register">{t_or("portal.register", "Register")}</a></p> }.into_any(),
                        _ => view! { "" }.into_any(),
                    })}
                </Suspense>
                <p><a href="/help">{t_or("common.nav-help", "Help")}</a></p>
            </div>
        </div>
    }
}

/// 自助注册页：用户名与密码必填，显示名/邮箱/电话可选。
#[component]
fn RegisterPage() -> impl IntoView {
    let reg_open =
        Resource::new_blocking(|| (), |_| async move { portal_registration_open().await });
    view! {
        <Toolbar title=t_or("portal.register", "Register")>
            <LanguageSwitcher redirect_to="/register"/>
        </Toolbar>
        <div class="page">
            <div class="card glass" style="max-width:560px;margin:0 auto">
                <h1 style="font-size:var(--text-title1);margin-top:0">{t_or("portal.register", "Register")}</h1>
                <FlashNotice/>
                <Suspense fallback=LoadingSkeleton>
                    {move || reg_open.get().map(|res| match res {
                        Ok(true) => view! {
                            <form method="post" action="/register">
                                <TextField label=t_or("portal.username-label", "Username") name="username" required=true autocomplete="username"/>
                                <TextField label=t_or("portal.password-label", "Password") name="password" input_type="password" required=true autocomplete="new-password"/>
                                <TextField id="register-confirm-password" label=t_or("portal.confirm-password", "Confirm password") name="confirm_password" input_type="password" required=true autocomplete="new-password"/>
                                <TextField label=t_or("portal.display-name", "Display name") name="display_name"/>
                                <TextField label=t_or("common.email", "Email") name="email" input_type="email" autocomplete="email"/>
                                <TextField label=t_or("common.phone", "Phone") name="phone" autocomplete="tel"/>
                                <button class="btn btn-filled" type="submit" style="width:100%">{t_or("portal.register", "Register")}</button>
                            </form>
                            <p style="font-size:var(--text-footnote);color:var(--c-label-secondary)">{t_or("portal.register-hint", "Registering creates your account and subscription token — you'll be signed straight in.")}</p>
                        }.into_any(),
                        Ok(false) => view! { <div class="notice" role="alert">{t_or("portal.register-closed", "Registration is closed")}</div> }.into_any(),
                        Err(e) => view! { <ErrorNotice message=error_text(&e) on_retry=Callback::new(move |_| reg_open.refetch())/> }.into_any(),
                    })}
                </Suspense>
                <p><a href="/">{t_or("common.back", "Back")}</a></p>
            </div>
        </div>
    }
}

/// 复制成功后把 `copied` 复位（v0.1.18，F5）：2 秒后恢复“复制”文案；
/// `seq` 防旧定时器把新一次复制的文案提前复位。
#[cfg(not(feature = "ssr"))]
fn mark_copied(copied: RwSignal<bool>, seq: RwSignal<u32>) {
    copied.set(true);
    let cur = seq.get() + 1;
    seq.set(cur);
    set_timeout(
        move || {
            if seq.get() == cur {
                copied.set(false);
            }
        },
        std::time::Duration::from_millis(2000),
    );
}

/// `execCommand("copy")` 同步复制（v0.1.18，F5；F-M4 改临时
/// textarea）：明文 HTTP 非安全上下文下 `navigator.clipboard`
/// 不可用。把要复制的文本放进临时 textarea 选中复制——此前
/// 选中可见输入框，Clipboard API 异步 reject 后兜底执行时
/// 输入框已被还原成未保存编辑值，复制到的是不存在的 Token
/// 却显示「已复制」。临时框与可见输入框完全解耦。
/// iOS Safari 要求临时框可编辑且显式 setSelectionRange，
/// readonly+opacity:0 时 execCommand 常失败；复制后恢复原
/// 焦点元素，不把焦点留在已移除的临时框上。
#[cfg(not(feature = "ssr"))]
fn copy_via_exec_command(text: &str) -> bool {
    use wasm_bindgen::JsCast;
    (|| {
        let document = web_sys::window()?.document()?;
        let previous_focus = document
            .active_element()
            .and_then(|el| el.dyn_into::<web_sys::HtmlElement>().ok());
        let textarea = document
            .create_element("textarea")
            .ok()?
            .dyn_into::<web_sys::HtmlTextAreaElement>()
            .ok()?;
        textarea.set_value(text);
        // 可编辑（iOS 要求）+ 16px 防聚焦缩放；移出视口但不
        // 用 opacity:0/readonly（iOS 对不可见只读框拒绝复制）。
        let _ = textarea.set_attribute("style", "position:fixed;top:0;left:-9999px;font-size:16px");
        document.body()?.append_child(&textarea).ok()?;
        let _ = textarea.focus();
        textarea.select();
        let len = text.encode_utf16().count() as u32;
        let _ = textarea.set_selection_range(0, len);
        let result =
            js_sys::Reflect::get(&document, &wasm_bindgen::JsValue::from_str("execCommand"))
                .ok()
                .and_then(|f| f.dyn_into::<js_sys::Function>().ok())
                .and_then(|f| {
                    f.call1(&document, &wasm_bindgen::JsValue::from_str("copy"))
                        .ok()
                })
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
        textarea.remove();
        if let Some(el) = previous_focus {
            let _ = el.focus();
        }
        Some(result)
    })()
    .unwrap_or(false)
}

/// 安全上下文下的 Clipboard 对象（v0.1.18，F5）：`Navigator::clipboard()`
/// 的绑定直接返回 `Clipboard`（非 `Option`），明文 HTTP 下该属性
/// 是 undefined，直接调 `write_text` 会抛 JS 异常，故先用 Reflect
/// 判存在再转换；不存在时返回 `None`，调用方走 `execCommand` 兜底。
#[cfg(not(feature = "ssr"))]
fn navigator_clipboard() -> Option<web_sys::Clipboard> {
    use wasm_bindgen::JsCast;
    let navigator = web_sys::window()?.navigator();
    let value =
        js_sys::Reflect::get(&navigator, &wasm_bindgen::JsValue::from_str("clipboard")).ok()?;
    if value.is_undefined() || value.is_null() {
        return None;
    }
    value.dyn_into::<web_sys::Clipboard>().ok()
}

/// 复制一段文本（v0.1.18，F5）：先同步 `execCommand`（仍在
/// 用户手势内，iOS 要求），失败再走 `navigator.clipboard`
/// 异步写（此前顺序相反：Clipboard reject 后异步兜底已脱离
/// 手势，iOS 上必失败）；两者都失败置 `copy_failed`，由
/// 调用方显示本地化错误提示。
#[cfg(not(feature = "ssr"))]
fn copy_text(
    text: String,
    copied: RwSignal<bool>,
    seq: RwSignal<u32>,
    copy_failed: RwSignal<bool>,
) {
    copy_failed.set(false);
    // F-L6：安全上下文且 Clipboard 可用时先走 API（无临时
    // textarea 焦点/键盘闪烁）；write_text 在点击手势内
    // 同步发起，reject 后再 execCommand 兜底。非安全
    // 上下文（明文 HTTP）仍同步 execCommand 优先。
    let secure = web_sys::window()
        .and_then(|w| {
            js_sys::Reflect::get(&w, &wasm_bindgen::JsValue::from_str("isSecureContext")).ok()
        })
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if secure {
        if let Some(clipboard) = navigator_clipboard() {
            let promise = clipboard.write_text(&text);
            leptos::task::spawn_local(async move {
                match wasm_bindgen_futures::JsFuture::from(promise).await {
                    Ok(_) => mark_copied(copied, seq),
                    Err(_) => {
                        if copy_via_exec_command(&text) {
                            mark_copied(copied, seq);
                        } else {
                            copy_failed.set(true);
                        }
                    }
                }
            });
            return;
        }
    }
    if copy_via_exec_command(&text) {
        mark_copied(copied, seq);
        return;
    }
    if let Some(clipboard) = navigator_clipboard() {
        let promise = clipboard.write_text(&text);
        leptos::task::spawn_local(async move {
            match wasm_bindgen_futures::JsFuture::from(promise).await {
                Ok(_) => mark_copied(copied, seq),
                Err(_) => copy_failed.set(true),
            }
        });
        return;
    }
    copy_failed.set(true);
}

/// `/me`：账号、积分、订阅地址/Token、补设账号与改密码。
#[component]
fn MePage() -> impl IntoView {
    let me = Resource::new_blocking(|| (), |_| async move { api_me().await });
    // 订阅地址 / Token 复制（v0.1.18，F5；v0.1.19 残留修复）：
    // 优先 Clipboard API，失败时降级 execCommand，仍失败显示本地化
    // 错误提示；成功文案 2 秒后复位。两个按钮各用一套
    // copied/seq/copy_failed 信号，失败提示各贴自己的按钮，
    // 不再共用一处指代不明。
    let url_ref = NodeRef::<leptos::html::Input>::new();
    let copied_url = RwSignal::new(false);
    let seq_url = RwSignal::new(0u32);
    let copied_token = RwSignal::new(false);
    let seq_token = RwSignal::new(0u32);
    let copy_failed_url = RwSignal::new(false);
    let copy_failed_token = RwSignal::new(false);
    // 重置 Token 确认文案（v0.1.18，F6）：提交处理器在 Ok(Some(m))
    // 的 arm 内定义（每轮渲染 clone 一份文案后挂 on:submit，取消
    // 即 prevent_default，不提交；无 JS 时表单原样提交）。
    let reset_msg = t_or("portal.subscription-token-reset-confirm", "Resetting the subscription token immediately invalidates the old subscription URL and issued playback URLs. Continue?");
    // 旧 F6：保存自定义 Token 同样使旧订阅立即失效，提交前确认。
    let save_token_msg = t_or("portal.subscription-token-save-confirm", "Saving a new subscription token immediately invalidates the old subscription URL and issued playback URLs. Continue?");
    view! {
        <PortalLayout title=t_or("common.nav-me", "My Profile") active="me">
            <Suspense fallback=LoadingSkeleton>
                {move || me.get().map(|res| match res {
                    Ok(Some(m)) => {
                        let expires = m.user.expires_at.map(fmt_dt).unwrap_or_else(|| t_or("portal.never-expires", "Never expires"));
                        let plan_line = match &m.plan {
                            Some(p) => format!("{} · {}", p.name, p.expires_at.map(fmt_dt).unwrap_or_default()),
                            None => t_or("portal.no-plan", "No plan"),
                        };
                        // N3-F11：/me 分组入口不预选第一个分组（此前恒标
                        // 第一个选中，误导当前筛选）；加「全部」并选中它。
                        let has_groups = !m.channel_groups.is_empty();
                        let mut groups: Vec<(String, String)> = vec![("".to_string(), t_or("common.all", "All"))];
                        groups.extend(m.channel_groups.iter().map(|g| (g.clone(), g.clone())));
                        let subscription_url = m.subscription_url.clone();
                        let username = m.user.username.clone().unwrap_or_default();
                        let email = m.user.email.clone().unwrap_or_default();
                        let phone = m.user.phone.clone().unwrap_or_default();
                        let status_text = match m.user.status {
                            iptv_dto::UserStatus::Active => t_or("common.status-active", "Active"),
                            iptv_dto::UserStatus::Suspended => t_or("portal.account-suspended", "Suspended"),
                            iptv_dto::UserStatus::Expired => t_or("portal.account-expired", "Expired"),
                        };
                        let status_tone = match m.user.status {
                            iptv_dto::UserStatus::Active => BadgeTone::Success,
                            _ => BadgeTone::Destructive,
                        };
                        // 复制按钮（v0.1.18，F5）：在 arm 内定义，逐次渲染
                        // 各取一份 clone；URL 兜底选中只读输入框，Token
                        // 兜底按 id 找输入框（TextField 的 id 即 name）。
                        // F5 残留：复制读输入框现值，两条路径（Clipboard /
                        // execCommand 兜底选中输入框）复制内容一致；
                        // 此前 Clipboard 路径复制 SSR 快照、兜底复制
                        // 输入框新值，改了未保存点复制结果不同。
                        let url_value = subscription_url.clone();
                        let on_copy_url = move |_| {
                            #[cfg(not(feature = "ssr"))]
                            {
                                let input = url_ref.get();
                                let text = input
                                    .as_ref()
                                    .map(|i| i.value())
                                    .filter(|v| !v.is_empty())
                                    .unwrap_or_else(|| url_value.clone());
                                copy_text(text, copied_url, seq_url, copy_failed_url);
                            }
                            #[cfg(feature = "ssr")]
                            let _ = (url_value.clone(), copied_url, seq_url, copy_failed_url);
                        };
                        let token_value = m.subscription_token.clone();
                        let on_copy_token = move |_| {
                            #[cfg(not(feature = "ssr"))]
                            {
                                // N3-F14/F-M4：复制已保存的 Token，不
                                // 复制输入框里改了未保存的值；兜底走
                                // 临时 textarea，不再临时改输入框值。
                                copy_text(
                                    token_value.clone(),
                                    copied_token,
                                    seq_token,
                                    copy_failed_token,
                                );
                            }
                            #[cfg(feature = "ssr")]
                            let _ = (token_value.clone(), copied_token, seq_token, copy_failed_token);
                        };
                        // 重置确认（v0.1.18，F6）：每轮渲染 clone 一份文案。
                        let reset_msg = reset_msg.clone();
                        let save_token_msg = save_token_msg.clone();
                        let on_save_token_submit = confirm_submit(save_token_msg);
                        let on_reset_submit = move |ev: web_sys::SubmitEvent| {
                            #[cfg(not(feature = "ssr"))]
                            {
                                let confirmed = web_sys::window()
                                    .and_then(|w| w.confirm_with_message(&reset_msg).ok())
                                    .unwrap_or(false);
                                if !confirmed {
                                    ev.prevent_default();
                                }
                            }
                            #[cfg(feature = "ssr")]
                            let _ = (ev, &reset_msg);
                        };
                        view! {
                            <div class="card glass">
                                <h2 style="margin-top:0">{m.user.display_name.clone()}</h2>
                                <p style="color:var(--c-label-secondary)">{plan_line}</p>
                                <p><Badge text=status_text tone=status_tone/></p>
                                <p>{format!("{}: {}", t_or("portal.username-label", "Username"), if username.is_empty() { t_or("portal.not-set", "Not set") } else { username.clone() })}</p>
                                {(!email.is_empty()).then(|| view! { <p>{format!("{}: {}", t_or("common.email", "Email"), email)}</p> })}
                                {(!phone.is_empty()).then(|| view! { <p>{format!("{}: {}", t_or("common.phone", "Phone"), phone)}</p> })}
                                <p style="color:var(--c-label-secondary)">{format!("{}: {}", t_or("portal.account-expires", "Account expires"), expires)}</p>
                                <p>{t_args_or("portal.points-balance", &[("points", m.points_balance.to_string())], format!("Points balance: {}", m.points_balance))}</p>
                                <p style="color:var(--c-label-secondary)">{t_args_or("portal.points-cost", &[("points", m.points_cost_per_playback.to_string())], format!("Each playback costs {} points", m.points_cost_per_playback))}</p>
                            </div>
                            {m.account_setup_required.then(|| view! {
                                <div class="card">
                                    <h3 style="margin-top:0">{t_or("portal.account-setup-title", "Set up username and password")}</h3>
                                    <p style="color:var(--c-label-secondary)">{t_or("portal.account-setup-hint", "Set a username and password so you can sign in with your account next time.")}</p>
                                    <form method="post" action="/me/account/setup" data-guard-long="1">
                                        <TextField label=t_or("portal.username-label", "Username") name="username" value=username.clone() required=true autocomplete="username"/>
                                        <TextField label=t_or("portal.password-label", "Password") name="password" input_type="password" required=true autocomplete="new-password"/>
                                        <TextField id="setup-confirm-password" label=t_or("portal.confirm-password", "Confirm password") name="confirm_password" input_type="password" required=true autocomplete="new-password"/>
                                        <button class="btn btn-filled" type="submit" style="width:100%">{t_or("common.save", "Save")}</button>
                                    </form>
                                </div>
                            })}
                            <div class="card">
                                <h3 style="margin-top:0">{t_or("portal.subscription-title", "Subscription URL")}</h3>
                                <p style="font-size:var(--text-footnote);color:var(--c-label-secondary)">{t_or("portal.subscription-hint", "Paste this URL into your player to get your channel list. The subscription token only fetches the subscription.")}</p>
                                <div style="display:flex;gap:8px;flex-wrap:wrap">
                                    <input class="textfield mono" readonly value=subscription_url node_ref=url_ref style="flex:1;min-width:0" autocapitalize="off" spellcheck="false" aria-label=t_or("portal.subscription-title", "Subscription URL")/>
                                    <button class="btn btn-tinted" type="button" on:click=on_copy_url>{move || if copied_url.get() { t_or("portal.copied", "Copied") } else { t_or("portal.copy", "Copy") }}</button>
                                </div>
                                {move || copy_failed_url.get().then(|| view! {
                                    <div class="notice notice-error" role="alert" style="margin-top:8px">{t_or("portal.copy-failed", "Copy failed. Please select the text and copy it manually.")}</div>
                                })}
                                <form method="post" action="/me/subscription-token" data-guard-long="1" style="margin-top:16px" on:submit=on_save_token_submit>
                                    <TextField label=t_or("portal.subscription-token-label", "Subscription token") name="subscription_token" value=m.subscription_token.clone() required=true autocomplete="off" pattern="[A-Za-z0-9_-]{8,64}"/>
                                    <TextField id="current-password-token-save" label=t_or("portal.current-password", "Current password") name="current_password" input_type="password" autocomplete="current-password"/>
                                    <div style="display:flex;gap:8px;flex-wrap:wrap">
                                        <button class="btn btn-tinted" type="button" on:click=on_copy_token>{move || if copied_token.get() { t_or("portal.copied", "Copied") } else { t_or("portal.copy", "Copy") }}</button>
                                    </div>
                                    {move || copy_failed_token.get().then(|| view! {
                                        <div class="notice notice-error" role="alert" style="margin-top:8px">{t_or("portal.copy-failed", "Copy failed. Please select the text and copy it manually.")}</div>
                                    })}
                                    <p style="font-size:var(--text-footnote);color:var(--c-label-secondary)">{t_or("portal.subscription-token-hint", "8–64 letters, numbers, underscores or hyphens. Changing it immediately invalidates the old subscription URL and issued playback URLs.")}</p>
                                    <p style="font-size:var(--text-footnote);color:var(--c-label-secondary)">{t_or("portal.token-copy-saved-hint", "Copy copies the saved token; unsaved edits are not copied.")}</p>
                                    <button class="btn btn-filled" type="submit">{t_or("portal.subscription-token-save", "Save subscription token")}</button>
                                </form>
                                <form method="post" action="/me/subscription-token/reset" style="margin-top:12px" on:submit=on_reset_submit>
                                    <TextField id="current-password-token-reset" label=t_or("portal.current-password", "Current password") name="current_password" input_type="password" autocomplete="current-password"/>
                                    <button class="btn btn-destructive" type="submit">{t_or("portal.subscription-token-reset", "Reset subscription token randomly")}</button>
                                </form>
                            </div>
                            <div class="card">
                                <h3 style="margin-top:0">{t_or("portal.channel-groups", "Channel groups")}</h3>
                                {if !has_groups {
                                    view! { <EmptyState title=t_or("portal.no-groups-set", "No channel groups") icon="▤">{view! { <></> }}</EmptyState> }.into_any()
                                } else {
                                    view! { <SegmentedControl options=groups selected="".to_string() link_base="/channels?group="/> }.into_any()
                                }}
                                <p><a href="/me/devices">{t_or("common.nav-devices", "Devices")}" ›"</a></p>
                            </div>
                            <div class="card">
                                <h3 style="margin-top:0">{t_or("portal.change-password", "Change password")}</h3>
                                <form method="post" action="/me/password" data-guard-long="1">
                                    {m.user.has_password.then(|| view! {
                                        <TextField id="current-password-change" label=t_or("portal.current-password", "Current password") name="current_password" input_type="password" required=true autocomplete="current-password"/>
                                    })}
                                    <TextField label=t_or("portal.new-password", "New password") name="new_password" input_type="password" required=true autocomplete="new-password"/>
                                    <TextField id="confirm-new-password" label=t_or("portal.confirm-password", "Confirm password") name="confirm_new_password" input_type="password" required=true autocomplete="new-password"/>
                                    <button class="btn btn-filled" type="submit">{t_or("portal.change-password", "Change password")}</button>
                                </form>
                            </div>
                        }.into_any()
                    }
                    Ok(None) => view! { <LoginPrompt/> }.into_any(),
                    Err(e) => view! { <ErrorNotice message=error_text(&e) on_retry=Callback::new(move |_| me.refetch())/> }.into_any(),
                })}
            </Suspense>
        </PortalLayout>
    }
}

/// `/me/devices` 在线会话。
#[component]
fn DevicesPage() -> impl IntoView {
    let devices = Resource::new_blocking(|| (), |_| async move { api_devices().await });
    view! {
        <PortalLayout title=t_or("common.nav-devices", "Devices") active="devices">
            <Suspense fallback=LoadingSkeleton>
                {move || devices.get().map(|res| match res {
                    Ok(Some(list)) => {
                        if list.is_empty() {
                            view! { <EmptyState title=t_or("portal.no-devices", "No online devices") icon="▣">{view! { <></> }}</EmptyState> }.into_any()
                        } else {
                            view! {
                                <InsetGroupedList title=t_or("common.nav-devices", "Devices")>
                                    {list.into_iter().map(|d| view! { <DeviceRow device=d/> }).collect_view()}
                                </InsetGroupedList>
                            }.into_any()
                        }
                    }
                    Ok(None) => view! { <LoginPrompt/> }.into_any(),
                    Err(e) => view! { <ErrorNotice message=error_text(&e) on_retry=Callback::new(move |_| devices.refetch())/> }.into_any(),
                })}
            </Suspense>
        </PortalLayout>
    }
}

/// `/channels` 全部公开频道，按实际分组筛选。
#[component]
fn ChannelsPage() -> impl IntoView {
    let query = use_query_map();
    let q = move || query.get().get("q");
    let group = move || query.get().get("group");
    // N-F1：?page= 翻页（此前写死第一页）。
    let page_no = move || {
        query
            .get()
            .get("page")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(1)
            .max(1)
    };
    let data = Resource::new_blocking(
        move || (q(), group(), page_no()),
        |(q, g, pg)| async move { api_channels_with_now(q, g, pg).await },
    );
    let me = Resource::new_blocking(|| (), |_| async move { api_me().await });
    view! {
        <PortalLayout title=t_or("common.nav-channels", "My Channels") active="channels">
            <form method="get" action="/channels" style="display:flex;gap:8px;margin-bottom:12px">
                // F45-L5：闭包响应式重渲染，客户端导航改 q/group
                // 后输入框与隐藏分组跟随（此前一次性快照，再点
                // 搜索把旧词/旧分组提交回去覆盖当前筛选）。
                {move || view! { <SearchField value=q().unwrap_or_default() placeholder=t_or("common.search", "Search")/> }}
                // F37-L9：搜索提交保留当前分组（组合筛选不互丢）。
                {move || group().filter(|g| !g.is_empty()).map(|g| view! {
                    <input type="hidden" name="group" value=g/>
                })}
                <button class="btn btn-tinted" type="submit">{t_or("common.search", "Search")}</button>
            </form>
            <Suspense fallback=LoadingSkeleton>
                {move || me.get().map(|res| match res {
                    Ok(Some(m)) => {
                        let mut opts: Vec<(String, String)> = vec![("".to_string(), t_or("common.all", "All"))];
                        for g in &m.channel_groups { opts.push((g.clone(), g.clone())); }
                        let sel = group().unwrap_or_default();
                        // N3-F11：当前筛选分组已被删/不在列表时仍保留为
                        // 选中项，不回落「全部」却继续按它过滤。
                        if !sel.is_empty() && !opts.iter().any(|(v, _)| *v == sel) {
                            opts.push((sel.clone(), sel.clone()));
                        }
                        // F37-L9：分组链接保留当前搜索词。
                        let link_base = match q().filter(|v| !v.is_empty()) {
                            Some(qv) => format!("/channels?q={}&group=", pct_encode_query(&qv)),
                            None => "/channels?group=".to_string(),
                        };
                        view! { <div style="margin-bottom:12px"><SegmentedControl options=opts selected=sel link_base=link_base/></div> }.into_any()
                    }
                    _ => view! { "" }.into_any(),
                })}
            </Suspense>
            <Suspense fallback=LoadingSkeleton>
                {move || data.get().map(|res| match res {
                    Ok(Some((page, now))) => {
                        if page.items.is_empty() && page.total == 0 {
                            view! { <EmptyState title=t_or("portal.no-channels", "No channels available") icon="▤">{view! { <></> }}</EmptyState> }.into_any()
                        } else if page.items.is_empty() {
                            // F45-L5：页码超总页数——空态+回第一页
                            // （保留搜索/分组筛选）。
                            let mut first = "/channels?page=1".to_string();
                            if let Some(qv) = query.get().get("q").filter(|v| !v.is_empty()) {
                                first.push_str(&format!("&q={}", pct_encode_query(&qv)));
                            }
                            if let Some(gv) = query.get().get("group").filter(|v| !v.is_empty()) {
                                first.push_str(&format!("&group={}", pct_encode_query(&gv)));
                            }
                            view! { <EmptyState title=t_or("common.page-out-of-range", "This page is out of range") icon="▤"><p><a class="btn btn-tinted" href=first>{t_or("common.first-page", "« First")}</a></p></EmptyState> }.into_any()
                        } else {
                            let total = page.total;
                            let cur_page = page.page;
                            let page_size = page.page_size;
                            // 翻页保留搜索/分组筛选。
                            let mut extra = String::new();
                            if let Some(qv) = query.get().get("q").filter(|v| !v.is_empty()) {
                                extra.push_str(&format!("&q={}", pct_encode_query(&qv)));
                            }
                            if let Some(gv) = query.get().get("group").filter(|v| !v.is_empty()) {
                                extra.push_str(&format!("&group={}", pct_encode_query(&gv)));
                            }
                            view! {
                                <div class="channel-grid">
                                    {page.items.into_iter().map(|c| {
                                        // Leptos 0.8 约定：optional prop 传内层值，省略即 None。
                                        match now.iter().find(|p| p.channel_id == c.id).cloned() {
                                            Some(cur) => view! { <ChannelCard channel=c current_program=cur/> }.into_any(),
                                            None => view! { <ChannelCard channel=c/> }.into_any(),
                                        }
                                    }).collect_view()}
                                </div>
                                <Pager page=cur_page total=total page_size=page_size base="/channels".to_string() extra_query=extra/>
                            }.into_any()
                        }
                    }
                    Ok(None) => view! { <LoginPrompt/> }.into_any(),
                    Err(e) => view! { <ErrorNotice message=error_text(&e) on_retry=Callback::new(move |_| data.refetch())/> }.into_any(),
                })}
            </Suspense>
        </PortalLayout>
    }
}

/// `/watch/{channel_id}` 播放页（§4.4 / §4.6：播放器、清晰度、EPG 侧栏）。
#[component]
fn WatchPage() -> impl IntoView {
    let params = use_params_map();
    let query = use_query_map();
    let channel_id = move || {
        params
            .get()
            .get("channel_id")
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0)
    };
    let quality = move || query.get().get("quality");
    let data = Resource::new_blocking(
        move || (channel_id(), quality()),
        |(id, q)| async move { api_watch_data(id, q).await },
    );
    // N3-F5：EPG 独立资源，播放器先渲染；EPG 失败降级空侧栏。
    // F-L3：EPG 非 blocking 资源，SSR 不等它（播放器先出），
    // Suspense fallback 占位，数据到后填侧栏。
    let epg = Resource::new(channel_id, |id| async move { api_watch_epg(id).await });
    // F-L11：EPG 60 秒轮询刷新，长播跨节目「正在播」不
    // 停在旧节目；页面不可见时跳过，卸载清定时器。
    Effect::new(move |_| {
        #[cfg(target_arch = "wasm32")]
        {
            if let Ok(handle) = set_interval_with_handle(
                move || {
                    let hidden = web_sys::window()
                        .and_then(|w| w.document())
                        .is_some_and(|d| d.hidden());
                    if !hidden {
                        epg.refetch();
                    }
                },
                std::time::Duration::from_secs(60),
            ) {
                on_cleanup(move || handle.clear());
            }
        }
    });
    // 播放失败回调：真实调 POST /api/v1/playback/stop 释放会话（§4.6）。
    let stop_action = Action::new(|uid: &String| {
        let uid = uid.clone();
        async move { api_stop_playback(uid).await }
    });
    let on_failed = Callback::new(move |uid: String| {
        stop_action.dispatch(uid);
    });
    // N-F4：播放 URL 刷新动作（到期前主动续签 / 403 重试前换新签）。
    let refresh_action = Action::new(move |quality: &Option<String>| {
        let id = params
            .get_untracked()
            .get("channel_id")
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);
        let quality = quality.clone();
        async move { api_refresh_playback(id, quality).await }
    });
    view! {
        <PortalLayout title=t_or("portal.watch", "Watch") back_href="/channels" active="channels">
            <Suspense fallback=LoadingSkeleton>
                {move || data.get().map(|res| match res {
                    Ok(Some((channel, start))) => {
                        let name = channel.display_name.clone().unwrap_or_else(|| channel.name.clone());
                        // N3-F3：当前档位传给 Player 初始化信号，续签
                        // 不再把档位打回 auto。
                        let current_quality = quality();
                        view! {
                            <h2 style="font-size:var(--text-title1);margin-top:0">{name}</h2>
                            <div style="display:grid;grid-template-columns:1fr;gap:16px">
                                <Player channel=channel initial=start on_failed=on_failed refresh_action=refresh_action initial_quality=current_quality.unwrap_or_default()/>
                                <Suspense fallback=LoadingSkeleton>
                                    {move || epg.get().map(|res| {
                                        let (programs, now) = match res {
                                            Ok(Some((list, now))) => (list, Some(now)),
                                            _ => (Vec::new(), None),
                                        };
                                        match now {
                                            Some(now) => view! { <EpgSidebar programs=programs now=now/> }.into_any(),
                                            None => view! { <EpgSidebar programs=programs/> }.into_any(),
                                        }
                                    })}
                                </Suspense>
                            </div>
                        }.into_any()
                    }
                    Ok(None) => view! { <LoginPrompt/> }.into_any(),
                    Err(e) => {
                        let msg = error_text(&e);
                        view! {
                            <ErrorNotice message=msg.clone() on_retry=Callback::new(move |_| data.refetch())/>
                            <p><a class="btn btn-filled" href="/me">{t_or("common.nav-me", "My Profile")}</a></p>
                            <p><a href="/channels">{t_or("common.nav-channels", "My Channels")}</a></p>
                        }.into_any()
                    }
                })}
            </Suspense>
        </PortalLayout>
    }
}

/// `/history` 播放记录（§4.4）。
#[component]
fn HistoryPage() -> impl IntoView {
    let query = use_query_map();
    // N-F1：?page= 翻页（此前写死第一页）。
    let page_no = move || {
        query
            .get()
            .get("page")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(1)
            .max(1)
    };
    let history = Resource::new_blocking(page_no, |pg| async move { api_history(pg).await });
    view! {
        <PortalLayout title=t_or("common.nav-history", "History") active="history">
            <Suspense fallback=LoadingSkeleton>
                {move || history.get().map(|res| match res {
                    Ok(Some(page)) => {
                        if page.items.is_empty() && page.total == 0 {
                            view! { <EmptyState title=t_or("portal.no-history", "No playback history yet") icon="◷">{view! { <></> }}</EmptyState> }.into_any()
                        } else if page.items.is_empty() {
                            view! { <EmptyState title=t_or("common.page-out-of-range", "This page is out of range") icon="◷"><p><a class="btn btn-tinted" href="/history?page=1">{t_or("common.first-page", "« First")}</a></p></EmptyState> }.into_any()
                        } else {
                            let total = page.total;
                            let cur_page = page.page;
                            let page_size = page.page_size;
                            view! {
                                <InsetGroupedList title=t_or("common.nav-history", "History")>
                                    {page.items.into_iter().map(|e| {
                                        let event_label = match e.event_type.as_str() {
                                            "start" => t_or("portal.history-event-start", "Playback started"),
                                            "stop" => t_or("portal.history-event-stop", "Playback stopped"),
                                            other => other.to_string(),
                                        };
                                        view! {
                                        <Row
                                            title=t_args_or("portal.history-entry", &[("id", e.channel_id.to_string()), ("event", event_label.clone())], format!("Channel #{} · {}", e.channel_id, event_label))
                                            subtitle=fmt_dt(e.created_at)
                                            // N3-F17：完整 session_uid 撑宽手机行，
                                            // 只显示前 12 位。
                                            value={
                                                let uid = e.session_uid.clone();
                                                if uid.chars().count() > 12 {
                                                    format!("{}…", uid.chars().take(12).collect::<String>())
                                                } else {
                                                    uid
                                                }
                                            }
                                        />
                                        }
                                    }).collect_view()}
                                </InsetGroupedList>
                                <Pager page=cur_page total=total page_size=page_size base="/history".to_string()/>
                            }.into_any()
                        }
                    }
                    Ok(None) => view! { <LoginPrompt/> }.into_any(),
                    Err(e) => view! { <ErrorNotice message=error_text(&e) on_retry=Callback::new(move |_| history.refetch())/> }.into_any(),
                })}
            </Suspense>
        </PortalLayout>
    }
}

/// `/settings` 个人设置（§4.4：显示名、语言、外观、退出设备）。
#[component]
fn SettingsPage() -> impl IntoView {
    let me = Resource::new_blocking(|| (), |_| async move { api_me().await });
    view! {
        <PortalLayout title=t_or("common.nav-settings", "Settings") active="settings">
            <Suspense fallback=LoadingSkeleton>
                {move || me.get().map(|res| match res {
                    Ok(Some(m)) => view! {
                        <div class="card">
                            <form method="post" action="/me/settings">
                                <TextField label=t_or("portal.display-name", "Display name") name="display_name" value=m.user.display_name.clone()/>
                                // N3-F10：语言/主题与页眉切换器同源取值
                                // （Cookie 协商值，即当前页面实际生效值），
                                // 不再表单取 DB、切换器取 Cookie 显示不一
                                // 且保存覆盖切换器选择。
                                <div class="field">
                                    <label for="theme-select">{t_or("portal.theme", "Appearance")}</label>
                                    <select id="theme-select" name="theme" class="textfield">
                                        <option value="system" selected=cookie_theme() == "system">{t_or("portal.theme-system", "System")}</option>
                                        <option value="light" selected=cookie_theme() == "light">{t_or("portal.theme-light", "Light")}</option>
                                        <option value="dark" selected=cookie_theme() == "dark">{t_or("portal.theme-dark", "Dark")}</option>
                                    </select>
                                </div>
                                <div class="field">
                                    <label for="settings-locale-select">{t_or("common.language", "Language")}</label>
                                    <select id="settings-locale-select" name="locale" class="textfield">
                                        {iptv_i18n::I18n::supported_locales().into_iter().map(|l| {
                                            let sel = l == negotiated_locale();
                                            view! { <option value=l selected=sel>{iptv_i18n::locale_display_name(l)}</option> }
                                        }).collect_view()}
                                    </select>
                                </div>
                                <button class="btn btn-filled" type="submit">{t_or("common.save", "Save")}</button>
                            </form>
                        </div>
                        <div class="card">
                            <h3 style="margin-top:0">{t_or("portal.devices", "Devices")}</h3>
                            <p><a href="/me/devices">{t_or("common.nav-devices", "Devices")}" ›"</a></p>
                            <form method="post" action="/logout-all" data-guard-long="1" on:submit=confirm_submit(t_or("portal.confirm-logout-all", "Sign out of all devices? Every signed-in device will need to sign in again."))>
                                <button class="btn btn-destructive" type="submit">{t_or("portal.logout-all", "Sign out of all devices")}</button>
                            </form>
                        </div>
                    }.into_any(),
                    Ok(None) => view! { <LoginPrompt/> }.into_any(),
                    Err(e) => view! { <ErrorNotice message=error_text(&e) on_retry=Callback::new(move |_| me.refetch())/> }.into_any(),
                })}
            </Suspense>
        </PortalLayout>
    }
}

/// `/help` 帮助与客服（§4.4：FAQ、联系方式）。
#[component]
fn HelpPage() -> impl IntoView {
    view! {
        <PortalLayout title=t_or("common.nav-help", "Help") active="help">
            <div class="card">
                <h2 style="margin-top:0">{t_or("portal.help-title", "Help & support")}</h2>
                <InsetGroupedList title=t_or("portal.faq", "FAQ")>
                    <Row title=t_or("portal.faq-login", "How do I sign in?") subtitle=t_or("portal.faq-login-a", "Sign in with your username or email and password. Existing users without a password can set one on My Profile while signed in.")/>
                    <Row title=t_or("portal.faq-points", "How are points charged?") subtitle=t_or("portal.faq-points-a", "Each playback charges points when the first segment is delivered. Continuous playback of the same channel on the same client counts once; switching channel, changing client, or returning after 120 seconds idle counts as a new playback.")/>
                    <Row title=t_or("portal.faq-subscription-token", "What is the subscription token for?") subtitle=t_or("portal.faq-subscription-token-a", "It only fetches your subscription URL. You can customize or reset it on My Profile; changing it immediately invalidates the old subscription and issued playback URLs.")/>
                    <Row title=t_or("portal.faq-quality", "Can I change quality?") subtitle=t_or("portal.faq-quality-a", "Yes — use the quality buttons on the watch page when the source provides multiple renditions.")/>
                </InsetGroupedList>
                <p style="color:var(--c-label-secondary);font-size:var(--text-footnote)">
                    {t_or("portal.help-contact", "For account issues, contact your admin or operator.")}
                </p>
            </div>
        </PortalLayout>
    }
}

// ---------------------------------------------------------------------------
// WASM hydrate 入口（B4）
// ---------------------------------------------------------------------------

/// hydrate 入口：cargo-leptos 生成的 `/pkg/iptv-portal.js` 在加载后调用它，
/// 把 SSR 出来的 HTML 挂上交互（`#[server]` 函数的客户端存根、资源重取）。
/// 只在 hydrate 构建里编译；服务端构建不包含它。
#[cfg(feature = "hydrate")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn hydrate() {
    console_error_panic_hook::set_once();
    // N-F3：防重复提交（注册/登录/Token 等 POST 表单双击只提交一次）。
    iptv_ui::install_submit_guard();
    leptos::mount::hydrate_body(App);
}
