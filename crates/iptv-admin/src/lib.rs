// M19：行内编辑表单把 view! 嵌套推过默认 128 层（编译器建议值），
// 代码生成阶段会报 queries overflow the depth limit。
#![recursion_limit = "256"]
//! 管理后台（开发文档 §5）：Leptos SSR 应用。
//!
//! - 路由：`/admin/login`、`/admin`、`/admin/users`、`/admin/channels`、
//!   `/admin/sources`、`/admin/groups`、`/admin/epg`、
//!   `/admin/sessions`、`/admin/plans`、`/admin/admins`、`/admin/audit`、
//!   `/admin/settings`。
//! - 左侧深色导航栏（Sidebar，可折叠）；表格 + 搜索 + 分页；写操作调后端
//!   API 并展示结果（§5.2）。
//! - 权限按角色做展示差异（§5.3，角色来自登录后写的 `iptv_admin_role`
//!   Cookie，仅作展示；服务端已校验，前端隐藏不等于授权）。
//! - 变更走纯 Axum POST 处理器（见 `main.rs`），无 hydrate 也能工作。
// 作者: Passwd Word

use iptv_design::{
    Badge, BadgeTone, EmptyState, InsetGroupedList, NavItem, Row, SearchField, Sidebar, StatusDot,
    StatusKind, TextField, Toggle, Toolbar,
};
use iptv_dto::{
    AdminRole, AdminUser, AppUser, AuditLog, Channel, ChannelEndpoint, ChannelGroup, ChannelStatus,
    EpgChannelMap, EpgProgram, EpgSource, I18nOverride, Paged, Plan, PlaybackSession,
    PlaylistSource, SourceGroupCount, StatsOverview, SyncDiff, SyncLog, SystemSetting, UserStatus,
};
// 只在服务端用（admin_get 解 Envelope）。
#[cfg(feature = "ssr")]
use iptv_dto::Envelope;
use iptv_ui::dpad::TvRemoteHint;
use iptv_ui::{
    confirm_submit, error_text, fmt_dt, role_label, status_label, strip_flash_params, t_args_or,
    t_or, LanguageSwitcher, LocaleCtx,
};
use leptos::prelude::*;
use leptos_meta::{provide_meta_context, MetaTags, Title};
use leptos_router::components::{Route, Router, Routes};
use leptos_router::hooks::{use_location, use_query_map};
use leptos_router::path;
#[cfg(feature = "ssr")]
use serde::de::DeserializeOwned;

// ---------------------------------------------------------------------------
// 后端 API 客户端（server fn 与 Axum 处理器共用，§5.2）
// ---------------------------------------------------------------------------

/// 后端地址：`IPTV_API_BASE`，默认 `http://127.0.0.1:8080`。
/// 只在服务端存在（main.rs 与 server fn 用；WASM 侧不接触后端地址）。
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
/// 主题 / 角色必须一致，否则页面会闪回默认值。
#[cfg(not(feature = "ssr"))]
fn parts_cookie(name: &str) -> Option<String> {
    // `cookie` 在 HtmlDocument 上（Document 没有这个方法）。
    use wasm_bindgen::JsCast;
    let document = web_sys::window()?.document()?;
    let html = document.dyn_into::<web_sys::HtmlDocument>().ok()?;
    let cookie = html.cookie().ok()?;
    cookie_value(&cookie, name)
}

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

#[cfg(feature = "ssr")]
fn http_client() -> reqwest::Client {
    // F-L8：进程级复用（连接池），与 main.rs 同款；构建
    // 失败直接退出，不静默降级丢超时；禁重定向（与门户
    // 一致，Set-Cookie/错误不被跟随吞掉）。
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| {
            match reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(15))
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

/// GET 后端接口；401 返回 `Ok(None)`（未登录）。
/// m22：转发浏览器的 `iptv_locale` Cookie 与 `Accept-Language`，API 的
/// 错误本地化中间件才能按管理员真实语言渲染 `env.message`（此前的
/// server fn 请求只带会话 Cookie，错误文案一律回退系统默认简体中文）。
/// 捕获当前请求的转发头（Cookie + Accept-Language），供并行
/// 子请求显式携带——tokio spawn 的任务没有 Leptos 请求上下文，
/// `parts_cookie` 在子任务里取不到会话（F-M8 并行台数用）。
#[cfg(feature = "ssr")]
fn forwarded_headers() -> (String, Option<String>) {
    let mut cookie = String::new();
    if let Some(s) = parts_cookie("iptv_admin_sid") {
        cookie.push_str(&format!("iptv_admin_sid={s}"));
    }
    if let Some(l) = parts_cookie("iptv_locale").and_then(|l| iptv_i18n::normalize_locale(&l)) {
        if !cookie.is_empty() {
            cookie.push_str("; ");
        }
        cookie.push_str(&format!("iptv_locale={l}"));
    }
    (cookie, parts_accept_language())
}

#[cfg(feature = "ssr")]
async fn admin_get<T: DeserializeOwned>(path: &str) -> Result<Option<T>, String> {
    let (cookie, accept) = forwarded_headers();
    admin_get_with(path, &cookie, accept.as_deref()).await
}

#[cfg(feature = "ssr")]
async fn admin_get_with<T: DeserializeOwned>(
    path: &str,
    cookie: &str,
    accept: Option<&str>,
) -> Result<Option<T>, String> {
    let url = format!("{}{path}", api_base());
    let mut req = http_client().get(&url);
    if !cookie.is_empty() {
        req = req.header("Cookie", cookie);
    }
    if let Some(al) = accept {
        if !al.trim().is_empty() {
            req = req.header("Accept-Language", al);
        }
    }
    let res = req
        .send()
        .await
        .map_err(|_| "backend unreachable".to_string())?;
    if res.status() == reqwest::StatusCode::UNAUTHORIZED {
        return Ok(None);
    }
    let env: Envelope<T> = res
        .json()
        .await
        .map_err(|_| "backend unreachable".to_string())?;
    if env.code != 0 {
        return Err(env.message);
    }
    Ok(env.data)
}

/// 当前登录管理员的角色（展示用；服务端另行校验）。
/// N3-F9：不再只靠登录时写的 12h Cookie——App 每请求调
/// `admin_current_role` server fn 向后端刷新（Cookie 仅作首屏
/// 兜底/后端无此端点时回退），改角色后 UI 不再长期说谎。
#[derive(Debug, Clone, Copy)]
pub struct AdminRoleCtx(pub RwSignal<Option<AdminRole>>);

pub fn admin_role() -> Option<AdminRole> {
    use_context::<AdminRoleCtx>().and_then(|c| c.0.get_untracked())
}

/// 写权限 Memo（F-M5）：跟踪角色信号，60 秒轮询刷新角色后
/// 写按钮即时增减，不再是挂载时 `get_untracked` 的快照
///（降权后仍见写按钮点出 403、提权后看不到入口）。
fn can_write_memo(check: fn(&AdminRole) -> bool) -> Memo<bool> {
    let role_sig = use_context::<AdminRoleCtx>().map(|c| c.0);
    Memo::new(move |_| {
        role_sig
            .and_then(|sig| sig.get())
            .map(|r| check(&r))
            .unwrap_or(false)
    })
}

/// 次要资源「已就绪」信号（F-M9）：只在首次到达时置真、永不
/// 回落。主表 gate 读它而不是直接读次要资源——此前 gate 的
/// tracked 读让外层闭包订阅次要资源，其 refetch 成功即整表
/// 重建，清编辑/details/焦点。
fn ready_signal<T>(res: Resource<T>) -> RwSignal<bool>
where
    T: Clone + Send + Sync + 'static,
{
    let ready = RwSignal::new(false);
    Effect::new(move |_| {
        if res.get().is_some() {
            ready.set(true);
        }
    });
    ready
}

/// `GET /api/v1/admin/me` 的响应形状（只取 role；后端若返回完整
/// AdminUser 亦兼容，多余字段忽略）。
#[cfg(feature = "ssr")]
#[derive(serde::Deserialize)]
struct AdminMeData {
    role: Option<AdminRole>,
}

/// 向后端刷新当前管理员角色（N3-F9）。未登录返回 `Ok(None)`；
/// 后端不可达/端点不存在返回 Err，调用方回退 Cookie 角色。
#[server(prefix = "/api/a")]
pub async fn admin_current_role() -> Result<Option<AdminRole>, ServerFnError> {
    match admin_get::<AdminMeData>("/api/v1/admin/me").await {
        Ok(data) => Ok(data.and_then(|d| d.role)),
        Err(e) => Err(ServerFnError::new(e)),
    }
}

/// 某分组下频道台数（N3-F6：改名前确认明示影响台数）。
/// 逐组查频道列表 total（page_size=1）；单组失败记 None，
/// 确认文案降级为不带台数版。
#[server(prefix = "/api/a")]
pub async fn admin_group_channel_counts(
) -> Result<Option<Vec<(String, Option<u64>)>>, ServerFnError> {
    let groups = admin_get::<Vec<ChannelGroup>>("/api/v1/admin/groups")
        .await
        .map_err(ServerFnError::new)?;
    let Some(groups) = groups else {
        return Ok(None);
    };
    // F-M8：逐组台数并行查（上限 8 并发），不再串行 N+1 拖住
    // 分组页；转发头先捕获再分发给子任务（见 forwarded_headers）。
    let (cookie, accept) = forwarded_headers();
    let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(8));
    let mut set = tokio::task::JoinSet::new();
    for (idx, g) in groups.into_iter().enumerate() {
        let (cookie, accept, semaphore) = (cookie.clone(), accept.clone(), semaphore.clone());
        set.spawn(async move {
            let _permit = semaphore.acquire().await;
            let url = format!(
                "/api/v1/admin/channels?page=1&page_size=1&group={}",
                pct_encode(&g.name)
            );
            let count =
                match admin_get_with::<Paged<Channel>>(&url, &cookie, accept.as_deref()).await {
                    Ok(Some(paged)) => Some(paged.total),
                    _ => None,
                };
            (idx, g.name, count)
        });
    }
    let mut out: Vec<(usize, String, Option<u64>)> = Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok(item) = joined {
            out.push(item);
        }
    }
    out.sort_by_key(|(idx, _, _)| *idx);
    Ok(Some(
        out.into_iter()
            .map(|(_, name, count)| (name, count))
            .collect(),
    ))
}

fn negotiated_locale() -> String {
    let cookie = parts_cookie("iptv_locale");
    let accept = parts_accept_language();
    iptv_i18n::I18n::negotiate(None, cookie.as_deref(), accept.as_deref())
}

fn cookie_theme() -> String {
    parts_cookie("iptv_theme").unwrap_or_else(|| "system".to_string())
}

/// 设备形态（m23）：`iptv_device` Cookie 显式值优先；未设置时按 UA 兜底
/// （电视/盒子 UA 默认进电视端，否则电视端永远进不去——此前全仓没有任何
/// 代码写该 Cookie；与门户 `cookie_device` 同款逻辑）。
fn cookie_device() -> String {
    if let Some(d) = parts_cookie("iptv_device") {
        return d;
    }
    if parts_user_agent().is_some_and(|ua| iptv_ui::dpad::looks_like_tv(&ua)) {
        return "tv".to_string();
    }
    "web".to_string()
}

/// 请求上下文里的 User-Agent（m23，见 `cookie_device`）。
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

// ---------------------------------------------------------------------------
// Server functions（SSR 数据获取，§5.2）
// ---------------------------------------------------------------------------

#[server(prefix = "/api/a")]
pub async fn admin_overview() -> Result<Option<StatsOverview>, ServerFnError> {
    admin_get::<StatsOverview>("/api/v1/admin/stats/overview")
        .await
        .map_err(ServerFnError::new)
}

#[server(prefix = "/api/a")]
pub async fn admin_users(
    page: u32,
    q: Option<String>,
) -> Result<Option<Paged<AppUser>>, ServerFnError> {
    let mut url = format!("/api/v1/admin/users?page={page}&page_size=20");
    if let Some(q) = q {
        if !q.is_empty() {
            url.push_str(&format!("&q={}", pct_encode(&q)));
        }
    }
    admin_get::<Paged<AppUser>>(&url)
        .await
        .map_err(ServerFnError::new)
}

#[server(prefix = "/api/a")]
pub async fn admin_channels(
    page: u32,
    q: Option<String>,
    group: Option<String>,
) -> Result<Option<Paged<Channel>>, ServerFnError> {
    let mut url = format!("/api/v1/admin/channels?page={page}&page_size=20");
    if let Some(q) = q {
        if !q.is_empty() {
            url.push_str(&format!("&q={}", pct_encode(&q)));
        }
    }
    if let Some(g) = group {
        if !g.is_empty() {
            url.push_str(&format!("&group={}", pct_encode(&g)));
        }
    }
    admin_get::<Paged<Channel>>(&url)
        .await
        .map_err(ServerFnError::new)
}

/// v0.1.10（问题 5）：某频道的播放端点（主/备地址，行内编辑表单预填用）。
#[server(prefix = "/api/a")]
pub async fn admin_channel_endpoints(
    channel_id: i64,
) -> Result<Option<Vec<ChannelEndpoint>>, ServerFnError> {
    admin_get::<Vec<ChannelEndpoint>>(&format!("/api/v1/admin/channels/{channel_id}/endpoints"))
        .await
        .map_err(ServerFnError::new)
}

/// v0.1.10（问题 5）：某订阅源里 distinct 的 `group-title` 及每组台数。
#[server(prefix = "/api/a")]
pub async fn admin_source_groups(
    source_id: i64,
) -> Result<Option<Vec<SourceGroupCount>>, ServerFnError> {
    admin_get::<Vec<SourceGroupCount>>(&format!(
        "/api/v1/admin/channels/source-groups?source_id={source_id}"
    ))
    .await
    .map_err(ServerFnError::new)
}

#[server(prefix = "/api/a")]
pub async fn admin_sources() -> Result<Option<Vec<PlaylistSource>>, ServerFnError> {
    admin_get::<Vec<PlaylistSource>>("/api/v1/admin/sources")
        .await
        .map_err(ServerFnError::new)
}

#[server(prefix = "/api/a")]
pub async fn admin_source_diff(source_id: i64) -> Result<Option<SyncDiff>, ServerFnError> {
    admin_get::<SyncDiff>(&format!("/api/v1/admin/sources/{source_id}/diff"))
        .await
        .map_err(ServerFnError::new)
}

#[server(prefix = "/api/a")]
pub async fn admin_source_logs(
    source_id: i64,
    page: u32,
) -> Result<Option<Paged<SyncLog>>, ServerFnError> {
    admin_get::<Paged<SyncLog>>(&format!(
        "/api/v1/admin/sources/{source_id}/logs?page={}&page_size=20",
        page.max(1)
    ))
    .await
    .map_err(ServerFnError::new)
}

#[server(prefix = "/api/a")]
pub async fn admin_groups() -> Result<Option<Vec<ChannelGroup>>, ServerFnError> {
    admin_get::<Vec<ChannelGroup>>("/api/v1/admin/groups")
        .await
        .map_err(ServerFnError::new)
}

#[server(prefix = "/api/a")]
pub async fn admin_epg_sources() -> Result<Option<Vec<EpgSource>>, ServerFnError> {
    admin_get::<Vec<EpgSource>>("/api/v1/admin/epg/sources")
        .await
        .map_err(ServerFnError::new)
}

/// m19：某 EPG 源的全部映射（`epg_source_id` 为空 = 全表）。
#[server(prefix = "/api/a")]
pub async fn admin_epg_maps(
    epg_source_id: Option<i64>,
) -> Result<Option<Vec<EpgChannelMap>>, ServerFnError> {
    let path = match epg_source_id {
        Some(id) => format!("/api/v1/admin/epg/sources/{id}/maps"),
        None => "/api/v1/admin/epg/maps".to_string(),
    };
    admin_get::<Vec<EpgChannelMap>>(&path)
        .await
        .map_err(ServerFnError::new)
}

#[server(prefix = "/api/a")]
pub async fn admin_epg_programs(channel_id: i64) -> Result<Option<Vec<EpgProgram>>, ServerFnError> {
    admin_get::<Vec<EpgProgram>>(&format!("/api/v1/epg/channels/{channel_id}/programs"))
        .await
        .map_err(ServerFnError::new)
}

#[server(prefix = "/api/a")]
pub async fn admin_sessions(page: u32) -> Result<Option<Paged<PlaybackSession>>, ServerFnError> {
    admin_get::<Paged<PlaybackSession>>(&format!("/api/v1/admin/sessions?page={page}&page_size=20"))
        .await
        .map_err(ServerFnError::new)
}

#[server(prefix = "/api/a")]
pub async fn admin_plans() -> Result<Option<Vec<Plan>>, ServerFnError> {
    admin_get::<Vec<Plan>>("/api/v1/admin/plans")
        .await
        .map_err(ServerFnError::new)
}

#[server(prefix = "/api/a")]
pub async fn admin_admins() -> Result<Option<Vec<AdminUser>>, ServerFnError> {
    admin_get::<Vec<AdminUser>>("/api/v1/admin/admins")
        .await
        .map_err(ServerFnError::new)
}

#[server(prefix = "/api/a")]
pub async fn admin_audit(
    actor: Option<String>,
    action: Option<String>,
    page: u32,
) -> Result<Option<Paged<AuditLog>>, ServerFnError> {
    let mut url = format!("/api/v1/admin/audit?page={}&page_size=50", page.max(1));
    if let Some(a) = actor {
        if !a.is_empty() {
            url.push_str(&format!("&actor={}", pct_encode(&a)));
        }
    }
    if let Some(a) = action {
        if !a.is_empty() {
            url.push_str(&format!("&action={}", pct_encode(&a)));
        }
    }
    admin_get::<Paged<AuditLog>>(&url)
        .await
        .map_err(ServerFnError::new)
}

#[server(prefix = "/api/a")]
pub async fn admin_settings() -> Result<Option<Vec<SystemSetting>>, ServerFnError> {
    admin_get::<Vec<SystemSetting>>("/api/v1/admin/settings")
        .await
        .map_err(ServerFnError::new)
}

/// m22：文案覆盖列表。读到的覆盖顺手装入本进程覆盖表（§12.8），后续
/// SSR 渲染即用覆盖文案；未登录返回 `Ok(None)`（与 `admin_get` 一致）。
#[server(prefix = "/api/a")]
pub async fn admin_i18n_overrides() -> Result<Option<Vec<I18nOverride>>, ServerFnError> {
    let list = admin_get::<Vec<I18nOverride>>("/api/v1/admin/i18n-overrides")
        .await
        .map_err(ServerFnError::new)?;
    if let Some(list) = &list {
        let map = list
            .iter()
            .map(|o| ((o.locale.clone(), o.key.clone()), o.value.clone()))
            .collect();
        iptv_i18n::I18n::set_overrides(map);
    }
    Ok(list)
}

/// 百分号编码（纯字符串处理，不依赖 ssr；频道页 `extra_query` 与服务端
/// 共用，故不加 `#[cfg(feature = "ssr")]` 门）。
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

// ---------------------------------------------------------------------------
// Shell / App / 布局（§5.1 / §11.5 Sidebar 可折叠）
// ---------------------------------------------------------------------------

/// HTML 外壳（普通函数，由 main 的 `leptos_routes` 调用）。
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
                <Title text=t_or("admin.title", "IPTV Admin")/>
            </head>
            <body
                // m23 电视端 D-pad：只在 data-device="tv" 时由
                // `handle_keydown` 接管方向/确认/返回键；普通 web 端不启用。
                // 无历史时返回键回后台首页 `/admin`。
                on:keydown=move |ev| {
                    #[cfg(target_arch = "wasm32")]
                    iptv_ui::dpad::handle_keydown(&ev, "/admin");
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
    provide_context(LocaleCtx(negotiated_locale()));
    // 角色仅作展示用（服务端校验）；Cookie 值形如 super_admin，
    // 仅作首屏兜底，紧接着向后端刷新（N3-F9）。
    let cookie_role = parts_cookie("iptv_admin_role").and_then(|r| match r.as_str() {
        "super_admin" => Some(AdminRole::SuperAdmin),
        "operator" => Some(AdminRole::Operator),
        "support" => Some(AdminRole::Support),
        "readonly" => Some(AdminRole::Readonly),
        _ => None,
    });
    let role = RwSignal::new(cookie_role);
    provide_context(AdminRoleCtx(role));
    // N3-F9：每请求刷新角色；长驻 SPA 会话每 60 秒再刷一次
    //（不可见时暂停）。后端报错（端点未就绪/不可达）保留 Cookie
    // 角色不降级为空；后端明确未登录（Ok(None)）才清角色。
    // F-M6：角色刷新不 blocking 首屏——先用 Cookie 角色渲染
    // Routes（登录页不再等后端 15 秒超时），hydrate 后 Action
    // 拉新角色更新信号，徽标与写按钮（F-M5 Memo）随之更新。
    let role_action = Action::new(|_: &()| async move { admin_current_role().await });
    // F-L12：角色刷新在飞起始时刻（毫秒）——fetch 无客户
    // 端超时挂死时 pending 永不落，60 秒轮询一律跳过，
    // 角色永久陈旧。超过 30 秒视为失效允许再 dispatch。
    let role_dispatch_ms = RwSignal::new(0.0f64);
    // F-L7：在飞角色请求的 abort 句柄——超时允许再 dispatch
    // 前先 abort 旧请求，迟到旧结果不再覆盖新角色。
    thread_local! {
        static ROLE_ABORT: std::cell::RefCell<
            Option<leptos::reactive::actions::ActionAbortHandle>,
        > = const { std::cell::RefCell::new(None) };
    }
    let dispatch_role = move || {
        #[cfg(target_arch = "wasm32")]
        {
            role_dispatch_ms.set(js_sys::Date::now());
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = role_dispatch_ms;
        }
        ROLE_ABORT.with(|slot| {
            if let Some(handle) = slot.borrow_mut().take() {
                handle.abort();
            }
        });
        let handle = role_action.dispatch(());
        ROLE_ABORT.with(|slot| *slot.borrow_mut() = Some(handle));
    };
    Effect::new(move |_| {
        if let Some(Ok(fresh)) = role_action.value().get() {
            if role.get_untracked() != fresh {
                role.set(fresh);
            }
        }
    });
    // 挂载即刷一次（Effect 只在浏览器端跑，SSR 不发请求）。
    // 在飞守卫：后端慢时不叠加请求，旧结果迟到不覆盖新角色。
    Effect::new(move |_| {
        if !role_action.pending().get_untracked() {
            dispatch_role();
        }
    });
    poll_every(
        60,
        move || {
            let stale = {
                #[cfg(target_arch = "wasm32")]
                {
                    js_sys::Date::now() - role_dispatch_ms.get_untracked() > 30_000.0
                }
                #[cfg(not(target_arch = "wasm32"))]
                {
                    false
                }
            };
            if !role_action.pending().get_untracked() || stale {
                dispatch_role();
            }
        },
        || false,
    );
    // m23：电视端在页面底部显示遥控用法提示。
    let is_tv = cookie_device() == "tv";
    view! {
        <Router>
            <TvRemoteHint is_tv=is_tv/>
            <Routes fallback=|| view! { <NotFoundPage/> }>
                <Route path=path!("/admin/login") view=LoginPage/>
                <Route path=path!("/admin") view=DashboardPage/>
                <Route path=path!("/admin/users") view=UsersPage/>
                <Route path=path!("/admin/channels") view=ChannelsPage/>
                <Route path=path!("/admin/sources") view=SourcesPage/>
                <Route path=path!("/admin/groups") view=GroupsPage/>
                <Route path=path!("/admin/epg") view=EpgPage/>
                <Route path=path!("/admin/sessions") view=SessionsPage/>
                <Route path=path!("/admin/plans") view=PlansPage/>
                <Route path=path!("/admin/admins") view=AdminsPage/>
                <Route path=path!("/admin/audit") view=AuditPage/>
                <Route path=path!("/admin/settings") view=SettingsPage/>
            </Routes>
        </Router>
    }
}

/// 定时轮询（N3-F8）：每 `secs` 秒调 `cb`，页面不可见时暂停，
/// `guard` 为真时跳过本轮（如源列表正在行内编辑，避免重建
/// DOM 清输入）。组件卸载时清定时器。SSR 不执行 Effect。
fn poll_every(
    secs: u64,
    cb: impl Fn() + Copy + 'static,
    guard: impl Fn() -> bool + Copy + 'static,
) {
    Effect::new(move |_| {
        #[cfg(target_arch = "wasm32")]
        {
            if let Ok(handle) = set_interval_with_handle(
                move || {
                    let hidden = web_sys::window()
                        .and_then(|w| w.document())
                        .is_some_and(|d| d.hidden());
                    if !hidden && !guard() {
                        cb();
                    }
                },
                std::time::Duration::from_secs(secs),
            ) {
                on_cleanup(move || handle.clear());
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (secs, cb, guard);
        }
    });
}

/// 是否正在行内编辑（展开的 details 或焦点在表单控件内）：
/// 轮询刷新前据此跳过，避免整表重建清掉输入（N3-F8）。
fn editing_in_progress() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        use wasm_bindgen::JsCast;
        let Some(document) = web_sys::window().and_then(|w| w.document()) else {
            return false;
        };
        // 只认含表单控件的展开 details（行内编辑）：只读查看类
        // details 展开不再长期冻结轮询数据。焦点同理只认表单
        // 控件——此前焦点停在表格任意按钮/链接也跳过轮询，
        // dashboard/sources/sessions 可长期不刷新且无提示。
        if document
            .query_selector("details[open] input, details[open] textarea, details[open] select")
            .ok()
            .flatten()
            .is_some()
        {
            return true;
        }
        if let Some(active) = document.active_element() {
            let tag = active.tag_name();
            if matches!(tag.as_str(), "INPUT" | "TEXTAREA" | "SELECT") {
                let _ = active.dyn_into::<web_sys::HtmlElement>();
                return true;
            }
            // F-M4：焦点停在表格内按钮/summary（Kick/同步/
            // 删除/展开）时同样暂停轮询——整表重建丢焦点，
            // 鼠标按下抬起间行移位可误点相邻行。长期不刷新
            // 由 RefreshBar「轮询已暂停」明示平衡。
            if matches!(tag.as_str(), "BUTTON" | "SUMMARY" | "A") {
                if let Ok(el) = active.dyn_into::<web_sys::Element>() {
                    if el.closest(".admin-table").ok().flatten().is_some() {
                        return true;
                    }
                }
            }
        }
        false
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        false
    }
}

/// 手动刷新守卫（F-M7）：正在编辑时先确认，刷新整表重建会
/// 清掉未保存输入；取消则不刷新。无编辑时直接放行。
fn confirm_refresh_if_editing() -> bool {
    if !editing_in_progress() {
        return true;
    }
    #[cfg(target_arch = "wasm32")]
    {
        let msg = t_or(
            "admin.confirm-refresh-editing",
            "You have unsaved edits. Refreshing will discard them. Continue?",
        );
        web_sys::window()
            .and_then(|w| w.confirm_with_message(&msg).ok())
            .unwrap_or(false)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        true
    }
}

/// 数据时间戳文案（N3-F8 刷新按钮旁显示）。
fn now_label() -> String {
    fmt_dt(chrono::Utc::now())
}

/// 刷新按钮 + 数据时间戳（N3-F8）。
#[component]
fn RefreshBar(updated: RwSignal<String>, on_refresh: Callback<()>) -> impl IntoView {
    // F-M4：轮询因编辑/焦点守卫暂停时明示，不再静默长期
    // 不刷新。每 2 秒复查守卫状态（轻量 DOM 查询）。
    let paused = RwSignal::new(false);
    Effect::new(move |_| {
        #[cfg(target_arch = "wasm32")]
        {
            paused.set(editing_in_progress());
            if let Ok(handle) = set_interval_with_handle(
                move || paused.set(editing_in_progress()),
                std::time::Duration::from_secs(2),
            ) {
                on_cleanup(move || handle.clear());
            }
        }
    });
    view! {
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:12px">
            <button class="btn btn-tinted" type="button" on:click=move |_| on_refresh.run(())>
                {t_or("common.refresh", "Refresh")}
            </button>
            {move || paused.get().then(|| view! {
                <span style="font-size:var(--text-footnote);color:var(--c-warning,#b45309)">
                    {t_or("common.polling-paused", "Auto-refresh paused while editing")}
                </span>
            })}
            {move || {
                let at = updated.get();
                if at.is_empty() {
                    view! { "" }.into_any()
                } else {
                    view! {
                        <span style="font-size:var(--text-footnote);color:var(--c-label-secondary)">
                            {t_args_or("common.updated-at", &[("time", at.clone())], format!("Updated {at}"))}
                        </span>
                    }.into_any()
                }
            }}
        </div>
    }
}

/// Resource 报错提示 + 重试按钮（N3-F20）。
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

/// 后台布局：左侧深色导航栏（可折叠）+ 顶部 Toolbar。
#[component]
fn AdminLayout(
    #[prop(into)] title: String,
    active: &'static str,
    children: Children,
) -> impl IntoView {
    let collapsed = RwSignal::new(false);
    let mobile_open = RwSignal::new(false);
    // F-L4：hydrate 前用户已用纯 CSS checkbox 打开抽屉时，
    // 首个 Effect 把 checkbox 状态同步进信号，而不是用
    // 信号初值 false 把抽屉关掉。
    let _drawer_synced = RwSignal::new(false);
    // v0.1.17：汉堡按钮引用（Esc 关闭抽屉后焦点回此按钮）。
    let nav_toggle = NodeRef::<leptos::html::Input>::new();
    // v0.1.17：抽屉行为——Esc 关闭、打开时锁定 body 滚动。
    // 监听挂在 window 上（焦点在 body 时外层 div 的 on:keydown 收不到
    // 冒泡）；Effect 只在浏览器端执行，SSR 渲染不受影响。
    // 每次 mobile_open 变化重注册监听，旧监听由 on_cleanup 移除。
    Effect::new(move |_| {
        let open = mobile_open.get();
        #[cfg(target_arch = "wasm32")]
        {
            // body 滚动锁定（CSS：`body.no-scroll { overflow: hidden; }`）。
            if let Some(body) = web_sys::window()
                .and_then(|w| w.document())
                .and_then(|d| d.body())
            {
                let _ = body.class_list().toggle_with_force("no-scroll", open);
            }
            // F-M7：checkbox 纯 CSS 开关与信号双向同步
            // （Esc/点导航关抽屉时一并取消勾选）。F-L4：
            // 首次同步反向读 checkbox（hydrate 前已打开）。
            if let Some(cb) = nav_toggle.get() {
                if !_drawer_synced.get_untracked() {
                    _drawer_synced.set(true);
                    if cb.checked() && !open {
                        mobile_open.set(true);
                        return;
                    }
                }
                cb.set_checked(open);
            }
            if open {
                if let Some(first) = web_sys::window()
                    .and_then(|w| w.document())
                    .and_then(|d| d.query_selector("#admin-sidebar a[href]").ok().flatten())
                {
                    use wasm_bindgen::JsCast;
                    if let Ok(el) = first.dyn_into::<web_sys::HtmlElement>() {
                        let _ = el.focus();
                    }
                }
            }
            let listener =
                window_event_listener(leptos::ev::keydown, move |ev: leptos::ev::KeyboardEvent| {
                    if ev.key() == "Escape" && mobile_open.get_untracked() {
                        mobile_open.set(false);
                        // 焦点回汉堡按钮（键盘用户不丢焦点位置）。
                        if let Some(btn) = nav_toggle.get() {
                            let _ = btn.focus();
                        }
                    }
                });
            on_cleanup(move || listener.remove());
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = open;
        }
    });
    // 手机开抽屉后拉宽过 768px 断点自动关闭：桌面端 overlay
    // 隐藏、主内容 inert 若残留将无从关闭（点导航除外）。
    Effect::new(move |_| {
        #[cfg(target_arch = "wasm32")]
        {
            let listener = window_event_listener(leptos::ev::resize, move |_| {
                if mobile_open.get_untracked()
                    && web_sys::window()
                        .and_then(|w| w.inner_width().ok())
                        .and_then(|v| v.as_f64())
                        .is_some_and(|w| w > 768.0)
                {
                    mobile_open.set(false);
                }
            });
            on_cleanup(move || listener.remove());
        }
    });
    let items = vec![
        NavItem::new(
            t_or("admin.dashboard", "Dashboard"),
            "/admin",
            "▦",
            active == "dashboard",
        ),
        NavItem::new(
            t_or("admin.users", "Users"),
            "/admin/users",
            "☺",
            active == "users",
        ),
        NavItem::new(
            t_or("admin.channels", "Channels"),
            "/admin/channels",
            "▤",
            active == "channels",
        ),
        NavItem::new(
            t_or("admin.sources", "Sources"),
            "/admin/sources",
            "⇩",
            active == "sources",
        ),
        NavItem::new(
            t_or("admin.groups", "Groups"),
            "/admin/groups",
            "▧",
            active == "groups",
        ),
        NavItem::new(t_or("admin.epg", "EPG"), "/admin/epg", "▦", active == "epg"),
        NavItem::new(
            t_or("admin.sessions", "Sessions"),
            "/admin/sessions",
            "◉",
            active == "sessions",
        ),
        NavItem::new(
            t_or("admin.plans", "Plans"),
            "/admin/plans",
            "◆",
            active == "plans",
        ),
        NavItem::new(
            t_or("admin.admins", "Admins"),
            "/admin/admins",
            "♛",
            active == "admins",
        ),
        NavItem::new(
            t_or("admin.audit", "Audit log"),
            "/admin/audit",
            "≣",
            active == "audit",
        ),
        NavItem::new(
            t_or("admin.settings", "Settings"),
            "/admin/settings",
            "⚙",
            active == "settings",
        ),
    ];
    let toggle = Callback::new(move |_| collapsed.update(|v| *v = !*v));
    // F42-L7：点导航关抽屉后焦点回汉堡开关，不随侧栏
    // 隐藏丢到 body。
    let close_mobile = Callback::new(move |_| {
        mobile_open.set(false);
        #[cfg(target_arch = "wasm32")]
        if let Some(btn) = nav_toggle.get() {
            let _ = btn.focus();
        }
    });
    // 角色徽标响应式读信号，周期刷新后即时更新（N3-F9）。
    let role_ctx = use_context::<AdminRoleCtx>();
    // 旧 F4：抽屉打开时 Tab 焦点陷阱在侧栏内循环，主内容
    // inert 不可达（见下方 app-main 的 inert 属性）。
    let on_shell_keydown = move |ev: leptos::ev::KeyboardEvent| {
        #[cfg(target_arch = "wasm32")]
        {
            use wasm_bindgen::JsCast;
            if ev.key() != "Tab" || !mobile_open.get_untracked() {
                return;
            }
            let Some(document) = web_sys::window().and_then(|w| w.document()) else {
                return;
            };
            let Ok(focusables) = document.query_selector_all(
                "#admin-sidebar a[href], #admin-sidebar button:not([disabled])",
            ) else {
                return;
            };
            if focusables.length() == 0 {
                return;
            }
            let first = focusables.item(0);
            let last = focusables.item(focusables.length() - 1);
            let active = document.active_element();
            let active_node = active
                .as_ref()
                .and_then(|el| el.clone().dyn_into::<web_sys::Node>().ok());
            let at_first = active_node.is_some() && active_node == first;
            let at_last = active_node.is_some() && active_node == last;
            let outside = match (
                &active,
                document.query_selector("#admin-sidebar").ok().flatten(),
            ) {
                (Some(el), Some(sidebar)) => !sidebar.contains(Some(el)),
                _ => true,
            };
            let target = if ev.shift_key() && (at_first || outside) {
                last
            } else if !ev.shift_key() && (at_last || outside) {
                first
            } else {
                None
            };
            if let Some(node) = target {
                if let Ok(el) = node.dyn_into::<web_sys::HtmlElement>() {
                    ev.prevent_default();
                    let _ = el.focus();
                }
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        let _ = ev;
    };
    view! {
        <div class="app-shell" on:keydown=on_shell_keydown>
            // F-M7：纯 CSS 导航开关——wasm 失败/JS 禁用时
            // 汉堡 label 勾选本框即展开抽屉（design.css
            // :has 规则）；hydrate 后 change 同步信号。
            <input class="mobile-nav-checkbox" type="checkbox" id="admin-nav-toggle" node_ref=nav_toggle aria-label=move || if mobile_open.get() { t_or("common.close-navigation", "Close navigation menu") } else { t_or("common.open-navigation", "Open navigation menu") } aria-controls="admin-sidebar" on:change=move |ev| {
                #[cfg(target_arch = "wasm32")]
                {
                    use wasm_bindgen::JsCast;
                    if let Some(cb) = ev.target().and_then(|t| t.dyn_into::<web_sys::HtmlInputElement>().ok()) {
                        mobile_open.set(cb.checked());
                    }
                }
                #[cfg(not(target_arch = "wasm32"))]
                let _ = ev;
            }/>
            // F42-L7：overlay label 是无 JS 的 CSS 兜底，
            // aria-hidden 避免与 hydrate 后的 overlay button
            // 双份同存被读屏重复播报。
            <label class="sidebar-overlay-label" for="admin-nav-toggle" aria-hidden="true"></label>
            // 无 JS 兜底：侧栏默认展开为静态块，导航可达。
            <noscript><style>"@media (max-width: 768px) { .app-shell { flex-direction: column; } .sidebar { display: flex; position: static; width: auto; height: auto; } .mobile-nav-toggle { display: none; } }"</style></noscript>
            {move || mobile_open.get().then(|| view! {
                // F37-L8：点 overlay 关闭同样回焦点到汉堡开关
                // （此前按钮卸载焦点丢到 body，只有 Esc 回）。
                <button class="sidebar-overlay" type="button" aria-label=t_or("common.close-navigation", "Close navigation menu") on:click=move |_| {
                    mobile_open.set(false);
                    #[cfg(target_arch = "wasm32")]
                    if let Some(btn) = nav_toggle.get() {
                        let _ = btn.focus();
                    }
                }></button>
            })}
            <Sidebar title=t_or("common.app-name", "IPTV Platform") items=items collapsed=collapsed mobile_open=mobile_open on_toggle=toggle on_navigate=close_mobile toggle_label=t_or("common.toggle-sidebar", "Toggle sidebar")/>
            <div class="app-main" inert=move || mobile_open.get()>
                <Toolbar title=title>
                    <label class="btn btn-plain mobile-nav-toggle" for="admin-nav-toggle" aria-label=t_or("common.open-navigation", "Open navigation menu")>"☰"</label>
                    {move || {
                        let role_text = role_ctx
                            .and_then(|c| c.0.get())
                            .map(|r| role_label(&format!("{:?}", r)))
                            .unwrap_or_default();
                        (!role_text.is_empty())
                            .then(|| view! { <Badge text=role_text tone=BadgeTone::Muted/> })
                    }}
                    <LanguageSwitcher action="/admin/locale" live_redirect=true redirect_to={
                        let loc = use_location();
                        strip_flash_params(&format!("{}{}", loc.pathname.get_untracked(), loc.search.get_untracked()))
                    }/>
                    <form method="post" action="/admin/logout" style="display:inline">
                        // F37-L6：无状态会话登出不吊销服务端
                        // cookie，title 明示不假装全下线。
                        <button class="btn btn-plain" type="submit" title=t_or("admin.logout-stateless-note", "Sign-out only clears this browser; the session cookie stays valid until it expires")>{t_or("common.logout", "Sign out")}</button>
                    </form>
                </Toolbar>
                <div class="page">{children()}</div>
            </div>
        </div>
    }
}

#[component]
fn LoginPrompt() -> impl IntoView {
    // v0.1.9：未登录的 SSR 直接跳登录页，不再渲染带侧边栏的空页；
    // 组件本身继续渲染，作为客户端水合/跳转后的兜底。
    #[cfg(feature = "ssr")]
    leptos_axum::redirect("/admin/login");
    view! {
        <EmptyState title=t_or("errors.e40102", "Admin sign-in failed") icon="⚿">
            <a class="btn btn-filled" href="/admin/login">{t_or("common.login", "Sign in")}</a>
        </EmptyState>
    }
}

#[component]
fn NotFoundPage() -> impl IntoView {
    view! {
        <div class="page">
            <EmptyState title=t_or("errors.e40401", "Not found") icon="?">
                <a class="btn btn-filled" href="/admin">{t_or("admin.dashboard", "Dashboard")}</a>
            </EmptyState>
        </div>
    }
}

#[component]
fn LoadingSkeleton() -> impl IntoView {
    view! { <p role="status">{t_or("common.loading", "Loading…")}</p> }
}

/// 操作结果提示（F-L3）：只读服务端写的短时效 flash
/// Cookie，URL `?error=`/`?saved=` 一律忽略（链接塞任意
/// 文案/假成功）。值创建时捕获（SSR/hydrate 一致），
/// hydrate 后清 Cookie；无 JS 时 90 秒过期消失。
#[component]
fn OpNotice() -> impl IntoView {
    // F-L1：只在 Cookie 绑定的目标路径展示（同门户）。
    let pathname = use_location().pathname.get_untracked();
    let flash = parts_cookie("iptv_flash_admin")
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
                    let _ = html.set_cookie("iptv_flash_admin=; Path=/; Max-Age=0");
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

/// 响应式读 query 参数（N2-F1）：Pager 链接被 Leptos Router 拦截
/// 走客户端导航，同路径仅 query 变化时不重挂组件——Resource 源
/// 必须读 query 信号（照门户 Pager 写法），一次性快照会让
/// hydrate 后点「下一页」URL 变、内容不变。闭包捕获 Memo
/// （Copy），可在 Resource 源与视图里复用。
fn page_of(query: Memo<leptos_router::params::ParamsMap>) -> impl Fn() -> u32 + Copy {
    move || {
        query
            .get()
            .get("page")
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(1)
            .max(1)
    }
}

fn param_of(
    query: Memo<leptos_router::params::ParamsMap>,
    name: &'static str,
) -> impl Fn() -> Option<String> + Copy {
    move || query.get().get(name)
}

/// 分页链接（上一页 / 下一页）。`extra_query` 是追加到 `?page=N` 后的
/// 查询串（已含前导 `&`、值已编码，如 `&group=体育&q=央视`；缺省为空，
/// 既有调用点不受影响）——频道页翻页时保留分组筛选与关键词。
#[component]
fn Pager(
    page: u32,
    total: u64,
    page_size: u32,
    base: String,
    #[prop(optional, into)] extra_query: Option<String>,
) -> impl IntoView {
    let total_pages = total.div_ceil(page_size as u64).max(1) as u32;
    let extra = extra_query.unwrap_or_default();
    view! {
        <div class="pagination" style="flex-wrap:wrap">
            {if page > 1 {
                view! { <a class="btn btn-tinted" href=format!("{base}?page=1{}", extra.clone())>{t_or("common.first-page", "« First")}</a> }.into_any()
            } else {
                view! { "" }.into_any()
            }}
            {if page > 1 {
                view! { <a class="btn btn-tinted" href=format!("{base}?page={}{}", page - 1, extra.clone())>{t_or("common.prev", "‹ Prev")}</a> }.into_any()
            } else {
                view! { "" }.into_any()
            }}
            <span>{t_args_or("common.pager", &[("page", page.to_string()), ("pages", total_pages.to_string()), ("total", total.to_string())], format!("{page} / {total_pages} · total {total}"))}</span>
            {if page < total_pages {
                view! { <a class="btn btn-tinted" href=format!("{base}?page={}{}", page + 1, extra.clone())>{t_or("common.next", "Next ›")}</a> }.into_any()
            } else {
                view! { "" }.into_any()
            }}
            {if page < total_pages {
                view! { <a class="btn btn-tinted" href=format!("{base}?page={}{}", total_pages, extra)>{t_or("common.last-page", "Last »")}</a> }.into_any()
            } else {
                view! { "" }.into_any()
            }}
        </div>
    }
}

// ---------------------------------------------------------------------------
// §5.1 后台页面
// ---------------------------------------------------------------------------

/// `/admin/login` 管理员登录（Argon2 + 强制 TOTP，服务端校验）。
#[component]
fn LoginPage() -> impl IntoView {
    view! {
        <div class="page">
            <div class="card glass" style="max-width:480px;margin:0 auto">
                <h1 style="font-size:var(--text-title1);margin-top:0">{t_or("admin.login-title", "Admin sign in")}</h1>
                <OpNotice/>
                <form method="post" action="/admin/login" data-guard-long="1">
                    <TextField label=t_or("admin.username", "Username") name="username" required=true autocomplete="username"/>
                    <TextField label=t_or("admin.password", "Password") name="password" input_type="password" required=true autocomplete="current-password"/>
                    <TextField label=t_or("admin.totp", "TOTP code (if enabled)") name="totp_code" input_type="text" autocomplete="one-time-code"/>
                    <button class="btn btn-filled" type="submit" style="width:100%">{t_or("common.login", "Sign in")}</button>
                </form>
            </div>
        </div>
    }
}

/// 后端告警串本地化重组。后端目前只给中文串「订阅源 {name}
/// 同步失败」（无结构化 code，属后端面）；这里兼容中英文几种
/// 形态，后端改文案时不至于整串直出。未知形态原样保留信息。
fn localize_alert(a: &str) -> String {
    let name = a
        .strip_prefix("订阅源 ")
        .and_then(|rest| rest.strip_suffix(" 同步失败"))
        .or_else(|| {
            a.strip_prefix("Source ")
                .and_then(|rest| rest.strip_suffix(" failed to sync"))
        })
        .or_else(|| {
            a.strip_prefix("Source ")
                .and_then(|rest| rest.strip_suffix(" sync failed"))
        })
        .or_else(|| a.strip_suffix(" 同步失败").map(|rest| rest.trim()))
        .filter(|name| !name.is_empty());
    match name {
        Some(name) => t_args_or(
            "admin.alert-source-sync-failed",
            &[("name", name.to_string())],
            format!("Source {name} failed to sync"),
        ),
        None => a.to_string(),
    }
}

/// `/admin` 仪表盘：在线用户、活跃会话、频道热度、同步状态、告警。
#[component]
fn DashboardPage() -> impl IntoView {
    let stats = Resource::new_blocking(|| (), |_| async move { admin_overview().await });
    // N3-F8：仪表盘 15 秒轮询（不可见暂停）+ 刷新按钮/时间戳。
    let updated = RwSignal::new(String::new());
    Effect::new(move |_| {
        // F-L16：失败不更新时间戳（此前报错也显示「刚更新」）。
        if matches!(stats.get(), Some(Ok(_))) {
            updated.set(now_label());
        }
    });
    poll_every(15, move || stats.refetch(), editing_in_progress);
    view! {
        <AdminLayout title=t_or("admin.dashboard", "Dashboard") active="dashboard">
            <OpNotice/>
            <RefreshBar updated=updated on_refresh=Callback::new(move |_| { if confirm_refresh_if_editing() { stats.refetch(); } })/>
            <Suspense fallback=LoadingSkeleton>
                {move || stats.get().map(|res| match res {
                    Ok(Some(s)) => {
                        let sync = match s.last_sync_at {
                            Some(t) => format!("{} · {}", fmt_dt(t), status_label(s.last_sync_status.as_deref().unwrap_or_default())),
                            None => t_or("admin.never-synced", "Never synced"),
                        };
                        view! {
                            <div class="stat-grid">
                                <div class="stat-card"><div class="stat-value">{s.online_users}</div><div class="stat-label">{t_or("admin.online-users", "online users")}</div></div>
                                <div class="stat-card"><div class="stat-value">{s.active_sessions}</div><div class="stat-label">{t_or("admin.active-sessions", "active sessions")}</div></div>
                                <div class="stat-card"><div class="stat-value">{format!("{}/{}", s.available_channels, s.total_channels)}</div><div class="stat-label">{t_or("admin.available-total-channels", "available / total channels")}</div></div>
                                <div class="stat-card"><div class="stat-value">{format!("{}/{}", s.active_users, s.total_users)}</div><div class="stat-label">{t_or("admin.active-total-users", "active / total users")}</div></div>
                            </div>
                            <div class="card">
                                <h3 style="margin-top:0">{t_or("admin.sync-title", "Sync")}</h3>
                                <p>{sync}</p>
                                {if s.alerts.is_empty() {
                                    view! { <p style="color:var(--c-label-secondary)">{t_or("common.no-alerts", "No alerts")}</p> }.into_any()
                                } else {
                                    view! {
                                        <ul class="list">
                                            {s.alerts.into_iter().map(|a| {
                                                let text = localize_alert(&a);
                                                view! { <li class="row"><span>{text}</span></li> }
                                            }).collect_view()}
                                        </ul>
                                    }.into_any()
                                }}
                            </div>
                        }.into_any()
                    }
                    Ok(None) => view! { <LoginPrompt/> }.into_any(),
                    Err(e) => view! { <ErrorNotice message=error_text(&e) on_retry=Callback::new(move |_| stats.refetch())/> }.into_any(),
                })}
            </Suspense>
        </AdminLayout>
    }
}

/// 到期时间输入（问题 3）：浏览器原生 `datetime-local` 选择器（可点日历，
/// 也可手动输入），替代原来的 RFC3339 纯文本框。
///
/// - 显示：编辑表单的初始值是 UTC 时间，服务端按展示时区
///   `DEFAULT_TIMEZONE`（Asia/Taipei，与列表 `fmt_dt` 一致）排版成
///   `YYYY-MM-DDTHH:MM`；hydrate 后 Effect 按浏览器本地时区重排一次
///   （`data-utc` 里的 RFC3339 → 本地），避免未改动保存时被时区差带偏。
/// - 提交：表单的 `on:submit` 挂 `expires_submit_handler`，把本地时间换算
///   成 UTC 的 RFC3339 再提交；无 JS 时原样提交裸值，服务端（main.rs 的
///   `parse_expires_at`）按展示时区解析为 UTC（见该处注释）。
/// - 空值 = 永不过期。
#[component]
fn ExpiresAtField(
    #[prop(optional, into)] initial_rfc3339: Option<String>,
    /// 输入框 id（F-L13：每行一个，label 才能正确关联）。
    #[prop(optional, into)]
    id: Option<String>,
) -> impl IntoView {
    let id = id.unwrap_or_else(|| "expires-at".to_string());
    let input_ref = NodeRef::<leptos::html::Input>::new();
    #[cfg(not(feature = "ssr"))]
    Effect::new(move |_| {
        if let Some(input) = input_ref.get() {
            if let Some(utc) = input.get_attribute("data-utc") {
                // F37-L12：用户在 hydrate 前已改的值不冲回
                // ——当前值与 SSR 初始值不一致即视为已改，
                // 只摘 data-utc 不重排。
                let ssr_value = input.get_attribute("data-ssr-value").unwrap_or_default();
                // F42-M3：两边先规范化再比——浏览器 value IDL
                // 会省略 :00 秒/.000 毫秒，与 SSR 带秒串永不
                // 相等曾误判「用户已改」跳过时区重排。
                if normalize_datetime_local_value(&input.value())
                    == normalize_datetime_local_value(&ssr_value)
                {
                    if let Some(local) = utc_to_local_datetime(&utc) {
                        input.set_value(&local);
                    }
                    // F44-L6：记未改动基准（本地墙钟）并保留
                    // data-utc——提交时未改动直接交原 UTC，
                    // DST 重复小时/不存在墙钟不再偏移。
                    input
                        .set_attribute("data-initial-local", &input.value())
                        .ok();
                }
            }
        }
    });
    let (value, data_utc) = match &initial_rfc3339 {
        Some(rfc) => (fmt_datetime_local(rfc), rfc.clone()),
        None => (String::new(), String::new()),
    };
    view! {
        <div class="field">
            <label for=id.clone()>{t_or("common.expires-at", "Expires at")}</label>
            <input
                id=id
                class="textfield expires-local"
                type="datetime-local"
                step="0.001"
                name="expires_at"
                value=value.clone()
                data-ssr-value=value
                data-utc=data_utc
                node_ref=input_ref
            />
        </div>
    }
}

/// F42-M3：datetime-local 值规范化（纯函数）：剥尾部零
/// 小数与 :00 秒，使 `…T12:00`、`…T12:00:00`、
/// `…T12:00:00.000` 判等；非零秒/毫秒原样保留。
#[allow(dead_code)] // 仅 wasm hydrate Effect 调用
fn normalize_datetime_local_value(v: &str) -> String {
    let mut out = v.trim().to_string();
    if let Some((head, frac)) = out.rsplit_once('.') {
        if !frac.is_empty() && frac.chars().all(|c| c == '0') {
            out = head.to_string();
        } else if frac.ends_with('0') {
            let trimmed = frac.trim_end_matches('0');
            out = format!("{head}.{trimmed}");
        }
    }
    // HH:MM:SS 形态（长度 19）且秒为 00 时剥到 HH:MM。
    if out.len() == 19 && out.ends_with(":00") {
        out.truncate(16);
    }
    out
}

/// UTC 的 RFC3339 → 展示时区（`DEFAULT_TIMEZONE`）的 `YYYY-MM-DDTHH:MM`
///（`datetime-local` 输入框的合法值格式）；解析失败时返回空串。
fn fmt_datetime_local(rfc3339: &str) -> String {
    let Ok(dt) = rfc3339.parse::<chrono::DateTime<chrono::Utc>>() else {
        return String::new();
    };
    let tz = iptv_i18n::I18n::parse_timezone(iptv_i18n::DEFAULT_TIMEZONE);
    // F-L9：保留秒——此前截断到分钟，未改动保存也会把
    // 到期提前至多 59 秒。F37-L12：亚秒同样保留（毫秒
    // 非零时输出 .fff，未改动保存不提前至多 999ms）。
    let local = dt.with_timezone(&tz);
    if local.timestamp_subsec_millis() > 0 {
        local.format("%Y-%m-%dT%H:%M:%S%.3f").to_string()
    } else {
        local.format("%Y-%m-%dT%H:%M:%S").to_string()
    }
}

/// UTC 的 RFC3339 → 浏览器本地时间的 `YYYY-MM-DDTHH:MM`（仅浏览器端）。
#[cfg(not(feature = "ssr"))]
fn utc_to_local_datetime(utc: &str) -> Option<String> {
    let d = js_sys::Date::new(&wasm_bindgen::JsValue::from_str(utc));
    if d.get_time().is_nan() {
        return None;
    }
    // F37-L12：毫秒非零时保留 .fff。
    let ms = d.get_milliseconds();
    if ms > 0 {
        Some(format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}",
            d.get_full_year() as i32,
            d.get_month() + 1,
            d.get_date(),
            d.get_hours(),
            d.get_minutes(),
            d.get_seconds(),
            ms,
        ))
    } else {
        Some(format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            d.get_full_year() as i32,
            d.get_month() + 1,
            d.get_date(),
            d.get_hours(),
            d.get_minutes(),
            d.get_seconds(),
        ))
    }
}

/// 浏览器本地时间的 `YYYY-MM-DDTHH:MM` → UTC 的 RFC3339（仅浏览器端；
/// `new Date("...")` 无时区后缀时按浏览器本地时间解析，`toISOString()`
/// 再转回 UTC）。
#[cfg(not(feature = "ssr"))]
fn local_to_utc_rfc3339(local: &str) -> Option<String> {
    let d = js_sys::Date::new(&wasm_bindgen::JsValue::from_str(local));
    if d.get_time().is_nan() {
        return None;
    }
    d.to_iso_string().as_string()
}

/// 到期时间表单提交换算（问题 3，挂在含 `ExpiresAtField` 的表单上）：
/// 先跑原生校验，再把 `datetime-local` 的本地时间换算成 UTC 的
/// RFC3339，放进新建的 hidden 字段提交，同时摘掉可见输入的
/// `name`（避免重复字段）；空值提交空串（= 永不过期）。换算失败
/// 时原样提交，服务端会报 422（走现有错误页）。
/// N2-F2：换算后用 `request_submit(submitter)` 重新走 submit
/// 事件链（`form.submit()` 不触发 submit 事件，防重复 guard 被
/// 完全绕过、双击可重复提交）；`data-expires-ready` 标记防
/// request_submit 触发的第二次 submit 无限递归——第二次直接
/// 放行，document 级 guard 在冒泡阶段打 data-submitting 并
/// 禁用按钮。request_submit 失败时回退 `form.submit()` 并手动
/// 打标记禁用按钮，不留双击窗口。
fn expires_submit_handler(ev: web_sys::SubmitEvent) {
    #[cfg(not(feature = "ssr"))]
    {
        use wasm_bindgen::JsCast;
        use web_sys::{HtmlFormElement, HtmlInputElement};
        let Some(form) = ev
            .target()
            .and_then(|t| t.dyn_into::<HtmlFormElement>().ok())
        else {
            return;
        };
        if form.get_attribute("data-expires-ready").is_some() {
            // request_submit 触发的第二次 submit：放行给 guard，
            // 并清标记——导航取消/恢复后用户改了到期时间再提交，
            // 必须重新换算，不能提交旧 hidden 值。
            let _ = form.remove_attribute("data-expires-ready");
            return;
        }
        ev.prevent_default();
        if !form.report_validity() {
            return;
        }
        if let Ok(Some(el)) = form.query_selector("input.expires-local") {
            if let Ok(input) = el.dyn_into::<HtmlInputElement>() {
                let value = input.value();
                // F44-L6：未改动（与 hydrate 基准规范化相等）
                // 直接提交原 data-utc，不做本地换算。
                let unchanged = input
                    .get_attribute("data-initial-local")
                    .is_some_and(|initial| {
                        normalize_datetime_local_value(&value)
                            == normalize_datetime_local_value(&initial)
                    });
                let utc = if unchanged {
                    Some(input.get_attribute("data-utc").unwrap_or_default())
                } else if value.trim().is_empty() {
                    Some(String::new())
                } else {
                    local_to_utc_rfc3339(&value)
                };
                if let Some(utc) = utc {
                    // 已有 hidden expires_at（上次提交换算留下的）
                    // 直接更新值，不重复追加同名字段。
                    let existing = form
                        .query_selector("input[type=\"hidden\"][name=\"expires_at\"]")
                        .ok()
                        .flatten()
                        .and_then(|el| el.dyn_into::<HtmlInputElement>().ok());
                    if let Some(hidden) = existing {
                        hidden.set_value(&utc);
                    } else if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                        if let Ok(hidden_el) = doc.create_element("input") {
                            if let Ok(hidden) = hidden_el.dyn_into::<HtmlInputElement>() {
                                hidden.set_type("hidden");
                                hidden.set_name("expires_at");
                                hidden.set_value(&utc);
                                if form.append_child(&hidden).is_ok() {
                                    input.remove_attribute("name").ok();
                                }
                            }
                        }
                    }
                }
            }
        }
        let _ = form.set_attribute("data-expires-ready", "1");
        let requested = match ev.submitter() {
            Some(submitter) => form.request_submit_with_submitter(Some(&submitter)),
            None => form.request_submit(),
        };
        if requested.is_err() {
            // 回退路径手动标记 + 禁用，与 guard 同款标记，
            // guard 的 pageshow/超时恢复同样适用。
            let _ = form.set_attribute("data-submitting", "1");
            if let Ok(buttons) = form.query_selector_all(
                "button[type=\"submit\"], input[type=\"submit\"], button:not([type])",
            ) {
                for i in 0..buttons.length() {
                    if let Some(el) = buttons.item(i) {
                        if let Ok(el) = el.dyn_into::<web_sys::Element>() {
                            if !el.has_attribute("disabled") {
                                let _ = el.set_attribute("disabled", "");
                                let _ = el.set_attribute("aria-disabled", "true");
                                let _ = el.set_attribute("data-guard-disabled", "1");
                            }
                        }
                    }
                }
            }
            let _ = form.submit();
        }
    }
    #[cfg(feature = "ssr")]
    let _ = ev;
}

/// 读现有 DOM select 的当前值（F-L7）：次要资源到达/
/// refetch 时局部闭包重建下拉，未保存选择会被按 current
/// 重置——重建前先读旧 DOM 值作为 current 保留。元素
/// 不存在（首渲/SSR）返回 None 用原 current；空串是
/// 合法选择（无分组/无套餐）原样返回。
fn dom_select_value(id: &str) -> Option<String> {
    #[cfg(target_arch = "wasm32")]
    {
        use wasm_bindgen::JsCast;
        web_sys::window()?
            .document()?
            .get_element_by_id(id)?
            .dyn_into::<web_sys::HtmlSelectElement>()
            .ok()
            .map(|el| el.value())
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = id;
        None
    }
}

/// 分组下拉（问题 5）：从已建分组里选。`current` 是频道现有 group_title；
/// 不在列表里时（订阅源带来的新分组名）额外保留该现值可选，不丢数据；
/// 列表为空时只显示“无分组”空选项（新建分组请去「分组」页）。
/// 空值提交空串：创建时表示无分组；编辑时由 BFF 按“清空”处理（见 main.rs）。
/// `field_name` 缺省 `group_title`（批量栏传 `target_group`）；`label`
/// 缺省 `common.group`，`hide_label` 时不渲染 label（导入卡片每行用）。
#[component]
fn GroupSelect(
    groups: Vec<ChannelGroup>,
    #[prop(into)] id: String,
    #[prop(into)] current: String,
    #[prop(optional, into)] field_name: Option<String>,
    #[prop(optional, into)] label: Option<String>,
    #[prop(optional)] hide_label: bool,
) -> impl IntoView {
    let current_opt = if current.is_empty() || groups.iter().any(|g| g.name == current) {
        None
    } else {
        Some(current.clone())
    };
    let field_name = field_name.unwrap_or_else(|| "group_title".to_string());
    let label = label.unwrap_or_else(|| t_or("common.group", "Group"));
    view! {
        <div class="field">
            {(!hide_label).then(|| view! { <label for=id.clone()>{label}</label> })}
            <select id=id name=field_name class="textfield">
                <option value="" selected=current.is_empty()>{t_or("admin.no-group", "No group")}</option>
                {groups.into_iter().map(|g| {
                    let selected = g.name == current;
                    view! { <option value=g.name.clone() selected=selected>{g.name.clone()}</option> }
                }).collect_view()}
                {current_opt.map(|c| view! { <option value=c.clone() selected=true>{c.clone()}</option> })}
            </select>
        </div>
    }
}

/// v0.1.10（问题 5）：行内编辑表单（名称/分组/播放链接/备用链接/状态）。
/// 只在展开详情后挂载（`ChannelsPage` 行内 `opened` 为真时才渲染本组件），
/// 挂载时才发 `admin_channel_endpoints` 请求取当前主/备地址——避免
/// 每页 100 行各发一次请求。状态下拉值 `active`/`disabled` 与
/// `ChannelStatus` 的 snake_case 序列化一致。
#[component]
fn ChannelEditForm(
    cid: i64,
    ch_name: String,
    ch_group: String,
    ch_status: ChannelStatus,
    groups: Resource<Result<Option<Vec<ChannelGroup>>, ServerFnError>>,
) -> impl IntoView {
    let eps = Resource::new_blocking(
        move || cid,
        |id| async move { admin_channel_endpoints(id).await },
    );
    view! {
        <Suspense fallback=LoadingSkeleton>
            {move || eps.get().map(|res| match res {
                Ok(Some(list)) => {
                    let play = list
                        .iter()
                        .find(|e| e.is_primary)
                        .or_else(|| list.first())
                        .map(|e| e.url.clone())
                        .unwrap_or_default();
                    let backup = list
                        .iter()
                        .find(|e| !e.is_primary)
                        .map(|e| e.url.clone())
                        .unwrap_or_default();
                    let is_active = ch_status == ChannelStatus::Active;
                    let endpoint_total = list.len();
                    view! {
                        <form method="post" action=format!("/admin/channels/{cid}/update")>
                            // F45-M2：初始值快照，服务端 diff 提交。
                            <input type="hidden" name="orig_name" value=ch_name.clone()/>
                            <input type="hidden" name="orig_group_title" value=ch_group.clone()/>
                            <input type="hidden" name="orig_play_url" value=play.clone()/>
                            <input type="hidden" name="orig_backup_url" value=backup.clone()/>
                            <input type="hidden" name="orig_status" value=if is_active { "active" } else { "disabled" }/>
                            <div class="form-grid">
                                <div class="field"><label for=format!("ch-name-{cid}")>{t_or("common.name", "Name")}</label><input autocapitalize="off" spellcheck="false" class="textfield" id=format!("ch-name-{cid}") name="name" value=ch_name.clone()/></div>
                                {let ch_group = ch_group.clone(); move || { let current = dom_select_value(&format!("group-select-{cid}")).unwrap_or_else(|| ch_group.clone()); view! { <GroupSelect groups=groups.get().and_then(|r| r.ok()).flatten().unwrap_or_default() id=format!("group-select-{cid}") current=current/> } }}
                                <div class="field"><label for=format!("ch-play-{cid}")>{t_or("common.play-url", "Play URL")}</label><input autocapitalize="off" spellcheck="false" class="textfield" id=format!("ch-play-{cid}") name="play_url" value=play.clone()/></div>
                                <div class="field"><label for=format!("ch-backup-{cid}")>{t_or("common.backup-url", "Backup URL")}</label><input autocapitalize="off" spellcheck="false" class="textfield" id=format!("ch-backup-{cid}") name="backup_url" value=backup.clone()/></div>
                                <div class="field"><label for=format!("ch-status-{cid}")>{t_or("common.status", "Status")}</label>
                                    <select id=format!("ch-status-{cid}") name="status" class="textfield">
                                        <option value="active" selected=is_active>{t_or("common.status-active", "Active")}</option>
                                        <option value="disabled" selected=!is_active>{t_or("common.status-disabled", "Disabled")}</option>
                                    </select>
                                </div>
                            </div>
                            <button class="btn" type="submit">{t_or("common.save", "Save")}</button>
                            // N3-F15：端点可见范围与清空语义明示，不再
                            // 让第 3 条起端点不可见、清空不改无说明。
                            <p style="font-size:var(--text-footnote);color:var(--c-label-secondary)">
                                {t_or("admin.endpoints-hint", "Only the primary and first backup endpoint are shown here. Clearing a field does not delete the endpoint; other endpoints are unchanged.")}
                            </p>
                            {(endpoint_total > 2).then(|| view! {
                                <p style="font-size:var(--text-footnote);color:var(--c-label-secondary)">
                                    {t_args_or("admin.endpoints-extra", &[("count", endpoint_total.to_string())], format!("This channel has {endpoint_total} endpoints; the rest are not shown here."))}
                                </p>
                            })}
                        </form>
                    }.into_any()
                }
                Ok(None) => view! { <LoginPrompt/> }.into_any(),
                Err(e) => view! { <ErrorNotice message=error_text(&e) on_retry=Callback::new(move |_| eps.refetch())/> }.into_any(),
            })}
        </Suspense>
    }
}

/// 套餐下拉（问题 6）：显示套餐名，提交 `plan_id`；“无套餐”选项对应空值。
/// 无套餐时只留“无套餐”，并提示去套餐页创建。
#[component]
fn PlanSelect(
    plans: Vec<Plan>,
    #[prop(into)] current: Option<i64>,
    #[prop(optional, into)] id: Option<String>,
) -> impl IntoView {
    let empty = plans.is_empty();
    let id = id.unwrap_or_else(|| "plan-select".to_string());
    // N-F7：当前套餐不在列表（列表为空/加载失败/套餐已删）时
    // 保留现值选项，保存编辑不再把 plan_id 静默清空。
    let orphan = current.filter(|cid| !plans.iter().any(|p| p.id == *cid));
    view! {
        <div class="field">
            <label for=id.clone()>{t_or("common.plan", "Plan")}</label>
            <select id=id name="plan_id" class="textfield">
                <option value="" selected=current.is_none()>{t_or("admin.no-plan", "No plan")}</option>
                {plans.into_iter().map(|p| {
                    let selected = Some(p.id) == current;
                    view! { <option value=p.id.to_string() selected=selected>{p.name}</option> }
                }).collect_view()}
                {orphan.map(|cid| view! { <option value=cid.to_string() selected=true>{format!("#{cid}")}</option> })}
            </select>
            {if empty {
                view! { <p style="font-size:var(--text-footnote);color:var(--c-label-secondary)">{t_or("admin.no-plans-hint", "No plans yet. Create one on the Plans page first.")}</p> }.into_any()
            } else {
                view! { "" }.into_any()
            }}
        </div>
    }
}

/// `/admin/users` 用户列表与详情、启停、套餐调整、语言（§5.1）。
#[component]
fn UsersPage() -> impl IntoView {
    let query = use_query_map();
    let page_no = page_of(query);
    let q = param_of(query, "q");
    let users = Resource::new_blocking(
        move || (page_no(), q()),
        |(p, q)| async move { admin_users(p, q).await },
    );
    // 问题 6：新建/编辑表单的套餐下拉共用同一套餐列表。
    let plans = Resource::new_blocking(|| (), |_| async move { admin_plans().await });
    let plans_ready = ready_signal(plans);
    let can_write = can_write_memo(AdminRole::can_write_users);
    // 批量分发积分确认（v0.1.18，F12）：读表单里的 amount，confirm
    // 文案写明影响全部用户；取消即 prevent_default，不提交。
    // 无 JS 时表单原样提交（服务端仍按全部用户执行，见 main.rs）。
    let on_distribute_submit = move |ev: web_sys::SubmitEvent| {
        #[cfg(not(feature = "ssr"))]
        {
            use wasm_bindgen::JsCast;
            use web_sys::HtmlFormElement;
            let amount = ev
                .target()
                .and_then(|t| t.dyn_into::<HtmlFormElement>().ok())
                .and_then(|form| form.query_selector("input[name=\"amount\"]").ok().flatten())
                .and_then(|el| el.dyn_into::<web_sys::HtmlInputElement>().ok())
                .map(|input| input.value())
                .unwrap_or_default();
            let msg = t_args_or(
                "admin.points-distribute-confirm",
                &[("amount", amount.clone())],
                format!(
                    "Add {amount} points to every user? This affects all users, not just the current page."
                ),
            );
            let confirmed = web_sys::window()
                .and_then(|w| w.confirm_with_message(&msg).ok())
                .unwrap_or(false);
            if !confirmed {
                ev.prevent_default();
            }
        }
        #[cfg(feature = "ssr")]
        let _ = ev;
    };
    // 重置 Token 确认（v0.1.18，F6）：与门户 /me 的重置同一文案；
    // 取消即 prevent_default，不提交。
    let on_token_reset_submit = move |ev: web_sys::SubmitEvent| {
        #[cfg(not(feature = "ssr"))]
        {
            let msg = t_or("portal.subscription-token-reset-confirm", "Resetting the subscription token immediately invalidates the old subscription URL and issued playback URLs. Continue?");
            let confirmed = web_sys::window()
                .and_then(|w| w.confirm_with_message(&msg).ok())
                .unwrap_or(false);
            if !confirmed {
                ev.prevent_default();
            }
        }
        #[cfg(feature = "ssr")]
        let _ = ev;
    };
    view! {
        <AdminLayout title=t_or("admin.users", "Users") active="users">
            <OpNotice/>
            <form method="get" action="/admin/users" style="display:flex;gap:8px;margin-bottom:12px">
                // F45-L5：闭包响应式重渲染，客户端导航改 q 后
                // 输入框跟随（此前一次性快照，再点搜索把旧词
                // 提交回去覆盖当前筛选）。
                {move || view! { <SearchField value=q().unwrap_or_default() placeholder=t_or("common.search", "Search")/> }}
                <button class="btn btn-tinted" type="submit">{t_or("common.search", "Search")}</button>
            </form>
            {move || can_write.get().then(|| view! {
                <div class="card">
                    <h3 style="margin-top:0">{t_or("admin.create-user", "Create user")}</h3>
                    <form method="post" action="/admin/users">
                        <div class="form-grid">
                            <TextField label=t_or("portal.username-label", "Username") name="username" required=true autocomplete="username"/>
                            <TextField label=t_or("portal.password-label", "Password") name="password" input_type="password" required=true autocomplete="new-password"/>
                            <TextField label=t_or("portal.display-name", "Display name") name="display_name"/>
                            <TextField label=t_or("common.email", "Email") name="email" input_type="email"/>
                            <TextField label=t_or("common.phone", "Phone") name="phone"/>
                            <Suspense fallback=LoadingSkeleton>
                                {move || plans.get().map(|res| match res {
                                    Ok(Some(list)) => view! { <PlanSelect plans=list current=None/> }.into_any(),
                                    Ok(None) => view! { "" }.into_any(),
                                    Err(e) => view! { <ErrorNotice message=error_text(&e) on_retry=Callback::new(move |_| plans.refetch())/> }.into_any(),
                                })}
                            </Suspense>
                            <div class="field">
                                <label for="new-user-locale-select">{t_or("common.language", "Language")}</label>
                                <select id="new-user-locale-select" name="locale" class="textfield">
                                    {iptv_i18n::I18n::supported_locales().into_iter().map(|l| {
                                        // N3-F10：新建用户语言默认跟随管理员当前
                                        // 界面语言，不再恒系统默认。
                                        let sel = l == negotiated_locale();
                                        view! { <option value=l selected=sel>{iptv_i18n::locale_display_name(l)}</option> }
                                    }).collect_view()}
                                </select>
                            </div>
                            <TextField label=t_or("common.remark", "Remark") name="remark"/>
                            // v0.1.11：新建用户时明确设置的初始积分（留空即 0；
                            // 自助注册按 `default_registration_points` 设置发分）。
                            <TextField label=t_or("admin.points-balance", "Points balance") name="points_balance" input_type="number" min="0" step="1"/>
                        </div>
                        <button class="btn btn-filled" type="submit">{t_or("common.save", "Save")}</button>
                    </form>
                </div>
                // v0.1.11：批量分发积分——给全部用户各加指定点数（不是只当前页）。
                <div class="card">
                    <h3 style="margin-top:0">{t_or("admin.points-distribute", "Distribute points to all users")}</h3>
                    <p style="font-size:var(--text-footnote);color:var(--c-label-secondary)">{t_or("admin.points-distribute-hint", "Add the given points to every user (not just the current page).")}</p>
                    <form method="post" action="/admin/users/points/distribute" on:submit=on_distribute_submit>
                        <div class="form-grid">
                            <TextField label=t_or("admin.points-amount", "Points to distribute") name="amount" input_type="number" required=true min="1" step="1"/>
                        </div>
                        <button class="btn btn-filled" type="submit">{t_or("common.save", "Save")}</button>
                    </form>
                </div>
            })}
            <Suspense fallback=LoadingSkeleton>
                {move || {
                    // N3-F4/F-M9：等套餐列表首次就绪再渲染用户表；
                    // gate 读就绪信号而非资源本身，套餐 refetch
                    // 不再整表重建清勾选/编辑输入。
                    if !plans_ready.get() {
                        return view! { <LoadingSkeleton/> }.into_any();
                    }
                    users.get().map(|res| match res {
                    Ok(Some(paged)) => {
                        let total = paged.total;
                        let cur_page = paged.page;
                        let page_size = paged.page_size;
                        if paged.items.is_empty() && total == 0 {
                            view! { <EmptyState title=t_or("admin.no-users", "No users") icon="☺">{view! { <></> }}</EmptyState> }.into_any()
                        } else if paged.items.is_empty() {
                            // F45-L5：页码超总页数——空态+回第一页
                            // （保留搜索词），不再空表+「999 / N」。
                            let first = format!("/admin/users?page=1{}", q().filter(|v| !v.is_empty()).map(|v| format!("&q={}", pct_encode(&v))).unwrap_or_default());
                            view! { <EmptyState title=t_or("common.page-out-of-range", "This page is out of range") icon="☺"><p><a class="btn btn-tinted" href=first>{t_or("common.first-page", "« First")}</a></p></EmptyState> }.into_any()
                        } else {
                            view! {
                                <div class="table-wrap">
                                    <table class="admin-table sticky-actions">
                                        <thead><tr><th>{t_or("common.id", "ID")}</th><th>{t_or("portal.username-label", "Username")}</th><th>{t_or("common.name", "Name")}</th><th>{t_or("common.email", "Email")}</th><th>{t_or("admin.account-status", "Account")}</th><th>{t_or("portal.subscription-token-label", "Subscription token")}</th><th>{t_or("admin.points-balance", "Points balance")}</th><th>{t_or("common.status", "Status")}</th><th>{t_or("common.locale", "Locale")}</th><th>{t_or("common.expires", "Expires")}</th><th>{t_or("common.actions", "Actions")}</th></tr></thead>
                                        <tbody>
                                            {paged.items.into_iter().map(|u| {
                                                let uid = u.id;
                                                let username = u.username.clone().unwrap_or_default();
                                                let email = u.email.clone().unwrap_or_default();
                                                let phone = u.phone.clone().unwrap_or_default();
                                                let account_status = if u.account_setup_required {
                                                    t_or("admin.account-setup-required", "Setup required")
                                                } else if u.has_password {
                                                    t_or("admin.password-set", "Password set")
                                                } else {
                                                    t_or("admin.password-not-set", "No password")
                                                };
                                                let subscription_token_masked = u.subscription_token_masked.clone();
                                                let display_name = u.display_name.clone();
                                                let remark = u.remark.clone().unwrap_or_default();
                                                let plan_id = u.plan_id;
                                                let expires_at = u.expires_at.map(|d| d.to_rfc3339());
                                                let status = u.status.clone();
                                                // F42-M1：积分余额只展示；编辑表单改增量
                                                // 输入（points_delta），不再发已删的绝对值字段。
                                                let points_balance = u.points_balance;
                                                // N-F2：删用户/重置密码确认，文案带用户名。
                                                let user_label = if username.is_empty() { display_name.clone() } else { username.clone() };
                                                let delete_user_msg = t_args_or("admin.confirm-delete-user", &[("name", user_label.clone())], format!("Delete user {user_label}? This cannot be undone."));
                                                let reset_pw_msg = t_args_or("admin.confirm-reset-user-password", &[("name", user_label.clone())], format!("Reset the password for user {user_label}? Their current password will stop working."));
                                                view! {
                                                    <tr>
                                                        <td>{u.id}</td>
                                                        <td>{username.clone()}</td>
                                                        <td>{u.display_name}</td>
                                                        <td>{email.clone()}</td>
                                                        <td>{account_status}</td>
                                                        <td class="mono">{subscription_token_masked}</td>
                                                        <td>{points_balance}</td>
                                                        <td>{status_label(&format!("{:?}", u.status))}</td>
                                                        <td>{iptv_i18n::locale_display_name(&u.locale)}</td>
                                                        <td>{u.expires_at.map(fmt_dt).unwrap_or_default()}</td>
                                                        <td>
                                                            {move || can_write.get().then(|| view! {
                                                                <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-start">
                                                                    <details>
                                                                        <summary>{t_or("admin.edit-user", "Edit user")}</summary>
                                                                        <form method="post" action=format!("/admin/users/{uid}/update") data-guard-long="1" on:submit=expires_submit_handler>
                                                                            // F44-M3：初始值快照，服务端 diff 提交。
                                                                            <input type="hidden" name="orig_username" value=username.clone()/>
                                                                            <input type="hidden" name="orig_display_name" value=display_name.clone()/>
                                                                            <input type="hidden" name="orig_email" value=email.clone()/>
                                                                            <input type="hidden" name="orig_phone" value=phone.clone()/>
                                                                            <input type="hidden" name="orig_remark" value=remark.clone()/>
                                                                            <input type="hidden" name="orig_plan_id" value=plan_id.map(|v| v.to_string()).unwrap_or_default()/>
                                                                            <input type="hidden" name="orig_status" value=match &status { UserStatus::Active => "active", UserStatus::Suspended => "suspended", UserStatus::Expired => "expired" }/>
                                                                            <input type="hidden" name="orig_expires_at" value=expires_at.clone().unwrap_or_default()/>
                                                                            <div class="form-grid">
                                                                                <div class="field"><label for=format!("user-username-{uid}")>{t_or("portal.username-label", "Username")}</label><input autocapitalize="off" spellcheck="false" class="textfield" id=format!("user-username-{uid}") name="username" value=username.clone() required=!username.is_empty()/></div>
                                                                                <div class="field"><label for=format!("user-display-{uid}")>{t_or("portal.display-name", "Display name")}</label><input autocapitalize="off" spellcheck="false" class="textfield" id=format!("user-display-{uid}") name="display_name" value=display_name.clone()/></div>
                                                                                <div class="field"><label for=format!("user-email-{uid}")>{t_or("common.email", "Email")}</label><input autocapitalize="off" spellcheck="false" class="textfield" id=format!("user-email-{uid}") type="email" name="email" value=email.clone()/></div>
                                                                                <div class="field"><label for=format!("user-phone-{uid}")>{t_or("common.phone", "Phone")}</label><input autocapitalize="off" spellcheck="false" class="textfield" id=format!("user-phone-{uid}") name="phone" value=phone.clone()/></div>
                                                                                <div class="field"><label for=format!("user-remark-{uid}")>{t_or("common.remark", "Remark")}</label><input autocapitalize="off" spellcheck="false" class="textfield" id=format!("user-remark-{uid}") name="remark" value=remark.clone()/></div>
                                                                                <div class="field"><label for=format!("user-points-{uid}")>{t_args_or("admin.points-delta", &[("balance", points_balance.to_string())], format!("Adjust points (balance {points_balance}; + adds, - deducts, blank = no change)"))}</label><input autocapitalize="off" spellcheck="false" class="textfield" id=format!("user-points-{uid}") type="number" step="1" name="points_delta" placeholder="0"/></div>
                                                                                {move || { let current = dom_select_value(&format!("plan-select-{uid}")).map(|v| v.parse::<i64>().ok()).unwrap_or(plan_id); view! { <PlanSelect plans=plans.get().and_then(|r| r.ok()).flatten().unwrap_or_default() current=current id=format!("plan-select-{uid}")/> } }}
                                                                                <div class="field"><label for=format!("user-status-{uid}")>{t_or("common.status", "Status")}</label><select id=format!("user-status-{uid}") name="status" class="textfield"><option value="active" selected=status == UserStatus::Active>{status_label("Active")}</option><option value="suspended" selected=status == UserStatus::Suspended>{status_label("Suspended")}</option><option value="expired" selected=status == UserStatus::Expired>{status_label("Expired")}</option></select></div>
                                                                                <ExpiresAtField initial_rfc3339=expires_at.clone().unwrap_or_default() id=format!("expires-at-{uid}")/>
                                                                            </div>
                                                                            <button class="btn" type="submit">{t_or("common.save", "Save")}</button>
                                                                        </form>
                                                                    </details>
                                                                    <details>
                                                                        <summary>{t_or("admin.reset-user-password", "Reset password")}</summary>
                                                                        <form method="post" action=format!("/admin/users/{uid}/password/reset") on:submit=confirm_submit(reset_pw_msg.clone())>
                                                                            <div class="field"><label for=format!("user-new-password-{uid}")>{t_or("portal.new-password", "New password")}</label><input autocapitalize="off" spellcheck="false" class="textfield" id=format!("user-new-password-{uid}") type="password" name="password" required=true autocomplete="new-password"/></div>
                                                                            <button class="btn" type="submit">{t_or("common.save", "Save")}</button>
                                                                        </form>
                                                                    </details>
                                                                    <form method="post" action=format!("/admin/users/{uid}/subscription-token/view") style="display:inline" on:submit=confirm_submit(t_args_or("admin.confirm-view-subscription-token", &[("name", user_label.clone())], format!("View the subscription token for user {user_label}? It will be shown on screen.")))>
                                                                        <button class="btn btn-tinted" type="submit">{t_or("admin.view-subscription-token", "View subscription token")}</button>
                                                                    </form>
                                                                    <form method="post" action=format!("/admin/users/{uid}/subscription-token/reset") style="display:inline" on:submit=on_token_reset_submit>
                                                                        <button class="btn btn-destructive" type="submit">{t_or("portal.subscription-token-reset", "Reset subscription token randomly")}</button>
                                                                    </form>
                                                                    <form method="post" action=format!("/admin/users/{uid}/delete") style="display:inline" on:submit=confirm_submit(delete_user_msg.clone())>
                                                                        <button class="btn btn-destructive" type="submit">{t_or("common.delete", "Delete")}</button>
                                                                    </form>
                                                                </div>
                                                            })}
                                                        </td>
                                                    </tr>
                                                }
                                            }).collect_view()}
                                        </tbody>
                                    </table>
                                </div>
                                <Pager page=cur_page total=total page_size=page_size base="/admin/users".to_string() extra_query=q().filter(|v| !v.is_empty()).map(|v| format!("&q={}", pct_encode(&v))).unwrap_or_default()/>
                            }.into_any()
                        }
                    }
                    Ok(None) => view! { <LoginPrompt/> }.into_any(),
                    Err(e) => view! { <ErrorNotice message=error_text(&e) on_retry=Callback::new(move |_| users.refetch())/> }.into_any(),
                    }).into_any()
                }}
            </Suspense>
        </AdminLayout>
    }
}

/// 同步全选框 checked/indeterminate（旧 F8）：按本表行复选框
/// 勾选比例设置，半选时 indeterminate。
#[cfg_attr(feature = "ssr", allow(dead_code))]
fn sync_select_all(table: &web_sys::Element) {
    #[cfg(not(feature = "ssr"))]
    {
        use wasm_bindgen::JsCast;
        let Ok(rows) = table.query_selector_all("input.batch-channel-check") else {
            return;
        };
        let total = rows.length();
        let mut checked_count = 0u32;
        for i in 0..total {
            if let Some(el) = rows.item(i) {
                if let Ok(input) = el.dyn_into::<web_sys::HtmlInputElement>() {
                    if input.checked() {
                        checked_count += 1;
                    }
                }
            }
        }
        if let Ok(Some(head)) = table.query_selector("input.select-all-check") {
            if let Ok(input) = head.dyn_into::<web_sys::HtmlInputElement>() {
                input.set_checked(total > 0 && checked_count == total);
                input.set_indeterminate(checked_count > 0 && checked_count < total);
            }
        }
    }
    #[cfg(feature = "ssr")]
    let _ = table;
}

/// `/admin/channels` 频道管理（问题 5 新版）：按分组筛选、行复选框 + 全选 +
/// 批量划组/批量删除（服务端按筛选执行）、行内编辑（名称/分组/播放链接/
/// 备用链接/状态，端点懒加载）、从订阅导入分组。
#[component]
fn ChannelsPage() -> impl IntoView {
    let query = use_query_map();
    let page_no = page_of(query);
    let q = param_of(query, "q");
    let group = param_of(query, "group");
    let channels = Resource::new_blocking(
        move || (page_no(), q(), group()),
        |(p, q, g)| async move { admin_channels(p, q, g).await },
    );
    // 问题 5：创建/编辑/批量/导入表单的分组下拉共用同一分组列表。
    let groups = Resource::new_blocking(|| (), |_| async move { admin_groups().await });
    let groups_ready = ready_signal(groups);
    // 导入卡片的源下拉。
    let sources = Resource::new_blocking(|| (), |_| async move { admin_sources().await });
    // 导入卡片选中的源（查询参数 `import_source`；`Memo` 是 Copy，
    // 该闭包可在 Resource 源与视图里复用）。
    let import_source = move || {
        query
            .get()
            .get("import_source")
            .and_then(|s| s.parse::<i64>().ok())
    };
    let import_groups = Resource::new_blocking(import_source, |id| async move {
        match id {
            Some(id) => admin_source_groups(id).await,
            None => Ok(None),
        }
    });
    let can_write = can_write_memo(AdminRole::can_write_channels);
    // 翻页保留筛选参数（值已编码；`Pager` 的 `extra_query` 追加在
    // `?page=N` 后）。响应式读 query（N2-F1）：客户端导航翻页/
    // 改筛选后 extra 与各隐藏字段都跟当前 URL 一致，不用快照。
    let extra_query = move || {
        let mut parts = Vec::new();
        if let Some(g) = group().filter(|g| !g.is_empty()) {
            parts.push(format!("&group={}", pct_encode(&g)));
        }
        if let Some(q) = q().filter(|q| !q.is_empty()) {
            parts.push(format!("&q={}", pct_encode(&q)));
        }
        parts.concat()
    };
    // `group`/`q` 是捕获 Memo 的 Copy 闭包，各视图闭包直接复用。
    let group_filter = group;
    let group_import = group;
    let q_import = q;
    let group_batch = group;
    let q_batch = q;
    // N3-F12：已选频道 id 跨页保留（信号持有，翻页不丢），
    // 批量表单以 hidden 字段带上不在本页的已选 id。
    let selected_ids = RwSignal::new(Vec::<i64>::new());
    // 全选框（hydrate 增强）：切换本页全部行复选框；无 hydrate 时不工作，
    // 但 scope=filtered 的“当前筛选的全部台”仍覆盖“指定某个分组”。
    let toggle_all = move |ev: web_sys::Event| {
        let checked = leptos::tachys::dom::event_target_checked(&ev);
        #[cfg(not(feature = "ssr"))]
        {
            use wasm_bindgen::JsCast;
            // 旧 F8：全选只作用于本表（此前全文档查），并同步
            // indeterminate 状态。
            let table = ev
                .target()
                .and_then(|t| t.dyn_into::<web_sys::Element>().ok())
                .and_then(|el| el.closest("table").ok().flatten());
            if let Some(table) = table {
                if let Ok(list) = table.query_selector_all("input.batch-channel-check") {
                    for i in 0..list.length() {
                        if let Some(el) = list.item(i) {
                            if let Ok(input) = el.dyn_into::<web_sys::HtmlInputElement>() {
                                input.set_checked(checked);
                                if let Ok(cid) = input.value().parse::<i64>() {
                                    selected_ids.update(|ids| {
                                        if checked {
                                            if !ids.contains(&cid) {
                                                ids.push(cid);
                                            }
                                        } else {
                                            ids.retain(|id| *id != cid);
                                        }
                                    });
                                }
                            }
                        }
                    }
                }
                sync_select_all(&table);
            }
        }
        let _ = checked;
    };
    view! {
        <AdminLayout title=t_or("admin.channels", "Channels") active="channels">
            <OpNotice/>
            <form method="get" action="/admin/channels" style="display:flex;gap:8px;margin-bottom:12px;flex-wrap:wrap">
                {move || view! { <SearchField value=q().unwrap_or_default() placeholder=t_or("common.search", "Search")/> }}
                <Suspense fallback=LoadingSkeleton>
                    {move || groups.get().map(|res| match res {
                        Ok(Some(list)) => {
                            let current_group = group_filter().unwrap_or_default();
                            // N3-F11：筛选分组已被删时仍保留为选中项，
                            // 不回落「全部」却继续按它过滤。
                            let orphan = if current_group.is_empty()
                                || list.iter().any(|g| g.name == current_group)
                            {
                                None
                            } else {
                                Some(current_group.clone())
                            };
                            view! {
                                <select name="group" class="textfield" style="width:auto" aria-label=t_or("common.group", "Group")>
                                    <option value="" selected=current_group.is_empty()>{t_or("admin.all-groups", "All groups")}</option>
                                    {list.into_iter().map(|g| {
                                        let selected = g.name == current_group;
                                        view! { <option value=g.name.clone() selected=selected>{g.name.clone()}</option> }
                                    }).collect_view()}
                                    {orphan.map(|g| view! { <option value=g.clone() selected=true>{g.clone()}</option> })}
                                </select>
                            }.into_any()
                        }
                        Ok(None) => view! { "" }.into_any(),
                        Err(e) => view! { <ErrorNotice message=error_text(&e) on_retry=Callback::new(move |_| groups.refetch())/> }.into_any(),
                    })}
                </Suspense>
                <button class="btn btn-tinted" type="submit">{t_or("common.search", "Search")}</button>
            </form>
            {move || can_write.get().then(|| view! {
                <div class="card">
                    <h3 style="margin-top:0">{t_or("admin.add-channel", "Add channel")}</h3>
                    <form method="post" action="/admin/channels">
                        <div class="form-grid">
                            <TextField label=t_or("common.tvg-id", "tvg-id") name="tvg_id"/>
                            <TextField label=t_or("common.name", "Name") name="name" required=true/>
                            <Suspense fallback=LoadingSkeleton>
                                {move || groups.get().map(|res| match res {
                                    Ok(Some(list)) => view! { <GroupSelect groups=list id="group-select".to_string() current="".to_string()/> }.into_any(),
                                    Ok(None) => view! { "" }.into_any(),
                                    Err(e) => view! { <ErrorNotice message=error_text(&e) on_retry=Callback::new(move |_| groups.refetch())/> }.into_any(),
                                })}
                            </Suspense>
                            <TextField label=t_or("common.logo-url", "Logo URL") name="logo_url"/>
                            <TextField label=t_or("common.play-url", "Play URL") name="play_url" required=true/>
                            <TextField label=t_or("common.backup-url", "Backup URL") name="backup_url"/>
                            <TextField label=t_or("common.protocol", "Protocol") name="protocol" value="hls"/>
                            <TextField label=t_or("common.sort-weight", "Sort weight") name="sort_weight" input_type="number" value="0"/>
                        </div>
                        <button class="btn btn-filled" type="submit">{t_or("common.save", "Save")}</button>
                    </form>
                </div>
            })}
            {move || can_write.get().then(|| view! {
                <div class="card">
                    <h3 style="margin-top:0">{t_or("admin.import-groups", "Import groups from subscription")}</h3>
                    <Suspense fallback=LoadingSkeleton>
                        {move || sources.get().map(|res| match res {
                            Ok(Some(list)) => {
                                let selected = import_source();
                                // 先把选中源的 id/是否同步过取成 owned 值（`src` 借
                                // `list` 会挡住下面 `list.into_iter()` 的 move）。
                                let src_synced = selected.and_then(|sid| {
                                    list.iter()
                                        .find(|s| s.id == sid)
                                        .map(|s| (s.id, s.last_sync_at.is_some()))
                                });
                                view! {
                                    <form method="get" action="/admin/channels" style="display:flex;gap:8px;margin-bottom:12px;flex-wrap:wrap">
                                        <select name="import_source" class="textfield" style="width:auto">
                                            <option value="" selected=selected.is_none()>{t_or("admin.select-source", "Select source")}</option>
                                            {list.into_iter().map(|s| {
                                                let sel = Some(s.id) == selected;
                                                view! { <option value=s.id.to_string() selected=sel>{s.name}</option> }
                                            }).collect_view()}
                                        </select>
                                        <input autocapitalize="off" spellcheck="false" type="hidden" name="group" value=group_import().unwrap_or_default()/>
                                        <input autocapitalize="off" spellcheck="false" type="hidden" name="q" value=q_import().unwrap_or_default()/>
                                        <button class="btn btn-tinted" type="submit">{t_or("admin.view-groups", "View groups")}</button>
                                    </form>
                                    {match src_synced {
                                        None if selected.is_none() => view! { <p style="font-size:var(--text-footnote);color:var(--c-label-secondary)">{t_or("admin.import-groups-hint", "Pick a source above to see the groups it contains.")}</p> }.into_any(),
                                        None => view! { <div class="notice notice-error" role="alert">{t_or("admin.source-not-found", "Source not found")}</div> }.into_any(),
                                        Some((_, false)) => view! { <p style="font-size:var(--text-footnote);color:var(--c-label-secondary)">{t_or("admin.source-not-synced", "This source has not been synced yet. Sync it on the Sources page first.")}</p> }.into_any(),
                                        Some((sid, true)) => {
                                            view! {
                                                <Suspense fallback=LoadingSkeleton>
                                                    {move || {
                                                        // N3-F4/F-M9：等分组首次就绪再渲染
                                                        // 导入表，refetch 不整表重建。
                                                        if !groups_ready.get() {
                                                            return view! { <LoadingSkeleton/> }.into_any();
                                                        }
                                                        import_groups.get().map(|res| match res {
                                                        Ok(Some(glist)) => {
                                                            if glist.is_empty() {
                                                                view! { <p style="font-size:var(--text-footnote);color:var(--c-label-secondary)">{t_or("admin.no-source-groups", "This source has no groups.")}</p> }.into_any()
                                                            } else {
                                                                view! {
                                                                    <form method="post" action="/admin/channels/import-groups" on:submit=confirm_submit(t_or("admin.confirm-import-groups", "Import the selected groups? Existing channels in target groups may be updated."))>
                                                                        <input autocapitalize="off" spellcheck="false" type="hidden" name="source_id" value=sid.to_string()/>
                                                                        <div class="table-wrap">
                                                                            <table class="admin-table">
                                                                                <thead><tr><th></th><th>{t_or("common.group", "Group")}</th><th>{t_or("admin.channel-count", "Channels")}</th><th>{t_or("admin.target-group", "Target group")}</th></tr></thead>
                                                                                <tbody>
                                                                                    {glist.into_iter().enumerate().map(|(i, g)| {
                                                                                        let gname = g.group_title.clone();
                                                                                        view! {
                                                                                            <tr>
                                                                                                <td><label class="check-cell"><input autocapitalize="off" spellcheck="false" type="checkbox" name="group_indexes" value=i.to_string() aria-label=t_args_or("admin.select-group", &[("name", gname.clone())], format!("Select group {}", gname))/></label></td>
                                                                                                <td>{g.group_title.clone()}<input autocapitalize="off" spellcheck="false" type="hidden" name="all_groups" value=gname/></td>
                                                                                                <td>{g.count}</td>
                                                                                                <td>{let fallback = g.group_title.clone(); move || { let current = dom_select_value(&format!("import-target-{i}")).unwrap_or_else(|| fallback.clone()); view! { <GroupSelect groups=groups.get().and_then(|r| r.ok()).flatten().unwrap_or_default() id=format!("import-target-{i}") current=current field_name="targets".to_string() hide_label=true/> } }}</td>
                                                                                            </tr>
                                                                                        }
                                                                                    }).collect_view()}
                                                                                </tbody>
                                                                            </table>
                                                                        </div>
                                                                        <button class="btn btn-filled" type="submit">{t_or("admin.import-groups", "Import groups from subscription")}</button>
                                                                    </form>
                                                                }.into_any()
                                                            }
                                                        }
                                                        Ok(None) => view! { <LoginPrompt/> }.into_any(),
                                                        Err(e) => view! { <ErrorNotice message=error_text(&e) on_retry=Callback::new(move |_| import_groups.refetch())/> }.into_any(),
                                                        }).into_any()
                                                    }}
                                                </Suspense>
                                            }.into_any()
                                        }
                                    }}
                                }.into_any()
                            }
                            Ok(None) => view! { <LoginPrompt/> }.into_any(),
                            Err(e) => view! { <ErrorNotice message=error_text(&e) on_retry=Callback::new(move |_| sources.refetch())/> }.into_any(),
                        })}
                    </Suspense>
                </div>
            })}
            <Suspense fallback=LoadingSkeleton>
                {move || {
                    // N3-F4/F-M9：等分组首次就绪再渲染频道表，
                    // refetch 不整表重建清勾选/编辑输入。
                    if !groups_ready.get() {
                        return view! { <LoadingSkeleton/> }.into_any();
                    }
                    channels.get().map(|res| match res {
                    Ok(Some(paged)) => {
                        let total = paged.total;
                        let cur_page = paged.page;
                        let page_size = paged.page_size;
                        let page_ids: Vec<i64> = paged.items.iter().map(|c| c.id).collect();
                        if paged.items.is_empty() && total == 0 {
                            view! { <EmptyState title=t_or("admin.no-channels", "No channels") icon="▤">{view! { <></> }}</EmptyState> }.into_any()
                        } else if paged.items.is_empty() {
                            let first = format!("/admin/channels?page=1{}", extra_query());
                            view! { <EmptyState title=t_or("common.page-out-of-range", "This page is out of range") icon="▤"><p><a class="btn btn-tinted" href=first>{t_or("common.first-page", "« First")}</a></p></EmptyState> }.into_any()
                        } else {
                            // N-F2：批量删除确认按 scope 显示将删台数——
                            // filtered 删当前筛选全部台（total），ids 只删
                            // 勾选台数；批量移动不确认。靠 submitter 的
                            // formaction 区分两个提交按钮。
                            let on_batch_submit = move |ev: web_sys::SubmitEvent| {
                                #[cfg(not(feature = "ssr"))]
                                {
                                    use wasm_bindgen::JsCast;
                                    let is_delete = ev
                                        .submitter()
                                        .and_then(|el| el.get_attribute("formaction"))
                                        .is_some_and(|a| a.contains("batch-delete"));
                                    // 旧 N-F2：批量移动也确认；ids 范围
                                    // 0 勾选直接拦下提示，不发空请求。
                                    {
                                        let doc0 = web_sys::window().and_then(|w| w.document());
                                        let scope_filtered0 = doc0
                                            .as_ref()
                                            .and_then(|d| d.query_selector("input[name=\"scope\"]:checked").ok().flatten())
                                            .and_then(|el| el.dyn_into::<web_sys::HtmlInputElement>().ok())
                                            .is_some_and(|input| input.value() == "filtered");
                                        if !scope_filtered0 && selected_ids.get_untracked().is_empty() {
                                            ev.prevent_default();
                                            if let Some(w) = web_sys::window() {
                                                let _ = w.alert_with_message(&t_or("admin.batch-none-selected", "Select at least one channel first"));
                                            }
                                            return;
                                        }
                                        if !is_delete {
                                            let count = if scope_filtered0 { total } else { selected_ids.get_untracked().len() as u64 };
                                            let msg = t_args_or("admin.confirm-batch-move", &[("count", count.to_string())], format!("Move {count} channels to the target group?"));
                                            let confirmed = web_sys::window()
                                                .and_then(|w| w.confirm_with_message(&msg).ok())
                                                .unwrap_or(false);
                                            if !confirmed {
                                                ev.prevent_default();
                                            }
                                            return;
                                        }
                                    }
                                    if is_delete {
                                        let doc = web_sys::window().and_then(|w| w.document());
                                        let scope_filtered = doc
                                            .as_ref()
                                            .and_then(|d| {
                                                d.query_selector("input[name=\"scope\"]:checked")
                                                    .ok()
                                                    .flatten()
                                            })
                                            .and_then(|el| {
                                                el.dyn_into::<web_sys::HtmlInputElement>().ok()
                                            })
                                            .is_some_and(|input| input.value() == "filtered");
                                        let msg = if scope_filtered {
                                            t_args_or(
                                                "admin.confirm-batch-delete-filtered",
                                                &[("count", total.to_string())],
                                                format!("Delete all {total} channels in the current filter? This cannot be undone."),
                                            )
                                        } else {
                                            // N3-F12：已选含跨页保留的 id，
                                            // 台数以信号为准不数 DOM。
                                            let count = selected_ids.get_untracked().len();
                                            t_args_or(
                                                "admin.confirm-batch-delete-selected",
                                                &[("count", count.to_string())],
                                                format!("Delete the {count} selected channels? This cannot be undone."),
                                            )
                                        };
                                        let confirmed = web_sys::window()
                                            .and_then(|w| w.confirm_with_message(&msg).ok())
                                            .unwrap_or(false);
                                        if !confirmed {
                                            ev.prevent_default();
                                        }
                                    }
                                }
                                #[cfg(feature = "ssr")]
                                let _ = ev;
                            };
                            view! {
                                {move || can_write.get().then(|| view! {
                                    <form id="batch-form" method="post" action="/admin/channels/batch-move" on:submit=on_batch_submit style="display:flex;gap:8px;align-items:flex-end;flex-wrap:wrap;margin-bottom:12px">
                                        <Suspense fallback=LoadingSkeleton>
                                            {move || groups.get().map(|res| match res {
                                                Ok(Some(list)) => view! { <GroupSelect groups=list id="batch-target-group".to_string() current="".to_string() field_name="target_group".to_string() label=t_or("admin.target-group", "Target group")/> }.into_any(),
                                                Ok(None) => view! { "" }.into_any(),
                                                Err(e) => view! { <ErrorNotice message=error_text(&e) on_retry=Callback::new(move |_| groups.refetch())/> }.into_any(),
                                            })}
                                        </Suspense>
                                        <div class="field">
                                            <span>{t_or("admin.batch-scope", "Scope")}</span>
                                            <div style="display:flex;gap:12px">
                                                <label style="display:flex;gap:6px;align-items:center"><input autocapitalize="off" spellcheck="false" type="radio" name="scope" value="ids" checked/> {t_or("admin.batch-scope-ids", "Selected channels only")}</label>
                                                <label style="display:flex;gap:6px;align-items:center"><input autocapitalize="off" spellcheck="false" type="radio" name="scope" value="filtered"/> {t_or("admin.batch-scope-filtered", "All channels in current filter")}</label>
                                            </div>
                                        </div>
                                        <input autocapitalize="off" spellcheck="false" type="hidden" name="group" value=group_batch().unwrap_or_default()/>
                                        <input autocapitalize="off" spellcheck="false" type="hidden" name="q" value=q_batch().unwrap_or_default()/>
                                        // N3-F12：已选计数 + 跨页已选 id 以 hidden
                                        // 字段随表单提交（本页勾选走复选框本身，
                                        // 不重复）。
                                        <span role="status">{move || t_args_or("admin.selected-count", &[("count", selected_ids.get().len().to_string())], format!("{} selected", selected_ids.get().len()))}</span>
                                        {let page_ids = page_ids.clone(); move || selected_ids.get().into_iter().filter(|id| !page_ids.contains(id)).map(|id| view! {
                                            <input autocapitalize="off" spellcheck="false" type="hidden" name="channel_ids" value=id.to_string()/>
                                        }).collect_view()}
                                        <button class="btn btn-filled" type="submit">{t_or("admin.batch-move", "Move to group")}</button>
                                        <button class="btn btn-destructive" type="submit" formaction="/admin/channels/batch-delete">{t_or("admin.batch-delete", "Delete selected")}</button>
                                    </form>
                                })}
                                <div class="table-wrap">
                                    <table class="admin-table sticky-actions">
                                        <thead><tr>{move || can_write.get().then(|| view! { <th><label class="check-cell"><input autocapitalize="off" spellcheck="false" type="checkbox" class="select-all-check" on:change=toggle_all aria-label=t_or("admin.select-all", "Select all")/></label></th> })}<th>{t_or("common.id", "ID")}</th><th>{t_or("common.tvg-id", "tvg-id")}</th><th>{t_or("common.name", "Name")}</th><th>{t_or("common.group", "Group")}</th><th>{t_or("common.status", "Status")}</th><th>{t_or("common.available", "Available")}</th><th>{t_or("common.actions", "Actions")}</th></tr></thead>
                                        <tbody>
                                            {paged.items.into_iter().map(|c| {
                                                let cid = c.id;
                                                let ch_name = c.name.clone();
                                                let ch_group = c.group_title.clone().unwrap_or_default();
                                                let ch_status = c.status.clone();
                                                let opened = RwSignal::new(false);
                                                let delete_channel_msg = t_args_or("admin.confirm-delete-channel", &[("name", ch_name.clone())], format!("Delete channel {}? This cannot be undone.", ch_name.clone()));
                                                // noscript 兜底表单的预克隆（opened 闭包会 move 原值）。
                                                let (ch_name_ns, ch_group_ns, ch_status_ns) =
                                                    (ch_name.clone(), ch_group.clone(), ch_status.clone());
                                                view! {
                                                    <tr>
                                                        {let ch_name = ch_name.clone(); move || can_write.get().then(|| view! {
                                                            <td><label class="check-cell"><input
                                                                type="checkbox"
                                                                form="batch-form"
                                                                name="channel_ids"
                                                                value=cid.to_string()
                                                                class="batch-channel-check"
                                                                checked=move || selected_ids.get().contains(&cid)
                                                                aria-label=t_args_or("admin.select-channel", &[("name", ch_name.clone())], format!("Select channel {}", ch_name))
                                                                on:change=move |ev| {
                                                                    let checked = leptos::tachys::dom::event_target_checked(&ev);
                                                                    selected_ids.update(|ids| {
                                                                        if checked {
                                                                            if !ids.contains(&cid) {
                                                                                ids.push(cid);
                                                                            }
                                                                        } else {
                                                                            ids.retain(|id| *id != cid);
                                                                        }
                                                                    });
                                                                    #[cfg(not(feature = "ssr"))]
                                                                    {
                                                                        use wasm_bindgen::JsCast;
                                                                        if let Some(table) = ev.target().and_then(|t| t.dyn_into::<web_sys::Element>().ok()).and_then(|el| el.closest("table").ok().flatten()) {
                                                                            sync_select_all(&table);
                                                                        }
                                                                    }
                                                                }
                                                            /></label></td>
                                                        })}
                                                        <td>{c.id}</td>
                                                        <td class="mono">{c.tvg_id.unwrap_or_default()}</td>
                                                        <td>{c.name}</td>
                                                        <td>{c.group_title.unwrap_or_default()}</td>
                                                        <td>{status_label(&format!("{:?}", c.status))}</td>
                                                        <td>{c.last_available.map(|b| {
                                                            // N3-F19：●/○ 带文字标签，不只靠图形。
                                                            let label = if b {
                                                                t_or("common.channel-available", "Available")
                                                            } else {
                                                                t_or("common.channel-unavailable", "Unavailable")
                                                            };
                                                            view! { <span role="img" aria-label=label.clone() title=label>{if b { "●" } else { "○" }}</span> }
                                                        })}</td>
                                                        <td>
                                                            {move || can_write.get().then(|| view! {
                                                                <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-start">
                                                                    <details>
                                                                        <summary on:click=move |_| opened.set(true)>{t_or("admin.edit-channel", "Edit channel")}</summary>
                                                                        {let (ch_name, ch_group, ch_status) = (ch_name.clone(), ch_group.clone(), ch_status.clone()); move || opened.get().then(|| view! {
                                                                            <ChannelEditForm cid=cid ch_name=ch_name.clone() ch_group=ch_group.clone() ch_status=ch_status.clone() groups=groups/>
                                                                        })}
                                                                        // N-F6：无 JS 时 opened 永不置位、
                                                                        // 编辑表单不渲染——noscript 兜底
                                                                        // 纯 HTML 表单（名称/分组/状态；
                                                                        // 播放链接留空=不改，见端点提示）。
                                                                        <noscript>
                                                                            <form method="post" action=format!("/admin/channels/{cid}/update")>
                                                                                <input type="hidden" name="orig_name" value=ch_name_ns.clone()/>
                                                                                <input type="hidden" name="orig_group_title" value=ch_group_ns.clone()/>
                                                                                <input type="hidden" name="orig_status" value=if ch_status_ns.clone() == ChannelStatus::Active { "active" } else { "disabled" }/>
                                                                                <div class="form-grid">
                                                                                    <div class="field"><label for=format!("ch-name-noscript-{cid}")>{t_or("common.name", "Name")}</label><input autocapitalize="off" spellcheck="false" class="textfield" id=format!("ch-name-noscript-{cid}") name="name" value=ch_name_ns.clone()/></div>
                                                                                    {let ch_group_ns = ch_group_ns.clone(); move || { let current = dom_select_value(&format!("group-select-noscript-{cid}")).unwrap_or_else(|| ch_group_ns.clone()); view! { <GroupSelect groups=groups.get().and_then(|r| r.ok()).flatten().unwrap_or_default() id=format!("group-select-noscript-{cid}") current=current/> } }}
                                                                                    <div class="field"><label for=format!("ch-status-noscript-{cid}")>{t_or("common.status", "Status")}</label><select id=format!("ch-status-noscript-{cid}") name="status" class="textfield"><option value="active" selected=ch_status_ns.clone() == ChannelStatus::Active>{t_or("common.status-active", "Active")}</option><option value="disabled" selected=ch_status_ns.clone() != ChannelStatus::Active>{t_or("common.status-disabled", "Disabled")}</option></select></div>
                                                                                </div>
                                                                                <button class="btn" type="submit">{t_or("common.save", "Save")}</button>
                                                                            </form>
                                                                        </noscript>
                                                                    </details>
                                                                    <form method="post" action=format!("/admin/channels/{cid}/delete") style="display:inline" on:submit=confirm_submit(delete_channel_msg.clone())>
                                                                        <button class="btn btn-destructive" type="submit">{t_or("common.delete", "Delete")}</button>
                                                                    </form>
                                                                </div>
                                                            })}
                                                        </td>
                                                    </tr>
                                                }
                                            }).collect_view()}
                                        </tbody>
                                    </table>
                                </div>
                                <Pager page=cur_page total=total page_size=page_size base="/admin/channels".to_string() extra_query=extra_query()/>
                            }.into_any()
                        }
                    }
                    Ok(None) => view! { <LoginPrompt/> }.into_any(),
                    Err(e) => view! { <ErrorNotice message=error_text(&e) on_retry=Callback::new(move |_| channels.refetch())/> }.into_any(),
                    }).into_any()
                }}
            </Suspense>
        </AdminLayout>
    }
}

/// `/admin/sources` 订阅源：上传 M3U、远程 URL、同步周期、立即同步、日志、差异（§5.1/§7）。
#[component]
fn SourcesPage() -> impl IntoView {
    let query = use_query_map();
    let source_id = move || {
        query
            .get()
            .get("source")
            .and_then(|s| s.parse::<i64>().ok())
    };
    let sources = Resource::new_blocking(|| (), |_| async move { admin_sources().await });
    let diff = Resource::new_blocking(source_id, |id| async move {
        match id {
            Some(id) => admin_source_diff(id).await,
            None => Ok(None),
        }
    });
    // N2-F4：源同步日志翻页（?source=<id>&page=N，此前写死 20 条）。
    let log_page = page_of(query);
    let logs = Resource::new_blocking(
        move || (source_id(), log_page()),
        |(id, page)| async move {
            match id {
                Some(id) => admin_source_logs(id, page).await,
                None => Ok(None),
            }
        },
    );
    let can_write = can_write_memo(AdminRole::can_write_sources);
    // N3-F8：源状态 15 秒轮询（不可见暂停、行内编辑时跳过，
    // 「立即同步」后 syncing 不再永远停住）+ 刷新按钮/时间戳。
    let updated = RwSignal::new(String::new());
    Effect::new(move |_| {
        if matches!(sources.get(), Some(Ok(_))) {
            updated.set(now_label());
        }
    });
    // F-L16：diff/logs 跟随轮询（此前只刷源表，同步后差异/
    // 日志停在旧数据须手动整页刷新）。
    poll_every(
        15,
        move || {
            sources.refetch();
            diff.refetch();
            logs.refetch();
        },
        editing_in_progress,
    );
    view! {
        <AdminLayout title=t_or("admin.sources", "Sources") active="sources">
            <OpNotice/>
            <RefreshBar updated=updated on_refresh=Callback::new(move |_| { if confirm_refresh_if_editing() { sources.refetch(); diff.refetch(); logs.refetch(); } })/>
            {move || can_write.get().then(|| view! {
                <div class="card">
                    <h3 style="margin-top:0">{t_or("admin.add-source", "Add subscription source")}</h3>
                    <form method="post" action="/admin/sources">
                        <div class="form-grid">
                            <TextField label=t_or("common.name", "Name") name="name" required=true/>
                            <TextField label=t_or("common.url", "URL") name="url" required=true/>
                            <TextField label=t_or("common.sync-interval", "Sync interval (sec, min 300)") name="sync_interval_sec" input_type="number" value="3600"/>
                            <TextField label=t_or("common.epg-url", "EPG URL") name="epg_url"/>
                        </div>
                        <button class="btn btn-filled" type="submit">{t_or("common.save", "Save")}</button>
                    </form>
                    <h3>{t_or("admin.upload-m3u-title", "Upload local M3U (.m3u / .m3u8 / .txt, no size limit)")}</h3>
                    <form method="post" action="/admin/sources/upload" enctype="multipart/form-data">
                        <div class="field">
                            <label for="m3u-name">{t_or("common.source-name", "Source name")}</label>
                            <input autocapitalize="off" spellcheck="false" class="textfield" id="m3u-name" name="name" required/>
                        </div>
                        <div class="field">
                            <label for="m3u-file">{t_or("common.m3u-file", "M3U file")}</label>
                            <input autocapitalize="off" spellcheck="false" class="textfield" id="m3u-file" type="file" name="file" accept=".m3u,.m3u8,.txt" required/>
                        </div>
                        <button class="btn btn-filled" type="submit">{t_or("admin.upload-parse", "Upload & parse")}</button>
                    </form>
                    <h3>{t_or("admin.paste-m3u-title", "Paste M3U text")}</h3>
                    <form method="post" action="/admin/sources/paste">
                        <div class="field">
                            <label for="m3u-paste-name">{t_or("common.source-name", "Source name")}</label>
                            <input autocapitalize="off" spellcheck="false" class="textfield" id="m3u-paste-name" name="name" placeholder="pasted.m3u"/>
                        </div>
                        <div class="field">
                            <label for="m3u-paste-content">{t_or("admin.paste-m3u-content", "M3U text")}</label>
                            <textarea class="textfield" id="m3u-paste-content" name="content" rows="8" required autocapitalize="off" spellcheck="false" placeholder="#EXTM3U&#10;#EXTINF:-1 tvg-id=&quot;cctv1.cn&quot;,CCTV-1&#10;https://example.com/live/cctv1.m3u8"/>
                        </div>
                        <button class="btn btn-filled" type="submit">{t_or("admin.paste-parse", "Paste & import")}</button>
                    </form>
                </div>
            })}
            <Suspense fallback=LoadingSkeleton>
                {move || sources.get().map(|res| match res {
                    Ok(Some(list)) => {
                        if list.is_empty() {
                            view! { <EmptyState title=t_or("admin.no-sources", "No sources") icon="⇩">{view! { <></> }}</EmptyState> }.into_any()
                        } else {
                            view! {
                                <div class="table-wrap">
                                    <table class="admin-table sticky-actions">
                                        <thead><tr><th>{t_or("common.id", "ID")}</th><th>{t_or("common.name", "Name")}</th><th>{t_or("common.url", "URL")}</th><th>{t_or("common.interval", "Interval")}</th><th>{t_or("common.last-sync", "Last sync")}</th><th>{t_or("common.status", "Status")}</th><th>{t_or("common.actions", "Actions")}</th></tr></thead>
                                        <tbody>
                                            {list.into_iter().map(|s| {
                                                let sid = s.id;
                                                let src_name = s.name.clone();
                                                let src_url = s.url.clone().unwrap_or_default();
                                                let src_epg_url = s.epg_url.clone().unwrap_or_default();
                                                let src_on_missing = s.on_missing.clone();
                                                let src_enabled = s.enabled;
                                                let delete_source_msg = t_args_or("admin.confirm-delete-source", &[("name", src_name.clone())], format!("Delete source {}? This cannot be undone.", src_name));
                                                view! {
                                                    <tr>
                                                        <td>{s.id}</td>
                                                        <td>{s.name}</td>
                                                        <td class="mono">{s.url.unwrap_or_default()}</td>
                                                        <td>{s.sync_interval_sec}</td>
                                                        <td>{s.last_sync_at.map(fmt_dt).unwrap_or_default()}</td>
                                                        <td>{status_label(s.last_status.as_deref().unwrap_or_default())}</td>
                                                        <td>
                                                            <a class="btn btn-tinted" href=format!("/admin/sources?source={sid}")>{t_or("admin.diff-logs", "diff / logs")}</a>
                                                            " "
                                                            {let src_name = src_name.clone(); move || can_write.get().then(|| view! {
                                                                <form method="post" action=format!("/admin/sources/{sid}/sync") style="display:inline" on:submit=confirm_submit(t_args_or("admin.confirm-sync-source", &[("name", src_name.clone())], format!("Sync source {} now?", src_name.clone())))>
                                                                    <button class="btn btn-filled" type="submit">{t_or("admin.sync-now", "Sync now")}</button>
                                                                </form>
                                                            })}
                                                            {move || can_write.get().then(|| view! {
                                                                <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-start">
                                                                    <details>
                                                                        <summary>{t_or("admin.edit-source", "Edit source")}</summary>
                                                                        <form method="post" action=format!("/admin/sources/{sid}/update")>
                                                                            <input type="hidden" name="orig_url" value=src_url.clone()/>
                                                                            <input type="hidden" name="orig_name" value=src_name.clone()/>
                                                                            <input type="hidden" name="orig_sync_interval_sec" value=s.sync_interval_sec.to_string()/>
                                                                            <input type="hidden" name="orig_epg_url" value=src_epg_url.clone()/>
                                                                            <input type="hidden" name="orig_on_missing" value=if format!("{:?}", src_on_missing) == "Delete" { "delete" } else { "disable" }/>
                                                                            <input type="hidden" name="orig_enabled" value=if src_enabled { "true" } else { "false" }/>
                                                                            <div class="form-grid">
                                                                                <div class="field"><label for=format!("src-name-{sid}")>{t_or("common.name", "Name")}</label><input autocapitalize="off" spellcheck="false" class="textfield" id=format!("src-name-{sid}") name="name" value=src_name.clone()/></div>
                                                                                <div class="field"><label for=format!("src-url-{sid}")>{t_or("common.url", "URL")}</label><input autocapitalize="off" spellcheck="false" class="textfield" id=format!("src-url-{sid}") name="url" value=src_url.clone() required=!src_url.is_empty()/></div>
                                                                                <div class="field"><label for=format!("src-interval-{sid}")>{t_or("common.sync-interval", "Sync interval (sec, min 300)")}</label><input autocapitalize="off" spellcheck="false" class="textfield" id=format!("src-interval-{sid}") name="sync_interval_sec" type="number" value=s.sync_interval_sec.to_string()/></div>
                                                                                <div class="field"><label for=format!("src-epg-{sid}")>{t_or("common.epg-url", "EPG URL")}</label><input autocapitalize="off" spellcheck="false" class="textfield" id=format!("src-epg-{sid}") name="epg_url" value=src_epg_url.clone()/></div>
                                                                                <div class="field"><label for=format!("src-on-missing-{sid}")>{t_or("common.on-missing", "On missing")}</label><select id=format!("src-on-missing-{sid}") name="on_missing" class="textfield"><option value="disable" selected=format!("{:?}", src_on_missing) == "Disable">{t_or("common.disable", "Disable")}</option><option value="delete" selected=format!("{:?}", src_on_missing) == "Delete">{t_or("common.delete", "Delete")}</option></select></div>
                                                                            </div>
                                                                            <Toggle label=t_or("common.enabled", "Enabled") name="enabled" checked=src_enabled/>
                                                                            <button class="btn" type="submit">{t_or("common.save", "Save")}</button>
                                                                        </form>
                                                                    </details>
                                                                    <form method="post" action=format!("/admin/sources/{sid}/delete") style="display:inline" on:submit=confirm_submit(delete_source_msg.clone())>
                                                                        <button class="btn btn-destructive" type="submit">{t_or("common.delete", "Delete")}</button>
                                                                    </form>
                                                                </div>
                                                            })}
                                                        </td>
                                                    </tr>
                                                }
                                            }).collect_view()}
                                        </tbody>
                                    </table>
                                </div>
                            }.into_any()
                        }
                    }
                    Ok(None) => view! { <LoginPrompt/> }.into_any(),
                    Err(e) => view! { <ErrorNotice message=error_text(&e) on_retry=Callback::new(move |_| sources.refetch())/> }.into_any(),
                })}
            </Suspense>
            <Suspense fallback=LoadingSkeleton>
                {move || diff.get().map(|res| match res {
                    Ok(Some(d)) => {
                        // v0.1.6：差异列表落库时截断到 1000 条，计数用
                        // `*_total`（真实总数），列表只渲染截断后的样本。
                        let truncated = d.added_total as usize > d.added.len()
                            || d.metadata_changed_total as usize > d.metadata_changed.len()
                            || d.url_changed_total as usize > d.url_changed.len()
                            || d.missing_total as usize > d.missing.len();
                        let added_shown = d.added.len().min(100);
                        let missing_shown = d.missing.len().min(100);
                        let changed_shown =
                            (d.metadata_changed.len() + d.url_changed.len()).min(100);
                        view! {
                            <div class="card">
                                <h3 style="margin-top:0">{t_or("admin.sync-diff", "Sync diff")}</h3>
                                <p>{t_args_or("admin.sync-diff-summary", &[("added", d.added_total.to_string()), ("changed", (d.metadata_changed_total + d.url_changed_total).to_string()), ("missing", d.missing_total.to_string())], format!("Added {} · changed {} · missing {}", d.added_total, d.metadata_changed_total + d.url_changed_total, d.missing_total))}</p>
                                // N3-F20：差异列表最多渲染 100 条并明示截断，
                                // 不再 2000 行全量渲染拖垮页面。
                                {(truncated || d.added.len() > 100 || d.missing.len() > 100 || changed_shown < d.metadata_changed.len() + d.url_changed.len()).then(|| view! {
                                    <p style="font-size:var(--text-footnote);color:var(--c-label-secondary)">
                                        {t_args_or("admin.list-truncated", &[("shown", (added_shown + missing_shown + changed_shown).to_string()), ("total", (d.added_total + d.missing_total + d.metadata_changed_total + d.url_changed_total).to_string())], format!("Showing first {} of {} entries", added_shown + missing_shown + changed_shown, d.added_total + d.missing_total + d.metadata_changed_total + d.url_changed_total))}
                                    </p>
                                })}
                                <ul class="list">
                                    {d.added.into_iter().take(100).map(|c| view! { <li class="row"><span>{format!("+ {}", c.name)}</span></li> }).collect_view()}
                                    // F-L16：变更（元数据/链接）也列明细，
                                    // 不再只计数。
                                    {d.metadata_changed.into_iter().chain(d.url_changed).take(100).map(|c| view! { <li class="row"><span>{format!("~ {}", c.name)}</span></li> }).collect_view()}
                                    {d.missing.into_iter().take(100).map(|c| view! { <li class="row"><span>{format!("− {}", c.name)}</span></li> }).collect_view()}
                                </ul>
                            </div>
                        }.into_any()
                    }
                    Ok(None) => view! { "" }.into_any(),
                    Err(e) => view! { <ErrorNotice message=error_text(&e) on_retry=Callback::new(move |_| diff.refetch())/> }.into_any(),
                })}
            </Suspense>
            <Suspense fallback=LoadingSkeleton>
                {move || logs.get().map(|res| match res {
                    Ok(Some(paged)) => {
                        let total = paged.total;
                        let cur_page = paged.page;
                        let page_size = paged.page_size;
                        let extra = source_id().map(|id| format!("&source={id}")).unwrap_or_default();
                        if paged.items.is_empty() && total > 0 {
                            let first = format!("/admin/sources?page=1{extra}");
                            return view! { <EmptyState title=t_or("common.page-out-of-range", "This page is out of range") icon="≣"><p><a class="btn btn-tinted" href=first>{t_or("common.first-page", "« First")}</a></p></EmptyState> }.into_any();
                        }
                        view! {
                        <div class="card">
                            <h3 style="margin-top:0">{t_or("admin.sync-logs", "Sync logs")}</h3>
                            <div class="table-wrap">
                                <table class="admin-table">
                                    <thead><tr><th>{t_or("common.started", "Started")}</th><th>{t_or("common.status", "Status")}</th><th>{t_or("common.added", "Added")}</th><th>{t_or("common.updated", "Updated")}</th><th>{t_or("common.removed", "Removed")}</th><th>{t_or("common.error", "Error")}</th></tr></thead>
                                    <tbody>
                                        {paged.items.into_iter().map(|l| view! {
                                            <tr>
                                                <td>{fmt_dt(l.started_at)}</td>
                                                <td>{status_label(&l.status)}</td>
                                                <td>{l.added}</td>
                                                <td>{l.updated}</td>
                                                <td>{l.removed}</td>
                                                <td>{l.error.unwrap_or_default()}</td>
                                            </tr>
                                        }).collect_view()}
                                    </tbody>
                                </table>
                            </div>
                            <Pager page=cur_page total=total page_size=page_size base="/admin/sources".to_string() extra_query=extra/>
                        </div>
                        }.into_any()
                    }
                    Ok(None) => view! { "" }.into_any(),
                    Err(e) => view! { <ErrorNotice message=error_text(&e) on_retry=Callback::new(move |_| logs.refetch())/> }.into_any(),
                })}
            </Suspense>
        </AdminLayout>
    }
}

/// `/admin/groups` 频道分组（§5.1）。
#[component]
fn GroupsPage() -> impl IntoView {
    let groups = Resource::new_blocking(|| (), |_| async move { admin_groups().await });
    // N3-F6：每组台数（改名前确认明示影响）。
    let counts =
        Resource::new_blocking(|| (), |_| async move { admin_group_channel_counts().await });
    let can_write = can_write_memo(AdminRole::can_write_channels);
    view! {
        <AdminLayout title=t_or("admin.groups", "Groups") active="groups">
            <OpNotice/>
            {move || can_write.get().then(|| view! {
                <div class="card">
                    <h3 style="margin-top:0">{t_or("admin.add-group", "Add group")}</h3>
                    <form method="post" action="/admin/groups">
                        <div class="form-grid">
                            <TextField label=t_or("common.name", "Name") name="name" required=true/>
                            <TextField label=t_or("common.sort-weight", "Sort weight") name="sort_weight" input_type="number" value="0"/>
                            <TextField label=t_or("common.icon", "Icon") name="icon"/>
                        </div>
                        <button class="btn btn-filled" type="submit">{t_or("common.save", "Save")}</button>
                    </form>
                </div>
            })}
            // 台数仅用于改名确认文案，加载失败静默降级为不带
            // 台数文案（确认时现读 counts，失败即 None），不在
            // 页顶常驻整页错误条。
            <Suspense fallback=LoadingSkeleton>
                {move || {
                    // F-M8：台数只用于改名确认文案，不 gate 主表；
                    // 确认时现读 counts（见 on_group_update），
                    // 台数晚到/失败都不挡分组表渲染。
                    groups.get().map(|res| match res {
                    Ok(Some(list)) => {
                        if list.is_empty() {
                            view! { <EmptyState title=t_or("admin.no-groups", "No groups") icon="▧">{view! { <></> }}</EmptyState> }.into_any()
                        } else {
                            view! {
                                <div class="table-wrap">
                                    <table class="admin-table sticky-actions">
                                        <thead><tr><th>{t_or("common.id", "ID")}</th><th>{t_or("common.name", "Name")}</th><th>{t_or("common.sort", "Sort")}</th><th>{t_or("common.icon", "Icon")}</th><th>{t_or("common.default", "Default")}</th><th>{t_or("common.actions", "Actions")}</th></tr></thead>
                                        <tbody>
                                            {list.into_iter().map(|g| {
                                                let gid = g.id;
                                                let grp_name = g.name.clone();
                                                let grp_icon = g.icon.clone().unwrap_or_default();
                                                let grp_default = g.is_default;
                                                let delete_group_msg = t_args_or("admin.confirm-delete-group", &[("name", grp_name.clone())], format!("Delete group {}? This cannot be undone.", grp_name));
                                                // N3-F6：改名确认明示影响台数（频道
                                                // group_title 级联在 store 侧；此处
                                                // 先让管理员知情再提交）。
                                                let rename_old = grp_name.clone();
                                                let counts_for_rename = counts;
                                                let on_group_update = Callback::new(move |ev: web_sys::SubmitEvent| {
                                                    #[cfg(not(feature = "ssr"))]
                                                    {
                                                        use wasm_bindgen::JsCast;
                                                        let new_name = ev
                                                            .target()
                                                            .and_then(|t| t.dyn_into::<web_sys::HtmlFormElement>().ok())
                                                            .and_then(|form| form.query_selector("input[name=\"name\"]").ok().flatten())
                                                            .and_then(|el| el.dyn_into::<web_sys::HtmlInputElement>().ok())
                                                            .map(|input| input.value())
                                                            .unwrap_or_default();
                                                        if new_name.trim() != rename_old {
                                                            let channel_count = counts_for_rename
                                                                .get_untracked()
                                                                .and_then(|r| r.ok())
                                                                .flatten()
                                                                .and_then(|list| {
                                                                    list.into_iter()
                                                                        .find(|(name, _)| *name == rename_old)
                                                                        .and_then(|(_, c)| c)
                                                                });
                                                            let msg = match channel_count {
                                                                Some(count) => t_args_or(
                                                                    "admin.confirm-rename-group",
                                                                    &[("name", rename_old.clone()), ("count", count.to_string())],
                                                                    format!("Rename group {rename_old}? This affects {count} channels in the group."),
                                                                ),
                                                                None => t_args_or(
                                                                    "admin.confirm-rename-group-unknown",
                                                                    &[("name", rename_old.clone())],
                                                                    format!("Rename group {rename_old}? Channels in the group will be affected."),
                                                                ),
                                                            };
                                                            let confirmed = web_sys::window()
                                                                .and_then(|w| w.confirm_with_message(&msg).ok())
                                                                .unwrap_or(false);
                                                            if !confirmed {
                                                                ev.prevent_default();
                                                            }
                                                        }
                                                    }
                                                    #[cfg(feature = "ssr")]
                                                    let _ = (ev, &rename_old, counts_for_rename);
                                                });
                                                view! {
                                                    <tr>
                                                        <td>{g.id}</td>
                                                        <td>{g.name}</td>
                                                        <td>{g.sort_weight}</td>
                                                        <td>{g.icon.unwrap_or_default()}</td>
                                                        <td>{if g.is_default { "✓" } else { "" }}</td>
                                                        <td>
                                                            {move || can_write.get().then(|| view! {
                                                                <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-start">
                                                                    <details>
                                                                        <summary>{t_or("admin.edit-group", "Edit group")}</summary>
                                                                        <form method="post" action=format!("/admin/groups/{gid}/update") on:submit=move |ev| on_group_update.run(ev)>
                                                                            <input type="hidden" name="orig_name" value=grp_name.clone()/>
                                                                            <input type="hidden" name="orig_sort_weight" value=g.sort_weight.to_string()/>
                                                                            <input type="hidden" name="orig_icon" value=grp_icon.clone()/>
                                                                            <input type="hidden" name="orig_is_default" value=if grp_default { "true" } else { "false" }/>
                                                                            <div class="form-grid">
                                                                                <div class="field"><label for=format!("grp-name-{gid}")>{t_or("common.name", "Name")}</label><input autocapitalize="off" spellcheck="false" class="textfield" id=format!("grp-name-{gid}") name="name" value=grp_name.clone()/></div>
                                                                                <div class="field"><label for=format!("grp-sort-{gid}")>{t_or("common.sort-weight", "Sort weight")}</label><input autocapitalize="off" spellcheck="false" class="textfield" id=format!("grp-sort-{gid}") name="sort_weight" type="number" value=g.sort_weight.to_string()/></div>
                                                                                <div class="field"><label for=format!("grp-icon-{gid}")>{t_or("common.icon", "Icon")}</label><input autocapitalize="off" spellcheck="false" class="textfield" id=format!("grp-icon-{gid}") name="icon" value=grp_icon.clone()/></div>
                                                                            </div>
                                                                            <Toggle label=t_or("common.default", "Default") name="is_default" checked=grp_default/>
                                                                            <button class="btn" type="submit">{t_or("common.save", "Save")}</button>
                                                                        </form>
                                                                    </details>
                                                                    <form method="post" action=format!("/admin/groups/{gid}/delete") style="display:inline" on:submit=confirm_submit(delete_group_msg.clone())>
                                                                        <button class="btn btn-destructive" type="submit">{t_or("common.delete", "Delete")}</button>
                                                                    </form>
                                                                </div>
                                                            })}
                                                        </td>
                                                    </tr>
                                                }
                                            }).collect_view()}
                                        </tbody>
                                    </table>
                                </div>
                            }.into_any()
                        }
                    }
                    Ok(None) => view! { <LoginPrompt/> }.into_any(),
                    Err(e) => view! { <ErrorNotice message=error_text(&e) on_retry=Callback::new(move |_| groups.refetch())/> }.into_any(),
                    }).into_any()
                }}
            </Suspense>
        </AdminLayout>
    }
}

/// `/admin/epg` EPG 源、频道匹配、节目预览、失败清单（§5.1）。
#[component]
fn EpgPage() -> impl IntoView {
    let query = use_query_map();
    let channel_id = move || {
        query
            .get()
            .get("channel_id")
            .and_then(|s| s.parse::<i64>().ok())
    };
    let sources = Resource::new_blocking(|| (), |_| async move { admin_epg_sources().await });
    let programs = Resource::new_blocking(channel_id, |id| async move {
        match id {
            Some(id) => admin_epg_programs(id).await,
            None => Ok(None),
        }
    });
    // m19：全部映射（按 EPG 源 + tvg-id 列出，配映射与删映射共用）。
    let maps = Resource::new_blocking(|| (), |_| async move { admin_epg_maps(None).await });
    let can_write = can_write_memo(AdminRole::can_write_sources);
    view! {
        <AdminLayout title=t_or("admin.epg", "EPG") active="epg">
            <OpNotice/>
            {move || can_write.get().then(|| view! {
                <div class="card">
                    <h3 style="margin-top:0">{t_or("admin.add-epg-source", "Add EPG source")}</h3>
                    <form method="post" action="/admin/epg/sources">
                        <div class="form-grid">
                            <TextField label=t_or("common.name", "Name") name="name" required=true/>
                            <TextField label=t_or("common.url", "URL") name="url" required=true/>
                        </div>
                        <button class="btn btn-filled" type="submit">{t_or("common.save", "Save")}</button>
                    </form>
                </div>
            })}
            {move || can_write.get().then(|| view! {
                <div class="card">
                    <h3 style="margin-top:0">{t_or("admin.epg-channel-map-title", "EPG channel mapping")}</h3>
                    <form method="post" action="/admin/epg/maps">
                        <div class="form-grid">
                            <TextField label=t_or("admin.epg-map-source-id", "EPG source ID") name="epg_source_id" input_type="number" required=true/>
                            <TextField label=t_or("admin.epg-map-tvg-id", "EPG channel ID (tvg-id)") name="tvg_id" required=true/>
                            <TextField label=t_or("admin.epg-map-channel-id", "Channel ID") name="channel_id" input_type="number" required=true/>
                        </div>
                        <button class="btn btn-filled" type="submit">{t_or("admin.epg-map-add", "Add mapping")}</button>
                    </form>
                </div>
            })}
            <Suspense fallback=LoadingSkeleton>
                {move || maps.get().map(|res| match res {
                    Ok(Some(list)) => {
                        if list.is_empty() {
                            view! { <EmptyState title=t_or("admin.epg-map-empty", "No mappings yet") icon="▦">{view! { <></> }}</EmptyState> }.into_any()
                        } else {
                            view! {
                                <div class="table-wrap">
                                    <table class="admin-table sticky-actions">
                                        <thead><tr><th>{t_or("common.id", "ID")}</th><th>{t_or("admin.epg-map-source-id", "EPG source ID")}</th><th>{t_or("admin.epg-map-tvg-id", "EPG channel ID (tvg-id)")}</th><th>{t_or("admin.epg-map-channel-id", "Channel ID")}</th><th>{t_or("common.actions", "Actions")}</th></tr></thead>
                                        <tbody>
                                            {list.into_iter().map(|m| {
                                                let mid = m.id;
                                                let map_label = m.tvg_id.clone().unwrap_or_else(|| format!("#{mid}"));
                                                let delete_map_msg = t_args_or("admin.confirm-delete-epg-map", &[("name", map_label.clone())], format!("Delete EPG mapping {map_label}? This cannot be undone."));
                                                view! {
                                                    <tr>
                                                        <td>{m.id}</td>
                                                        <td>{m.epg_source_id}</td>
                                                        <td class="mono">{m.tvg_id.unwrap_or_default()}</td>
                                                        <td>{m.channel_id.map(|c| c.to_string()).unwrap_or_default()}</td>
                                                        <td>
                                                            {move || can_write.get().then(|| view! {
                                                                <form method="post" action=format!("/admin/epg/maps/{mid}/delete") style="display:inline" on:submit=confirm_submit(delete_map_msg.clone())>
                                                                    <button class="btn btn-destructive" type="submit">{t_or("common.delete", "Delete")}</button>
                                                                </form>
                                                            })}
                                                        </td>
                                                    </tr>
                                                }
                                            }).collect_view()}
                                        </tbody>
                                    </table>
                                </div>
                            }.into_any()
                        }
                    }
                    Ok(None) => view! { <LoginPrompt/> }.into_any(),
                    Err(e) => view! { <ErrorNotice message=error_text(&e) on_retry=Callback::new(move |_| maps.refetch())/> }.into_any(),
                })}
            </Suspense>
            <div class="card">
                <h3 style="margin-top:0">{t_or("admin.program-preview", "Program preview")}</h3>
                <form method="get" action="/admin/epg" style="display:flex;gap:8px">
                    <input autocapitalize="off" spellcheck="false" class="textfield" type="number" name="channel_id" placeholder=t_or("common.channel-id", "Channel ID") aria-label=t_or("common.channel-id", "Channel ID") value=channel_id().map(|id| id.to_string()).unwrap_or_default() style="flex:1"/>
                    <button class="btn btn-tinted" type="submit">{t_or("common.search", "Search")}</button>
                </form>
            </div>
            <Suspense fallback=LoadingSkeleton>
                {move || programs.get().map(|res| match res {
                    Ok(Some(list)) => {
                        if list.is_empty() {
                            view! { <EmptyState title=t_or("admin.no-programs", "No programs") icon="▦">{view! { <></> }}</EmptyState> }.into_any()
                        } else {
                            let total_programs = list.len();
                            view! {
                                <InsetGroupedList title=t_or("admin.epg", "EPG")>
                                    {list.into_iter().take(30).map(|p| view! {
                                        <Row title=p.title subtitle=format!("{} – {}", fmt_dt(p.start_at), fmt_dt(p.stop_at)) value=p.category.unwrap_or_default()/>
                                    }).collect_view()}
                                </InsetGroupedList>
                                // N3-F20：截断明示，不再 take(30) 无提示。
                                {(total_programs > 30).then(|| view! {
                                    <p style="font-size:var(--text-footnote);color:var(--c-label-secondary)">
                                        {t_args_or("admin.list-truncated", &[("shown", "30".to_string()), ("total", total_programs.to_string())], format!("Showing first 30 of {total_programs} entries"))}
                                    </p>
                                })}
                            }.into_any()
                        }
                    }
                    Ok(None) => view! { "" }.into_any(),
                    Err(e) => view! { <ErrorNotice message=error_text(&e) on_retry=Callback::new(move |_| programs.refetch())/> }.into_any(),
                })}
            </Suspense>
            <Suspense fallback=LoadingSkeleton>
                {move || sources.get().map(|res| match res {
                    Ok(Some(list)) => {
                        if list.is_empty() {
                            view! { <EmptyState title=t_or("admin.no-epg-sources", "No EPG sources") icon="▦">{view! { <></> }}</EmptyState> }.into_any()
                        } else {
                            view! {
                                <div class="table-wrap">
                                    <table class="admin-table sticky-actions">
                                        <thead><tr><th>{t_or("common.id", "ID")}</th><th>{t_or("common.name", "Name")}</th><th>{t_or("common.url", "URL")}</th><th>{t_or("common.last-sync", "Last sync")}</th><th>{t_or("common.status", "Status")}</th><th>{t_or("common.actions", "Actions")}</th></tr></thead>
                                        <tbody>
                                            {list.into_iter().map(|s| {
                                                let eid = s.id;
                                                let epg_name = s.name.clone();
                                                let epg_url = s.url.clone();
                                                let delete_epg_source_msg = t_args_or("admin.confirm-delete-epg-source", &[("name", epg_name.clone())], format!("Delete EPG source {}? This cannot be undone.", epg_name));
                                                view! {
                                                    <tr>
                                                        <td>{s.id}</td>
                                                        <td>{s.name}</td>
                                                        <td class="mono">{s.url}</td>
                                                        <td>{s.last_sync_at.map(fmt_dt).unwrap_or_default()}</td>
                                                        <td>{status_label(s.last_status.as_deref().unwrap_or_default())}</td>
                                                        <td>
                                                            {move || can_write.get().then(|| view! {
                                                                <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-start">
                                                                    <details>
                                                                        <summary>{t_or("admin.edit-epg-source", "Edit EPG source")}</summary>
                                                                        <form method="post" action=format!("/admin/epg/sources/{eid}/update")>
                                                                            <input type="hidden" name="orig_name" value=epg_name.clone()/>
                                                                            <input type="hidden" name="orig_url" value=epg_url.clone()/>
                                                                            <div class="form-grid">
                                                                                <div class="field"><label for=format!("epg-name-{eid}")>{t_or("common.name", "Name")}</label><input autocapitalize="off" spellcheck="false" class="textfield" id=format!("epg-name-{eid}") name="name" value=epg_name.clone()/></div>
                                                                                <div class="field"><label for=format!("epg-url-{eid}")>{t_or("common.url", "URL")}</label><input autocapitalize="off" spellcheck="false" class="textfield" id=format!("epg-url-{eid}") name="url" value=epg_url.clone()/></div>
                                                                            </div>
                                                                            <button class="btn" type="submit">{t_or("common.save", "Save")}</button>
                                                                        </form>
                                                                    </details>
                                                                    <form method="post" action=format!("/admin/epg/sources/{eid}/delete") style="display:inline" on:submit=confirm_submit(delete_epg_source_msg.clone())>
                                                                        <button class="btn btn-destructive" type="submit">{t_or("common.delete", "Delete")}</button>
                                                                    </form>
                                                                </div>
                                                            })}
                                                        </td>
                                                    </tr>
                                                }
                                            }).collect_view()}
                                        </tbody>
                                    </table>
                                </div>
                            }.into_any()
                        }
                    }
                    Ok(None) => view! { <LoginPrompt/> }.into_any(),
                    Err(e) => view! { <ErrorNotice message=error_text(&e) on_retry=Callback::new(move |_| sources.refetch())/> }.into_any(),
                })}
            </Suspense>
        </AdminLayout>
    }
}

/// `/admin/sessions` 实时播放实例、强制结束、按用户排查。
#[component]
fn SessionsPage() -> impl IntoView {
    let query = use_query_map();
    let page_no = page_of(query);
    let sessions = Resource::new_blocking(page_no, |p| async move { admin_sessions(p).await });
    let can_kick = can_write_memo(AdminRole::can_kick_session);
    // N3-F8：会话 15 秒轮询（不可见暂停）+ 刷新按钮/时间戳。
    let updated = RwSignal::new(String::new());
    Effect::new(move |_| {
        if matches!(sessions.get(), Some(Ok(_))) {
            updated.set(now_label());
        }
    });
    // F-M7：会话页轮询带编辑/焦点守卫，不再每 15 秒整表
    // 重建丢焦点、行移位误踢。
    poll_every(15, move || sessions.refetch(), editing_in_progress);
    view! {
        <AdminLayout title=t_or("admin.sessions", "Sessions") active="sessions">
            <OpNotice/>
            <RefreshBar updated=updated on_refresh=Callback::new(move |_| { if confirm_refresh_if_editing() { sessions.refetch(); } })/>
            <Suspense fallback=LoadingSkeleton>
                {move || sessions.get().map(|res| match res {
                    Ok(Some(paged)) => {
                        let total = paged.total;
                        let cur_page = paged.page;
                        let page_size = paged.page_size;
                        if paged.items.is_empty() && total == 0 {
                            view! { <EmptyState title=t_or("admin.no-sessions", "No active sessions") icon="◉">{view! { <></> }}</EmptyState> }.into_any()
                        } else if paged.items.is_empty() {
                            view! { <EmptyState title=t_or("common.page-out-of-range", "This page is out of range") icon="◉"><p><a class="btn btn-tinted" href="/admin/sessions?page=1">{t_or("common.first-page", "« First")}</a></p></EmptyState> }.into_any()
                        } else {
                            view! {
                                <div class="table-wrap">
                                    <table class="admin-table sticky-actions">
                                        <thead><tr><th>{t_or("common.id", "ID")}</th><th>{t_or("common.session", "Session")}</th><th>{t_or("common.user", "User")}</th><th>{t_or("common.channel", "Channel")}</th><th>{t_or("common.device", "Device")}</th><th>{t_or("common.started", "Started")}</th><th>{t_or("common.last-heartbeat", "Last heartbeat")}</th><th>{t_or("common.status", "Status")}</th><th>{t_or("common.actions", "Actions")}</th></tr></thead>
                                        <tbody>
                                            {paged.items.into_iter().map(|s| {
                                                let sid = s.id;
                                                let kick_label = format!("user {} / channel {}", s.user_id, s.channel_id);
                                                let kick_msg = t_args_or("admin.confirm-kick-session", &[("name", kick_label.clone())], format!("Kick session ({kick_label})? Playback will stop."));
                                                view! {
                                                    <tr>
                                                        <td>{s.id}</td>
                                                        <td class="mono">{s.session_uid}</td>
                                                        <td>{s.user_id}</td>
                                                        <td>{s.channel_id}</td>
                                                        <td>{s.device_id}</td>
                                                        <td>{fmt_dt(s.started_at)}</td>
                                                        <td>{fmt_dt(s.last_heartbeat_at)}</td>
                                                        <td><StatusDot label=status_label(&s.status) kind=if s.status == "active" { StatusKind::Online } else { StatusKind::Offline }/></td>
                                                        <td>
                                                            {move || can_kick.get().then(|| view! {
                                                                <form method="post" action=format!("/admin/sessions/{sid}/kick") style="display:inline" on:submit=confirm_submit(kick_msg.clone())>
                                                                    <button class="btn btn-destructive" type="submit">{t_or("common.kick", "Kick")}</button>
                                                                </form>
                                                            })}
                                                        </td>
                                                    </tr>
                                                }
                                            }).collect_view()}
                                        </tbody>
                                    </table>
                                </div>
                                <Pager page=cur_page total=total page_size=page_size base="/admin/sessions".to_string()/>
                            }.into_any()
                        }
                    }
                    Ok(None) => view! { <LoginPrompt/> }.into_any(),
                    Err(e) => view! { <ErrorNotice message=error_text(&e) on_retry=Callback::new(move |_| sessions.refetch())/> }.into_any(),
                })}
            </Suspense>
        </AdminLayout>
    }
}

/// `/admin/plans` 套餐与授权包（§5.1）。
#[component]
fn PlansPage() -> impl IntoView {
    let plans = Resource::new_blocking(|| (), |_| async move { admin_plans().await });
    let can_write = can_write_memo(AdminRole::can_write_settings);
    view! {
        <AdminLayout title=t_or("admin.plans", "Plans") active="plans">
            <OpNotice/>
            {move || can_write.get().then(|| view! {
                <div class="card">
                    <h3 style="margin-top:0">{t_or("admin.add-plan", "Add plan")}</h3>
                    <form method="post" action="/admin/plans">
                        <div class="form-grid">
                            <TextField label=t_or("common.name", "Name") name="name" required=true/>
                            <TextField label=t_or("common.duration-days", "Duration (days)") name="duration_days" input_type="number" value="365"/>
                            <TextField label=t_or("common.price-cents", "Price (cents)") name="price_cents" input_type="number" value="0"/>
                            <TextField label=t_or("common.currency", "Currency") name="currency" value="USD"/>
                        </div>
                        <button class="btn btn-filled" type="submit">{t_or("common.save", "Save")}</button>
                    </form>
                </div>
            })}
            <Suspense fallback=LoadingSkeleton>
                {move || plans.get().map(|res| match res {
                    Ok(Some(list)) => {
                        if list.is_empty() {
                            view! { <EmptyState title=t_or("admin.no-plans", "No plans") icon="◆">{view! { <></> }}</EmptyState> }.into_any()
                        } else {
                            view! {
                                <div class="table-wrap">
                                    <table class="admin-table sticky-actions">
                                        <thead><tr><th>{t_or("common.id", "ID")}</th><th>{t_or("common.name", "Name")}</th><th>{t_or("common.duration", "Duration")}</th><th>{t_or("common.price", "Price")}</th><th>{t_or("common.actions", "Actions")}</th></tr></thead>
                                        <tbody>
                                            {list.into_iter().map(|p| {
                                                let pid = p.id;
                                                let plan_name = p.name.clone();
                                                let plan_currency = p.currency.clone();
                                                let delete_plan_msg = t_args_or("admin.confirm-delete-plan", &[("name", plan_name.clone())], format!("Delete plan {}? This cannot be undone.", plan_name));
                                                view! {
                                                    <tr>
                                                        <td>{p.id}</td>
                                                        <td>{p.name}</td>
                                                        <td>{p.duration_days}</td>
                                                        <td>{format!("{} {:.2}", p.currency, p.price_cents as f64 / 100.0)}</td>
                                                        <td>
                                                            {move || can_write.get().then(|| view! {
                                                                <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-start">
                                                                    <details>
                                                                        <summary>{t_or("admin.edit-plan", "Edit plan")}</summary>
                                                                        <form method="post" action=format!("/admin/plans/{pid}/update")>
                                                                            <input type="hidden" name="orig_name" value=plan_name.clone()/>
                                                                            <input type="hidden" name="orig_duration_days" value=p.duration_days.to_string()/>
                                                                            <input type="hidden" name="orig_price_cents" value=p.price_cents.to_string()/>
                                                                            <input type="hidden" name="orig_currency" value=plan_currency.clone()/>
                                                                            <div class="form-grid">
                                                                                <div class="field"><label for=format!("plan-name-{pid}")>{t_or("common.name", "Name")}</label><input autocapitalize="off" spellcheck="false" class="textfield" id=format!("plan-name-{pid}") name="name" value=plan_name.clone()/></div>
                                                                                <div class="field"><label for=format!("plan-duration-{pid}")>{t_or("common.duration-days", "Duration (days)")}</label><input autocapitalize="off" spellcheck="false" class="textfield" id=format!("plan-duration-{pid}") name="duration_days" type="number" value=p.duration_days.to_string()/></div>
                                                                                <div class="field"><label for=format!("plan-price-{pid}")>{t_or("common.price-cents", "Price (cents)")}</label><input autocapitalize="off" spellcheck="false" class="textfield" id=format!("plan-price-{pid}") name="price_cents" type="number" value=p.price_cents.to_string()/></div>
                                                                                <div class="field"><label for=format!("plan-currency-{pid}")>{t_or("common.currency", "Currency")}</label><input autocapitalize="off" spellcheck="false" class="textfield" id=format!("plan-currency-{pid}") name="currency" value=plan_currency.clone() required=true/></div>
                                                                            </div>
                                                                            <button class="btn" type="submit">{t_or("common.save", "Save")}</button>
                                                                        </form>
                                                                    </details>
                                                                    <form method="post" action=format!("/admin/plans/{pid}/delete") style="display:inline" on:submit=confirm_submit(delete_plan_msg.clone())>
                                                                        <button class="btn btn-destructive" type="submit">{t_or("common.delete", "Delete")}</button>
                                                                    </form>
                                                                </div>
                                                            })}
                                                        </td>
                                                    </tr>
                                                }
                                            }).collect_view()}
                                        </tbody>
                                    </table>
                                </div>
                            }.into_any()
                        }
                    }
                    Ok(None) => view! { <LoginPrompt/> }.into_any(),
                    Err(e) => view! { <ErrorNotice message=error_text(&e) on_retry=Callback::new(move |_| plans.refetch())/> }.into_any(),
                })}
            </Suspense>
        </AdminLayout>
    }
}

/// `/admin/admins` 管理员、角色、权限矩阵（§5.1/§5.3）。
#[component]
fn AdminsPage() -> impl IntoView {
    let admins = Resource::new_blocking(|| (), |_| async move { admin_admins().await });
    let is_super = can_write_memo(|r| *r == AdminRole::SuperAdmin);
    view! {
        <AdminLayout title=t_or("admin.admins", "Admins") active="admins">
            <OpNotice/>
            <div class="card">
                <h3 style="margin-top:0">{t_or("admin.permission-matrix", "Permission matrix (§5.3)")}</h3>
                <div class="table-wrap">
                    <table class="admin-table">
                        <thead><tr><th>{t_or("common.role", "Role")}</th><th>{t_or("admin.users", "Users")}</th><th>{t_or("admin.channels", "Channels")}</th><th>{t_or("admin.sources", "Sources")}</th><th>{t_or("admin.settings", "Settings")}</th><th>{t_or("admin.audit", "Audit")}</th></tr></thead>
                        <tbody>
                            <tr><td>{t_or("common.role-super-admin", "Super admin")}</td><td>RW</td><td>RW</td><td>RW</td><td>RW</td><td>R</td></tr>
                            <tr><td>{t_or("common.role-operator", "Operator")}</td><td>RW</td><td>RW</td><td>R</td><td>{"—"}</td><td>{"—"}</td></tr>
                            <tr><td>{t_or("common.role-support", "Support")}</td><td>R</td><td>R</td><td>{"—"}</td><td>{"—"}</td><td>{"—"}</td></tr>
                            <tr><td>{t_or("common.role-readonly", "Readonly")}</td><td>R</td><td>R</td><td>R</td><td>{"—"}</td><td>{"—"}</td></tr>
                        </tbody>
                    </table>
                </div>
                <p style="font-size:var(--text-footnote);color:var(--c-label-secondary)">{t_or("admin.permissions-note", "Permissions are enforced server-side; the frontend only hides actions.")}</p>
            </div>
            {move || is_super.get().then(|| view! {
                <div class="card">
                    <h3 style="margin-top:0">{t_or("admin.add-admin", "Add admin")}</h3>
                    <form method="post" action="/admin/admins">
                        <div class="form-grid">
                            <TextField label=t_or("admin.username", "Username") name="username" required=true/>
                            <TextField label=t_or("admin.password", "Password") name="password" input_type="password" required=true/>
                            <div class="field">
                                <label for="new-admin-role">{t_or("common.role", "Role")}</label>
                                <select id="new-admin-role" name="role" class="textfield">
                                    <option value="super_admin">{t_or("common.role-super-admin", "Super admin")}</option>
                                    <option value="operator" selected=true>{t_or("common.role-operator", "Operator")}</option>
                                    <option value="support">{t_or("common.role-support", "Support")}</option>
                                    <option value="readonly">{t_or("common.role-readonly", "Readonly")}</option>
                                </select>
                            </div>
                        </div>
                        <div style="margin-bottom:12px">
                            <Toggle label=t_or("admin.require-totp", "Require TOTP") name="totp_required"/>
                        </div>
                        <button class="btn btn-filled" type="submit">{t_or("common.save", "Save")}</button>
                    </form>
                </div>
            })}
            <Suspense fallback=LoadingSkeleton>
                {move || admins.get().map(|res| match res {
                    Ok(Some(list)) => {
                        if list.is_empty() {
                            view! { <EmptyState title=t_or("admin.no-admins", "No admins") icon="♛">{view! { <></> }}</EmptyState> }.into_any()
                        } else {
                            view! {
                                <div class="table-wrap">
                                    <table class="admin-table sticky-actions">
                                        <thead><tr><th>{t_or("common.id", "ID")}</th><th>{t_or("admin.username", "Username")}</th><th>{t_or("common.role", "Role")}</th><th>{t_or("common.totp-status", "TOTP status")}</th><th>{t_or("common.totp-required", "TOTP required")}</th><th>{t_or("common.actions", "Actions")}</th></tr></thead>
                                        <tbody>
                                            {list.into_iter().map(|a| {
                                                // TOTP 状态：已启用 / 待验证（已配给、首次登录输码后启用）/ 未配给。
                                                let totp_status = if a.totp_enabled {
                                                    t_or("admin.totp-enabled", "Enabled")
                                                } else if a.totp_provisioned {
                                                    t_or("admin.totp-pending", "Pending verification")
                                                } else {
                                                    t_or("admin.totp-unprovisioned", "Not provisioned")
                                                };
                                                let is_super_admin = a.role == AdminRole::SuperAdmin;
                                                let is_operator = a.role == AdminRole::Operator;
                                                let is_support = a.role == AdminRole::Support;
                                                let is_readonly = a.role == AdminRole::Readonly;
                                                let required = a.totp_required;
                                                let id = a.id;
                                                let admin_name = a.username.clone();
                                                let reset_totp_msg = t_args_or("admin.confirm-reset-totp", &[("name", admin_name.clone())], format!("Reset TOTP for admin {admin_name}? Their current authenticator will stop working."));
                                                let delete_admin_msg = t_args_or("admin.confirm-delete-admin", &[("name", admin_name.clone())], format!("Delete admin {admin_name}? This cannot be undone."));
                                                view! {
                                                    <tr>
                                                        <td>{id}</td>
                                                        <td>{a.username}</td>
                                                        <td>{role_label(&format!("{:?}", a.role))}</td>
                                                        <td>{totp_status}</td>
                                                        <td>{if required { "✓" } else { "" }}</td>
                                                        <td>
                                                            {let admin_name = admin_name.clone(); let reset_totp_msg = reset_totp_msg.clone(); let delete_admin_msg = delete_admin_msg.clone(); move || is_super.get().then(|| view! {
                                                                <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
                                                                    <form method="post" action=format!("/admin/admins/{id}/update") data-guard-long="1" style="display:inline-flex;gap:6px;align-items:center" on:submit=confirm_submit(t_args_or("admin.confirm-admin-role-change", &[("name", admin_name.clone())], format!("Change role / TOTP requirement for admin {}?", admin_name.clone())))>
                                                                        <input type="hidden" name="orig_role" value=if is_super_admin { "super_admin" } else if is_operator { "operator" } else if is_support { "support" } else { "readonly" }/>
                                                                        <input type="hidden" name="orig_totp_required" value=if required { "true" } else { "false" }/>
                                                                        <select name="role" class="textfield" aria-label=t_or("common.role", "Role")>
                                                                            <option value="super_admin" selected=is_super_admin>{t_or("common.role-super-admin", "Super admin")}</option>
                                                                            <option value="operator" selected=is_operator>{t_or("common.role-operator", "Operator")}</option>
                                                                            <option value="support" selected=is_support>{t_or("common.role-support", "Support")}</option>
                                                                            <option value="readonly" selected=is_readonly>{t_or("common.role-readonly", "Readonly")}</option>
                                                                        </select>
                                                                        <label><input autocapitalize="off" spellcheck="false" type="checkbox" name="totp_required" value="true" checked=required/>{t_or("admin.require-totp", "Require TOTP")}</label>
                                                                        <button class="btn" type="submit">{t_or("common.save", "Save")}</button>
                                                                    </form>
                                                                    <form method="post" action=format!("/admin/admins/{id}/reset-totp") style="display:inline" on:submit=confirm_submit(reset_totp_msg.clone())>
                                                                        <button class="btn" type="submit">{t_or("admin.reset-totp", "Provision / reset TOTP")}</button>
                                                                    </form>
                                                                    <form method="post" action=format!("/admin/admins/{id}/delete") style="display:inline" on:submit=confirm_submit(delete_admin_msg.clone())>
                                                                        <button class="btn btn-destructive" type="submit">{t_or("common.delete", "Delete")}</button>
                                                                    </form>
                                                                </div>
                                                            })}
                                                        </td>
                                                    </tr>
                                                }
                                            }).collect_view()}
                                        </tbody>
                                    </table>
                                </div>
                                <p style="font-size:var(--text-footnote);color:var(--c-label-secondary)">{t_or("admin.totp-note", "Accounts without TOTP provisioned can still sign in with a password (treated as incomplete setup, not locked out); when creating an admin with Require TOTP, the secret is shown only once — scan it immediately; entering one code on first sign-in after provisioning enables it.")}</p>
                            }.into_any()
                        }
                    }
                    Ok(None) => view! { <LoginPrompt/> }.into_any(),
                    Err(e) => view! { <ErrorNotice message=error_text(&e) on_retry=Callback::new(move |_| admins.refetch())/> }.into_any(),
                })}
            </Suspense>
        </AdminLayout>
    }
}

/// `/admin/audit` 审计检索与导出（§5.1/§3.2：操作者、对象、前后快照）。
#[component]
fn AuditPage() -> impl IntoView {
    let query = use_query_map();
    let actor = param_of(query, "actor");
    let action = param_of(query, "action");
    // N2-F4：审计翻页（?page=N，此前写死第一页 50 条，第 51 条起不可达）。
    let page_no = page_of(query);
    let audit = Resource::new_blocking(
        move || (actor(), action(), page_no()),
        |(actor, action, page)| async move { admin_audit(actor, action, page).await },
    );
    let can_read = can_write_memo(AdminRole::can_read_audit);
    view! {
        <AdminLayout title=t_or("admin.audit", "Audit log") active="audit">
            <OpNotice/>
            {move || if !can_read.get() {
                view! {
                    <EmptyState title=t_or("errors.e40300", "Forbidden") icon="⚿">
                        <p>{t_or("admin.only-superadmin-audit", "Only SuperAdmin can read the audit log.")}</p>
                    </EmptyState>
                }.into_any()
            } else {
                view! {
                    <form method="get" action="/admin/audit" style="display:flex;gap:8px;margin-bottom:12px">
                        <input class="textfield" type="text" name="actor" placeholder=t_or("common.actor", "Actor") aria-label=t_or("common.actor", "Actor") value=move || actor().unwrap_or_default() autocapitalize="off" spellcheck="false" style="flex:1"/>
                        <input class="textfield" type="text" name="action" placeholder=t_or("common.action", "Action") aria-label=t_or("common.action", "Action") value=move || action().unwrap_or_default() autocapitalize="off" spellcheck="false" style="flex:1"/>
                        <button class="btn btn-tinted" type="submit">{t_or("common.search", "Search")}</button>
                    </form>
                    <Suspense fallback=LoadingSkeleton>
                        {move || audit.get().map(|res| match res {
                            Ok(Some(paged)) => {
                                let total = paged.total;
                                let cur_page = paged.page;
                                let page_size = paged.page_size;
                                let mut extra = String::new();
                                if let Some(v) = actor().filter(|v| !v.is_empty()) {
                                    extra.push_str(&format!("&actor={}", pct_encode(&v)));
                                }
                                if let Some(v) = action().filter(|v| !v.is_empty()) {
                                    extra.push_str(&format!("&action={}", pct_encode(&v)));
                                }
                                if paged.items.is_empty() && total == 0 {
                                    view! { <EmptyState title=t_or("admin.no-audit", "No audit records") icon="≣">{view! { <></> }}</EmptyState> }.into_any()
                                } else if paged.items.is_empty() {
                                    let first = format!("/admin/audit?page=1{extra}");
                                    view! { <EmptyState title=t_or("common.page-out-of-range", "This page is out of range") icon="≣"><p><a class="btn btn-tinted" href=first>{t_or("common.first-page", "« First")}</a></p></EmptyState> }.into_any()
                                } else {
                                    view! {
                                        <div class="table-wrap">
                                            <table class="admin-table">
                                                <thead><tr><th>{t_or("common.time", "Time")}</th><th>{t_or("common.actor", "Actor")}</th><th>{t_or("common.action", "Action")}</th><th>{t_or("common.object", "Object")}</th><th>{t_or("common.before-after", "Before → After")}</th><th>{t_or("common.ip", "IP")}</th></tr></thead>
                                                <tbody>
                                                    {paged.items.into_iter().map(|l| view! {
                                                        <tr>
                                                            <td>{fmt_dt(l.created_at)}</td>
                                                            <td>{l.actor}</td>
                                                            <td>{l.action}</td>
                                                            <td>{format!("{}:{}", l.object_type, l.object_id)}</td>
                                                            <td>
                                                                // N3-F16：前后快照折叠展示，不再
                                                                // Debug 格式撑爆行高。
                                                                <details>
                                                                    <summary>{t_or("common.before-after", "Before → After")}</summary>
                                                                    <pre class="mono" style="white-space:pre-wrap;max-width:min(480px,80vw)">{format!("{} → {}", l.before_json.as_ref().map(|v| v.to_string()).unwrap_or_else(|| "—".to_string()), l.after_json.as_ref().map(|v| v.to_string()).unwrap_or_else(|| "—".to_string()))}</pre>
                                                                </details>
                                                            </td>
                                                            <td>{l.ip_address.unwrap_or_default()}</td>
                                                        </tr>
                                                    }).collect_view()}
                                                </tbody>
                                            </table>
                                        </div>
                                        <Pager page=cur_page total=total page_size=page_size base="/admin/audit".to_string() extra_query=extra/>
                                    }.into_any()
                                }
                            }
                            Ok(None) => view! { <LoginPrompt/> }.into_any(),
                            Err(e) => view! { <ErrorNotice message=error_text(&e) on_retry=Callback::new(move |_| audit.refetch())/> }.into_any(),
                        })}
                    </Suspense>
                }.into_any()
            }}
        </AdminLayout>
    }
}

/// `/admin/settings` 系统参数、默认语言、可用语言。
/// `cdn_domain` 暂无消费点，标记“预留”而非假装已接入。
fn setting_status(key: &str) -> String {
    match key {
        "cdn_domain" => t_or("admin.setting-status-reserved", "Reserved (not connected)"),
        _ => t_or("admin.setting-status-connected", "Connected"),
    }
}

#[component]
fn SettingsPage() -> impl IntoView {
    let settings = Resource::new_blocking(|| (), |_| async move { admin_settings().await });
    // m22：文案覆盖列表（读到的覆盖由 server fn 装入本进程覆盖表）。
    let overrides = Resource::new_blocking(|| (), |_| async move { admin_i18n_overrides().await });
    let can_write = can_write_memo(AdminRole::can_write_settings);
    view! {
        <AdminLayout title=t_or("admin.settings", "Settings") active="settings">
            <OpNotice/>
            {move || can_write.get().then(|| view! {
                <div class="card">
                    <h3 style="margin-top:0">{t_or("admin.update-setting", "Update setting")}</h3>
                    <form method="post" action="/admin/settings">
                        <div class="form-grid">
                            <div class="field">
                                <label for="setting-key">{t_or("common.key", "Key")}</label>
                                <input class="textfield" id="setting-key" name="key" required list="setting-keys" autocapitalize="off" spellcheck="false"/>
                                <datalist id="setting-keys">
                                    <option value="heartbeat_interval_sec"/>
                                    <option value="session_timeout_sec"/>
                                    <option value="play_url_ttl_sec"/>
                                    <option value="cdn_domain"/>
                                    <option value="alert_threshold_failed_syncs"/>
                                    <option value="default_locale"/>
                                    <option value="available_locales"/>
                                    <option value="portal_session_ttl_days"/>
                                    <option value="remember_device_ttl_days"/>
                                    <option value="audit_retention_days"/>
                                    <option value="allow_public_registration"/>
                                    <option value="default_registration_points"/>
                                    <option value="points_cost_per_playback"/>
                                </datalist>
                            </div>
                            <TextField label=t_or("admin.value-json-hint", "Value (JSON, e.g. 2 or \"zh-Hant-TW\")") name="value" required=true/>
                        </div>
                        <button class="btn btn-filled" type="submit">{t_or("common.save", "Save")}</button>
                    </form>
                    <p style="font-size:var(--text-footnote);color:var(--c-label-secondary)">
                        {t_or("admin.settings-keys-hint", "Keys: heartbeat_interval_sec, session_timeout_sec, play_url_ttl_sec, cdn_domain, alert_threshold_failed_syncs, default_locale, available_locales, portal_session_ttl_days, remember_device_ttl_days, audit_retention_days, allow_public_registration, default_registration_points, points_cost_per_playback.")}
                    </p>
                </div>
            })}
            {move || can_write.get().then(|| view! {
                <div class="card">
                    <h3 style="margin-top:0">{t_or("admin.allow-public-registration", "Allow public registration")}</h3>
                    <p style="font-size:var(--text-footnote);color:var(--c-label-secondary)">
                        {t_or("admin.allow-public-registration-hint", "When off, the portal hides the register link and POST /api/v1/auth/register is rejected.")}
                    </p>
                    <Suspense fallback=LoadingSkeleton>
                        {move || settings.get().map(|res| match res {
                            Ok(Some(list)) => {
                                // 键缺失时按默认开（`default_settings()` 里是 true）。
                                let open = list
                                    .iter()
                                    .find(|s| s.key == "allow_public_registration")
                                    .and_then(|s| s.value.as_bool())
                                    .unwrap_or(true);
                                view! {
                                    <form method="post" action="/admin/settings/registration" on:submit=confirm_submit(t_or("admin.confirm-registration-toggle", "Change the public registration setting?"))>
                                        <Toggle label=t_or("admin.allow-public-registration", "Allow public registration") name="allow_public_registration" checked=open/>
                                        <button class="btn btn-filled" type="submit">{t_or("common.save", "Save")}</button>
                                    </form>
                                }.into_any()
                            }
                            Ok(None) => view! { <LoginPrompt/> }.into_any(),
                            Err(e) => view! { <ErrorNotice message=error_text(&e) on_retry=Callback::new(move |_| settings.refetch())/> }.into_any(),
                        })}
                    </Suspense>
                </div>
            })}
            <Suspense fallback=LoadingSkeleton>
                {move || settings.get().map(|res| match res {
                    Ok(Some(list)) => {
                        if list.is_empty() {
                            view! { <EmptyState title=t_or("admin.no-settings", "No settings") icon="⚙">{view! { <></> }}</EmptyState> }.into_any()
                        } else {
                            view! {
                                <div class="table-wrap">
                                    <table class="admin-table">
                                        <thead><tr><th>{t_or("common.key", "Key")}</th><th>{t_or("common.value", "Value")}</th><th>{t_or("common.updated", "Updated")}</th><th>{t_or("common.status", "Status")}</th></tr></thead>
                                        <tbody>
                                            {list.into_iter().map(|s| view! {
                                                <tr>
                                                    <td class="mono">{s.key.clone()}</td>
                                                    <td class="mono">{s.value.to_string()}</td>
                                                    <td>{if s.updated_at.timestamp() == 0 { "—".to_string() } else { fmt_dt(s.updated_at) }}</td>
                                                    <td>{setting_status(&s.key)}</td>
                                                </tr>
                                            }).collect_view()}
                                        </tbody>
                                    </table>
                                </div>
                            }.into_any()
                        }
                    }
                    Ok(None) => view! { <LoginPrompt/> }.into_any(),
                    Err(e) => view! { <ErrorNotice message=error_text(&e) on_retry=Callback::new(move |_| settings.refetch())/> }.into_any(),
                })}
            </Suspense>
            <div class="card">
                <h3 style="margin-top:0">{t_or("admin.i18n-overrides", "Text overrides")}</h3>
                <p style="font-size:var(--text-footnote);color:var(--c-label-secondary)">
                    {t_or("admin.i18n-overrides-hint", "Override individual strings without a release (applies to the given key and locale only).")}
                </p>
                {move || can_write.get().then(|| view! {
                    <form method="post" action="/admin/i18n-overrides">
                        <div class="form-grid">
                            <div class="field">
                                <label for="override-locale">{t_or("admin.i18n-overrides-locale", "Locale")}</label>
                                <select id="override-locale" name="locale" class="textfield" required>
                                    {iptv_i18n::I18n::supported_locales().into_iter().map(|l| {
                                        let sel = l == negotiated_locale();
                                        view! { <option value=l selected=sel>{iptv_i18n::locale_display_name(l)}</option> }
                                    }).collect_view()}
                                </select>
                            </div>
                            <TextField label=t_or("admin.i18n-overrides-key", "Key") name="key" required=true/>
                            <TextField label=t_or("admin.i18n-overrides-value", "Override value") name="value" required=true/>
                        </div>
                        <button class="btn btn-filled" type="submit">{t_or("admin.i18n-overrides-save", "Save override")}</button>
                    </form>
                })}
                <Suspense fallback=LoadingSkeleton>
                    {move || overrides.get().map(|res| match res {
                        Ok(Some(list)) => {
                            if list.is_empty() {
                                view! { <EmptyState title=t_or("admin.i18n-overrides-empty", "No overrides yet") icon="✎">{view! { <></> }}</EmptyState> }.into_any()
                            } else {
                                view! {
                                    <div class="table-wrap">
                                        <table class="admin-table sticky-actions">
                                            <thead><tr><th>{t_or("admin.i18n-overrides-locale", "Locale")}</th><th>{t_or("common.key", "Key")}</th><th>{t_or("admin.i18n-overrides-value", "Override value")}</th><th>{t_or("common.updated", "Updated")}</th><th>{t_or("common.actions", "Actions")}</th></tr></thead>
                                            <tbody>
                                                {list.into_iter().map(|o| {
                                                    let delete_action = format!("/admin/i18n-overrides/delete?locale={}&key={}", pct_encode(&o.locale), pct_encode(&o.key));
                                                    let override_label = format!("{} / {}", o.locale, o.key);
                                                    let delete_override_msg = t_args_or("admin.confirm-delete-i18n-override", &[("name", override_label.clone())], format!("Delete i18n override {override_label}? This cannot be undone."));
                                                    view! {
                                                        <tr>
                                                            <td class="mono">{o.locale.clone()}</td>
                                                            <td class="mono">{o.key.clone()}</td>
                                                            <td class="mono">{o.value.clone()}</td>
                                                            <td>{if o.updated_at.timestamp() == 0 { "—".to_string() } else { fmt_dt(o.updated_at) }}</td>
                                                            <td>
                                                                {move || can_write.get().then(|| view! {
                                                                    <form method="post" action=delete_action.clone() style="display:inline" on:submit=confirm_submit(delete_override_msg.clone())>
                                                                        <button class="btn btn-destructive" type="submit">{t_or("common.delete", "Delete")}</button>
                                                                    </form>
                                                                })}
                                                            </td>
                                                        </tr>
                                                    }
                                                }).collect_view()}
                                            </tbody>
                                        </table>
                                    </div>
                                }.into_any()
                            }
                        }
                        Ok(None) => view! { <LoginPrompt/> }.into_any(),
                        Err(e) => view! { <ErrorNotice message=error_text(&e) on_retry=Callback::new(move |_| overrides.refetch())/> }.into_any(),
                    })}
                </Suspense>
            </div>
        </AdminLayout>
    }
}

// ---------------------------------------------------------------------------
// WASM hydrate 入口（B4）
// ---------------------------------------------------------------------------

/// hydrate 入口：cargo-leptos 生成的 `/pkg/iptv-admin.js` 在加载后调用它，
/// 把 SSR 出来的 HTML 挂上交互（`#[server]` 函数的客户端存根、资源重取）。
/// 只在 hydrate 构建里编译；服务端构建不包含它。
#[cfg(feature = "hydrate")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn hydrate() {
    console_error_panic_hook::set_once();
    // N-F3：防重复提交（积分分发/新建用户/上传/同步等 POST 表单）。
    iptv_ui::install_submit_guard();
    leptos::mount::hydrate_body(App);
}

#[cfg(test)]
mod f42_tests {
    use super::normalize_datetime_local_value;

    #[test]
    fn datetime_local_value_normalization() {
        // F42-M3：浏览器省略 :00/.000 与 SSR 带秒形态判等。
        assert_eq!(
            normalize_datetime_local_value("2027-06-01T12:00:00"),
            "2027-06-01T12:00"
        );
        assert_eq!(
            normalize_datetime_local_value("2027-06-01T12:00:00.000"),
            "2027-06-01T12:00"
        );
        assert_eq!(
            normalize_datetime_local_value("2027-06-01T12:00"),
            "2027-06-01T12:00"
        );
        assert_eq!(
            normalize_datetime_local_value("2027-06-01T12:00:30.500"),
            "2027-06-01T12:00:30.5"
        );
        assert_eq!(normalize_datetime_local_value(""), "");
    }
}
