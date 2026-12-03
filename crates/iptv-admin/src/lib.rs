// M19：行内编辑表单把 view! 嵌套推过默认 128 层（编译器建议值），
// 代码生成阶段会报 queries overflow the depth limit。
#![recursion_limit = "256"]
//! 管理后台（开发文档 §5）：Leptos SSR 应用。
//!
//! - 路由（§5.1）：`/admin/login`、`/admin`、`/admin/users`、`/admin/tokens`、
//!   `/admin/channels`、`/admin/sources`、`/admin/groups`、`/admin/epg`、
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
    PlaylistSource, SourceGroupCount, StatsOverview, SyncDiff, SyncLog, SystemSetting, TokenStatus,
    UserStatus, UserToken,
};
// 只在服务端用（admin_get 解 Envelope）。
#[cfg(feature = "ssr")]
use iptv_dto::Envelope;
use iptv_ui::dpad::TvRemoteHint;
use iptv_ui::{fmt_dt, role_label, status_label, t_args_or, t_or, LanguageSwitcher, LocaleCtx};
use leptos::prelude::*;
use leptos_meta::{provide_meta_context, MetaTags, Title};
use leptos_router::components::{Route, Router, Routes};
use leptos_router::hooks::use_query_map;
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

/// 从 `Cookie:` 头取值。
pub fn cookie_value(header: &str, name: &str) -> Option<String> {
    header.split(';').find_map(|kv| {
        let mut it = kv.splitn(2, '=');
        match (it.next(), it.next()) {
            (Some(k), Some(v)) if k.trim() == name => Some(v.trim().to_string()),
            _ => None,
        }
    })
}

#[cfg(feature = "ssr")]
fn parts_cookie(name: &str) -> Option<String> {
    let parts = use_context::<axum::http::request::Parts>()?;
    let header = parts
        .headers
        .get(axum::http::header::COOKIE)?
        .to_str()
        .ok()?;
    cookie_value(header, name)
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
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

/// GET 后端接口；401 返回 `Ok(None)`（未登录）。
/// m22：转发浏览器的 `iptv_locale` Cookie 与 `Accept-Language`，API 的
/// 错误本地化中间件才能按管理员真实语言渲染 `env.message`（此前的
/// server fn 请求只带会话 Cookie，错误文案一律回退系统默认简体中文）。
#[cfg(feature = "ssr")]
async fn admin_get<T: DeserializeOwned>(path: &str) -> Result<Option<T>, String> {
    let url = format!("{}{path}", api_base());
    let mut req = http_client().get(&url);
    let mut cookie = String::new();
    if let Some(s) = parts_cookie("iptv_admin_sid") {
        cookie.push_str(&format!("iptv_admin_sid={s}"));
    }
    if let Some(l) = parts_cookie("iptv_locale") {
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
    let res = req.send().await.map_err(|e| e.to_string())?;
    if res.status() == reqwest::StatusCode::UNAUTHORIZED {
        return Ok(None);
    }
    let env: Envelope<T> = res.json().await.map_err(|e| e.to_string())?;
    if env.code != 0 {
        return Err(env.message);
    }
    Ok(env.data)
}

/// 当前登录管理员的角色（展示用，来自登录时写的 Cookie；服务端另行校验）。
#[derive(Debug, Clone)]
pub struct AdminRoleCtx(pub Option<AdminRole>);

pub fn admin_role() -> Option<AdminRole> {
    use_context::<AdminRoleCtx>().and_then(|c| c.0.clone())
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

/// v0.1.10（问题 6，细化）：Token 创建表单的用户下拉——取前 100 名用户
///（按 id 倒序），`q` 走服务端搜索（显示名/邮箱 LIKE）；用户量大时靠
/// 搜关键字过滤，不靠滚动找。
#[server(prefix = "/api/a")]
pub async fn admin_users_list(q: Option<String>) -> Result<Option<Paged<AppUser>>, ServerFnError> {
    let mut url = "/api/v1/admin/users?page=1&page_size=100".to_string();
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
pub async fn admin_tokens(
    page: u32,
    q: Option<String>,
) -> Result<Option<Paged<UserToken>>, ServerFnError> {
    let mut url = format!("/api/v1/admin/tokens?page={page}&page_size=20");
    if let Some(q) = q {
        if !q.is_empty() {
            url.push_str(&format!("&q={}", pct_encode(&q)));
        }
    }
    admin_get::<Paged<UserToken>>(&url)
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
pub async fn admin_source_logs(source_id: i64) -> Result<Option<Paged<SyncLog>>, ServerFnError> {
    admin_get::<Paged<SyncLog>>(&format!(
        "/api/v1/admin/sources/{source_id}/logs?page=1&page_size=20"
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
) -> Result<Option<Paged<AuditLog>>, ServerFnError> {
    let mut url = "/api/v1/admin/audit?page=1&page_size=50".to_string();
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
                <meta name="viewport" content="width=device-width, initial-scale=1"/>
                <meta name="referrer" content="no-referrer"/>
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
    // 角色仅作展示用（服务端校验）；Cookie 值形如 super_admin。
    let role = parts_cookie("iptv_admin_role").and_then(|r| match r.as_str() {
        "super_admin" => Some(AdminRole::SuperAdmin),
        "operator" => Some(AdminRole::Operator),
        "support" => Some(AdminRole::Support),
        "readonly" => Some(AdminRole::Readonly),
        _ => None,
    });
    provide_context(AdminRoleCtx(role));
    // m23：电视端在页面底部显示遥控用法提示。
    let is_tv = cookie_device() == "tv";
    view! {
        <Router>
            <TvRemoteHint is_tv=is_tv/>
            <Routes fallback=|| view! { <NotFoundPage/> }>
                <Route path=path!("/admin/login") view=LoginPage/>
                <Route path=path!("/admin") view=DashboardPage/>
                <Route path=path!("/admin/users") view=UsersPage/>
                <Route path=path!("/admin/tokens") view=TokensPage/>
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

/// 后台布局：左侧深色导航栏（可折叠）+ 顶部 Toolbar。
#[component]
fn AdminLayout(
    #[prop(into)] title: String,
    active: &'static str,
    children: Children,
) -> impl IntoView {
    let collapsed = RwSignal::new(false);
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
            t_or("admin.tokens", "Tokens"),
            "/admin/tokens",
            "⚿",
            active == "tokens",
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
    let role_text = admin_role()
        .map(|r| role_label(&format!("{:?}", r)))
        .unwrap_or_default();
    view! {
        <div class="app-shell">
            <Sidebar title=t_or("common.app-name", "IPTV Platform") items=items collapsed=collapsed.get() on_toggle=toggle/>
            <div class="app-main">
                <Toolbar title=title>
                    {(!role_text.is_empty()).then(|| view! { <Badge text=role_text.clone() tone=BadgeTone::Muted/> })}
                    <LanguageSwitcher action="/admin/locale" redirect_to="/admin"/>
                    <form method="post" action="/admin/logout" style="display:inline">
                        <button class="btn btn-plain" type="submit">{t_or("common.logout", "Sign out")}</button>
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

/// 操作结果提示（?saved=1 / ?error=…）。
#[component]
fn OpNotice() -> impl IntoView {
    let query = use_query_map();
    let saved = move || query.get().get("saved").is_some();
    let error = move || query.get().get("error").unwrap_or_default();
    view! {
        {move || saved().then(|| view! {
            <div class="notice notice-success" role="status">{t_or("common.saved", "Saved")}</div>
        })}
        {move || {
            let e = error();
            if e.is_empty() { view! { "" }.into_any() } else {
                view! { <div class="notice notice-error" role="alert">{e}</div> }.into_any()
            }
        }}
    }
}

fn page_of() -> u32 {
    use_query_map()
        .get()
        .get("page")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1)
}

fn q_of() -> Option<String> {
    use_query_map().get().get("q")
}

/// v0.1.10（问题 5）：频道页按分组筛选（查询参数 `group`）。
fn group_of() -> Option<String> {
    use_query_map().get().get("group")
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
        <div class="pagination">
            {if page > 1 {
                view! { <a class="btn btn-tinted" href=format!("{base}?page={}{}", page - 1, extra.clone())>{t_or("common.prev", "‹ Prev")}</a> }.into_any()
            } else {
                view! { "" }.into_any()
            }}
            <span>{t_args_or("common.pager", &[("page", page.to_string()), ("pages", total_pages.to_string()), ("total", total.to_string())], format!("{page} / {total_pages} · total {total}"))}</span>
            {if page < total_pages {
                view! { <a class="btn btn-tinted" href=format!("{base}?page={}{}", page + 1, extra)>{t_or("common.next", "Next ›")}</a> }.into_any()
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
    let query = use_query_map();
    let error = move || query.get().get("error").unwrap_or_default();
    view! {
        <div class="page">
            <div class="card glass" style="max-width:480px;margin:0 auto">
                <h1 style="font-size:var(--text-title1);margin-top:0">{t_or("admin.login-title", "Admin sign in")}</h1>
                {move || {
                    let e = error();
                    if e.is_empty() { view! { "" }.into_any() } else {
                        view! { <div class="notice notice-error" role="alert">{e}</div> }.into_any()
                    }
                }}
                <form method="post" action="/admin/login">
                    <TextField label=t_or("admin.username", "Username") name="username" required=true autocomplete="username"/>
                    <TextField label=t_or("admin.password", "Password") name="password" input_type="password" required=true autocomplete="current-password"/>
                    <TextField label=t_or("admin.totp", "TOTP code (if enabled)") name="totp_code" input_type="text" autocomplete="one-time-code"/>
                    <button class="btn btn-filled" type="submit" style="width:100%">{t_or("common.login", "Sign in")}</button>
                </form>
            </div>
        </div>
    }
}

/// `/admin` 仪表盘：在线用户、活跃会话、频道热度、同步状态、告警。
#[component]
fn DashboardPage() -> impl IntoView {
    let stats = Resource::new_blocking(|| (), |_| async move { admin_overview().await });
    view! {
        <AdminLayout title=t_or("admin.dashboard", "Dashboard") active="dashboard">
            <OpNotice/>
            <Suspense fallback=LoadingSkeleton>
                {move || stats.get().map(|res| match res {
                    Ok(Some(s)) => {
                        let sync = match s.last_sync_at {
                            Some(t) => format!("{} · {}", fmt_dt(t), s.last_sync_status.clone().unwrap_or_default()),
                            None => t_or("admin.never-synced", "Never synced"),
                        };
                        view! {
                            <div class="stat-grid">
                                <div class="stat-card"><div class="stat-value">{s.online_users}</div><div class="stat-label">{t_or("admin.online-users", "online users")}</div></div>
                                <div class="stat-card"><div class="stat-value">{s.active_sessions}</div><div class="stat-label">{t_or("admin.active-sessions", "active sessions")}</div></div>
                                <div class="stat-card"><div class="stat-value">{format!("{}/{}", s.available_channels, s.total_channels)}</div><div class="stat-label">{t_or("admin.available-total-channels", "available / total channels")}</div></div>
                                <div class="stat-card"><div class="stat-value">{format!("{}/{}", s.active_tokens, s.total_tokens)}</div><div class="stat-label">{t_or("admin.active-total-tokens", "active / total tokens")}</div></div>
                            </div>
                            <div class="card">
                                <h3 style="margin-top:0">{t_or("admin.sync-title", "Sync")}</h3>
                                <p>{sync}</p>
                                {if s.alerts.is_empty() {
                                    view! { <p style="color:var(--c-label-secondary)">{t_or("common.no-alerts", "No alerts")}</p> }.into_any()
                                } else {
                                    view! {
                                        <ul class="list">
                                            {s.alerts.into_iter().map(|a| view! { <li class="row"><span>{a}</span></li> }).collect_view()}
                                        </ul>
                                    }.into_any()
                                }}
                            </div>
                        }.into_any()
                    }
                    Ok(None) => view! { <LoginPrompt/> }.into_any(),
                    Err(e) => view! { <div class="notice notice-error" role="alert">{e.to_string()}</div> }.into_any(),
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
fn ExpiresAtField(#[prop(optional, into)] initial_rfc3339: Option<String>) -> impl IntoView {
    let input_ref = NodeRef::<leptos::html::Input>::new();
    #[cfg(not(feature = "ssr"))]
    Effect::new(move |_| {
        if let Some(input) = input_ref.get() {
            if let Some(utc) = input.get_attribute("data-utc") {
                if let Some(local) = utc_to_local_datetime(&utc) {
                    input.set_value(&local);
                }
                input.remove_attribute("data-utc").ok();
            }
        }
    });
    let (value, data_utc) = match &initial_rfc3339 {
        Some(rfc) => (fmt_datetime_local(rfc), rfc.clone()),
        None => (String::new(), String::new()),
    };
    view! {
        <div class="field">
            <label>{t_or("common.expires-at", "Expires at")}</label>
            <input
                class="textfield expires-local"
                type="datetime-local"
                name="expires_at"
                value=value
                data-utc=data_utc
                node_ref=input_ref
            />
        </div>
    }
}

/// UTC 的 RFC3339 → 展示时区（`DEFAULT_TIMEZONE`）的 `YYYY-MM-DDTHH:MM`
///（`datetime-local` 输入框的合法值格式）；解析失败时返回空串。
fn fmt_datetime_local(rfc3339: &str) -> String {
    let Ok(dt) = rfc3339.parse::<chrono::DateTime<chrono::Utc>>() else {
        return String::new();
    };
    let tz = iptv_i18n::I18n::parse_timezone(iptv_i18n::DEFAULT_TIMEZONE);
    dt.with_timezone(&tz).format("%Y-%m-%dT%H:%M").to_string()
}

/// UTC 的 RFC3339 → 浏览器本地时间的 `YYYY-MM-DDTHH:MM`（仅浏览器端）。
#[cfg(not(feature = "ssr"))]
fn utc_to_local_datetime(utc: &str) -> Option<String> {
    let d = js_sys::Date::new(&wasm_bindgen::JsValue::from_str(utc));
    if d.get_time().is_nan() {
        return None;
    }
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}",
        d.get_full_year() as i32,
        d.get_month() + 1,
        d.get_date(),
        d.get_hours(),
        d.get_minutes(),
    ))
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
/// 先跑原生校验（`form.submit()` 会绕过 `required` 等约束），再把
/// `datetime-local` 的本地时间换算成 UTC 的 RFC3339，放进新建的 hidden
/// 字段提交，同时摘掉可见输入的 `name`（避免重复字段）；空值提交空串
///（= 永不过期）。换算失败时原样提交，服务端会报 422（走现有错误页）。
fn expires_submit_handler(ev: web_sys::SubmitEvent) {
    #[cfg(not(feature = "ssr"))]
    {
        use wasm_bindgen::JsCast;
        use web_sys::{HtmlFormElement, HtmlInputElement};
        ev.prevent_default();
        let Some(form) = ev
            .target()
            .and_then(|t| t.dyn_into::<HtmlFormElement>().ok())
        else {
            return;
        };
        if !form.report_validity() {
            return;
        }
        if let Ok(Some(el)) = form.query_selector("input.expires-local") {
            if let Ok(input) = el.dyn_into::<HtmlInputElement>() {
                let value = input.value();
                let utc = if value.trim().is_empty() {
                    Some(String::new())
                } else {
                    local_to_utc_rfc3339(&value)
                };
                if let Some(utc) = utc {
                    if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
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
        form.submit();
    }
    #[cfg(feature = "ssr")]
    let _ = ev;
}

/// “允许的分组”下拉多选（问题 4，细化：下拉里勾选一个或多个分组，
/// 而不是一排复选框占满表单）。原生 `<details>` 下拉，hydrate 前后都
/// 能开合；里面的复选框按 `name` 多值提交，后端（main.rs）按 `Vec<String>` 收。
/// `label` 由调用方传已翻译的文案（字面量 `t_or`，供 i18n-check 扫描）；
/// `field_name` 缺省 `allowed_groups`（Token 表单），套餐表单传
/// `channel_groups`。尚无分组时显示提示（去「分组」页创建或先同步订阅源）。
/// 摘要行显示已选分组名（无选择时显示占位）；hydrate 后勾选变化会实时
/// 更新摘要（`selected_sig`），无 hydrate 时摘要保持初值、提交仍正确。
#[component]
fn AllowedGroupsField(
    groups: Vec<ChannelGroup>,
    selected: Vec<String>,
    #[prop(into)] label: String,
    #[prop(default = "allowed_groups")] field_name: &'static str,
) -> impl IntoView {
    let selected_sig = RwSignal::new(selected.clone());
    let on_toggle = move |ev: web_sys::Event| {
        let name = leptos::tachys::dom::event_target_value(&ev);
        let checked = leptos::tachys::dom::event_target_checked(&ev);
        selected_sig.update(|sel| {
            if checked {
                if !sel.contains(&name) {
                    sel.push(name);
                }
            } else {
                sel.retain(|v| v != &name);
            }
        });
    };
    view! {
        <div class="field">
            <span>{label}</span>
            {if groups.is_empty() {
                view! { <p style="font-size:var(--text-footnote);color:var(--c-label-secondary)">{t_or("admin.no-groups-hint", "No groups yet. Sync a subscription or create one on the Groups page first.")}</p> }.into_any()
            } else {
                view! {
                    <details style="border:1px solid var(--c-separator);border-radius:8px;padding:8px 12px">
                        <summary style="cursor:pointer;list-style:none">{move || {
                            let sel = selected_sig.get();
                            if sel.is_empty() {
                                t_or("admin.select-groups", "Select groups")
                            } else {
                                sel.join(", ")
                            }
                        }}</summary>
                        <div style="display:flex;flex-direction:column;gap:8px;margin-top:8px;max-height:240px;overflow-y:auto">
                            {groups.into_iter().map(|g| {
                                let checked = selected.contains(&g.name);
                                view! {
                                    <label style="display:flex;gap:6px;align-items:center">
                                        <input type="checkbox" name=field_name value=g.name.clone() checked=checked on:change=on_toggle/>
                                        {g.name}
                                    </label>
                                }
                            }).collect_view()}
                        </div>
                    </details>
                }.into_any()
            }}
        </div>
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
    groups_list: Vec<ChannelGroup>,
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
                    view! {
                        <form method="post" action=format!("/admin/channels/{cid}/update")>
                            <div class="form-grid">
                                <div class="field"><label>{t_or("common.name", "Name")}</label><input class="textfield" name="name" value=ch_name.clone()/></div>
                                <GroupSelect groups=groups_list.clone() id=format!("group-select-{cid}") current=ch_group.clone()/>
                                <div class="field"><label>{t_or("common.play-url", "Play URL")}</label><input class="textfield" name="play_url" value=play/></div>
                                <div class="field"><label>{t_or("common.backup-url", "Backup URL")}</label><input class="textfield" name="backup_url" value=backup/></div>
                                <div class="field"><label>{t_or("common.status", "Status")}</label>
                                    <select name="status" class="textfield">
                                        <option value="active" selected=is_active>{t_or("common.status-active", "Active")}</option>
                                        <option value="disabled" selected=!is_active>{t_or("common.status-disabled", "Disabled")}</option>
                                    </select>
                                </div>
                            </div>
                            <button class="btn" type="submit">{t_or("common.save", "Save")}</button>
                        </form>
                    }.into_any()
                }
                Ok(None) => view! { <LoginPrompt/> }.into_any(),
                Err(e) => view! { <div class="notice notice-error" role="alert">{e.to_string()}</div> }.into_any(),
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
    view! {
        <div class="field">
            <label for=id.clone()>{t_or("common.plan", "Plan")}</label>
            <select id=id name="plan_id" class="textfield">
                <option value="" selected=current.is_none()>{t_or("admin.no-plan", "No plan")}</option>
                {plans.into_iter().map(|p| {
                    let selected = Some(p.id) == current;
                    view! { <option value=p.id.to_string() selected=selected>{p.name}</option> }
                }).collect_view()}
            </select>
            {if empty {
                view! { <p style="font-size:var(--text-footnote);color:var(--c-label-secondary)">{t_or("admin.no-plans-hint", "No plans yet. Create one on the Plans page first.")}</p> }.into_any()
            } else {
                view! { "" }.into_any()
            }}
        </div>
    }
}

/// 用户下拉（问题 6，细化：可搜索）：只显示用户名 `display_name`（不出现
/// ID 数字；重名时括号里补邮箱区分），提交 `user_id`。
/// 搜索走服务端 `q`（`GET /api/v1/admin/users?q=`，按显示名/邮箱 LIKE）：
/// 搜索框是独立的 GET 表单（在创建表单之外，避免表单嵌套），提交后本页
/// 按 `user_q` 重载下拉选项；不搜时显示前 100 名用户（按 id 倒序）。
/// 占位选项 `value=""` + `required`：未选用户时浏览器拦截提交。
#[component]
fn UserSelect(users: Vec<AppUser>, #[prop(optional)] current: Option<i64>) -> impl IntoView {
    view! {
        <div class="field">
            <label for="user-select">{t_or("common.user", "User")}</label>
            <select id="user-select" name="user_id" class="textfield" required=true>
                <option value="" disabled selected=current.is_none()>{t_or("admin.select-user", "Select user")}</option>
                {users.into_iter().map(|u| {
                    let selected = Some(u.id) == current;
                    let label = match &u.email {
                        Some(e) if !e.trim().is_empty() => format!("{} ({})", u.display_name, e),
                        _ => u.display_name.clone(),
                    };
                    view! { <option value=u.id.to_string() selected=selected>{label}</option> }
                }).collect_view()}
            </select>
        </div>
    }
}

/// `/admin/users` 用户列表与详情、启停、套餐调整、语言（§5.1）。
#[component]
fn UsersPage() -> impl IntoView {
    let page = page_of();
    let q = q_of();
    let q_res = q.clone();
    let users = Resource::new_blocking(
        move || (page, q_res.clone()),
        |(p, q)| async move { admin_users(p, q).await },
    );
    // 问题 6：新建/编辑表单的套餐下拉共用同一套餐列表。
    let plans = Resource::new_blocking(|| (), |_| async move { admin_plans().await });
    let can_write = admin_role().map(|r| r.can_write_users()).unwrap_or(false);
    view! {
        <AdminLayout title=t_or("admin.users", "Users") active="users">
            <OpNotice/>
            <form method="get" action="/admin/users" style="display:flex;gap:8px;margin-bottom:12px">
                <SearchField value=q.clone().unwrap_or_default() placeholder=t_or("common.search", "Search")/>
                <button class="btn btn-tinted" type="submit">{t_or("common.search", "Search")}</button>
            </form>
            {can_write.then(|| view! {
                <div class="card">
                    <h3 style="margin-top:0">{t_or("admin.create-user", "Create user")}</h3>
                    <form method="post" action="/admin/users">
                        <div class="form-grid">
                            <TextField label=t_or("portal.display-name", "Display name") name="display_name" required=true/>
                            <TextField label=t_or("common.email", "Email") name="email" input_type="email"/>
                            <TextField label=t_or("common.phone", "Phone") name="phone"/>
                            <Suspense fallback=LoadingSkeleton>
                                {move || plans.get().map(|res| match res {
                                    Ok(Some(list)) => view! { <PlanSelect plans=list current=None/> }.into_any(),
                                    Ok(None) => view! { "" }.into_any(),
                                    Err(e) => view! { <div class="notice notice-error" role="alert">{e.to_string()}</div> }.into_any(),
                                })}
                            </Suspense>
                            <div class="field">
                                <label for="locale-select">{t_or("common.language", "Language")}</label>
                                <select id="locale-select" name="locale" class="textfield">
                                    {iptv_i18n::I18n::supported_locales().into_iter().map(|l| {
                                        let sel = l == iptv_i18n::DEFAULT_LOCALE;
                                        view! { <option value=l selected=sel>{iptv_i18n::locale_display_name(l)}</option> }
                                    }).collect_view()}
                                </select>
                            </div>
                            <TextField label=t_or("common.remark", "Remark") name="remark"/>
                            // v0.1.11：新建用户时明确设置的初始积分（留空即 0；
                            // 自助注册按 `default_registration_points` 设置发分）。
                            <TextField label=t_or("admin.points-balance", "Points balance") name="points_balance" input_type="number"/>
                        </div>
                        <button class="btn btn-filled" type="submit">{t_or("common.save", "Save")}</button>
                    </form>
                </div>
                // v0.1.11：批量分发积分——给全部用户各加指定点数（不是只当前页）。
                <div class="card">
                    <h3 style="margin-top:0">{t_or("admin.points-distribute", "Distribute points to all users")}</h3>
                    <p style="font-size:var(--text-footnote);color:var(--c-label-secondary)">{t_or("admin.points-distribute-hint", "Add the given points to every user (not just the current page).")}</p>
                    <form method="post" action="/admin/users/points/distribute">
                        <div class="form-grid">
                            <TextField label=t_or("admin.points-amount", "Points to distribute") name="amount" input_type="number" required=true/>
                        </div>
                        <button class="btn btn-filled" type="submit">{t_or("common.save", "Save")}</button>
                    </form>
                </div>
            })}
            <Suspense fallback=LoadingSkeleton>
                {move || users.get().map(|res| match res {
                    Ok(Some(paged)) => {
                        let total = paged.total;
                        if paged.items.is_empty() {
                            view! { <EmptyState title=t_or("admin.no-users", "No users") icon="☺">{view! { <></> }}</EmptyState> }.into_any()
                        } else {
                            view! {
                                <div class="table-wrap">
                                    <table class="admin-table">
                                        <thead><tr><th>{t_or("common.id", "ID")}</th><th>{t_or("common.name", "Name")}</th><th>{t_or("common.email", "Email")}</th><th>{t_or("admin.points-balance", "Points balance")}</th><th>{t_or("common.status", "Status")}</th><th>{t_or("common.locale", "Locale")}</th><th>{t_or("common.expires", "Expires")}</th><th>{t_or("common.actions", "Actions")}</th></tr></thead>
                                        <tbody>
                                            {paged.items.into_iter().map(|u| {
                                                let uid = u.id;
                                                let display_name = u.display_name.clone();
                                                let remark = u.remark.clone().unwrap_or_default();
                                                let plan_id = u.plan_id;
                                                let expires_at = u.expires_at.map(|d| d.to_rfc3339());
                                                let status = u.status.clone();
                                                // v0.1.11：积分余额（编辑表单里改绝对值，保存即落库）。
                                                let points_balance = u.points_balance;
                                                let plans_list = plans.get().and_then(|r| r.ok()).flatten().unwrap_or_default();
                                                view! {
                                                    <tr>
                                                        <td>{u.id}</td>
                                                        <td>{u.display_name}</td>
                                                        <td>{u.email.unwrap_or_default()}</td>
                                                        <td>{points_balance}</td>
                                                        <td>{status_label(&format!("{:?}", u.status))}</td>
                                                        <td>{iptv_i18n::locale_display_name(&u.locale)}</td>
                                                        <td>{u.expires_at.map(fmt_dt).unwrap_or_default()}</td>
                                                        <td>
                                                            {can_write.then(|| view! {
                                                                <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-start">
                                                                    <details>
                                                                        <summary>{t_or("admin.edit-user", "Edit user")}</summary>
                                                                        <form method="post" action=format!("/admin/users/{uid}/update") on:submit=expires_submit_handler>
                                                                            <div class="form-grid">
                                                                                <div class="field"><label>{t_or("portal.display-name", "Display name")}</label><input class="textfield" name="display_name" value=display_name/></div>
                                                                                <div class="field"><label>{t_or("common.remark", "Remark")}</label><input class="textfield" name="remark" value=remark/></div>
                                                                                <div class="field"><label>{t_or("admin.points-balance", "Points balance")}</label><input class="textfield" type="number" name="points_balance" value=points_balance.to_string()/></div>
                                                                                <PlanSelect plans=plans_list current=plan_id id=format!("plan-select-{uid}")/>
                                                                                <div class="field"><label>{t_or("common.status", "Status")}</label><select name="status" class="textfield"><option value="active" selected=status == UserStatus::Active>{status_label("Active")}</option><option value="suspended" selected=status == UserStatus::Suspended>{status_label("Suspended")}</option><option value="expired" selected=status == UserStatus::Expired>{status_label("Expired")}</option></select></div>
                                                                                <ExpiresAtField initial_rfc3339=expires_at.clone().unwrap_or_default()/>
                                                                            </div>
                                                                            <button class="btn" type="submit">{t_or("common.save", "Save")}</button>
                                                                        </form>
                                                                    </details>
                                                                    <form method="post" action=format!("/admin/users/{uid}/delete") style="display:inline">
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
                                <Pager page=page total=total page_size=20 base="/admin/users".to_string()/>
                            }.into_any()
                        }
                    }
                    Ok(None) => view! { <LoginPrompt/> }.into_any(),
                    Err(e) => view! { <div class="notice notice-error" role="alert">{e.to_string()}</div> }.into_any(),
                })}
            </Suspense>
        </AdminLayout>
    }
}

/// `/admin/tokens` Token 管理（§5.1/§5.2：创建、禁用、并发数、有效期、
/// 频道授权、生成登录链接/二维码）。
#[component]
fn TokensPage() -> impl IntoView {
    let page = page_of();
    let q = q_of();
    let q_res = q.clone();
    let tokens = Resource::new_blocking(
        move || (page, q_res.clone()),
        |(p, q)| async move { admin_tokens(p, q).await },
    );
    // 问题 6（细化）：Token 创建表单的用户下拉可搜索——`user_q` 走服务端
    // 搜索（显示名/邮箱 LIKE），下拉只显示用户名（不出现 ID 数字）。
    let user_q = use_query_map().get().get("user_q");
    let user_q_res = user_q.clone();
    let users_list = Resource::new_blocking(
        move || user_q_res.clone(),
        |q| async move { admin_users_list(q).await },
    );
    // 问题 4：创建/编辑表单的分组复选框共用同一分组列表。
    let groups = Resource::new_blocking(|| (), |_| async move { admin_groups().await });
    let can_write = admin_role().map(|r| r.can_write_tokens()).unwrap_or(false);
    view! {
        <AdminLayout title=t_or("admin.tokens", "Tokens") active="tokens">
            <OpNotice/>
            <form method="get" action="/admin/tokens" style="display:flex;gap:8px;margin-bottom:12px">
                <SearchField value=q.clone().unwrap_or_default() placeholder=t_or("common.search", "Search")/>
                <button class="btn btn-tinted" type="submit">{t_or("common.search", "Search")}</button>
            </form>
            {can_write.then(|| view! {
                <div class="card">
                    <h3 style="margin-top:0">{t_or("admin.create-token", "Create Token")}</h3>
                    <p style="font-size:var(--text-footnote);color:var(--c-label-secondary)">{t_or("admin.plaintext-token-once", "The plaintext Token is shown only once after creation.")}</p>
                    <form method="get" action="/admin/tokens" style="display:flex;gap:8px;margin-bottom:12px">
                        <SearchField value=user_q.clone().unwrap_or_default() name="user_q" placeholder=t_or("admin.search-user", "Search user by name or email")/>
                        <input type="hidden" name="page" value=page.to_string()/>
                        <input type="hidden" name="q" value=q.clone().unwrap_or_default()/>
                        <button class="btn btn-tinted" type="submit">{t_or("common.search", "Search")}</button>
                    </form>
                    <form method="post" action="/admin/tokens" on:submit=expires_submit_handler>
                        <div class="form-grid">
                            <Suspense fallback=LoadingSkeleton>
                                {move || users_list.get().map(|res| match res {
                                    Ok(Some(paged)) => view! { <UserSelect users=paged.items/> }.into_any(),
                                    Ok(None) => view! { "" }.into_any(),
                                    Err(e) => view! { <div class="notice notice-error" role="alert">{e.to_string()}</div> }.into_any(),
                                })}
                            </Suspense>
                            <TextField label=t_or("common.name", "Name") name="name" required=true/>
                            <TextField label=t_or("common.device-type", "Device type") name="device_type" value="android_tv"/>
                            <TextField label=t_or("common.max-concurrent-sessions", "Max concurrent sessions") name="max_concurrent_sessions" input_type="number" value="2"/>
                            <TextField label=t_or("common.max-bound-devices", "Max bound devices") name="max_bound_devices" input_type="number" value="3"/>
                            <ExpiresAtField/>
                            <div class="field">
                                <label for="locale-select">{t_or("common.language", "Language")}</label>
                                <select id="locale-select" name="locale" class="textfield">
                                    {iptv_i18n::I18n::supported_locales().into_iter().map(|l| {
                                        let sel = l == iptv_i18n::DEFAULT_LOCALE;
                                        view! { <option value=l selected=sel>{iptv_i18n::locale_display_name(l)}</option> }
                                    }).collect_view()}
                                </select>
                            </div>
                            <Suspense fallback=LoadingSkeleton>
                                {move || groups.get().map(|res| match res {
                                    Ok(Some(list)) => view! { <AllowedGroupsField groups=list selected=vec![] label=t_or("common.allowed-groups", "Allowed groups")/> }.into_any(),
                                    Ok(None) => view! { "" }.into_any(),
                                    Err(e) => view! { <div class="notice notice-error" role="alert">{e.to_string()}</div> }.into_any(),
                                })}
                            </Suspense>
                            <TextField label=t_or("common.max-quality", "Max quality") name="max_quality" value="1080p"/>
                        </div>
                        <div style="margin-bottom:12px">
                            <Toggle label=t_or("common.catchup", "Catchup") name="catchup" checked=true/>
                            <Toggle label=t_or("common.recording", "Recording") name="recording"/>
                        </div>
                        <button class="btn btn-filled" type="submit">{t_or("common.save", "Save")}</button>
                    </form>
                </div>
            })}
            <Suspense fallback=LoadingSkeleton>
                {move || tokens.get().map(|res| match res {
                    Ok(Some(paged)) => {
                        let total = paged.total;
                        // 问题 4：编辑表单的分组复选框用同一列表；未就绪时先按空列表
                        // 渲染（Suspense 会等两份资源就绪后重渲染，见 TokensPage 注释）。
                        let groups_list = groups.get().and_then(|r| r.ok()).flatten().unwrap_or_default();
                        if paged.items.is_empty() {
                            view! { <EmptyState title=t_or("admin.no-tokens", "No tokens") icon="⚿">{view! { <></> }}</EmptyState> }.into_any()
                        } else {
                            view! {
                                <div class="table-wrap">
                                    <table class="admin-table">
                                        <thead><tr><th>{t_or("common.id", "ID")}</th><th>{t_or("common.prefix", "Prefix")}</th><th>{t_or("common.name", "Name")}</th><th>{t_or("common.device", "Device")}</th><th>{t_or("common.concurrent", "Concurrent")}</th><th>{t_or("common.devices", "Devices")}</th><th>{t_or("common.status", "Status")}</th><th>{t_or("common.expires", "Expires")}</th><th>{t_or("common.actions", "Actions")}</th></tr></thead>
                                        <tbody>
                                            {paged.items.into_iter().map(|t| {
                                                let tid = t.id;
                                                let tok_name = t.name.clone();
                                                let tok_groups = t.allowed_groups.clone();
                                                let tok_expires = t.expires_at.map(|d| d.to_rfc3339());
                                                let tok_status = t.status.clone();
                                                let groups_list = groups_list.clone();
                                                view! {
                                                    <tr>
                                                        <td>{t.id}</td>
                                                        <td class="mono">{t.token_prefix}</td>
                                                        <td>{t.name}</td>
                                                        <td>{t.device_type.unwrap_or_default()}</td>
                                                        <td>{t.max_concurrent_sessions}</td>
                                                        <td>{t.max_bound_devices}</td>
                                                        <td>{status_label(&format!("{:?}", t.status))}</td>
                                                        <td>{t.expires_at.map(fmt_dt).unwrap_or_default()}</td>
                                                        <td>
                                                            <form method="post" action=format!("/admin/tokens/{tid}/ticket") style="display:inline">
                                                                <button class="btn btn-tinted" type="submit">{t_or("admin.login-link", "login link")}</button>
                                                            </form>
                                                            " "
                                                            <form method="post" action=format!("/admin/tokens/{tid}/revoke") style="display:inline">
                                                                <button class="btn btn-destructive" type="submit">{t_or("admin.revoke-sessions", "revoke sessions")}</button>
                                                            </form>
                                                            {can_write.then(|| view! {
                                                                <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-start">
                                                                    <details>
                                                                        <summary>{t_or("admin.edit-token", "Edit Token")}</summary>
                                                                        <form method="post" action=format!("/admin/tokens/{tid}/update") on:submit=expires_submit_handler>
                                                                            <div class="form-grid">
                                                                                <div class="field"><label>{t_or("common.name", "Name")}</label><input class="textfield" name="name" value=tok_name/></div>
                                                                                <div class="field"><label>{t_or("common.max-concurrent-sessions", "Max concurrent sessions")}</label><input class="textfield" name="max_concurrent_sessions" type="number" value=t.max_concurrent_sessions.to_string()/></div>
                                                                                <div class="field"><label>{t_or("common.max-bound-devices", "Max bound devices")}</label><input class="textfield" name="max_bound_devices" type="number" value=t.max_bound_devices.to_string()/></div>
                                                                                <div class="field"><label>{t_or("common.status", "Status")}</label><select name="status" class="textfield"><option value="active" selected=tok_status == TokenStatus::Active>{status_label("Active")}</option><option value="disabled" selected=tok_status == TokenStatus::Disabled>{status_label("Disabled")}</option><option value="expired" selected=tok_status == TokenStatus::Expired>{status_label("Expired")}</option></select></div>
                                                                                <ExpiresAtField initial_rfc3339=tok_expires.clone().unwrap_or_default()/>
                                                                                <AllowedGroupsField groups=groups_list selected=tok_groups label=t_or("common.allowed-groups", "Allowed groups")/>
                                                                            </div>
                                                                            <button class="btn" type="submit">{t_or("common.save", "Save")}</button>
                                                                        </form>
                                                                    </details>
                                                                    <form method="post" action=format!("/admin/tokens/{tid}/delete") style="display:inline">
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
                                <Pager page=page total=total page_size=20 base="/admin/tokens".to_string()/>
                            }.into_any()
                        }
                    }
                    Ok(None) => view! { <LoginPrompt/> }.into_any(),
                    Err(e) => view! { <div class="notice notice-error" role="alert">{e.to_string()}</div> }.into_any(),
                })}
            </Suspense>
        </AdminLayout>
    }
}

/// `/admin/channels` 频道管理（问题 5 新版）：按分组筛选、行复选框 + 全选 +
/// 批量划组/批量删除（服务端按筛选执行）、行内编辑（名称/分组/播放链接/
/// 备用链接/状态，端点懒加载）、从订阅导入分组。
#[component]
fn ChannelsPage() -> impl IntoView {
    let page = page_of();
    let q = q_of();
    let group = group_of();
    let q_res = q.clone();
    let group_res = group.clone();
    let channels = Resource::new_blocking(
        move || (page, q_res.clone(), group_res.clone()),
        |(p, q, g)| async move { admin_channels(p, q, g).await },
    );
    // 问题 5：创建/编辑/批量/导入表单的分组下拉共用同一分组列表。
    let groups = Resource::new_blocking(|| (), |_| async move { admin_groups().await });
    // 导入卡片的源下拉。
    let sources = Resource::new_blocking(|| (), |_| async move { admin_sources().await });
    // 导入卡片选中的源（查询参数 `import_source`；`Memo` 是 Copy，
    // 该闭包可在 Resource 源与视图里复用）。
    let query = use_query_map();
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
    let can_write = admin_role()
        .map(|r| r.can_write_channels())
        .unwrap_or(false);
    // 翻页保留筛选参数（值已编码；`Pager` 的 `extra_query` 追加在 `?page=N` 后）。
    let extra_query = {
        let mut parts = Vec::new();
        if let Some(g) = group.clone().filter(|g| !g.is_empty()) {
            parts.push(format!("&group={}", pct_encode(&g)));
        }
        if let Some(q) = q.clone().filter(|q| !q.is_empty()) {
            parts.push(format!("&q={}", pct_encode(&q)));
        }
        parts.concat()
    };
    // 各闭包各用一份筛选条件 clone：`group`/`q` 是 `Option<String>`（非
    // Copy），搜索表单、导入卡片、批量栏的 `move` 闭包各 move 一份，
    // 互不抢原值。
    let group_filter = group.clone();
    let group_import = group.clone();
    let q_import = q.clone();
    let group_batch = group.clone();
    let q_batch = q.clone();
    // 全选框（hydrate 增强）：切换本页全部行复选框；无 hydrate 时不工作，
    // 但 scope=filtered 的“当前筛选的全部台”仍覆盖“指定某个分组”。
    let toggle_all = move |ev: web_sys::Event| {
        let checked = leptos::tachys::dom::event_target_checked(&ev);
        #[cfg(not(feature = "ssr"))]
        {
            use wasm_bindgen::JsCast;
            if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
                if let Ok(list) = doc.query_selector_all("input.batch-channel-check") {
                    for i in 0..list.length() {
                        if let Some(el) = list.item(i) {
                            if let Ok(input) = el.dyn_into::<web_sys::HtmlInputElement>() {
                                input.set_checked(checked);
                            }
                        }
                    }
                }
            }
        }
        let _ = checked;
    };
    view! {
        <AdminLayout title=t_or("admin.channels", "Channels") active="channels">
            <OpNotice/>
            <form method="get" action="/admin/channels" style="display:flex;gap:8px;margin-bottom:12px;flex-wrap:wrap">
                <SearchField value=q.clone().unwrap_or_default() placeholder=t_or("common.search", "Search")/>
                <Suspense fallback=LoadingSkeleton>
                    {move || groups.get().map(|res| match res {
                        Ok(Some(list)) => {
                            let current_group = group_filter.clone().unwrap_or_default();
                            view! {
                                <select name="group" class="textfield" style="width:auto">
                                    <option value="" selected=current_group.is_empty()>{t_or("admin.all-groups", "All groups")}</option>
                                    {list.into_iter().map(|g| {
                                        let selected = g.name == current_group;
                                        view! { <option value=g.name.clone() selected=selected>{g.name.clone()}</option> }
                                    }).collect_view()}
                                </select>
                            }.into_any()
                        }
                        Ok(None) => view! { "" }.into_any(),
                        Err(e) => view! { <div class="notice notice-error" role="alert">{e.to_string()}</div> }.into_any(),
                    })}
                </Suspense>
                <button class="btn btn-tinted" type="submit">{t_or("common.search", "Search")}</button>
            </form>
            {can_write.then(|| view! {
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
                                    Err(e) => view! { <div class="notice notice-error" role="alert">{e.to_string()}</div> }.into_any(),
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
            {can_write.then(|| view! {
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
                                        <input type="hidden" name="group" value=group_import.clone().unwrap_or_default()/>
                                        <input type="hidden" name="q" value=q_import.clone().unwrap_or_default()/>
                                        <button class="btn btn-tinted" type="submit">{t_or("admin.view-groups", "View groups")}</button>
                                    </form>
                                    {match src_synced {
                                        None if selected.is_none() => view! { <p style="font-size:var(--text-footnote);color:var(--c-label-secondary)">{t_or("admin.import-groups-hint", "Pick a source above to see the groups it contains.")}</p> }.into_any(),
                                        None => view! { <div class="notice notice-error" role="alert">{t_or("admin.source-not-found", "Source not found")}</div> }.into_any(),
                                        Some((_, false)) => view! { <p style="font-size:var(--text-footnote);color:var(--c-label-secondary)">{t_or("admin.source-not-synced", "This source has not been synced yet. Sync it on the Sources page first.")}</p> }.into_any(),
                                        Some((sid, true)) => {
                                            view! {
                                                <Suspense fallback=LoadingSkeleton>
                                                    {move || import_groups.get().map(|res| match res {
                                                        Ok(Some(glist)) => {
                                                            if glist.is_empty() {
                                                                view! { <p style="font-size:var(--text-footnote);color:var(--c-label-secondary)">{t_or("admin.no-source-groups", "This source has no groups.")}</p> }.into_any()
                                                            } else {
                                                                let groups_list = groups.get().and_then(|r| r.ok()).flatten().unwrap_or_default();
                                                                view! {
                                                                    <form method="post" action="/admin/channels/import-groups">
                                                                        <input type="hidden" name="source_id" value=sid.to_string()/>
                                                                        <div class="table-wrap">
                                                                            <table class="admin-table">
                                                                                <thead><tr><th></th><th>{t_or("common.group", "Group")}</th><th>{t_or("admin.channel-count", "Channels")}</th><th>{t_or("admin.target-group", "Target group")}</th></tr></thead>
                                                                                <tbody>
                                                                                    {glist.into_iter().enumerate().map(|(i, g)| {
                                                                                        let gname = g.group_title.clone();
                                                                                        view! {
                                                                                            <tr>
                                                                                                <td><input type="checkbox" name="groups" value=gname.clone()/></td>
                                                                                                <td>{g.group_title.clone()}<input type="hidden" name="all_groups" value=gname/></td>
                                                                                                <td>{g.count}</td>
                                                                                                <td><GroupSelect groups=groups_list.clone() id=format!("import-target-{i}") current=g.group_title.clone() field_name="targets".to_string() hide_label=true/></td>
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
                                                        Err(e) => view! { <div class="notice notice-error" role="alert">{e.to_string()}</div> }.into_any(),
                                                    })}
                                                </Suspense>
                                            }.into_any()
                                        }
                                    }}
                                }.into_any()
                            }
                            Ok(None) => view! { <LoginPrompt/> }.into_any(),
                            Err(e) => view! { <div class="notice notice-error" role="alert">{e.to_string()}</div> }.into_any(),
                        })}
                    </Suspense>
                </div>
            })}
            <Suspense fallback=LoadingSkeleton>
                {move || channels.get().map(|res| match res {
                    Ok(Some(paged)) => {
                        let total = paged.total;
                        // 问题 5：编辑表单的分组下拉用同一列表；未就绪时先按空列表
                        // 渲染（现值仍保留为可选项，见 GroupSelect）。
                        let groups_list = groups.get().and_then(|r| r.ok()).flatten().unwrap_or_default();
                        if paged.items.is_empty() {
                            view! { <EmptyState title=t_or("admin.no-channels", "No channels") icon="▤">{view! { <></> }}</EmptyState> }.into_any()
                        } else {
                            view! {
                                {can_write.then(|| view! {
                                    <form id="batch-form" method="post" action="/admin/channels/batch-move" style="display:flex;gap:8px;align-items:flex-end;flex-wrap:wrap;margin-bottom:12px">
                                        <Suspense fallback=LoadingSkeleton>
                                            {move || groups.get().map(|res| match res {
                                                Ok(Some(list)) => view! { <GroupSelect groups=list id="batch-target-group".to_string() current="".to_string() field_name="target_group".to_string() label=t_or("admin.target-group", "Target group")/> }.into_any(),
                                                Ok(None) => view! { "" }.into_any(),
                                                Err(e) => view! { <div class="notice notice-error" role="alert">{e.to_string()}</div> }.into_any(),
                                            })}
                                        </Suspense>
                                        <div class="field">
                                            <span>{t_or("admin.batch-scope", "Scope")}</span>
                                            <div style="display:flex;gap:12px">
                                                <label style="display:flex;gap:6px;align-items:center"><input type="radio" name="scope" value="ids" checked/> {t_or("admin.batch-scope-ids", "Selected channels only")}</label>
                                                <label style="display:flex;gap:6px;align-items:center"><input type="radio" name="scope" value="filtered"/> {t_or("admin.batch-scope-filtered", "All channels in current filter")}</label>
                                            </div>
                                        </div>
                                        <input type="hidden" name="group" value=group_batch.clone().unwrap_or_default()/>
                                        <input type="hidden" name="q" value=q_batch.clone().unwrap_or_default()/>
                                        <button class="btn btn-filled" type="submit">{t_or("admin.batch-move", "Move to group")}</button>
                                        <button class="btn btn-destructive" type="submit" formaction="/admin/channels/batch-delete">{t_or("admin.batch-delete", "Delete selected")}</button>
                                    </form>
                                })}
                                <div class="table-wrap">
                                    <table class="admin-table">
                                        <thead><tr><th><input type="checkbox" on:change=toggle_all aria-label=t_or("admin.select-all", "Select all")/></th><th>{t_or("common.id", "ID")}</th><th>{t_or("common.tvg-id", "tvg-id")}</th><th>{t_or("common.name", "Name")}</th><th>{t_or("common.group", "Group")}</th><th>{t_or("common.status", "Status")}</th><th>{t_or("common.available", "Available")}</th><th>{t_or("common.actions", "Actions")}</th></tr></thead>
                                        <tbody>
                                            {paged.items.into_iter().map(|c| {
                                                let cid = c.id;
                                                let ch_name = c.name.clone();
                                                let ch_group = c.group_title.clone().unwrap_or_default();
                                                let ch_status = c.status.clone();
                                                let groups_list = groups_list.clone();
                                                let opened = RwSignal::new(false);
                                                view! {
                                                    <tr>
                                                        <td><input type="checkbox" form="batch-form" name="channel_ids" value=cid.to_string() class="batch-channel-check"/></td>
                                                        <td>{c.id}</td>
                                                        <td class="mono">{c.tvg_id.unwrap_or_default()}</td>
                                                        <td>{c.name}</td>
                                                        <td>{c.group_title.unwrap_or_default()}</td>
                                                        <td>{status_label(&format!("{:?}", c.status))}</td>
                                                        <td>{c.last_available.map(|b| if b { "●".to_string() } else { "○".to_string() }).unwrap_or_default()}</td>
                                                        <td>
                                                            {can_write.then(|| view! {
                                                                <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-start">
                                                                    <details>
                                                                        <summary on:click=move |_| opened.set(true)>{t_or("admin.edit-channel", "Edit channel")}</summary>
                                                                        {move || opened.get().then(|| view! {
                                                                            <ChannelEditForm cid=cid ch_name=ch_name.clone() ch_group=ch_group.clone() ch_status=ch_status.clone() groups_list=groups_list.clone()/>
                                                                        })}
                                                                    </details>
                                                                    <form method="post" action=format!("/admin/channels/{cid}/delete") style="display:inline">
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
                                <Pager page=page total=total page_size=20 base="/admin/channels".to_string() extra_query=extra_query.clone()/>
                            }.into_any()
                        }
                    }
                    Ok(None) => view! { <LoginPrompt/> }.into_any(),
                    Err(e) => view! { <div class="notice notice-error" role="alert">{e.to_string()}</div> }.into_any(),
                })}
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
    let logs = Resource::new_blocking(
        move || {
            query
                .get()
                .get("source")
                .and_then(|s| s.parse::<i64>().ok())
        },
        |id| async move {
            match id {
                Some(id) => admin_source_logs(id).await,
                None => Ok(None),
            }
        },
    );
    let can_write = admin_role().map(|r| r.can_write_sources()).unwrap_or(false);
    view! {
        <AdminLayout title=t_or("admin.sources", "Sources") active="sources">
            <OpNotice/>
            {can_write.then(|| view! {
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
                            <input class="textfield" id="m3u-name" name="name" required/>
                        </div>
                        <div class="field">
                            <label for="m3u-file">{t_or("common.m3u-file", "M3U file")}</label>
                            <input class="textfield" id="m3u-file" type="file" name="file" accept=".m3u,.m3u8,.txt" required/>
                        </div>
                        <button class="btn btn-filled" type="submit">{t_or("admin.upload-parse", "Upload & parse")}</button>
                    </form>
                    <h3>{t_or("admin.paste-m3u-title", "Paste M3U text")}</h3>
                    <form method="post" action="/admin/sources/paste">
                        <div class="field">
                            <label for="m3u-paste-name">{t_or("common.source-name", "Source name")}</label>
                            <input class="textfield" id="m3u-paste-name" name="name" placeholder="pasted.m3u"/>
                        </div>
                        <div class="field">
                            <label for="m3u-paste-content">{t_or("admin.paste-m3u-content", "M3U text")}</label>
                            <textarea class="textfield" id="m3u-paste-content" name="content" rows="8" required placeholder="#EXTM3U&#10;#EXTINF:-1 tvg-id=&quot;cctv1.cn&quot;,CCTV-1&#10;https://example.com/live/cctv1.m3u8"/>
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
                                    <table class="admin-table">
                                        <thead><tr><th>{t_or("common.id", "ID")}</th><th>{t_or("common.name", "Name")}</th><th>{t_or("common.url", "URL")}</th><th>{t_or("common.interval", "Interval")}</th><th>{t_or("common.last-sync", "Last sync")}</th><th>{t_or("common.status", "Status")}</th><th>{t_or("common.actions", "Actions")}</th></tr></thead>
                                        <tbody>
                                            {list.into_iter().map(|s| {
                                                let sid = s.id;
                                                let src_name = s.name.clone();
                                                let src_url = s.url.clone().unwrap_or_default();
                                                let src_epg_url = s.epg_url.clone().unwrap_or_default();
                                                let src_on_missing = s.on_missing.clone();
                                                let src_enabled = s.enabled;
                                                view! {
                                                    <tr>
                                                        <td>{s.id}</td>
                                                        <td>{s.name}</td>
                                                        <td class="mono">{s.url.unwrap_or_default()}</td>
                                                        <td>{s.sync_interval_sec}</td>
                                                        <td>{s.last_sync_at.map(fmt_dt).unwrap_or_default()}</td>
                                                        <td>{s.last_status.unwrap_or_default()}</td>
                                                        <td>
                                                            <a class="btn btn-tinted" href=format!("/admin/sources?source={sid}")>{t_or("admin.diff-logs", "diff / logs")}</a>
                                                            " "
                                                            {can_write.then(|| view! {
                                                                <form method="post" action=format!("/admin/sources/{sid}/sync") style="display:inline">
                                                                    <button class="btn btn-filled" type="submit">{t_or("admin.sync-now", "Sync now")}</button>
                                                                </form>
                                                            })}
                                                            {can_write.then(|| view! {
                                                                <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-start">
                                                                    <details>
                                                                        <summary>{t_or("admin.edit-source", "Edit source")}</summary>
                                                                        <form method="post" action=format!("/admin/sources/{sid}/update")>
                                                                            <div class="form-grid">
                                                                                <div class="field"><label>{t_or("common.name", "Name")}</label><input class="textfield" name="name" value=src_name/></div>
                                                                                <div class="field"><label>{t_or("common.url", "URL")}</label><input class="textfield" name="url" value=src_url/></div>
                                                                                <div class="field"><label>{t_or("common.sync-interval", "Sync interval (sec, min 300)")}</label><input class="textfield" name="sync_interval_sec" type="number" value=s.sync_interval_sec.to_string()/></div>
                                                                                <div class="field"><label>{t_or("common.epg-url", "EPG URL")}</label><input class="textfield" name="epg_url" value=src_epg_url/></div>
                                                                                <div class="field"><label>{t_or("common.on-missing", "On missing")}</label><select name="on_missing" class="textfield"><option value="disable" selected=format!("{:?}", src_on_missing) == "Disable">{t_or("common.disable", "Disable")}</option><option value="delete" selected=format!("{:?}", src_on_missing) == "Delete">{t_or("common.delete", "Delete")}</option></select></div>
                                                                            </div>
                                                                            <Toggle label=t_or("common.enabled", "Enabled") name="enabled" checked=src_enabled/>
                                                                            <button class="btn" type="submit">{t_or("common.save", "Save")}</button>
                                                                        </form>
                                                                    </details>
                                                                    <form method="post" action=format!("/admin/sources/{sid}/delete") style="display:inline">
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
                    Err(e) => view! { <div class="notice notice-error" role="alert">{e.to_string()}</div> }.into_any(),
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
                        let note = if truncated {
                            " (lists show first 1000)"
                        } else {
                            ""
                        };
                        view! {
                            <div class="card">
                                <h3 style="margin-top:0">{t_or("admin.sync-diff", "Sync diff")}</h3>
                                <p>{format!("added {} · metadata changed {} · url changed {} · missing {}{}", d.added_total, d.metadata_changed_total, d.url_changed_total, d.missing_total, note)}</p>
                                <ul class="list">
                                    {d.added.into_iter().map(|c| view! { <li class="row"><span>{format!("+ {}", c.name)}</span></li> }).collect_view()}
                                    {d.missing.into_iter().map(|c| view! { <li class="row"><span>{format!("− {}", c.name)}</span></li> }).collect_view()}
                                </ul>
                            </div>
                        }.into_any()
                    }
                    Ok(None) => view! { "" }.into_any(),
                    Err(e) => view! { <div class="notice notice-error" role="alert">{e.to_string()}</div> }.into_any(),
                })}
            </Suspense>
            <Suspense fallback=LoadingSkeleton>
                {move || logs.get().map(|res| match res {
                    Ok(Some(paged)) => view! {
                        <div class="card">
                            <h3 style="margin-top:0">{t_or("admin.sync-logs", "Sync logs")}</h3>
                            <div class="table-wrap">
                                <table class="admin-table">
                                    <thead><tr><th>{t_or("common.started", "Started")}</th><th>{t_or("common.status", "Status")}</th><th>{t_or("common.added", "Added")}</th><th>{t_or("common.updated", "Updated")}</th><th>{t_or("common.removed", "Removed")}</th><th>{t_or("common.error", "Error")}</th></tr></thead>
                                    <tbody>
                                        {paged.items.into_iter().map(|l| view! {
                                            <tr>
                                                <td>{fmt_dt(l.started_at)}</td>
                                                <td>{l.status}</td>
                                                <td>{l.added}</td>
                                                <td>{l.updated}</td>
                                                <td>{l.removed}</td>
                                                <td>{l.error.unwrap_or_default()}</td>
                                            </tr>
                                        }).collect_view()}
                                    </tbody>
                                </table>
                            </div>
                        </div>
                    }.into_any(),
                    Ok(None) => view! { "" }.into_any(),
                    Err(e) => view! { <div class="notice notice-error" role="alert">{e.to_string()}</div> }.into_any(),
                })}
            </Suspense>
        </AdminLayout>
    }
}

/// `/admin/groups` 频道分组（§5.1）。
#[component]
fn GroupsPage() -> impl IntoView {
    let groups = Resource::new_blocking(|| (), |_| async move { admin_groups().await });
    let can_write = admin_role()
        .map(|r| r.can_write_channels())
        .unwrap_or(false);
    view! {
        <AdminLayout title=t_or("admin.groups", "Groups") active="groups">
            <OpNotice/>
            {can_write.then(|| view! {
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
            <Suspense fallback=LoadingSkeleton>
                {move || groups.get().map(|res| match res {
                    Ok(Some(list)) => {
                        if list.is_empty() {
                            view! { <EmptyState title=t_or("admin.no-groups", "No groups") icon="▧">{view! { <></> }}</EmptyState> }.into_any()
                        } else {
                            view! {
                                <div class="table-wrap">
                                    <table class="admin-table">
                                        <thead><tr><th>{t_or("common.id", "ID")}</th><th>{t_or("common.name", "Name")}</th><th>{t_or("common.sort", "Sort")}</th><th>{t_or("common.icon", "Icon")}</th><th>{t_or("common.default", "Default")}</th><th>{t_or("common.actions", "Actions")}</th></tr></thead>
                                        <tbody>
                                            {list.into_iter().map(|g| {
                                                let gid = g.id;
                                                let grp_name = g.name.clone();
                                                let grp_icon = g.icon.clone().unwrap_or_default();
                                                let grp_default = g.is_default;
                                                view! {
                                                    <tr>
                                                        <td>{g.id}</td>
                                                        <td>{g.name}</td>
                                                        <td>{g.sort_weight}</td>
                                                        <td>{g.icon.unwrap_or_default()}</td>
                                                        <td>{if g.is_default { "✓" } else { "" }}</td>
                                                        <td>
                                                            {can_write.then(|| view! {
                                                                <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-start">
                                                                    <details>
                                                                        <summary>{t_or("admin.edit-group", "Edit group")}</summary>
                                                                        <form method="post" action=format!("/admin/groups/{gid}/update")>
                                                                            <div class="form-grid">
                                                                                <div class="field"><label>{t_or("common.name", "Name")}</label><input class="textfield" name="name" value=grp_name/></div>
                                                                                <div class="field"><label>{t_or("common.sort-weight", "Sort weight")}</label><input class="textfield" name="sort_weight" type="number" value=g.sort_weight.to_string()/></div>
                                                                                <div class="field"><label>{t_or("common.icon", "Icon")}</label><input class="textfield" name="icon" value=grp_icon/></div>
                                                                            </div>
                                                                            <Toggle label=t_or("common.default", "Default") name="is_default" checked=grp_default/>
                                                                            <button class="btn" type="submit">{t_or("common.save", "Save")}</button>
                                                                        </form>
                                                                    </details>
                                                                    <form method="post" action=format!("/admin/groups/{gid}/delete") style="display:inline">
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
                    Err(e) => view! { <div class="notice notice-error" role="alert">{e.to_string()}</div> }.into_any(),
                })}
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
    let can_write = admin_role().map(|r| r.can_write_sources()).unwrap_or(false);
    view! {
        <AdminLayout title=t_or("admin.epg", "EPG") active="epg">
            <OpNotice/>
            {can_write.then(|| view! {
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
            {can_write.then(|| view! {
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
                                    <table class="admin-table">
                                        <thead><tr><th>{t_or("common.id", "ID")}</th><th>{t_or("admin.epg-map-source-id", "EPG source ID")}</th><th>{t_or("admin.epg-map-tvg-id", "EPG channel ID (tvg-id)")}</th><th>{t_or("admin.epg-map-channel-id", "Channel ID")}</th><th>{t_or("common.actions", "Actions")}</th></tr></thead>
                                        <tbody>
                                            {list.into_iter().map(|m| {
                                                let mid = m.id;
                                                view! {
                                                    <tr>
                                                        <td>{m.id}</td>
                                                        <td>{m.epg_source_id}</td>
                                                        <td class="mono">{m.tvg_id.unwrap_or_default()}</td>
                                                        <td>{m.channel_id.map(|c| c.to_string()).unwrap_or_default()}</td>
                                                        <td>
                                                            {can_write.then(|| view! {
                                                                <form method="post" action=format!("/admin/epg/maps/{mid}/delete") style="display:inline">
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
                    Err(e) => view! { <div class="notice notice-error" role="alert">{e.to_string()}</div> }.into_any(),
                })}
            </Suspense>
            <div class="card">
                <h3 style="margin-top:0">{t_or("admin.program-preview", "Program preview")}</h3>
                <form method="get" action="/admin/epg" style="display:flex;gap:8px">
                    <input class="textfield" type="number" name="channel_id" placeholder=t_or("common.channel-id", "Channel ID") style="flex:1"/>
                    <button class="btn btn-tinted" type="submit">{t_or("common.search", "Search")}</button>
                </form>
            </div>
            <Suspense fallback=LoadingSkeleton>
                {move || programs.get().map(|res| match res {
                    Ok(Some(list)) => {
                        if list.is_empty() {
                            view! { <EmptyState title=t_or("admin.no-programs", "No programs") icon="▦">{view! { <></> }}</EmptyState> }.into_any()
                        } else {
                            view! {
                                <InsetGroupedList title=t_or("admin.epg", "EPG")>
                                    {list.into_iter().take(30).map(|p| view! {
                                        <Row title=p.title subtitle=format!("{} – {}", fmt_dt(p.start_at), fmt_dt(p.stop_at)) value=p.category.unwrap_or_default()/>
                                    }).collect_view()}
                                </InsetGroupedList>
                            }.into_any()
                        }
                    }
                    Ok(None) => view! { "" }.into_any(),
                    Err(e) => view! { <div class="notice notice-error" role="alert">{e.to_string()}</div> }.into_any(),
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
                                    <table class="admin-table">
                                        <thead><tr><th>{t_or("common.id", "ID")}</th><th>{t_or("common.name", "Name")}</th><th>{t_or("common.url", "URL")}</th><th>{t_or("common.last-sync", "Last sync")}</th><th>{t_or("common.status", "Status")}</th><th>{t_or("common.actions", "Actions")}</th></tr></thead>
                                        <tbody>
                                            {list.into_iter().map(|s| {
                                                let eid = s.id;
                                                let epg_name = s.name.clone();
                                                let epg_url = s.url.clone();
                                                view! {
                                                    <tr>
                                                        <td>{s.id}</td>
                                                        <td>{s.name}</td>
                                                        <td class="mono">{s.url}</td>
                                                        <td>{s.last_sync_at.map(fmt_dt).unwrap_or_default()}</td>
                                                        <td>{s.last_status.unwrap_or_default()}</td>
                                                        <td>
                                                            {can_write.then(|| view! {
                                                                <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-start">
                                                                    <details>
                                                                        <summary>{t_or("admin.edit-epg-source", "Edit EPG source")}</summary>
                                                                        <form method="post" action=format!("/admin/epg/sources/{eid}/update")>
                                                                            <div class="form-grid">
                                                                                <div class="field"><label>{t_or("common.name", "Name")}</label><input class="textfield" name="name" value=epg_name/></div>
                                                                                <div class="field"><label>{t_or("common.url", "URL")}</label><input class="textfield" name="url" value=epg_url/></div>
                                                                            </div>
                                                                            <button class="btn" type="submit">{t_or("common.save", "Save")}</button>
                                                                        </form>
                                                                    </details>
                                                                    <form method="post" action=format!("/admin/epg/sources/{eid}/delete") style="display:inline">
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
                    Err(e) => view! { <div class="notice notice-error" role="alert">{e.to_string()}</div> }.into_any(),
                })}
            </Suspense>
        </AdminLayout>
    }
}

/// `/admin/sessions` 实时会话看板、强制下线、按 Token/IP 排查（§5.1）。
#[component]
fn SessionsPage() -> impl IntoView {
    let page = page_of();
    let sessions = Resource::new_blocking(move || page, |p| async move { admin_sessions(p).await });
    let can_kick = admin_role().map(|r| r.can_kick_session()).unwrap_or(false);
    view! {
        <AdminLayout title=t_or("admin.sessions", "Sessions") active="sessions">
            <OpNotice/>
            <Suspense fallback=LoadingSkeleton>
                {move || sessions.get().map(|res| match res {
                    Ok(Some(paged)) => {
                        let total = paged.total;
                        if paged.items.is_empty() {
                            view! { <EmptyState title=t_or("admin.no-sessions", "No active sessions") icon="◉">{view! { <></> }}</EmptyState> }.into_any()
                        } else {
                            view! {
                                <div class="table-wrap">
                                    <table class="admin-table">
                                        <thead><tr><th>{t_or("common.id", "ID")}</th><th>{t_or("common.session", "Session")}</th><th>{t_or("common.token", "Token")}</th><th>{t_or("common.channel", "Channel")}</th><th>{t_or("common.device", "Device")}</th><th>{t_or("common.started", "Started")}</th><th>{t_or("common.last-heartbeat", "Last heartbeat")}</th><th>{t_or("common.status", "Status")}</th><th>{t_or("common.actions", "Actions")}</th></tr></thead>
                                        <tbody>
                                            {paged.items.into_iter().map(|s| {
                                                let sid = s.id;
                                                view! {
                                                    <tr>
                                                        <td>{s.id}</td>
                                                        <td class="mono">{s.session_uid}</td>
                                                        <td>{s.token_id}</td>
                                                        <td>{s.channel_id}</td>
                                                        <td>{s.device_id}</td>
                                                        <td>{fmt_dt(s.started_at)}</td>
                                                        <td>{fmt_dt(s.last_heartbeat_at)}</td>
                                                        <td><StatusDot label=status_label(&s.status) kind=if s.status == "active" { StatusKind::Online } else { StatusKind::Offline }/></td>
                                                        <td>
                                                            {can_kick.then(|| view! {
                                                                <form method="post" action=format!("/admin/sessions/{sid}/kick") style="display:inline">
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
                                <Pager page=page total=total page_size=20 base="/admin/sessions".to_string()/>
                            }.into_any()
                        }
                    }
                    Ok(None) => view! { <LoginPrompt/> }.into_any(),
                    Err(e) => view! { <div class="notice notice-error" role="alert">{e.to_string()}</div> }.into_any(),
                })}
            </Suspense>
        </AdminLayout>
    }
}

/// `/admin/plans` 套餐与授权包（§5.1）。
#[component]
fn PlansPage() -> impl IntoView {
    let plans = Resource::new_blocking(|| (), |_| async move { admin_plans().await });
    // 问题 6：新建/编辑表单的分组多选共用同一分组列表（复用问题 4 的下拉多选）。
    let groups = Resource::new_blocking(|| (), |_| async move { admin_groups().await });
    let can_write = admin_role()
        .map(|r| r.can_write_settings())
        .unwrap_or(false);
    view! {
        <AdminLayout title=t_or("admin.plans", "Plans") active="plans">
            <OpNotice/>
            {can_write.then(|| view! {
                <div class="card">
                    <h3 style="margin-top:0">{t_or("admin.add-plan", "Add plan")}</h3>
                    <form method="post" action="/admin/plans">
                        <div class="form-grid">
                            <TextField label=t_or("common.name", "Name") name="name" required=true/>
                            <TextField label=t_or("common.max-concurrent-sessions", "Max concurrent sessions") name="max_concurrent_sessions" input_type="number" value="2"/>
                            <TextField label=t_or("common.max-bound-devices", "Max bound devices") name="max_bound_devices" input_type="number" value="3"/>
                            <Suspense fallback=LoadingSkeleton>
                                {move || groups.get().map(|res| match res {
                                    Ok(Some(list)) => view! { <AllowedGroupsField groups=list selected=vec![] label=t_or("common.channel-groups", "Channel groups") field_name="channel_groups"/> }.into_any(),
                                    Ok(None) => view! { "" }.into_any(),
                                    Err(e) => view! { <div class="notice notice-error" role="alert">{e.to_string()}</div> }.into_any(),
                                })}
                            </Suspense>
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
                                    <table class="admin-table">
                                        <thead><tr><th>{t_or("common.id", "ID")}</th><th>{t_or("common.name", "Name")}</th><th>{t_or("common.concurrent", "Concurrent")}</th><th>{t_or("common.devices", "Devices")}</th><th>{t_or("common.groups", "Groups")}</th><th>{t_or("common.duration", "Duration")}</th><th>{t_or("common.price", "Price")}</th><th>{t_or("common.actions", "Actions")}</th></tr></thead>
                                        <tbody>
                                            {list.into_iter().map(|p| {
                                                let pid = p.id;
                                                let plan_name = p.name.clone();
                                                let plan_groups = p.channel_groups.clone();
                                                let plan_currency = p.currency.clone();
                                                let groups_list = groups.get().and_then(|r| r.ok()).flatten().unwrap_or_default();
                                                view! {
                                                    <tr>
                                                        <td>{p.id}</td>
                                                        <td>{p.name}</td>
                                                        <td>{p.max_concurrent_sessions}</td>
                                                        <td>{p.max_bound_devices}</td>
                                                        <td>{p.channel_groups.join(", ")}</td>
                                                        <td>{p.duration_days}</td>
                                                        <td>{format!("{} {}", p.price_cents, p.currency)}</td>
                                                        <td>
                                                            {can_write.then(|| view! {
                                                                <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-start">
                                                                    <details>
                                                                        <summary>{t_or("admin.edit-plan", "Edit plan")}</summary>
                                                                        <form method="post" action=format!("/admin/plans/{pid}/update")>
                                                                            <div class="form-grid">
                                                                                <div class="field"><label>{t_or("common.name", "Name")}</label><input class="textfield" name="name" value=plan_name/></div>
                                                                                <div class="field"><label>{t_or("common.max-concurrent-sessions", "Max concurrent sessions")}</label><input class="textfield" name="max_concurrent_sessions" type="number" value=p.max_concurrent_sessions.to_string()/></div>
                                                                                <div class="field"><label>{t_or("common.max-bound-devices", "Max bound devices")}</label><input class="textfield" name="max_bound_devices" type="number" value=p.max_bound_devices.to_string()/></div>
                                                                                <AllowedGroupsField groups=groups_list selected=plan_groups label=t_or("common.channel-groups", "Channel groups") field_name="channel_groups"/>
                                                                                <div class="field"><label>{t_or("common.duration-days", "Duration (days)")}</label><input class="textfield" name="duration_days" type="number" value=p.duration_days.to_string()/></div>
                                                                                <div class="field"><label>{t_or("common.price-cents", "Price (cents)")}</label><input class="textfield" name="price_cents" type="number" value=p.price_cents.to_string()/></div>
                                                                                <div class="field"><label>{t_or("common.currency", "Currency")}</label><input class="textfield" name="currency" value=plan_currency/></div>
                                                                            </div>
                                                                            <button class="btn" type="submit">{t_or("common.save", "Save")}</button>
                                                                        </form>
                                                                    </details>
                                                                    <form method="post" action=format!("/admin/plans/{pid}/delete") style="display:inline">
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
                    Err(e) => view! { <div class="notice notice-error" role="alert">{e.to_string()}</div> }.into_any(),
                })}
            </Suspense>
        </AdminLayout>
    }
}

/// `/admin/admins` 管理员、角色、权限矩阵（§5.1/§5.3）。
#[component]
fn AdminsPage() -> impl IntoView {
    let admins = Resource::new_blocking(|| (), |_| async move { admin_admins().await });
    let is_super = admin_role() == Some(AdminRole::SuperAdmin);
    view! {
        <AdminLayout title=t_or("admin.admins", "Admins") active="admins">
            <OpNotice/>
            <div class="card">
                <h3 style="margin-top:0">{t_or("admin.permission-matrix", "Permission matrix (§5.3)")}</h3>
                <div class="table-wrap">
                    <table class="admin-table">
                        <thead><tr><th>{t_or("common.role", "Role")}</th><th>{t_or("admin.users", "Users")}</th><th>{t_or("admin.tokens", "Tokens")}</th><th>{t_or("admin.channels", "Channels")}</th><th>{t_or("admin.sources", "Sources")}</th><th>{t_or("admin.settings", "Settings")}</th><th>{t_or("admin.audit", "Audit")}</th></tr></thead>
                        <tbody>
                            <tr><td>{t_or("common.role-super-admin", "Super admin")}</td><td>RW</td><td>RW</td><td>RW</td><td>RW</td><td>RW</td><td>R</td></tr>
                            <tr><td>{t_or("common.role-operator", "Operator")}</td><td>RW</td><td>RW</td><td>RW</td><td>R</td><td>{"—"}</td><td>{"—"}</td></tr>
                            <tr><td>{t_or("common.role-support", "Support")}</td><td>R</td><td>R + kick</td><td>R</td><td>{"—"}</td><td>{"—"}</td><td>{"—"}</td></tr>
                            <tr><td>{t_or("common.role-readonly", "Readonly")}</td><td>R</td><td>R (masked)</td><td>R</td><td>R</td><td>{"—"}</td><td>{"—"}</td></tr>
                        </tbody>
                    </table>
                </div>
                <p style="font-size:var(--text-footnote);color:var(--c-label-secondary)">{t_or("admin.permissions-note", "Permissions are enforced server-side; the frontend only hides actions.")}</p>
            </div>
            {is_super.then(|| view! {
                <div class="card">
                    <h3 style="margin-top:0">{t_or("admin.add-admin", "Add admin")}</h3>
                    <form method="post" action="/admin/admins">
                        <div class="form-grid">
                            <TextField label=t_or("admin.username", "Username") name="username" required=true/>
                            <TextField label=t_or("admin.password", "Password") name="password" input_type="password" required=true/>
                            <TextField label=t_or("admin.role-hint", "Role (super_admin / operator / support / readonly)") name="role" value="operator"/>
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
                                    <table class="admin-table">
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
                                                view! {
                                                    <tr>
                                                        <td>{id}</td>
                                                        <td>{a.username}</td>
                                                        <td>{role_label(&format!("{:?}", a.role))}</td>
                                                        <td>{totp_status}</td>
                                                        <td>{if required { "✓" } else { "" }}</td>
                                                        <td>
                                                            {is_super.then(|| view! {
                                                                <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
                                                                    <form method="post" action=format!("/admin/admins/{id}/update") style="display:inline-flex;gap:6px;align-items:center">
                                                                        <select name="role">
                                                                            <option value="super_admin" selected=is_super_admin>{t_or("common.role-super-admin", "Super admin")}</option>
                                                                            <option value="operator" selected=is_operator>{t_or("common.role-operator", "Operator")}</option>
                                                                            <option value="support" selected=is_support>{t_or("common.role-support", "Support")}</option>
                                                                            <option value="readonly" selected=is_readonly>{t_or("common.role-readonly", "Readonly")}</option>
                                                                        </select>
                                                                        <label><input type="checkbox" name="totp_required" value="true" checked=required/>{t_or("admin.require-totp", "Require TOTP")}</label>
                                                                        <button class="btn" type="submit">{t_or("common.save", "Save")}</button>
                                                                    </form>
                                                                    <form method="post" action=format!("/admin/admins/{id}/reset-totp") style="display:inline">
                                                                        <button class="btn" type="submit">{t_or("admin.reset-totp", "Provision / reset TOTP")}</button>
                                                                    </form>
                                                                    <form method="post" action=format!("/admin/admins/{id}/delete") style="display:inline">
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
                    Err(e) => view! { <div class="notice notice-error" role="alert">{e.to_string()}</div> }.into_any(),
                })}
            </Suspense>
        </AdminLayout>
    }
}

/// `/admin/audit` 审计检索与导出（§5.1/§3.2：操作者、对象、前后快照）。
#[component]
fn AuditPage() -> impl IntoView {
    let query = use_query_map();
    let actor = move || query.get().get("actor");
    let action = move || query.get().get("action");
    let actor_v = actor();
    let action_v = action();
    let audit = Resource::new_blocking(
        move || (actor_v.clone(), action_v.clone()),
        |(actor, action)| async move { admin_audit(actor, action).await },
    );
    let can_read = admin_role().map(|r| r.can_read_audit()).unwrap_or(false);
    view! {
        <AdminLayout title=t_or("admin.audit", "Audit log") active="audit">
            <OpNotice/>
            {if !can_read {
                view! {
                    <EmptyState title=t_or("errors.e40300", "Forbidden") icon="⚿">
                        <p>{t_or("admin.only-superadmin-audit", "Only SuperAdmin can read the audit log.")}</p>
                    </EmptyState>
                }.into_any()
            } else {
                view! {
                    <form method="get" action="/admin/audit" style="display:flex;gap:8px;margin-bottom:12px">
                        <input class="textfield" type="text" name="actor" placeholder=t_or("common.actor", "Actor") value=actor().unwrap_or_default() style="flex:1"/>
                        <input class="textfield" type="text" name="action" placeholder=t_or("common.action", "Action") value=action().unwrap_or_default() style="flex:1"/>
                        <button class="btn btn-tinted" type="submit">{t_or("common.search", "Search")}</button>
                    </form>
                    <Suspense fallback=LoadingSkeleton>
                        {move || audit.get().map(|res| match res {
                            Ok(Some(paged)) => {
                                if paged.items.is_empty() {
                                    view! { <EmptyState title=t_or("admin.no-audit", "No audit records") icon="≣">{view! { <></> }}</EmptyState> }.into_any()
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
                                                            <td class="mono">{format!("{:?} → {:?}", l.before_json, l.after_json)}</td>
                                                            <td>{l.ip_address.unwrap_or_default()}</td>
                                                        </tr>
                                                    }).collect_view()}
                                                </tbody>
                                            </table>
                                        </div>
                                    }.into_any()
                                }
                            }
                            Ok(None) => view! { <LoginPrompt/> }.into_any(),
                            Err(e) => view! { <div class="notice notice-error" role="alert">{e.to_string()}</div> }.into_any(),
                        })}
                    </Suspense>
                }.into_any()
            }}
        </AdminLayout>
    }
}

/// `/admin/settings` 系统参数、默认语言、可用语言（§5.1/§3.2）。
/// M1：四个键暂无消费点，标记“预留”而非假装已接入——
/// `default_max_concurrent_sessions` / `default_max_bound_devices`（套餐与
/// Token 创建都强制显式填值，无默认值 fallback 的调用点）、
/// `single_ip_token_limit`（文档未定义它限制哪个操作）、`cdn_domain`
/// （播放地址是带签名的相对路径，文档未定义 CDN 域名如何拼）。
/// A1：状态列走 FTL（`admin.setting-status-*`），不再写死中文。
fn setting_status(key: &str) -> String {
    match key {
        "default_max_concurrent_sessions"
        | "default_max_bound_devices"
        | "single_ip_token_limit"
        | "cdn_domain" => t_or("admin.setting-status-reserved", "Reserved (not connected)"),
        _ => t_or("admin.setting-status-connected", "Connected"),
    }
}

#[component]
fn SettingsPage() -> impl IntoView {
    let settings = Resource::new_blocking(|| (), |_| async move { admin_settings().await });
    // m22：文案覆盖列表（读到的覆盖由 server fn 装入本进程覆盖表）。
    let overrides = Resource::new_blocking(|| (), |_| async move { admin_i18n_overrides().await });
    let can_write = admin_role()
        .map(|r| r.can_write_settings())
        .unwrap_or(false);
    view! {
        <AdminLayout title=t_or("admin.settings", "Settings") active="settings">
            <OpNotice/>
            {can_write.then(|| view! {
                <div class="card">
                    <h3 style="margin-top:0">{t_or("admin.update-setting", "Update setting")}</h3>
                    <form method="post" action="/admin/settings">
                        <div class="form-grid">
                            <TextField label=t_or("common.key", "Key") name="key" required=true/>
                            <TextField label=t_or("admin.value-json-hint", "Value (JSON, e.g. 2 or \"zh-Hant-TW\")") name="value" required=true/>
                        </div>
                        <button class="btn btn-filled" type="submit">{t_or("common.save", "Save")}</button>
                    </form>
                    <p style="font-size:var(--text-footnote);color:var(--c-label-secondary)">
                        {t_or("admin.settings-keys-hint", "Keys (§3.2): default_max_concurrent_sessions, default_max_bound_devices, heartbeat_interval_sec, session_timeout_sec, single_ip_token_limit, play_url_ttl_sec, cdn_domain, alert_threshold_failed_syncs, default_locale, available_locales, portal_session_ttl_days, remember_device_ttl_days, ticket_ttl_sec, audit_retention_days.")}
                    </p>
                </div>
            })}
            {can_write.then(|| view! {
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
                                    <form method="post" action="/admin/settings/registration">
                                        <Toggle label=t_or("admin.allow-public-registration", "Allow public registration") name="allow_public_registration" checked=open/>
                                        <button class="btn btn-filled" type="submit">{t_or("common.save", "Save")}</button>
                                    </form>
                                }.into_any()
                            }
                            Ok(None) => view! { <LoginPrompt/> }.into_any(),
                            Err(e) => view! { <div class="notice notice-error" role="alert">{e.to_string()}</div> }.into_any(),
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
                    Err(e) => view! { <div class="notice notice-error" role="alert">{e.to_string()}</div> }.into_any(),
                })}
            </Suspense>
            <div class="card">
                <h3 style="margin-top:0">{t_or("admin.i18n-overrides", "Text overrides")}</h3>
                <p style="font-size:var(--text-footnote);color:var(--c-label-secondary)">
                    {t_or("admin.i18n-overrides-hint", "Override individual strings without a release (applies to the given key and locale only).")}
                </p>
                {can_write.then(|| view! {
                    <form method="post" action="/admin/i18n-overrides">
                        <div class="form-grid">
                            <TextField label=t_or("admin.i18n-overrides-locale", "Locale") name="locale" required=true/>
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
                                        <table class="admin-table">
                                            <thead><tr><th>{t_or("admin.i18n-overrides-locale", "Locale")}</th><th>{t_or("common.key", "Key")}</th><th>{t_or("admin.i18n-overrides-value", "Override value")}</th><th>{t_or("common.updated", "Updated")}</th><th>{t_or("common.actions", "Actions")}</th></tr></thead>
                                            <tbody>
                                                {list.into_iter().map(|o| {
                                                    let delete_action = format!("/admin/i18n-overrides/delete?locale={}&key={}", o.locale, o.key);
                                                    view! {
                                                        <tr>
                                                            <td class="mono">{o.locale.clone()}</td>
                                                            <td class="mono">{o.key.clone()}</td>
                                                            <td class="mono">{o.value.clone()}</td>
                                                            <td>{if o.updated_at.timestamp() == 0 { "—".to_string() } else { fmt_dt(o.updated_at) }}</td>
                                                            <td>
                                                                {can_write.then(|| view! {
                                                                    <form method="post" action=delete_action style="display:inline">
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
                        Err(e) => view! { <div class="notice notice-error" role="alert">{e.to_string()}</div> }.into_any(),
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
    leptos::mount::hydrate_body(App);
}
