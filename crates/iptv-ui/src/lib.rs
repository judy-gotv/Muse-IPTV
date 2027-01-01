//! 共享业务组件（开发文档 §1.1 / §4.6 / §11.5）。
//!
//! - 全部文案走 [`iptv_i18n::I18n`] 的 key；语言包里没有的 key 用
//!   [`t_or`] 回退到英文原文字面量（语言包目前定义了 100 余个 key，
//!   见 `locales/*/common.ftl|portal.ftl|admin.ftl|errors.ftl`；回退不是硬编码
//!   第三语言文案，而是缺 key 时的英文兜底，见 README 的 i18n 说明；
//!   缺 key 时 `t_or` / `t_args_or` 打警告，`cargo xtask i18n-check`
//!   扫描代码引用，缺 key 即失败）。
//! - `LocaleCtx`：每请求由门户/后台的 `App` 组件从请求头协商后注入。
// 作者: Passwd Word

use chrono::{DateTime, Utc};
use iptv_design::{EmptyState, Row, StatusDot, StatusKind};
use iptv_dto::{Channel, DeviceView, EpgProgram, PlaybackStartResponse};
use iptv_i18n::I18n;
use leptos::prelude::*;
use std::time::Duration;

pub mod dpad;

/// 每请求 locale（由 App 从 Cookie / Accept-Language 协商后注入，§12.2）。
#[derive(Debug, Clone)]
pub struct LocaleCtx(pub String);

/// 当前请求的 locale；无上下文时回退默认语言。
pub fn locale() -> String {
    use_context::<LocaleCtx>()
        .map(|c| c.0)
        .unwrap_or_else(|| iptv_i18n::DEFAULT_LOCALE.to_string())
}

/// 剥掉 URL 里的 flash 查询参数（`error` / `saved`，F-L4）：
/// 语言切换的 redirect_to 若带上旧 ?error=/?saved=，切完语言
/// 旧提示会原样再显示一遍。保留其余参数与顺序。
pub fn strip_flash_params(url: &str) -> String {
    // F-L13：先拆出 #锚点再剥 query，锚点原样保留在末尾。
    let (before_hash, hash) = match url.split_once('#') {
        Some((b, h)) => (b, Some(h)),
        None => (url, None),
    };
    let stripped = match before_hash.split_once('?') {
        None => before_hash.to_string(),
        Some((path, query)) => {
            let kept: Vec<&str> = query
                .split('&')
                .filter(|kv| {
                    let key = kv.split('=').next().unwrap_or("");
                    !matches!(key, "error" | "saved")
                })
                .collect();
            if kept.is_empty() {
                path.to_string()
            } else {
                format!("{path}?{}", kept.join("&"))
            }
        }
    };
    match hash {
        Some(h) => format!("{stripped}#{h}"),
        None => stripped,
    }
}

/// 站内跳转目标校验（门户/后台共用单份实现，G-L12/F-L2）：
/// 只允许站内路径，`//evil.com`、`/\evil.com`（反斜杠形态
/// 浏览器按 WHATWG 解析为协议相对地址）、路径段含反斜杠/
/// 空白/控制字符一律回落默认页。query/fragment 部分放宽：
/// 合法站内链接 query 里的字面反斜杠不再误拒；非 ASCII
/// 字符（中文/emoji）与 query 里的空格百分号编码后返回，
/// `Redirect::to` 构造 HeaderValue 不再 panic。
pub fn safe_redirect(to: &str, fallback: &str) -> String {
    let path_end = to.find(['?', '#']).unwrap_or(to.len());
    let (path, rest) = to.split_at(path_end);
    let ok = path.starts_with('/')
        && !path.starts_with("//")
        && !path.starts_with("/\\")
        && !path
            .chars()
            .any(|c| c == '\\' || c.is_control() || c == ' ')
        && !rest.chars().any(|c| c.is_control());
    if !ok {
        return fallback.to_string();
    }
    // 全串 ASCII 化：非 ASCII 字节与空格百分号编码，其余原样。
    let mut out = String::with_capacity(to.len());
    for b in to.bytes() {
        if b.is_ascii() && b != b' ' {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// flash 提示 Cookie 值编码（F-L3）：操作结果不再经 `?error=`/
/// `?saved=` 查询串回显——构造链接即可在可信域名页面塞任意
/// 钓鱼文案/假成功条。改由服务端 POST 处理器写短时效
/// Cookie（90 秒），页面只读 Cookie 展示；URL 里的旧参数
/// 一律忽略。值形态 `e:<pct 编码文案>` / `s:1`，文案截断
/// 300 字防撑页。子域投毒同名 Cookie 的残余与 locale
/// Cookie 同级（需子域可控），链接钓鱼面已消除。
pub fn flash_cookie_value(error: Option<&str>) -> String {
    flash_cookie_value_for(error, "")
}

/// flash Cookie 值（带目标路径，F-L1）：形态
/// `e:<pct 目标路径>:<pct 文案>` / `s:<pct 目标路径>`；
/// 目标为空时退回旧形态。页面只在当前路径与目标一致时
/// 展示，90 秒内串到其他页面不再误报（无 JS 时 Cookie
/// 不会被清，此前任意页面都会显示上一页的操作结果）。
pub fn flash_cookie_value_for(error: Option<&str>, target_path: &str) -> String {
    fn pct(s: &str) -> String {
        let mut out = String::new();
        for b in s.bytes() {
            let c = b as char;
            if c.is_ascii_alphanumeric() || "-_.~".contains(c) {
                out.push(c);
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
        out
    }
    let target = target_path.split(['?', '#']).next().unwrap_or("");
    match error {
        Some(msg) => {
            let truncated: String = msg.chars().take(300).collect();
            if target.is_empty() {
                format!("e:{}", pct(&truncated))
            } else {
                format!("e:{}:{}", pct(target), pct(&truncated))
            }
        }
        None => {
            if target.is_empty() {
                "s:1".to_string()
            } else {
                format!("s:{}", pct(target))
            }
        }
    }
}

fn pct_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// 解析 flash Cookie 值：`Some((is_error, text))`；saved 时
/// text 为空。非法形态返回 None（不展示）。带目标路径的
/// 新形态在此只取文案，目标校验用 `parse_flash_cookie_for`。
pub fn parse_flash_cookie(value: &str) -> Option<(bool, String)> {
    parse_flash_cookie_for(value, None)
}

/// 解析并校验目标路径（F-L1）：Cookie 带目标且与
/// `current_path` 不一致时返回 None（不展示也不清，
/// 90 秒内回到目标页仍可看到）；旧形态无目标照常展示。
pub fn parse_flash_cookie_for(value: &str, current_path: Option<&str>) -> Option<(bool, String)> {
    if let Some(rest) = value.strip_prefix("s:") {
        if rest == "1" {
            return Some((false, String::new()));
        }
        let target = pct_decode(rest)?;
        if let Some(cur) = current_path {
            if target != cur {
                return None;
            }
        }
        return Some((false, String::new()));
    }
    let encoded = value.strip_prefix("e:")?;
    // 新形态 e:<target>:<text>，pct 编码不含裸 ':'，首个
    // ':' 即分隔；旧形态文案里的 ':' 已编码为 %3A。
    let text_encoded = match encoded.split_once(':') {
        Some((target_enc, text_enc)) => {
            let target = pct_decode(target_enc)?;
            if !target.starts_with('/') {
                return None;
            }
            if let Some(cur) = current_path {
                if target != cur {
                    return None;
                }
            }
            text_enc
        }
        None => encoded,
    };
    let text: String = pct_decode(text_encoded)?.chars().take(300).collect();
    if text.is_empty() {
        None
    } else {
        Some((true, text))
    }
}

/// 查文案；key 缺失（`I18n::t` 原样返回 key）时用英文兜底，并打警告
/// （M11：此前静默回退，缺 key 无任何信号）。
/// 注意：`log` crate 不在 workspace 依赖里、且本 crate 是同构 Leptos
/// 组件（浏览器端无 `log` 接收器），故用 `leptos::logging::warn!`——浏览器走
/// `console.warn`，服务端走 `eprintln!`，无需新增依赖。
pub fn t_or(key: &str, fallback: &str) -> String {
    let i18n = I18n::new();
    let loc = locale();
    let v = i18n.t_simple(&loc, key);
    if v == key {
        leptos::logging::warn!("i18n 缺 key：`{key}`（locale `{loc}`），回退英文兜底");
        fallback.to_string()
    } else {
        v
    }
}

/// 带参数的文案；缺 key 时用 `format!` 的英文兜底，并打警告（同 `t_or`）。
pub fn t_args_or(key: &str, args: &[(&str, String)], fallback: String) -> String {
    let i18n = I18n::new();
    let loc = locale();
    let mut fa = fluent_bundle::FluentArgs::new();
    for (k, v) in args {
        fa.set(*k, v.clone());
    }
    let v = i18n.t(&loc, key, Some(&fa));
    if v == key {
        leptos::logging::warn!("i18n 缺 key：`{key}`（locale `{loc}`），回退英文兜底");
        fallback
    } else {
        v
    }
}

/// Server fn 错误展示文案（F11）：剥掉 ServerFnError 的英文前缀
/// （`error running server function: …`），只展示内层文案——内层是
/// API 已本地化的 `env.message`；传输层失败（server fn 客户端请求
/// 失败、SSR 侧 reqwest 连不上后端用哨兵 `backend unreachable`、
/// 未登录哨兵 `not logged in`）一律换成本地化通用文案，不把英文
/// 传输错误串直出给用户。
pub fn error_text(e: &ServerFnError) -> String {
    match e {
        ServerFnError::ServerError(msg) => match msg.trim() {
            "backend unreachable" => {
                t_or("errors.request-failed", "Request failed, please try again")
            }
            "not logged in" => t_or("errors.e40101", "Session expired, please sign in again"),
            "" => t_or("errors.request-failed", "Request failed, please try again"),
            other => other.to_string(),
        },
        _ => t_or("errors.request-failed", "Request failed, please try again"),
    }
}

/// 状态列本地化：入参是 Rust Debug 文本（如 `Suspended`）或小写状态串
/// （如会话的 `active`）；未知值原样返回，不吞信息。
pub fn status_label(debug: &str) -> String {
    match debug {
        "Active" | "active" => t_or("common.status-active", "Active"),
        "Disabled" | "disabled" => t_or("common.status-disabled", "Disabled"),
        "Suspended" | "suspended" => t_or("common.status-suspended", "Suspended"),
        "Expired" | "expired" => t_or("common.status-expired", "Expired"),
        // N3-F16：同步状态串（last_status / 同步日志 status）本地化，
        // 不再英文直出；未知值原样返回不吞信息。
        "syncing" | "running" => t_or("common.status-syncing", "Syncing"),
        "ok" | "success" | "succeeded" => t_or("common.status-ok", "Succeeded"),
        "failed" | "error" => t_or("common.status-failed", "Failed"),
        "queued" | "pending" => t_or("common.status-queued", "Queued"),
        other => other.to_string(),
    }
}

/// 角色列本地化：入参是 Rust Debug 文本（如 `SuperAdmin`）。
pub fn role_label(debug: &str) -> String {
    match debug {
        "SuperAdmin" => t_or("common.role-super-admin", "Super admin"),
        "Operator" => t_or("common.role-operator", "Operator"),
        "Support" => t_or("common.role-support", "Support"),
        "Readonly" => t_or("common.role-readonly", "Readonly"),
        other => other.to_string(),
    }
}

/// 日期按 locale 格式化（§12.6，m15：时区默认 `Asia/Taipei`；调用方有
/// 用户时区时改用 `fmt_dt_in_tz`）。
pub fn fmt_dt(dt: DateTime<Utc>) -> String {
    I18n::new().format_datetime_in_tz(&locale(), dt, iptv_i18n::DEFAULT_TIMEZONE)
}

/// 日期按 locale 与指定时区格式化（`tz_name` 为 IANA 名，如
/// `America/New_York`；非法时回退默认时区）。
pub fn fmt_dt_in_tz(dt: DateTime<Utc>, tz_name: &str) -> String {
    I18n::new().format_datetime_in_tz(&locale(), dt, tz_name)
}

// ---------------------------------------------------------------------------
// ChannelCard：Logo / 分类 / 当前节目 / 播放按钮（§4.1 / §4.4）
// ---------------------------------------------------------------------------

/// logo URL 规范化（F37-M2/L14）：只放行 http/https，
/// http 升级 https；其余 scheme/协议相对/非 ASCII 垃圾
/// 返回 None 走首字母 fallback。split_once 判定 scheme，
/// 不按字节切片（多字节字符中间切片曾 panic 整页）。
fn normalize_logo_url(u: &str) -> Option<String> {
    let u = u.trim();
    // F44-M2：任何控制字符/空白一律拒（浏览器剥 tab/LF/CR
    // 后形态与判定不一致，绝对 URL 同理）。
    if u.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    // F42-L9：同源相对路径放行（管理员手填 /logo.png）。
    // F44-M2：只放行静态资源形态 ^/[A-Za-z0-9._~%/-]+$
    // 且拒 .. 段——tab/LF/CR 会被浏览器 URL 解析剥除，
    // /<TAB>/evil.com 等价协议相对 //evil.com 绕过白名单；
    // ?/# 查询串可指向同源带副作用 GET，一并拒（logo
    // 相对路径无需 query/fragment）。
    if u.starts_with('/') {
        let ok = u.len() > 1
            && !u.contains("//")
            && u.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'~' | b'%' | b'-')
            })
            && !u.split('/').any(|seg| seg == ".." || seg == ".");
        return if ok { Some(u.to_string()) } else { None };
    }
    let (scheme, rest) = u.split_once("://")?;
    // F42-L9：rest 为空（http://）或 authority 含内嵌
    // 凭证（user:pass@host）一律拒，不进 img src。
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    if scheme.eq_ignore_ascii_case("http") {
        Some(format!("https://{rest}"))
    } else if scheme.eq_ignore_ascii_case("https") {
        Some(u.to_string())
    } else {
        None
    }
}

/// 频道卡片。播放按钮为真实链接 `/watch/{id}`（进入播放页后调播放接口）。
#[component]
pub fn ChannelCard(
    channel: Channel,
    #[prop(optional)] current_program: Option<EpgProgram>,
) -> impl IntoView {
    let watch_href = format!("/watch/{}", channel.id);
    let name = channel
        .display_name
        .clone()
        .unwrap_or_else(|| channel.name.clone());
    let group = channel.group_title.clone().unwrap_or_default();
    let now_title = current_program.map(|p| p.title);
    // F-L14/F37-L14：logo 第三方直链——只放行 http/https
    // （协议相对 //、data:、javascript: 等一律走首字母
    // fallback，不进 img src）；http 明文图在 https 站点被
    // 混合内容拦截留空卡，先升级 https 尝试（不支持的源
    // onerror 隐藏）；第三方主机仍可见用户 IP/UA，同源代理
    // 需 API 侧端点，属延后项。F37-M2：scheme 判定走
    // split_once，不再按字节切片（非 ASCII logo 第 7 字节
    // 落在多字节字符中间时旧写法直接 panic 整页）。
    let logo = channel.logo_url.as_deref().and_then(normalize_logo_url);
    let initial = name
        .chars()
        .next()
        .map(|c| c.to_string())
        .unwrap_or_else(|| "?".to_string());
    let watch_label = t_or("portal.watch-now", "Watch now");
    view! {
        <article class="channel-card">
            {match logo {
                // N3-F17：坏链 logo 隐藏不留破图图标；alt 置空避免与
                // 相邻频道名重复朗读。
                // F-L6：用内联 onerror 属性而非 Leptos on:error——
                // hydrate 前图片已加载失败时 on:error 还没挂上，
                // 破图图标会一直留着；内联属性 SSR 输出即生效。
                Some(url) => view! { <img class="channel-card-logo" src=url alt="" loading="lazy" onerror="this.style.display='none'"/> }.into_any(),
                None => view! { <div class="channel-card-logo-fallback" aria-hidden="true">{initial}</div> }.into_any(),
            }}
            <div class="channel-card-body">
                <div class="channel-card-name">{name}</div>
                <div class="channel-card-meta">
                    {group}
                    {channel.language.clone().map(|l| format!(" · {l}")).unwrap_or_default()}
                </div>
                {now_title.map(|t| view! { <div class="channel-card-now">{t}</div> })}
                <a class="btn btn-filled" href=watch_href>{watch_label}</a>
            </div>
        </article>
    }
}

// ---------------------------------------------------------------------------
// DeviceRow：在线设备行（§4.1：IP 已脱敏展示 + 下线按钮）
// ---------------------------------------------------------------------------

/// 设备行。下线走 POST 表单 `/me/devices/{id}/kick`（门户 Axum 处理器调
/// 后端 `DELETE /api/v1/me/devices/{id}`，服务端只下线本 token 的会话）。
#[component]
pub fn DeviceRow(device: DeviceView) -> impl IntoView {
    let kick_action = format!("/me/devices/{}/kick", device.session_id);
    let since = fmt_dt(device.last_heartbeat_at);
    let online_since = t_args_or(
        "portal.device-online-since",
        &[("since", since.clone())],
        format!("Online since {since}"),
    );
    let kick_label = t_or("common.kick", "Kick");
    // N-F2：设备下线先确认，文案带设备名。
    let kick_confirm = t_args_or(
        "portal.confirm-kick-device",
        &[("name", device.device_id.clone())],
        format!("Sign out device {}?", device.device_id),
    );
    view! {
        <li>
            <div class="row device-row">
                <div class="row-main">
                    <div class="row-title">{device.device_id}</div>
                    <div class="row-subtitle">{format!("{} · {}", device.ip_masked, online_since)}</div>
                    {device.user_agent.clone().map(|ua| view! { <div class="row-subtitle">{ua}</div> })}
                </div>
                {if device.is_current {
                    view! { <StatusDot label=t_or("common.current-device", "This device") kind=StatusKind::Online/> }.into_any()
                } else {
                    view! {
                        <form method="post" action=kick_action on:submit=confirm_submit(kick_confirm)>
                            <button class="btn btn-destructive" type="submit">{kick_label}</button>
                        </form>
                    }.into_any()
                }}
            </div>
        </li>
    }
}

// ---------------------------------------------------------------------------
// EpgSidebar：当前 / 下一节目（§14.1）
// ---------------------------------------------------------------------------

/// EPG 侧栏：第一条为当前节目，其余按开始时间列出。
#[component]
pub fn EpgSidebar(
    programs: Vec<EpgProgram>,
    #[prop(optional)] now: Option<DateTime<Utc>>,
) -> impl IntoView {
    let now = now.unwrap_or_else(Utc::now);
    let (current, upcoming): (Vec<_>, Vec<_>) = programs
        .iter()
        .partition(|p| p.start_at <= now && now < p.stop_at);
    let current = current.into_iter().next();
    let upcoming: Vec<_> = upcoming.into_iter().take(6).collect();
    view! {
        <aside class="epg-sidebar" aria-label=t_or("admin.epg", "Program guide")>
            <h3 style="margin-top:0">{t_or("admin.epg", "Program guide")}</h3>
            {match current {
                Some(p) => view! {
                    <div>
                        <div class="epg-now">{p.title.clone()}</div>
                        <div class="epg-next">{format!("{} – {}", fmt_dt(p.start_at), fmt_dt(p.stop_at))}</div>
                        {p.description.clone().map(|d| view! { <p style="font-size:var(--text-footnote)">{d}</p> })}
                    </div>
                }.into_any(),
                None => view! { <EmptyState title=t_or("portal.no-epg", "No program now") icon="◷">{view! { <></> }}</EmptyState> }.into_any(),
            }}
            {if upcoming.is_empty() {
                view! { "" }.into_any()
            } else {
                view! {
                    <ul class="list" style="margin-top:12px">
                        {upcoming.into_iter().map(|p| view! {
                            <Row title=p.title.clone() subtitle=format!("{} – {}", fmt_dt(p.start_at), fmt_dt(p.stop_at)) value=p.category.clone().unwrap_or_default()/>
                        }).collect_view()}
                    </ul>
                }.into_any()
            }}
        </aside>
    }
}

// ---------------------------------------------------------------------------
// LanguageSwitcher：语言切换（§12.4：写 Cookie + PATCH /api/v1/me/settings）
// ---------------------------------------------------------------------------

/// 语言切换。纯 HTML 表单 POST 到门户 `/locale`：服务端写
/// `iptv_locale` Cookie（持久化）并调后端 `PATCH /api/v1/me/settings`
/// 同步用户语言设置（§12.4），随后 302 回原页。
#[component]
pub fn LanguageSwitcher(
    #[prop(optional, into)] action: Option<String>,
    #[prop(optional, into)] redirect_to: Option<String>,
    /// 提交时现读浏览器 location 覆盖 redirect_to（布局里挂载
    /// 时的 URL 快照在同页翻页/筛选后已过期，切语言会跳回旧
    /// query）。登录/注册页的固定 redirect_to 不开此项。
    #[prop(optional)]
    live_redirect: bool,
    /// select 的 id（同页有另一语言下拉时传不同值，避免重复 id
    /// 使 label 指向错控件，N3-F10/F19）。
    #[prop(optional, into)]
    select_id: Option<String>,
) -> impl IntoView {
    let select_id = select_id.unwrap_or_else(|| "locale-select".to_string());
    let loc = locale();
    let action = action.unwrap_or_else(|| "/locale".to_string());
    let label = t_or("common.language", "Language");
    let aria = label.clone();
    let locales = I18n::supported_locales();
    let on_submit = move |ev: web_sys::SubmitEvent| {
        if !live_redirect {
            return;
        }
        #[cfg(target_arch = "wasm32")]
        {
            use wasm_bindgen::JsCast;
            let Some(window) = web_sys::window() else {
                return;
            };
            let Ok(location) = window.location().pathname() else {
                return;
            };
            let search = window.location().search().unwrap_or_default();
            // F-L13：锚点一并保留，切语言跳回后定位不丢。
            let hash = window.location().hash().unwrap_or_default();
            let current = strip_flash_params(&format!("{location}{search}{hash}"));
            if let Some(input) = ev
                .target()
                .and_then(|t| t.dyn_into::<web_sys::HtmlFormElement>().ok())
                .and_then(|form| {
                    form.query_selector("input[name=\"redirect_to\"]")
                        .ok()
                        .flatten()
                })
                .and_then(|el| el.dyn_into::<web_sys::HtmlInputElement>().ok())
            {
                input.set_value(&current);
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        let _ = ev;
    };
    view! {
        <form method="post" action=action class="inline-form" aria-label=aria on:submit=on_submit>
            <label for=select_id.clone() style="font-size:var(--text-footnote);color:var(--c-label-secondary)">{label}</label>
            <select id=select_id name="locale" style="min-height:44px;border-radius:var(--radius-m);border:1px solid var(--c-separator);background:var(--c-surface)">
                {locales.into_iter().map(|l| {
                    let selected = l == loc;
                    view! { <option value=l selected=selected>{iptv_i18n::locale_display_name(l)}</option> }
                }).collect_view()}
            </select>
            {redirect_to.map(|r| view! { <input type="hidden" name="redirect_to" value=r/> })}
            <button class="btn btn-tinted" type="submit">{t_or("common.save", "Save")}</button>
        </form>
    }
}

// ---------------------------------------------------------------------------
// Pager / 确认 / 防重复提交（v0.1.19，N-F1/N-F2/N-F3 共用机制）
// ---------------------------------------------------------------------------

/// 分页链接（上一页 / 下一页），门户频道/历史页用（N-F1）。
/// `extra_query` 是追加到 `?page=N` 后的查询串（已含前导 `&`、
/// 值已编码，如 `&group=体育&q=央视`），翻页保留筛选条件。
#[component]
pub fn Pager(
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

/// 破坏性操作确认处理器（N-F2 共用）：挂到表单 `on:submit`，
/// hydrate 后弹原生 confirm，取消即 prevent_default 不提交；
/// 无 JS 时表单原样提交（服务端仍执行，与既有确认同口径）。
/// 文案由调用方按对象名/数量拼好（走 FTL）。
pub fn confirm_submit(message: String) -> impl Fn(web_sys::SubmitEvent) {
    move |ev: web_sys::SubmitEvent| {
        #[cfg(target_arch = "wasm32")]
        {
            let confirmed = web_sys::window()
                .and_then(|w| w.confirm_with_message(&message).ok())
                .unwrap_or(false);
            if !confirmed {
                ev.prevent_default();
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (&ev, &message);
        }
    }
}

/// F42-L8：高风险 POST 判定（纯函数）——服务端无幂等、
/// 慢 POST 超 60 秒恢复按钮等于放行重复执行的表单：
/// 删除/批量删改/积分分发/重置 token·密码·TOTP/下线
/// 会话/同步源，以及建用户（带初始积分）/建管理员。
/// `action` 为 form.action() 的绝对 URL 或相对路径。
#[allow(dead_code)] // 仅 wasm submit guard 调用
fn is_high_risk_action(action: &str) -> bool {
    let path = match action.split_once("://") {
        Some((_, rest)) => match rest.find('/') {
            Some(i) => &rest[i..],
            None => "/",
        },
        None => action,
    };
    let path = path.split(['?', '#']).next().unwrap_or(path);
    // F44-L3：paste 导入与各 create 表单、注册同列——
    // 慢 POST 超 60 秒恢复按钮等于放行重复导入/重复建行/
    // 重复建号（此前只有建用户/建管理员在表内）。
    matches!(
        path,
        "/admin/users"
            | "/admin/admins"
            | "/admin/sources/paste"
            | "/admin/channels"
            | "/admin/groups"
            | "/admin/plans"
            | "/admin/sources"
            | "/admin/epg/sources"
            | "/admin/epg/maps"
            | "/register"
    ) || [
        "/delete",
        "/batch-delete",
        "/batch-move",
        "/points/distribute",
        "/subscription-token/reset",
        "/password/reset",
        "/reset-totp",
        "/kick",
        "/sync",
        "/import-groups",
    ]
    .iter()
    .any(|suffix| path.ends_with(suffix))
}

/// F44-L4：提交标识递增计数（与毫秒时刻拼唯一 id，
/// 同毫秒重交不被旧定时器误恢复）。
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
static SUBMIT_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// 防重复提交（N-F3 共用，hydrate 时装一次）：document 级 submit
/// 监听（冒泡阶段，在表单自身的 on:submit 确认之后跑——confirm
/// 取消时 defaultPrevented 已置位，这里直接放行不禁用）。
/// POST 表单首次提交即禁用其全部提交按钮并打 data-submitting
/// 标记，第二次 submit（双击/连按回车）直接 prevent_default；
/// GET 搜索表单不受影响。恢复路径三条（N2-F3）：pageshow
/// （bfcache 返回）、60 秒超时自动恢复（提交后按 Esc/停止加载、
/// 慢上行中断时导航未发生、pageshow 不触发，按钮不能永久禁用；
/// 含文件输入的上传表单延长到 30 分钟，大文件慢上行期间不
/// 恢复按钮防重复提交）。恢复时只重新启用 guard 自己禁用的按钮
/// （带 data-guard-disabled 标记），原本就禁用的不动。
/// 无 hydrate 时不生效（诚实边界：服务端幂等未做）。
pub fn install_submit_guard() {
    #[cfg(target_arch = "wasm32")]
    {
        use wasm_bindgen::JsCast;

        fn restore_form(form: &web_sys::HtmlFormElement) {
            let _ = form.remove_attribute("data-submitting");
            let _ = form.remove_attribute("data-submitting-at");
            // 用户编辑表单的换算标记一并清（见 admin expires handler）。
            let _ = form.remove_attribute("data-expires-ready");
            let _ = form.remove_attribute("data-went-offline");
            if let Ok(buttons) = form.query_selector_all("[data-guard-disabled]") {
                for i in 0..buttons.length() {
                    if let Some(el) = buttons.item(i) {
                        if let Ok(el) = el.dyn_into::<web_sys::Element>() {
                            let _ = el.remove_attribute("disabled");
                            let _ = el.remove_attribute("aria-disabled");
                            let _ = el.remove_attribute("data-guard-disabled");
                        }
                    }
                }
            }
        }

        let Some(window) = web_sys::window() else {
            return;
        };
        let Some(document) = window.document() else {
            return;
        };
        let on_submit = wasm_bindgen::closure::Closure::wrap(Box::new(move |ev: web_sys::Event| {
            if ev.default_prevented() {
                return;
            }
            let Some(form) = ev
                .target()
                .and_then(|t| t.dyn_into::<web_sys::HtmlFormElement>().ok())
            else {
                return;
            };
            if !form.method().eq_ignore_ascii_case("post") {
                return;
            }
            if form.get_attribute("data-submitting").is_some() {
                ev.prevent_default();
                return;
            }
            let _ = form.set_attribute("data-submitting", "1");
            // F37-L3：记提交时刻，online 恢复文件表单时据此
            // 设最短间隔（刚提交就抖动恢复会重复导入）。
            // F42-L8：超时回调比对本时刻，旧定时器不提前
            // 恢复第二次提交。
            let submitted_at = format!(
                "{}-{}",
                js_sys::Date::now() as i64,
                SUBMIT_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            );
            let _ = form.set_attribute("data-submitting-at", &submitted_at);
            if let Ok(buttons) = form.query_selector_all(
                "button[type=\"submit\"], input[type=\"submit\"], button:not([type])",
            ) {
                for i in 0..buttons.length() {
                    if let Some(el) = buttons.item(i) {
                        if let Ok(el) = el.dyn_into::<web_sys::Element>() {
                            // 原本就禁用的按钮不打标记，恢复时不动它。
                            if el.has_attribute("disabled") {
                                continue;
                            }
                            let _ = el.set_attribute("disabled", "");
                            let _ = el.set_attribute("aria-disabled", "true");
                            let _ = el.set_attribute("data-guard-disabled", "1");
                        }
                    }
                }
            }
            // N2-F3：超时自动恢复——导航被取消/中断时不永久禁用。
            // 含文件输入的上传表单延长到 30 分钟：大文件慢上行
            // 超过 60 秒时按钮恢复会允许重复提交同一上传。
            // F37-L3：高风险表单（积分分发/批量删改，服务端
            // 无幂等）同样延长——慢 POST 超 60 秒未导航时
            // 恢复按钮等于放行重复分发/删除。
            let action = form.action();
            // F42-L8：高风险清单扩表 + 表单可自声明
            // data-guard-long 延长恢复。
            let high_risk = is_high_risk_action(&action) || form.has_attribute("data-guard-long");
            let has_file = high_risk
                || form
                    .query_selector("input[type=\"file\"]")
                    .ok()
                    .flatten()
                    .is_some();
            let form_clone = form.clone();
            set_timeout(
                move || {
                    // F42-L8：只恢复自己那次提交——online/
                    // pageshow 恢复后重交时，首交定时器到点
                    // 不得恢复在飞的第二交。
                    if form_clone.get_attribute("data-submitting-at").as_deref()
                        == Some(submitted_at.as_str())
                    {
                        restore_form(&form_clone);
                    }
                },
                Duration::from_secs(if has_file { 1800 } else { 60 }),
            );
        })
            as Box<dyn FnMut(web_sys::Event)>);
        let _ =
            document.add_event_listener_with_callback("submit", on_submit.as_ref().unchecked_ref());
        on_submit.forget();
        // bfcache 后退恢复：清标记并重新启用 guard 禁用的按钮。
        let on_pageshow =
            wasm_bindgen::closure::Closure::wrap(Box::new(move |_ev: web_sys::Event| {
                let Some(document) = web_sys::window().and_then(|w| w.document()) else {
                    return;
                };
                if let Ok(forms) = document.query_selector_all("form[data-submitting]") {
                    for i in 0..forms.length() {
                        if let Some(node) = forms.item(i) {
                            if let Ok(form) = node.dyn_into::<web_sys::HtmlFormElement>() {
                                restore_form(&form);
                            }
                        }
                    }
                }
            }) as Box<dyn FnMut(web_sys::Event)>);
        let _ = window
            .add_event_listener_with_callback("pageshow", on_pageshow.as_ref().unchecked_ref());
        on_pageshow.forget();
        // F-L5：上传提交后网络中断/取消导航时按钮锁 30 分钟
        // 无恢复入口——网络恢复（online 事件）即提前恢复含
        // 文件输入的 submitting 表单，用户可直接重试，不必
        // 整页刷新丢文件选择。F-M3：只恢复文件表单——普通
        // POST（积分分发/批量操作等）在飞时 online 恢复会
        // 放行重复提交，请求可能已到达服务端。
        let on_online = wasm_bindgen::closure::Closure::wrap(Box::new(move |_ev: web_sys::Event| {
            let Some(document) = web_sys::window().and_then(|w| w.document()) else {
                return;
            };
            if let Ok(forms) = document.query_selector_all("form[data-submitting]") {
                for i in 0..forms.length() {
                    if let Some(node) = forms.item(i) {
                        if let Ok(form) = node.dyn_into::<web_sys::HtmlFormElement>() {
                            // F-M3：仅文件表单（见上）。F37-L3：
                            // 提交后不足 30 秒不恢复——请求可能
                            // 已达服务端导入中，立即重交会重复
                            // 导入；满 30 秒仍未导航大概率已
                            // 失败，用户可重试。
                            let has_file = form
                                .query_selector("input[type=\"file\"]")
                                .ok()
                                .flatten()
                                .is_some();
                            let submitted_at_raw =
                                form.get_attribute("data-submitting-at").unwrap_or_default();
                            let submitted_at = submitted_at_raw
                                .split('-')
                                .next()
                                .and_then(|v| v.parse::<f64>().ok())
                                .unwrap_or(0.0);
                            let elapsed = js_sys::Date::now() - submitted_at;
                            // F44-M1：只有本次提交期间真经历过
                            // offline 才武装 online 恢复——上传
                            // 进行中的 online 抖动（未曾离线）
                            // 不再到点无条件恢复按钮放行重复
                            // 导入；真离线后恢复仍走 30 秒门槛。
                            let went_offline = form.get_attribute("data-went-offline").is_some();
                            if has_file && went_offline && elapsed >= 30_000.0 {
                                restore_form(&form);
                            } else if has_file && went_offline {
                                // F42-M4：online 早于 30 秒门槛
                                // 到达时排到点复查，不再锁死
                                // 到 30 分钟超时；复查时仍是
                                // 同一次提交才恢复。
                                let form_clone = form.clone();
                                let wait_ms = (30_000.0 - elapsed).max(0.0) as u64;
                                set_timeout(
                                    move || {
                                        if form_clone.get_attribute("data-submitting-at").as_deref()
                                            == Some(submitted_at_raw.as_str())
                                        {
                                            restore_form(&form_clone);
                                        }
                                    },
                                    Duration::from_millis(wait_ms),
                                );
                            }
                        }
                    }
                }
            }
        })
            as Box<dyn FnMut(web_sys::Event)>);
        let _ =
            window.add_event_listener_with_callback("online", on_online.as_ref().unchecked_ref());
        on_online.forget();
        // F44-M1：offline 事件给在飞文件表单打标记，
        // online 恢复只认带标记的表单（见上）。
        let on_offline =
            wasm_bindgen::closure::Closure::wrap(Box::new(move |_ev: web_sys::Event| {
                let Some(document) = web_sys::window().and_then(|w| w.document()) else {
                    return;
                };
                if let Ok(forms) = document.query_selector_all("form[data-submitting]") {
                    for i in 0..forms.length() {
                        if let Some(node) = forms.item(i) {
                            if let Ok(form) = node.dyn_into::<web_sys::HtmlFormElement>() {
                                let _ = form.set_attribute("data-went-offline", "1");
                            }
                        }
                    }
                }
            }) as Box<dyn FnMut(web_sys::Event)>);
        let _ =
            window.add_event_listener_with_callback("offline", on_offline.as_ref().unchecked_ref());
        on_offline.forget();
    }
}

// ---------------------------------------------------------------------------
// Player：HLS 播放器（§4.6 / §8）
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// hls.js 接线（m16，§8：非 Safari 走 MSE）
//
// 浏览器端（wasm32）才执行：`window.Hls` 是门户 `GET /vendor/hls.min.js`
// 提供的 UMD 全局（hls.js 1.5.13，见 `crates/iptv-portal/vendor/README.md`）。
// 全部经 `js-sys::Reflect` 调方法，不手写 JS 字符串拼接；服务端渲染时
// 这些函数直接返回默认值——非 wasm 目标上调 `web-sys` 导入函数会 panic，
// 故每个入口先过 `cfg!(target_arch = "wasm32")`。
// ---------------------------------------------------------------------------

use std::cell::RefCell;

// 当前播放会话的 hls.js 实例（`new Hls()` 的返回值）；只在浏览器端有值。
// 挂 thread_local 而不是信号里：`JsValue` 不是 `Send`，进不了 Leptos 信号。
thread_local! {
    static HLS_INSTANCE: RefCell<Option<wasm_bindgen::JsValue>> = const { RefCell::new(None) };
}

/// 播放器代次（N-F4）：每次 Player 挂载递增并捕获自己的代次；
/// 退避/轮询/刷新定时器回调先校验代次，组件卸载（或新播放器
/// 挂载）后旧定时器即使没被 clear 也不会作用到新实例/已摘除的
/// video 上（旧实现退避期间换台，旧定时器会对新实例 loadSource
/// 旧 URL）。与 HLS_INSTANCE 同为单播放器假设。
static PLAYER_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

thread_local! {
    /// 本代次播放器登记的待触发定时器句柄（id, handle），卸载时
    /// 逐个 clear；回调触发时自摘除，句柄表只含待触发项，长播
    /// 不无界累积（N3-F1）。
    static PLAYER_TIMERS: RefCell<Vec<(u64, TimeoutHandle)>> = const { RefCell::new(Vec::new()) };
    /// 主动续签定时器单独一槽：重新武装前先取消旧的（N3-F1，
    /// 此前每次成功续签新武装、旧的不取消，续签越播越密）。
    static REFRESH_TIMER: RefCell<Option<TimeoutHandle>> = const { RefCell::new(None) };
}

static PLAYER_TIMER_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

thread_local! {
    /// 在飞续签请求的 abort 句柄（F-M1）：超时重武装前先 abort
    /// 旧请求，迟到旧签不会再落地与新签竞态（Leptos Action 的
    /// version 每完成一次就自增、value 只留最后完成者，旧签
    /// 迟到会被误当新签接收、真新签反而被丢弃）。
    static REFRESH_ABORT: RefCell<Option<leptos::reactive::actions::ActionAbortHandle>> =
        const { RefCell::new(None) };
}

/// abort 并清掉在飞续签（无在飞时无操作）。
fn abort_pending_refresh() {
    REFRESH_ABORT.with(|slot| {
        if let Some(handle) = slot.borrow_mut().take() {
            handle.abort();
        }
    });
}

fn player_generation_current(gen: u64) -> bool {
    PLAYER_GENERATION.load(std::sync::atomic::Ordering::SeqCst) == gen
}

/// 登记一个带代次校验的播放器定时器（句柄存入 PLAYER_TIMERS，
/// 卸载时 clear；回调执行前再校验代次双保险）。
fn player_timer(gen: u64, delay: Duration, cb: impl FnOnce() + 'static) {
    if !cfg!(target_arch = "wasm32") {
        return;
    }
    let id = PLAYER_TIMER_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
    if let Ok(handle) = set_timeout_with_handle(
        move || {
            // 触发即自摘除，句柄表不累积已执行项（N3-F1）。
            PLAYER_TIMERS.with(|timers| timers.borrow_mut().retain(|(tid, _)| *tid != id));
            if player_generation_current(gen) {
                cb();
            }
        },
        delay,
    ) {
        PLAYER_TIMERS.with(|timers| timers.borrow_mut().push((id, handle)));
    }
}

/// 武装主动续签定时器：先取消上一只（N3-F1），触发时清槽再回调。
fn arm_refresh_timer_handle(gen: u64, delay: Duration, cb: impl FnOnce() + 'static) {
    if !cfg!(target_arch = "wasm32") {
        return;
    }
    clear_refresh_timer();
    if let Ok(handle) = set_timeout_with_handle(
        move || {
            REFRESH_TIMER.with(|slot| *slot.borrow_mut() = None);
            if player_generation_current(gen) {
                cb();
            }
        },
        delay,
    ) {
        REFRESH_TIMER.with(|slot| *slot.borrow_mut() = Some(handle));
    }
}

fn clear_refresh_timer() {
    if !cfg!(target_arch = "wasm32") {
        return;
    }
    REFRESH_TIMER.with(|slot| {
        if let Some(handle) = slot.borrow_mut().take() {
            handle.clear();
        }
    });
}

fn clear_player_timers() {
    if !cfg!(target_arch = "wasm32") {
        return;
    }
    clear_refresh_timer();
    PLAYER_TIMERS.with(|timers| {
        for (_, handle) in timers.borrow_mut().drain(..) {
            handle.clear();
        }
    });
}

/// 当前时刻毫秒（wasm）；非 wasm 返回 0（SSR 不用）。
fn now_ms() -> f64 {
    #[cfg(target_arch = "wasm32")]
    {
        js_sys::Date::now()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        0.0
    }
}

/// 播放 URL 提前刷新延迟（纯函数）：TTL 剩余 30 秒时刷新换新签；
/// TTL 本身很短时取一半，避免刚拿到就过期。未知/已过期（<=0）
/// 5 秒后刷新。
fn refresh_delay_sec(ttl_sec: i64) -> u64 {
    if ttl_sec <= 0 {
        5
    } else {
        (ttl_sec - 30).max(ttl_sec / 2).max(5) as u64
    }
}

/// 父级注入的播放 URL 刷新动作（N-F4）：入参为当前清晰度，
/// 重新 start_playback 换新签的 play_url（签名默认 300 秒过期，
/// 不刷新长播约 5 分钟后代理 403、重试只重拉过期 URL 必死）。
pub type PlaybackRefreshAction =
    Action<Option<String>, Result<Option<PlaybackStartResponse>, ServerFnError>>;

/// `window.Hls` 构造函数；脚本未加载（或加载失败）时 `None`。
fn hls_constructor() -> Option<js_sys::Function> {
    if !cfg!(target_arch = "wasm32") {
        return None;
    }
    use wasm_bindgen::JsCast;
    let window = web_sys::window()?;
    let ctor = js_sys::Reflect::get(&window, &wasm_bindgen::JsValue::from_str("Hls")).ok()?;
    if ctor.is_undefined() || ctor.is_null() {
        return None;
    }
    ctor.dyn_into::<js_sys::Function>().ok()
}

/// `Hls.isSupported()`（MSE 与关键 API 是否可用）。
fn hls_is_supported(ctor: &js_sys::Function) -> bool {
    use wasm_bindgen::JsCast;
    let func = js_sys::Reflect::get(ctor, &wasm_bindgen::JsValue::from_str("isSupported"))
        .ok()
        .and_then(|v| v.dyn_into::<js_sys::Function>().ok());
    func.and_then(|f| f.call0(&wasm_bindgen::JsValue::NULL).ok())
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

/// 在 hls.js 实例上调一个方法（`loadSource` / `attachMedia` / `startLoad` /
/// `destroy` / `on` 等），忽略返回值；实例不存在或方法缺失时静默 no-op。
fn hls_call(method: &str, args: &[wasm_bindgen::JsValue]) {
    if !cfg!(target_arch = "wasm32") {
        return;
    }
    HLS_INSTANCE.with(|cell| {
        let borrowed = cell.borrow();
        let Some(instance) = borrowed.as_ref() else {
            return;
        };
        let Ok(func) = js_sys::Reflect::get(instance, &wasm_bindgen::JsValue::from_str(method))
        else {
            return;
        };
        use wasm_bindgen::JsCast;
        let Ok(func) = func.dyn_into::<js_sys::Function>() else {
            return;
        };
        let argv = js_sys::Array::new();
        for arg in args {
            argv.push(arg);
        }
        let _ = func.apply(instance, &argv);
    });
}

/// 在实例上挂一个 hls.js 事件监听（`hls.on(event, cb)`）。
/// 回调签名与 hls.js 一致：`(event, data)`。
/// `Closure` 随播放器生命周期 `forget`——组件卸载时 `hls_destroy()` 会让
/// hls.js 摘掉全部监听，泄漏止于一次播放页挂载的两个小闭包。
fn hls_on<F>(event: &str, callback: F)
where
    F: FnMut(wasm_bindgen::JsValue, wasm_bindgen::JsValue) + 'static,
{
    if !cfg!(target_arch = "wasm32") {
        return;
    }
    let closure = wasm_bindgen::closure::Closure::wrap(
        Box::new(callback) as Box<dyn FnMut(wasm_bindgen::JsValue, wasm_bindgen::JsValue)>
    );
    hls_call(
        "on",
        &[
            wasm_bindgen::JsValue::from_str(event),
            closure.as_js_value().clone(),
        ],
    );
    closure.forget();
}

/// 读 `hls.levels`：每档 `(原始下标, height, bitrate)`；未就绪时空
/// vec。过滤 height==0 的档位时保留原始下标，按钮选档与
/// `hls.nextLevel` 的真实下标不错位（N-F4）。
fn hls_levels() -> Vec<(usize, u32, u64)> {
    if !cfg!(target_arch = "wasm32") {
        return Vec::new();
    }
    let mut out = Vec::new();
    HLS_INSTANCE.with(|cell| {
        let borrowed = cell.borrow();
        let Some(instance) = borrowed.as_ref() else {
            return;
        };
        let Ok(v) = js_sys::Reflect::get(instance, &wasm_bindgen::JsValue::from_str("levels"))
        else {
            return;
        };
        if !js_sys::Array::is_array(&v) {
            return;
        }
        let arr = js_sys::Array::from(&v);
        for i in 0..arr.length() {
            let item = arr.get(i);
            let height = js_sys::Reflect::get(&item, &wasm_bindgen::JsValue::from_str("height"))
                .ok()
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0) as u32;
            let bitrate = js_sys::Reflect::get(&item, &wasm_bindgen::JsValue::from_str("bitrate"))
                .ok()
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0) as u64;
            if height > 0 {
                out.push((i as usize, height, bitrate));
            }
        }
    });
    out
}

/// 选档：`level = -1` 为自动（ABR），否则为 `hls.levels` 的下标。
fn hls_set_level(level: i32) {
    if !cfg!(target_arch = "wasm32") {
        return;
    }
    HLS_INSTANCE.with(|cell| {
        if let Some(instance) = cell.borrow().as_ref() {
            let _ = js_sys::Reflect::set(
                instance,
                &wasm_bindgen::JsValue::from_str("nextLevel"),
                &wasm_bindgen::JsValue::from_f64(level as f64),
            );
        }
    });
}

/// 退避重载（MSE 模式）：新 URL 重新 `loadSource` + `startLoad`。
/// 原生模式下无实例，no-op（`src` 信号刷新即重载）。
fn hls_reload(url: &str) {
    if !cfg!(target_arch = "wasm32") {
        return;
    }
    hls_call("loadSource", &[wasm_bindgen::JsValue::from_str(url)]);
    hls_call("startLoad", &[]);
}

/// 销毁实例（组件卸载时）；无实例时 no-op。
fn hls_destroy() {
    if !cfg!(target_arch = "wasm32") {
        return;
    }
    hls_call("destroy", &[]);
    HLS_INSTANCE.with(|cell| *cell.borrow_mut() = None);
}

/// 浏览器端把 hls.js 接到 `<video>` 上（`video` 由 `NodeRef::on_load` 给）。
/// - Safari（`canPlayType("application/vnd.apple.mpegurl")` 非空）→ 原生直挂，
///   什么都不做，`src` 信号继续负责播放与重连。
/// - 其余浏览器：等 `window.Hls` 就绪（`<script src="/vendor/hls.min.js">`
///   在本组件视图里同步加载，一般已就绪；未就绪则 100ms 轮询，最多 5s），
///   `Hls.isSupported()` 时建实例并接上；不支持或超时则回落原生直挂
///   （`src` 信号仍在，Chrome 下走原有 `on:error` 退避）。
///
/// 挂载后：`MANIFEST_PARSED` 读 `hls.levels` 填清晰度档位（`on_levels`，
/// 由调用方同时清退避计数/横幅）；致命 `ERROR` 走同一指数退避
/// （`on_fatal_error`）。
fn hls_attach(
    gen: u64,
    video: web_sys::HtmlVideoElement,
    video_src: impl Fn() -> String + Copy + 'static,
    on_levels: impl Fn(Vec<(usize, u32, u64)>) + Copy + 'static,
    on_fatal_error: impl Fn(Option<u16>) + Copy + 'static,
    set_active: impl Fn(bool) + Copy + 'static,
) {
    if !cfg!(target_arch = "wasm32") {
        return;
    }
    // Safari 原生 HLS：canPlayType 返回 "probably"/"maybe"。
    let native = !video
        .can_play_type("application/vnd.apple.mpegurl")
        .is_empty();
    if native {
        return;
    }
    hls_try_attach(
        gen,
        video,
        video_src,
        on_levels,
        on_fatal_error,
        set_active,
        50,
    );
}

/// 等 `window.Hls` 就绪后建实例（`tries_left` 轮 100ms 轮询）。
fn hls_try_attach(
    gen: u64,
    video: web_sys::HtmlVideoElement,
    video_src: impl Fn() -> String + Copy + 'static,
    on_levels: impl Fn(Vec<(usize, u32, u64)>) + Copy + 'static,
    on_fatal_error: impl Fn(Option<u16>) + Copy + 'static,
    set_active: impl Fn(bool) + Copy + 'static,
    tries_left: u32,
) {
    if !cfg!(target_arch = "wasm32") || !player_generation_current(gen) {
        return;
    }
    if let Some(ctor) = hls_constructor() {
        // Hls 存在但 MSE 不支持 → 回落原生直挂。
        if hls_is_supported(&ctor) {
            hls_attach_now(
                video,
                ctor,
                video_src,
                on_levels,
                on_fatal_error,
                set_active,
            );
        }
        return;
    }
    if tries_left == 0 {
        // 脚本 5s 未就绪 → 回落原生直挂（on:error 退避兜底）。
        return;
    }
    // N-F4：轮询定时器登记句柄 + 代次校验，卸载后不再建实例、
    // 不再 attachMedia 已摘除的 video。
    player_timer(gen, Duration::from_millis(100), move || {
        hls_try_attach(
            gen,
            video,
            video_src,
            on_levels,
            on_fatal_error,
            set_active,
            tries_left - 1,
        );
    });
}

/// `new Hls()` + 事件接线 + `loadSource` + `attachMedia`。
fn hls_attach_now(
    video: web_sys::HtmlVideoElement,
    ctor: js_sys::Function,
    video_src: impl Fn() -> String + Copy + 'static,
    on_levels: impl Fn(Vec<(usize, u32, u64)>) + Copy + 'static,
    on_fatal_error: impl Fn(Option<u16>) + Copy + 'static,
    set_active: impl Fn(bool) + Copy + 'static,
) {
    let Ok(instance) = js_sys::Reflect::construct(&ctor, &js_sys::Array::new()) else {
        return;
    };
    HLS_INSTANCE.with(|cell| *cell.borrow_mut() = Some(instance));
    // 先置 MSE 模式：把原生 src 属性摘掉，避免浏览器对 .m3u8 再发起一次
    // 原生加载（Chrome 下会直接报 error，误触 on:error 退避）。
    set_active(true);
    // MANIFEST_PARSED：读档位。
    hls_on("hlsManifestParsed", move |_, _| {
        on_levels(hls_levels());
    });
    // ERROR：只有 fatal 才走退避；非致命由 hls.js 内部恢复。
    // 带上 HTTP 状态码（签名过期时代理回 403），退避重试前据此
    // 重新 start_playback 换新签，而不是重拉过期 URL（N-F4）。
    hls_on("hlsError", move |_, data| {
        let fatal = js_sys::Reflect::get(&data, &wasm_bindgen::JsValue::from_str("fatal"))
            .ok()
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if fatal {
            let code = js_sys::Reflect::get(&data, &wasm_bindgen::JsValue::from_str("response"))
                .ok()
                .and_then(|resp| {
                    js_sys::Reflect::get(&resp, &wasm_bindgen::JsValue::from_str("code")).ok()
                })
                .and_then(|v| v.as_f64())
                .map(|c| c as u16);
            on_fatal_error(code);
        }
    });
    hls_call(
        "loadSource",
        &[wasm_bindgen::JsValue::from_str(&video_src())],
    );
    hls_call("attachMedia", &[wasm_bindgen::JsValue::from(video)]);
}

/// F42-L5：稳定结算信号束（Copy，可进递归定时器）。
#[derive(Clone, Copy)]
struct StableSignals {
    attempts: RwSignal<u32>,
    stable_progress: RwSignal<f64>,
    segment_progress: RwSignal<f64>,
    anchor_ct: RwSignal<f64>,
    anchor_ms: RwSignal<f64>,
    token: RwSignal<u64>,
    paused: RwSignal<bool>,
    failed: RwSignal<bool>,
    /// F44-L5：连续冻结枪数 / 冻结重连请求计数（Effect 转 schedule_retry）。
    frozen_strikes: RwSignal<u32>,
    frozen_retry: RwSignal<u32>,
    video_ref: NodeRef<leptos::html::Video>,
}

/// 结算自锚点以来的播放进度（F37-L2 口径）。
fn settle_stable(sig: StableSignals) -> f64 {
    let anchor = sig.anchor_ct.get_untracked();
    if anchor < 0.0 {
        return 0.0;
    }
    sig.anchor_ct.set(-1.0);
    let Some(ct) = sig.video_ref.get_untracked().map(|v| v.current_time()) else {
        return 0.0;
    };
    let elapsed = ((now_ms() - sig.anchor_ms.get_untracked()) / 1000.0).max(0.0);
    let delta = (ct - anchor).clamp(0.0, elapsed + 2.0);
    if delta <= 0.0 {
        return 0.0;
    }
    sig.segment_progress.update(|v| *v += delta);
    let total = sig.stable_progress.get_untracked() + delta;
    if total >= 30.0 {
        sig.attempts.set(0);
        sig.stable_progress.set(0.0);
    } else {
        sig.stable_progress.set(total);
    }
    delta
}

/// F42-L5：稳定窗口定时器续武装——本枪结算未满 30 秒
/// 时重锚并再武装下一枪（此前只发一枪，冻结恢复后无
/// 新 playing/waiting 事件时 attempts 永不清零）；已清
/// 零且无累计时停（下次 playing 重新武装）。
fn arm_stable_timer(gen: u64, sig: StableSignals, tok: u64) {
    player_timer(gen, Duration::from_secs(30), move || {
        if sig.token.get_untracked() != tok
            || sig.paused.get_untracked()
            || sig.failed.get_untracked()
        {
            return;
        }
        let delta = settle_stable(sig);
        let element_paused = sig
            .video_ref
            .get_untracked()
            .map(|v| v.paused() || v.ended())
            .unwrap_or(true);
        if let Some(video) = sig.video_ref.get_untracked() {
            sig.anchor_ct.set(video.current_time());
            sig.anchor_ms.set(now_ms());
        }
        // F44-L5：冻结无事件（解码器挂死，不发 waiting/
        // stalled/error）时连续 2 枪（60 秒）delta=0 转
        // 重连；attempts=0 同样监控（此前 attempts=0 且无
        // 累计时定时器停摆，冻结永不自愈）。有进展清枪数。
        if delta > 0.0 {
            sig.frozen_strikes.set(0);
        } else if !element_paused {
            let strikes = sig.frozen_strikes.get_untracked() + 1;
            if strikes >= 2 {
                sig.frozen_strikes.set(0);
                sig.frozen_retry.update(|v| *v += 1);
                return;
            }
            sig.frozen_strikes.set(strikes);
        }
        arm_stable_timer(gen, sig, tok);
    });
}

/// 播放器。
///
/// - `<video>` 播放 HLS：Safari（`canPlayType("application/vnd.apple.mpegurl")`
///   非空）用原生 HLS 直挂 `src`；其余浏览器走 hls.js 1.5.13（MSE，
///   `GET /vendor/hls.min.js`，见 `crates/iptv-portal/vendor/README.md`），
///   `new Hls()` + `loadSource` + `attachMedia`，`src` 属性随即摘掉；
///   hls.js 未加载或 `Hls.isSupported()` 为假时回落原生直挂。
///   播放器链路（`play_url` 为后端签发的短时效 HMAC 地址，§6.4/§8）。
/// - 多码率：hls.js 自动选档（ABR）；`MANIFEST_PARSED` 后读 `hls.levels`
///   出清晰度档位行，可点“自动”或指定档（`hls.nextLevel`）。
/// - 缓冲/错误：`on:error` 触发指数退避重连（1s → 2s → 4s → 8s → 16s → 32s，
///   最多 5 次），`set_timeout` 到时后刷新 `src`（加 `retry` 参数避缓存）；
///   MSE 模式下改调 hls.js `loadSource` 重拉，`on:error` 由 hls.js 的
///   致命 ERROR 事件接管（同款退避计数）。
/// - 清晰度切换：调 server fn `start_playback`（见门户 crate）重新
///   `POST /api/v1/playback/start` 取新签名的 `play_url`。
/// - 5 次失败后：调 server fn `stop_playback` 结束实例并显示错误。
#[component]
pub fn Player(
    channel: Channel,
    initial: PlaybackStartResponse,
    #[prop(optional)] qualities: Option<Vec<String>>,
    /// 5 次重连失败后回调（父级接 `stop_playback` server fn，真实释放播放会话）。
    #[prop(optional)]
    on_failed: Option<Callback<String>>,
    /// 播放 URL 刷新动作（N-F4，父级接重新 `start_playback` 的
    /// server fn）：签名到期前主动刷新、403/致命错误退避重试前
    /// 刷新换新签；未注入时退回重拉旧 URL 的旧行为。
    #[prop(optional)]
    refresh_action: Option<PlaybackRefreshAction>,
    /// 当前清晰度（N3-F3：WatchPage 把 `?quality=` 传入初始化
    /// 信号，此前恒 auto，续签把用户选的档位打回 auto）。
    #[prop(optional, into)]
    initial_quality: Option<String>,
) -> impl IntoView {
    // N-F4：本挂载的代次。全部定时器（退避/轮询/刷新）登记句柄
    // 并校验代次；卸载时 clear 句柄 + 代次失效 + 销毁 hls 实例，
    // 旧定时器不再作用到新播放器或已摘除的 video。
    let gen = PLAYER_GENERATION.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
    let qualities = qualities.unwrap_or_else(|| {
        vec![
            "auto".to_string(),
            "1080p".to_string(),
            "720p".to_string(),
            "480p".to_string(),
        ]
    });
    // play_url = 最新签发的 URL；loaded_url = 播放器当前实际加载的
    // URL。主动续签只更新 play_url 不重载（N3-F1），两者不一致即
    // 有待应用的新签（pending_url），下次重载/出错/恢复播放时换上。
    let play_url = RwSignal::new(initial.play_url.clone());
    let loaded_url = RwSignal::new(initial.play_url.clone());
    let pending_url = RwSignal::new(false);
    // 当前加载 URL 的到期时刻（毫秒，wasm）；恢复播放时据此决定
    // 是否必须换新签重载。
    let loaded_deadline_ms =
        RwSignal::new(now_ms() + (initial.expires_in_sec.max(0) as f64) * 1000.0);
    // 最新签发 URL（play_url）的到期时刻（F-L1）：reload 应用
    // pending 新签时 loaded_deadline 直接取它，不再按全量 TTL
    // 从 reload 时刻重算高估剩余。
    let play_deadline_ms = RwSignal::new(loaded_deadline_ms.get_untracked());
    // 本次续签 dispatch 时刻（F-M1）：结果到达时按已耗时间扣
    // TTL，迟到旧签不再按全量 TTL 武装下一次续签。
    let dispatch_started_ms = RwSignal::new(0.0f64);
    // stall 看门狗（F-M2）：waiting/stalled 持续无 playing 时
    // 换签重载；token 防旧定时器误触，active 防重复武装。
    let stall_token = RwSignal::new(0u32);
    let stall_active = RwSignal::new(false);
    // Retry 防连点自动解锁（F-L2）：retrying 置位 20 秒后若
    // 仍未出画自动复位，stall 时重试按钮不永久锁死。
    let retry_token = RwSignal::new(0u32);
    let session_uid = RwSignal::new(initial.session_uid.clone());
    let expires_in = RwSignal::new(initial.expires_in_sec);
    let quality = RwSignal::new(
        initial_quality
            .filter(|q| qualities.contains(q))
            .or_else(|| qualities.first().cloned())
            .unwrap_or_else(|| "1080p".to_string()),
    );
    // 元素实际暂停态（F-M5）：初值 true 与元素一致——直达/
    // 刷新播放页时有声 autoplay 被浏览器拦截，元素实际
    // paused 且不发 pause 事件，此前信号恒 false，stall
    // 看门狗误判累积 attempts 直至 failed。play/pause 事件
    // 同步本信号；stall 守卫以它（并复查元素）为准。
    let paused = RwSignal::new(true);
    // 播放意图（驱动 autoplay 属性）：初始想播；用户手动
    // 暂停清、手动播放置。autoplay 被拦时意图仍在，重载
    // 后继续尝试 autoplay，不因实际 paused 摘除属性。
    let want_play = RwSignal::new(true);
    // 重试进行中（N3-F3：Retry 防连点，播放中反复 start_playback）。
    let retrying = RwSignal::new(false);
    let attempts = RwSignal::new(0u32);
    // F-M6：退避定时器在飞标记——同一故障被 error+stall/
    // hls 多个 fatal 双触发时只合并意图不重复计数；定时器
    // 到时/手动重试/出画时清。
    let retry_pending = RwSignal::new(false);
    // F-M2：稳定播放窗口——playing/MANIFEST_PARSED 不再立即
    // 清零 attempts，连续稳定播放满 30 秒才清；ended/抖动源
    // 短暂出画再失败时 attempts 累计到上限转 failed，不再
    // 无限重连。token 取消旧窗口（pause/ended/error 时递增）。
    let stable_token = RwSignal::new(0u64);
    // F37-L2：稳定窗口按播放进度而非墙钟——累计已验证的
    // currentTime 前进量（缓冲/暂停时结算部分进度，弱网
    // 反复缓冲也能累计满 30 秒清零；画面冻结不前进永不
    // 清零）。segment 为本段连续播放进度（ended 时结算），
    // ended_streak 独立计数：每轮播 31 秒就 ended 的源
    // attempts 会被清零，但 streak 不清（单段满 180 秒才
    // 清），连 ended 超 5 次转 failed，不再无限重连。
    let stable_progress = RwSignal::new(0.0f64);
    let segment_progress = RwSignal::new(0.0f64);
    let stable_anchor_ct = RwSignal::new(-1.0f64);
    let stable_anchor_ms = RwSignal::new(0.0f64);
    let ended_streak = RwSignal::new(0u32);
    // F-L5：重载触发的 pause 抑制窗口（毫秒时刻）——窗口内
    // 的 pause 视为重载副作用不清除播放意图，窗口外（含
    // 退避等待期间）的 pause 是用户手动暂停，清除意图，
    // 退避到时不再自动恢复播放。
    let suppress_pause_until_ms = RwSignal::new(0.0f64);
    let retry_timer_token = RwSignal::new(0u32);
    let reload_nonce = RwSignal::new(0u32);
    let status = RwSignal::new(String::new());
    let failed = RwSignal::new(false);
    // m16：MSE 模式（hls.js 已接管）/ 清单档位 / 当前档（-1 = 自动 ABR）。
    let hls_active = RwSignal::new(false);
    let hls_levels = RwSignal::new(Vec::<(usize, u32, u64)>::new());
    let hls_level = RwSignal::new(-1i32);
    // N-F4 刷新状态：awaiting_refresh = 等待的 action version
    // （0 = 无在飞刷新）；refresh_for_retry 区分主动续签与错误
    // 重试（后者刷新结果回来必须重载，前者同样重载换新 URL）；
    // refresh_failures = 主动续签连续失败次数。
    let awaiting_refresh = RwSignal::new(0usize);
    // N3-F2：15 秒超时后迟到的成功结果仍接收——记录超时那次的
    // version，结果到达时照常换新签并重新武装，不再整链死亡。
    let timed_out_refresh = RwSignal::new(0usize);
    let refresh_for_retry = RwSignal::new(false);
    // N3-F2 超时后重新武装的触发信号（见 dispatch_refresh 超时回调）。
    let rearm_trigger = RwSignal::new(0u32);
    let refresh_failures = RwSignal::new(0u32);
    let video_ref = NodeRef::<leptos::html::Video>::new();
    // F37-L2：结算自锚点以来的播放进度（currentTime 前进量
    // 以墙钟 elapsed+2s 封顶，seek 跳跃不虚增），累计满
    // 30 秒清 attempts。暂停/缓冲/ended 时调用。
    let frozen_strikes = RwSignal::new(0u32);
    let frozen_retry = RwSignal::new(0u32);
    let stable_sig = StableSignals {
        attempts,
        stable_progress,
        segment_progress,
        anchor_ct: stable_anchor_ct,
        anchor_ms: stable_anchor_ms,
        token: stable_token,
        paused,
        failed,
        frozen_strikes,
        frozen_retry,
        video_ref,
    };
    let accumulate_stable = move || settle_stable(stable_sig);
    let channel_id = channel.id;
    let channel_name = channel
        .display_name
        .clone()
        .unwrap_or_else(|| channel.name.clone());
    let mark_retrying = move || {
        retrying.set(true);
        let tok = retry_token.get_untracked() + 1;
        retry_token.set(tok);
        player_timer(gen, Duration::from_secs(20), move || {
            if retry_token.get_untracked() == tok {
                retrying.set(false);
            }
        });
    };
    // src 只在 reload_nonce 变化时变；退避延迟到时才由定时器 bump 它。
    // 基准是 loaded_url 而非 play_url：主动续签换 play_url 不触发
    // src 变化、不重载（N3-F1）。
    let video_src = move || {
        let base = loaded_url.get();
        let n = reload_nonce.get();
        if n == 0 {
            base
        } else {
            format!("{base}&retry={n}")
        }
    };
    // 重载：把最新签发的 play_url 应用到播放器（原生刷 src / MSE
    // loadSource）。暂停态重载后立即再 pause，不靠 autoplay 恢复
    // （N3-F1；autoplay 属性亦随 paused 动态摘除，见视图）。
    let reload_current = move || {
        suppress_pause_until_ms.set(now_ms() + 2_000.0);
        loaded_url.set(play_url.get_untracked());
        pending_url.set(false);
        loaded_deadline_ms.set(play_deadline_ms.get_untracked());
        reload_nonce.update(|v| *v += 1);
        if hls_active.get_untracked() {
            hls_reload(&video_src());
        }
        if !want_play.get_untracked() {
            if let Some(video) = video_ref.get() {
                let _ = video.pause();
            }
        }
    };
    // 发起一次刷新（for_retry=true 为错误重试/手动重试触发）。
    // 已有在飞刷新时不重复 dispatch，只把本次意图并入结果处理；
    // 15 秒无结果按失败兜底（重试则重载旧 URL，主动续签则稍后
    // 再试），不让播放器卡在等待刷新上。
    let dispatch_refresh = move |for_retry: bool| {
        let Some(action) = refresh_action else {
            if for_retry {
                reload_current();
            }
            return;
        };
        if awaiting_refresh.get_untracked() != 0 {
            if for_retry {
                refresh_for_retry.set(true);
            }
            return;
        }
        if timed_out_refresh.get_untracked() != 0 {
            // F-M1：旧请求已超时但可能迟到。主动续签不叠加新
            // dispatch（等看门狗 abort 后重武装）；错误/手动
            // 重试不等——先 abort 旧请求再发新的，旧签永不落地。
            if !for_retry {
                return;
            }
            abort_pending_refresh();
            timed_out_refresh.set(0);
        }
        let awaiting = action.version().get_untracked() + 1;
        awaiting_refresh.set(awaiting);
        // 新一次 dispatch 取代旧的超时等待（旧迟到结果不再接收，
        // 避免旧 URL 覆盖新签）。
        timed_out_refresh.set(0);
        refresh_for_retry.set(for_retry);
        // N3-F3：续签传当前档位（quality 信号已由 initial_quality
        // 初始化、按钮点击同步更新）。
        dispatch_started_ms.set(now_ms());
        let handle = action.dispatch(Some(quality.get_untracked()));
        REFRESH_ABORT.with(|slot| *slot.borrow_mut() = Some(handle));
        player_timer(gen, Duration::from_secs(15), move || {
            if awaiting_refresh.get_untracked() == awaiting {
                awaiting_refresh.set(0);
                // N3-F2：超时不丢弃——记下 version，迟到成功仍由
                // 结果 Effect 接收并重新武装；同时主动续签场景
                // 10 秒后重新武装一次，不让续签链死亡。
                timed_out_refresh.set(awaiting);
                if refresh_for_retry.get_untracked() {
                    reload_current();
                }
                // F-M1：再给迟到结果 20 秒（到达时按 dispatch
                // 时刻扣 TTL 接收）；仍无结果判定挂死，先
                // abort 旧请求再重武装——旧签此后永不落地，
                // 不会与新签竞态。经 rearm_trigger 信号触发
                //（闭包不能递归引用自身，见下方 Effect）。
                // 重试分支同样设看门狗：此前重试超时只 reload、
                // timed_out_refresh 残留非零，此后所有主动续签
                // 都在 dispatch_refresh 入口被挡下且无新定时器，
                // 续签链永久死亡（长播旧签到期只能靠 stall/
                // error 恢复）。
                player_timer(gen, Duration::from_secs(20), move || {
                    if timed_out_refresh.get_untracked() == awaiting {
                        abort_pending_refresh();
                        timed_out_refresh.set(0);
                        rearm_trigger.update(|v| *v += 1);
                    }
                });
            }
        });
    };
    // 主动续签定时器：到期前 30 秒刷新（见 refresh_delay_sec）。
    let arm_refresh_timer = move |ttl_sec: i64| {
        if refresh_action.is_none() {
            return;
        }
        // N3-F1：单槽武装，旧定时器先取消。
        arm_refresh_timer_handle(
            gen,
            Duration::from_secs(refresh_delay_sec(ttl_sec)),
            move || dispatch_refresh(false),
        );
    };

    // N3-F2：超时重武装触发（dispatch_refresh 闭包不能递归引用
    // 自身，经信号转一手）。
    Effect::new(move |_| {
        if rearm_trigger.get() > 0 {
            dispatch_refresh(false);
        }
    });

    // 指数退避重连：错误后按 2^attempts 秒延迟，延迟到时先刷新
    // 签名 URL 再重载（N-F4：403 多为签名过期，重拉旧 URL 必死；
    // 刷新失败则重载旧 URL 兜底，见下方 action 结果 Effect）。
    // 由 `on:error` 与 hls.js 致命 ERROR 共用。
    let schedule_retry = move || {
        // F-M6 去重：已有退避定时器在飞、或重试刷新已在飞
        // 时，同一故障的后续触发（stall 定时器到时、hls.js
        // 连发 fatal）只合并意图，不再 attempts+1 另设定时
        // 器——此前同一故障可快速烧满 5 次提前 failed。
        if retry_pending.get_untracked()
            || (awaiting_refresh.get_untracked() != 0 && refresh_for_retry.get_untracked())
        {
            return;
        }
        // F-M2：故障即取消稳定播放窗口，attempts 不被清零。
        // F37-L2：锚点一并作废（故障段进度不结算；ended
        // 路径已在调用前结算），segment 清零。
        stable_token.update(|v| *v += 1);
        stable_anchor_ct.set(-1.0);
        segment_progress.set(0.0);
        // F42-L5：故障前累计进度不跨故障保留——重试播
        // 2 秒不得靠旧累计清 attempts。
        stable_progress.set(0.0);
        // F-L6：一次故障只计一次 attempts——旧 pending 分支
        // 先 +1、超限落入下方再 +1，同一故障双计。
        let n = attempts.get_untracked() + 1;
        attempts.set(n);
        // N3-F1：已有续签好的新 URL 待应用时出错，多半是旧签到期
        // 403——立即换新签重载，不走退避（仍计一次尝试防死循环：
        // 重载后 pending 已清，再出错走正常退避）。
        if pending_url.get_untracked() && !failed.get_untracked() && n <= 5 {
            mark_retrying();
            reload_current();
            return;
        }
        if n > 5 {
            retry_pending.set(false);
            failed.set(true);
            retrying.set(false);
            status.set(t_or("errors.e50301", "Channel source unavailable"));
            clear_player_timers();
            // 真实结束播放实例：父级（WatchPage）把 `stop_playback` server fn
            // 接到 on_failed；无回调时实例由服务端空闲窗口兜底过期。
            if let Some(cb) = on_failed {
                cb.run(session_uid.get_untracked());
            }
            return;
        }
        mark_retrying();
        retry_pending.set(true);
        let tok = retry_timer_token.get_untracked() + 1;
        retry_timer_token.set(tok);
        let delay = 1u64 << n.min(5);
        status.set(t_args_or(
            "portal.player-retrying",
            &[("n", n.to_string()), ("secs", delay.to_string())],
            format!("Reconnecting… attempt {n}, retry in {delay}s"),
        ));
        player_timer(gen, Duration::from_secs(delay), move || {
            // 出画/手动重试已清 pending 并换代次时，旧定时器
            // 不再 dispatch 刷新重载打断正常播放。
            if retry_timer_token.get_untracked() != tok || !retry_pending.get_untracked() {
                return;
            }
            retry_pending.set(false);
            // F-L5：退避期间用户手动暂停（want_play 已清）则
            // 不再自动重连恢复；用户点播放/Retry 时再走。
            if want_play.get_untracked() {
                dispatch_refresh(true);
            } else {
                retrying.set(false);
                status.set(String::new());
            }
        });
    };
    // F44-L5：冻结重连请求转 schedule_retry（稳定定时器
    // 闭包拿不到 schedule_retry，经计数信号转一手）。
    Effect::new(move |_| {
        if frozen_retry.get() > 0 && !paused.get_untracked() && !failed.get_untracked() {
            schedule_retry();
        }
    });
    // 刷新结果处理：成功换新 play_url/session 并重载、重新武装
    // 主动续签；失败时重试场景重载旧 URL，主动续签场景 10 秒后
    // 再试（连续 3 次失败转入退避重连计数）。
    if let Some(action) = refresh_action {
        Effect::new(move |_| {
            let version = action.version().get();
            let awaiting = awaiting_refresh.get();
            let timed_out = timed_out_refresh.get();
            // N3-F2：正常结果（version >= awaiting）或超时迟到
            // 结果（version == timed_out 且无更新的在飞请求已
            // 取代它——取代时 timed_out 已被清）都接收。
            let is_current = awaiting != 0 && version >= awaiting;
            let is_late = timed_out != 0 && version >= timed_out;
            if !is_current && !is_late {
                return;
            }
            if is_current {
                awaiting_refresh.set(0);
                timed_out_refresh.set(0);
            } else {
                timed_out_refresh.set(0);
            }
            match action.value().get() {
                Some(Ok(Some(resp))) => {
                    // F-M1：按 dispatch 起已耗时间扣 TTL（签发
                    // 时刻不晚于 dispatch，扣减是保守下界），
                    // 迟到结果不按全量 TTL 高估剩余。
                    let elapsed_sec =
                        ((now_ms() - dispatch_started_ms.get_untracked()) / 1000.0).ceil() as i64;
                    let remaining = (resp.expires_in_sec - elapsed_sec.max(0)).max(5);
                    play_url.set(resp.play_url.clone());
                    session_uid.set(resp.session_uid.clone());
                    expires_in.set(remaining);
                    play_deadline_ms.set(now_ms() + (remaining as f64) * 1000.0);
                    refresh_failures.set(0);
                    arm_refresh_timer(remaining);
                    if refresh_for_retry.get_untracked() {
                        // 错误重试/手动重试：必须重载换新签（暂停态
                        // reload_current 内会再 pause，不 autoplay）。
                        reload_current();
                    } else {
                        // N3-F1：主动续签只换存档 URL，不重载当前
                        // 流（不再每约 270 秒重新缓冲，暂停时也不
                        // 自行恢复）；新签在下次出错/重载/恢复播放
                        // 且旧签临期时应用。
                        pending_url.set(true);
                    }
                }
                _ => {
                    if refresh_for_retry.get_untracked() {
                        reload_current();
                    } else {
                        let failures = refresh_failures.get_untracked() + 1;
                        refresh_failures.set(failures);
                        if failures < 3 {
                            player_timer(gen, Duration::from_secs(10), move || {
                                dispatch_refresh(false);
                            });
                        } else {
                            schedule_retry();
                        }
                    }
                }
            }
        });
        arm_refresh_timer(expires_in.get_untracked());
    }
    // 原生 <video> 的 error：MSE 模式下由 hls.js ERROR 事件接管，这里直接
    // 忽略，避免 MSE 附着后原生 error 事件误触退避。hls.js 尚在接管前
    // （轮询 window.Hls 期间）原生 error 仍走退避，其定时器回调
    // 会在 MSE 已激活时改走 hls_reload，不会误刷 src。
    // F-M2 stall 看门狗：waiting/stalled 后 8 秒仍无 playing/
    // canplay，判定旧签到期卡住（Safari 原生 HLS 分片 403 常
    // 只 stall 不 error、hls.js 非致命错误内部重试旧 URL）——
    // 走 schedule_retry：有 pending 新签立即换签重载，无则
    // 退避后刷新换签；attempts 上限防无限循环，playing 清零。
    let on_stall = move |_| {
        // F-M5：守卫查信号并复查元素实际 paused（autoplay
        // 被拦/用户暂停时 waiting 不武装看门狗）。
        let element_paused = video_ref
            .get_untracked()
            .map(|v| v.paused())
            .unwrap_or(false);
        if paused.get_untracked()
            || element_paused
            || failed.get_untracked()
            || stall_active.get_untracked()
        {
            return;
        }
        stall_active.set(true);
        let tok = stall_token.get_untracked() + 1;
        stall_token.set(tok);
        // 弱网正常缓冲不误判：只有已有待应用新签、或旧签临期/
        // 过期时 stall 才大概率是旧签 403，8 秒判定换签；其余
        // 情况给 15 秒缓冲窗口，避免正常缓冲被全量重载打断并
        // 累计 attempts 至 failed。
        let urgent =
            pending_url.get_untracked() || now_ms() > loaded_deadline_ms.get_untracked() - 15_000.0;
        let delay = if urgent { 8 } else { 15 };
        player_timer(gen, Duration::from_secs(delay), move || {
            if stall_token.get_untracked() != tok || !stall_active.get_untracked() {
                return;
            }
            // 暂停/已失败时跳过判定，但必须清 active——此前不清，
            // 恢复播放后 on_stall 因 active 残留永久不武装，
            // 旧签过期只 stall 不 error 时无人换签（F-M2 残余）。
            stall_active.set(false);
            let element_paused = video_ref
                .get_untracked()
                .map(|v| v.paused())
                .unwrap_or(false);
            if !paused.get_untracked() && !element_paused && !failed.get_untracked() {
                // F-M6：退避/重试刷新已在飞时 stall 不重复计数
                // （schedule_retry 内亦有去重，此处连 Retry
                // 解锁一并跳过，防手动重试与在飞退避叠加）。
                if retry_pending.get_untracked() || awaiting_refresh.get_untracked() != 0 {
                    return;
                }
                // F-L2：stall 判定后解锁 Retry，用户可手动重试。
                retrying.set(false);
                schedule_retry();
            }
        });
    };
    let on_error = move |_| {
        if hls_active.get_untracked() {
            return;
        }
        schedule_retry();
    };
    let on_retry = move |_| {
        // N3-F3：重试进行中/刷新在飞时防连点，不反复 start_playback。
        if retrying.get_untracked() || awaiting_refresh.get_untracked() != 0 {
            return;
        }
        attempts.set(0);
        ended_streak.set(0);
        stable_progress.set(0.0);
        segment_progress.set(0.0);
        stable_anchor_ct.set(-1.0);
        stable_token.update(|v| *v += 1);
        failed.set(false);
        want_play.set(true);
        retry_pending.set(false);
        retry_timer_token.update(|v| *v += 1);
        mark_retrying();
        status.set(String::new());
        dispatch_refresh(true);
    };

    // m16：浏览器端接 hls.js（`<video>` 挂载后触发；SSR 时不执行）。
    // 组件卸载时：代次失效（旧定时器回调全部 no-op）+ clear 全部
    // 定时器句柄 + 销毁 hls.js 实例。新播放器已先挂载时（代次已
    // 不是本代次）不动它的定时器与实例。
    on_cleanup(move || {
        if player_generation_current(gen) {
            PLAYER_GENERATION.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            abort_pending_refresh();
            clear_player_timers();
            hls_destroy();
        }
    });
    {
        let set_active = move |active: bool| hls_active.set(active);
        let on_levels = move |levels: Vec<(usize, u32, u64)>| {
            hls_levels.set(levels);
            // F-M2：MANIFEST_PARSED 只说明清单可达，不清零
            // attempts；稳定播放满 30 秒（playing 窗口）才清。
            retry_pending.set(false);
            retry_timer_token.update(|v| *v += 1);
            retrying.set(false);
            status.set(String::new());
            // N3-F3：重载后把用户选的档位重新应用到 hls.js，
            // 高亮与实际档位一致（此前重载回 auto、高亮不复位）。
            let level = hls_level.get_untracked();
            if level >= 0 {
                hls_set_level(level);
            }
        };
        let on_fatal = move |_code: Option<u16>| schedule_retry();
        video_ref.on_load(move |video| {
            hls_attach(gen, video, video_src, on_levels, on_fatal, set_active);
        });
    }

    view! {
        <div class="player-wrap">
            <div class="player">
                // m16：hls.js（UMD）同步加载——在 <video> 解析前执行，浏览器端
                // 挂载时 window.Hls 一般已就绪；未就绪则由 hls_try_attach 轮询。
                // Safari 不用它（原生 HLS），但多加载一次无副作用。
                <script src="/vendor/hls.min.js"></script>
                <video
                    node_ref=video_ref
                    controls
                    // N3-F1：暂停后摘除 autoplay，续签/重载换 src
                    // 不自行恢复播放。
                    autoplay=move || want_play.get()
                    playsinline
                    preload="auto"
                    src=move || if hls_active.get() { None } else { Some(video_src()) }
                    aria-label=channel_name.clone()
                    on:error=on_error
                    on:waiting=move |ev| {
                        // F37-L2：缓冲时结算部分进度（弱网累计）。
                        accumulate_stable();
                        on_stall(ev);
                    }
                    on:stalled=move |ev| {
                        // F42-L5：stalled 同 waiting 先结算。
                        accumulate_stable();
                        on_stall(ev);
                    }
                    on:canplay=move |_| {
                        stall_active.set(false);
                        stall_token.update(|v| *v += 1);
                    }
                    on:pause=move |ev| {
                        paused.set(true);
                        // F37-L2：暂停先结算已播进度再取消窗口。
                        accumulate_stable();
                        // F-M2：暂停取消稳定播放窗口。
                        stable_token.update(|v| *v += 1);
                        // 用户手动暂停才清播放意图；ended/重载
                        // 触发的 pause 不清，否则重试重载不再
                        // autoplay 卡在暂停帧（F-M5）。F-L5：
                        // 只抑制重载后 2 秒内的 pause，退避等待
                        // 期间的手动暂停照常清意图，不再被退避
                        // 到时的重连自动恢复。
                        let reload_pause = now_ms() < suppress_pause_until_ms.get_untracked();
                        #[cfg(target_arch = "wasm32")]
                        {
                            use wasm_bindgen::JsCast;
                            let ended = ev
                                .target()
                                .and_then(|t| t.dyn_into::<web_sys::HtmlVideoElement>().ok())
                                .map(|v| v.ended())
                                .unwrap_or(false);
                            if !ended && !reload_pause {
                                // F42-L5：手动暂停断段——「单段
                                // 连续 180 秒」不得暂停前后拼凑
                                // （ended/reload 的 pause 不断，
                                // ended 结算靠 segment 现值）。
                                segment_progress.set(0.0);
                                if !failed.get_untracked() {
                                    want_play.set(false);
                                }
                            }
                        }
                        #[cfg(not(target_arch = "wasm32"))]
                        {
                            let _ = ev;
                            if !reload_pause {
                                segment_progress.set(0.0);
                                if !failed.get_untracked() {
                                    want_play.set(false);
                                }
                            }
                        }
                    }
                    on:ended=move |_| {
                        // F-L11：直播源结束/ENDLIST 不再无处理
                        // 停在最后一帧——走退避换签重连（计
                        // attempts，上限后 failed 明示）。
                        // F37-L2：ended 独立计数——单段连续
                        // 播放满 180 秒才清 streak，否则 +1；
                        // 连 ended 超 5 次把 attempts 顶到上限
                        // 转 failed（每轮 31 秒 ended 的源不再
                        // 靠稳定清零无限重连）。
                        accumulate_stable();
                        if segment_progress.get_untracked() >= 180.0 {
                            ended_streak.set(0);
                        } else {
                            ended_streak.update(|v| *v += 1);
                        }
                        segment_progress.set(0.0);
                        if ended_streak.get_untracked() > 5 {
                            attempts.update(|v| *v = (*v).max(5));
                        }
                        paused.set(true);
                        if want_play.get_untracked() && !failed.get_untracked() {
                            schedule_retry();
                        }
                    }
                    on:play=move |_| {
                        // F-M5：was_paused 以实际态信号为准
                        // （autoplay 被拦后手动点播放亦为 true，
                        // 待应用新签临期时先换签再播）。
                        let was_paused = paused.get_untracked();
                        paused.set(false);
                        want_play.set(true);
                        // 恢复播放重置 stall 看门狗状态：暂停期间
                        // 武装的看门狗若残留 active，恢复后 stall
                        // 永不再武装（与回调清 active 双保险）。
                        stall_active.set(false);
                        stall_token.update(|v| *v += 1);
                        // 恢复播放且有待应用新签、旧签已临期/过期
                        // 时换新签重载；旧签仍有效则无缝继续。
                        if was_paused
                            && pending_url.get_untracked()
                            && now_ms() > loaded_deadline_ms.get_untracked() - 10_000.0
                        {
                            reload_current();
                        }
                    }
                    on:loadedmetadata=move |ev| {
                        // 重载已生效（暂停态不会有 playing 事件），
                        // 解锁 Retry 防连点标记。
                        retrying.set(false);
                        // 暂停态重载后元数据就绪仍保持暂停（双保险，
                        // 防 autoplay 属性残留触发播放）。
                        if !want_play.get_untracked() {
                            #[cfg(target_arch = "wasm32")]
                            {
                                use wasm_bindgen::JsCast;
                                if let Some(video) = ev
                                    .target()
                                    .and_then(|t| t.dyn_into::<web_sys::HtmlVideoElement>().ok())
                                {
                                    let _ = video.pause();
                                }
                            }
                            #[cfg(not(target_arch = "wasm32"))]
                            let _ = ev;
                        }
                    }
                    on:playing=move |_| {
                        // F-M2：出画只武装稳定窗口，连续播放满
                        // 30 秒才清退避计数（此前 playing 立即
                        // 清零，ended/抖动源无限重连永不 failed）。
                        // F37-L2：窗口按 currentTime 前进量
                        // 判定（冻结画面墙钟到时不清零）；缓冲
                        // 恢复再 playing 只重锚，累计进度保留。
                        // F42-L5：重锚前先结算旧锚，进度不丢。
                        accumulate_stable();
                        if let Some(video) = video_ref.get_untracked() {
                            stable_anchor_ct.set(video.current_time());
                            stable_anchor_ms.set(now_ms());
                        }
                        let tok = stable_token.get_untracked() + 1;
                        stable_token.set(tok);
                        arm_stable_timer(gen, stable_sig, tok);
                        retry_pending.set(false);
                        retry_timer_token.update(|v| *v += 1);
                        paused.set(false);
                        retrying.set(false);
                        stall_active.set(false);
                        stall_token.update(|v| *v += 1);
                        status.set(String::new());
                    }
                ></video>
            </div>
            <div class="player-status" role="status">
                {move || status.get()}

            </div>
            <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:8px">
                <span style="font-size:var(--text-footnote);color:var(--c-label-secondary)">{t_or("common.quality", "Quality")}</span>
                {qualities.into_iter().map(|q| {
                    let q2 = q.clone();
                    let active = move || quality.get() == q2;
                    let q3 = q.clone();
                    let label = if q == "auto" {
                        t_or("portal.player-hls-auto", "Auto")
                    } else {
                        q.clone()
                    };
                    view! {
                        <form method="post" action=format!("/watch/{channel_id}/quality") style="display:inline">
                            <input type="hidden" name="quality" value=q.clone()/>
                            <input type="hidden" name="session_uid" value=move || session_uid.get()/>
                            <button
                                type="submit"
                                class=move || if active() { "btn btn-filled" } else { "btn btn-tinted" }
                                aria-pressed=move || (quality.get() == q3).to_string()
                                on:click={
                                    let q = q.clone();
                                    move |_| quality.set(q.clone())
                                }
                            >{label}</button>
                        </form>
                    }
                }).collect_view()}
                <button
                    class="btn btn-plain"
                    type="button"
                    on:click=on_retry
                    disabled=move || retrying.get() || awaiting_refresh.get() != 0
                >
                    {t_or("portal.player-retry", "Retry")}
                </button>
            </div>
            // m16：hls.js 清单档位行——MANIFEST_PARSED 读到 hls.levels 后才出现；
            // “自动”为 ABR（nextLevel = -1），其余为清单档位下标。原生模式无此行。
            {move || (!hls_levels.get().is_empty()).then(|| {
                let levels = hls_levels.get();
                view! {
                    <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:8px">
                        <span style="font-size:var(--text-footnote);color:var(--c-label-secondary)">{t_or("common.quality", "Quality")}</span>
                        <button
                            type="button"
                            class=move || if hls_level.get() == -1 { "btn btn-filled" } else { "btn btn-tinted" }
                            aria-pressed=move || (hls_level.get() == -1).to_string()
                            on:click=move |_| { hls_set_level(-1); hls_level.set(-1); }
                        >{t_or("portal.player-hls-auto", "Auto")}</button>
                        {levels.into_iter().map(|(i, height, _bitrate)| {
                            let label = format!("{height}p");
                            view! {
                                <button
                                    type="button"
                                    class=move || if hls_level.get() == i as i32 { "btn btn-filled" } else { "btn btn-tinted" }
                                    aria-pressed=move || (hls_level.get() == i as i32).to_string()
                                    on:click=move |_| { hls_set_level(i as i32); hls_level.set(i as i32); }
                                >{label}</button>
                            }
                        }).collect_view()}
                    </div>
                }
            })}
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logo_url_scheme_whitelist_no_panic() {
        // F37-M2：非 ASCII logo 不 panic；F37-L14：只放行
        // http/https。
        assert_eq!(normalize_logo_url("\u{e9}\u{e9}\u{e9}\u{e9}"), None);
        assert_eq!(normalize_logo_url("//evil.example.com/x.png"), None);
        assert_eq!(normalize_logo_url("data:image/png;base64,AAAA"), None);
        assert_eq!(normalize_logo_url("javascript:alert(1)"), None);
        assert_eq!(
            normalize_logo_url("HTTP://cdn.example.com/a.png").as_deref(),
            Some("https://cdn.example.com/a.png")
        );
        assert_eq!(
            normalize_logo_url("https://cdn.example.com/a.png").as_deref(),
            Some("https://cdn.example.com/a.png")
        );
        // F42-L9：站内相对路径放行；空 rest / 内嵌凭证拒。
        assert_eq!(
            normalize_logo_url("/logo.png").as_deref(),
            Some("/logo.png")
        );
        assert_eq!(normalize_logo_url("http://"), None);
        assert_eq!(normalize_logo_url("https://"), None);
        assert_eq!(
            normalize_logo_url("https://user:pass@cdn.example.com/a.png"),
            None
        );
        // F44-M2：tab/换行绕协议相对、同源副作用 GET、.. 段全拒。
        assert_eq!(normalize_logo_url("/\t/evil.example.com/x.png"), None);
        assert_eq!(normalize_logo_url("/\n/evil.example.com/x.png"), None);
        assert_eq!(normalize_logo_url("/admin/audit/export?x=1"), None);
        assert_eq!(normalize_logo_url("/../etc/logo.png"), None);
        assert_eq!(
            normalize_logo_url("/static/logo-1_v2.png").as_deref(),
            Some("/static/logo-1_v2.png")
        );
    }

    #[test]
    fn high_risk_action_table() {
        // F42-L8：删/重置/建用户等慢 POST 同列高风险。
        for a in [
            "/admin/users/3/delete",
            "/admin/sources/3/delete",
            "/admin/groups/x/delete",
            "/admin/plans/3/delete",
            "/admin/users",
            "/admin/users/points/distribute",
            "/admin/users/3/subscription-token/reset",
            "/admin/users/3/password/reset",
            "/admin/sources/batch-delete",
            "/admin/sources/batch-move",
            // F44-L3：paste/create/register 入表。
            "/admin/sources/paste",
            "/admin/channels",
            "/admin/groups",
            "/admin/plans",
            "/admin/sources",
            "/admin/epg/sources",
            "/admin/epg/maps",
            "/register",
        ] {
            assert!(is_high_risk_action(a), "{a}");
        }
        for a in ["/admin/users/3/update", "/me/settings", "/login"] {
            assert!(!is_high_risk_action(a), "{a}");
        }
    }

    #[test]
    fn refresh_delay_before_expiry() {
        // N-F4：300 秒 TTL 在 270 秒刷新；短 TTL 取一半；过期/未知 5 秒。
        assert_eq!(refresh_delay_sec(300), 270);
        assert_eq!(refresh_delay_sec(60), 30);
        assert_eq!(refresh_delay_sec(40), 20);
        assert_eq!(refresh_delay_sec(10), 5);
        assert_eq!(refresh_delay_sec(0), 5);
        assert_eq!(refresh_delay_sec(-5), 5);
    }

    #[test]
    fn safe_redirect_ascii_and_query_backslash() {
        assert_eq!(safe_redirect("/me", "/"), "/me");
        assert_eq!(safe_redirect("//evil.com", "/"), "/");
        assert_eq!(safe_redirect("/\\evil.com", "/"), "/");
        // F-L2：非 ASCII 编码不 panic；query 反斜杠放行。
        assert_eq!(safe_redirect("/me?x=中文", "/"), "/me?x=%E4%B8%AD%E6%96%87");
        assert_eq!(safe_redirect("/me?x=a\\b c", "/"), "/me?x=a\\b%20c");
        assert_eq!(safe_redirect("/me#锚点", "/"), "/me#%E9%94%9A%E7%82%B9");
    }

    #[test]
    fn flash_cookie_roundtrip() {
        let v = flash_cookie_value(Some("账号锁定，请重试"));
        let (is_err, text) = parse_flash_cookie(&v).unwrap();
        assert!(is_err);
        assert_eq!(text, "账号锁定，请重试");
        assert_eq!(
            parse_flash_cookie(&flash_cookie_value(None)),
            Some((false, String::new()))
        );
        assert_eq!(parse_flash_cookie("garbage"), None);
        // F-L1：带目标路径时只在目标页展示，串页不误报。
        let v = flash_cookie_value_for(Some("出错了"), "/me/devices?x=1");
        assert_eq!(
            parse_flash_cookie_for(&v, Some("/me/devices")),
            Some((true, "出错了".to_string()))
        );
        assert_eq!(parse_flash_cookie_for(&v, Some("/channels")), None);
        let s = flash_cookie_value_for(None, "/settings");
        assert_eq!(
            parse_flash_cookie_for(&s, Some("/settings")),
            Some((false, String::new()))
        );
        assert_eq!(parse_flash_cookie_for(&s, Some("/me")), None);
    }

    #[test]
    fn strip_flash_params_removes_error_and_saved() {
        assert_eq!(strip_flash_params("/me?error=x&saved=1"), "/me");
        assert_eq!(
            strip_flash_params("/channels?group=a&error=x&page=2"),
            "/channels?group=a&page=2"
        );
        assert_eq!(strip_flash_params("/me"), "/me");
        assert_eq!(
            strip_flash_params("/admin/users?q=saved"),
            "/admin/users?q=saved"
        );
        // F-L13：锚点保留。
        assert_eq!(strip_flash_params("/me?error=x#sec"), "/me#sec");
        assert_eq!(strip_flash_params("/me#sec"), "/me#sec");
    }

    #[test]
    fn error_text_strips_server_fn_prefix() {
        // F11：内层已本地化文案原样展示，不带英文前缀。
        let e = ServerFnError::ServerError("频道不存在".to_string());
        assert_eq!(error_text(&e), "频道不存在");
        assert!(!error_text(&e).contains("error running server function"));
    }

    #[test]
    fn error_text_localizes_transport_errors() {
        // F11：传输哨兵与客户端请求失败换本地化通用文案，
        // 不直出英文传输串。
        for e in [
            ServerFnError::ServerError("backend unreachable".to_string()),
            ServerFnError::ServerError("not logged in".to_string()),
            ServerFnError::Request("error sending request".to_string()),
            ServerFnError::Deserialization("expected value".to_string()),
        ] {
            let text = error_text(&e);
            assert!(!text.contains("backend unreachable"), "{text}");
            assert!(!text.contains("not logged in"), "{text}");
            assert!(!text.contains("error sending request"), "{text}");
            assert!(!text.contains("error running"), "{text}");
            assert!(!text.is_empty());
        }
    }
}
