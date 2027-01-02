//! 后端 API 服务（开发文档 §3、§4.5、§5.2、§12.5、§13）。
//!
//! 路由总表见 [`AppState::router`]；错误统一为 `Envelope { code, message, data }`，
//! `message` 按 `Accept-Language` 本地化，`code` 永远不变（§12.5）。
//! 门户接口以会话内 `user_id` 为准，忽略请求体中的 id（§13 越权防护）。
// 作者: Passwd Word

pub mod handlers;
pub mod proxy;
pub mod state;
pub mod upload_tasks;

pub use state::{AppState, Config, Metrics};

use axum::extract::{FromRequestParts, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use iptv_auth::{mask_ip, sha256_hex};
use iptv_dto::{Envelope, ErrorCode, HealthResponse};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use utoipa::OpenApi as _;

// ---------------------------------------------------------------------------
// 错误类型：业务层只抛错误码 + 参数（§12.5），这里统一序列化。
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct ApiError {
    pub code: ErrorCode,
    pub message: String,
    pub args: Vec<(String, serde_json::Value)>,
    /// N1：FTL 点分 key（如 `errors.plan-in-use`）；有 key 时序列化层
    /// 按 locale 渲染该 key（带 `args`），`message` 只作英文兜底。
    pub message_key: Option<String>,
}

impl ApiError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            args: vec![],
            message_key: None,
        }
    }
    /// N1：带本地化 key 的错误（§12.5：业务层只抛错误码与文案参数）。
    /// `message` 为英文兜底（key 缺失或中间件未渲染时用）。
    pub fn with_key(
        code: ErrorCode,
        message_key: impl Into<String>,
        message: impl Into<String>,
        args: Vec<(String, serde_json::Value)>,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            args,
            message_key: Some(message_key.into()),
        }
    }
    /// 参数以 JSON Map 形式给出（供序列化层渲染 `message_key` 用）。
    fn args_map(&self) -> serde_json::Map<String, serde_json::Value> {
        self.args.iter().cloned().collect()
    }
    /// 按 locale 渲染 message：有 `message_key` 时渲染该 key（带 args），
    /// 无 key 时按 `errors.e<code>` 渲染，文案缺失时回退业务 message。
    fn render_message(&self, state: &AppState, locale: &str) -> String {
        if let Some(key) = &self.message_key {
            let rendered = state.i18n.t_json_args(locale, key, &self.args_map());
            if rendered != *key {
                return rendered;
            }
        }
        let message = state.i18n.error_message(locale, self.code as i32);
        if message == format!("errors.e{}", self.code as i32) {
            // 低10（v0.1.26）：Internal 错误永不回业务 message
            // （可能含 DB 原文），文案缺失时也只给通用句。
            if self.code == ErrorCode::Internal {
                "internal error".to_string()
            } else {
                self.message.clone()
            }
        } else {
            message
        }
    }
    pub fn from_core(e: iptv_core::CoreError) -> Self {
        match e {
            iptv_core::CoreError::Coded {
                code,
                message,
                args,
            } => Self {
                code,
                message,
                args,
                message_key: None,
            },
            iptv_core::CoreError::Internal(m) => {
                // 低10（v0.1.26）：内部错误原文只进日志，不进响应。
                tracing::error!("core internal error: {m}");
                Self::new(ErrorCode::Internal, "internal error")
            }
        }
    }
    fn localized(self, state: &AppState, locale: &str) -> (StatusCode, Json<Envelope<()>>) {
        let message = self.render_message(state, locale);
        let args = self.args_map();
        let message_key = self.message_key;
        let env = match message_key {
            Some(key) => Envelope::<()>::err_with_key(self.code, message, key, args),
            None => Envelope::<()>::err(self.code, message),
        };
        (
            StatusCode::from_u16(self.code.http_status()).unwrap_or(StatusCode::BAD_REQUEST),
            Json(env),
        )
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        // A-M3：活跃播放实例上限（store 事务内判定）映射
        // 429，清单/start 共用。
        // A32-L7：marker 只认错误链中以 marker 开头的条目，
        // 不再子串匹配（DB 错误文本偶含该串不误映射 429）。
        if e.chain().any(|c| {
            c.to_string()
                .starts_with(iptv_store::PLAYBACK_INSTANCE_LIMIT_MARKER)
        }) {
            return ApiError::new(ErrorCode::RateLimited, "too many active playback instances");
        }
        // B37-L17：删同步中（鲜活认领）的源/EPG 源映射
        // 409——旧版 store bail 落 Internal 500，管理员
        // 看不出是同步占用、稍后可重试。
        if e.chain().any(|c| {
            c.to_string()
                .starts_with(iptv_store::SOURCE_SYNC_IN_PROGRESS_MARKER)
        }) {
            return ApiError::new(
                ErrorCode::Conflict,
                "source sync in progress, retry after sync finishes",
            );
        }
        // B45-L4：batch 过滤器排队超时映射 429——
        // 旧版落 500，客户端分不清可重试忙碌。
        if e.chain().any(|c| {
            let msg = c.to_string();
            msg.starts_with(iptv_store::BATCH_BUSY_MARKER)
                || msg.starts_with(iptv_store::SNAPSHOT_BUSY_MARKER)
        }) {
            return ApiError::new(
                ErrorCode::RateLimited,
                "too many concurrent batch operations, retry later",
            );
        }
        // A32-L8：store 层显式校验错误（validation: 前缀）
        // 映射 422，不再混成 500。
        if let Some(msg) = e.to_string().strip_prefix("validation: ") {
            return ApiError::new(ErrorCode::ValidationFailed, msg.to_string());
        }
        // M10：store 层唯一约束冲突（重名）不再是 500，映射为 40900。
        if iptv_store::is_unique_violation_error(&e) {
            return Self::new(ErrorCode::Conflict, "resource already exists");
        }
        // 低10（v0.1.26）：DB/内部错误原文（含连接串、SQL 细节）
        // 只进日志，响应只给通用句；此前靠 localize 遮蔽，locale
        // 异常或错误体过大时原文直达客户端。
        tracing::error!("internal error: {e:#}");
        Self::new(ErrorCode::Internal, "internal error")
    }
}

/// 上游拉流失败 → §6.4 频道源不可用（50301）。
impl From<reqwest::Error> for ApiError {
    fn from(e: reqwest::Error) -> Self {
        // 上游 URL 可能含 token，错误原文只进日志。
        tracing::warn!("upstream fetch failed: {e}");
        Self::new(ErrorCode::SourceUnavailable, "upstream fetch failed")
    }
}

/// §12.5：前端优先用 `code` 查本地文案，`message` 仅作兜底；
/// 因此错误响应直接用业务 message，不在这里猜 locale。
/// N1：带 `message_key` 的错误把 key + args 一并进包，供外层
/// `localize_errors_middleware` 按请求 locale 渲染（`message` 仍为
/// 英文兜底，中间件渲染失败时保留）。
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status =
            StatusCode::from_u16(self.code.http_status()).unwrap_or(StatusCode::BAD_REQUEST);
        let args = self.args_map();
        let message_key = self.message_key;
        let env = match message_key {
            Some(key) => Envelope::<()>::err_with_key(self.code, self.message, key, args),
            None => Envelope::<()>::err(self.code, self.message),
        };
        (status, Json(env)).into_response()
    }
}

pub type ApiResult<T> = Result<Json<Envelope<T>>, ApiError>;

/// 成功包。
pub fn ok<T: serde::Serialize>(data: T) -> ApiResult<T> {
    Ok(Json(Envelope::ok(data)))
}

// ---------------------------------------------------------------------------
// 请求上下文：locale + 客户端 IP
// ---------------------------------------------------------------------------

/// A37-L4：从请求头取指定 Cookie——同名多值且值不一致
/// 时返回 None（与 SSR 侧 cookie_value 同口径：子域
/// cookie tossing 投毒同名会话/csrf 时，取首个匹配等于
/// 让投毒者决定会话；值相同的重复照常放行）。多个
/// Cookie 头一并扫描。
pub fn request_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for value in headers.get_all(header::COOKIE) {
        let Ok(value) = value.to_str() else { continue };
        for part in value.split(';') {
            let Some((k, v)) = part.trim().split_once('=') else {
                continue;
            };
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

/// 解析 locale（§12.2）：Cookie `iptv_locale` → Accept-Language → 默认。
pub fn negotiate_locale(headers: &HeaderMap, user_locale: Option<&str>) -> String {
    let cookie_locale = request_cookie(headers, "iptv_locale");
    let accept = headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok());
    iptv_i18n::I18n::negotiate(user_locale, cookie_locale.as_deref(), accept)
}

/// 同 `negotiate_locale`，但最后的“默认”读系统设置 `default_locale`，
/// 且结果不在系统设置 `available_locales` 里时回退到默认语言（M1）。
/// 读设置走 60 秒缓存，中间件每请求调一次无额外负担。
async fn negotiate_locale_with_settings(
    state: &AppState,
    headers: &HeaderMap,
    user_locale: Option<&str>,
) -> String {
    let cookie_locale = request_cookie(headers, "iptv_locale");
    let accept = headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok());
    let default = state.store.get_setting_string("default_locale").await;
    let locale = iptv_i18n::I18n::negotiate_with_default(
        user_locale,
        cookie_locale.as_deref(),
        accept,
        &default,
    );
    let allowed = state
        .store
        .get_setting_string_list("available_locales")
        .await;
    if !allowed.is_empty() && !allowed.iter().any(|a| a == &locale) {
        return default;
    }
    locale
}

/// A42-M6：转发头信任面收窄——旧版 peer 为私网/CGNAT/
/// ULA/链路本地即采信 XFF/X-Real-IP/XFH/XFP，API 绑
/// LAN/容器网可达时同网段任意主机可伪造限流 IP、冒充
/// known-good、伪造 XFH 过 CSRF 并污染订阅 URL。现默认
/// 只信 loopback（单端口网关/SSR 同机形态）；反代/网关
/// 在内网另一主机/容器时，用 `API_TRUSTED_PROXIES`
/// （逗号分隔 IP 或 CIDR，如 `172.16.0.0/12`）显式声明。
/// peer 为 None（内部调用无对端信息）保持旧口径采信。
fn trusted_proxy_nets() -> &'static Vec<(std::net::IpAddr, u8)> {
    static NETS: std::sync::OnceLock<Vec<(std::net::IpAddr, u8)>> = std::sync::OnceLock::new();
    NETS.get_or_init(|| {
        // A44-L3：非法条目打日志（旧版静默丢弃，配错即全站
        // 统一限流难定位）；IPv4-mapped CIDR 归一时 prefix
        // 同步减 96（旧版 ::ffff:172.16.0.0/96 归一后 prefix
        // 仍 96、钳到 /0 等效信任全部 IPv4）。prefix<96 的
        // mapped 网段覆盖 mapped 之外地址，直接拒绝。
        // 注：OnceLock 只读一次，改 env 须重启（与 argon2
        // 并发同口径）。
        std::env::var("API_TRUSTED_PROXIES")
            .unwrap_or_default()
            .split(',')
            .filter_map(|part| {
                let part = part.trim();
                if part.is_empty() {
                    return None;
                }
                let parsed = match part.split_once('/') {
                    Some((ip, prefix)) => {
                        let ip: std::net::IpAddr = ip.trim().parse().ok()?;
                        let prefix: u8 = prefix.trim().parse().ok()?;
                        let max = if ip.is_ipv4() { 32 } else { 128 };
                        if prefix > max {
                            return None;
                        }
                        match ip {
                            std::net::IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() => {
                                if prefix < 96 {
                                    return None;
                                }
                                Some((normalize_ip(ip), prefix - 96))
                            }
                            _ => Some((normalize_ip(ip), prefix)),
                        }
                    }
                    None => {
                        let ip: std::net::IpAddr = part.parse().ok()?;
                        let ip = normalize_ip(ip);
                        Some((ip, if ip.is_ipv4() { 32 } else { 128 }))
                    }
                };
                if parsed.is_none() {
                    tracing::warn!("API_TRUSTED_PROXIES entry ignored (invalid): {part}");
                }
                parsed
            })
            .collect()
    })
}

/// IPv4-mapped IPv6 归一为 IPv4（A42-M6：双栈监听下
/// `::ffff:127.0.0.1` 旧版不判 loopback/私网，转发头
/// 永不采信、全站共用反代桶）。
pub fn normalize_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => std::net::IpAddr::V4(v4),
            None => ip,
        },
        v4 => v4,
    }
}

fn ip_in_net(ip: std::net::IpAddr, net: std::net::IpAddr, prefix: u8) -> bool {
    match (normalize_ip(ip), normalize_ip(net)) {
        (std::net::IpAddr::V4(a), std::net::IpAddr::V4(b)) => {
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix.min(32));
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (std::net::IpAddr::V6(a), std::net::IpAddr::V6(b)) => {
            if prefix == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - prefix.min(128));
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

fn ip_is_trusted_proxy(ip: std::net::IpAddr) -> bool {
    let ip = normalize_ip(ip);
    ip.is_loopback()
        || trusted_proxy_nets()
            .iter()
            .any(|(net, prefix)| ip_in_net(ip, *net, *prefix))
}

pub fn peer_trusts_forwarded(peer: Option<std::net::SocketAddr>) -> bool {
    let Some(peer) = peer else { return true };
    ip_is_trusted_proxy(peer.ip())
}

/// 客户端 IP：可信对端时按 XFF 可信链解析，与网关
/// `resolve_client_ip` 同口径（A44-M3）：
/// - `get_all` 合并全部 XFF 头（append 式反代以独立头
///   追加真实 IP 时，旧版只读首头采信客户端自带值）；
/// - 从右向左收集，遇非法跳截断（旧版 filter_map 丢弃，
///   `fake, garbage, <可信跳>` 形态跳过 garbage 采信 fake）；
/// - 链尾追加对端 IP，从右跳过可信跳，首个不可信即
///   客户端；全链可信取倒数第二项（最左是客户端自报，
///   旧版取最左）；
/// - 条目上限 32（只看最右 32 项）。
///
/// 无可用 XFF 时回退 X-Real-IP → 直连对端。不可信对端
/// 只认对端 IP。
/// A45-L4：XFF 条目解析与网关 `parse_xff_entry` 同口径
/// ——纯 IP、`[v6]:port`、`ipv4:port` 都认（部分反代
/// append 带端口形态，旧版整跳截断丢弃其左侧真实链）。
fn parse_xff_entry(entry: &str) -> Option<std::net::IpAddr> {
    let e = entry.trim();
    if let Ok(ip) = e.parse::<std::net::IpAddr>() {
        return Some(normalize_ip(ip));
    }
    if let Some(rest) = e.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        if port.parse::<u16>().is_ok() {
            return host.parse::<std::net::IpAddr>().ok().map(normalize_ip);
        }
        return None;
    }
    if let Some((host, port)) = e.rsplit_once(':') {
        if port.parse::<u16>().is_ok() {
            if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
                return Some(std::net::IpAddr::V4(ip));
            }
        }
    }
    None
}

pub fn client_ip(headers: &HeaderMap, peer: Option<std::net::SocketAddr>) -> Option<String> {
    let peer_ip = peer.map(|p| normalize_ip(p.ip()));
    if !peer_trusts_forwarded(peer) {
        return peer_ip.map(|ip| ip.to_string());
    }
    // A45-L4：只从右收集末 32 项（不 join/collect 全量
    // 超长 XFF）；非 UTF-8 头算非法跳截断（旧版
    // filter_map 静默丢弃，可跳过截断采信左侧伪造项）。
    let mut xff_present = false;
    let mut tail: Vec<Option<&str>> = Vec::new();
    for value in headers.get_all("x-forwarded-for").iter().rev() {
        xff_present = true;
        match value.to_str() {
            Ok(text) => {
                for entry in text.split(',').rev() {
                    if tail.len() >= 32 {
                        break;
                    }
                    tail.push(Some(entry));
                }
            }
            Err(_) => {
                if tail.len() < 32 {
                    tail.push(None);
                }
            }
        }
        if tail.len() >= 32 {
            break;
        }
    }
    if xff_present {
        let mut chain: Vec<std::net::IpAddr> = Vec::new();
        for entry in &tail {
            match entry.and_then(parse_xff_entry) {
                Some(ip) => chain.push(ip),
                None => break,
            }
        }
        chain.reverse();
        if chain.is_empty() {
            // A45-L4：XFF 在场但全非法/空——回对端，不再
            // 回退采信可伪造的 X-Real-IP（网关同口径：
            // XFF 在场即以链为准）。
            return peer_ip.map(|ip| ip.to_string());
        }
        if let Some(peer_ip) = peer_ip {
            chain.push(peer_ip);
        }
        for hop in chain.iter().rev() {
            if !ip_is_trusted_proxy(*hop) {
                return Some(hop.to_string());
            }
        }
        // 全链可信：取倒数第二项（对端亲眼看到的上一
        // 跳），无上一跳用对端/链尾本身。
        let client = if chain.len() >= 2 {
            chain[chain.len() - 2]
        } else {
            chain[0]
        };
        return Some(client.to_string());
    }
    headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_xff_entry)
        .map(|ip| ip.to_string())
        .or_else(|| peer_ip.map(|ip| ip.to_string()))
}

/// 客户端指纹：IP + User-Agent 的 SHA-256。一次播放按
/// user + channel + 本指纹判定；不做设备绑定或并发限制。
pub fn client_fingerprint(headers: &HeaderMap, peer: Option<std::net::SocketAddr>) -> String {
    let ip = client_ip(headers, peer).unwrap_or_else(|| "unknown".to_string());
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim();
    sha256_hex(format!("{ip}|{ua}").as_bytes())
}

/// 登录口限流（M2，§13 三维）：先过按 IP 聚合的桶（30 次/分钟），再过
/// 复合 key 的桶（5 次/分钟），两者都过才放行。`key` 由调用方按登录类型
/// 拼（`admin-login:{username}:{ip}` / `user-login:{identifier}:{ip}` /
/// `register:{ip}`），避免不同登录入口共用一个 "unknown" 桶。
/// v0.1.26（中7）：IP 聚合桶按入口分开传入（三只独立桶），同 NAT
/// 一人刷满注册不再连带锁死管理员登录。
pub fn check_login_limit(
    state: &AppState,
    ip_limiter: &iptv_auth::RateLimiter,
    ip: &str,
    key: &str,
) -> bool {
    // A37-L2：先 peek 双桶再双记——旧版顺序 check 时，
    // 复合桶已满仍消耗 IP 聚合桶（反之亦然），连带消耗
    // 同 NAT 其他账号的预算。peek/record 间竞态至多
    // 多放行并发在途数，不改变上限量级。
    // A42-L2：双桶原子记账，一桶已满不连带消耗另一桶。
    let ip_key = format!("ip:{ip}");
    ip_limiter.check_pair(&ip_key, &state.login_limiter, key)
}

/// m25：成功登录后重置该复合 key 的计数——成功登录不占限流桶。
/// 只重置复合 key（`login_limiter`），按 IP 聚合的桶不动：
/// 同一 IP 多账号轮换刷登录仍受 30 次/分钟聚合桶约束。
pub fn reset_login_limit(state: &AppState, key: &str) {
    state.login_limiter.reset(key);
}

/// 账号失败桶 key（标识维度）：未知标识与真实账号同口径
/// 渐进延迟，不留存在性预言机（中1，v0.1.27）。
/// A32-M2：失败桶/串行许可/延迟只按规范化标识记，不再
/// 账号解析后切 id 桶——双桶下刷超长密码可顶 ident 桶
/// 再正常探测，存在走 id 桶快回、不存在走 ident 桶慢回，
/// 且可测用户名↔邮箱是否同账号。单 ident 桶后三条路径
/// （超长/未知/已知）同桶同延迟；代价是用户名与邮箱各
/// 一份猜测预算（每份仍串行+渐进延迟+IP 限流）。
/// A35-M1：登录标识折叠——MySQL `utf8mb4_unicode_ci`
/// 等值重音/全角不敏感（`admín`/`àdmin`/`ａｄｍｉｎ`
/// 都能命中 `admin` 行），桶键若按原始标识记，变体各
/// 占一份串行许可+失败桶，分布式猜测钳制失效。桶键
/// 先折叠：Unicode 小写、去组合重音、拉丁预组合字母
/// 归基字母（æ→ae、ß→ss、œ→oe、þ→th 等）、全角归
/// 半角、希腊/西里尔重音归基字母。A37-M1 起改完整
/// NFKD（手写区间漏拉丁扩展附加/İ/ς 等变体）。只影响限流桶键，
/// DB 查询与单 ident 桶语义不变；折叠后同桶的近似
/// 标识共享延迟（上限 2 秒 + 已知好 IP 优先通道）。
pub fn fold_login_identifier(identifier: &str) -> String {
    // A42-H1：超长标识不跑 NFKD（高展开字符单请求可放大
    // 十余 MB 且在 IP 限流前完成）——改哈希作桶键，不同
    // 大标识仍分桶、内存有界；合法标识 ≤254 字节不受影响。
    let trimmed = identifier.trim();
    if trimmed.len() > 254 {
        // A44-L14：超长哈希键大小写不敏感（旧版变体各占
        // 一桶放大猜测预算；ASCII 小写足够，超长标识本就
        // 不进 DB 查账号）。
        return format!(
            "\0h:{}",
            sha256_hex(trimmed.to_ascii_lowercase().as_bytes())
        );
    }
    // A37-M1：完整 NFKD 分解 + 去组合标记 + 小写，覆盖
    // 拉丁扩展附加（越南语 admịn）、İ 展开组合点、
    // 全角/连字/圈号等兼容变体；NFKD 不分解的字母
    // （ß/æ/œ/þ/ð/ø/ł/đ/ı/ſ/ς 等 MySQL unicode_ci
    // 等值或近形变体）走显式映射。过度折叠只让近似
    // 标识共享延迟桶，不影响鉴权判定本身。
    use unicode_normalization::UnicodeNormalization;
    let mut out = String::with_capacity(identifier.len());
    for ch in trimmed.nfkd() {
        for lower in ch.to_lowercase() {
            // A42-L1：组合标记只剥拉丁/希腊/西里尔/希伯来/
            // 阿拉伯等重音区（<0x0900）与符号组合区——旧版
            // Mc 全剥，印度系等间距标记被过度折叠，可给
            // 受害者制造共享延迟。Cf 格式字符（双向控制、
            // 词连接符等 unicode_ci ignorable）一并剥。
            // A44-L14：≥U+0900 的 Mn/Me 类组合标记（印度系
            // 等非间距标记）一并剥——旧版只剥 <0x0900，存量
            // 非 ASCII 邮箱的变体各占失败桶放大预算。Mc
            // 间距标记（如天城文 ा U+093E）保留，避免过度
            // 折叠（A42-L1 口径）。无 unicode-categories 依赖，
            // 用主要 Mn/Me 区段表近似。
            let strip_mark = unicode_normalization::char::is_combining_mark(lower)
                && (lower < '\u{0900}'
                    || matches!(
                        lower,
                        '\u{0900}'..='\u{0902}' | '\u{093a}' | '\u{093c}'
                            | '\u{0941}'..='\u{0948}' | '\u{094d}'
                            | '\u{0951}'..='\u{0957}' | '\u{0962}'..='\u{0963}'
                            | '\u{0981}' | '\u{09bc}' | '\u{09c1}'..='\u{09c4}'
                            | '\u{09cd}' | '\u{09e2}'..='\u{09e3}'
                            | '\u{0a01}'..='\u{0a02}' | '\u{0a3c}'
                            | '\u{0a41}'..='\u{0a42}' | '\u{0a47}'..='\u{0a48}'
                            | '\u{0a4b}'..='\u{0a4d}' | '\u{0a51}'
                            | '\u{0a70}'..='\u{0a71}' | '\u{0a75}'
                            | '\u{0a81}'..='\u{0a82}' | '\u{0abc}'
                            | '\u{0ac1}'..='\u{0ac5}' | '\u{0ac7}'..='\u{0ac8}'
                            | '\u{0acd}' | '\u{0ae2}'..='\u{0ae3}'
                            | '\u{0b01}' | '\u{0b3c}' | '\u{0b3f}'
                            | '\u{0b41}'..='\u{0b44}' | '\u{0b4d}'
                            | '\u{0b56}' | '\u{0b62}'..='\u{0b63}'
                            | '\u{0b82}' | '\u{0bc0}' | '\u{0bcd}'
                            | '\u{0c00}' | '\u{0c3e}'..='\u{0c40}'
                            | '\u{0c46}'..='\u{0c48}' | '\u{0c4a}'..='\u{0c4d}'
                            | '\u{0c55}'..='\u{0c56}' | '\u{0c62}'..='\u{0c63}'
                            | '\u{0c81}' | '\u{0cbc}' | '\u{0cbf}'
                            | '\u{0cc6}' | '\u{0ccc}'..='\u{0ccd}'
                            | '\u{0ce2}'..='\u{0ce3}'
                            | '\u{0d01}' | '\u{0d41}'..='\u{0d44}'
                            | '\u{0d4d}' | '\u{0d62}'..='\u{0d63}'
                            | '\u{0dca}' | '\u{0dd2}'..='\u{0dd4}' | '\u{0dd6}'
                            | '\u{0e31}' | '\u{0e34}'..='\u{0e3a}'
                            | '\u{0e47}'..='\u{0e4e}'
                            | '\u{0eb1}' | '\u{0eb4}'..='\u{0eb9}'
                            | '\u{0ebb}'..='\u{0ebc}' | '\u{0ec8}'..='\u{0ecd}'
                            | '\u{0f18}'..='\u{0f19}' | '\u{0f35}' | '\u{0f37}'
                            | '\u{0f39}' | '\u{0f71}'..='\u{0f7e}' | '\u{0f80}'..='\u{0f84}'
                            | '\u{0f86}'..='\u{0f87}' | '\u{0f8d}'..='\u{0f97}'
                            | '\u{0f99}'..='\u{0fbc}' | '\u{0fc6}'
                            | '\u{102d}'..='\u{1030}' | '\u{1032}'..='\u{1037}'
                            | '\u{1039}'..='\u{103a}' | '\u{103d}'..='\u{103e}'
                            | '\u{1058}'..='\u{1059}' | '\u{105e}'..='\u{1060}'
                            | '\u{1071}'..='\u{1074}' | '\u{1082}'
                            | '\u{1085}'..='\u{1086}' | '\u{108d}' | '\u{109d}'
                            | '\u{135d}'..='\u{135f}'
                            | '\u{1712}'..='\u{1714}' | '\u{1732}'..='\u{1734}'
                            | '\u{1752}'..='\u{1753}' | '\u{1772}'..='\u{1773}'
                            | '\u{17b4}'..='\u{17b5}' | '\u{17b7}'..='\u{17bd}'
                            | '\u{17c6}' | '\u{17c9}'..='\u{17d3}' | '\u{17dd}'
                            | '\u{180b}'..='\u{180d}' | '\u{18a9}'
                            | '\u{1920}'..='\u{1922}' | '\u{1927}'..='\u{1928}'
                            | '\u{1932}' | '\u{1939}'..='\u{193b}'
                            | '\u{1a17}'..='\u{1a18}' | '\u{1a1b}' | '\u{1a56}'
                            | '\u{1a58}'..='\u{1a5e}' | '\u{1a60}' | '\u{1a62}'
                            | '\u{1a65}'..='\u{1a6c}' | '\u{1a73}'..='\u{1a7c}'
                            | '\u{1a7f}'
                            | '\u{1b00}'..='\u{1b03}' | '\u{1b34}' | '\u{1b36}'..='\u{1b3a}'
                            | '\u{1b3c}' | '\u{1b42}'
                            | '\u{1b6b}'..='\u{1b73}' | '\u{1b80}'..='\u{1b81}'
                            | '\u{1ba2}'..='\u{1ba5}' | '\u{1ba8}'..='\u{1ba9}'
                            | '\u{1bab}'
                            | '\u{1be6}' | '\u{1be8}'..='\u{1be9}' | '\u{1bed}'
                            | '\u{1bef}'..='\u{1bf1}'
                            | '\u{1c2c}'..='\u{1c33}' | '\u{1c36}'..='\u{1c37}'
                            | '\u{1cd0}'..='\u{1cd2}' | '\u{1cd4}'..='\u{1ce0}'
                            | '\u{1ce2}'..='\u{1ce8}' | '\u{1ced}' | '\u{1cf4}'
                            | '\u{1cf8}'..='\u{1cf9}'
                            | '\u{1dc0}'..='\u{1df5}' | '\u{1dfc}'..='\u{1dff}'
                            | '\u{20d0}'..='\u{20f0}' | '\u{2cef}'..='\u{2cf1}'
                            | '\u{2d7f}' | '\u{2de0}'..='\u{2dff}'
                            | '\u{302a}'..='\u{302d}' | '\u{3099}'..='\u{309a}'
                            | '\u{a66f}'..='\u{a672}' | '\u{a674}'..='\u{a67d}'
                            | '\u{a69e}'..='\u{a69f}' | '\u{a6f0}'..='\u{a6f1}'
                            | '\u{a802}' | '\u{a806}' | '\u{a80b}'
                            | '\u{a825}'..='\u{a826}' | '\u{a8c4}'
                            | '\u{a8e0}'..='\u{a8f1}'
                            | '\u{a926}'..='\u{a92d}' | '\u{a947}'..='\u{a951}'
                            | '\u{a980}'..='\u{a982}' | '\u{a9b3}' | '\u{a9b6}'..='\u{a9b9}'
                            | '\u{a9bc}' | '\u{a9e5}'
                            | '\u{aa29}'..='\u{aa2e}' | '\u{aa31}'..='\u{aa32}'
                            | '\u{aa35}'..='\u{aa36}' | '\u{aa43}' | '\u{aa4c}'
                            | '\u{aa7c}'
                            | '\u{aab0}' | '\u{aab2}'..='\u{aab4}' | '\u{aab7}'..='\u{aab8}'
                            | '\u{aabe}'..='\u{aabf}' | '\u{aac1}'
                            | '\u{aaec}'..='\u{aaed}' | '\u{aaf6}'
                            | '\u{abe5}' | '\u{abe8}' | '\u{abed}'
                            | '\u{fb1e}' | '\u{fe00}'..='\u{fe0f}'
                            | '\u{fe20}'..='\u{fe2f}'
                    ));
            if strip_mark
                || matches!(
                    lower,
                    '\u{00ad}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
                        | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}'
                        | '\u{2066}'..='\u{206f}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}'
                        // 中点：ŀ 分解为 l+中点，MySQL ignorable。
                        | '\u{00b7}' | '\u{0387}' | '\u{30fb}'
                )
            {
                continue;
            }
            match lower {
                'ß' => out.push_str("ss"),
                'æ' => out.push_str("ae"),
                'œ' => out.push_str("oe"),
                'þ' => out.push_str("th"),
                'ð' | 'đ' | 'ɖ' | 'ƌ' => out.push('d'),
                'ø' | 'ɵ' | 'Ɵ' => out.push('o'),
                'ł' | 'ƚ' => out.push('l'),
                'ħ' => out.push('h'),
                'ŋ' | 'ƞ' => out.push('n'),
                'ŧ' | 'ƫ' | 'ʈ' | 'ƭ' => out.push('t'),
                'ı' | 'ɩ' => out.push('i'),
                'ſ' | 'ʃ' | 'ƨ' => out.push('s'),
                'ƒ' => out.push('f'),
                'ƀ' => out.push('b'),
                'ƈ' => out.push('c'),
                'ə' | 'ɛ' | 'ɇ' => out.push('e'),
                'ƙ' | 'ĸ' => out.push('k'),
                'ƥ' => out.push('p'),
                'ʉ' | 'ʊ' => out.push('u'),
                'Ʋ' => out.push('v'),
                'ƴ' => out.push('y'),
                'ƶ' | 'ʒ' => out.push('z'),
                'ɍ' => out.push('r'),
                'ɏ' => out.push('y'),
                'ǆ' | 'ǳ' | 'ʣ' | 'ʤ' => out.push_str("dz"),
                'ǉ' => out.push_str("lj"),
                'ǌ' => out.push_str("nj"),
                'ʦ' => out.push_str("ts"),
                'ʧ' => out.push_str("tsh"),
                // 希腊词末 sigma 与普通 sigma 等值。
                'ς' => out.push('σ'),
                // 全角空格 NFKD 已归空格；不换行空格等
                // Unicode 空白统一为普通空格。
                c if c.is_whitespace() => out.push(' '),
                other => out.push(other),
            }
        }
    }
    out.trim().to_string()
}

pub fn account_fail_key(kind: &str, identifier: &str) -> String {
    account_fail_key_folded(kind, &fold_login_identifier(identifier))
}

/// A42-H1：已折叠标识直接拼失败桶 key（登录入口只 fold
/// 一次，复合限流 key 与失败桶共用同一折叠结果）。
pub fn account_fail_key_folded(kind: &str, folded: &str) -> String {
    format!("{kind}-acct-fail:ident:{folded}")
}

/// A42-M1：known-good 精确键——按提交标识逐字记（与失败
/// 桶 fold 键分离）。旧版按 fold 桶登记/查询：攻击者注册
/// ASCII 正形邮箱登录登记后，猜受害者非 ASCII 变体邮箱
/// 同 fold 桶绕串行+渐进延迟（反向投毒）。精确键下变体
/// 标识查不到正形登记的 known-good。
pub fn known_good_exact_key(kind: &str, exact_identifier: &str) -> String {
    // A42-H1：超长标识哈希化，精确键本身有界。
    if exact_identifier.len() > 254 {
        return format!(
            "{kind}-known-exact:h:{}",
            sha256_hex(exact_identifier.as_bytes())
        );
    }
    format!("{kind}-known-exact:{exact_identifier}")
}

/// TOTP 失败桶 key（A-M2：与密码失败分开计，延迟更陡；
/// 只在密码验过后触达，按 id 记无存在性预言机）。
pub fn totp_fail_id_key(id: i64) -> String {
    format!("admin-totp-fail:id:{id}")
}

/// 失败桶渐进延迟量（失败超 5 次后 200ms×超出数，上限
/// 2 秒；正确密码也等，不锁死账号）。
fn account_fail_delay(count: u32) -> std::time::Duration {
    if count > 5 {
        std::time::Duration::from_millis(((count - 5) as u64 * 200).min(2000))
    } else {
        std::time::Duration::ZERO
    }
}

/// A32-M1：登录尝试许可。已知 IP 优先通道不持串行许可
/// （`None`），未知 IP 持许可到验密（含 TOTP）结束。
pub struct AttemptPermit(
    // RAII：持有到验密结束，字段本身不读。
    #[allow(dead_code)] Option<tokio::sync::OwnedSemaphorePermit>,
);

fn known_good_key(key: &str, ip: &str) -> String {
    sha256_hex(format!("{key}|{ip}").as_bytes())
}

fn login_ip_known_good(state: &AppState, key: &str, ip: &str, account_id: Option<i64>) -> bool {
    // A44-M5：优先通道绑账号 id——标识改名/删号后被新
    // 账号复用时，旧主人 IP 不再绕串行+渐进延迟猜新账号
    // 密码。未知标识（account_id=None）永不走优先通道。
    let Some(account_id) = account_id else {
        return false;
    };
    state
        .login_known_good_ips
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .entries
        .get(&known_good_key(key, ip))
        .is_some_and(|(exp, _, owner_id)| {
            *exp > std::time::Instant::now() && *owner_id == account_id
        })
}

/// 登录成功后登记 (精确标识, IP, 账号 id) 为已知好 IP
/// （7 天）：之后该 IP 以同一精确标识登录同一账号不排
/// 串行队列、不吃渐进延迟（A32-M1/A42-M1/A44-M5，key
/// 为 known_good_exact_key，调用方须先验标识与账号存储
/// 值逐字一致才登记）。IP 限流桶（5/分钟复合 + 30/分钟
/// 聚合）仍前置生效。
pub fn mark_login_known_good(state: &AppState, key: &str, ip: &str, account_id: i64) {
    let mut cache = state
        .login_known_good_ips
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let entry_key = known_good_key(key, ip);
    // A35-L3：已登记条目满表时也刷新过期（旧版满表直接
    // 返回，常用 IP 条目到期后永不续登、优先通道失效）。
    if cache.entries.len() >= 10_000 && !cache.entries.contains_key(&entry_key) {
        cache.retain_unexpired(std::time::Instant::now());
        if cache.entries.len() >= 10_000 {
            // 满表不清空已有条目（连带锁死全部常用 IP），
            // 本次不登记，下次成功再试。
            return;
        }
    }
    cache.insert(
        entry_key,
        std::time::Instant::now() + std::time::Duration::from_secs(7 * 86400),
        sha256_hex(key.as_bytes()),
        account_id,
    );
}

/// A35-L1/A42-M1：改密/补设/管理员重置/改名/删号后失效
/// 该标识全部已知好 IP——旧密码时代登记的 IP（可能是
/// 窃密者常用 IP）不再绕串行队列+渐进延迟。key 为
/// known_good_exact_key 结果（用户名/邮箱各清一次）。
/// A44-L13：按 owner 索引直删，不再全表 retain。
pub fn forget_login_known_good(state: &AppState, key: &str) {
    let key_hash = sha256_hex(key.as_bytes());
    state
        .login_known_good_ips
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .forget_owner(&key_hash);
}

/// A45-L5①：按账号 id 失效已知好 IP——改名/删号/重置
/// 时标识快照可能已变（改名后旧标识查不到行），按 id
/// 直删不依赖快照。用户/管理员 id 同空间可能多清对方
/// 同 id 条目，只失优先通道不影响鉴权。
pub fn forget_login_known_good_by_account(state: &AppState, account_id: i64) {
    state
        .login_known_good_ips
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .forget_account(account_id);
}

/// A44-L13：keyed 串行信号量有界等待——同 key 等待者
/// 上限 64，超限立即 None（调用方回 429）。旧版等待
/// 队列无界，分布式同标识洪泛堆积 handler 任务/连接。
pub async fn acquire_keyed_bounded(
    state: &AppState,
    map: &std::sync::Mutex<
        std::collections::HashMap<String, std::sync::Weak<tokio::sync::Semaphore>>,
    >,
    key: &str,
    permits: usize,
    timeout: std::time::Duration,
) -> Option<tokio::sync::OwnedSemaphorePermit> {
    let waiter_key = sha256_hex(key.as_bytes());
    {
        let mut waiters = state
            .keyed_semaphore_waiters
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let count = waiters.entry(waiter_key.clone()).or_insert(0);
        if *count >= 64 {
            return None;
        }
        *count += 1;
    }
    struct WaiterGuard<'a> {
        state: &'a AppState,
        key: String,
    }
    impl Drop for WaiterGuard<'_> {
        fn drop(&mut self) {
            let mut waiters = self
                .state
                .keyed_semaphore_waiters
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(count) = waiters.get_mut(&self.key) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    waiters.remove(&self.key);
                }
            }
        }
    }
    let _guard = WaiterGuard {
        state,
        key: waiter_key,
    };
    let sem = AppState::keyed_semaphore_with_permits(map, key, permits);
    tokio::time::timeout(timeout, sem.acquire_owned())
        .await
        .ok()?
        .ok()
}

/// A-M2（v0.1.31 审计）：验密前置——先取同标识串行许可，
/// 再按失败桶计数渐进延迟，然后才验密。许可持有到调用
/// 方完成验密（含 TOTP）为止；排队超 15 秒返回 None
/// （调用方回 429，未知/已知标识同口径）。
/// A32-M1：并发许可 1→2 且已知好 IP 走优先通道——旧版
/// 约 6 IP、0.5 req/s 即可刷满单许可队列让合法登录
/// 长期 429，与「正确密码永远能登录」冲突；现在常用 IP
/// 不排队，新 IP 需约两倍攻击速率才 saturate 队列。
pub async fn begin_account_attempt(
    state: &AppState,
    key: &str,
    exact_key: &str,
    ip: &str,
    account_id: Option<i64>,
) -> Option<AttemptPermit> {
    // A42-M1/A44-M5：known-good 只认精确标识键+账号 id，
    // fold 变体与标识复用的新账号都不绕行。
    if login_ip_known_good(state, exact_key, ip, account_id) {
        return Some(AttemptPermit(None));
    }
    // A44-L13：等待队列有界（同标识 64），超限 429。
    let permit = acquire_keyed_bounded(
        state,
        &state.account_verify_semaphores,
        key,
        2,
        std::time::Duration::from_secs(15),
    )
    .await?;
    let delay = account_fail_delay(state.account_fail_limiter.failure_count(key));
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    Some(AttemptPermit(Some(permit)))
}

/// A-M2：TOTP 验码前置延迟（密码已验过才到这里，攻击者
/// 已有密码时 TOTP 猜测速率须更低）：失败超 5 次后指数
/// 延迟 1/2/4/…上限 5 秒（A32-M1：旧上限 30 秒且持串
/// 行许可，管理员错一次码即占许可约 32 秒；5 秒上限下
/// 猜测速率 ≤0.2/s，6 位码窗口命中概率仍可忽略），
/// 合法管理员等一次即清桶。
pub async fn totp_fail_predelay(state: &AppState, key: &str) {
    let count = state.account_fail_limiter.failure_count(key);
    if count > 5 {
        let secs = (1u64 << (count - 6).min(5)).min(5);
        tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
    }
}

/// 记一笔登录失败（延迟已前置到 begin_account_attempt，
/// 这里只记账）。
pub async fn record_account_failure(state: &AppState, key: &str) {
    state.account_fail_limiter.record_failure(key);
}

/// A-L3（v0.1.31 审计）：设密码长度口径统一——字符数
/// 8..=1024 且字节数 ≤1024（登录侧按字节 >1024 拒绝，
/// 旧版多字节密码设得进登不进）。
pub fn password_length_ok(password: &str) -> bool {
    (8..=1024).contains(&password.chars().count()) && password.len() <= 1024
}

pub fn reset_account_fail(state: &AppState, key: &str) {
    state.account_fail_limiter.reset(key);
}

/// A44-L9：请求体未知字段拒绝（DTO 未带 deny_unknown_
/// fields 的端点在 handler 层补）——拼错键不再静默假
/// 成功（如 CreateUser 传 points_delta 应为
/// points_balance、MeSettingsPatch 拼错键回 updated:false）。
/// 返回解析后的 DTO；未知键/类型错误回 422。
pub fn parse_body_strict<T: serde::de::DeserializeOwned>(
    body: serde_json::Value,
    allowed_keys: &[&str],
) -> Result<T, ApiError> {
    if let Some(obj) = body.as_object() {
        for key in obj.keys() {
            if !allowed_keys.contains(&key.as_str()) {
                return Err(ApiError::new(
                    iptv_dto::ErrorCode::ValidationFailed,
                    format!("unknown field: {key}"),
                ));
            }
        }
    }
    serde_json::from_value(body).map_err(|e| {
        ApiError::new(
            iptv_dto::ErrorCode::ValidationFailed,
            format!("invalid request body: {e}"),
        )
    })
}

/// A42-M4/A44-L12：分页钳制——page 上限 1000（旧版
/// 10000×100 仍允许 offset 近 100 万深页扫）、page_size
/// 1..=100。返回钳制后的 PageQuery。
pub fn clamp_page_query(page: &iptv_dto::PageQuery) -> iptv_dto::PageQuery {
    iptv_dto::PageQuery {
        page: page.page.clamp(1, 1_000),
        page_size: page.page_size.clamp(1, 100),
        q: page.q.clone(),
    }
}

/// A42-L14/A44-L10：display_name 校验——≤200 字符且无
/// 控制/双向控制/零宽/变体选择符等伪装字符（bidi 伪装
/// 名防冒充；ZWJ U+200D 保留，emoji/印度系连字合法用）。
pub fn display_name_ok(name: &str) -> bool {
    name.chars().count() <= 200
        && !name.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{061c}' | '\u{200b}' | '\u{200c}' | '\u{200e}' | '\u{200f}'
                        | '\u{202a}'..='\u{202e}' | '\u{2060}'
                        | '\u{2066}'..='\u{2069}' | '\u{180e}'
                        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}'
                )
        })
}

/// A42-L4：改/重置订阅 Token、停用/删用户后失效该用户
/// 订阅 known-good 缓存——旧 Token 哈希不再绕失败桶。
pub fn forget_sub_token_good(state: &AppState, user_id: i64) {
    // A44-L13：按 user 索引直删，不再全表 retain。
    state
        .sub_token_good_cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .forget_user(user_id);
}

/// A42-L11：吊销某管理员此前签发的全部会话 Cookie
/// （改角色/TOTP 重置/删管理员时调用；进程内记账，
/// 重启/多实例不共享，12 小时过期兜底）。
/// A44-L7：cutoff 记毫秒——旧版秒级精度，吊销同一秒内
/// 重新登录签发的 Cookie（iat=cutoff）被判吊销且 12
/// 小时内恒拒。iat 同步改毫秒（见 sign_admin_cookie）。
pub fn revoke_admin_sessions(state: &AppState, admin_id: i64) {
    // A45-L8：cutoff 单调不回退（时钟回拨时旧 cutoff
    // 不被更小值覆盖放行已吊销 Cookie）。
    let now_ms = chrono::Utc::now().timestamp_millis();
    let mut map = state
        .admin_revoked_before
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let entry = map.entry(admin_id).or_insert(now_ms);
    *entry = (*entry).max(now_ms);
}

/// v0.1.26（中1）：审计写统一入口——失败打 error 日志 + 指标
/// 计数，不再 `let _ =` 静默吞。返回是否写成功；积分类调用方
/// 据此 fail-closed，其余调用方至少留痕可观测。
pub async fn write_audit_logged(state: &AppState, log: &iptv_store::NewAuditLog) -> bool {
    match state.store.write_audit(log).await {
        Ok(_) => true,
        Err(e) => {
            state
                .metrics
                .audit_write_failures
                .fetch_add(1, Ordering::Relaxed);
            tracing::error!(
                "audit write failed action={} actor={} object={}:{}: {e:#}",
                log.action,
                log.actor,
                log.object_type,
                log.object_id
            );
            false
        }
    }
}

/// A35-L14：登录失败写审计（此前只有成功审计，撞库/
/// 猜密在审计表里无痕）。全局限速 120 次/分钟防灌表；
/// 标识截断 64 字符并剔控制字符（攻击者可控文本进审计
/// 前清洗），不记密码/TOTP 码。
pub async fn audit_login_failure(state: &AppState, kind: &str, identifier: &str, ip: &str) {
    // A37-L8：按 IP 子桶先钳（20/分钟），单 IP 洪泛打不
    // 满全局预算掩盖其他来源的真实失败；全局 300/分钟
    // 防分布式灌表。peek 双桶再双记，不连带消耗。
    // A42-L2：双桶原子记账，不连带消耗。
    let ip_key = format!("login-fail-audit-ip:{ip}");
    if !state.login_fail_audit_ip_limiter.check_pair(
        &ip_key,
        &state.login_fail_audit_limiter,
        "login-fail-audit",
    ) {
        return;
    }
    // A42-H1：先截断再清洗，超长标识不全串扫描。
    let ident: String = identifier
        .chars()
        .take(512)
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    let log = iptv_store::NewAuditLog {
        actor: format!("{kind}:{ident}"),
        actor_role: Some(kind.to_string()),
        action: format!("{kind}.login_failed"),
        object_type: "account".to_string(),
        object_id: ident,
        before_json: None,
        after_json: None,
        ip_address: Some(ip.to_string()),
    };
    // A37-L8：审计写 spawn 到后台——旧版在串行验密许可
    // 内 await DB 写，慢审计直接延长许可持有、放大队列
    // 饱和。失败仍打 error 日志+指标（write_audit_logged
    // 同口径，此处内联以便只克隆 store/metrics）。
    let store = state.store.clone();
    let metrics = state.metrics.clone();
    tokio::spawn(async move {
        if let Err(e) = store.write_audit(&log).await {
            metrics.audit_write_failures.fetch_add(1, Ordering::Relaxed);
            tracing::error!(
                "audit write failed action={} actor={} object={}:{}: {e:#}",
                log.action,
                log.actor,
                log.object_type,
                log.object_id
            );
        }
    });
}

/// v0.1.17：Argon2 信号量满时返回的 503（`ErrorCode::SourceUnavailable`，
/// 沿用现有 503 响应形状）。
pub fn argon2_overloaded() -> ApiError {
    ApiError::new(
        ErrorCode::SourceUnavailable,
        "argon2 overloaded, try again later",
    )
}

/// v0.1.17：Argon2 异步哈希失败映射——信号量满（`"argon2 overloaded"`）
/// 返回 503（`ErrorCode::SourceUnavailable`，沿用现有 503 响应形状），
/// 其余哈希失败返回 500。
pub fn argon2_error(e: anyhow::Error) -> ApiError {
    if e.to_string() == "argon2 overloaded" {
        argon2_overloaded()
    } else {
        ApiError::new(ErrorCode::Internal, "password hash failed")
    }
}

/// v0.1.17：订阅/播放限流检查——命中一次，超限返回 42903。
/// 调用点在 handler 入口、鉴权/签名校验之后、扣费之前。
pub fn check_playback_limit(limiter: &iptv_auth::RateLimiter, key: &str) -> Result<(), ApiError> {
    if limiter.check(key) {
        Ok(())
    } else {
        Err(ApiError::new(ErrorCode::RateLimited, "too many requests"))
    }
}

/// m14 CSRF 双提交 Cookie（§13）+ Origin / Sec-Fetch-Site 兜底。
///
/// 双提交：会话建立后，SSR 层给浏览器发 `iptv_csrf` Cookie（非 HttpOnly、
/// 可读，`SameSite=Lax`，见门户/后台 `main.rs` 的签发与续发）；SSR 向 API
/// 转发写请求时，把该 Cookie 值同时放进 `X-CSRF-Token` 请求头与
/// `Cookie` 头。中间件比对两者一致才放行——跨站攻击者读不到该 Cookie
///（同源策略），也就伪造不出与 Cookie 一致的请求头。
///
/// 逐类防线（见报告）：
/// - 带 `X-CSRF-Token` 头的写请求：先拒 Sec-Fetch-Site
///   cross-site/same-site 与 Origin 明确不符（F37-M1，与
///   门户/后台同口径，防子域 cookie tossing 投毒已知 token
///   后双提交比对失效），再走双提交比对（头与 Cookie 等时
///   比较，不一致/缺 Cookie/同名异值即 403）。SSR 转发不带
///   Sec-Fetch/Origin，不受影响。
/// - 无头的写请求：走 Origin 兜底（有 Origin 时必须与
///   `X-Forwarded-Host` 或 `Host` 同源）+ Sec-Fetch-Site
///   cross-site/same-site 直接拒。两类：（a）账号登录/注册
///   （尚未建会话、无 token 可带）；（b）服务端对服务端与
///   API 客户端（无 Origin、无 Cookie，浏览器发不出这种
///   请求）。与门户/后台的差异：带会话且两头皆无时这里
///   放行——SSR 转发正是这种形态（但它带双提交头走上一
///   条；无头无 Origin 的浏览器请求只能来自剥头环境）。
/// - 读请求（GET/HEAD/OPTIONS）与无 Cookie 的请求不受影响。
///
/// 注意：`Sec-Fetch-Site` 只是辅助信号，从不单独放行——无头请求仍须过
/// Origin 比对（有 Origin 时）或本身就是无 Origin 的服务端调用。
pub const CSRF_COOKIE: &str = "iptv_csrf";
pub const CSRF_HEADER: &str = "x-csrf-token";

/// F37-M1：浏览器明确标注 cross-site / same-site 的写请求一律
/// 拒（token 分支与无头分支共用）。本站 SSR 转发不带
/// Sec-Fetch-Site（reqwest 不发），不受影响；浏览器同源
/// fetch 为 same-origin，同样放行。
fn sec_fetch_cross_or_same_site(headers: &HeaderMap) -> bool {
    headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            let v = v.trim();
            v.eq_ignore_ascii_case("cross-site") || v.eq_ignore_ascii_case("same-site")
        })
}

/// F37-M1：Origin 与 Host/X-Forwarded-Host 明确不符（含
/// `Origin: null` 且带会话）时拒绝；无 Origin 放行——SSR
/// 转发与 API 客户端不发 Origin，不能照搬门户的「带会话
/// 两头皆无拒绝」，否则打断服务端转发。返回 true = 拒绝。
fn origin_mismatch_rejected(headers: &HeaderMap, peer: Option<std::net::SocketAddr>) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    if origin.trim().eq_ignore_ascii_case("null") {
        // 不透明源：带会话才拒（无会话登录/注册的 no-referrer
        // 表单 POST 发 Origin: null，无会话可劫持）。
        // F42-L3：会话判定扫全部 Cookie 头（request_cookie），
        // 会话在第二个 Cookie 头时 Origin:null 不再漏过。
        return ["iptv_portal_sid", "iptv_admin_sid"]
            .iter()
            .any(|name| request_cookie(headers, name).is_some_and(|v| !v.is_empty()));
    }
    let (origin_scheme, origin_host) = match origin.split_once("://") {
        Some((scheme, host)) => (Some(scheme), host.split('/').next().unwrap_or("")),
        None => (None, ""),
    };
    if origin_host.is_empty() {
        // 有 Origin 但形态非法（无 scheme/host）：浏览器不会
        // 发这种值，fail-closed。
        return true;
    }
    // F42-L3：降级判定与门户/后台同口径——入口 https
    // （可信对端 X-Forwarded-Proto 末项 https）而 Origin
    // 为 http 同 host 时拒绝；公网对端不采信 XFP。
    if origin_scheme.is_some_and(|sc| sc.eq_ignore_ascii_case("http"))
        && peer_trusts_forwarded(peer)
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
    // 经网关来的请求：reqwest 按上游 URL 把 Host 重写成内网
    // 地址，与浏览器 Origin 里的网关地址必然失配；网关会把
    // 入站 Host 原样写进 X-Forwarded-Host（覆盖写入，客户端
    // 自带的值不可信），优先用它比对。直连 API 时没有 XFH，
    // 退回 Host。信任前提：API 只绑本机，唯一入口是网关。
    // A37-L5：公网对端直连时不采信 X-Forwarded-Host。
    !headers
        .get("x-forwarded-host")
        .filter(|_| peer_trusts_forwarded(peer))
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim())
        .or_else(|| headers.get(header::HOST).and_then(|v| v.to_str().ok()))
        .is_some_and(|host| {
            normalize_authority(origin_host, origin_scheme)
                == normalize_authority(host, origin_scheme)
        })
}

/// 等时比较（普通 `==` 会泄漏时序；与 play_url / admin Cookie 验签同款）。
fn tokens_equal(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    a.as_bytes().ct_eq(b.as_bytes()).unwrap_u8() == 1
}

/// authority 归一（F42-L3 与门户/后台同口径）：小写、
/// 去尾斜杠、去尾点域名、剥 scheme 默认端口（含 IPv6
/// `[::1]:443` 形态）——`https://Example.COM.:443` 对
/// `example.com` 不再误拒。
fn normalize_authority(authority: &str, scheme: Option<&str>) -> String {
    let a = authority.trim().trim_end_matches('/').to_ascii_lowercase();
    let (name, port) = if let Some(rest) = a.strip_prefix('[') {
        match rest.split_once("]:") {
            Some((name, port)) => (format!("[{name}]"), Some(port.to_string())),
            None => (a.clone(), None),
        }
    } else {
        match a.rsplit_once(':') {
            Some((name, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => {
                (name.to_string(), Some(port.to_string()))
            }
            _ => (a.clone(), None),
        }
    };
    let name = name.trim_end_matches('.').to_string();
    let is_default_port = matches!(
        (
            scheme.map(|v| v.to_ascii_lowercase()).as_deref(),
            port.as_deref()
        ),
        (Some("https"), Some("443")) | (Some("http"), Some("80"))
    );
    match port {
        Some(p) if !is_default_port => format!("{name}:{p}"),
        _ => name,
    }
}

/// 写请求是否通过 CSRF 检查（纯函数，供单测；`csrf_middleware` 的决策层）。
/// 返回 `false` 即 403。
fn csrf_check(headers: &HeaderMap, method: &Method, peer: Option<std::net::SocketAddr>) -> bool {
    if !matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        return true;
    }
    // 1. 双提交：有头就必须与 Cookie 一致（头在、Cookie 缺失
    // 也算不一致）。F37-M1：先拒 cross-site/same-site 与
    // Origin 明确不符——投毒已知 iptv_csrf 后攻击者自带
    // 同值 X-CSRF-Token 头即可骗过纯双提交比对。
    if let Some(token) = headers.get(CSRF_HEADER).and_then(|v| v.to_str().ok()) {
        if sec_fetch_cross_or_same_site(headers) || origin_mismatch_rejected(headers, peer) {
            return false;
        }
        return request_cookie(headers, CSRF_COOKIE)
            .is_some_and(|cookie| !token.is_empty() && tokens_equal(token, &cookie));
    }
    // 2. 辅助信号：浏览器明确标注 cross-site/same-site 的
    // 写请求直接拒（即使 Origin 缺失；F37-M1 补 same-site，
    // 同站子域表单 POST 的 Lax Cookie 照发）。
    if sec_fetch_cross_or_same_site(headers) {
        return false;
    }
    // 3. Origin 兜底：有 Origin 时必须同源（含 Origin: null
    // 带会话拒绝，见 origin_mismatch_rejected）；无 Origin
    // 的放行（服务端调用）。
    !origin_mismatch_rejected(headers, peer)
}

/// 低1（v0.1.27）：HEAD 全局 405（healthz 除外）——axum
/// get 路由默认同时响应 HEAD 并执行 handler，敏感 GET
/// （订阅 Token 查看/审计导出写审计、PortalAuth 滑动续期）
/// 此前可被 HEAD 触发灌水/白跑。播放路由本就有显式 405，
/// 这里统一兜底全部路由。
async fn head_guard_middleware(req: Request, next: Next) -> Response {
    if req.method() == Method::HEAD && req.uri().path() != "/healthz" {
        return proxy::head_not_allowed().await;
    }
    next.run(req).await
}

pub async fn csrf_middleware(req: Request, next: Next) -> Response {
    let peer = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0);
    if !csrf_check(req.headers(), req.method(), peer) {
        return ApiError::new(ErrorCode::Forbidden, "cross-origin write rejected").into_response();
    }
    next.run(req).await
}

/// m14 CORS（§13）：`allow_origin(Any)` 改为可配置允许源列表。
/// - 空列表（默认）：不放行任何跨域源——预检收不到
///   `Access-Control-Allow-Origin`，浏览器拦截跨域读；同源请求不受影响
///   （部署是单端口网关同源，浏览器根本不走 CORS）。
/// - 配了源：只放行列表里的源；`allow_credentials` 永远不配（会话 Cookie
///   不走跨域，见 `Config::cors_origins`）。
/// - `X-CSRF-Token` 必须在 `allow_headers` 里，否则已配源的跨域客户端
///   在预检阶段就发不出双提交头。
///
/// 与 CSRF 中间件不打架：CORS 层在最外层先处理 OPTIONS 预检（预检不是写
/// 方法，不会进 CSRF 检查）；真正写请求上的 Origin 由 CSRF 中间件再验一次。
pub fn build_cors_layer(origins: &[String]) -> tower_http::cors::CorsLayer {
    use tower_http::cors::{AllowHeaders, AllowMethods, AllowOrigin, CorsLayer};
    let allow_origin = if origins.is_empty() {
        AllowOrigin::predicate(|_, _| false)
    } else {
        AllowOrigin::list(origins.iter().filter_map(|o| o.parse::<HeaderValue>().ok()))
    };
    CorsLayer::new()
        .allow_origin(allow_origin)
        .allow_methods(AllowMethods::list([
            Method::GET,
            Method::POST,
            // 低8：自定义 Token/i18n 覆盖是 PUT，旧版预检必失败。
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
        ]))
        .allow_headers(AllowHeaders::list([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::ACCEPT_LANGUAGE,
            header::HeaderName::from_static(CSRF_HEADER),
        ]))
}

/// m2 安全响应头（§4.3）：所有响应加 `Referrer-Policy: no-referrer`；
/// `/api/v1/*` 全部动态接口再加 `Cache-Control: no-store`（此前只有
/// /p 代理响应有 no-store，/me 等身份响应可被缓存）。
async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let path = req.uri().path();
    let is_api =
        path.starts_with("/api/v1/") || path.starts_with("/sub/") || path.starts_with("/p/");
    let mut resp = next.run(req).await;
    resp.headers_mut()
        .insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    if is_api {
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    resp
}

/// 全局中间件：计数 + locale 进 extensions。
async fn metrics_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    state.metrics.http_requests.fetch_add(1, Ordering::Relaxed);
    next.run(req).await
}

/// §16：错误提示随 Accept-Language 本地化，`code` 不变。
/// `ApiError::into_response` 拿不到 AppState 与请求头，故在外层对 4xx/5xx 的
/// Envelope 做 message 替换；该 code 无对应文案时保留业务 message。
async fn localize_errors_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let locale = negotiate_locale_with_settings(&state, req.headers(), None).await;
    let mut resp = next.run(req).await;
    let status = resp.status();
    if !(status.is_client_error() || status.is_server_error()) {
        return resp;
    }
    // to_bytes 按值取走 Body：先换一个空 Body 进去。
    let body = std::mem::replace(resp.body_mut(), axum::body::Body::empty());
    let body_bytes = match axum::body::to_bytes(body, 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => {
            // 低10（v0.1.26）：错误体超 1MB/读失败时回通用错误包，
            // 不把未本地化的原始错误体（可能含 DB 原文）直达客户端。
            let env = Envelope::<()>::err(ErrorCode::Internal, "internal error");
            return rebuild(
                StatusCode::INTERNAL_SERVER_ERROR,
                resp.headers().clone(),
                serde_json::to_vec(&env).unwrap_or_default(),
            );
        }
    };
    let mut v: serde_json::Value = match serde_json::from_slice(&body_bytes) {
        Ok(v) => v,
        Err(_) => return rebuild(status, resp.headers().clone(), body_bytes.to_vec()),
    };
    if let Some(code) = v.get("code").and_then(|c| c.as_i64()) {
        if code != 0 {
            // N1：带 message_key 的错误渲染该 key（带 args，如删套餐被
            // N 人引用）；无 key 时按 errors.e<code> 渲染；文案缺失时
            // 保留业务 message。
            let rendered = match v.get("message_key").and_then(|k| k.as_str()) {
                Some(key) => {
                    let args = v
                        .get("args")
                        .and_then(|a| a.as_object())
                        .cloned()
                        .unwrap_or_default();
                    let rendered = state.i18n.t_json_args(&locale, key, &args);
                    if rendered == key {
                        None
                    } else {
                        Some(rendered)
                    }
                }
                None => {
                    let localized = state.i18n.error_message(&locale, code as i32);
                    if localized != format!("errors.e{code}") {
                        Some(localized)
                    } else {
                        None
                    }
                }
            };
            if let Some(rendered) = rendered {
                v["message"] = serde_json::Value::String(rendered);
            } else if code == ErrorCode::Internal as i64 {
                // 低10：Internal 文案缺失时强制通用句，不留业务原文。
                v["message"] = serde_json::Value::String("internal error".to_string());
            }
        }
    }
    let new_body = serde_json::to_vec(&v).unwrap_or_else(|_| body_bytes.to_vec());
    rebuild(status, resp.headers().clone(), new_body)
}

/// 用新 body 重建响应（去掉旧 Content-Length，由 hyper 按实际长度重算）。
fn rebuild(status: StatusCode, mut headers: HeaderMap, body: Vec<u8>) -> Response {
    headers.remove(header::CONTENT_LENGTH);
    let mut r = Response::new(axum::body::Body::from(body));
    *r.status_mut() = status;
    *r.headers_mut() = headers;
    r
}

// ---------------------------------------------------------------------------
// 鉴权提取器
// ---------------------------------------------------------------------------

/// 门户会话（Cookie `iptv_portal_sid`，§4.3）。
pub struct PortalAuth {
    pub user_id: i64,
    pub session_id: i64,
    pub device_id: String,
    pub locale: String,
}

impl FromRequestParts<Arc<AppState>> for PortalAuth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let headers = &parts.headers;
        // 会话 locale 以用户记录为准，Accept-Language 只用于错误文案本地化。
        // A37-L4：同名多值冲突拒绝（与 SSR 同口径）。
        let cookie = request_cookie(headers, "iptv_portal_sid")
            .ok_or_else(|| ApiError::new(ErrorCode::SessionExpired, "missing portal session"))?;
        let hash = sha256_hex(cookie.as_bytes());
        // A44-L12：无效 Cookie 负缓存 + 按 IP 失败桶前置——
        // 洪泛不再每请求打 DB。桶阈值 300/分钟（同 NAT
        // 合法用户误伤面小，网关 per-IP 桶另有兜底）。
        let peer = parts
            .extensions
            .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
            .map(|c| c.0);
        let auth_fail_key = client_ip(headers, peer).map(|ip| format!("portal-auth-fail:{ip}"));
        if state
            .portal_invalid_cookie_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&hash)
            .is_some_and(|at| at.elapsed() < std::time::Duration::from_secs(60))
        {
            return Err(ApiError::new(
                ErrorCode::SessionExpired,
                "session not found",
            ));
        }
        if auth_fail_key
            .as_deref()
            .is_some_and(|k| state.portal_auth_fail_limiter.is_limited(k))
        {
            return Err(ApiError::new(ErrorCode::RateLimited, "too many requests"));
        }
        let record_auth_failure = |state: &Arc<AppState>, hash: &str| {
            if let Some(k) = &auth_fail_key {
                state.portal_auth_fail_limiter.record_failure(k);
            }
            let mut cache = state
                .portal_invalid_cookie_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if cache.len() >= 10_000 {
                cache.retain(|_, at| at.elapsed() < std::time::Duration::from_secs(60));
            }
            // A45-L6：满表且全新鲜时淘汰最旧一条再登记
            // ——旧版新无效 Cookie 永不进负缓存，每请求
            // 都打 DB 查会话。
            if cache.len() >= 10_000 && !cache.contains_key(hash) {
                if let Some(oldest) = cache
                    .iter()
                    .min_by_key(|(_, at)| **at)
                    .map(|(k, _)| k.clone())
                {
                    cache.remove(&oldest);
                }
            }
            cache.insert(hash.to_string(), std::time::Instant::now());
        };
        let hash_bytes: [u8; 32] = hex::decode(&hash)
            .unwrap_or_default()
            .try_into()
            .unwrap_or([0u8; 32]);
        let session = match state
            .store
            .find_portal_session_by_hash(&hash_bytes)
            .await
            .map_err(ApiError::from)?
        {
            Some(session) => session,
            None => {
                record_auth_failure(state, &hash);
                return Err(ApiError::new(
                    ErrorCode::SessionExpired,
                    "session not found",
                ));
            }
        };
        if session.revoked_at.is_some() || session.expires_at < chrono::Utc::now() {
            record_auth_failure(state, &hash);
            return Err(ApiError::new(ErrorCode::SessionExpired, "session expired"));
        }
        if session.user_id <= 0 {
            // A45-L6：此路也进负缓存+失败桶（旧版漏记，
            // 同 Cookie 每请求打 DB 且不计失败）。
            record_auth_failure(state, &hash);
            return Err(ApiError::new(
                ErrorCode::SessionExpired,
                "session not bound to user",
            ));
        }
        let user = match state.store.get_user(session.user_id).await {
            Ok(Some(user)) => user,
            Ok(None) => {
                // A45-L6：用户已删也进负缓存+失败桶。
                record_auth_failure(state, &hash);
                return Err(ApiError::new(ErrorCode::SessionExpired, "user not found"));
            }
            Err(e) => return Err(ApiError::from(e)),
        };
        // v0.1.18 M2：停用/过期用户的门户会话无效——管理员封号后已登
        // 录会话不再续期、不得再调任何 PortalAuth 接口（播放端另有
        // `ensure_user_can_play` 挡着；此处补门户侧）。
        // M-B（v0.1.19）：expires_at 已过同样拒绝——此前 status=
        // Active 但已到期的用户门户全功能可用、滑动续期。
        if user.status != iptv_dto::UserStatus::Active
            || user.expires_at.is_some_and(|exp| exp <= chrono::Utc::now())
        {
            record_auth_failure(state, &hash);
            return Err(ApiError::new(
                ErrorCode::SessionExpired,
                "account disabled or expired",
            ));
        }
        // m3：滑动续期——每次鉴权成功延长 `portal_session_ttl_days`
        // （默认 7 天），但总有效期不超过首次登录起
        // `remember_device_ttl_days`（默认 90 天）；此前每次都重置为
        // now+7 天，“记住设备 90 天”名不副实，会话可无限续期。
        let now = chrono::Utc::now();
        let slide_days = state.store.get_setting_i64("portal_session_ttl_days").await;
        let cap_days = state
            .store
            .get_setting_i64("remember_device_ttl_days")
            .await;
        // N10/A44-L8：设置值域先验（写侧限幅 1..=3650，
        // 库里存量超大值 fail-closed 回 500 不 panic）——
        // 下方 cap 钳制不得把超大设置静默吞掉。
        if !(1..=3650).contains(&slide_days) {
            return Err(ApiError::new(
                ErrorCode::Internal,
                "portal_session_ttl_days out of range",
            ));
        }
        if !(1..=3650).contains(&cap_days) {
            return Err(ApiError::new(
                ErrorCode::Internal,
                "remember_device_ttl_days out of range",
            ));
        }
        // N10：设置值须能换算成 Duration——库里若是旧的超大值（限幅前写入），
        // 返回 500 而不是 panic（chrono `Duration::days` 毫秒溢出即 panic）。
        // A42-L11：非 remember 会话总有效期钳在 portal TTL
        // 内，不再滑动续到 remember 上限（旧版两类会话上限
        // 相同，「不记住」名不副实）。以初始有效期区分：
        // expires-created 明显超过 portal TTL 的才是
        // remember 会话（设置变更后近似判定，误差只影响
        // 上限档位不影响鉴权）。
        // A45-L7：initial 向上取整——expires-created 带
        // 分数天时 floor 使 cap 比现 expires 早近 1 天，
        // touch 反把会话缩短。
        let initial_secs = session
            .expires_at
            .signed_duration_since(session.created_at)
            .num_seconds();
        let initial_days = if initial_secs <= 0 {
            0
        } else {
            (initial_secs + 86_399) / 86_400
        };
        let effective_cap_days = if initial_days > slide_days.max(1) + 1 {
            cap_days.max(1)
        } else {
            slide_days.max(1)
        };
        // A44-L8：总上限再钳到会话当前 expires-created——
        // 管理员调小 portal TTL 后，非 remember 会话旧
        // initial 超过新 slide+1 被误判 remember 续到 cap；
        // 调大 cap 也不再延长存量会话。代价：调大 slide
        // 时存量会话上限不跟随放大（保守口径）。根治需
        // remember 标志落库（store 范围）。
        let effective_cap_days = effective_cap_days.min(initial_days.max(1));
        let cap = session.created_at
            + chrono::Duration::try_days(effective_cap_days).ok_or_else(|| {
                ApiError::new(ErrorCode::Internal, "remember_device_ttl_days out of range")
            })?;
        let new_exp = (now
            + chrono::Duration::try_days(slide_days.max(1)).ok_or_else(|| {
                ApiError::new(ErrorCode::Internal, "portal_session_ttl_days out of range")
            })?)
        .min(cap)
        // A35-L10/A45-L7：滑动续期只延长不缩短——与现
        // expires 取 max（不再先与 cap 取 min）：管理员
        // 把 cap 调小到已过时刻时 touch 不写过去时刻，
        // 会话在原 expires 自然到期、不再续期。
        .max(session.expires_at);
        // v0.1.17 写放大节流：60 秒内已 touch 过直接跳过，不写库；
        // 滑动续期最多延迟 60 秒，会话有效期（默认 7 天）不受影响。
        if now
            .signed_duration_since(session.last_seen_at)
            .num_seconds()
            >= 60
        {
            // A-L8：续期 touch 失败记日志（旧版静默吞，会话
            // 提前过期无痕可查）；不否决本次请求。
            if let Err(e) = state
                .store
                .touch_portal_session(session.id, now, new_exp)
                .await
            {
                tracing::warn!("touch portal session {} failed: {e:#}", session.id);
            }
        }
        Ok(Self {
            user_id: user.id,
            session_id: session.id,
            device_id: session.device_id.clone(),
            locale: user.locale.clone(),
        })
    }
}

/// 管理员会话（Cookie `iptv_admin_sid` = base64(admin_id|exp|hmac)）。
pub struct AdminAuth {
    pub admin_id: i64,
    pub username: String,
    pub role: iptv_dto::AdminRole,
    /// A37-L5：直连对端地址（提取器从 ConnectInfo 取）——
    /// admin handler 的审计 IP/subscription origin 此前
    /// ip_of/subscription_response 不带 peer，peer=None
    /// 旧口径无条件采信转发头，公网直连可伪造审计 IP
    /// 与订阅地址 Host。内部构造（登录审计/后台任务/
    /// 测试）为 None，保持旧口径。
    pub peer: Option<std::net::SocketAddr>,
}

impl FromRequestParts<Arc<AppState>> for AdminAuth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let headers = &parts.headers;
        // A37-L4：同名多值冲突拒绝（与 SSR 同口径；后台
        // Path=/ 与 Path=/admin 双份同值照常放行）。
        let cookie = request_cookie(headers, "iptv_admin_sid")
            .ok_or_else(|| ApiError::new(ErrorCode::Unauthorized, "missing admin session"))?;
        let (admin_id, issued_at) = verify_admin_cookie(&state.config.admin_secret, &cookie)
            .ok_or_else(|| ApiError::new(ErrorCode::Unauthorized, "invalid admin session"))?;
        // A42-L11：吊销表——改角色/TOTP 重置/删管理员前
        // 签发的 Cookie 拒绝（无状态 Cookie 此前无吊销）。
        if state
            .admin_revoked_before
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&admin_id)
            .is_some_and(|cutoff| issued_at <= *cutoff)
        {
            return Err(ApiError::new(
                ErrorCode::Unauthorized,
                "admin session revoked",
            ));
        }
        // 低7（v0.1.26）：按 id 单查，不再每请求 list_admins 全表扫。
        let admin = state
            .store
            .get_admin_by_id(admin_id)
            .await
            .map_err(ApiError::from)?
            .ok_or_else(|| ApiError::new(ErrorCode::Unauthorized, "admin not found"))?;
        Ok(Self {
            admin_id,
            username: admin.username,
            role: admin.role,
            peer: parts
                .extensions
                .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
                .map(|c| c.0),
        })
    }
}

/// 签发管理员会话 Cookie 值（A42-L11：带签发时刻 iat，
/// 供吊销表按签发时刻判定；旧格式 admin|exp 验签时
/// iat 按 exp-12h 近似，升级不踢全部管理员）。
pub fn sign_admin_cookie(secret: &str, admin_id: i64, exp_epoch: i64) -> String {
    // A44-L7：iat 记毫秒，与吊销 cutoff 同精度。
    sign_admin_cookie_at(
        secret,
        admin_id,
        exp_epoch,
        chrono::Utc::now().timestamp_millis(),
    )
}

/// A45-L8：登录签发走此入口——吊销与重新登录落在同一
/// 毫秒时 iat=cutoff 被判吊销（12 小时恒拒）；iat 取
/// max(now, cutoff+1) 保证新 Cookie 恒晚于 cutoff，
/// 旧 Cookie 仍被吊销。+1ms 在验签未来容差内。
pub fn sign_admin_cookie_for(
    state: &AppState,
    secret: &str,
    admin_id: i64,
    exp_epoch: i64,
) -> String {
    let cutoff = state
        .admin_revoked_before
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&admin_id)
        .copied();
    let iat = match cutoff {
        Some(c) => chrono::Utc::now()
            .timestamp_millis()
            .max(c.saturating_add(1)),
        None => chrono::Utc::now().timestamp_millis(),
    };
    sign_admin_cookie_at(secret, admin_id, exp_epoch, iat)
}

fn sign_admin_cookie_at(secret: &str, admin_id: i64, exp_epoch: i64, iat: i64) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let msg = format!("{admin_id}|{iat}|{exp_epoch}");
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(msg.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        format!("{msg}|{sig}").as_bytes(),
    )
}

/// 验签管理员会话 Cookie，返回 (admin_id, iat 毫秒)（角色
/// 以 DB 为准，调用方再查）。A42-L11：签名后多余段拒绝
/// （旧版忽略，拼接变体与原 Cookie 等效）。A44-L7：iat
/// 为毫秒；旧格式/旧 iat 秒值自动放大到毫秒比对。
pub fn verify_admin_cookie(secret: &str, cookie: &str) -> Option<(i64, i64)> {
    use base64::Engine;
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    if cookie.len() > 512 {
        return None;
    }
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(cookie)
        .ok()?;
    let text = String::from_utf8(raw).ok()?;
    let parts: Vec<&str> = text.split('|').collect();
    let (admin_id, iat, exp, sig, msg) = match parts.as_slice() {
        [id, iat, exp, sig] => {
            let admin_id: i64 = id.parse().ok()?;
            let iat_raw: i64 = iat.parse().ok()?;
            let exp: i64 = exp.parse().ok()?;
            // A44-L7：旧版 iat 为秒（<1e12），放大到毫秒；
            // 新版 iat 本身为毫秒。msg 用原始值验签。
            let iat = if iat_raw < 1_000_000_000_000 {
                iat_raw.saturating_mul(1000)
            } else {
                iat_raw
            };
            (
                admin_id,
                iat,
                exp,
                *sig,
                format!("{admin_id}|{iat_raw}|{exp}"),
            )
        }
        // 旧格式 admin|exp|sig：iat 近似 exp-12h（毫秒）。
        [id, exp, sig] => {
            let admin_id: i64 = id.parse().ok()?;
            let exp: i64 = exp.parse().ok()?;
            (
                admin_id,
                (exp - 12 * 3600).saturating_mul(1000),
                exp,
                *sig,
                format!("{admin_id}|{exp}"),
            )
        }
        _ => return None,
    };
    if chrono::Utc::now().timestamp() > exp || iat > chrono::Utc::now().timestamp_millis() + 300_000
    {
        return None;
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(msg.as_bytes());
    let expected = mac.finalize().into_bytes();
    let Ok(given) = hex::decode(sig) else {
        return None;
    };
    // m11：等时比较（与 play_url 的验签一致；普通字符串比较会泄漏时序）。
    use subtle::ConstantTimeEq;
    if expected.as_slice().ct_eq(given.as_slice()).unwrap_u8() != 1 {
        return None;
    }
    Some((admin_id, iat))
}

// ---------------------------------------------------------------------------
// 公开端点：健康、指标、OpenAPI
// ---------------------------------------------------------------------------

/// m21：OpenAPI 文档由 utoipa 从 `#[utoipa::path]` 标注的代码生成
/// （`#[derive(OpenApi)]`），不再是静态 `openapi.json` 文件。
/// `version` 取 Cargo 包版本（`env!("CARGO_PKG_VERSION")`），随发版自动
/// 走，不会再过期（v0.1.4 时静态文件仍写 0.1.0）。
/// m-openapi：`#[utoipa::path]` 标注只写了响应描述文字、没有 `body=`，
/// 响应 DTO 只在 `ApiDoc` 的 components 里注册——故用 `Modify` 在生成后
/// 统一补齐（见 `OpenApiAddon::modify`）：每个返回 `ApiResult<T>`（JSON
/// `Envelope<T>`）的操作，200 响应加 `content.application/json.schema.$ref`
/// 指向 `Envelope_<T>`；需要鉴权的操作挂对应 Cookie 安全要求
/// （`iptv_admin_sid` / `iptv_portal_sid`）。非 JSON 的操作（CSV 导出、
/// /metrics、/p/* 代理、openapi.json 本身）不在表里，保持原样。
/// 各 handler 文件不在本轮范围内，响应体只能这样集中补，不能逐个改标注。
struct OpenApiAddon;

impl utoipa::Modify for OpenApiAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        use utoipa::openapi::security::{ApiKey, ApiKeyValue, SecurityRequirement, SecurityScheme};
        use utoipa::openapi::{Content, Ref, RefOr};

        let components = openapi.components.get_or_insert_default();
        components.add_security_scheme(
            "iptv_admin_sid",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::new("iptv_admin_sid"))),
        );
        components.add_security_scheme(
            "iptv_portal_sid",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::new("iptv_portal_sid"))),
        );

        for (path, item) in openapi.paths.paths.iter_mut() {
            for (method, slot) in [
                ("get", &mut item.get),
                ("put", &mut item.put),
                ("post", &mut item.post),
                ("delete", &mut item.delete),
                ("patch", &mut item.patch),
            ] {
                let Some(op) = slot.as_mut() else {
                    continue;
                };
                let Some((schema, security)) = openapi_response_for(path.as_str(), method) else {
                    continue;
                };
                if let Some(RefOr::T(resp)) = op.responses.responses.get_mut("200") {
                    resp.content.insert(
                        "application/json".to_string(),
                        Content::new(Some(Ref::from_schema_name(schema))),
                    );
                }
                if let Some(scheme) = security {
                    op.security =
                        Some(vec![SecurityRequirement::new(scheme, Vec::<String>::new())]);
                }
            }
        }
    }
}

/// （路径，方法）→（200 响应 schema 名，需要的 Cookie 安全方案）。
/// 覆盖全部返回 `ApiResult<T>` 的操作 + 直接返回 `HealthResponse` 的
/// `/healthz`。
fn openapi_response_for(path: &str, method: &str) -> Option<(&'static str, Option<&'static str>)> {
    const ADMIN: Option<&'static str> = Some("iptv_admin_sid");
    const PORTAL: Option<&'static str> = Some("iptv_portal_sid");
    const NONE: Option<&'static str> = None;
    let (schema, security) = match (path, method) {
        ("/healthz", "get") => ("HealthResponse", NONE),
        // 门户鉴权（尚无会话）
        ("/api/v1/auth/login", "post") => ("Envelope_LoginResponse", NONE),
        ("/api/v1/auth/register", "post") => ("Envelope_RegisterResponse", NONE),
        ("/api/v1/auth/register/status", "get") => ("Envelope_Value", NONE),
        // 门户（iptv_portal_sid）
        ("/api/v1/auth/logout", "post") => ("Envelope_Value", PORTAL),
        ("/api/v1/auth/logout-all", "post") => ("Envelope_Value", PORTAL),
        ("/api/v1/me", "get") => ("Envelope_MeResponse", PORTAL),
        ("/api/v1/me/account/setup", "post") => ("Envelope_Value", PORTAL),
        ("/api/v1/me/password", "post") => ("Envelope_Value", PORTAL),
        ("/api/v1/me/subscription-token", "put") => ("Envelope_SubscriptionTokenResponse", PORTAL),
        ("/api/v1/me/subscription-token/reset", "post") => {
            ("Envelope_SubscriptionTokenResponse", PORTAL)
        }
        ("/api/v1/me/devices", "get") => ("Envelope_Vec_DeviceView", PORTAL),
        ("/api/v1/me/devices/{session_id}", "delete") => ("Envelope_Value", PORTAL),
        ("/api/v1/me/channels", "get") => ("Envelope_Paged_Channel", PORTAL),
        ("/api/v1/me/channels/{id}", "get") => ("Envelope_Channel", PORTAL),
        ("/api/v1/me/history", "get") => ("Envelope_Paged_PlaybackEvent", PORTAL),
        ("/api/v1/me/plan", "get") => ("Envelope_Option_MePlan", PORTAL),
        ("/api/v1/me/settings", "patch") => ("Envelope_Value", PORTAL),
        ("/api/v1/playback/start", "post") => ("Envelope_PlaybackStartResponse", PORTAL),
        ("/api/v1/playback/heartbeat", "post") => ("Envelope_Value", PORTAL),
        ("/api/v1/playback/stop", "post") => ("Envelope_Value", PORTAL),
        ("/api/v1/channels", "get") => ("Envelope_Paged_Channel", PORTAL),
        ("/api/v1/epg/now", "get") => ("Envelope_Vec_EpgProgram", PORTAL),
        ("/api/v1/epg/channels/{channel_id}/programs", "get") => {
            ("Envelope_Vec_EpgProgram", PORTAL)
        }
        // 后台登录（尚无会话）
        ("/api/v1/admin/auth/login", "post") => ("Envelope_Value", NONE),
        // 后台（iptv_admin_sid）
        ("/api/v1/admin/me", "get") => ("Envelope_Value", ADMIN),
        ("/api/v1/admin/stats/overview", "get") => ("Envelope_StatsOverview", ADMIN),
        ("/api/v1/admin/users", "get") => ("Envelope_Paged_AppUser", ADMIN),
        ("/api/v1/admin/users", "post") => ("Envelope_AppUser", ADMIN),
        ("/api/v1/admin/users/{id}", "get") => ("Envelope_AppUser", ADMIN),
        ("/api/v1/admin/users/{id}", "patch") => ("Envelope_AppUser", ADMIN),
        ("/api/v1/admin/users/{id}", "delete") => ("Envelope_Value", ADMIN),
        // v0.1.11：批量分发积分（给全部用户各加 N 点）。
        ("/api/v1/admin/users/points/distribute", "post") => ("Envelope_Value", ADMIN),
        ("/api/v1/admin/users/{id}/password/reset", "post") => ("Envelope_Value", ADMIN),
        ("/api/v1/admin/users/{id}/subscription-token", "get") => {
            ("Envelope_SubscriptionTokenResponse", ADMIN)
        }
        ("/api/v1/admin/users/{id}/subscription-token/reset", "post") => {
            ("Envelope_SubscriptionTokenResponse", ADMIN)
        }
        ("/api/v1/admin/channels", "get") => ("Envelope_Paged_Channel", ADMIN),
        ("/api/v1/admin/channels", "post") => ("Envelope_Channel", ADMIN),
        ("/api/v1/admin/channels/source-groups", "get") => ("Envelope_Vec_SourceGroupCount", ADMIN),
        ("/api/v1/admin/channels/batch-move", "post") => ("Envelope_BatchChannelsResult", ADMIN),
        ("/api/v1/admin/channels/batch-delete", "post") => ("Envelope_BatchChannelsResult", ADMIN),
        ("/api/v1/admin/channels/import-groups", "post") => ("Envelope_ImportGroupsResult", ADMIN),
        ("/api/v1/admin/channels/{id}", "patch") => ("Envelope_Channel", ADMIN),
        ("/api/v1/admin/channels/{id}", "delete") => ("Envelope_Value", ADMIN),
        ("/api/v1/admin/channels/{id}/endpoints", "get") => ("Envelope_Vec_ChannelEndpoint", ADMIN),
        ("/api/v1/admin/sources", "get") => ("Envelope_Vec_PlaylistSource", ADMIN),
        ("/api/v1/admin/sources", "post") => ("Envelope_PlaylistSource", ADMIN),
        ("/api/v1/admin/sources/{id}", "patch") => ("Envelope_PlaylistSource", ADMIN),
        ("/api/v1/admin/sources/{id}", "delete") => ("Envelope_Value", ADMIN),
        ("/api/v1/admin/sources/upload", "post") => ("Envelope_UploadTaskCreated", ADMIN),
        ("/api/v1/admin/upload-tasks/{id}", "get") => ("Envelope_UploadTaskProgress", ADMIN),
        ("/api/v1/admin/sources/{id}/sync", "post") => ("Envelope_Value", ADMIN),
        ("/api/v1/admin/sources/{id}/diff", "get") => ("Envelope_SyncDiff", ADMIN),
        ("/api/v1/admin/sources/{id}/logs", "get") => ("Envelope_Paged_SyncLog", ADMIN),
        ("/api/v1/admin/groups", "get") => ("Envelope_Vec_ChannelGroup", ADMIN),
        ("/api/v1/admin/groups", "post") => ("Envelope_ChannelGroup", ADMIN),
        ("/api/v1/admin/groups/{id}", "patch") => ("Envelope_ChannelGroup", ADMIN),
        ("/api/v1/admin/groups/{id}", "delete") => ("Envelope_Value", ADMIN),
        ("/api/v1/admin/epg/sources", "get") => ("Envelope_Vec_EpgSource", ADMIN),
        ("/api/v1/admin/epg/sources", "post") => ("Envelope_EpgSource", ADMIN),
        ("/api/v1/admin/epg/sources/{id}", "patch") => ("Envelope_EpgSource", ADMIN),
        ("/api/v1/admin/epg/sources/{id}", "delete") => ("Envelope_Value", ADMIN),
        ("/api/v1/admin/sessions", "get") => ("Envelope_Paged_PlaybackSession", ADMIN),
        ("/api/v1/admin/sessions/{id}", "delete") => ("Envelope_Value", ADMIN),
        ("/api/v1/admin/plans", "get") => ("Envelope_Vec_Plan", ADMIN),
        ("/api/v1/admin/plans", "post") => ("Envelope_Plan", ADMIN),
        ("/api/v1/admin/plans/{id}", "patch") => ("Envelope_Plan", ADMIN),
        ("/api/v1/admin/plans/{id}", "delete") => ("Envelope_Value", ADMIN),
        ("/api/v1/admin/admins", "get") => ("Envelope_Vec_AdminUser", ADMIN),
        ("/api/v1/admin/admins", "post") => ("Envelope_CreateAdminResponse", ADMIN),
        ("/api/v1/admin/admins/{id}", "patch") => ("Envelope_AdminUser", ADMIN),
        ("/api/v1/admin/admins/{id}", "delete") => ("Envelope_Value", ADMIN),
        ("/api/v1/admin/admins/{id}/reset-totp", "post") => ("Envelope_Value", ADMIN),
        ("/api/v1/admin/audit", "get") => ("Envelope_Paged_AuditLog", ADMIN),
        ("/api/v1/admin/settings", "get") => ("Envelope_Vec_SystemSetting", ADMIN),
        ("/api/v1/admin/settings", "patch") => ("Envelope_Vec_SystemSetting", ADMIN),
        ("/api/v1/admin/i18n-overrides", "get") => ("Envelope_Vec_I18nOverride", ADMIN),
        ("/api/v1/admin/i18n-overrides", "put") => ("Envelope_Vec_I18nOverride", ADMIN),
        ("/api/v1/admin/i18n-overrides", "delete") => ("Envelope_Vec_I18nOverride", ADMIN),
        ("/api/v1/admin/sources/paste", "post") => ("Envelope_UploadTaskCreated", ADMIN),
        ("/api/v1/admin/epg/sources/{id}/maps", "get") => ("Envelope_Vec_EpgChannelMap", ADMIN),
        ("/api/v1/admin/epg/maps", "get") => ("Envelope_Vec_EpgChannelMap", ADMIN),
        ("/api/v1/admin/epg/sources/{id}/maps", "put") => ("Envelope_EpgChannelMap", ADMIN),
        ("/api/v1/admin/epg/maps/{id}", "delete") => ("Envelope_Value", ADMIN),
        _ => return None,
    };
    Some((schema, security))
}

#[derive(utoipa::OpenApi)]
#[openapi(
    info(
        title = "Muse-IPTV API",
        description = "Muse-IPTV 后端 API（v0.1.14 账号与订阅 Token 机制）。统一响应包 { code, message, data }，code==0 成功；message 按 Accept-Language 本地化，code 永远不变。门户用 Cookie iptv_portal_sid，后台用 Cookie iptv_admin_sid；订阅 Token 只用于 GET /sub/{token}.m3u 获取订阅。",
        version = env!("CARGO_PKG_VERSION")
    ),
    paths(
        handlers::auth::login,
        handlers::auth::register,
        handlers::auth::register_status,
        handlers::auth::logout,
        handlers::auth::logout_all,
        handlers::me::get_me,
        handlers::me::setup_account,
        handlers::me::change_password,
        handlers::me::update_subscription_token,
        handlers::me::reset_subscription_token,
        handlers::me::subscription_m3u,
        handlers::me::list_devices,
        handlers::me::kick_device,
        handlers::me::list_my_channels,
        handlers::me::get_my_channel,
        handlers::me::history,
        handlers::me::plan,
        handlers::me::patch_settings,
        handlers::playback::start,
        handlers::playback::heartbeat,
        handlers::playback::stop,
        handlers::public::list_channels,
        handlers::public::epg_programs,
        handlers::public::epg_now,
        handlers::admin::login,
        handlers::admin::admin_me,
        handlers::admin::stats_overview,
        handlers::admin::list_users,
        handlers::admin::create_user,
        handlers::admin::get_user,
        handlers::admin::update_user,
        handlers::admin::delete_user,
        handlers::admin::distribute_points,
        handlers::admin::reset_user_password,
        handlers::admin::get_user_subscription_token,
        handlers::admin::reset_user_subscription_token,
        handlers::admin::list_channels,
        handlers::admin::create_channel,
        handlers::admin::update_channel,
        handlers::admin::delete_channel,
        handlers::admin::list_channel_endpoints,
        handlers::admin::list_source_groups,
        handlers::admin::batch_move_channels,
        handlers::admin::batch_delete_channels,
        handlers::admin::import_source_groups,
        handlers::admin::list_sources,
        handlers::admin::create_source,
        handlers::admin::update_source,
        handlers::admin::delete_source,
        handlers::admin::upload_m3u,
        handlers::admin::get_upload_task,
        handlers::admin::trigger_sync,
        handlers::admin::source_diff,
        handlers::admin::source_logs,
        handlers::admin::list_groups,
        handlers::admin::create_group,
        handlers::admin::update_group,
        handlers::admin::delete_group,
        handlers::admin::list_epg_sources,
        handlers::admin::create_epg_source,
        handlers::admin::update_epg_source,
        handlers::admin::delete_epg_source,
        handlers::admin::list_sessions,
        handlers::admin::kick_session,
        handlers::admin::list_plans,
        handlers::admin::create_plan,
        handlers::admin::update_plan,
        handlers::admin::delete_plan,
        handlers::admin::list_admins,
        handlers::admin::create_admin,
        handlers::admin::update_admin,
        handlers::admin::delete_admin,
        handlers::admin::reset_admin_totp,
        handlers::admin::list_audit,
        handlers::admin::export_audit,
        handlers::admin::list_settings,
        handlers::admin::update_settings,
        handlers::admin::list_i18n_overrides,
        handlers::admin::upsert_i18n_override,
        handlers::admin::delete_i18n_override,
        handlers::m18_m19::paste_m3u,
        handlers::m18_m19::list_epg_channel_maps_for_source,
        handlers::m18_m19::list_epg_channel_maps,
        handlers::m18_m19::upsert_epg_channel_map,
        handlers::m18_m19::delete_epg_channel_map,
        proxy::proxy_manifest,
        proxy::proxy_segment,
        health,
        metrics,
        openapi_json
    ),
    components(schemas(
        iptv_dto::LoginRequest,
        iptv_dto::SetupAccountRequest,
        iptv_dto::ChangePasswordRequest,
        iptv_dto::UpdateSubscriptionTokenRequest,
        iptv_dto::ResetUserPasswordRequest,
        iptv_dto::RegisterRequest,
        iptv_dto::AdminLoginRequest,
        iptv_dto::CreateUserRequest,
        iptv_dto::UpdateUserRequest,
        iptv_dto::DistributePointsRequest,
        iptv_dto::CreateChannelRequest,
        iptv_dto::UpdateChannelRequest,
        iptv_dto::CreateSourceRequest,
        iptv_dto::UpdateSourceRequest,
        iptv_dto::CreateGroupRequest,
        iptv_dto::UpdateGroupRequest,
        iptv_dto::CreateEpgSourceRequest,
        iptv_dto::UpdateEpgSourceRequest,
        iptv_dto::CreatePlanRequest,
        iptv_dto::UpdatePlanRequest,
        iptv_dto::CreateAdminRequest,
        iptv_dto::UpdateAdminRequest,
        iptv_dto::MeSettingsPatch,
        iptv_dto::PlaybackStartRequest,
        iptv_dto::PlaybackHeartbeatRequest,
        iptv_dto::PlaybackStopRequest,
        iptv_dto::UpsertI18nOverrideRequest,
        iptv_dto::PasteM3uRequest,
        iptv_dto::UpsertEpgChannelMapRequest,
        iptv_dto::UploadM3uRequest,
        iptv_dto::UpdateSettingsRequest,
        iptv_dto::BatchMoveChannelsRequest,
        iptv_dto::BatchDeleteChannelsRequest,
        iptv_dto::ImportGroupsRequest,
        // m-openapi：响应 DTO（`Envelope<T>` 的 `data` 与各 `ApiResult<T>`
        // 的具化都要 ToSchema；`OpenApiAddon` 把 200 响应指到下面的
        // `Envelope_*` 上）。
        iptv_dto::AppUser,
        iptv_dto::SubscriptionTokenResponse,
        iptv_dto::LoginResponse,
        iptv_dto::Channel,
        iptv_dto::ChannelGroup,
        iptv_dto::ChannelEndpoint,
        iptv_dto::SourceGroupCount,
        iptv_dto::BatchChannelsResult,
        iptv_dto::ImportGroupsResult,
        iptv_dto::PlaylistSource,
        iptv_dto::SyncDiff,
        iptv_dto::SyncLog,
        iptv_dto::EpgProgram,
        iptv_dto::EpgSource,
        iptv_dto::EpgChannelMap,
        iptv_dto::MeResponse,
        iptv_dto::DeviceView,
        iptv_dto::PlaybackEvent,
        iptv_dto::PlaybackSession,
        iptv_dto::PlaybackStartResponse,
        iptv_dto::Plan,
        iptv_dto::AdminUser,
        iptv_dto::CreateAdminResponse,
        iptv_dto::AuditLog,
        iptv_dto::SystemSetting,
        iptv_dto::I18nOverride,
        iptv_dto::StatsOverview,
        iptv_dto::HealthResponse,
        iptv_dto::M3uImportReport,
        iptv_dto::UploadTaskProgress,
        iptv_dto::UploadTaskCreated,
        iptv_dto::Envelope<serde_json::Value>,
        iptv_dto::Envelope<iptv_dto::AppUser>,
        iptv_dto::Envelope<iptv_dto::Paged<iptv_dto::AppUser>>,
        iptv_dto::Envelope<iptv_dto::SubscriptionTokenResponse>,
        iptv_dto::Envelope<iptv_dto::LoginResponse>,
        iptv_dto::Envelope<iptv_dto::Channel>,
        iptv_dto::Envelope<iptv_dto::Paged<iptv_dto::Channel>>,
        iptv_dto::Envelope<Vec<iptv_dto::ChannelGroup>>,
        iptv_dto::Envelope<iptv_dto::ChannelGroup>,
        iptv_dto::Envelope<iptv_dto::PlaylistSource>,
        iptv_dto::Envelope<Vec<iptv_dto::PlaylistSource>>,
        iptv_dto::Envelope<iptv_dto::StatsOverview>,
        iptv_dto::Envelope<iptv_dto::SyncDiff>,
        iptv_dto::Envelope<iptv_dto::Paged<iptv_dto::SyncLog>>,
        iptv_dto::Envelope<Vec<iptv_dto::EpgSource>>,
        iptv_dto::Envelope<iptv_dto::EpgSource>,
        iptv_dto::Envelope<iptv_dto::Paged<iptv_dto::PlaybackSession>>,
        iptv_dto::Envelope<Vec<iptv_dto::Plan>>,
        iptv_dto::Envelope<iptv_dto::Plan>,
        iptv_dto::Envelope<Vec<iptv_dto::AdminUser>>,
        iptv_dto::Envelope<iptv_dto::AdminUser>,
        iptv_dto::Envelope<iptv_dto::CreateAdminResponse>,
        iptv_dto::Envelope<iptv_dto::Paged<iptv_dto::AuditLog>>,
        iptv_dto::Envelope<Vec<iptv_dto::SystemSetting>>,
        iptv_dto::Envelope<Vec<iptv_dto::I18nOverride>>,
        iptv_dto::Envelope<iptv_dto::UploadTaskCreated>,
        iptv_dto::Envelope<iptv_dto::UploadTaskProgress>,
        iptv_dto::Envelope<iptv_dto::MeResponse>,
        iptv_dto::RegisterResponse,
        iptv_dto::Envelope<Vec<iptv_dto::DeviceView>>,
        iptv_dto::Envelope<iptv_dto::Paged<iptv_dto::PlaybackEvent>>,
        iptv_dto::Envelope<Option<iptv_dto::MePlan>>,
        iptv_dto::Envelope<iptv_dto::PlaybackStartResponse>,
        iptv_dto::Envelope<Vec<iptv_dto::EpgProgram>>,
        iptv_dto::Envelope<iptv_dto::M3uImportReport>,
        iptv_dto::Envelope<Vec<iptv_dto::EpgChannelMap>>,
        iptv_dto::Envelope<iptv_dto::EpgChannelMap>,
        iptv_dto::Envelope<iptv_dto::BatchChannelsResult>,
        iptv_dto::Envelope<iptv_dto::ImportGroupsResult>,
        iptv_dto::Envelope<Vec<iptv_dto::SourceGroupCount>>,
        iptv_dto::Envelope<Vec<iptv_dto::ChannelEndpoint>>,
        iptv_dto::Envelope<iptv_dto::RegisterResponse>
    )),
    modifiers(&OpenApiAddon),
    tags(
        (name = "auth", description = "门户鉴权"),
        (name = "me", description = "我的资料"),
        (name = "playback", description = "播放实例与积分扣费"),
        (name = "channels", description = "频道与 EPG"),
        (name = "admin", description = "管理后台")
    )
)]
pub struct ApiDoc;

#[utoipa::path(
    get,
    path = "/healthz",
    tag = "auth",
    responses((status = 200, description = "健康检查"))
)]
async fn health(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
) -> Json<HealthResponse> {
    let db_ok = state.store.get_setting("default_locale").await.is_ok();
    Json(HealthResponse {
        status: if db_ok {
            "ok".into()
        } else {
            "degraded".into()
        },
        version: iptv_core::VERSION.into(),
        database: state.store.dialect().to_string(),
    })
}

#[utoipa::path(get, path = "/metrics", tag = "auth", responses((status = 200, description = "Prometheus 指标")))]
async fn metrics(axum::extract::State(state): axum::extract::State<Arc<AppState>>) -> Response {
    let body = format!(
        "# HELP iptv_http_requests_total Total HTTP requests\n# TYPE iptv_http_requests_total counter\niptv_http_requests_total {}\n# HELP iptv_playback_starts_total Playback starts\n# TYPE iptv_playback_starts_total counter\niptv_playback_starts_total {}\n# HELP iptv_points_charges_total First-segment point charges\n# TYPE iptv_points_charges_total counter\niptv_points_charges_total {}\n# HELP iptv_audit_write_failures_total Audit log write failures\n# TYPE iptv_audit_write_failures_total counter\niptv_audit_write_failures_total {}\n",
        state.metrics.http_requests.load(Ordering::Relaxed),
        state.metrics.playback_starts.load(Ordering::Relaxed),
        state.metrics.points_charges.load(Ordering::Relaxed),
        state.metrics.audit_write_failures.load(Ordering::Relaxed),
    );
    Response::builder()
        .header(header::CONTENT_TYPE, "text/plain; version=0.0.4")
        .body(axum::body::Body::from(body))
        .unwrap()
}

#[utoipa::path(get, path = "/api/v1/openapi.json", tag = "auth", responses((status = 200, description = "OpenAPI 规范")))]
async fn openapi_json() -> Json<utoipa::openapi::OpenApi> {
    // m21：返回 utoipa 从代码生成的文档（`ApiDoc::openapi()`），
    // 版本号取 Cargo 包版本，不再读静态文件。
    Json(ApiDoc::openapi())
}

// ---------------------------------------------------------------------------
// 路由总表（§3.1 / §4.5 / §5.2）
// ---------------------------------------------------------------------------

impl AppState {
    pub fn router(state: Arc<Self>) -> Router {
        let api = Router::new()
            // §4.5 门户鉴权
            .route("/auth/login", post(handlers::auth::login))
            .route("/auth/register", post(handlers::auth::register))
            .route(
                "/auth/register/status",
                get(handlers::auth::register_status),
            )
            .route("/auth/logout", post(handlers::auth::logout))
            .route("/auth/logout-all", post(handlers::auth::logout_all))
            // §4.5 我的资料
            .route("/me", get(handlers::me::get_me))
            .route("/me/account/setup", post(handlers::me::setup_account))
            .route("/me/password", post(handlers::me::change_password))
            .route(
                "/me/subscription-token",
                axum::routing::put(handlers::me::update_subscription_token),
            )
            .route(
                "/me/subscription-token/reset",
                post(handlers::me::reset_subscription_token),
            )
            .route("/me/devices", get(handlers::me::list_devices))
            .route(
                "/me/devices/{session_id}",
                delete(handlers::me::kick_device),
            )
            .route("/me/channels", get(handlers::me::list_my_channels))
            .route("/me/channels/{id}", get(handlers::me::get_my_channel))
            .route("/me/history", get(handlers::me::history))
            .route("/me/plan", get(handlers::me::plan))
            .route("/me/settings", patch(handlers::me::patch_settings))
            // §4.5 / §6 播放
            .route("/playback/start", post(handlers::playback::start))
            .route("/playback/heartbeat", post(handlers::playback::heartbeat))
            .route("/playback/stop", post(handlers::playback::stop))
            // §3.1 频道 / EPG（门户鉴权）
            .route("/channels", get(handlers::public::list_channels))
            .route("/epg/now", get(handlers::public::epg_now))
            .route(
                "/epg/channels/{channel_id}/programs",
                get(handlers::public::epg_programs),
            )
            // §5.2 后台
            .route("/admin/auth/login", post(handlers::admin::login))
            .route("/admin/me", get(handlers::admin::admin_me))
            .route(
                "/admin/stats/overview",
                get(handlers::admin::stats_overview),
            )
            .route(
                "/admin/users",
                get(handlers::admin::list_users).post(handlers::admin::create_user),
            )
            // v0.1.11：批量分发积分（静态段优先于 `{id}`，无冲突）。
            .route(
                "/admin/users/points/distribute",
                post(handlers::admin::distribute_points),
            )
            .route(
                "/admin/users/{id}",
                get(handlers::admin::get_user)
                    .patch(handlers::admin::update_user)
                    .delete(handlers::admin::delete_user),
            )
            .route(
                "/admin/users/{id}/password/reset",
                post(handlers::admin::reset_user_password),
            )
            .route(
                "/admin/users/{id}/subscription-token",
                get(handlers::admin::get_user_subscription_token),
            )
            .route(
                "/admin/users/{id}/subscription-token/reset",
                post(handlers::admin::reset_user_subscription_token),
            )
            .route(
                "/admin/channels",
                get(handlers::admin::list_channels).post(handlers::admin::create_channel),
            )
            .route(
                "/admin/channels/source-groups",
                get(handlers::admin::list_source_groups),
            )
            .route(
                "/admin/channels/batch-move",
                post(handlers::admin::batch_move_channels),
            )
            .route(
                "/admin/channels/batch-delete",
                post(handlers::admin::batch_delete_channels),
            )
            .route(
                "/admin/channels/import-groups",
                post(handlers::admin::import_source_groups),
            )
            .route(
                "/admin/channels/{id}",
                patch(handlers::admin::update_channel).delete(handlers::admin::delete_channel),
            )
            .route(
                "/admin/channels/{id}/endpoints",
                get(handlers::admin::list_channel_endpoints),
            )
            .route(
                "/admin/sources",
                get(handlers::admin::list_sources).post(handlers::admin::create_source),
            )
            .route(
                "/admin/sources/{id}",
                patch(handlers::admin::update_source).delete(handlers::admin::delete_source),
            )
            // 上传不限大小（用户 2026-11-25 亲口批准，与 §7.1 的 20 MB 相悖）：
            // 只对本路由取消 axum 默认 2 MB 体限；handler 内流式落盘+逐行
            // 解析，不整包进内存。其他接口仍受默认体限保护。
            .route(
                "/admin/sources/upload",
                post(handlers::admin::upload_m3u).layer(axum::extract::DefaultBodyLimit::disable()),
            )
            // M16：异步上传任务进度查询（§7.1）。
            .route(
                "/admin/upload-tasks/{id}",
                get(handlers::admin::get_upload_task),
            )
            // m18：粘贴 M3U 文本导入（与上传同一解析器、同一入库路径；
            // JSON 体仍受 axum 默认 2 MB 体限保护，超大文本请走上传）。
            .route("/admin/sources/paste", post(handlers::m18_m19::paste_m3u))
            .route(
                "/admin/sources/{id}/sync",
                post(handlers::admin::trigger_sync),
            )
            .route(
                "/admin/sources/{id}/diff",
                get(handlers::admin::source_diff),
            )
            .route(
                "/admin/sources/{id}/logs",
                get(handlers::admin::source_logs),
            )
            .route(
                "/admin/groups",
                get(handlers::admin::list_groups).post(handlers::admin::create_group),
            )
            .route(
                "/admin/groups/{id}",
                patch(handlers::admin::update_group).delete(handlers::admin::delete_group),
            )
            .route(
                "/admin/epg/sources",
                get(handlers::admin::list_epg_sources).post(handlers::admin::create_epg_source),
            )
            .route(
                "/admin/epg/sources/{id}",
                patch(handlers::admin::update_epg_source)
                    .delete(handlers::admin::delete_epg_source),
            )
            // m19：EPG 频道映射可配置（先查映射表，再回落 tvg-id/名称匹配）。
            .route(
                "/admin/epg/sources/{id}/maps",
                get(handlers::m18_m19::list_epg_channel_maps_for_source)
                    .put(handlers::m18_m19::upsert_epg_channel_map),
            )
            .route(
                "/admin/epg/maps",
                get(handlers::m18_m19::list_epg_channel_maps),
            )
            .route(
                "/admin/epg/maps/{id}",
                delete(handlers::m18_m19::delete_epg_channel_map),
            )
            .route("/admin/sessions", get(handlers::admin::list_sessions))
            .route(
                "/admin/sessions/{id}",
                delete(handlers::admin::kick_session),
            )
            .route(
                "/admin/plans",
                get(handlers::admin::list_plans).post(handlers::admin::create_plan),
            )
            .route(
                "/admin/plans/{id}",
                patch(handlers::admin::update_plan).delete(handlers::admin::delete_plan),
            )
            .route(
                "/admin/admins",
                get(handlers::admin::list_admins).post(handlers::admin::create_admin),
            )
            .route(
                "/admin/admins/{id}",
                patch(handlers::admin::update_admin).delete(handlers::admin::delete_admin),
            )
            .route(
                "/admin/admins/{id}/reset-totp",
                post(handlers::admin::reset_admin_totp),
            )
            .route("/admin/audit", get(handlers::admin::list_audit))
            .route("/admin/audit/export", get(handlers::admin::export_audit))
            .route(
                "/admin/settings",
                get(handlers::admin::list_settings).patch(handlers::admin::update_settings),
            )
            .route(
                "/admin/i18n-overrides",
                get(handlers::admin::list_i18n_overrides)
                    .put(handlers::admin::upsert_i18n_override)
                    .delete(handlers::admin::delete_i18n_override),
            );

        Router::new()
            .route("/healthz", get(health))
            .route("/metrics", get(metrics))
            .route("/api/v1/openapi.json", get(openapi_json))
            // axum 0.8 不允许一段路径里参数与 `.m3u8` 后缀混写，故用通配
            // 路由接 `/p/{channel_id}.m3u8`，id 由 handler 从 rest 里拆。
            .route("/sub/{*rest}", get(handlers::me::subscription_m3u))
            // 中32（v0.1.26）：HEAD 显式 405——axum 的 get 路由默认
            // 同时响应 HEAD 并执行同一 handler，HEAD 分片未收字节
            // 就会建租约/扣费。播放只认 GET。
            .route(
                "/p/seg",
                get(proxy::proxy_segment).head(proxy::head_not_allowed),
            )
            .route(
                "/p/{*rest}",
                get(proxy::proxy_manifest).head(proxy::head_not_allowed),
            )
            .nest("/api/v1", api)
            // 注意：from_fn 的中间件拿不到 with_state 的 state（metrics 计数
            // 因此长期是 0），必须用 from_fn_with_state 把 state 显式传进去。
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                metrics_middleware,
            ))
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                localize_errors_middleware,
            ))
            .layer(axum::middleware::from_fn(csrf_middleware))
            .layer(axum::middleware::from_fn(head_guard_middleware))
            .layer(axum::middleware::from_fn(security_headers_middleware))
            .layer(build_cors_layer(&state.config.cors_origins))
            .with_state(state)
    }
}

/// 响应 helper：把 ApiError 按请求 locale 本地化。
/// 各 handler 返回 `Result<Json<Envelope<T>>, ApiError>` 时由 axum 的
/// `IntoResponse` 兜底；这里提供一个显式的转换供需要的地方用。
pub fn error_response(state: &AppState, locale: &str, err: ApiError) -> Response {
    let (status, body) = err.localized(state, locale);
    (status, body).into_response()
}

/// 脱敏 IP（门户设备列表用，§4.1）。
pub fn masked(ip: Option<&str>) -> String {
    ip.map(mask_ip).unwrap_or_else(|| "***".into())
}

#[cfg(test)]
mod csrf_tests {
    use super::*;
    use crate::state::parse_cors_origins;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(
                axum::http::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    #[test]
    fn double_submit_match_passes() {
        // F37-M1: double-submit passes only with a matching
        // Origin (or none, SSR forwarding); a foreign Origin is
        // rejected even with a matching token (cookie tossing).
        let h = headers(&[
            ("cookie", "iptv_portal_sid=abc; iptv_csrf=tok123"),
            ("x-csrf-token", "tok123"),
            ("host", "example.com"),
            ("origin", "https://example.com"),
        ]);
        assert!(csrf_check(&h, &Method::POST, None));
        let evil = headers(&[
            ("cookie", "iptv_portal_sid=abc; iptv_csrf=tok123"),
            ("x-csrf-token", "tok123"),
            ("host", "example.com"),
            ("origin", "https://evil.example.com"),
        ]);
        assert!(!csrf_check(&evil, &Method::POST, None));
    }

    #[test]
    fn double_submit_mismatch_rejected() {
        let h = headers(&[
            ("cookie", "iptv_portal_sid=abc; iptv_csrf=tok123"),
            ("x-csrf-token", "other"),
        ]);
        assert!(!csrf_check(&h, &Method::POST, None));
    }

    #[test]
    fn double_submit_header_without_cookie_rejected() {
        let h = headers(&[
            ("cookie", "iptv_portal_sid=abc"),
            ("x-csrf-token", "tok123"),
        ]);
        assert!(!csrf_check(&h, &Method::POST, None));
    }

    #[test]
    fn origin_match_passes_without_token() {
        // SSR 转发前的旧形态 / 无 token 的服务端调用：同源 Origin 放行。
        let h = headers(&[
            ("cookie", "iptv_portal_sid=abc"),
            ("origin", "http://127.0.0.1:8081"),
            ("x-forwarded-host", "127.0.0.1:8081"),
        ]);
        assert!(csrf_check(&h, &Method::POST, None));
    }

    #[test]
    fn origin_mismatch_rejected_without_token() {
        let h = headers(&[
            ("cookie", "iptv_portal_sid=abc"),
            ("origin", "https://evil.example.com"),
            ("x-forwarded-host", "127.0.0.1:8081"),
        ]);
        assert!(!csrf_check(&h, &Method::POST, None));
    }

    #[test]
    fn sec_fetch_site_cross_site_rejected_even_without_origin() {
        let h = headers(&[
            ("cookie", "iptv_portal_sid=abc"),
            ("sec-fetch-site", "cross-site"),
        ]);
        assert!(!csrf_check(&h, &Method::POST, None));
    }

    #[test]
    fn origin_null_with_session_rejected_without_token() {
        // 中8（v0.1.26）：带会话写请求 Origin: null 且无双提交头
        // 拒绝（同站沙箱 iframe 表单 POST 面）；带双提交头放行；
        // 无会话的登录/注册仍放行（v0.1.9 no-referrer 表单）。
        let h = headers(&[
            ("cookie", "iptv_portal_sid=abc"),
            ("origin", "null"),
            ("x-forwarded-host", "127.0.0.1:8081"),
        ]);
        assert!(!csrf_check(&h, &Method::POST, None));
        let h = headers(&[("cookie", "iptv_admin_sid=abc"), ("origin", "null")]);
        assert!(!csrf_check(&h, &Method::DELETE, None));
        // F37-M1：带双提交头也不再放行 Origin: null（与
        // 门户/后台同口径；SSR 转发不发 Origin 不受影响）。
        let h = headers(&[
            ("cookie", "iptv_portal_sid=abc; iptv_csrf=tok123"),
            ("x-csrf-token", "tok123"),
            ("origin", "null"),
        ]);
        assert!(!csrf_check(&h, &Method::POST, None));
        let h = headers(&[("origin", "null"), ("x-forwarded-host", "127.0.0.1:8081")]);
        assert!(csrf_check(&h, &Method::POST, None), "无会话登录/注册放行");
    }

    #[test]
    fn cookie_tossing_poisoned_csrf_rejected() {
        // F37-M1：投毒值排前、真值在后，同名异值 fail-closed，
        // 攻击者自带投毒值作 X-CSRF-Token 也过不了。
        let h = headers(&[
            (
                "cookie",
                "iptv_csrf=evil; iptv_portal_sid=abc; iptv_csrf=tok123",
            ),
            ("x-csrf-token", "evil"),
        ]);
        assert!(!csrf_check(&h, &Method::POST, None));
        // 同值双份（双 Path）照常放行。
        let h = headers(&[
            ("cookie", "iptv_csrf=tok123; iptv_csrf=tok123"),
            ("x-csrf-token", "tok123"),
        ]);
        assert!(csrf_check(&h, &Method::POST, None));
    }

    #[test]
    fn token_branch_rejects_cross_and_same_site() {
        // F37-M1：token 分支先查 Sec-Fetch/Origin。
        for site in ["cross-site", "same-site"] {
            let h = headers(&[
                ("cookie", "iptv_portal_sid=abc; iptv_csrf=tok123"),
                ("x-csrf-token", "tok123"),
                ("sec-fetch-site", site),
            ]);
            assert!(!csrf_check(&h, &Method::POST, None), "{site}");
        }
        // Origin 与 XFH 不符（子域直调 API）拒绝。
        let h = headers(&[
            ("cookie", "iptv_portal_sid=abc; iptv_csrf=tok123"),
            ("x-csrf-token", "tok123"),
            ("origin", "https://evil.example.com"),
            ("x-forwarded-host", "iptv.example.com"),
        ]);
        assert!(!csrf_check(&h, &Method::POST, None));
        // 同源 fetch（Origin 同源 + same-origin）放行。
        let h = headers(&[
            ("cookie", "iptv_portal_sid=abc; iptv_csrf=tok123"),
            ("x-csrf-token", "tok123"),
            ("origin", "https://iptv.example.com"),
            ("x-forwarded-host", "iptv.example.com"),
            ("sec-fetch-site", "same-origin"),
        ]);
        assert!(csrf_check(&h, &Method::POST, None));
        // SSR 转发（无 Origin/Sec-Fetch）放行。
        let h = headers(&[
            ("cookie", "iptv_portal_sid=abc; iptv_csrf=tok123"),
            ("x-csrf-token", "tok123"),
        ]);
        assert!(csrf_check(&h, &Method::POST, None));
    }

    #[test]
    fn same_site_without_token_rejected() {
        let h = headers(&[
            ("cookie", "iptv_portal_sid=abc"),
            ("sec-fetch-site", "same-site"),
        ]);
        assert!(!csrf_check(&h, &Method::POST, None));
    }

    #[test]
    fn no_origin_no_token_server_to_server_passes() {
        // reqwest 服务端调用：无 Origin、无头、无 Sec-Fetch-Site，放行。
        let h = headers(&[("cookie", "iptv_portal_sid=abc")]);
        assert!(csrf_check(&h, &Method::POST, None));
    }

    #[test]
    fn csrf_edge_parity_with_ssr() {
        // F42-L3：尾点域名+默认端口不误拒；IPv6 默认端口
        // 归一；https 入口 http Origin 降级拒（可信对端）；
        // 会话在第二个 Cookie 头时 Origin:null 拒。
        let h = headers(&[
            ("cookie", "iptv_portal_sid=abc"),
            ("origin", "https://Example.COM.:443"),
            ("host", "example.com"),
        ]);
        assert!(csrf_check(&h, &Method::POST, None));
        let h = headers(&[
            ("cookie", "iptv_portal_sid=abc"),
            ("origin", "https://[::1]:443"),
            ("host", "[::1]"),
        ]);
        assert!(csrf_check(&h, &Method::POST, None));
        let internal: std::net::SocketAddr = "127.0.0.1:9000".parse().unwrap();
        let h = headers(&[
            ("cookie", "iptv_portal_sid=abc"),
            ("origin", "http://example.com"),
            ("host", "example.com"),
            ("x-forwarded-proto", "https"),
        ]);
        assert!(!csrf_check(&h, &Method::POST, Some(internal)));
        let mut h = headers(&[("origin", "null"), ("host", "example.com")]);
        h.append(
            header::COOKIE,
            HeaderValue::from_str("iptv_locale=en").unwrap(),
        );
        h.append(
            header::COOKIE,
            HeaderValue::from_str("iptv_portal_sid=abc").unwrap(),
        );
        assert!(!csrf_check(&h, &Method::POST, None));
    }

    #[test]
    fn get_requests_unaffected() {
        let h = headers(&[
            ("cookie", "iptv_portal_sid=abc"),
            ("origin", "https://evil.example.com"),
            ("sec-fetch-site", "cross-site"),
        ]);
        assert!(csrf_check(&h, &Method::GET, None));
    }

    #[test]
    fn parse_cors_origins_trims_and_drops_empties() {
        assert_eq!(
            parse_cors_origins("https://a.example.com/, http://b:8080 , ,"),
            vec![
                "https://a.example.com".to_string(),
                "http://b:8080".to_string()
            ]
        );
        assert!(parse_cors_origins("").is_empty());
        assert!(parse_cors_origins("   ").is_empty());
    }

    #[test]
    fn tokens_equal_is_exact() {
        assert!(tokens_equal("abc", "abc"));
        assert!(!tokens_equal("abc", "abd"));
        assert!(!tokens_equal("abc", "abcd"));
        assert!(!tokens_equal("", "abc"));
    }

    #[test]
    fn fold_login_identifier_merges_mysql_ci_variants() {
        // A35-M1：重音/组合符/全角/大小写变体同桶。
        for variant in [
            "admin",
            "Admin",
            "admín",
            "àdmin",
            "admi\u{0301}n",
            "ａｄｍｉｎ",
            "  admin  ",
        ] {
            assert_eq!(fold_login_identifier(variant), "admin", "{variant}");
            assert_eq!(
                account_fail_key("admin", variant),
                account_fail_key("admin", "admin")
            );
        }
        assert_eq!(fold_login_identifier("straße"), "strasse");
        assert_eq!(fold_login_identifier("Æsop"), "aesop");
        assert_eq!(
            fold_login_identifier("user@Example.com"),
            "user@example.com"
        );
        assert_ne!(
            account_fail_key("user", "alice"),
            account_fail_key("user", "bob")
        );
    }

    #[test]
    fn fold_login_identifier_nfkd_variants() {
        // A37-M1：拉丁扩展附加（越南语）、İ 组合点、
        // 希腊词末 sigma、连字/圈号兼容变体同桶。
        for variant in ["adm\u{1ecb}n", "ADM\u{1eca}N", "adm\u{0130}n"] {
            assert_eq!(fold_login_identifier(variant), "admin", "{variant}");
        }
        assert_eq!(
            fold_login_identifier("\u{03bf}\u{03b4}\u{03cc}\u{03c2}"),
            fold_login_identifier("\u{03bf}\u{03b4}\u{03bf}\u{03c3}")
        );
        assert_eq!(fold_login_identifier("\u{fb00}oo"), "ffoo");
        assert_eq!(fold_login_identifier("user\u{2460}"), "user1");
        assert_eq!(fold_login_identifier("a\u{200b}dmin"), "admin");
        assert_eq!(fold_login_identifier("\u{0111}min"), "dmin");
    }

    #[test]
    fn fold_login_identifier_a42_variants_and_cap() {
        // A42-L1：ĸ/ŀ 中点/Cf 双向控制变体同桶；Mc 间距
        // 标记不再全剥（过度折叠收窄）。
        assert_eq!(fold_login_identifier("\u{0138}admin"), "kadmin");
        assert_eq!(fold_login_identifier("a\u{0140}min"), "almin");
        assert_eq!(fold_login_identifier("ad\u{2060}min"), "admin");
        assert_eq!(fold_login_identifier("ad\u{200e}min"), "admin");
        assert_eq!(fold_login_identifier("ad\u{202e}min"), "admin");
        // A42-H1：超长标识哈希桶键有界且不同标识分桶。
        let big1 = "\u{fdfa}".repeat(1000);
        let big2 = "\u{fdfa}".repeat(1001);
        let f1 = fold_login_identifier(&big1);
        assert!(f1.len() < 80, "folded key must be bounded: {}", f1.len());
        assert_ne!(f1, fold_login_identifier(&big2));
        // A42-M1：known-good 精确键区分变体。
        assert_ne!(
            known_good_exact_key("user", "admin@x"),
            known_good_exact_key("user", "adm\u{00ed}n@x")
        );
    }

    #[test]
    fn forwarded_trust_loopback_and_mapped_only() {
        // A42-M6：私网 peer 默认不采信转发头；IPv4-mapped
        // loopback 采信；XFF append 形态取可信链首个不可信。
        let h = headers(&[("x-forwarded-for", "9.9.9.9, 1.2.3.4")]);
        let private: std::net::SocketAddr = "192.168.1.10:1234".parse().unwrap();
        assert_eq!(
            client_ip(&h, Some(private)).as_deref(),
            Some("192.168.1.10")
        );
        let mapped: std::net::SocketAddr = "[::ffff:127.0.0.1]:1234".parse().unwrap();
        assert_eq!(
            client_ip(&h, Some(mapped)).as_deref(),
            Some("1.2.3.4"),
            "append 式 XFF 首项为客户端自带，取链上首个不可信跳"
        );
        let loopback: std::net::SocketAddr = "127.0.0.1:1234".parse().unwrap();
        let h2 = headers(&[("x-forwarded-for", "1.2.3.4")]);
        assert_eq!(client_ip(&h2, Some(loopback)).as_deref(), Some("1.2.3.4"));
    }

    #[test]
    fn client_ip_gateway_aligned_xff() {
        // A44-M3：多 XFF 头合并、非法跳截断、全可信取倒数第二。
        let loopback: std::net::SocketAddr = "127.0.0.1:1234".parse().unwrap();
        // append 式反代独立头追加真实 IP：首头客户端自带
        // 9.9.9.9，第二头反代追加 1.2.3.4，取 1.2.3.4。
        let mut h = HeaderMap::new();
        h.append("x-forwarded-for", "9.9.9.9".parse().unwrap());
        h.append("x-forwarded-for", "1.2.3.4".parse().unwrap());
        assert_eq!(client_ip(&h, Some(loopback)).as_deref(), Some("1.2.3.4"));
        // fake, garbage, 可信跳：非法截断后只剩可信链，
        // 取倒数第二（127.0.0.2）而非 fake。
        let h = headers(&[("x-forwarded-for", "9.9.9.9, garbage, 127.0.0.2")]);
        assert_eq!(client_ip(&h, Some(loopback)).as_deref(), Some("127.0.0.2"));
        // 全可信链：最左自报不采信，取倒数第二。
        let h = headers(&[("x-forwarded-for", "127.0.0.9, 127.0.0.2")]);
        assert_eq!(client_ip(&h, Some(loopback)).as_deref(), Some("127.0.0.2"));
        // 正常链：首个不可信跳。
        let h = headers(&[("x-forwarded-for", "9.9.9.9, 1.2.3.4, 127.0.0.2")]);
        assert_eq!(client_ip(&h, Some(loopback)).as_deref(), Some("1.2.3.4"));
        // A45-L4：ip:port / [v6]:port 跳与网关同口径。
        let h = headers(&[("x-forwarded-for", "9.9.9.9, 1.2.3.4:5678, 127.0.0.2")]);
        assert_eq!(client_ip(&h, Some(loopback)).as_deref(), Some("1.2.3.4"));
        let h = headers(&[("x-forwarded-for", "[2001:db8::1]:5678")]);
        assert_eq!(
            client_ip(&h, Some(loopback)).as_deref(),
            Some("2001:db8::1")
        );
        // XFF 在场全非法：回对端，不采信 X-Real-IP。
        let h = headers(&[("x-forwarded-for", "garbage"), ("x-real-ip", "1.2.3.4")]);
        assert_eq!(client_ip(&h, Some(loopback)).as_deref(), Some("127.0.0.1"));
        // 非 UTF-8 XFF 头算非法跳截断：其左侧伪造项不采信。
        let mut h = HeaderMap::new();
        h.append("x-forwarded-for", "9.9.9.9".parse().unwrap());
        h.append(
            "x-forwarded-for",
            axum::http::HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap(),
        );
        assert_eq!(client_ip(&h, Some(loopback)).as_deref(), Some("127.0.0.1"));
    }

    #[test]
    fn fold_login_identifier_indic_marks() {
        // A44-L14：天城文非间距标记变体同桶，Mc 间距标记保留。
        assert_eq!(
            fold_login_identifier("admin\u{0902}"),
            fold_login_identifier("admin")
        );
        assert_ne!(
            fold_login_identifier("admin\u{093e}"),
            fold_login_identifier("admin"),
            "Mc 间距标记不得剥（过度折叠）"
        );
        // 超长标识大小写变体同桶。
        let big_a = "A".repeat(300);
        let big_b = "a".repeat(300);
        assert_eq!(fold_login_identifier(&big_a), fold_login_identifier(&big_b));
    }

    #[test]
    fn admin_cookie_rejects_extra_segments() {
        // A42-L11：签名后多余段拒绝；新格式带 iat。
        let exp = chrono::Utc::now().timestamp() + 3600;
        let cookie = sign_admin_cookie("test-secret-test-secret-test-secret", 7, exp);
        let (id, iat) =
            verify_admin_cookie("test-secret-test-secret-test-secret", &cookie).unwrap();
        assert_eq!(id, 7);
        assert!(iat <= chrono::Utc::now().timestamp_millis());
        use base64::Engine;
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&cookie)
            .unwrap();
        let tampered = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(format!("{}|extra", String::from_utf8(raw).unwrap()));
        assert!(verify_admin_cookie("test-secret-test-secret-test-secret", &tampered).is_none());
        // A45-L8：iat=cutoff+1 的新 Cookie 验签 iat 恒
        // 大于 cutoff（吊销判定 issued_at <= cutoff 不误杀）。
        let cutoff = chrono::Utc::now().timestamp_millis();
        let fresh = sign_admin_cookie_at("test-secret-test-secret-test-secret", 7, exp, cutoff + 1);
        let (_, iat) = verify_admin_cookie("test-secret-test-secret-test-secret", &fresh).unwrap();
        assert!(iat > cutoff);
    }

    #[test]
    fn request_cookie_rejects_conflicting_duplicates() {
        // A37-L4：同名多值冲突回 None，同值重复放行。
        let h = headers(&[("cookie", "iptv_portal_sid=abc; iptv_portal_sid=evil")]);
        assert_eq!(request_cookie(&h, "iptv_portal_sid"), None);
        let h = headers(&[("cookie", "iptv_portal_sid=abc; iptv_portal_sid=abc")]);
        assert_eq!(
            request_cookie(&h, "iptv_portal_sid").as_deref(),
            Some("abc")
        );
    }

    #[test]
    fn forwarded_headers_only_trusted_from_internal_peer() {
        // A37-L5：公网对端自带 XFF/XFH 不采信，内网对端采信。
        let h = headers(&[
            ("x-forwarded-for", "1.2.3.4"),
            ("origin", "https://evil.example.com"),
            ("x-forwarded-host", "evil.example.com"),
            ("host", "iptv.example.com"),
        ]);
        let public: std::net::SocketAddr = "8.8.8.8:1234".parse().unwrap();
        let internal: std::net::SocketAddr = "127.0.0.1:1234".parse().unwrap();
        assert_eq!(client_ip(&h, Some(public)).as_deref(), Some("8.8.8.8"));
        assert_eq!(client_ip(&h, Some(internal)).as_deref(), Some("1.2.3.4"));
        assert!(
            !csrf_check(&h, &Method::POST, Some(public)),
            "公网对端伪造 XFH 不得骗过 Origin 比对"
        );
        assert!(csrf_check(&h, &Method::POST, Some(internal)));
    }
}
