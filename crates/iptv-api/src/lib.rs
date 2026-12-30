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

/// 客户端 IP：X-Forwarded-For 首项 → X-Real-IP → 直连对端 IP。
/// 单端口部署下请求必经网关，网关把 XFF 写成直连对端 IP（客户端自带
/// 的 XFF 不可信，网关默认覆盖，见 iptv-gateway）；直连 API 时没有 XFF，
/// 回落到 ConnectInfo 的对端地址，避免全站共用 "unknown" 桶。
/// A37-L5：转发头（XFF/X-Real-IP/X-Forwarded-Host/Proto）
/// 只在直连对端是本机/内网（网关、SSR、反代同机或内网
/// 部署）时采信——API 被直连公网暴露时，公网对端自带
/// 转发头可任意伪造限流 IP/CSRF Host，此前无条件信任。
/// peer 为 None（内部调用无对端信息）保持旧口径采信；
/// 公网反代直连 API 的部署须把反代放内网或经网关，
/// 否则按反代 IP 统一限流（fail-closed）。
pub fn peer_trusts_forwarded(peer: Option<std::net::SocketAddr>) -> bool {
    let Some(peer) = peer else { return true };
    match peer.ip() {
        std::net::IpAddr::V4(ip) => {
            ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                // CGNAT 共享地址段（容器/云内网常见）。
                || (ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1]))
        }
        std::net::IpAddr::V6(ip) => {
            ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local()
        }
    }
}

pub fn client_ip(headers: &HeaderMap, peer: Option<std::net::SocketAddr>) -> Option<String> {
    // v0.1.26（中9 的 API 侧）：转发头里的 IP 必须能 parse 成
    // 真实 IP 才采信——任意字符串此前直进限流 key、指纹与审计
    // ip_address。格式非法逐级回落（XFF 首项 → X-Real-IP →
    // 直连对端）。A37-L5：公网对端不采信转发头。
    if !peer_trusts_forwarded(peer) {
        return peer.map(|p| p.ip().to_string());
    }
    let valid = |s: &str| {
        s.trim()
            .parse::<std::net::IpAddr>()
            .ok()
            .map(|ip| ip.to_string())
    };
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .and_then(valid)
        .or_else(|| {
            headers
                .get("x-real-ip")
                .and_then(|v| v.to_str().ok())
                .and_then(valid)
        })
        .or_else(|| peer.map(|p| p.ip().to_string()))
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
    let ip_key = format!("ip:{ip}");
    if ip_limiter.is_limited(&ip_key) || state.login_limiter.is_limited(key) {
        return false;
    }
    ip_limiter.check(&ip_key) && state.login_limiter.check(key)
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
    // A37-M1：完整 NFKD 分解 + 去组合标记 + 小写，覆盖
    // 拉丁扩展附加（越南语 admịn）、İ 展开组合点、
    // 全角/连字/圈号等兼容变体；NFKD 不分解的字母
    // （ß/æ/œ/þ/ð/ø/ł/đ/ı/ſ/ς 等 MySQL unicode_ci
    // 等值或近形变体）走显式映射。过度折叠只让近似
    // 标识共享延迟桶，不影响鉴权判定本身。
    use unicode_normalization::UnicodeNormalization;
    let mut out = String::with_capacity(identifier.len());
    for ch in identifier.trim().nfkd() {
        for lower in ch.to_lowercase() {
            if unicode_normalization::char::is_combining_mark(lower)
                // 零宽/软连字符/变体选择符：unicode_ci 忽略
                // 或近形，剥掉防变体各占一桶。
                || matches!(lower, '\u{00ad}' | '\u{200b}'..='\u{200d}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}')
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
                'ƙ' => out.push('k'),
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
    format!(
        "{kind}-acct-fail:ident:{}",
        fold_login_identifier(identifier)
    )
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

fn login_ip_known_good(state: &AppState, key: &str, ip: &str) -> bool {
    state
        .login_known_good_ips
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&known_good_key(key, ip))
        .is_some_and(|(exp, _)| *exp > std::time::Instant::now())
}

/// 登录成功后登记 (标识, IP) 为已知好 IP（7 天）：之后
/// 该 IP 登录不排串行队列、不吃渐进延迟，分布式刷队列
/// 锁不死常用 IP 的合法登录（A32-M1）。IP 限流桶
/// （5/分钟复合 + 30/分钟聚合）仍在 handler 前置生效。
pub fn mark_login_known_good(state: &AppState, key: &str, ip: &str) {
    let mut cache = state
        .login_known_good_ips
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let entry_key = known_good_key(key, ip);
    // A35-L3：已登记条目满表时也刷新过期（旧版满表直接
    // 返回，常用 IP 条目到期后永不续登、优先通道失效）。
    if cache.len() >= 10_000 && !cache.contains_key(&entry_key) {
        let now = std::time::Instant::now();
        cache.retain(|_, (exp, _)| *exp > now);
        if cache.len() >= 10_000 {
            // 满表不清空已有条目（连带锁死全部常用 IP），
            // 本次不登记，下次成功再试。
            return;
        }
    }
    cache.insert(
        entry_key,
        (
            std::time::Instant::now() + std::time::Duration::from_secs(7 * 86400),
            sha256_hex(key.as_bytes()),
        ),
    );
}

/// A35-L1：改密/补设/管理员重置后失效该账号全部已知好
/// IP——旧密码时代登记的 IP（可能是窃密者常用 IP）不再
/// 绕串行队列+渐进延迟。key 为 account_fail_key 结果。
pub fn forget_login_known_good(state: &AppState, key: &str) {
    let key_hash = sha256_hex(key.as_bytes());
    state
        .login_known_good_ips
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|_, (_, owner)| *owner != key_hash);
}

/// A-M2（v0.1.31 审计）：验密前置——先取同标识串行许可，
/// 再按失败桶计数渐进延迟，然后才验密。许可持有到调用
/// 方完成验密（含 TOTP）为止；排队超 15 秒返回 None
/// （调用方回 429，未知/已知标识同口径）。
/// A32-M1：并发许可 1→2 且已知好 IP 走优先通道——旧版
/// 约 6 IP、0.5 req/s 即可刷满单许可队列让合法登录
/// 长期 429，与「正确密码永远能登录」冲突；现在常用 IP
/// 不排队，新 IP 需约两倍攻击速率才 saturate 队列。
pub async fn begin_account_attempt(state: &AppState, key: &str, ip: &str) -> Option<AttemptPermit> {
    if login_ip_known_good(state, key, ip) {
        return Some(AttemptPermit(None));
    }
    let sem = AppState::keyed_semaphore_with_permits(&state.account_verify_semaphores, key, 2);
    let permit = tokio::time::timeout(std::time::Duration::from_secs(15), sem.acquire_owned())
        .await
        .ok()?
        .ok()?;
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
    let ip_key = format!("login-fail-audit-ip:{ip}");
    if state.login_fail_audit_ip_limiter.is_limited(&ip_key)
        || state
            .login_fail_audit_limiter
            .is_limited("login-fail-audit")
    {
        return;
    }
    if !state.login_fail_audit_ip_limiter.check(&ip_key)
        || !state.login_fail_audit_limiter.check("login-fail-audit")
    {
        return;
    }
    let ident: String = identifier
        .chars()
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

/// 从 `Cookie` 头里取指定 Cookie 的值（F37-M1：与门户/后台
/// 同口径——同名多值且不一致时返回 `None` fail-closed，子域
/// cookie tossing 投毒的长 Path 同名值排在真值前也取不到；
/// 同值重复照常放行）。
fn cookie_value(header: &str, name: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for part in header.split(';') {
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
    found
}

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
fn origin_mismatch_rejected(
    headers: &HeaderMap,
    cookies: &str,
    peer: Option<std::net::SocketAddr>,
) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    if origin.trim().eq_ignore_ascii_case("null") {
        // 不透明源：带会话才拒（无会话登录/注册的 no-referrer
        // 表单 POST 发 Origin: null，无会话可劫持）。
        return ["iptv_portal_sid", "iptv_admin_sid"]
            .iter()
            .any(|name| cookie_value(cookies, name).is_some_and(|v| !v.is_empty()));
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

/// authority 归一：小写、去尾斜杠、剥 scheme 默认端口。
fn normalize_authority(authority: &str, scheme: Option<&str>) -> String {
    let a = authority.trim().trim_end_matches('/').to_ascii_lowercase();
    let default_port = match scheme.map(|v| v.to_ascii_lowercase()).as_deref() {
        Some("https") => Some(":443"),
        Some("http") => Some(":80"),
        _ => None,
    };
    match default_port {
        Some(p) => a.strip_suffix(p).unwrap_or(&a).to_string(),
        None => a,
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
    let cookies = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    // 1. 双提交：有头就必须与 Cookie 一致（头在、Cookie 缺失
    // 也算不一致）。F37-M1：先拒 cross-site/same-site 与
    // Origin 明确不符——投毒已知 iptv_csrf 后攻击者自带
    // 同值 X-CSRF-Token 头即可骗过纯双提交比对。
    if let Some(token) = headers.get(CSRF_HEADER).and_then(|v| v.to_str().ok()) {
        if sec_fetch_cross_or_same_site(headers) || origin_mismatch_rejected(headers, cookies, peer)
        {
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
    !origin_mismatch_rejected(headers, cookies, peer)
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
        let hash_bytes: [u8; 32] = hex::decode(&hash)
            .unwrap_or_default()
            .try_into()
            .unwrap_or([0u8; 32]);
        let session = state
            .store
            .find_portal_session_by_hash(&hash_bytes)
            .await
            .map_err(ApiError::from)?
            .ok_or_else(|| ApiError::new(ErrorCode::SessionExpired, "session not found"))?;
        if session.revoked_at.is_some() || session.expires_at < chrono::Utc::now() {
            return Err(ApiError::new(ErrorCode::SessionExpired, "session expired"));
        }
        if session.user_id <= 0 {
            return Err(ApiError::new(
                ErrorCode::SessionExpired,
                "session not bound to user",
            ));
        }
        let user = state
            .store
            .get_user(session.user_id)
            .await
            .map_err(ApiError::from)?
            .ok_or_else(|| ApiError::new(ErrorCode::SessionExpired, "user not found"))?;
        // v0.1.18 M2：停用/过期用户的门户会话无效——管理员封号后已登
        // 录会话不再续期、不得再调任何 PortalAuth 接口（播放端另有
        // `ensure_user_can_play` 挡着；此处补门户侧）。
        // M-B（v0.1.19）：expires_at 已过同样拒绝——此前 status=
        // Active 但已到期的用户门户全功能可用、滑动续期。
        if user.status != iptv_dto::UserStatus::Active
            || user.expires_at.is_some_and(|exp| exp <= chrono::Utc::now())
        {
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
        // N10：设置值须能换算成 Duration——库里若是旧的超大值（限幅前写入），
        // 返回 500 而不是 panic（chrono `Duration::days` 毫秒溢出即 panic）。
        let cap = session.created_at
            + chrono::Duration::try_days(cap_days.max(1)).ok_or_else(|| {
                ApiError::new(ErrorCode::Internal, "remember_device_ttl_days out of range")
            })?;
        let new_exp = (now
            + chrono::Duration::try_days(slide_days.max(1)).ok_or_else(|| {
                ApiError::new(ErrorCode::Internal, "portal_session_ttl_days out of range")
            })?)
        .min(cap)
        // A35-L10：滑动续期只延长不缩短——记住设备会话
        // 初始 90 天，旧版首次鉴权就被压到 now+7 天。
        .max(session.expires_at.min(cap));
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
        let admin_id = verify_admin_cookie(&state.config.admin_secret, &cookie)
            .ok_or_else(|| ApiError::new(ErrorCode::Unauthorized, "invalid admin session"))?;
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

/// 签发管理员会话 Cookie 值。
pub fn sign_admin_cookie(secret: &str, admin_id: i64, exp_epoch: i64) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let msg = format!("{admin_id}|{exp_epoch}");
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(msg.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        format!("{msg}|{sig}").as_bytes(),
    )
}

/// 验签管理员会话 Cookie，返回 admin_id（角色以 DB 为准，调用方再查）。
pub fn verify_admin_cookie(secret: &str, cookie: &str) -> Option<i64> {
    use base64::Engine;
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(cookie)
        .ok()?;
    let text = String::from_utf8(raw).ok()?;
    let mut parts = text.split('|');
    let admin_id: i64 = parts.next()?.parse().ok()?;
    let exp: i64 = parts.next()?.parse().ok()?;
    let sig = parts.next()?;
    if chrono::Utc::now().timestamp() > exp {
        return None;
    }
    let msg = format!("{admin_id}|{exp}");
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
    Some(admin_id)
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
