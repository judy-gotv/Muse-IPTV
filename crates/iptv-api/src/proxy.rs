//! 播放代理（v0.1.14）。
//!
//! `GET /p/{channel_id}.m3u8?u&v&exp&sig`：验用户绑定签名 → 按
//! user + channel + 客户端指纹创建/续接播放实例 → 拉上游清单 →
//! 分片地址改写为绑定实例的 `/p/seg` 签名地址。
//! `GET /p/seg?instance&u&ch&v&exp&t&sig`：验签 + 解密不透明
//! token（H-1，上游地址加密下发、客户端解不出）+ SSRF 校验 →
//! 上游 2xx 后按实例原子扣积分（只扣一次）→ 流式转发。
//! 上游真实地址不下发给客户端；订阅 Token 不出现在播放地址中。
// 作者: Passwd Word

use crate::{ApiError, AppState};
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use bytes::Bytes;
use chrono::Utc;
use futures_util::{Stream, StreamExt};
use iptv_core::{
    allow_timeout_fallback, decrypt_segment_token, is_sensitive_header, pin_targets,
    redirect_allowed, same_origin, sign_segment_url, verify_segment_url, verify_user_play_url,
};
use iptv_dto::ErrorCode;
use iptv_store::{ChargeOutcome, NewAuditLog, PlaybackLease, UserAccount};
use serde::Deserialize;
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct PlayQuery {
    pub u: i64,
    pub v: i64,
    /// v0.1.20（H-3）：play_credential_version 进 URL，验签纯计算
    /// 先于查账号；旧地址无此参数走兼容路径（预认证限流 + 统一错误）。
    #[serde(default)]
    pub cv: Option<i64>,
    pub exp: i64,
    pub sig: String,
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct SegQuery {
    pub instance: String,
    pub u: i64,
    pub ch: i64,
    pub v: i64,
    pub exp: i64,
    /// H-1：上游地址的加密不透明 token（不再明文 `url=`）。
    pub t: String,
    pub sig: String,
}

async fn load_playable_account(
    state: &Arc<AppState>,
    user_id: i64,
    version: i64,
) -> Result<UserAccount, ApiError> {
    let account = state
        .store
        .get_user_account(user_id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(ErrorCode::SessionExpired, "invalid play url"))?;
    if account.user.subscription_token_version != version {
        return Err(ApiError::new(
            ErrorCode::SessionExpired,
            "play url superseded by subscription token change",
        ));
    }
    iptv_core::ensure_user_can_play(&account.user, Utc::now()).map_err(ApiError::from_core)?;
    Ok(account)
}

async fn ensure_public_channel(
    state: &Arc<AppState>,
    channel_id: i64,
) -> Result<iptv_dto::Channel, ApiError> {
    state
        .store
        .get_public_channel(channel_id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "channel not found"))
}

/// 中30（v0.1.26）：频道全部端点，主端点优先、其余按 priority
/// （list_endpoints 已按 priority 排序），清单拉取失败逐个切备。
async fn channel_endpoints(
    state: &Arc<AppState>,
    channel_id: i64,
) -> Result<Vec<String>, ApiError> {
    let mut endpoints = state
        .store
        .list_endpoints(channel_id)
        .await
        .map_err(ApiError::from)?;
    endpoints.sort_by_key(|e| !e.is_primary);
    // 中4（v0.1.27）：端点尝试数钳制——旧版无上限，每端点
    // 失败整份下载 20MB，60 秒内可烧数 GB 入站带宽。
    endpoints.truncate(MAX_ENDPOINT_ATTEMPTS);
    if endpoints.is_empty() {
        return Err(ApiError::new(
            iptv_dto::ErrorCode::SourceUnavailable,
            "no playable endpoint",
        ));
    }
    Ok(endpoints.into_iter().map(|e| e.url).collect())
}

/// 中4（v0.1.27）：清单切备最多尝试端点数（主+3 备）。
const MAX_ENDPOINT_ATTEMPTS: usize = 4;

/// 中32（v0.1.26）：/p/* 的 HEAD 显式 405——不建租约、不扣费。
pub async fn head_not_allowed() -> Response {
    Response::builder()
        .status(StatusCode::METHOD_NOT_ALLOWED)
        .header(header::ALLOW, "GET")
        .header(header::CACHE_CONTROL, "no-store")
        .body(axum::body::Body::empty())
        .unwrap()
}

/// H-4（v0.1.26）：播放代理并发许可（全局+每用户，try_acquire
/// 不排队，满了 429）。许可须持有到响应流结束（分片流 guard
/// 内持有），慢滴流占许可有界、堆积不耗尽 FD。
fn acquire_proxy_permits(
    state: &Arc<AppState>,
    user_id: i64,
) -> Result<
    (
        tokio::sync::OwnedSemaphorePermit,
        tokio::sync::OwnedSemaphorePermit,
    ),
    ApiError,
> {
    let global = state
        .proxy_global_semaphore
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::new(ErrorCode::RateLimited, "too many concurrent streams"))?;
    let user = state
        .proxy_user_semaphore(user_id)
        .try_acquire_owned()
        .map_err(|_| ApiError::new(ErrorCode::RateLimited, "too many concurrent streams"))?;
    Ok((global, user))
}

// ---------------------------------------------------------------------------
// 中30（v0.1.26）：源 http_headers 带入播放代理。
// ---------------------------------------------------------------------------

/// 校验源 http_headers（JSON 对象）：数量/长度上限、header 名
/// token 字符、值无 CRLF、禁 hop-by-hop 与 Host。入库校验
/// （admin create/update source）与播放使用共用同一份规则；
/// 播放侧对存量坏数据只丢弃非法项、不整单失败。
pub fn validate_http_headers(value: &serde_json::Value) -> Result<Vec<(String, String)>, String> {
    let Some(obj) = value.as_object() else {
        return Err("http_headers must be a JSON object".to_string());
    };
    if obj.len() > 32 {
        return Err("http_headers must contain at most 32 entries".to_string());
    }
    let mut out = Vec::with_capacity(obj.len());
    let mut seen_names = std::collections::HashSet::new();
    for (name, v) in obj {
        // 低2：大小写变体重复头（Cookie + cookie）拒绝，
        // 避免双发语义含糊。
        if !seen_names.insert(name.to_ascii_lowercase()) {
            return Err(format!("duplicate http header: {name}"));
        }
        let Some(val) = v.as_str() else {
            return Err(format!("http_headers.{name} must be a string"));
        };
        validate_one_header(name, val)?;
        out.push((name.clone(), val.to_string()));
    }
    Ok(out)
}

fn validate_one_header(name: &str, val: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 128
        || !name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
    {
        return Err(format!("invalid http header name: {name}"));
    }
    // 低5（v0.1.27）：值限可见 ASCII + HTAB——非 ASCII/控制
    // 字符此前通过校验后在 reqwest builder 层报错整单失败。
    if val.len() > 4096
        || val
            .bytes()
            .any(|b| !(b == b'\t' || (0x20..=0x7e).contains(&b)))
    {
        return Err(format!("invalid http header value for {name}"));
    }
    let lower = name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "host"
            | "connection"
            | "content-length"
            | "transfer-encoding"
            | "te"
            | "trailer"
            | "upgrade"
            | "keep-alive"
            | "proxy-connection"
            | "proxy-authorization"
            | "proxy-authenticate"
            // 低2（v0.1.27）：accept-encoding/range 由代理
            // 自身管理——源头带 gzip 触发上游压缩体直通断播，
            // 带 Range 与客户端 Range 双发。
            | "accept-encoding"
            | "range"
    ) {
        return Err(format!("http header not allowed: {name}"));
    }
    Ok(())
}

/// 跨源时仍可保留的安全头名单；其余自定义头（X-Custom-Token
/// 等）跨源一律剥离，防上游凭证泄给第三方 CDN/重定向目标。
fn is_cross_origin_safe_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "user-agent" | "referer" | "accept" | "accept-language"
    )
}

/// 按目标与源站是否同源过滤 headers：同源全带，跨源只留安全
/// 名单（敏感头 is_sensitive_header 自然不在名单内）。
fn headers_for_target(
    headers: &[(String, String)],
    source_origin: &reqwest::Url,
    target: &reqwest::Url,
) -> Vec<(String, String)> {
    if same_origin(source_origin, target) {
        headers.to_vec()
    } else {
        headers
            .iter()
            .filter(|(n, _)| is_cross_origin_safe_header(n))
            .cloned()
            .collect()
    }
}

/// 取频道所属源的 http_headers（校验后）；无源/无头/坏数据回空。
async fn source_headers(
    state: &Arc<AppState>,
    channel: &iptv_dto::Channel,
) -> Vec<(String, String)> {
    let Some(source_id) = channel.source_id else {
        return Vec::new();
    };
    match state.store.get_source(source_id).await {
        Ok(Some(source)) => validate_http_headers(&source.http_headers).unwrap_or_else(|e| {
            tracing::warn!("source {source_id} http_headers invalid, ignored: {e}");
            Vec::new()
        }),
        Ok(None) => Vec::new(),
        Err(e) => {
            tracing::warn!("load source {source_id} for headers failed: {e:#}");
            Vec::new()
        }
    }
}

/// 分片签名有效期钳制（v0.1.17 顶层清单、v0.1.18 嵌套清单共用，
/// 纯函数）：取 `min（播放地址 exp，now+300）`——旧 `max` 会把
/// 过期地址的有效期反向延长到 now+300 之外；`proxy_segment` 的
/// 嵌套变体清单二次改写此前直接用原始 `q.exp`，可超过 now+300
///（租约 120 秒无活动检查大幅收窄了实际风险，但仍须一致）。
fn clamp_segment_exp(exp: i64, now_ts: i64) -> i64 {
    exp.min(now_ts + 300)
}

/// GET /p/{channel_id}.m3u8（路由为 `/p/{*rest}`，此处拆 id 与后缀）。
#[utoipa::path(get, path = "/p/{channel_id}.m3u8", tag = "playback", params(PlayQuery), responses((status = 200, description = "用户绑定签名播放清单代理")))]
pub async fn proxy_manifest(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    Path(rest): Path<String>,
    headers: HeaderMap,
    Query(q): Query<PlayQuery>,
) -> Result<Response, ApiError> {
    let channel_id: i64 = rest
        .strip_suffix(".m3u8")
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| ApiError::new(iptv_dto::ErrorCode::NotFound, "bad manifest path"))?;
    let now = Utc::now();
    // H-3（v0.1.20）：验签前不查账号。带 `cv` 的新地址先纯计算
    // 验签（伪造签名不打 DB、错误统一防枚举，失败记预认证失败桶；
    // 验签通过的合法流量不受失败桶影响），再查账号并比对库中
    // 当前凭据版本。无 `cv` 的旧地址（7 天内自然过期）走兼容
    // 路径：先过 IP 预认证失败桶才查库，且查库/验签的全部失败
    // 统一为同一错误，不区分用户不存在/版本不符/停用过期。
    let ip_for_preauth =
        crate::client_ip(&headers, Some(peer)).unwrap_or_else(|| "unknown".to_string());
    let fail_key = format!("manifest-fail:{ip_for_preauth}");
    let invalid_play_url = |state: &Arc<AppState>| {
        state.preauth_fail_limiter.record_failure(&fail_key);
        if state.preauth_fail_limiter.is_limited(&fail_key) {
            ApiError::new(ErrorCode::RateLimited, "too many requests")
        } else {
            ApiError::new(ErrorCode::SessionExpired, "invalid or expired play url")
        }
    };
    let account = match q.cv {
        Some(cv) => {
            if !verify_user_play_url(
                state.config.play_secret.as_bytes(),
                q.u,
                channel_id,
                q.v,
                cv,
                q.exp,
                &q.sig,
                now.timestamp(),
            ) {
                return Err(invalid_play_url(&state));
            }
            let account = load_playable_account(&state, q.u, q.v).await?;
            if account.user.play_credential_version != cv {
                // 凭据版本已递增（改密/封号/logout-all）：旧地址失效，
                // 与验签失败同错误。
                return Err(invalid_play_url(&state));
            }
            account
        }
        None => {
            if state.preauth_fail_limiter.is_limited(&fail_key) {
                return Err(ApiError::new(ErrorCode::RateLimited, "too many requests"));
            }
            let account = match load_playable_account(&state, q.u, q.v).await {
                Ok(account) => account,
                Err(e) if e.code == ErrorCode::Internal => return Err(e),
                Err(_) => return Err(invalid_play_url(&state)),
            };
            if !verify_user_play_url(
                state.config.play_secret.as_bytes(),
                q.u,
                channel_id,
                q.v,
                account.user.play_credential_version,
                q.exp,
                &q.sig,
                now.timestamp(),
            ) {
                return Err(invalid_play_url(&state));
            }
            account
        }
    };
    // C42-M4/C44-L6：验签通过后预热自有地址表（旧版验签
    // 前每请求取锁，未授权洪泛只剩锁竞争；现未授权请求
    // 不触自有地址表）。后台刷新与查库并行。
    iptv_core::ssrf::warm_self_addresses();
    let channel = ensure_public_channel(&state, channel_id).await?;
    // v0.1.17：清单限流（用户+IP，600/分钟）——签名/鉴权之后、建租约
    // （扣费前）之前；超限返回 42903。
    let ip_for_limit =
        crate::client_ip(&headers, Some(peer)).unwrap_or_else(|| "unknown".to_string());
    crate::check_playback_limit(
        &state.manifest_limiter,
        &format!("manifest:{}:{ip_for_limit}", q.u),
    )?;
    // H-4（v0.1.26）：并发许可（全局+每用户），持有到清单响应建成。
    let _permits = acquire_proxy_permits(&state, q.u)?;
    // 中6 同款余额预检前置：余额不足且无同频道已扣费活跃实例时
    // 建租约前拒；已扣费续播语义保留。
    let cost = state
        .store
        .get_setting_i64("points_cost_per_playback")
        .await
        .max(0);
    if account.user.points_balance < cost {
        // A37-L7：续播判定以租约活动时间为准，不看
        // 会话心跳（与 playback start 同口径）。
        let resumable = state
            .store
            .has_resumable_charged_lease(q.u, channel_id, now)
            .await
            .map_err(ApiError::from)?;
        if !resumable {
            return Err(ApiError::new(
                ErrorCode::InsufficientPoints,
                "insufficient points",
            ));
        }
    }
    let fingerprint = crate::client_fingerprint(&headers, Some(peer));
    let ip = crate::client_ip(&headers, Some(peer));
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok());
    let device_id = fingerprint[..16].to_string();
    // M-A（v0.1.19）：建租约时事务内复核验签所用凭据版本，堵
    // 验签→建租约之间 bump+结束租约落入、旧地址新建租约续命。
    let lease = state
        .store
        .acquire_playback_lease_checked(
            q.u,
            channel_id,
            &fingerprint,
            q.v,
            Some(account.user.play_credential_version),
            None,
            &device_id,
            ip.as_deref(),
            ua,
            now,
        )
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(ErrorCode::SessionExpired, "invalid or expired play url"))?;
    // 清单只查余额；已扣费的同一实例续播不因余额变 0 被断。
    if lease.charged_at.is_none() && account.user.points_balance < cost {
        return Err(ApiError::new(
            ErrorCode::InsufficientPoints,
            "insufficient points",
        ));
    }
    // 中30（v0.1.26）：带源 headers 拉清单，主端点失败切备端点；
    // H-4：全部尝试共享 60 秒总预算（慢滴流不再无限占连接）。
    let endpoints = channel_endpoints(&state, channel_id).await?;
    let src_headers = source_headers(&state, &channel).await;
    // 中3（v0.1.27）：源 headers 可信 origin 锚定主端点——
    // 切备到跨 origin 端点同样剥离非安全头（旧版每端点以
    // 自身为 origin，playlist 埋的备端点可收走源凭证）。
    // 备源带头校验的兼容性无回归：其分片旧版同样被剥头、
    // 本就播不了，现在清单与分片口径一致。
    // A32-M3：锚点只认主端点（首个）——主端点 URL 畸形
    // 时锚占位 origin 全剥源头再试备端点，绝不把源凭证
    // 漂移发给备端点（旧版取首个可解析端点为锚）。
    let anchor_origin = endpoints
        .first()
        .and_then(|e| reqwest::Url::parse(e).ok())
        .unwrap_or_else(|| reqwest::Url::parse("https://invalid.invalid/").unwrap());
    let segment_exp = clamp_segment_exp(q.exp, now.timestamp());
    let deadline = tokio::time::Instant::now() + MANIFEST_TOTAL_BUDGET;
    let mut last_err: Option<ApiError> = None;
    let mut rewritten: Option<String> = None;
    for upstream in &endpoints {
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        match fetch_manifest_rewritten(
            upstream,
            &anchor_origin,
            &src_headers,
            &state,
            &lease,
            segment_exp,
            deadline,
        )
        .await
        {
            Ok(text) => {
                rewritten = Some(text);
                break;
            }
            Err(e) => {
                tracing::warn!(
                    "manifest endpoint failed channel={channel_id}: {}",
                    e.message
                );
                // C37-M7：本地清单槽/改写许可 busy 不是上游
                // 故障——切备只会逐端点重复等满 busy 超时并
                // 重拉上游自放大；立即快速失败（429）让播放
                // 器稍后重试，不再烧约 20 秒+4 次上游请求。
                let busy = e.code == ErrorCode::RateLimited;
                last_err = Some(e);
                if busy {
                    break;
                }
            }
        }
    }
    let rewritten = match rewritten {
        Some(text) => text,
        None => {
            return Err(last_err.unwrap_or_else(|| {
                ApiError::new(
                    ErrorCode::SourceUnavailable,
                    "upstream manifest unavailable",
                )
            }))
        }
    };
    // A35-L8：下发前复核订阅版本——拉清单期间改 Token
    // 时，清单内分片已按旧版本签名、下发后逐个 401；
    // 在此整单 401，播放器立即走订阅刷新而非对着死
    // 分片重试。（30 秒节流签旧版本的主因在 store
    // 租约续接，见 playback.rs。）
    load_playable_account(&state, q.u, q.v).await?;
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/vnd.apple.mpegurl")
        .header(header::CACHE_CONTROL, "no-store")
        .header("referrer-policy", "no-referrer")
        .header("x-content-type-options", "nosniff")
        .header(header::CONTENT_SECURITY_POLICY, "sandbox")
        .body(axum::body::Body::from(rewritten))
        .unwrap())
}

/// 上游清单单响应上限（M4）。C35-M3：20MB→8MB——清单本身
/// 很小（行数上限 5 万），旧上限使单许可内存峰值约 90MB、
/// 4 并发 360MB+ 可 OOM 小内存 VPS；8MB 仍远超合法清单。
const MANIFEST_MAX_BYTES: usize = 8 * 1024 * 1024;
/// H-2（v0.1.26）：改写行数上限——2 字节极短行可把清单
/// 膨胀成千万行/GB 级签名输出，行数与输出字节双钳制。
const MANIFEST_MAX_LINES: usize = 50_000;
/// H-2/C35-M3：改写后总字节上限 32MB→16MB（超限 502，
/// 不下发半截清单）。
const MANIFEST_REWRITTEN_MAX_BYTES: usize = 16 * 1024 * 1024;
/// H-4（v0.1.26）：清单拉取总预算（含切备与读 body）。
const MANIFEST_TOTAL_BUDGET: Duration = Duration::from_secs(60);
/// H-4：等上游响应头时限（每跳）。
const UPSTREAM_HEADER_TIMEOUT: Duration = Duration::from_secs(15);
/// H-4：分片单请求最大时长（慢滴流到点断流；正常分片远短于此，
/// VOD 大分片靠 Range 分段拉取）。
const SEGMENT_MAX_DURATION: Duration = Duration::from_secs(15 * 60);

/// 单端点清单拉取+校验+改写（中30 切备的单次尝试）。
async fn fetch_manifest_rewritten(
    upstream: &str,
    anchor_origin: &reqwest::Url,
    src_headers: &[(String, String)],
    state: &Arc<AppState>,
    lease: &PlaybackLease,
    segment_exp: i64,
    deadline: tokio::time::Instant,
) -> Result<String, ApiError> {
    // C42-M3/C44-M2：槽拆 fetch/读体两段——旧版单一清单
    // 槽（8）前置到回源之前并持有到改写结束，8 路慢源
    // （逐跳 DNS+每跳 15 秒头超时）即占满槽饿死全站清单。
    // 现 fetch 段另设更宽许可（24，短等 2 秒快速失败不
    // 回源，防过载烧上游），读体槽（8）拿到响应头后才取。
    let fetch_permit = acquire_manifest_fetch_permit(deadline).await?;
    let (resp, final_url) = fetch_checked(upstream, anchor_origin, src_headers, deadline).await?;
    if !resp.status().is_success() {
        return Err(ApiError::new(
            ErrorCode::SourceUnavailable,
            "upstream manifest unavailable",
        ));
    }
    // A45-M2/C45-M4：fetch 许可持有到读体槽取得为止
    // （两段重叠）——旧版拿到响应头即释放，读体槽满时
    // 至多 16 路已回源请求持连接等槽 5 秒 429、播放器
    // 重试再烧一轮 fetch，上游放大至约 3 倍。重叠后等
    // 槽者占 fetch 许可，新请求在回源前排队/快速失败，
    // 不再烧上游。槽取得后释放 fetch（读体/改写只占
    // 读体槽+改写许可）；槽持有者不需 fetch 许可，无死锁。
    let _slot = acquire_manifest_slot(deadline).await?;
    drop(fetch_permit);
    let encoding = manifest_encoding(&resp);
    let bytes = read_capped(resp, MANIFEST_MAX_BYTES, deadline).await?;
    let permit = acquire_rewrite_permit(deadline).await?;
    let base = reqwest::Url::parse(&final_url)
        .map_err(|_| ApiError::new(iptv_dto::ErrorCode::SourceUnavailable, "bad upstream url"))?;
    // C-M6：解压+改写移 blocking（信号量钳并发），剩余
    // deadline 内完成；H-2 顶层清单必须验 #EXTM3U。
    let (_, rewritten) = decompress_rewrite_blocking(
        bytes,
        encoding,
        base,
        state,
        lease,
        segment_exp,
        deadline,
        permit,
    )
    .await?;
    rewritten
        .ok_or_else(|| ApiError::new(ErrorCode::SourceUnavailable, "upstream manifest invalid"))
}

/// C-M6/C35-M3：清单解压+改写 blocking 并发上限 4→2——
/// 超时弃任务的僵尸仍占许可；改写许可现只持有解压+改写
/// 期（不含读体，C35-M2），2 并发足够且峰值内存减半。
fn manifest_rewrite_semaphore() -> &'static Arc<tokio::sync::Semaphore> {
    static SEM: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    SEM.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(2)))
}

/// C35-M2：清单读体队列槽（8）——钳住同时读体/排队改写
/// 的响应体总数，慢清单只占槽不占改写许可。
fn manifest_slot_semaphore() -> &'static Arc<tokio::sync::Semaphore> {
    static SEM: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    SEM.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(8)))
}

async fn acquire_manifest_slot(
    deadline: tokio::time::Instant,
) -> Result<tokio::sync::OwnedSemaphorePermit, ApiError> {
    acquire_semaphore_bounded(manifest_slot_semaphore(), deadline).await
}

/// C44-M2：清单 fetch 段许可（24）——钳同时回源的清单
/// 请求数，慢回源只占 fetch 许可不占读体槽；短等 2 秒
/// 仍满回 429 不回源（C42-M3 防过载烧上游语义保留）。
fn manifest_fetch_semaphore() -> &'static Arc<tokio::sync::Semaphore> {
    static SEM: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    SEM.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(24)))
}

async fn acquire_manifest_fetch_permit(
    deadline: tokio::time::Instant,
) -> Result<tokio::sync::OwnedSemaphorePermit, ApiError> {
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        return Err(ApiError::new(
            ErrorCode::SourceUnavailable,
            "upstream fetch timed out",
        ));
    }
    // C45-L5：deadline 剩余不足等待上限时，超时是上游
    // 总预算耗尽而非本地 busy——回 502，切备循环不再
    // 把真超时当 busy 放弃试备端点。
    let wait = remaining.min(Duration::from_secs(2));
    tokio::time::timeout(wait, manifest_fetch_semaphore().clone().acquire_owned())
        .await
        .map_err(|_| {
            if remaining <= Duration::from_secs(2) {
                ApiError::new(ErrorCode::SourceUnavailable, "upstream fetch timed out")
            } else {
                ApiError::new(ErrorCode::RateLimited, "upstream manifest fetch busy")
            }
        })?
        .map_err(|_| ApiError::new(ErrorCode::Internal, "internal error"))
}

/// C42-M3：嗅探确认清单后取槽的快速失败版——回源已发生，
/// 持连接等槽 5 秒再 429 只放大重试回源；短等 500ms
/// 仍忙即 429 让播放器稍后重试。
async fn acquire_manifest_slot_fast(
    deadline: tokio::time::Instant,
) -> Result<tokio::sync::OwnedSemaphorePermit, ApiError> {
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    // C44-L11：deadline 剩余不足 500ms 是上游超时而非
    // 本地 busy，回 502 不回 429。
    if remaining < Duration::from_millis(500) {
        return Err(ApiError::new(
            ErrorCode::SourceUnavailable,
            "upstream fetch timed out",
        ));
    }
    tokio::time::timeout(
        Duration::from_millis(500),
        manifest_slot_semaphore().clone().acquire_owned(),
    )
    .await
    .map_err(|_| ApiError::new(ErrorCode::RateLimited, "upstream manifest rewrite busy"))?
    .map_err(|_| ApiError::new(ErrorCode::Internal, "internal error"))
}

async fn acquire_semaphore_bounded(
    sem: &'static Arc<tokio::sync::Semaphore>,
    deadline: tokio::time::Instant,
) -> Result<tokio::sync::OwnedSemaphorePermit, ApiError> {
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        return Err(ApiError::new(
            ErrorCode::SourceUnavailable,
            "upstream fetch timed out",
        ));
    }
    // C45-L5：同 fetch 许可——deadline 剩余不足 5 秒
    // 等待上限时超时回 502，不误分类为 busy。
    let wait = remaining.min(Duration::from_secs(5));
    tokio::time::timeout(wait, sem.clone().acquire_owned())
        .await
        .map_err(|_| {
            if remaining <= Duration::from_secs(5) {
                ApiError::new(ErrorCode::SourceUnavailable, "upstream fetch timed out")
            } else {
                // C37-M7：busy 用 RateLimited 与上游故障区分，清单
                // 切备循环据此快速失败不切备；分片变体路径同样
                // 回 429 可重试而非 502。
                ApiError::new(ErrorCode::RateLimited, "upstream manifest rewrite busy")
            }
        })?
        .map_err(|_| ApiError::new(ErrorCode::Internal, "internal error"))
}

/// C-M6/C-L4：解压（gzip/deflate）+ 验 HLS + 改写在
/// blocking 线程跑，async 线程不再同步烧 CPU 拖死同
/// worker 的其他请求。返回 (解压后字节, 改写文本)；
/// 非 HLS 时改写为 None（变体路径透传字节）。
/// C32-M4：改写许可有界等待（5 秒）——排队者不持有
/// 响应体，忙时快速失败而非无界排队占内存。
async fn acquire_rewrite_permit(
    deadline: tokio::time::Instant,
) -> Result<tokio::sync::OwnedSemaphorePermit, ApiError> {
    acquire_semaphore_bounded(manifest_rewrite_semaphore(), deadline).await
}

#[allow(clippy::too_many_arguments)]
async fn decompress_rewrite_blocking(
    bytes: Vec<u8>,
    encoding: ManifestEncoding,
    base: reqwest::Url,
    state: &Arc<AppState>,
    lease: &PlaybackLease,
    segment_exp: i64,
    deadline: tokio::time::Instant,
    permit: tokio::sync::OwnedSemaphorePermit,
) -> Result<(Vec<u8>, Option<String>), ApiError> {
    let secret = state.config.play_secret.clone().into_bytes();
    let lease = lease.clone();
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    // C35-M4：blocking 任务内带同一 deadline 自检——外层
    // timeout 弃任务后，解压/改写循环到点主动退出释放
    // 许可与线程，不留僵尸长期占用。
    let std_deadline = std::time::Instant::now() + remaining;
    let task = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let bytes = maybe_decompress_manifest(bytes, encoding, Some(std_deadline))?;
        let body = String::from_utf8_lossy(&bytes);
        if !is_hls_manifest(&body) {
            return Ok::<_, ApiError>((bytes, None));
        }
        let rewritten = rewrite_manifest_with(&body, &base, Some(std_deadline), |abs| {
            sign_segment_url(
                &secret,
                "/p/seg",
                &lease.instance_uid,
                lease.user_id,
                lease.channel_id,
                lease.subscription_token_version,
                segment_exp,
                abs,
            )
        })?;
        // C35-M3：改写成功不再保留原字节随返回值常驻。
        drop(body);
        drop(bytes);
        Ok((Vec::new(), Some(rewritten)))
    });
    tokio::time::timeout(remaining, task)
        .await
        .map_err(|_| {
            ApiError::new(
                ErrorCode::SourceUnavailable,
                "upstream manifest rewrite timed out",
            )
        })?
        .map_err(|_| ApiError::new(ErrorCode::Internal, "internal error"))?
}

/// 低2（v0.1.27）：上游强行 gzip 的清单受限解压——源
/// headers 已禁 accept-encoding 且请求带 identity，仍有
/// 上游无视。解压后同 MANIFEST_MAX_BYTES 上限。
#[derive(Debug, Clone, PartialEq, Eq)]
enum ManifestEncoding {
    None,
    Gzip,
    Deflate,
    /// C32-L6：多重编码链（如 "gzip, deflate"），按逆序逐层解。
    Chain(Vec<ManifestEncoding>),
    /// 不支持的编码（如 br——请求已声明只接受
    /// gzip/deflate，上游强行 br 时明确失败不下发乱码）。
    Unsupported,
}

fn manifest_encoding(resp: &reqwest::Response) -> ManifestEncoding {
    // C37-L2：多条 Content-Encoding 头合并解析——旧版只读
    // 首条，第二条编码被忽略致解压层数不足下发乱码。
    let v = resp
        .headers()
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect::<Vec<_>>()
        .join(",")
        .to_ascii_lowercase();
    let tokens: Vec<&str> = v
        .split(',')
        .map(|t| t.trim())
        .filter(|t| !t.is_empty() && *t != "identity")
        .collect();
    // C35-M4：编码链层数上限 3——嵌套解压放大 CPU/内存，
    // 合法上游至多双重编码，超限按不支持明确失败。
    if tokens.len() > 3 {
        return ManifestEncoding::Unsupported;
    }
    match tokens.as_slice() {
        [] => ManifestEncoding::None,
        ["gzip"] | ["x-gzip"] => ManifestEncoding::Gzip,
        ["deflate"] => ManifestEncoding::Deflate,
        _ => {
            let mut chain = Vec::new();
            for t in &tokens {
                match *t {
                    "gzip" | "x-gzip" => chain.push(ManifestEncoding::Gzip),
                    "deflate" => chain.push(ManifestEncoding::Deflate),
                    _ => return ManifestEncoding::Unsupported,
                }
            }
            ManifestEncoding::Chain(chain)
        }
    }
}

/// C-L4：清单解压补 deflate（zlib 包装与 raw deflate 都
/// 试）；gzip 魔数兜底保留。解压后同上限。
fn maybe_decompress_manifest(
    bytes: Vec<u8>,
    encoding: ManifestEncoding,
    deadline: Option<std::time::Instant>,
) -> Result<Vec<u8>, ApiError> {
    use std::io::Read as _;
    let invalid = || ApiError::new(ErrorCode::SourceUnavailable, "upstream manifest invalid");
    // C35-M4：分块解压并查 deadline——外层 timeout 弃任务后
    // 本循环到点退出，不留僵尸占许可/线程（旧 read_to_end
    // 一口气跑完才释放）。
    let read_capped = |mut r: Box<dyn std::io::Read + '_>| -> Result<Vec<u8>, ApiError> {
        let mut out = Vec::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            if deadline.is_some_and(|d| std::time::Instant::now() > d) {
                return Err(ApiError::new(
                    ErrorCode::SourceUnavailable,
                    "upstream manifest rewrite timed out",
                ));
            }
            let n = r.read(&mut buf).map_err(|_| invalid())?;
            if n == 0 {
                break;
            }
            if out.len() + n > MANIFEST_MAX_BYTES {
                return Err(ApiError::new(
                    ErrorCode::SourceUnavailable,
                    "upstream manifest too large",
                ));
            }
            out.extend_from_slice(&buf[..n]);
        }
        Ok(out)
    };
    match encoding {
        ManifestEncoding::Gzip => {
            read_capped(Box::new(flate2::read::MultiGzDecoder::new(&bytes[..])))
        }
        ManifestEncoding::Deflate => {
            // HTTP deflate 名义 zlib 包装，实际不少上游发 raw。
            // C37-L2：超限/deadline 错误不回退 raw 重解一遍
            // （结果必然同错，只白烧 CPU 与预算）。
            read_capped(Box::new(flate2::read::ZlibDecoder::new(&bytes[..]))).or_else(|e| {
                if e.message.contains("too large") || e.message.contains("timed out") {
                    Err(e)
                } else {
                    read_capped(Box::new(flate2::read::DeflateDecoder::new(&bytes[..])))
                }
            })
        }
        ManifestEncoding::Chain(chain) => {
            // 编码按应用顺序列出，解码逆序逐层。
            let mut cur = bytes;
            for enc in chain.into_iter().rev() {
                cur = maybe_decompress_manifest(cur, enc, deadline)?;
            }
            Ok(cur)
        }
        ManifestEncoding::Unsupported => Err(ApiError::new(
            ErrorCode::SourceUnavailable,
            "upstream manifest encoding not supported",
        )),
        ManifestEncoding::None => {
            if bytes.starts_with(&[0x1f, 0x8b]) {
                read_capped(Box::new(flate2::read::MultiGzDecoder::new(&bytes[..])))
            } else {
                Ok(bytes)
            }
        }
    }
}

/// 清单首个非空行是否为 #EXTM3U（容忍 BOM）。
fn is_hls_manifest(body: &str) -> bool {
    // 低6（v0.1.27）：首个非空行须为 #EXTM3U 标签本身
    // （#EXTM3Uevil 不再过）。
    body.trim_start_matches('\u{feff}')
        .lines()
        .find(|l| !l.trim().is_empty())
        .is_some_and(|l| {
            let l = l.trim();
            l == "#EXTM3U" || l.starts_with("#EXTM3U ") || l.starts_with("#EXTM3U\t")
        })
}

/// C37-L1：嗅探首部判定——`Some(true)` 确认清单首行，
/// `Some(false)` 确认不是，`None` 字节不足需继续读。
/// 容忍 BOM 与前导空白行（旧版只读 ≤32 字节且首个换行
/// 即停，前导空行/分片到达的 #EXTM3U 会误判透传泄上游）。
fn sniff_head_decision(head: &[u8], eof: bool) -> Option<bool> {
    let mut rest = head;
    if rest.starts_with(&[0xef, 0xbb, 0xbf]) {
        rest = &rest[3..];
    } else if !eof && rest.len() < 3 && [0xef, 0xbb, 0xbf].starts_with(rest) && !rest.is_empty() {
        return None;
    }
    let rest = match rest
        .iter()
        .position(|b| !matches!(b, b'\r' | b'\n' | b' ' | b'\t'))
    {
        Some(i) => &rest[i..],
        None => return eof.then_some(false),
    };
    const MAGIC: &[u8] = b"#EXTM3U";
    if rest.len() < MAGIC.len() {
        if MAGIC.starts_with(rest) {
            return eof.then_some(false);
        }
        return Some(false);
    }
    if !rest.starts_with(MAGIC) {
        return Some(false);
    }
    match rest.get(MAGIC.len()) {
        // 恰好读到魔数末尾：下一字节可能是 evil 后缀，等更多。
        None => eof.then_some(true),
        Some(b) => Some(matches!(b, b'\r' | b'\n' | b' ' | b'\t')),
    }
}

/// C37-L1：嗅探全量确认——首行 #EXTM3U 之外还须有 #EXT
/// 标签行或 URI 行，真分片（文本段恰以 #EXTM3U 开头且
/// 无后续行）不被误判清单改写断播。
/// C42-L9：无 #EXT 标签但有 URI 行的合法清单（极简源）
/// 旧版按分片透传泄上游且断播，现同样确认改写。
fn looks_like_hls_body(bytes: &[u8]) -> bool {
    let text = String::from_utf8_lossy(bytes);
    is_hls_manifest(&text)
        && text
            .lines()
            .skip_while(|l| {
                l.trim().is_empty()
                    || l.trim_start_matches('\u{feff}')
                        .trim()
                        .starts_with("#EXTM3U")
            })
            .any(|l| {
                let l = l.trim();
                // C44-L8：URI 行须像地址（含 / 或 .）——文本
                // 分片 `#EXTM3U\n任意行` 不再被当清单改写。
                !l.is_empty()
                    && (l.starts_with("#EXT")
                        || (!l.starts_with('#') && (l.contains('/') || l.contains('.'))))
            })
}

/// C42-L9/C44-L8：编码体首部试解压（部分字节）——取解压
/// 输出前缀供嗅探判定，截断错误忽略。链式编码逐层试解。
/// 输出封顶 SNIFF_PLAIN_CAP。
/// C44-L8：嗅探解压输出上限 1MB——gzip 清单前导空白
/// 超 64KB 时旧版判定恒 None 按分片透传泄上游地址。
const SNIFF_PLAIN_CAP: usize = 1024 * 1024;

fn decompress_head(bytes: &[u8], encoding: &ManifestEncoding) -> Vec<u8> {
    use std::io::Read as _;
    fn read_prefix(mut r: Box<dyn std::io::Read + '_>) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            match r.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    out.extend_from_slice(&buf[..n]);
                    if out.len() >= SNIFF_PLAIN_CAP {
                        break;
                    }
                }
            }
        }
        out.truncate(SNIFF_PLAIN_CAP);
        out
    }
    match encoding {
        ManifestEncoding::Gzip => read_prefix(Box::new(flate2::read::MultiGzDecoder::new(bytes))),
        ManifestEncoding::Deflate => {
            let out = read_prefix(Box::new(flate2::read::ZlibDecoder::new(bytes)));
            if out.is_empty() {
                read_prefix(Box::new(flate2::read::DeflateDecoder::new(bytes)))
            } else {
                out
            }
        }
        ManifestEncoding::Chain(chain) => {
            let mut cur = bytes.to_vec();
            for enc in chain.iter().rev() {
                cur = decompress_head(&cur, enc);
                if cur.is_empty() {
                    break;
                }
            }
            cur
        }
        ManifestEncoding::None | ManifestEncoding::Unsupported => bytes.to_vec(),
    }
}

/// A45-L12/C45-L6：编码体嗅探流式判定——解压输出只
/// 扫描不物化：前导空白/BOM 只计数跳过（上限
/// SNIFF_PLAIN_CAP 扫描量），收集首个非空白起至多
/// 8 字节交 sniff_head_decision。旧版每档几何重试
/// 在 async worker 同步物化至多 1MB 输出（链式 3 层
/// ×7 档），现单层零大分配；链式中间层仍物化
/// （封顶 1MB），末层流式。
fn sniff_encoded_decision(bytes: &[u8], encoding: &ManifestEncoding, eof: bool) -> Option<bool> {
    use std::io::Read as _;
    fn stream_decision(mut r: Box<dyn std::io::Read + '_>, eof: bool) -> (Option<bool>, usize) {
        let mut collected: Vec<u8> = Vec::new();
        let mut scanned = 0usize;
        let mut buf = [0u8; 8192];
        loop {
            match r.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    scanned += n;
                    for &b in &buf[..n] {
                        if collected.is_empty()
                            && matches!(b, b'\r' | b'\n' | b' ' | b'\t' | 0xef | 0xbb | 0xbf)
                        {
                            continue;
                        }
                        collected.push(b);
                        if collected.len() >= 8 {
                            return (sniff_head_decision(&collected, false), scanned);
                        }
                    }
                    if let Some(d) = sniff_head_decision(&collected, false) {
                        return (Some(d), scanned);
                    }
                    if scanned >= SNIFF_PLAIN_CAP {
                        // 空白扫描封顶：判定不了，等更多
                        // 压缩字节/EOF（head 上限兜底）。
                        return (eof.then_some(false), scanned);
                    }
                }
            }
        }
        // 解压流结束/截断：以现有收集判定；收集为空
        // （全空白或尚无输出）时非 EOF 继续等字节。
        if collected.is_empty() {
            return (eof.then_some(false), scanned);
        }
        (sniff_head_decision(&collected, eof), scanned)
    }
    match encoding {
        ManifestEncoding::Gzip => {
            stream_decision(Box::new(flate2::read::MultiGzDecoder::new(bytes)), eof).0
        }
        ManifestEncoding::Deflate => {
            // zlib 包装优先；零输出（raw deflate 形态）
            // 时回退 raw 流式重试。
            let (decision, scanned) =
                stream_decision(Box::new(flate2::read::ZlibDecoder::new(bytes)), eof);
            if scanned == 0 {
                stream_decision(Box::new(flate2::read::DeflateDecoder::new(bytes)), eof).0
            } else {
                decision
            }
        }
        ManifestEncoding::Chain(chain) => {
            // 中间层物化（封顶），末层流式判定。
            let mut cur = bytes.to_vec();
            let mut iter = chain.iter().rev().peekable();
            while let Some(enc) = iter.next() {
                if iter.peek().is_none() {
                    return sniff_encoded_decision(&cur, enc, eof);
                }
                cur = decompress_head(&cur, enc);
                if cur.is_empty() {
                    return eof.then_some(false);
                }
            }
            eof.then_some(false)
        }
        ManifestEncoding::None | ManifestEncoding::Unsupported => sniff_head_decision(bytes, eof),
    }
}

/// C42-L9：Range 是否从 0 开始（bytes=0- / bytes=0-123）——
/// 只有这类请求能嗅探首部判定清单。
fn range_starts_at_zero(range: Option<&header::HeaderValue>) -> bool {
    let Some(v) = range.and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(rest) = v.trim().strip_prefix("bytes=") else {
        return false;
    };
    rest.split(',')
        .next()
        .is_some_and(|first| first.trim().starts_with("0-"))
}

/// C42-L9：Content-Range 是否覆盖全量（bytes 0-(total-1)/total）。
fn content_range_is_full(v: Option<&header::HeaderValue>) -> bool {
    let Some(v) = v.and_then(|v| v.to_str().ok()) else {
        return false;
    };
    // 形态：bytes <start>-<end>/<total>
    let Some(rest) = v.trim().strip_prefix("bytes ") else {
        return false;
    };
    let Some((range, total)) = rest.split_once('/') else {
        return false;
    };
    let (Ok(total), Some((start, end))) = (total.trim().parse::<u64>(), range.split_once('-'))
    else {
        return false;
    };
    start.trim() == "0" && end.trim().parse::<u64>().is_ok_and(|e| e + 1 == total)
}

/// 带逐跳 SSRF 校验的 GET（M17①② + N2）：每跳先 `resolve_checked_ip`
///（解析一次、校验该组 IP 后取其中一个），再用 `pinned_client` 把连
/// 接固定到该 IP（`ClientBuilder::resolve` 覆盖本次解析，reqwest 不再
/// 二次解析同一主机名，DNS 重绑定无窗口；TLS SNI/Host 仍用原主机名）；
/// 3xx 带 Location 时解析相对地址后继续，最多跟 3 跳。无 Location 的
/// 3xx 直接返回响应。客户端每跳新建：重定向目标 host 不同，固定值也
/// 不同。重定向仍手动跟（Policy::none）：`Policy::limited` 只限跳数，
/// 302 跳到内网仍会被跟进。
/// C35-L4：逐个已校验 IP 固定连接尝试——连接类错误
/// （connect refused/TLS 握手等 is_connect）回退下一个 IP，
/// 其余错误/超时不重试（避免重复请求与预算放大）。全部
/// IP 均已过 SSRF 校验，回退不放松封堵语义。
async fn send_with_ip_fallback<F>(
    parsed: &reqwest::Url,
    ips: &[std::net::IpAddr],
    deadline: tokio::time::Instant,
    // C42-L8：头 stall 超时后请求可能已达上游——带凭证
    // （非安全头/userinfo/query token）时不换 IP 重发，
    // 免消费一次性 token；连接类错误仍可回退。
    allow_timeout_fallback: bool,
    make_req: F,
) -> Result<reqwest::Response, ApiError>
where
    F: Fn(&reqwest::Client) -> reqwest::RequestBuilder,
{
    let mut last_err: Option<ApiError> = None;
    for (i, ip) in ips.iter().enumerate() {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(ApiError::new(
                iptv_dto::ErrorCode::SourceUnavailable,
                "upstream fetch timed out",
            ));
        }
        let client = pinned_client(parsed, *ip);
        // C37-M6：多 IP 时单 IP 等头上限收紧到 10 秒，头
        // stall 回退下一已校验 IP（旧版首 IP stall 直接整单
        // 超时失败）；末个 IP 用满单跳上限。候选数已在
        // ssrf::resolve_checked_ips 截断 4 个。
        let attempt_budget = if i + 1 < ips.len() {
            UPSTREAM_HEADER_TIMEOUT
                .min(Duration::from_secs(10))
                .min(remaining)
        } else {
            UPSTREAM_HEADER_TIMEOUT.min(remaining)
        };
        match tokio::time::timeout(attempt_budget, make_req(&client).send()).await {
            Ok(Ok(resp)) => return Ok(resp),
            Ok(Err(e)) => {
                let retryable = e.is_connect() && i + 1 < ips.len();
                last_err = Some(ApiError::new(
                    iptv_dto::ErrorCode::SourceUnavailable,
                    "upstream fetch failed",
                ));
                if !retryable {
                    break;
                }
            }
            Err(_) => {
                last_err = Some(ApiError::new(
                    iptv_dto::ErrorCode::SourceUnavailable,
                    "upstream fetch timed out",
                ));
                if i + 1 >= ips.len() || !allow_timeout_fallback {
                    break;
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        ApiError::new(
            iptv_dto::ErrorCode::SourceUnavailable,
            "upstream fetch failed",
        )
    }))
}

async fn fetch_checked(
    url: &str,
    anchor_origin: &reqwest::Url,
    src_headers: &[(String, String)],
    deadline: tokio::time::Instant,
) -> Result<(reqwest::Response, String), ApiError> {
    // 中3：源 headers 以锚定 origin（主端点）为准逐跳过滤。
    let origin = anchor_origin.clone();
    let mut current = url.to_string();
    for _ in 0..=3 {
        // 中4（v0.1.27）：总预算罩住 DNS+等头+重定向段——
        // 每跳等待取 min(单跳上限, 剩余预算)，过期放弃。
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(ApiError::new(
                iptv_dto::ErrorCode::SourceUnavailable,
                "upstream fetch timed out",
            ));
        }
        let ips = tokio::time::timeout(
            remaining.min(Duration::from_secs(iptv_core::DNS_TIMEOUT_SECS)),
            iptv_core::resolve_checked_ips(&current),
        )
        .await
        .map_err(|_| {
            ApiError::new(
                iptv_dto::ErrorCode::SourceUnavailable,
                "upstream fetch timed out",
            )
        })?
        .map_err(|_| ApiError::new(iptv_dto::ErrorCode::Forbidden, "upstream url not allowed"))?;
        let parsed = reqwest::Url::parse(&current).map_err(|_| {
            ApiError::new(iptv_dto::ErrorCode::SourceUnavailable, "bad upstream url")
        })?;
        let hop_headers = headers_for_target(src_headers, &origin, &parsed);
        // C32-L6：声明只接受可解编码，合规上游不再发 br。
        // C35-L4：连接失败回退其余已校验 IP。
        let resp = send_with_ip_fallback(
            &parsed,
            &ips,
            deadline,
            allow_timeout_fallback(&parsed, hop_headers.iter().map(|(n, _)| n.as_str())),
            |client| {
                let mut req = client
                    .get(&current)
                    .header(header::ACCEPT_ENCODING, "gzip, deflate");
                for (name, value) in &hop_headers {
                    req = req.header(name.as_str(), value.as_str());
                }
                req
            },
        )
        .await?;
        if resp.status().is_redirection() {
            let Some(loc) = resp
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string())
            else {
                return Ok((resp, current));
            };
            let base = reqwest::Url::parse(&current).map_err(|_| {
                ApiError::new(iptv_dto::ErrorCode::SourceUnavailable, "bad upstream url")
            })?;
            let next = base.join(&loc).map_err(|_| {
                ApiError::new(iptv_dto::ErrorCode::SourceUnavailable, "bad redirect url")
            })?;
            if !redirect_allowed(
                &base,
                &next,
                // C45-L7：降级判定按本跳实际发送头（已剥离/
                // 无效头不误禁）；Referer 也算降级敏感头。
                hop_headers.iter().any(|(n, _)| {
                    is_sensitive_header(n)
                        || !is_cross_origin_safe_header(n)
                        || n.eq_ignore_ascii_case("referer")
                }),
            ) {
                return Err(ApiError::new(
                    iptv_dto::ErrorCode::SourceUnavailable,
                    "redirect downgrade with credentials refused",
                ));
            }
            // 低10：跨源重定向剥 Location userinfo，reqwest
            // 不再自动发 Basic 凭证给新 host。
            let mut next = next;
            if !same_origin(&base, &next) {
                let _ = next.set_username("");
                let _ = next.set_password(None);
            }
            current = next.to_string();
            continue;
        }
        return Ok((resp, current));
    }
    Err(ApiError::new(
        iptv_dto::ErrorCode::SourceUnavailable,
        "too many redirects",
    ))
}

/// 上游 body 读空闲超时（v0.1.17）：每 chunk 间 30 秒无数据即断流。
/// 分片 30 秒总超时改为空闲超时——慢速但持续出流的源不被误杀，
///  stall 的连接不再无限占住工作线程。
const BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// 分片单请求字节上限（v0.1.17）：256MB，超限断流（扣费语义不变——
/// 扣费在首个分片送达时已发生，断流只停本请求）。
pub const SEGMENT_MAX_BYTES: u64 = 256 * 1024 * 1024;

/// 分片字节上限累计（纯函数）：未超限返回累计值，超限返回 `None`。
fn segment_cap_add(total: u64, chunk_len: usize) -> Option<u64> {
    let next = total.checked_add(chunk_len as u64)?;
    if next > SEGMENT_MAX_BYTES {
        None
    } else {
        Some(next)
    }
}

/// 分片 body 流包装（v0.1.17）：每 chunk 间 30 秒无数据即断流；累计
/// 超 256MB 即断流。断流时流以一次 `Err` 终止后结束（axum 随即中断
/// 响应，客户端看到截断的 body 而非挂起）。
/// H-4（v0.1.26）：分片流守卫——最大时长截止、并发许可持有、
/// 租约周期复核（踢下线/吊销后长流 60 秒内断开，不再无限续流）。
struct SegmentStreamGuard {
    deadline: tokio::time::Instant,
    _permits: Option<(
        tokio::sync::OwnedSemaphorePermit,
        tokio::sync::OwnedSemaphorePermit,
    )>,
    lease_check: Option<(Arc<AppState>, String, i64)>,
    last_lease_check: tokio::time::Instant,
    lease_check_failures: u32,
}

impl SegmentStreamGuard {
    #[cfg(test)]
    fn basic() -> Self {
        Self {
            deadline: tokio::time::Instant::now() + SEGMENT_MAX_DURATION,
            _permits: None,
            lease_check: None,
            last_lease_check: tokio::time::Instant::now(),
            lease_check_failures: 0,
        }
    }
}

#[cfg(test)]
fn segment_body_stream<S, E>(stream: S) -> impl Stream<Item = Result<Bytes, std::io::Error>>
where
    S: Stream<Item = Result<Bytes, E>> + Send + Unpin + 'static,
    E: std::error::Error + Send + Sync + 'static,
{
    segment_body_stream_guarded(stream, SegmentStreamGuard::basic())
}

fn segment_body_stream_guarded<S, E>(
    stream: S,
    guard: SegmentStreamGuard,
) -> impl Stream<Item = Result<Bytes, std::io::Error>>
where
    S: Stream<Item = Result<Bytes, E>> + Send + Unpin + 'static,
    E: std::error::Error + Send + Sync + 'static,
{
    // 中2（v0.1.27）：独立 watchdog 任务泵流——旧版守卫在
    // unfold 闭包内、仅被 poll 时执行，慢客户端停读后最大
    // 时长/租约复核全部停摆，许可与上游连接被无限钉住。
    // 现在泵任务持有上游流+许可，经有界 channel 转发；
    // deadline/租约复核在 select 里独立计时，客户端停读
    // 到点也主动断上游放许可。客户端断开（receiver drop）
    // 时泵任务随 send 失败/closed 退出。
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    tokio::spawn(async move {
        let mut stream = stream;
        let mut guard = guard;
        let mut total: u64 = 0;
        loop {
            let now = tokio::time::Instant::now();
            if now >= guard.deadline {
                // C32-L4：错误发送 try_send 不无界 await
                // （channel 满=客户端停读，tx drop 即断流）。
                let _ = tx.try_send(Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "segment max duration exceeded",
                )));
                return;
            }
            // 租约周期复核：60 秒一次查 status/exp，吊销即断。
            // C-L1：复核带 5 秒超时且响应客户端断开；DB 瞬时
            // 错误不立即断流，连续 3 次失败才断（明确吊销/
            // 过期仍立即断）。
            if let Some((state, instance_uid, exp)) = &guard.lease_check {
                if now.duration_since(guard.last_lease_check) >= Duration::from_secs(60) {
                    guard.last_lease_check = now;
                    if Utc::now().timestamp() > *exp {
                        let _ = tx.try_send(Err(std::io::Error::other("playback lease revoked")));
                        return;
                    }
                    let check = tokio::time::timeout(
                        Duration::from_secs(5),
                        state.store.get_playback_lease(instance_uid),
                    );
                    let result = tokio::select! {
                        biased;
                        _ = tx.closed() => return,
                        r = check => r,
                    };
                    match result {
                        Ok(Ok(Some(lease))) if lease.status == "active" => {
                            guard.lease_check_failures = 0;
                        }
                        Ok(Ok(_)) => {
                            let _ =
                                tx.try_send(Err(std::io::Error::other("playback lease revoked")));
                            return;
                        }
                        Ok(Err(e)) => {
                            guard.lease_check_failures += 1;
                            tracing::warn!(
                                "segment lease check failed ({}/3): {e:#}",
                                guard.lease_check_failures
                            );
                            if guard.lease_check_failures >= 3 {
                                let _ = tx.try_send(Err(std::io::Error::other(
                                    "playback lease check failed",
                                )));
                                return;
                            }
                        }
                        Err(_) => {
                            guard.lease_check_failures += 1;
                            if guard.lease_check_failures >= 3 {
                                let _ = tx.try_send(Err(std::io::Error::other(
                                    "playback lease check timed out",
                                )));
                                return;
                            }
                        }
                    }
                }
            }
            let wait = BODY_IDLE_TIMEOUT.min(guard.deadline - now);
            let lease_wait = if guard.lease_check.is_some() {
                Duration::from_secs(60).saturating_sub(now.duration_since(guard.last_lease_check))
            } else {
                wait
            };
            let item = tokio::select! {
                biased;
                _ = tx.closed() => return,
                _ = tokio::time::sleep(lease_wait.min(wait)), if guard.lease_check.is_some() => {
                    continue;
                }
                r = tokio::time::timeout(wait, stream.next()) => r,
            };
            let chunk = match item {
                Ok(Some(Ok(chunk))) => match segment_cap_add(total, chunk.len()) {
                    Some(next) => {
                        total = next;
                        Ok(chunk)
                    }
                    None => Err(std::io::Error::other("segment exceeds 256MB limit")),
                },
                Ok(Some(Err(e))) => Err(std::io::Error::other(e)),
                Ok(None) => return,
                Err(_) => Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "segment upstream idle timeout",
                )),
            };
            let is_err = chunk.is_err();
            // 发送同样受 deadline 约束：客户端停读、channel
            // 满时到点断开，不无限钉住许可。
            let send_wait = guard
                .deadline
                .saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(send_wait, tx.send(chunk)).await {
                Ok(Ok(())) => {}
                _ => return,
            }
            if is_err {
                return;
            }
        }
    });
    futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    })
}

/// 流式读响应体，累计超 `limit` 立即报错中断，不继续消费上游。
async fn read_capped(
    resp: reqwest::Response,
    limit: usize,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, ApiError> {
    // C35-M3：按 Content-Length 预分配（钳到上限），避免
    // Vec 倍增重分配的瞬时双份峰值。
    let cap = resp
        .content_length()
        .map(|n| (n as usize).min(limit))
        .unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    let mut stream = resp.bytes_stream();
    loop {
        // H-4：空闲超时与总预算截止取小者，慢滴流到点断。
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(ApiError::new(
                iptv_dto::ErrorCode::SourceUnavailable,
                "upstream read timed out",
            ));
        }
        let wait = BODY_IDLE_TIMEOUT.min(deadline - now);
        let Some(chunk) = tokio::time::timeout(wait, stream.next())
            .await
            .map_err(|_| {
                ApiError::new(
                    iptv_dto::ErrorCode::SourceUnavailable,
                    "upstream read timed out",
                )
            })?
        else {
            break;
        };
        let chunk = chunk.map_err(|_| {
            ApiError::new(
                iptv_dto::ErrorCode::SourceUnavailable,
                "upstream read failed",
            )
        })?;
        if buf.len() + chunk.len() > limit {
            return Err(ApiError::new(
                iptv_dto::ErrorCode::SourceUnavailable,
                "upstream response too large",
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// H-2（v0.1.26）：改写前钳行数、改写中钳输出总字节——极短行
/// 清单不再膨胀为 GB 级响应/HMAC 风暴，超限 502。
fn rewrite_manifest_with<F: Fn(&str) -> String>(
    body: &str,
    base: &reqwest::Url,
    deadline: Option<std::time::Instant>,
    sign: F,
) -> Result<String, ApiError> {
    let too_large = || {
        ApiError::new(
            iptv_dto::ErrorCode::SourceUnavailable,
            "upstream manifest too large",
        )
    };
    if body.lines().count() > MANIFEST_MAX_LINES {
        return Err(too_large());
    }
    // C35-M3：输出预分配 body 大小，避免倍增重分配的瞬时
    // 双份峰值（签名后通常变长，重分配仍可能发生但次数减）。
    let mut out = String::with_capacity(body.len().min(MANIFEST_REWRITTEN_MAX_BYTES));
    for (i, line) in body.lines().enumerate() {
        // C35-M4：改写循环查 deadline，外层弃任务后主动退出。
        if i % 4096 == 4095 && deadline.is_some_and(|d| std::time::Instant::now() > d) {
            return Err(ApiError::new(
                iptv_dto::ErrorCode::SourceUnavailable,
                "upstream manifest rewrite timed out",
            ));
        }
        // 低3：行首空白的标签行同样按标签处理（旧版被当
        // 分片行签名，播不了）。
        if line.trim_start().starts_with('#') {
            out.push_str(&rewrite_uri_attrs(line.trim_start(), base, &sign)?);
            out.push('\n');
        } else {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                out.push('\n');
            } else {
                let abs = base
                    .join(trimmed)
                    .map(|u| u.to_string())
                    .unwrap_or_else(|_| trimmed.to_string());
                out.push_str(&sign(&abs));
                out.push('\n');
            }
        }
        if out.len() > MANIFEST_REWRITTEN_MAX_BYTES {
            return Err(too_large());
        }
    }
    Ok(out)
}

/// 改写标签行里每一个 URI 属性（KEY/MAP/MEDIA/
/// I-FRAME-STREAM-INF/SESSION-KEY/PART/PRELOAD-HINT/
/// RENDITION-REPORT 等），不只首个。
/// 低3（v0.1.27）：兼容畸形上游变体——小写 uri、等号两侧
/// 空白、单引号、无引号形态此前原样下发泄漏上游地址。
/// 词边界判定（前一字符非字母数字/连字符）防 X-URI 误伤。
fn rewrite_uri_attrs<F: Fn(&str) -> String>(
    line: &str,
    base: &reqwest::Url,
    sign: &F,
) -> Result<String, ApiError> {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    let mut copied = 0usize;
    // C-L3：跟踪引号状态——其他属性值引号内的 URI= 文本
    // 不再被误认改写。引号只在 = 后（值起始）进入。
    let mut in_quote: Option<u8> = None;
    while i + 3 <= bytes.len() {
        if let Some(q) = in_quote {
            if bytes[i] == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let mut k = i;
            while k > 0 && (bytes[k - 1] == b' ' || bytes[k - 1] == b'\t') {
                k -= 1;
            }
            if k > 0 && bytes[k - 1] == b'=' {
                in_quote = Some(bytes[i]);
            }
            i += 1;
            continue;
        }
        let is_uri = bytes[i..i + 3].eq_ignore_ascii_case(b"uri")
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'-'));
        if !is_uri {
            i += 1;
            continue;
        }
        // uri 后可选空白、=、可选空白，再是引号或裸值。
        let mut j = i + 3;
        while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
            j += 1;
        }
        if j >= bytes.len() || bytes[j] != b'=' {
            i += 3;
            continue;
        }
        j += 1;
        while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
            j += 1;
        }
        if j >= bytes.len() {
            break;
        }
        let (uri, next) = match bytes[j] {
            b'"' | b'\'' => {
                let quote = bytes[j];
                match line[j + 1..].find(quote as char) {
                    Some(end) => (&line[j + 1..j + 1 + end], j + 1 + end + 1),
                    None => break,
                }
            }
            _ => {
                let end = line[j..]
                    .find([',', ' ', '\t'])
                    .map(|e| j + e)
                    .unwrap_or(line.len());
                (&line[j..end], end)
            }
        };
        out.push_str(&line[copied..i]);
        if uri.is_empty() || uri.starts_with("data:") {
            out.push_str(&line[i..next]);
        } else {
            let abs = base
                .join(uri)
                .map(|u| u.to_string())
                .unwrap_or_else(|_| uri.to_string());
            out.push_str(&format!("URI=\"{}\"", sign(&abs)));
        }
        i = next;
        copied = next;
        // H-2：单行海量 URI 同样钳制，改写中途超限即停。
        if out.len() > MANIFEST_REWRITTEN_MAX_BYTES {
            return Err(ApiError::new(
                iptv_dto::ErrorCode::SourceUnavailable,
                "upstream manifest too large",
            ));
        }
    }
    out.push_str(&line[copied..]);
    Ok(out)
}

/// 分片 Content-Type 白名单：媒体类型原样保留，text/html 等危险类型
/// 改 application/octet-stream，防上游借分片口在本站源下投递 HTML。
fn safe_segment_content_type(raw: Option<&str>) -> String {
    let mime = raw
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let allowed = mime.starts_with("video/")
        || mime.starts_with("audio/")
        || matches!(
            mime.as_str(),
            "application/octet-stream"
                | "binary/octet-stream"
                | "application/vnd.apple.mpegurl"
                | "application/x-mpegurl"
                | "application/mpegurl"
                | "application/dash+xml"
        );
    if allowed && !mime.is_empty() {
        mime
    } else {
        "application/octet-stream".to_string()
    }
}

fn is_manifest_response(url: &reqwest::Url, content_type: Option<&str>) -> bool {
    // C35-L10：识别扩面——.m3u 后缀、路径中段 .m3u8/、
    // mpegurl 类 Content-Type；无后缀无类型者靠首字节
    // 嗅探兜底（proxy_segment），不再原样透传泄上游地址。
    let path = url.path().to_ascii_lowercase();
    path.ends_with(".m3u8")
        || path.ends_with(".m3u")
        || path.contains(".m3u8/")
        || content_type
            .map(|v| {
                let v = v.to_ascii_lowercase();
                v.contains("mpegurl") || v.contains("apple.mpegurl")
            })
            .unwrap_or(false)
}

/// A45-M2/C45-L5：分片 fetch 是否须先取清单 fetch
/// 许可（24）——清单后缀目标与无/未知后缀（靠嗅探
/// 确认、可能是变体清单）目标纳入，慢源嗅探回源
/// 并发不再只受每用户许可钳制；已知媒体后缀
/// （.ts/.m4s 等真分片常态）豁免，不把全站分片
/// 头部并发压到 24。
fn needs_manifest_fetch_permit(url: &reqwest::Url) -> bool {
    if is_manifest_response(url, None) {
        return true;
    }
    let path = url.path().to_ascii_lowercase();
    let last = path.rsplit('/').next().unwrap_or("");
    match last.rsplit_once('.') {
        Some((_, ext))
            if !ext.is_empty()
                && ext.len() <= 5
                && ext.bytes().all(|b| b.is_ascii_alphanumeric()) =>
        {
            !matches!(
                ext,
                "ts" | "m2ts"
                    | "mts"
                    | "m4s"
                    | "mp4"
                    | "mov"
                    | "mkv"
                    | "webm"
                    | "aac"
                    | "mp3"
                    | "flac"
                    | "ogg"
                    | "opus"
                    | "wav"
                    | "key"
                    | "bin"
                    | "dat"
                    | "seg"
                    | "chunk"
                    | "part"
                    | "cmfv"
                    | "cmfa"
                    | "m4a"
                    | "m4v"
                    | "avi"
                    | "flv"
                    | "wmv"
                    | "mpg"
                    | "mpeg"
                    | "3gp"
                    | "jpg"
                    | "jpeg"
                    | "png"
                    | "gif"
                    | "webp"
            )
        }
        _ => true,
    }
}

/// 首个成功分片扣费：事务内锁租约、写凭据、扣余额、标记已扣。
/// 余额不足整事务回滚，调用方不送分片；审计 actor 为 user:{id}。
/// A35-L6：本实例是否已确认扣费且审计已落（内存登记）。
/// 登记只发生在 Charged 审计写成功、或 AlreadyCharged
/// 查库确认审计存在/补写成功之后，故命中即扣费与审计
/// 都已完成，后续分片无需再过串行锁与扣费事务。
fn charge_audited_known(state: &Arc<AppState>, instance_uid: &str) -> bool {
    state
        .audited_charge_instances
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(instance_uid)
}

/// A37-L6：已审计快速放行必须过吊销复核——旧版命中
/// 登记集直接放行，上游拉取期间封号/到期/改 Token/
/// 踢会话全部绕过（扣费事务与 store 快查都有复核，
/// 唯独登记集命中没有）。复核一条索引查询（租约+
/// 用户现状态），仍免串行锁与扣费事务；判定失效即
/// 摘登记并拒送分片。未登记返回 None 走正常扣费。
async fn charge_fast_path(
    state: &Arc<AppState>,
    lease: &PlaybackLease,
    now: chrono::DateTime<Utc>,
) -> Option<Result<(), ApiError>> {
    if !charge_audited_known(state, &lease.instance_uid) {
        return None;
    }
    match state
        .store
        .charged_instance_still_valid(
            &lease.instance_uid,
            lease.user_id,
            lease.channel_id,
            lease.subscription_token_version,
            now,
            Utc::now(),
        )
        .await
    {
        Ok(true) => Some(Ok(())),
        Ok(false) => {
            state
                .audited_charge_instances
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&lease.instance_uid);
            Some(Err(ApiError::new(
                ErrorCode::SessionExpired,
                "playback instance expired, refresh manifest",
            )))
        }
        Err(e) => Some(Err(ApiError::from(e))),
    }
}

async fn charge_first_segment(
    state: &Arc<AppState>,
    lease: &PlaybackLease,
    headers: &HeaderMap,
    peer: std::net::SocketAddr,
    now: chrono::DateTime<Utc>,
) -> Result<(), ApiError> {
    // A35-L6：已扣费已审计实例快速放行——旧版每个分片
    // 都串行过 per-instance 审计锁再跑一遍扣费事务，
    // 同实例并发分片排队超 10 秒即 500 断播；稳态分片
    // 不再排队，也不再查单价设置。A37-L6：放行前过
    // 吊销复核（见 charge_fast_path）。
    if let Some(result) = charge_fast_path(state, lease, now).await {
        return result;
    }
    let cost = state
        .store
        .get_setting_i64("points_cost_per_playback")
        .await
        .max(0);
    // A32-L1：审计串行锁在扣费前取（带 10 秒超时）——旧版
    // 扣费后才取锁，并发 AlreadyCharged 可在 Charged 写
    // 审计前查无审计而双写重复行；无超时等待可无限挂。
    // A35-L6：排队超时先复查登记（持锁者可能刚完成），
    // 仍未完成回 429 可重试，不再 500。
    let audit_sem = AppState::keyed_semaphore(&state.charge_audit_semaphores, &lease.instance_uid);
    let _audit_permit =
        match tokio::time::timeout(Duration::from_secs(10), audit_sem.acquire_owned()).await {
            Ok(Ok(permit)) => permit,
            Ok(Err(_)) => return Err(ApiError::new(ErrorCode::Internal, "internal error")),
            Err(_) => {
                if let Some(result) = charge_fast_path(state, lease, now).await {
                    return result;
                }
                return Err(ApiError::new(
                    ErrorCode::RateLimited,
                    "charge audit busy, retry",
                ));
            }
        };
    // A35-L6：首分片并发排队者拿到锁后先复查登记——
    // 持锁者已完成扣费+审计时直接放行，不再逐个跑
    // 扣费事务，队列快速排空。A37-L6：同过吊销复核。
    if let Some(result) = charge_fast_path(state, lease, now).await {
        return result;
    }
    let outcome = state
        .store
        .charge_playback_instance(
            &lease.instance_uid,
            lease.user_id,
            lease.channel_id,
            lease.subscription_token_version,
            cost,
            now,
        )
        .await
        .map_err(ApiError::from)?;
    // 低2（v0.1.27）：扣费审计统一入口——Charged 写审计并
    // 登记；AlreadyCharged 未登记者查库确认审计存在，缺失
    // （上次审计写失败）补写，补写失败仍 fail-closed 不送
    // 分片。旧版 AlreadyCharged 直接放行，审计缺口永久化。
    let write_charge_audit = |amount: i64| {
        let state = state.clone();
        let lease = lease.clone();
        // A37-L5 同族：扣费审计 IP 带 peer，公网对端
        // 伪造 XFF 不进审计。
        let ip = crate::client_ip(headers, Some(peer));
        async move {
            crate::write_audit_logged(
                &state,
                &NewAuditLog {
                    actor: format!("user:{}", lease.user_id),
                    actor_role: Some("portal".to_string()),
                    action: "points.charge".to_string(),
                    object_type: "user".to_string(),
                    object_id: lease.user_id.to_string(),
                    before_json: None,
                    after_json: Some(serde_json::json!({
                        "amount": amount,
                        "channel_id": lease.channel_id,
                        "instance_uid": lease.instance_uid,
                    })),
                    ip_address: ip,
                },
            )
            .await
        }
    };
    // 审计检查+补写在上方已取的 per-instance 锁内完成。
    let mark_audited = |state: &Arc<AppState>, instance_uid: &str| {
        let mut set = state
            .audited_charge_instances
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // A37-L6 herd：满表只淘汰四分之一（任意序）——
        // 旧版整表 clear，全部在播实例同时跌回审计锁+
        // 扣费事务+审计查库，排队超时批量 429。分批
        // 淘汰后至多四分之一实例各多查一次库。
        if set.len() >= 100_000 && !set.contains(instance_uid) {
            let evict: Vec<String> = set.iter().take(25_000).cloned().collect();
            for key in evict {
                set.remove(&key);
            }
        }
        set.insert(instance_uid.to_string());
    };
    match outcome {
        ChargeOutcome::Charged => {
            state
                .metrics
                .points_charges
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            // 中1（v0.1.26）：积分类审计 fail-closed——写失败
            // 本请求不送分片；重试走 AlreadyCharged 补审计。
            if !write_charge_audit(cost).await {
                return Err(ApiError::new(ErrorCode::Internal, "audit write failed"));
            }
            mark_audited(state, &lease.instance_uid);
            Ok(())
        }
        ChargeOutcome::AlreadyCharged => {
            if charge_audited_known(state, &lease.instance_uid) {
                return Ok(());
            }
            let exists = state
                .store
                .has_points_charge_audit(
                    &lease.instance_uid,
                    lease.user_id,
                    lease.started_at.timestamp() - 3600,
                )
                .await
                .map_err(ApiError::from)?;
            if exists {
                mark_audited(state, &lease.instance_uid);
                return Ok(());
            }
            let amount = state
                .store
                .point_charge_amount(&lease.instance_uid)
                .await
                .map_err(ApiError::from)?
                .unwrap_or(cost);
            if !write_charge_audit(amount).await {
                return Err(ApiError::new(ErrorCode::Internal, "audit write failed"));
            }
            mark_audited(state, &lease.instance_uid);
            Ok(())
        }
        ChargeOutcome::InsufficientPoints => Err(ApiError::new(
            ErrorCode::InsufficientPoints,
            "insufficient points",
        )),
        ChargeOutcome::StaleInstance => Err(ApiError::new(
            ErrorCode::SessionExpired,
            "playback instance expired, refresh manifest",
        )),
        ChargeOutcome::NotFound => Err(ApiError::new(
            ErrorCode::SessionExpired,
            "invalid playback instance",
        )),
    }
}

/// GET /p/seg?instance&u&ch&v&exp&t&sig
#[utoipa::path(get, path = "/p/seg", tag = "playback", params(SegQuery), responses((status = 200, description = "绑定播放实例的分片代理（Range 透传，SSRF 校验）")))]
pub async fn proxy_segment(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<SegQuery>,
) -> Result<Response, ApiError> {
    let now = Utc::now();
    // 中2（v0.1.27）：先纯计算验签、失败才记桶——旧版验签前
    // 查失败桶，同 IP（NAT/CGNAT）任一攻击者刷满 30 次伪造
    // 分片即连带合法分片 429 断播。与清单 cv 路径统一。
    let ip_for_preauth =
        crate::client_ip(&headers, Some(peer)).unwrap_or_else(|| "unknown".to_string());
    let fail_key = format!("segment-fail:{ip_for_preauth}");
    if !verify_segment_url(
        state.config.play_secret.as_bytes(),
        &q.instance,
        q.u,
        q.ch,
        q.v,
        q.exp,
        &q.t,
        &q.sig,
        now.timestamp(),
    ) {
        state.preauth_fail_limiter.record_failure(&fail_key);
        if state.preauth_fail_limiter.is_limited(&fail_key) {
            return Err(ApiError::new(ErrorCode::RateLimited, "too many requests"));
        }
        return Err(ApiError::new(
            ErrorCode::SessionExpired,
            "invalid or expired segment url",
        ));
    }
    // H-1：验签通过后才解密 token 还原上游地址；解密失败（篡改/
    // 跨上下文）与验签失败同错误，不区分。
    let segment_upstream = decrypt_segment_token(
        state.config.play_secret.as_bytes(),
        &q.instance,
        q.u,
        q.ch,
        q.v,
        q.exp,
        &q.t,
    )
    .ok_or_else(|| ApiError::new(ErrorCode::SessionExpired, "invalid or expired segment url"))?;
    // C44-L6：验签通过后才预热自有地址表。
    iptv_core::ssrf::warm_self_addresses();
    let account = load_playable_account(&state, q.u, q.v).await?;
    let channel = ensure_public_channel(&state, q.ch).await?;
    let lease = state
        .store
        .get_playback_lease(&q.instance)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(ErrorCode::SessionExpired, "playback instance not found"))?;
    if lease.user_id != q.u
        || lease.channel_id != q.ch
        || lease.subscription_token_version != q.v
        || lease.status != "active"
        || now.timestamp() - lease.last_activity_at.timestamp() > 120
    {
        return Err(ApiError::new(
            ErrorCode::SessionExpired,
            "playback instance expired, refresh manifest",
        ));
    }
    // v0.1.17：分片限流（用户+IP，1800/分钟）——签名/租约校验之后、
    // 扣费之前；超限返回 42903。
    let ip_for_limit =
        crate::client_ip(&headers, Some(peer)).unwrap_or_else(|| "unknown".to_string());
    crate::check_playback_limit(
        &state.segment_limiter,
        &format!("segment:{}:{ip_for_limit}", q.u),
    )?;
    // H-4：并发许可持有到分片流结束（guard 内），满了 429。
    let permits = acquire_proxy_permits(&state, q.u)?;
    // 未扣费且余额明显不足时先拒，避免无谓回源；并发竞态由扣费事务兜底。
    let cost = state
        .store
        .get_setting_i64("points_cost_per_playback")
        .await
        .max(0);
    if lease.charged_at.is_none() && account.user.points_balance < cost {
        return Err(ApiError::new(
            ErrorCode::InsufficientPoints,
            "insufficient points",
        ));
    }
    // 中30（v0.1.26）：分片 host 放宽——不再要求与主端点同
    // host/scheme/端口（异 CDN 域名可播），但逐跳 SSRF 公网
    // 校验+固定 IP 不削弱（fetch_segment_checked 内每跳
    // resolve_checked_ip）。源 headers 以主端点 origin 为准
    // 跨源剥离后带入。
    let endpoints = channel_endpoints(&state, q.ch).await?;
    // A32-M3：锚点只认主端点；主端点畸形锚占位 origin
    // （源 headers 全剥），分片仍按签名地址拉取。
    let upstream_url = endpoints
        .first()
        .and_then(|e| reqwest::Url::parse(e).ok())
        .unwrap_or_else(|| reqwest::Url::parse("https://invalid.invalid/").unwrap());
    let target = reqwest::Url::parse(&segment_upstream)
        .map_err(|_| ApiError::new(iptv_dto::ErrorCode::BadRequest, "bad segment url"))?;
    let src_headers = source_headers(&state, &channel).await;
    let range = headers.get(header::RANGE).cloned();
    // C-M6：fetch 与变体清单读/改写共享同一 deadline，
    // 不再各给 60 秒叠加占用。
    let deadline = tokio::time::Instant::now() + MANIFEST_TOTAL_BUDGET;
    let has_range = range.is_some();
    let range_zero = range_starts_at_zero(range.as_ref());
    // C42-M3/C44-M2/A45-M2：清单后缀与无/未知后缀
    // （嗅探候选）目标 fetch 许可前置到回源之前（同
    // 顶层清单两段槽），许可持有到读体槽取得或嗅探
    // 判定完成；已知媒体后缀真分片豁免。
    let mut fetch_permit = if needs_manifest_fetch_permit(&target) {
        Some(acquire_manifest_fetch_permit(deadline).await?)
    } else {
        None
    };
    let (mut resp, final_url) =
        fetch_segment_checked(&upstream_url, target, range, &src_headers, deadline).await?;
    let mut sniff_slot: Option<tokio::sync::OwnedSemaphorePermit> = None;
    let status = resp.status();
    let raw_content_type = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_string());
    // C35-L10/C37-L1：无后缀/无 mpegurl 类型的变体清单
    // 首字节嗅探——决定改写或透传，嗅探在扣费前，透传时
    // 已读前缀拼回流头不丢字节。
    // C42-L9 扩面：编码体（gzip/deflate，含 chunked 无
    // Content-Length、媒体 CT 误标、无 CE 头的 gzip 魔数）
    // 先读首部试解压判定，真分片原样透传（CE 头保留），
    // 不再全量读入/直接透传泄上游；>8MB 明文同样只读
    // 首部判定，确认清单但超上限明确 502 不透传；
    // Range 从 0 开始者可嗅探，确认清单但只拿到部分
    // 区间时明确失败不透传半截清单。Range 非 0 起且无
    // 清单标识者仍无法判定（残余，见记录）。
    let mut prefix: Vec<Bytes> = Vec::new();
    let mut sniffed_manifest: Option<Vec<u8>> = None;
    let manifest_hint = is_manifest_response(&final_url, raw_content_type.as_deref());
    // C44-M2/A45-M2：hint 确认后取读体槽，fetch 许可
    // 持有到槽取得（两段重叠防回源放大）；fetch 未被
    // 许可罩住者（如 .ts 目标回 mpegurl CT）槽等待
    // 改快速失败，不持连接等满 5 秒再 429 放大重试。
    if manifest_hint && status.is_success() {
        sniff_slot = Some(if fetch_permit.is_some() {
            acquire_manifest_slot(deadline).await?
        } else {
            acquire_manifest_slot_fast(deadline).await?
        });
        drop(fetch_permit.take());
    }
    let sniff_encoding = manifest_encoding(&resp);
    let sniff_candidate = status.is_success()
        && !manifest_hint
        && (!has_range || range_zero)
        && sniff_encoding != ManifestEncoding::Unsupported;
    if !sniff_candidate {
        // 非嗅探候选（透传/非 2xx/Range 非 0 起）：
        // fetch 许可在响应头后释放，不占清单并发。
        drop(fetch_permit.take());
    }
    if sniff_candidate {
        let mut head: Vec<u8> = Vec::new();
        let mut eof = false;
        // C44-M3：编码体逐 chunk 全量重解压是二次方 CPU
        // 放大（1 字节滴流数万次重解压同步烧 async
        // worker）——head 增量达几何阈值才重试解压，总
        // 解压量 O(n)。C45-M3：阈值初值 1（首个非空
        // chunk 必试一次）——旧版初值 0 先对空 head 试
        // 解压后阈值置 4096，<4KB gzip 清单在慢滴流上
        // 要等凑满 4KB/EOF/30 秒空闲超时才判定；另加
        // 时间阈值：距上次试解压 >200ms 且有新字节即
        // 重试，慢滴流小清单不被几何阈值拖住。
        let mut next_sniff_at = 1usize;
        let mut last_sniff_at: Option<tokio::time::Instant> = None;
        let mut last_sniff_len = 0usize;
        let decision = loop {
            // 无 CE 头但 gzip 魔数开头按 gzip 试解压判定。
            let eff_encoding =
                if sniff_encoding == ManifestEncoding::None && head.starts_with(&[0x1f, 0x8b]) {
                    ManifestEncoding::Gzip
                } else {
                    sniff_encoding.clone()
                };
            if eff_encoding != ManifestEncoding::None {
                let time_due = head.len() > last_sniff_len
                    && last_sniff_at.is_some_and(|at| at.elapsed() >= Duration::from_millis(200));
                if eof || head.len() >= next_sniff_at || time_due {
                    next_sniff_at = (head.len() * 2).max(head.len() + 4096);
                    last_sniff_at = Some(tokio::time::Instant::now());
                    last_sniff_len = head.len();
                    if let Some(d) = sniff_encoded_decision(&head, &eff_encoding, eof) {
                        break d;
                    }
                }
                // C44-L8：压缩 head 上限 256KB（配合 1MB
                // 解压输出上限，前导空白清单可判定）。
                if head.len() >= 256 * 1024 || eof {
                    break false;
                }
            } else {
                if let Some(d) = sniff_head_decision(&head, eof) {
                    break d;
                }
                if head.len() >= 1024 || eof {
                    break false;
                }
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(ApiError::new(
                    ErrorCode::SourceUnavailable,
                    "upstream read timed out",
                ));
            }
            match tokio::time::timeout(BODY_IDLE_TIMEOUT.min(remaining), resp.chunk()).await {
                Ok(Ok(Some(chunk))) => {
                    // A45-L12：head 入队前截断到判定上限
                    // +1——单 chunk 超大时 head 不再整块
                    // 越过 256KB/1024 上限驻留（prefix
                    // 仍保留完整 chunk 供透传拼接）。
                    let head_cap: usize = if sniff_encoding == ManifestEncoding::None
                        && !head.starts_with(&[0x1f, 0x8b])
                        && !chunk.starts_with(&[0x1f, 0x8b])
                    {
                        1025
                    } else {
                        256 * 1024 + 1
                    };
                    let take = head_cap.saturating_sub(head.len()).min(chunk.len());
                    head.extend_from_slice(&chunk[..take]);
                    prefix.push(chunk);
                }
                Ok(Ok(None)) => eof = true,
                _ => {
                    return Err(ApiError::new(
                        ErrorCode::SourceUnavailable,
                        "upstream read failed",
                    ))
                }
            }
        };
        // 嗅探判定完成：fetch 许可释放（确认清单后由
        // 读体槽快速失败口径接管，见下）。
        drop(fetch_permit.take());
        if decision {
            // Range 只拿到部分清单：不透传半截/不改写残缺。
            if has_range
                && status == StatusCode::PARTIAL_CONTENT
                && !content_range_is_full(resp.headers().get(header::CONTENT_RANGE))
            {
                return Err(ApiError::new(
                    ErrorCode::SourceUnavailable,
                    "upstream manifest range not supported",
                ));
            }
            if resp
                .content_length()
                .is_some_and(|n| n > MANIFEST_MAX_BYTES as u64)
            {
                return Err(ApiError::new(
                    ErrorCode::SourceUnavailable,
                    "upstream manifest too large",
                ));
            }
            // C37-M1/C42-M3：槽持有到改写结束；嗅探路径
            // 快速取槽，忙即 429 不持连接久等。
            if sniff_slot.is_none() {
                sniff_slot = Some(acquire_manifest_slot_fast(deadline).await?);
            }
            // A45-L12：head 可能被截断到判定上限，确认
            // 清单后从 prefix 完整 chunk 重组已读字节，
            // 不丢单 chunk 超上限的中间部分。
            let prefix_len: usize = prefix.iter().map(|c| c.len()).sum();
            if prefix_len > MANIFEST_MAX_BYTES {
                return Err(ApiError::new(
                    ErrorCode::SourceUnavailable,
                    "upstream response too large",
                ));
            }
            let mut bytes = Vec::with_capacity(prefix_len);
            for chunk in prefix.drain(..) {
                bytes.extend_from_slice(&chunk);
            }
            drop(head);
            loop {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    return Err(ApiError::new(
                        ErrorCode::SourceUnavailable,
                        "upstream read timed out",
                    ));
                }
                match tokio::time::timeout(BODY_IDLE_TIMEOUT.min(remaining), resp.chunk()).await {
                    Ok(Ok(Some(chunk))) => {
                        if bytes.len() + chunk.len() > MANIFEST_MAX_BYTES {
                            return Err(ApiError::new(
                                ErrorCode::SourceUnavailable,
                                "upstream response too large",
                            ));
                        }
                        bytes.extend_from_slice(&chunk);
                    }
                    Ok(Ok(None)) => break,
                    _ => {
                        return Err(ApiError::new(
                            ErrorCode::SourceUnavailable,
                            "upstream read failed",
                        ))
                    }
                }
            }
            let encoded =
                sniff_encoding != ManifestEncoding::None || bytes.starts_with(&[0x1f, 0x8b]);
            if encoded || looks_like_hls_body(&bytes) {
                // 编码体交变体段解压后判 HLS（非 HLS 下发
                // 解压字节）；明文须过全量确认。
                sniffed_manifest = Some(bytes);
                prefix.clear();
            } else {
                // 首行像清单但无标签/URI 行——按真分片透传
                // 已读全量，不改写断播；释放槽。
                prefix = vec![Bytes::from(bytes)];
                sniff_slot = None;
            }
        }
    }
    // 变体清单经 seg 拉取时二次改写：内部地址全换签名地址，不下发上游相对地址。
    if status.is_success() && (manifest_hint || sniffed_manifest.is_some()) {
        // C42-L9：Range 部分清单不改写不透传（hint 路径）。
        if has_range
            && status == StatusCode::PARTIAL_CONTENT
            && !content_range_is_full(resp.headers().get(header::CONTENT_RANGE))
        {
            return Err(ApiError::new(
                ErrorCode::SourceUnavailable,
                "upstream manifest range not supported",
            ));
        }
        // C32-L5：变体清单先读体+改写成功再扣费——旧版先
        // 扣费后读体，读体/改写失败用户已付费无内容。
        // C35-M2：队列槽读体、读完取改写许可。
        let encoding = manifest_encoding(&resp);
        // C37-M1：嗅探路径的槽直接沿用持有到改写结束，
        // 不释放重取；hint 路径在此取槽。
        let _slot = match sniff_slot {
            Some(slot) => slot,
            None => acquire_manifest_slot(deadline).await?,
        };
        let bytes = match sniffed_manifest {
            Some(bytes) => bytes,
            None => read_capped(resp, MANIFEST_MAX_BYTES, deadline).await?,
        };
        let permit = acquire_rewrite_permit(deadline).await?;
        // v0.1.18（G4）：嵌套变体清单二次改写同样用钳制后的
        // segment_exp（与顶层清单一致），不用原始 q.exp。
        // C-M6：解压+改写 blocking + 共享 deadline。
        let segment_exp = clamp_segment_exp(q.exp, now.timestamp());
        let (bytes, rewritten) = decompress_rewrite_blocking(
            bytes,
            encoding,
            final_url.clone(),
            &state,
            &lease,
            segment_exp,
            deadline,
            permit,
        )
        .await?;
        // A35-L8：变体清单同款——拉取期间改 Token 时
        // 子分片已签旧版本，扣费前整单 401，不为死
        // 清单扣费。
        load_playable_account(&state, q.u, q.v).await?;
        // 改写成功才扣费（扣费失败不下发清单）。
        charge_first_segment(&state, &lease, &headers, peer, now).await?;
        let _ = state
            .store
            .touch_playback_lease(&lease.instance_uid, now)
            .await;
        if let Some(rewritten) = rewritten {
            return Ok(Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/vnd.apple.mpegurl")
                .header(header::CACHE_CONTROL, "no-store")
                .header("referrer-policy", "no-referrer")
                .header("x-content-type-options", "nosniff")
                .header(header::CONTENT_SECURITY_POLICY, "sandbox")
                .body(axum::body::Body::from(rewritten))
                .unwrap());
        }
        return Ok(Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::CACHE_CONTROL, "no-store")
            .header("x-content-type-options", "nosniff")
            .header(header::CONTENT_SECURITY_POLICY, "sandbox")
            .body(axum::body::Body::from(bytes))
            .unwrap());
    }
    // 透传路径释放清单槽（hint 误判/嗅探未确认时不占槽流式）。
    drop(sniff_slot);
    // 上游 2xx 才扣；非 2xx 原样透传状态且不扣。扣费失败不送分片。
    if status.is_success() {
        charge_first_segment(&state, &lease, &headers, peer, now).await?;
        let _ = state
            .store
            .touch_playback_lease(&lease.instance_uid, now)
            .await;
    }
    // 低2：上游强行 gzip/deflate 的分片透传 Content-Encoding。
    // C32-L6：多值/带空白的 Content-Encoding 规范化后
    // 透传（旧版精确匹配失败即剥头，浏览器按未压缩解码
    // 乱码）；含未知编码时不透传头也不下发误导。
    // C37-L2：多条 Content-Encoding 头合并规范化（同清单侧）。
    let content_encoding = {
        let joined = resp
            .headers()
            .get_all(header::CONTENT_ENCODING)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect::<Vec<_>>()
            .join(",");
        (!joined.is_empty()).then_some(joined)
    }
    .and_then(|v| {
        let tokens: Vec<String> = v
            .split(',')
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty() && t != "identity")
            .collect();
        if !tokens.is_empty()
            && tokens
                .iter()
                .all(|t| matches!(t.as_str(), "gzip" | "x-gzip" | "deflate" | "br"))
        {
            Some(tokens.join(", "))
        } else {
            None
        }
    });
    let content_length = resp.headers().get(header::CONTENT_LENGTH).cloned();
    let content_range = resp.headers().get(header::CONTENT_RANGE).cloned();
    let accept_ranges = resp.headers().get(header::ACCEPT_RANGES).cloned();
    // v0.1.17 空闲超时+256MB 上限；H-4 再加最大时长、许可持有
    // 与租约周期复核。
    // C35-L10：嗅探已读前缀拼回流头。
    let stream = segment_body_stream_guarded(
        futures_util::stream::iter(
            prefix
                .into_iter()
                .map(Ok::<Bytes, reqwest::Error>)
                .collect::<Vec<_>>(),
        )
        .chain(resp.bytes_stream()),
        SegmentStreamGuard {
            deadline: tokio::time::Instant::now() + SEGMENT_MAX_DURATION,
            _permits: Some(permits),
            lease_check: Some((
                state.clone(),
                lease.instance_uid.clone(),
                // A32-L10：长流上限与 SEGMENT_MAX_DURATION
                // 一致（15 分钟），不再被分片签名 exp（约
                // 5 分钟）误杀；吊销由 DB 租约复核兜底。
                now.timestamp() + SEGMENT_MAX_DURATION.as_secs() as i64,
            )),
            last_lease_check: tokio::time::Instant::now(),
            lease_check_failures: 0,
        },
    );
    let mut builder = Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store")
        .header("referrer-policy", "no-referrer")
        .header("x-content-type-options", "nosniff")
        .header(header::CONTENT_SECURITY_POLICY, "sandbox")
        .header(
            header::CONTENT_TYPE,
            safe_segment_content_type(raw_content_type.as_deref()),
        );
    if let Some(v) = content_length {
        builder = builder.header(header::CONTENT_LENGTH, v);
    }
    if let Some(v) = content_range {
        builder = builder.header(header::CONTENT_RANGE, v);
    }
    if let Some(v) = accept_ranges {
        builder = builder.header(header::ACCEPT_RANGES, v);
    }
    if let Some(v) = content_encoding {
        builder = builder.header(header::CONTENT_ENCODING, v);
    }
    Ok(builder.body(axum::body::Body::from_stream(stream)).unwrap())
}

/// 分片目标校验（中30，v0.1.26）：分片 host 放宽为公网校验——
/// 不再要求与频道主地址同 host/scheme/端口（异 CDN 域名可播），
/// 但 SSRF 逐跳校验不削弱：`resolve_checked_ip` 解析一次、全部
/// IP 须公网、返回固定用 IP。保留本函数供测试与预检，实际拉取
/// 在 `fetch_segment_checked` 内每跳重做同一校验。
#[cfg(test)]
async fn check_segment_target(target: &reqwest::Url) -> Result<(), ApiError> {
    iptv_core::resolve_checked_ip(target.as_str())
        .await
        .map(|_| ())
        .map_err(|_| ApiError::new(iptv_dto::ErrorCode::Forbidden, "segment host not allowed"))
}

/// N2：按校验过的 IP 建客户端（`ClientBuilder::resolve` 覆盖本次 DNS
/// 解析；字面 IP 主机无需固定，见 `pin_target`）。重定向目标 host
/// 不同故每跳新建。
/// v0.1.17：30 秒总超时改 `connect_timeout` 5 秒——读侧改空闲超时
///（`read_capped` / `segment_body_stream` 每 chunk 间 30 秒），
/// 总超时不再误杀慢速但持续出流的上游。
fn pinned_client(url: &reqwest::Url, ip: std::net::IpAddr) -> reqwest::Client {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(5))
        // H-4（v0.1.26）：read_timeout 30 秒——每次读操作空闲
        // 上限，与流层空闲超时同量级双保险。
        .read_timeout(BODY_IDLE_TIMEOUT)
        .user_agent(format!("Muse-IPTV/{}", iptv_core::VERSION))
        // M-E：强制直连，禁用环境代理（reqwest 默认读 http_proxy 等；
        // 走 CONNECT 隧道时 DNS 由代理做，`resolve` 的固定值不生效，
        // N2 的 TOCTOU 保护会被静默绕过）。上游只能经代理到达时走
        // 应用自身的订阅代理（`Subscription.proxyId`），不依赖环境代理。
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none());
    for (host, addr) in pin_targets(url, ip) {
        builder = builder.resolve(&host, addr);
    }
    builder.build().expect("http client")
}

/// 带逐跳分片校验的 GET（M17① + N2 + 中30）：每跳都重做 `resolve_checked_ip` 公网校验
///（解析一次、校验后返回固定用的 IP），再用 `pinned_client` 把连接固
/// 定到该 IP（不再二次解析，DNS 重绑定无窗口）；Range 头透传；3xx
/// 带 Location 时解析相对地址后继续，最多跟 3 跳。无 Location 的 3xx
/// 直接返回响应。
async fn fetch_segment_checked(
    upstream: &reqwest::Url,
    target: reqwest::Url,
    range: Option<header::HeaderValue>,
    src_headers: &[(String, String)],
    deadline: tokio::time::Instant,
) -> Result<(reqwest::Response, reqwest::Url), ApiError> {
    // 中30：源 headers 以主端点 origin 为准逐跳跨源剥离；
    // 每跳 resolve_checked_ip 公网校验+固定 IP（SSRF 不削弱，
    // 中1 再加自有地址封堵，见 ssrf::resolve_checked_ip）。
    let mut current = target;
    for _ in 0..=3 {
        // C32-L1：敏感端口封堵统一在 ssrf::resolve_checked_ip
        // （BLOCKED_PORTS 单份维护），此处不再重复一份表。
        // 中4：fetch 段总预算（DNS+等头+重定向）。
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(ApiError::new(
                iptv_dto::ErrorCode::SourceUnavailable,
                "upstream fetch timed out",
            ));
        }
        let ips = tokio::time::timeout(
            remaining.min(Duration::from_secs(iptv_core::DNS_TIMEOUT_SECS)),
            iptv_core::resolve_checked_ips(current.as_str()),
        )
        .await
        .map_err(|_| {
            ApiError::new(
                iptv_dto::ErrorCode::SourceUnavailable,
                "upstream fetch timed out",
            )
        })?
        .map_err(|_| ApiError::new(iptv_dto::ErrorCode::Forbidden, "segment host not allowed"))?;
        let hop_headers = headers_for_target(src_headers, upstream, &current);
        // C35-L4：连接失败回退其余已校验 IP。
        let resp = send_with_ip_fallback(
            &current,
            &ips,
            deadline,
            allow_timeout_fallback(&current, hop_headers.iter().map(|(n, _)| n.as_str())),
            |client| {
                let mut req = client
                    .get(current.clone())
                    .header(header::ACCEPT_ENCODING, "gzip, deflate");
                for (name, value) in &hop_headers {
                    req = req.header(name.as_str(), value.as_str());
                }
                if let Some(range) = &range {
                    req = req.header(header::RANGE, range.clone());
                }
                req
            },
        )
        .await?;
        if resp.status().is_redirection() {
            let Some(loc) = resp
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string())
            else {
                return Ok((resp, current));
            };
            let next = current.join(&loc).map_err(|_| {
                ApiError::new(iptv_dto::ErrorCode::SourceUnavailable, "bad redirect url")
            })?;
            if !redirect_allowed(
                &current,
                &next,
                hop_headers.iter().any(|(n, _)| {
                    is_sensitive_header(n)
                        || !is_cross_origin_safe_header(n)
                        || n.eq_ignore_ascii_case("referer")
                }),
            ) {
                return Err(ApiError::new(
                    iptv_dto::ErrorCode::SourceUnavailable,
                    "redirect downgrade with credentials refused",
                ));
            }
            // 低10：跨源重定向剥 userinfo。
            let mut next = next;
            if !same_origin(&current, &next) {
                let _ = next.set_username("");
                let _ = next.set_password(None);
            }
            current = next;
            continue;
        }
        return Ok((resp, current));
    }
    Err(ApiError::new(
        iptv_dto::ErrorCode::SourceUnavailable,
        "too many redirects",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// 起一个本地 HTTP stub：每个连接读到请求头结束（`\r\n\r\n`）后
    /// 回固定响应并关闭连接。返回监听地址。
    async fn spawn_stub(ip: std::net::IpAddr, response: String) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind((ip, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let response = response.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let mut req = Vec::new();
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                req.extend_from_slice(&buf[..n]);
                                if req.windows(4).any(|w| w == b"\r\n\r\n") {
                                    break;
                                }
                            }
                        }
                    }
                    let _ = sock.write_all(response.as_bytes()).await;
                });
            }
        });
        addr
    }

    fn http_ok(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        )
    }

    /// 分片 302 专用 stub：`/seg0.ts` → 302 到同端口相对路径
    /// `/seg1.ts`，`/seg1.ts` → 200。跨端口重定向本就被 M17③ 的
    /// 端口一致规则拒绝，故测例只覆盖同端口跳。
    async fn spawn_segment_redirect_stub(ip: std::net::IpAddr) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind((ip, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let mut req = Vec::new();
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                req.extend_from_slice(&buf[..n]);
                                if req.windows(4).any(|w| w == b"\r\n\r\n") {
                                    break;
                                }
                            }
                        }
                    }
                    let text = String::from_utf8_lossy(&req);
                    let path = text
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("");
                    let resp = if path == "/seg0.ts" {
                        "HTTP/1.1 302 Found\r\nLocation: /seg1.ts\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    } else {
                        http_ok("redirect-ok")
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        addr
    }

    /// 进程环境变量（代理开关/NO_PROXY）是全局共享的：改动它们的测试
    /// 必须串行，否则一个测试恢复环境变量会关掉另一个正在跑的测试的
    /// 开关（M-E 回归测试引入第二个 `TestSwitchGuard` 使用方后，
    /// `fetch_checked_and_segment_loopback` 在并行跑时可能被关开关，
    /// 实测在 worker 同款测试上撞上）。持锁的测试全程独占环境变量。
    static ENV_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// 测试开关的 RAII 守卫：`IPTV_TEST_ALLOW_PRIVATE_UPSTREAMS` 是进
    /// 程环境变量，测试 panic 时也要恢复，避免污染同进程其他测试。
    struct TestSwitchGuard {
        prev: Option<String>,
    }

    impl TestSwitchGuard {
        fn set() -> Self {
            let prev = std::env::var("IPTV_TEST_ALLOW_PRIVATE_UPSTREAMS").ok();
            std::env::set_var("IPTV_TEST_ALLOW_PRIVATE_UPSTREAMS", "1");
            Self { prev }
        }
    }

    impl Drop for TestSwitchGuard {
        fn drop(&mut self) {
            match &self.prev {
                Some(v) => std::env::set_var("IPTV_TEST_ALLOW_PRIVATE_UPSTREAMS", v),
                None => std::env::remove_var("IPTV_TEST_ALLOW_PRIVATE_UPSTREAMS"),
            }
        }
    }

    /// 把域名追加进 `NO_PROXY`/`no_proxy` 的 RAII 守卫（只追加已有
    /// 值、不替换，drop 时恢复原值）。reqwest 在 `Client::build` 时
    /// 读代理环境变量，守卫须在建客户端之前生效。
    struct NoProxyGuard {
        prev_upper: Option<String>,
        prev_lower: Option<String>,
    }

    impl NoProxyGuard {
        fn append(domain: &str) -> Self {
            let prev_upper = std::env::var("NO_PROXY").ok();
            let prev_lower = std::env::var("no_proxy").ok();
            let add = |prev: &Option<String>| match prev {
                Some(v) if !v.is_empty() => format!("{v},{domain}"),
                _ => domain.to_string(),
            };
            std::env::set_var("NO_PROXY", add(&prev_upper));
            std::env::set_var("no_proxy", add(&prev_lower));
            Self {
                prev_upper,
                prev_lower,
            }
        }
    }

    impl Drop for NoProxyGuard {
        fn drop(&mut self) {
            match &self.prev_upper {
                Some(v) => std::env::set_var("NO_PROXY", v),
                None => std::env::remove_var("NO_PROXY"),
            }
            match &self.prev_lower {
                Some(v) => std::env::set_var("no_proxy", v),
                None => std::env::remove_var("no_proxy"),
            }
        }
    }

    /// N2 核心行为：固定后的客户端实际连向校验过的 IP。
    /// `pinned.test` 在 DNS 里不存在：未经固定的请求必然失败；固定
    /// 到回环 stub 的 IP 后，请求必须打到本地 stub——证明
    /// `ClientBuilder::resolve` 的覆盖真的生效，而不是又走了一次 DNS。
    /// 注意：沙箱设了出口代理环境变量（`http_proxy` 等），reqwest
    /// 默认会走代理——`pinned.test` 不在 `NO_PROXY` 里时请求根本到
    /// 不了本地 stub。测试内把该域名追加进 `NO_PROXY`/`no_proxy`
    /// （只追加、不替换已有项，同进程并行的其他测试不受影响）。
    #[tokio::test]
    async fn pinned_client_connects_to_validated_ip() {
        let _env = ENV_TEST_LOCK.lock().await;
        let _no_proxy = NoProxyGuard::append("pinned.test");
        let loopback = std::net::IpAddr::from([127, 0, 0, 1]);
        let addr = spawn_stub(loopback, http_ok("pinned-ok")).await;
        let url = reqwest::Url::parse(&format!("http://pinned.test:{}/x", addr.port())).unwrap();
        let client = pinned_client(&url, addr.ip());
        let resp = client.get(url).send().await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "pinned-ok");
    }

    /// M-E 回归测试用的最小 CONNECT 代理 stub：监听回环地址；收到
    /// `CONNECT host:port` 后记下目标、回 `200` 并把字节流中继到真实
    /// 目标（于是即使同进程并行测试的请求误走本代理也能正常完成，
    /// 只影响 CONNECT 记录的断言本身）。
    async fn spawn_connect_recorder() -> (std::net::SocketAddr, Arc<std::sync::Mutex<Vec<String>>>)
    {
        let listener = tokio::net::TcpListener::bind((std::net::IpAddr::from([127, 0, 0, 1]), 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let targets: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = targets.clone();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let seen = seen.clone();
                tokio::spawn(async move {
                    handle_proxy_conn(sock, seen).await;
                });
            }
        });
        (addr, targets)
    }

    async fn handle_proxy_conn(
        mut sock: tokio::net::TcpStream,
        seen: Arc<std::sync::Mutex<Vec<String>>>,
    ) {
        let mut buf = [0u8; 4096];
        let mut req = Vec::new();
        loop {
            match sock.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    req.extend_from_slice(&buf[..n]);
                    if req.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
            }
        }
        let text = String::from_utf8_lossy(&req);
        let first = text.lines().next().unwrap_or("");
        let mut parts = first.split_whitespace();
        if parts.next() != Some("CONNECT") {
            // 非 CONNECT（绝对形式 GET 等）：直接关闭，调用方会报错。
            return;
        }
        let Some(target) = parts.next().map(|s| s.to_string()) else {
            return;
        };
        seen.lock().unwrap().push(target.clone());
        let Ok(mut upstream) = tokio::net::TcpStream::connect(target.as_str()).await else {
            let _ = sock
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return;
        };
        if sock
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }
        let _ = tokio::io::copy_bidirectional(&mut sock, &mut upstream).await;
    }

    /// M-E 回归测试用的代理环境守卫：把 `http_proxy`/`https_proxy`
    ///（大小写与 `ALL_PROXY`）指向记录 CONNECT 的 stub，并把 `NO_PROXY`
    /// 置空（沙箱默认 `NO_PROXY` 含 127.0.0.1，否则回环目标会绕过代理、
    /// 测不到 CONNECT）。drop 时恢复原值。
    struct HttpProxyGuard {
        prev: Vec<(&'static str, Option<String>)>,
    }

    impl HttpProxyGuard {
        fn set(proxy_addr: std::net::SocketAddr) -> Self {
            const KEYS: [&str; 8] = [
                "http_proxy",
                "https_proxy",
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
                "all_proxy",
                "NO_PROXY",
                "no_proxy",
            ];
            let proxy_url = format!("http://127.0.0.1:{}/", proxy_addr.port());
            let mut prev = Vec::new();
            for k in KEYS {
                prev.push((k, std::env::var(k).ok()));
                let v = if k == "NO_PROXY" || k == "no_proxy" {
                    String::new()
                } else {
                    proxy_url.clone()
                };
                std::env::set_var(k, v);
            }
            Self { prev }
        }
    }

    impl Drop for HttpProxyGuard {
        fn drop(&mut self) {
            for (k, v) in &self.prev {
                match v {
                    Some(v) => std::env::set_var(k, v),
                    None => std::env::remove_var(k),
                }
            }
        }
    }

    /// M-E 回归：`http_proxy` 已设置时，清单/分片拉取仍直连校验过的 IP，
    /// 不向代理发 `CONNECT`。目标为回环 stub（开关放行私网 IP）；代理
    /// stub 记录 CONNECT 目标并中继——修复前会记录到
    /// `CONNECT 127.0.0.1:<port>`，修复后记录为空且响应仍为直连内容。
    #[tokio::test]
    async fn pinned_client_ignores_http_proxy() {
        let _env = ENV_TEST_LOCK.lock().await;
        let _switch = TestSwitchGuard::set();
        let v4 = std::net::IpAddr::from([127, 0, 0, 1]);
        let addr = spawn_stub(v4, http_ok("segment-ok")).await;
        let (proxy_addr, connects) = spawn_connect_recorder().await;
        let _proxy = HttpProxyGuard::set(proxy_addr);
        let target = format!("127.0.0.1:{}", addr.port());

        // 清单拉取（`fetch_checked` → `pinned_client`）。
        let manifest = format!("http://127.0.0.1:{}/live.m3u8", addr.port());
        let (resp, _final) = fetch_checked(
            &manifest,
            &reqwest::Url::parse(&manifest).unwrap(),
            &[],
            tokio::time::Instant::now() + MANIFEST_TOTAL_BUDGET,
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "segment-ok");

        // 分片拉取（`fetch_segment_checked` → `pinned_client`）。
        let upstream = reqwest::Url::parse(&manifest).unwrap();
        let seg =
            reqwest::Url::parse(&format!("http://127.0.0.1:{}/seg0.ts", addr.port())).unwrap();
        assert!(check_segment_target(&seg).await.is_ok());
        let (resp, _final) = fetch_segment_checked(
            &upstream,
            seg,
            None,
            &[],
            tokio::time::Instant::now() + MANIFEST_TOTAL_BUDGET,
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "segment-ok");

        let seen = connects.lock().unwrap();
        assert!(
            !seen.iter().any(|t| t == &target),
            "pinned client must connect directly, but proxy saw CONNECT: {seen:?}"
        );
    }

    /// N2 接线：清单拉取与分片拉取都走“解析+校验+固定”全程，且开关
    /// 语义不变。同一测试函数内顺序执行各阶段，避免多测试并行改进
    /// 程环境变量竞态：① 开关开时清单拉取成功；② 同 host 分片拉取
    /// 成功（`check_segment_target` 的委托也一并覆盖）；③ 分片 302
    /// 跳到另一回环端口，逐跳重新固定后终点可达；④ 开关关时清单与
    /// 分片目标双双被拒。
    #[tokio::test]
    async fn fetch_checked_and_segment_loopback() {
        let _env = ENV_TEST_LOCK.lock().await;
        let v4 = std::net::IpAddr::from([127, 0, 0, 1]);
        let _guard = TestSwitchGuard::set();

        // ① 清单拉取成功。
        let addr = spawn_stub(v4, http_ok("manifest-ok")).await;
        let manifest = format!("http://127.0.0.1:{}/live.m3u8", addr.port());
        let (resp, _final) = fetch_checked(
            &manifest,
            &reqwest::Url::parse(&manifest).unwrap(),
            &[],
            tokio::time::Instant::now() + MANIFEST_TOTAL_BUDGET,
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "manifest-ok");

        // ② 分片拉取成功（上游与目标同 host/scheme/端口）。
        let seg_addr = spawn_stub(v4, http_ok("segment-ok")).await;
        let upstream =
            reqwest::Url::parse(&format!("http://127.0.0.1:{}/live.m3u8", seg_addr.port()))
                .unwrap();
        let target =
            reqwest::Url::parse(&format!("http://127.0.0.1:{}/seg0.ts", seg_addr.port())).unwrap();
        assert!(check_segment_target(&target).await.is_ok());
        let (resp, _final) = fetch_segment_checked(
            &upstream,
            target,
            None,
            &[],
            tokio::time::Instant::now() + MANIFEST_TOTAL_BUDGET,
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "segment-ok");
        // 中30（v0.1.26）：目标 host 与上游不一致放宽（异 CDN
        // 可播），开关开时私网也放行；开关关时私网仍拒绝（见 ④）。
        let other =
            reqwest::Url::parse(&format!("http://127.0.0.2:{}/seg0.ts", seg_addr.port())).unwrap();
        assert!(check_segment_target(&other).await.is_ok());

        // ③ 分片 302 跳到同端口另一路径：每跳重新解析+校验+固定。
        // 中30 后跨端口重定向同样逐跳公网校验；测例用同端口跳。
        let redir_addr = spawn_segment_redirect_stub(v4).await;
        let upstream2 =
            reqwest::Url::parse(&format!("http://127.0.0.1:{}/live.m3u8", redir_addr.port()))
                .unwrap();
        let target2 =
            reqwest::Url::parse(&format!("http://127.0.0.1:{}/seg0.ts", redir_addr.port()))
                .unwrap();
        let (resp, _final) = fetch_segment_checked(
            &upstream2,
            target2,
            None,
            &[],
            tokio::time::Instant::now() + MANIFEST_TOTAL_BUDGET,
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "redirect-ok");

        // ④ 开关关时清单与分片目标双双被拒（开关只放行 IP 段）。
        drop(_guard);
        assert!(fetch_checked(
            &manifest,
            &reqwest::Url::parse(&manifest).unwrap(),
            &[],
            tokio::time::Instant::now() + MANIFEST_TOTAL_BUDGET
        )
        .await
        .is_err());
        assert!(check_segment_target(&upstream).await.is_err());
    }
    #[test]
    fn manifest_response_detection() {
        // C35-L10：后缀/中段/CT 扩面；无标识靠嗅探不在此判。
        let u = |s: &str| reqwest::Url::parse(s).unwrap();
        assert!(is_manifest_response(&u("http://x.example/live.m3u8"), None));
        assert!(is_manifest_response(&u("http://x.example/live.m3u"), None));
        assert!(is_manifest_response(
            &u("http://x.example/a.m3u8/seg"),
            None
        ));
        assert!(is_manifest_response(
            &u("http://x.example/live/123"),
            Some("application/vnd.apple.mpegurl")
        ));
        assert!(!is_manifest_response(
            &u("http://x.example/live/123"),
            Some("video/mp2t")
        ));
    }

    #[test]
    fn sniff_decision_and_body_confirmation() {
        // C37-L1：前导空行/BOM/分片到达不误判；evil 后缀拒绝。
        assert_eq!(
            sniff_head_decision(b"\n\n#EXTM3U\n#EXT-X-VERSION:3", false),
            Some(true)
        );
        assert_eq!(
            sniff_head_decision(b"\xef\xbb\xbf#EXTM3U\r\n", false),
            Some(true)
        );
        assert_eq!(sniff_head_decision(b"#EXT", false), None);
        assert_eq!(sniff_head_decision(b"#EXTM3U", false), None);
        assert_eq!(sniff_head_decision(b"#EXTM3Uevil\n", false), Some(false));
        assert_eq!(sniff_head_decision(b"\x47\x40\x11\x10", false), Some(false));
        assert_eq!(sniff_head_decision(b"", true), Some(false));
        // 全量确认须有 #EXT 标签或 URI 行。
        assert!(looks_like_hls_body(
            b"#EXTM3U\n#EXT-X-TARGETDURATION:6\nseg.ts\n"
        ));
        // C42-L9：无 #EXT 标签的极简清单（URI 行）也确认。
        assert!(looks_like_hls_body(b"#EXTM3U\nseg.ts\n"));
        assert!(!looks_like_hls_body(b"#EXTM3U\n"));
    }

    #[test]
    fn sniff_range_and_gzip_head_helpers() {
        // C42-L9：Range-from-0 / Content-Range 全量判定。
        let hv = |v: &str| header::HeaderValue::from_str(v).unwrap();
        assert!(range_starts_at_zero(Some(&hv("bytes=0-"))));
        assert!(range_starts_at_zero(Some(&hv("bytes=0-1023"))));
        assert!(!range_starts_at_zero(Some(&hv("bytes=1024-"))));
        assert!(!range_starts_at_zero(None));
        assert!(content_range_is_full(Some(&hv("bytes 0-99/100"))));
        assert!(!content_range_is_full(Some(&hv("bytes 0-49/100"))));
        assert!(!content_range_is_full(Some(&hv("bytes 50-99/100"))));
        // gzip 首部试解压：截断的 gzip 流也能判首行。
        use std::io::Write as _;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(b"#EXTM3U\n#EXT-X-TARGETDURATION:6\nseg.ts\n")
            .unwrap();
        let gz = enc.finish().unwrap();
        let head = decompress_head(&gz[..gz.len() / 2], &ManifestEncoding::Gzip);
        assert_eq!(sniff_head_decision(&head, false), Some(true));
        // C42-L8：带 query/凭证不允许头超时换 IP 重发。
        let plain = reqwest::Url::parse("https://cdn.example.com/seg.ts").unwrap();
        assert!(allow_timeout_fallback(&plain, std::iter::empty()));
        let tokened = reqwest::Url::parse("https://cdn.example.com/seg.ts?token=abc").unwrap();
        assert!(!allow_timeout_fallback(&tokened, std::iter::empty()));
        assert!(!allow_timeout_fallback(
            &plain,
            std::iter::once("Authorization")
        ));
        // A45-L13/C45-L7：path token 段形态（percent 编码
        // base64、短高熵）禁重发；静态段豁免。
        for url in [
            "https://cdn.example.com/Ab3%2BxY9kLm2Qp7/seg.ts",
            "https://cdn.example.com/aB3xY9kLm2Qp7R4s/seg.ts",
        ] {
            let u = reqwest::Url::parse(url).unwrap();
            assert!(!allow_timeout_fallback(&u, std::iter::empty()), "{url}");
        }
        let live = reqwest::Url::parse("https://cdn.example.com/live/index.m3u8").unwrap();
        assert!(allow_timeout_fallback(&live, std::iter::empty()));
    }

    #[test]
    fn segment_content_type_whitelist() {
        assert_eq!(
            safe_segment_content_type(Some("text/html; charset=utf-8")),
            "application/octet-stream"
        );
        assert_eq!(safe_segment_content_type(Some("video/mp2t")), "video/mp2t");
        assert_eq!(safe_segment_content_type(Some("audio/aac")), "audio/aac");
        assert_eq!(safe_segment_content_type(None), "application/octet-stream");
        assert_eq!(
            safe_segment_content_type(Some("image/svg+xml")),
            "application/octet-stream"
        );
    }

    #[test]
    fn rewrite_all_uri_attrs() {
        let base = reqwest::Url::parse("https://cdn.example.com/live/master.m3u8").unwrap();
        let body = "#EXTM3U\n#EXT-X-MEDIA:TYPE=AUDIO,URI=\"audio.m3u8\",GROUP-ID=\"a\"\n#EXT-X-PART:DURATION=1,URI=\"part1.m4s\"\n#EXT-X-KEY:METHOD=AES-128,URI=\"key.bin\",IV=0x1\n#EXT-X-STREAM-INF:BANDWIDTH=1\nvariant.m3u8\nseg.ts\n";
        let out =
            rewrite_manifest_with(body, &base, None, |abs| format!("/p/seg?url={abs}")).unwrap();
        assert!(
            out.contains("/p/seg?url=https://cdn.example.com/live/audio.m3u8"),
            "{out}"
        );
        assert!(
            out.contains("/p/seg?url=https://cdn.example.com/live/part1.m4s"),
            "{out}"
        );
        assert!(
            out.contains("/p/seg?url=https://cdn.example.com/live/key.bin"),
            "{out}"
        );
        assert!(
            out.contains("/p/seg?url=https://cdn.example.com/live/variant.m3u8"),
            "{out}"
        );
        assert!(
            out.contains("/p/seg?url=https://cdn.example.com/live/seg.ts"),
            "{out}"
        );
        assert!(!out.contains("URI=\"audio.m3u8\""), "{out}");
    }

    #[test]
    fn rewrite_manifest_caps_lines_and_output() {
        // H-2（v0.1.26）：行数超限与输出超限都拒绝改写。
        let base = reqwest::Url::parse("https://cdn.example.com/live/master.m3u8").unwrap();
        let many_lines = "#EXTM3U\n".to_string() + &"a\n".repeat(MANIFEST_MAX_LINES + 1);
        assert!(rewrite_manifest_with(&many_lines, &base, None, |abs| abs.to_string()).is_err());
        // 每行签名膨胀到约 400 字节，10 万行内输出先超 32MB。
        let body = "#EXTM3U\n".to_string() + &"seg.ts\n".repeat(90_000);
        let sign = |_abs: &str| format!("/p/seg?t={}", "x".repeat(400));
        assert!(rewrite_manifest_with(&body, &base, None, sign).is_err());
        assert!(is_hls_manifest("#EXTM3U\n#EXTINF:1,\na.ts\n"));
        assert!(is_hls_manifest("\u{feff}#EXTM3U\n"));
        assert!(!is_hls_manifest("<html>not a manifest</html>"));
        assert!(!is_hls_manifest(""));
    }

    #[test]
    fn source_headers_validation_and_cross_origin_strip() {
        // 中30：hop-by-hop/CRLF/超量拒绝；跨源只留安全名单。
        assert!(
            validate_http_headers(&serde_json::json!({"Referer": "https://a.example/"})).is_ok()
        );
        assert!(validate_http_headers(&serde_json::json!({"Host": "evil"})).is_err());
        assert!(validate_http_headers(&serde_json::json!({"X-A": "b\r\nInjected: 1"})).is_err());
        assert!(validate_http_headers(&serde_json::json!({"X-A": 1})).is_err());
        let headers = vec![
            ("Referer".to_string(), "https://a.example/".to_string()),
            ("X-Custom-Token".to_string(), "secret".to_string()),
            ("Authorization".to_string(), "Bearer x".to_string()),
        ];
        let origin = reqwest::Url::parse("https://a.example/live.m3u8").unwrap();
        let same = reqwest::Url::parse("https://a.example/seg.ts").unwrap();
        assert_eq!(headers_for_target(&headers, &origin, &same).len(), 3);
        let cross = reqwest::Url::parse("https://cdn.other.example/seg.ts").unwrap();
        let kept = headers_for_target(&headers, &origin, &cross);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].0, "Referer");
    }

    #[test]
    fn clamp_segment_exp_vectors() {
        // v0.1.18（G4）：嵌套变体清单改写与顶层清单共用同一钳制——
        // 长 exp 钳到 now+300，短 exp 原样保留，边界值不变。
        assert_eq!(
            clamp_segment_exp(1_700_000_000, 1_699_999_000),
            1_699_999_300
        );
        assert_eq!(
            clamp_segment_exp(1_699_999_100, 1_699_999_000),
            1_699_999_100
        );
        assert_eq!(
            clamp_segment_exp(1_699_999_300, 1_699_999_000),
            1_699_999_300
        );
        assert_eq!(clamp_segment_exp(0, 1_699_999_000), 0);
    }

    #[test]
    fn segment_cap_add_vectors() {
        // v0.1.17：分片 256MB 单请求上限（纯函数级）。
        assert_eq!(segment_cap_add(0, 1024), Some(1024));
        assert_eq!(
            segment_cap_add(SEGMENT_MAX_BYTES - 1, 1),
            Some(SEGMENT_MAX_BYTES)
        );
        assert_eq!(segment_cap_add(SEGMENT_MAX_BYTES, 1), None);
        assert_eq!(segment_cap_add(SEGMENT_MAX_BYTES - 10, 11), None);
        assert_eq!(segment_cap_add(u64::MAX, 1), None);
    }

    #[tokio::test]
    async fn segment_body_stream_caps_at_256mb() {
        // v0.1.17：累计超 256MB 的流以一次 Err 终止后结束，不再继续出数据。
        let chunks: Vec<Result<Bytes, std::io::Error>> = vec![
            Ok(Bytes::from(vec![0u8; 200 * 1024 * 1024])),
            Ok(Bytes::from(vec![0u8; 100 * 1024 * 1024])),
            Ok(Bytes::from_static(b"tail")),
        ];
        let stream = segment_body_stream(futures_util::stream::iter(chunks));
        let items: Vec<_> = stream.collect().await;
        assert_eq!(items.len(), 2, "首 chunk 正常 + 一次超限 Err 后结束");
        assert!(items[0].is_ok());
        assert!(items[1].is_err());
        assert!(items[1].as_ref().unwrap_err().to_string().contains("256MB"));
    }

    #[tokio::test]
    async fn segment_body_stream_passes_through_small_stream() {
        let chunks: Vec<Result<Bytes, std::io::Error>> =
            vec![Ok(Bytes::from_static(b"a")), Ok(Bytes::from_static(b"b"))];
        let stream = segment_body_stream(futures_util::stream::iter(chunks));
        let items: Vec<_> = stream.collect().await;
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].as_ref().unwrap().as_ref(), b"a");
        assert_eq!(items[1].as_ref().unwrap().as_ref(), b"b");
    }
}
