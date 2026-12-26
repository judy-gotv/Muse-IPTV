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
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use bytes::Bytes;
use chrono::Utc;
use futures_util::{Stream, StreamExt};
use iptv_core::{
    decrypt_segment_token, pin_target, redirect_allowed, resolve_checked_ip, resolve_segment_ip,
    sign_segment_url, verify_segment_url, verify_user_play_url,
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

async fn ensure_public_channel(state: &Arc<AppState>, channel_id: i64) -> Result<(), ApiError> {
    state
        .store
        .get_public_channel(channel_id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "channel not found"))?;
    Ok(())
}

async fn primary_url(state: &Arc<AppState>, channel_id: i64) -> Result<String, ApiError> {
    ensure_public_channel(state, channel_id).await?;
    let endpoints = state
        .store
        .list_endpoints(channel_id)
        .await
        .map_err(ApiError::from)?;
    endpoints
        .into_iter()
        .find(|e| e.is_primary)
        .map(|e| e.url)
        .ok_or_else(|| {
            ApiError::new(
                iptv_dto::ErrorCode::SourceUnavailable,
                "no playable endpoint",
            )
        })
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
    let ip_for_preauth = crate::client_ip(&headers, None).unwrap_or_else(|| "unknown".to_string());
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
    ensure_public_channel(&state, channel_id).await?;
    // v0.1.17：清单限流（用户+IP，600/分钟）——签名/鉴权之后、建租约
    // （扣费前）之前；超限返回 42903。
    let ip_for_limit = crate::client_ip(&headers, None).unwrap_or_else(|| "unknown".to_string());
    crate::check_playback_limit(
        &state.manifest_limiter,
        &format!("manifest:{}:{ip_for_limit}", q.u),
    )?;
    let fingerprint = crate::client_fingerprint(&headers, None);
    let ip = crate::client_ip(&headers, None);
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
    let upstream = primary_url(&state, channel_id).await?;
    let (resp, final_url) = fetch_checked(&upstream).await?;
    if !resp.status().is_success() {
        return Err(ApiError::new(
            ErrorCode::SourceUnavailable,
            "upstream manifest unavailable",
        ));
    }
    let bytes = read_capped(resp, MANIFEST_MAX_BYTES).await?;
    let body = String::from_utf8_lossy(&bytes).into_owned();
    let base = reqwest::Url::parse(&final_url)
        .map_err(|_| ApiError::new(iptv_dto::ErrorCode::SourceUnavailable, "bad upstream url"))?;
    // v0.1.17：分片签名有效期取 min（播放地址 exp，now+300）——旧
    // `max` 会把过期地址的有效期反向延长到 now+300 之外。
    let segment_exp = clamp_segment_exp(q.exp, now.timestamp());
    let rewritten = rewrite_manifest(&body, &base, &state, &lease, segment_exp);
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

/// 上游清单单响应上限（M4）。清单本身很小，20 MB 是安全兜底。
const MANIFEST_MAX_BYTES: usize = 20 * 1024 * 1024;

/// 带逐跳 SSRF 校验的 GET（M17①② + N2）：每跳先 `resolve_checked_ip`
///（解析一次、校验该组 IP 后取其中一个），再用 `pinned_client` 把连
/// 接固定到该 IP（`ClientBuilder::resolve` 覆盖本次解析，reqwest 不再
/// 二次解析同一主机名，DNS 重绑定无窗口；TLS SNI/Host 仍用原主机名）；
/// 3xx 带 Location 时解析相对地址后继续，最多跟 3 跳。无 Location 的
/// 3xx 直接返回响应。客户端每跳新建：重定向目标 host 不同，固定值也
/// 不同。重定向仍手动跟（Policy::none）：`Policy::limited` 只限跳数，
/// 302 跳到内网仍会被跟进。
async fn fetch_checked(url: &str) -> Result<(reqwest::Response, String), ApiError> {
    let mut current = url.to_string();
    for _ in 0..=3 {
        let ip = resolve_checked_ip(&current).await.map_err(|_| {
            ApiError::new(iptv_dto::ErrorCode::Forbidden, "upstream url not allowed")
        })?;
        let parsed = reqwest::Url::parse(&current).map_err(|_| {
            ApiError::new(iptv_dto::ErrorCode::SourceUnavailable, "bad upstream url")
        })?;
        let client = pinned_client(&parsed, ip);
        let resp = client.get(&current).send().await.map_err(|_| {
            ApiError::new(
                iptv_dto::ErrorCode::SourceUnavailable,
                "upstream fetch failed",
            )
        })?;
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
            if !redirect_allowed(&base, &next, false) {
                return Err(ApiError::new(
                    iptv_dto::ErrorCode::SourceUnavailable,
                    "redirect downgrade with credentials refused",
                ));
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
fn segment_body_stream<S, E>(stream: S) -> impl Stream<Item = Result<Bytes, std::io::Error>>
where
    S: Stream<Item = Result<Bytes, E>> + Send + Unpin + 'static,
    E: std::error::Error + Send + Sync + 'static,
{
    use futures_util::stream::unfold;
    unfold((stream, 0u64, false), |(mut s, total, done)| async move {
        if done {
            return None;
        }
        match tokio::time::timeout(BODY_IDLE_TIMEOUT, s.next()).await {
            Ok(Some(Ok(chunk))) => match segment_cap_add(total, chunk.len()) {
                Some(next) => Some((Ok(chunk), (s, next, false))),
                None => Some((
                    Err(std::io::Error::other("segment exceeds 256MB limit")),
                    (s, total, true),
                )),
            },
            Ok(Some(Err(e))) => Some((Err(std::io::Error::other(e)), (s, total, true))),
            Ok(None) => None,
            Err(_) => Some((
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "segment upstream idle timeout",
                )),
                (s, total, true),
            )),
        }
    })
}

/// 流式读响应体，累计超 `limit` 立即报错中断，不继续消费上游。
async fn read_capped(resp: reqwest::Response, limit: usize) -> Result<Vec<u8>, ApiError> {
    let mut buf = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = tokio::time::timeout(BODY_IDLE_TIMEOUT, stream.next())
        .await
        .map_err(|_| {
            ApiError::new(
                iptv_dto::ErrorCode::SourceUnavailable,
                "upstream read timed out",
            )
        })?
    {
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

/// 把 manifest 里的相对 URI 改写为绑定播放实例的 `/p/seg` 签名地址。
fn rewrite_manifest(
    body: &str,
    base: &reqwest::Url,
    state: &AppState,
    lease: &PlaybackLease,
    exp: i64,
) -> String {
    rewrite_manifest_with(body, base, |abs| seg_url(abs, state, lease, exp))
}

fn rewrite_manifest_with<F: Fn(&str) -> String>(
    body: &str,
    base: &reqwest::Url,
    sign: F,
) -> String {
    let mut out = String::new();
    for line in body.lines() {
        if line.starts_with('#') {
            out.push_str(&rewrite_uri_attrs(line, base, &sign));
            out.push('\n');
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            out.push('\n');
            continue;
        }
        let abs = base
            .join(trimmed)
            .map(|u| u.to_string())
            .unwrap_or_else(|_| trimmed.to_string());
        out.push_str(&sign(&abs));
        out.push('\n');
    }
    out
}

/// 改写标签行里每一个 `URI="..."`（KEY/MAP/MEDIA/I-FRAME-STREAM-INF/
/// SESSION-KEY/PART/PRELOAD-HINT/RENDITION-REPORT 等），不只首个。
fn rewrite_uri_attrs<F: Fn(&str) -> String>(line: &str, base: &reqwest::Url, sign: &F) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(start) = rest.find("URI=\"") {
        let after = &rest[start + 5..];
        let Some(end) = after.find('"') else { break };
        let uri = &after[..end];
        out.push_str(&rest[..start]);
        if uri.is_empty() || uri.starts_with("data:") {
            out.push_str(&rest[start..start + 5 + end + 1]);
        } else {
            let abs = base
                .join(uri)
                .map(|u| u.to_string())
                .unwrap_or_else(|_| uri.to_string());
            out.push_str(&format!("URI=\"{}\"", sign(&abs)));
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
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
    url.path().to_ascii_lowercase().ends_with(".m3u8")
        || content_type
            .map(|v| v.to_ascii_lowercase().contains("mpegurl"))
            .unwrap_or(false)
}

fn seg_url(abs: &str, state: &AppState, lease: &PlaybackLease, exp: i64) -> String {
    sign_segment_url(
        state.config.play_secret.as_bytes(),
        "/p/seg",
        &lease.instance_uid,
        lease.user_id,
        lease.channel_id,
        lease.subscription_token_version,
        exp,
        abs,
    )
}

/// 首个成功分片扣费：事务内锁租约、写凭据、扣余额、标记已扣。
/// 余额不足整事务回滚，调用方不送分片；审计 actor 为 user:{id}。
async fn charge_first_segment(
    state: &Arc<AppState>,
    lease: &PlaybackLease,
    headers: &HeaderMap,
    now: chrono::DateTime<Utc>,
) -> Result<(), ApiError> {
    let cost = state
        .store
        .get_setting_i64("points_cost_per_playback")
        .await
        .max(0);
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
    match outcome {
        ChargeOutcome::Charged => {
            state
                .metrics
                .points_charges
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let _ = state
                .store
                .write_audit(&NewAuditLog {
                    actor: format!("user:{}", lease.user_id),
                    actor_role: Some("portal".to_string()),
                    action: "points.charge".to_string(),
                    object_type: "user".to_string(),
                    object_id: lease.user_id.to_string(),
                    before_json: None,
                    after_json: Some(serde_json::json!({
                        "amount": cost,
                        "channel_id": lease.channel_id,
                        "instance_uid": lease.instance_uid,
                    })),
                    ip_address: crate::client_ip(headers, None),
                })
                .await;
            Ok(())
        }
        ChargeOutcome::AlreadyCharged => Ok(()),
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
    headers: HeaderMap,
    Query(q): Query<SegQuery>,
) -> Result<Response, ApiError> {
    let now = Utc::now();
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
    let account = load_playable_account(&state, q.u, q.v).await?;
    ensure_public_channel(&state, q.ch).await?;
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
    let ip_for_limit = crate::client_ip(&headers, None).unwrap_or_else(|| "unknown".to_string());
    crate::check_playback_limit(
        &state.segment_limiter,
        &format!("segment:{}:{ip_for_limit}", q.u),
    )?;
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
    let upstream = primary_url(&state, q.ch).await?;
    let upstream_url = reqwest::Url::parse(&upstream)
        .map_err(|_| ApiError::new(iptv_dto::ErrorCode::SourceUnavailable, "bad upstream url"))?;
    let target = reqwest::Url::parse(&segment_upstream)
        .map_err(|_| ApiError::new(iptv_dto::ErrorCode::BadRequest, "bad segment url"))?;
    check_segment_target(&upstream_url, &target).await?;
    let range = headers.get(header::RANGE).cloned();
    let (resp, final_url) = fetch_segment_checked(&upstream_url, target, range).await?;
    // 上游 2xx 才扣；非 2xx 原样透传状态且不扣。扣费失败不送分片。
    if resp.status().is_success() {
        charge_first_segment(&state, &lease, &headers, now).await?;
        // v0.1.18 H3：成功分片（含变体清单）刷新租约活动时间——只刷
        // 变体清单的播放器不再因 120 秒无 heartbeat 而断流；30 秒
        // 节流在 `touch_playback_lease` 内。
        let _ = state
            .store
            .touch_playback_lease(&lease.instance_uid, now)
            .await;
    }
    let status = resp.status();
    let raw_content_type = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_string());
    // 变体清单经 seg 拉取时二次改写：内部地址全换签名地址，不下发上游相对地址。
    if status.is_success() && is_manifest_response(&final_url, raw_content_type.as_deref()) {
        let bytes = read_capped(resp, MANIFEST_MAX_BYTES).await?;
        let body = String::from_utf8_lossy(&bytes).into_owned();
        if body.trim_start().starts_with("#EXTM3U") {
            // v0.1.18（G4）：嵌套变体清单二次改写同样用钳制后的
            // segment_exp（与顶层清单一致），不用原始 q.exp。
            let segment_exp = clamp_segment_exp(q.exp, now.timestamp());
            let rewritten = rewrite_manifest(&body, &final_url, &state, &lease, segment_exp);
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
    let content_length = resp.headers().get(header::CONTENT_LENGTH).cloned();
    let content_range = resp.headers().get(header::CONTENT_RANGE).cloned();
    let accept_ranges = resp.headers().get(header::ACCEPT_RANGES).cloned();
    // v0.1.17：分片流加空闲超时（30s 无数据断流）与 256MB 单请求上限。
    let stream = segment_body_stream(resp.bytes_stream());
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
    Ok(builder.body(axum::body::Body::from_stream(stream)).unwrap())
}

/// 分片目标校验（M17③ + N2）：规则实现在 core 的 `resolve_segment_ip`
///（字符串层 host/scheme/端口一致 + 解析成 IP 比对），此处只做错误
/// 映射；只比字符串会被 DNS 重绑定绕过（同一主机名在清单拉取时解析
/// 到公网、拉分片时解析到内网）。
/// IP 层两条硬规则：① 目标解析出的任一 IP 落在禁段即拒绝（DNS 解析
/// 失败也按拒绝处理，不按放行）；② 两侧都只解析出一个 IP 时要求严格
/// 相等（同一主机名单 IP 场景，改解析即拦）。多 IP 场景（CDN 轮询、
/// 两次解析返回的子集不同）只执行规则 ①，避免误杀正常轮询。
/// 开关打开时跳过 IP 层两条硬规则（字符串层 host/scheme/端口一致性
/// 仍保留）：本地 stub 走 127.0.0.1，否则分片永远 403。
async fn check_segment_target(
    upstream: &reqwest::Url,
    target: &reqwest::Url,
) -> Result<(), ApiError> {
    resolve_segment_ip(upstream, target)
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
        .user_agent(format!("Muse-IPTV/{}", iptv_core::VERSION))
        // M-E：强制直连，禁用环境代理（reqwest 默认读 http_proxy 等；
        // 走 CONNECT 隧道时 DNS 由代理做，`resolve` 的固定值不生效，
        // N2 的 TOCTOU 保护会被静默绕过）。上游只能经代理到达时走
        // 应用自身的订阅代理（`Subscription.proxyId`），不依赖环境代理。
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none());
    if let Some((host, addr)) = pin_target(url, ip) {
        builder = builder.resolve(&host, addr);
    }
    builder.build().expect("http client")
}

/// 带逐跳分片校验的 GET（M17① + N2）：每跳都重做 `resolve_segment_ip`
///（解析一次、校验后返回固定用的 IP），再用 `pinned_client` 把连接固
/// 定到该 IP（不再二次解析，DNS 重绑定无窗口）；Range 头透传；3xx
/// 带 Location 时解析相对地址后继续，最多跟 3 跳。无 Location 的 3xx
/// 直接返回响应。
async fn fetch_segment_checked(
    upstream: &reqwest::Url,
    target: reqwest::Url,
    range: Option<header::HeaderValue>,
) -> Result<(reqwest::Response, reqwest::Url), ApiError> {
    let mut current = target;
    for _ in 0..=3 {
        let ip = resolve_segment_ip(upstream, &current).await.map_err(|_| {
            ApiError::new(iptv_dto::ErrorCode::Forbidden, "segment host not allowed")
        })?;
        let client = pinned_client(&current, ip);
        let mut req = client.get(current.clone());
        if let Some(range) = &range {
            req = req.header(header::RANGE, range.clone());
        }
        let resp = req.send().await.map_err(|_| {
            ApiError::new(
                iptv_dto::ErrorCode::SourceUnavailable,
                "upstream fetch failed",
            )
        })?;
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
            if !redirect_allowed(&current, &next, false) {
                return Err(ApiError::new(
                    iptv_dto::ErrorCode::SourceUnavailable,
                    "redirect downgrade with credentials refused",
                ));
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
        let (resp, _final) = fetch_checked(&manifest).await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "segment-ok");

        // 分片拉取（`fetch_segment_checked` → `pinned_client`）。
        let upstream = reqwest::Url::parse(&manifest).unwrap();
        let seg =
            reqwest::Url::parse(&format!("http://127.0.0.1:{}/seg0.ts", addr.port())).unwrap();
        assert!(check_segment_target(&upstream, &seg).await.is_ok());
        let (resp, _final) = fetch_segment_checked(&upstream, seg, None).await.unwrap();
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
        let (resp, _final) = fetch_checked(&manifest).await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "manifest-ok");

        // ② 分片拉取成功（上游与目标同 host/scheme/端口）。
        let seg_addr = spawn_stub(v4, http_ok("segment-ok")).await;
        let upstream =
            reqwest::Url::parse(&format!("http://127.0.0.1:{}/live.m3u8", seg_addr.port()))
                .unwrap();
        let target =
            reqwest::Url::parse(&format!("http://127.0.0.1:{}/seg0.ts", seg_addr.port())).unwrap();
        assert!(check_segment_target(&upstream, &target).await.is_ok());
        let (resp, _final) = fetch_segment_checked(&upstream, target, None)
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "segment-ok");
        // 目标 host 与上游不一致仍拒绝（字符串层保留）。
        let other =
            reqwest::Url::parse(&format!("http://127.0.0.2:{}/seg0.ts", seg_addr.port())).unwrap();
        assert!(check_segment_target(&upstream, &other).await.is_err());

        // ③ 分片 302 跳到同端口另一路径：每跳重新解析+校验+固定。
        // 注意：M17③ 要求目标端口与上游端口一致，故重定向必须留在同
        // 端口（跨端口 302 本就应被拒，见 `resolve_segment_ip`）。
        let redir_addr = spawn_segment_redirect_stub(v4).await;
        let upstream2 =
            reqwest::Url::parse(&format!("http://127.0.0.1:{}/live.m3u8", redir_addr.port()))
                .unwrap();
        let target2 =
            reqwest::Url::parse(&format!("http://127.0.0.1:{}/seg0.ts", redir_addr.port()))
                .unwrap();
        let (resp, _final) = fetch_segment_checked(&upstream2, target2, None)
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "redirect-ok");

        // ④ 开关关时清单与分片目标双双被拒（开关只放行 IP 段）。
        drop(_guard);
        assert!(fetch_checked(&manifest).await.is_err());
        assert!(check_segment_target(&upstream, &upstream).await.is_err());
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
        let out = rewrite_manifest_with(body, &base, |abs| format!("/p/seg?url={abs}"));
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
