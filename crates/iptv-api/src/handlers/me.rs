//! 门户「我的资料」聚合（开发文档 §4.1 / §4.5）。
//!
//! 门户接口以会话内 `token_id` 为准，忽略请求体中的 id（§13 越权防护）。
// 作者: Passwd Word

use crate::{masked, ok, ApiError, ApiResult, AppState, PortalAuth};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use axum::Json;
use chrono::Utc;
use iptv_core::sign_token_play_url;
use iptv_dto::{
    Channel, DeviceView, MePlan, MeQuota, MeResponse, MeSettingsPatch, MeToken, MeUser, PageQuery,
    Paged, PlaybackEvent,
};
use serde::Deserialize;
use std::sync::Arc;

#[derive(Debug, Deserialize, Default, utoipa::IntoParams)]
pub struct ChannelListQuery {
    #[serde(default = "default_page")]
    pub page: u32,
    #[serde(default = "default_page_size")]
    pub page_size: u32,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub group: Option<String>,
}
fn default_page() -> u32 {
    1
}
fn default_page_size() -> u32 {
    20
}

async fn load_token(
    state: &Arc<AppState>,
    auth: &PortalAuth,
) -> Result<iptv_dto::UserToken, ApiError> {
    state
        .store
        .get_token(auth.token_id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| {
            ApiError::new(
                iptv_dto::ErrorCode::TokenDisabledOrExpired,
                "token not found",
            )
        })
}

/// 对外 origin（订阅 URL / M3U 台地址用，v0.1.10 问题 1）。
///
/// 优先 `X-Forwarded-Host`（网关覆盖写入浏览器看到的入站 Host），否则
/// `Host`；scheme 取 `X-Forwarded-Proto`（网关缺省写 `http`，外层 TLS
/// 反代会透传 `https`），非法值回退 `http`。两者都没有时（直接调 handler
/// 的单测）回退配置的 `portal_base_url`。
/// 注意：该值只影响展示给 Token 本人的订阅地址，不做鉴权依据——订阅
/// M3U 端点本身仍需门户会话，台地址仍是带时效签名的 `/p` 地址。
pub fn public_origin(state: &AppState, headers: &HeaderMap) -> String {
    let host = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get(header::HOST))
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim().to_string());
    let scheme = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s == "http" || s == "https")
        .unwrap_or_else(|| "http".to_string());
    match host {
        Some(h) => format!("{scheme}://{h}"),
        None => state
            .config
            .portal_base_url
            .trim_end_matches('/')
            .to_string(),
    }
}

/// GET /api/v1/me（§4.5 响应示例逐字段对应）。
#[utoipa::path(
    get,
    path = "/api/v1/me",
    tag = "me",
    responses((status = 200, description = "我的资料聚合（MeResponse，§4.5 示例）"))
)]
pub async fn get_me(
    State(state): State<Arc<AppState>>,
    auth: PortalAuth,
    headers: HeaderMap,
) -> ApiResult<MeResponse> {
    let token = load_token(&state, &auth).await?;
    let user = state
        .store
        .get_user(token.user_id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(iptv_dto::ErrorCode::NotFound, "user not found"))?;
    let active = state
        .limiter
        .count(token.id)
        .await
        .map_err(ApiError::from)? as i32;
    let bound = state
        .store
        .bound_device_count(token.id)
        .await
        .map_err(ApiError::from)? as i32;
    let plan = match user.plan_id {
        Some(pid) => state
            .store
            .get_plan(pid)
            .await
            .map_err(ApiError::from)?
            .map(|p| MePlan {
                name: p.name,
                expires_at: user.expires_at,
            }),
        None => None,
    };
    let now = Utc::now();
    ok(MeResponse {
        user: MeUser {
            id: user.id,
            display_name: user.display_name,
            locale: user.locale,
            theme: user.theme,
        },
        token: MeToken {
            id: token.id,
            name: token.name.clone(),
            device_type: token.device_type.clone(),
            status: token.status.clone(),
            expires_at: token.expires_at,
            days_remaining: token.days_remaining(now),
        },
        quota: MeQuota {
            max_concurrent_sessions: token.max_concurrent_sessions,
            active_sessions: active,
            max_bound_devices: token.max_bound_devices,
            bound_devices: bound,
        },
        plan,
        allowed_groups: token.allowed_groups.clone(),
        features: token.features.clone(),
        subscription_url: format!(
            "{}/api/v1/me/subscription.m3u",
            public_origin(&state, &headers)
        ),
        // v0.1.11：积分余额（点数）。
        points_balance: user.points_balance,
    })
}

/// GET /api/v1/me/subscription.m3u（v0.1.10，问题 1）。
///
/// 门户鉴权，返回该 Token 允许频道的 M3U 播放列表（`#EXTM3U`，每台一行
/// `#EXTINF` + 地址）。文档 §4.1/§4.5 未规定订阅 URL 形态，按文档精神
/// 新增：台地址走 `/p` 代理，但不用播放会话签名（静态文件无法携带
/// 300s 会话签名），改用 Token 绑定签名（`iptv-core::sign_token_play_url`，
/// 与会话签名同一 HMAC 原语、消息域 `tk|` 前缀隔离，不可互认）；签名
/// 有效期取 Token 到期与 7 天的较小值，过期后重新从 `/me` 复制即可。
/// 台数与 `list_channels_for_token` 一致（同款分组/拉黑过滤），无频道
/// 时返回只有 `#EXTM3U` 头的空列表。`Content-Type` 为 M3U，`no-store`
///（内含时效签名地址）。
#[utoipa::path(get, path = "/api/v1/me/subscription.m3u", tag = "me", responses((status = 200, description = "该 Token 允许频道的 M3U 播放列表（text/plain）")))]
pub async fn subscription_m3u(
    State(state): State<Arc<AppState>>,
    auth: PortalAuth,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let token = load_token(&state, &auth).await?;
    let now = Utc::now();
    // 签名有效期：Token 到期与 7 天取较小值（Token 永不过期时取 7 天）。
    let exp = token
        .expires_at
        .map(|e| e.timestamp())
        .unwrap_or(now.timestamp() + 7 * 86400)
        .min(now.timestamp() + 7 * 86400);
    // 翻页取全量（服务端 page_size clamp 到 100，见 list_channels_for_token）。
    let mut channels: Vec<Channel> = Vec::new();
    let mut page: u32 = 1;
    loop {
        let paged = state
            .store
            .list_channels_for_token(
                &token,
                &PageQuery {
                    page,
                    page_size: 100,
                    q: None,
                },
                None,
            )
            .await
            .map_err(ApiError::from)?;
        let total = paged.total;
        let got = paged.items.len();
        channels.extend(paged.items);
        if got < 100 || channels.len() as u64 >= total {
            break;
        }
        page += 1;
    }
    let origin = public_origin(&state, &headers);
    let mut out = String::from("#EXTM3U\n");
    for ch in channels {
        let name = ch.display_name.clone().unwrap_or_else(|| ch.name.clone());
        let url = format!(
            "{}{}",
            origin,
            sign_token_play_url(
                state.config.play_secret.as_bytes(),
                &format!("/p/{}.m3u8", ch.id),
                token.id,
                ch.id,
                exp,
            )
        );
        out.push_str(&format!(
            "#EXTINF:-1 tvg-id=\"{}\" tvg-name=\"{}\" group-title=\"{}\",{}\n{}\n",
            m3u_attr(&ch.tvg_id.clone().unwrap_or_default()),
            m3u_attr(&name),
            m3u_attr(&ch.group_title.clone().unwrap_or_default()),
            m3u_title(&name),
            url,
        ));
    }
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/x-mpegurl")
        .header(header::CACHE_CONTROL, "no-store")
        .body(axum::body::Body::from(out))
        .unwrap())
}

/// M3U 属性值转义：去引号与换行（属性在双引号内，换行会断行）。
fn m3u_attr(s: &str) -> String {
    s.replace(['"', '\r', '\n'], "")
}

/// M3U 标题（`#EXTINF` 逗号之后的部分）：只去换行，逗号保留（播放器按
/// 第一个逗号切分标题，标题内逗号无歧义）。
fn m3u_title(s: &str) -> String {
    s.replace(['\r', '\n'], "")
}

/// GET /api/v1/me/usage：并发额度与占用。
#[utoipa::path(get, path = "/api/v1/me/usage", tag = "me", responses((status = 200, description = "并发额度与占用（MeQuota）")))]
pub async fn get_usage(State(state): State<Arc<AppState>>, auth: PortalAuth) -> ApiResult<MeQuota> {
    let token = load_token(&state, &auth).await?;
    let active = state
        .limiter
        .count(token.id)
        .await
        .map_err(ApiError::from)? as i32;
    let bound = state
        .store
        .bound_device_count(token.id)
        .await
        .map_err(ApiError::from)? as i32;
    ok(MeQuota {
        max_concurrent_sessions: token.max_concurrent_sessions,
        active_sessions: active,
        max_bound_devices: token.max_bound_devices,
        bound_devices: bound,
    })
}

/// GET /api/v1/me/devices：在线设备（IP 脱敏，§4.1）。
#[utoipa::path(get, path = "/api/v1/me/devices", tag = "me", responses((status = 200, description = "在线设备（IP 脱敏），DeviceView[]")))]
pub async fn list_devices(
    State(state): State<Arc<AppState>>,
    auth: PortalAuth,
) -> ApiResult<Vec<DeviceView>> {
    let sessions = state
        .store
        .list_portal_sessions(auth.token_id)
        .await
        .map_err(ApiError::from)?;
    let devices = sessions
        .into_iter()
        .map(|s| DeviceView {
            session_id: s.id,
            device_id: s.device_id.clone(),
            ip_masked: masked(s.ip_address.as_deref()),
            user_agent: s.user_agent.clone(),
            last_heartbeat_at: s.last_seen_at,
            is_current: s.id == auth.session_id,
        })
        .collect();
    ok(devices)
}

/// DELETE /api/v1/me/devices/{session_id}：下线自己的设备（不得下线他人：只查本 token 的会话）。
#[utoipa::path(delete, path = "/api/v1/me/devices/{session_id}", tag = "me", responses((status = 200, description = "ok")))]
pub async fn kick_device(
    State(state): State<Arc<AppState>>,
    auth: PortalAuth,
    Path(session_id): Path<i64>,
) -> ApiResult<serde_json::Value> {
    let sessions = state
        .store
        .list_portal_sessions(auth.token_id)
        .await
        .map_err(ApiError::from)?;
    if !sessions.iter().any(|s| s.id == session_id) {
        return Err(ApiError::new(
            iptv_dto::ErrorCode::NotFound,
            "device not found",
        ));
    }
    state
        .store
        .revoke_portal_session(session_id)
        .await
        .map_err(ApiError::from)?;
    ok(serde_json::json!({ "revoked": true }))
}

/// GET /api/v1/me/channels：授权频道（分页/分组/关键词，§4.5）。
#[utoipa::path(get, path = "/api/v1/me/channels", tag = "me", params(ChannelListQuery), responses((status = 200, description = "授权频道（分页/分组/关键词），Paged<Channel>")))]
pub async fn list_my_channels(
    State(state): State<Arc<AppState>>,
    auth: PortalAuth,
    Query(query): Query<ChannelListQuery>,
) -> ApiResult<Paged<Channel>> {
    let token = load_token(&state, &auth).await?;
    let page = PageQuery {
        page: query.page,
        page_size: query.page_size,
        q: query.q,
    };
    let channels = state
        .store
        .list_channels_for_token(&token, &page, query.group.as_deref())
        .await
        .map_err(ApiError::from)?;
    ok(channels)
}

/// GET /api/v1/me/history：播放记录。
#[utoipa::path(get, path = "/api/v1/me/history", tag = "me", params(PageQuery), responses((status = 200, description = "播放记录，Paged<PlaybackEvent>")))]
pub async fn history(
    State(state): State<Arc<AppState>>,
    auth: PortalAuth,
    Query(page): Query<PageQuery>,
) -> ApiResult<Paged<PlaybackEvent>> {
    let events = state
        .store
        .playback_history(auth.token_id, &page)
        .await
        .map_err(ApiError::from)?;
    ok(events)
}

/// GET /api/v1/me/plan：套餐与到期。
#[utoipa::path(get, path = "/api/v1/me/plan", tag = "me", responses((status = 200, description = "套餐与到期（MePlan）")))]
pub async fn plan(
    State(state): State<Arc<AppState>>,
    auth: PortalAuth,
) -> ApiResult<Option<MePlan>> {
    let token = load_token(&state, &auth).await?;
    let user = state
        .store
        .get_user(token.user_id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(iptv_dto::ErrorCode::NotFound, "user not found"))?;
    let plan = match user.plan_id {
        Some(pid) => state
            .store
            .get_plan(pid)
            .await
            .map_err(ApiError::from)?
            .map(|p| MePlan {
                name: p.name,
                expires_at: user.expires_at,
            }),
        None => None,
    };
    ok(plan)
}

/// PATCH /api/v1/me/settings：修改显示名、locale、主题（§4.5）。
/// locale 写回用户记录 + Cookie，刷新后仍保持（§16 i18n 验收）。
#[utoipa::path(patch, path = "/api/v1/me/settings", tag = "me", request_body = MeSettingsPatch, responses((status = 200, description = "ok")))]
pub async fn patch_settings(
    State(state): State<Arc<AppState>>,
    auth: PortalAuth,
    headers: HeaderMap,
    Json(req): Json<MeSettingsPatch>,
) -> ApiResult<serde_json::Value> {
    let token = load_token(&state, &auth).await?;
    if req.display_name.is_some() || req.locale.is_some() || req.theme.is_some() {
        let locale = req
            .locale
            .clone()
            .filter(|l| iptv_i18n::normalize_locale(l).is_some());
        // 主题只接受 system/light/dark 三档（m17：非法值忽略，不写库）。
        let theme = req
            .theme
            .clone()
            .filter(|t| matches!(t.as_str(), "system" | "light" | "dark"));
        state
            .store
            .update_user(
                token.user_id,
                &iptv_dto::UpdateUserRequest {
                    display_name: req.display_name.clone(),
                    email: None,
                    phone: None,
                    plan_id: None,
                    status: None,
                    locale,
                    theme,
                    remark: None,
                    expires_at: None,
                    points_balance: None,
                },
            )
            .await
            .map_err(ApiError::from)?;
    }
    let _ = headers;
    ok(serde_json::json!({ "updated": true }))
}
