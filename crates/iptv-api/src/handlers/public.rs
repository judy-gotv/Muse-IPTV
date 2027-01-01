//! 频道与 EPG 公开查询（门户鉴权，§3.1 / §14.1）。
// 作者: Passwd Word

use crate::{ok, ApiError, ApiResult, AppState, PortalAuth};
use axum::extract::{Path, Query, State};
use chrono::{DateTime, Utc};
use iptv_dto::{Channel, EpgProgram, PageQuery, Paged};
use serde::Deserialize;
use std::sync::Arc;

/// GET /api/v1/channels（全部 active/public 频道）。
#[utoipa::path(
    get,
    path = "/api/v1/channels",
    tag = "channels",
    params(PageQuery),
    responses((status = 200, description = "公开频道列表，Paged<Channel>"))
)]
pub async fn list_channels(
    State(state): State<Arc<AppState>>,
    auth: PortalAuth,
    Query(page): Query<PageQuery>,
) -> ApiResult<Paged<Channel>> {
    // A42-M4/A44-L12：与 /me/channels 同口径限长限流，但
    // 预算分开（旧版共用 channel-search 桶，门户搜索+
    // 翻页+分组刷新叠加可误伤）——
    // page 钳制（旧版此入口 LIKE 全表扫不限流）。
    if page.q.as_deref().is_some_and(|q| q.chars().count() > 64) {
        return Err(ApiError::new(
            iptv_dto::ErrorCode::ValidationFailed,
            "search query too long",
        ));
    }
    if !state
        .channel_search_limiter
        .check(&format!("channel-list:{}", auth.user_id))
    {
        return Err(ApiError::new(
            iptv_dto::ErrorCode::RateLimited,
            "too many requests",
        ));
    }
    let channels = state
        .store
        .list_public_channels(&crate::clamp_page_query(&page), None)
        .await
        .map_err(ApiError::from)?;
    ok(channels)
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct EpgQuery {
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
}

/// GET /api/v1/epg/channels/{channel_id}/programs：7 天节目单（§14.1）。
#[utoipa::path(get, path = "/api/v1/epg/channels/{channel_id}/programs", tag = "channels", params(EpgQuery), responses((status = 200, description = "节目单（默认 7 天），EpgProgram[]")))]
pub async fn epg_programs(
    State(state): State<Arc<AppState>>,
    auth: PortalAuth,
    Path(channel_id): Path<i64>,
    Query(q): Query<EpgQuery>,
) -> ApiResult<Vec<EpgProgram>> {
    // 中2（v0.1.26）：per-user 限流 + 查询范围钳制——此前
    // from/to 任意、fetch_all 无 LIMIT，单请求可拉全表节目。
    // 窗口钳到 [now-14天, now+14天] 且跨度 ≤14 天，结果截断
    // 2000 条（store 侧 LIMIT 由数据层路补，API 侧先钳范围）。
    crate::check_playback_limit(&state.epg_limiter, &format!("epg:{}", auth.user_id))?;
    let now = Utc::now();
    let floor = now - chrono::Duration::days(14);
    let ceil = now + chrono::Duration::days(14);
    let from = q.from.unwrap_or(now).clamp(floor, ceil);
    let to =
        q.to.unwrap_or(now + chrono::Duration::days(7))
            .clamp(from, ceil)
            .min(from + chrono::Duration::days(14));
    // 非公开频道返回空节目单，不泄露频道是否存在。
    let Some(_) = state
        .store
        .get_public_channel(channel_id)
        .await
        .map_err(ApiError::from)?
    else {
        return ok(vec![]);
    };
    let mut programs = state
        .store
        .programs_for_channel(channel_id, from, to)
        .await
        .map_err(ApiError::from)?;
    programs.truncate(2000);
    ok(programs)
}

/// GET /api/v1/epg/now：当前节目（?channel_ids=1,2,3）。
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct NowQuery {
    pub channel_ids: String,
}

#[utoipa::path(get, path = "/api/v1/epg/now", tag = "channels", params(NowQuery), responses((status = 200, description = "当前节目，EpgProgram[]")))]
pub async fn epg_now(
    State(state): State<Arc<AppState>>,
    auth: PortalAuth,
    Query(q): Query<NowQuery>,
) -> ApiResult<Vec<EpgProgram>> {
    crate::check_playback_limit(&state.epg_limiter, &format!("epg:{}", auth.user_id))?;
    let now = Utc::now();
    // 中2：去重（重复 id 此前重复查库+重复返回）；原始串限长
    // 防超大 query 解析放大。
    if q.channel_ids.len() > 4096 {
        return Err(ApiError::new(
            iptv_dto::ErrorCode::ValidationFailed,
            "channel_ids too long",
        ));
    }
    let mut seen = std::collections::HashSet::new();
    let ids: Vec<i64> = q
        .channel_ids
        .split(',')
        .filter_map(|part| part.trim().parse::<i64>().ok())
        .filter(|id| seen.insert(*id))
        .collect();
    // N11：channel_ids 封顶 100，超了回 400（此前无上限）。
    if ids.len() > 100 {
        return Err(ApiError::new(
            iptv_dto::ErrorCode::ValidationFailed,
            "channel_ids must contain at most 100 ids",
        ));
    }
    // 低4（v0.1.27）：两次批量 IN 查询代替逐频道 2N 单查；
    // 非公开频道跳过，不泄露频道是否存在；顺序同请求。
    let public_ids = state
        .store
        .public_channel_ids(&ids)
        .await
        .map_err(ApiError::from)?;
    let mut programs = state
        .store
        .current_programs(&ids, now)
        .await
        .map_err(ApiError::from)?;
    let mut out = Vec::new();
    for id in ids {
        if !public_ids.contains(&id) {
            continue;
        }
        if let Some(p) = programs.remove(&id) {
            out.push(p);
        }
    }
    ok(out)
}
