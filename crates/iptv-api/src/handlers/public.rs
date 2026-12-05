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
    _auth: PortalAuth,
    Query(page): Query<PageQuery>,
) -> ApiResult<Paged<Channel>> {
    let channels = state
        .store
        .list_public_channels(&page, None)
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
    let now = Utc::now();
    let from = q.from.unwrap_or(now);
    let to = q.to.unwrap_or(now + chrono::Duration::days(7));
    let _ = auth;
    // 非公开频道返回空节目单，不泄露频道是否存在。
    let Some(_) = state
        .store
        .get_public_channel(channel_id)
        .await
        .map_err(ApiError::from)?
    else {
        return ok(vec![]);
    };
    let programs = state
        .store
        .programs_for_channel(channel_id, from, to)
        .await
        .map_err(ApiError::from)?;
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
    let now = Utc::now();
    let ids: Vec<i64> = q
        .channel_ids
        .split(',')
        .filter_map(|part| part.trim().parse::<i64>().ok())
        .collect();
    // N11：channel_ids 封顶 100，超了回 400（此前无上限）。
    if ids.len() > 100 {
        return Err(ApiError::new(
            iptv_dto::ErrorCode::ValidationFailed,
            "channel_ids must contain at most 100 ids",
        ));
    }
    let _ = auth;
    let mut out = Vec::new();
    for id in ids {
        // 非公开频道跳过，不泄露频道是否存在。
        let Some(_) = state
            .store
            .get_public_channel(id)
            .await
            .map_err(ApiError::from)?
        else {
            continue;
        };
        if let Some(p) = state
            .store
            .current_program(id, now)
            .await
            .map_err(ApiError::from)?
        {
            out.push(p);
        }
    }
    ok(out)
}
