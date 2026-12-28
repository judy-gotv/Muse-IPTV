//! 播放实例（v0.1.14）。
//!
//! 门户 start 按登录用户创建/续接播放实例；只查余额、不扣费，首个成功
//! 分片送达时由代理按实例原子扣积分。无并发/设备/分组/套餐限制。
// 作者: Passwd Word

use crate::{ok, ApiError, ApiResult, AppState, PortalAuth};
use axum::extract::{ConnectInfo, State};
use axum::http::HeaderMap;
use axum::Json;
use chrono::Utc;
use iptv_core::sign_user_play_url;
use iptv_dto::{
    ErrorCode, PlaybackHeartbeatRequest, PlaybackStartRequest, PlaybackStartResponse,
    PlaybackStopRequest,
};
use iptv_store::NewPlaybackEvent;
use std::sync::atomic::Ordering;
use std::sync::Arc;

/// POST /api/v1/playback/start
#[utoipa::path(post, path = "/api/v1/playback/start", tag = "playback", request_body = PlaybackStartRequest, responses((status = 200, description = "PlaybackStartResponse（session_uid + play_url）"), (status = 402, description = "积分不足 40201")))]
pub async fn start(
    State(state): State<Arc<AppState>>,
    auth: PortalAuth,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<PlaybackStartRequest>,
) -> ApiResult<PlaybackStartResponse> {
    // 中6（v0.1.26）：start 按用户限流 + 字段限长（轮换 UA 换
    // 指纹批量建租约/事件此前不限速）。
    crate::check_playback_limit(
        &state.playback_limiter,
        &format!("playback-start:{}", auth.user_id),
    )?;
    if req.channel_id <= 0
        || req.quality.as_ref().is_some_and(|q| q.len() > 64)
        || req.device_id.as_ref().is_some_and(|d| d.len() > 128)
    {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "invalid playback start fields",
        ));
    }
    let account = state
        .store
        .get_user_account(auth.user_id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "user not found"))?;
    let now = Utc::now();
    iptv_core::ensure_user_can_play(&account.user, now).map_err(ApiError::from_core)?;
    let channel = state
        .store
        .get_public_channel(req.channel_id)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "channel not found"))?;
    let quality = req
        .quality
        .as_deref()
        .map(|q| q.trim().to_string())
        .filter(|q| !q.is_empty())
        .unwrap_or_else(|| "auto".to_string());
    let fingerprint = crate::client_fingerprint(&headers, Some(peer));
    let ip = crate::client_ip(&headers, Some(peer));
    let ua = headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok());
    let device_id = req
        .device_id
        .as_deref()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| auth.device_id.clone());
    // 中6（v0.1.26）余额预检前置：余额不足且无同频道已扣费的
    // 活跃实例时，建租约前直接拒（此前先建租约+事件才拒，可
    // 批量刷租约行）。已扣费实例续播不因余额变 0 被断的语义
    // 保留：有同频道已扣费活跃会话则放行到租约续接。
    let cost = state
        .store
        .get_setting_i64("points_cost_per_playback")
        .await
        .max(0);
    // 低3（v0.1.27）：活跃播放实例上限 32（与每用户代理
    // 并发对齐）——轮换指纹批量建租约此前只受 start 限流。
    // 同频道已有新鲜活跃实例时放行（续接不新增）。
    let active = state
        .store
        .active_sessions_for_user(auth.user_id)
        .await
        .map_err(ApiError::from)?;
    let fresh: Vec<_> = active
        .iter()
        .filter(|sess| now.timestamp() - sess.last_heartbeat_at.timestamp() <= 120)
        .collect();
    if fresh.len() >= 32 && !fresh.iter().any(|sess| sess.channel_id == channel.id) {
        return Err(ApiError::new(
            ErrorCode::RateLimited,
            "too many active playback instances",
        ));
    }
    if account.user.points_balance < cost {
        let resumable = fresh
            .iter()
            .any(|sess| sess.channel_id == channel.id && sess.charged_at.is_some());
        if !resumable {
            return Err(ApiError::new(
                ErrorCode::InsufficientPoints,
                "insufficient points",
            ));
        }
    }
    let lease = state
        .store
        .acquire_playback_lease_checked(
            auth.user_id,
            channel.id,
            &fingerprint,
            account.user.subscription_token_version,
            Some(account.user.play_credential_version),
            Some(quality.as_str()),
            &device_id,
            ip.as_deref(),
            ua,
            now,
        )
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(ErrorCode::SessionExpired, "account changed, retry"))?;
    if lease.charged_at.is_none() && account.user.points_balance < cost {
        return Err(ApiError::new(
            ErrorCode::InsufficientPoints,
            "insufficient points",
        ));
    }
    if lease.created {
        if let Err(e) = state
            .store
            .record_event(&NewPlaybackEvent {
                session_uid: lease.instance_uid.clone(),
                user_id: auth.user_id,
                channel_id: channel.id,
                event_type: "start".into(),
                detail: serde_json::json!({ "quality": quality }),
            })
            .await
        {
            tracing::warn!("record playback event failed: {e:#}");
        }
    }
    let ttl = state
        .store
        .get_setting_i64("play_url_ttl_sec")
        .await
        .clamp(60, 86400);
    let exp = now.timestamp() + ttl;
    let play_url = sign_user_play_url(
        state.config.play_secret.as_bytes(),
        &format!("/p/{}.m3u8", channel.id),
        auth.user_id,
        channel.id,
        account.user.subscription_token_version,
        account.user.play_credential_version,
        exp,
    );
    state
        .metrics
        .playback_starts
        .fetch_add(1, Ordering::Relaxed);
    ok(PlaybackStartResponse {
        session_uid: lease.instance_uid,
        play_url,
        expires_in_sec: ttl,
        heartbeat_interval_sec: state.store.get_setting_i64("heartbeat_interval_sec").await,
    })
}

/// POST /api/v1/playback/heartbeat：只更新本人实例活动时间。
#[utoipa::path(post, path = "/api/v1/playback/heartbeat", tag = "playback", request_body = PlaybackHeartbeatRequest, responses((status = 200, description = "ok")))]
pub async fn heartbeat(
    State(state): State<Arc<AppState>>,
    auth: PortalAuth,
    Json(req): Json<PlaybackHeartbeatRequest>,
) -> ApiResult<serde_json::Value> {
    crate::check_playback_limit(
        &state.heartbeat_limiter,
        &format!("playback-heartbeat:{}", auth.user_id),
    )?;
    if req.session_uid.len() > 128 {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "session_uid too long",
        ));
    }
    let alive = state
        .store
        .heartbeat_session(auth.user_id, &req.session_uid, Utc::now())
        .await
        .map_err(ApiError::from)?;
    if !alive {
        return Err(ApiError::new(
            ErrorCode::SessionExpired,
            "playback session expired",
        ));
    }
    ok(serde_json::json!({ "ok": true }))
}

/// POST /api/v1/playback/stop：结束本人播放实例。
#[utoipa::path(post, path = "/api/v1/playback/stop", tag = "playback", request_body = PlaybackStopRequest, responses((status = 200, description = "ok")))]
pub async fn stop(
    State(state): State<Arc<AppState>>,
    auth: PortalAuth,
    Json(req): Json<PlaybackStopRequest>,
) -> ApiResult<serde_json::Value> {
    crate::check_playback_limit(
        &state.playback_limiter,
        &format!("playback-stop:{}", auth.user_id),
    )?;
    if req.session_uid.len() > 128 {
        return Err(ApiError::new(
            ErrorCode::ValidationFailed,
            "session_uid too long",
        ));
    }
    let session = state
        .store
        .get_playback_session(&req.session_uid)
        .await
        .map_err(ApiError::from)?;
    // 低11（v0.1.26）：不存在与非本人统一 404，不做存在性 oracle。
    let session = match session {
        Some(sess) if sess.user_id == auth.user_id => sess,
        _ => {
            return Err(ApiError::new(
                ErrorCode::NotFound,
                "playback session not found",
            ))
        }
    };
    let ended = state
        .store
        .end_session(auth.user_id, &req.session_uid, Utc::now(), "ended")
        .await
        .map_err(ApiError::from)?;
    if ended {
        if let Err(e) = state
            .store
            .record_event(&NewPlaybackEvent {
                session_uid: req.session_uid.clone(),
                user_id: auth.user_id,
                channel_id: session.channel_id,
                event_type: "stop".into(),
                detail: serde_json::json!({}),
            })
            .await
        {
            tracing::warn!("record playback event failed: {e:#}");
        }
    }
    ok(serde_json::json!({ "ok": true }))
}
