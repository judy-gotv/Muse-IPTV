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
    // 先续接/创建实例，再查余额：已扣费的同一实例续播不因余额变 0 被断。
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
    if lease.created {
        let _ = state
            .store
            .record_event(&NewPlaybackEvent {
                session_uid: lease.instance_uid.clone(),
                user_id: auth.user_id,
                channel_id: channel.id,
                event_type: "start".into(),
                detail: serde_json::json!({ "quality": quality }),
            })
            .await;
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
    let session = state
        .store
        .get_playback_session(&req.session_uid)
        .await
        .map_err(ApiError::from)?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "playback session not found"))?;
    if session.user_id != auth.user_id {
        return Err(ApiError::new(ErrorCode::Forbidden, "not your session"));
    }
    let ended = state
        .store
        .end_session(auth.user_id, &req.session_uid, Utc::now(), "ended")
        .await
        .map_err(ApiError::from)?;
    if ended {
        let _ = state
            .store
            .record_event(&NewPlaybackEvent {
                session_uid: req.session_uid.clone(),
                user_id: auth.user_id,
                channel_id: session.channel_id,
                event_type: "stop".into(),
                detail: serde_json::json!({}),
            })
            .await;
    }
    ok(serde_json::json!({ "ok": true }))
}
