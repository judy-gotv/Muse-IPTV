//! 领域模型 + 业务规则（开发文档 §1.1、§3、§6、§8）。
//!
//! 不依赖任何框架：纯函数 + 领域规则，可被 API / Worker / 前后端共享。
//! 数据库与网络只通过 `iptv-store` 的 trait 注入。
// 作者: Passwd Word

pub mod account;
pub mod error;
pub mod logo_store;
pub mod normalize;
pub mod play_url;
pub mod policy;
pub mod ssrf;

pub use account::{
    generate_session_value, generate_subscription_token, hash_session_value,
    mask_subscription_token, normalize_username, validate_subscription_token, validate_username,
};
pub use error::CoreError;
pub use iptv_dto::*;
pub use logo_store::{
    mirror_logo_if_configured, upload_logo, S3Config, LOGO_MAX_BYTES, LOGO_MIRROR_PER_SYNC,
};
pub use normalize::{content_hash, normalize_play_url, strip_tracking_params};
pub use play_url::{
    decrypt_segment_token, sign_segment_url, sign_user_play_url, verify_segment_url,
    verify_user_play_url,
};
pub use policy::{ensure_channel_public, ensure_user_can_play};
pub use ssrf::{
    all_ips_public, allow_timeout_fallback, check_url_allowed, ip_is_blocked, ips_overlap,
    is_cross_origin_safe_header, is_private_host, is_sensitive_header, pin_target, pin_targets,
    redact_url_for_log, redact_urls_in_text, redirect_allowed, resolve_checked_ip,
    resolve_checked_ips, resolve_host_ips, same_origin, test_allow_private_upstreams,
    DNS_TIMEOUT_SECS,
};

/// 应用版本号（与 workspace version 一致）。
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// 默认系统设置（§3.2 全部键）。`system_setting` 表缺失时用这些默认值。
/// 单个键的默认值（供 `get_setting_i64` 等兜底用，避免各处默认值漂移）。
pub fn default_setting(key: &str) -> Option<serde_json::Value> {
    default_settings()
        .into_iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
}

pub fn default_settings() -> Vec<(String, serde_json::Value)> {
    vec![
        ("heartbeat_interval_sec".into(), serde_json::json!(30)),
        ("session_timeout_sec".into(), serde_json::json!(90)),
        ("play_url_ttl_sec".into(), serde_json::json!(300)),
        ("cdn_domain".into(), serde_json::json!("")),
        ("alert_threshold_failed_syncs".into(), serde_json::json!(3)),
        ("default_locale".into(), serde_json::json!("zh-Hans-CN")),
        (
            "available_locales".into(),
            serde_json::json!(["zh-Hant-TW", "zh-Hans-CN", "en", "ja", "ko"]),
        ),
        ("portal_session_ttl_days".into(), serde_json::json!(7)),
        ("remember_device_ttl_days".into(), serde_json::json!(90)),
        ("audit_retention_days".into(), serde_json::json!(180)),
        // v0.1.18 M1：同步日志 / 播放事件保留期（默认 90 天；`sync_log`
        // 每个源另保留最近 5 行供排障，见 `cleanup_expired_records`）。
        ("log_retention_days".into(), serde_json::json!(90)),
        // v0.1.10（问题 7）：是否允许公开自助注册（默认开；后台系统设置页
        // 有开关，`update_settings` 只允许本表里的键，见该 handler）。
        ("allow_public_registration".into(), serde_json::json!(true)),
        // v0.1.11：积分系统——新注册默认发分 500 点（只有新注册给，
        // 存量不补）；每次播放消耗 1 点（扣费时机 A：首个分片送达时扣）。
        ("default_registration_points".into(), serde_json::json!(500)),
        ("points_cost_per_playback".into(), serde_json::json!(1)),
        // `max_upload_mb` 已废弃：本地 M3U 上传不限大小（用户 2026-11-25
        // 批准，与 §7.1 的 20 MB 相悖），V4 迁移删已有行，这里不再列出。
    ]
}
