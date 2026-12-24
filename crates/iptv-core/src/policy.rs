//! v0.1.14 播放判定：只看账号状态、账号到期与频道是否公开可用。
//!
//! 套餐、分组、设备、并发与订阅 Token 都不参与播放权限；积分在首个
//! 成功分片送达时由 API/store 原子扣除。
// 作者: Passwd Word

use chrono::{DateTime, Utc};
use iptv_dto::{AppUser, Channel, ChannelStatus, ErrorCode, UserStatus};

use crate::error::CoreError;

/// 账号当前是否可播放。suspended/expired 或 expires_at 已过均拒绝；
/// 套餐不拦截播放。
pub fn ensure_user_can_play(user: &AppUser, now: DateTime<Utc>) -> Result<(), CoreError> {
    if user.status != UserStatus::Active {
        return Err(CoreError::coded(
            ErrorCode::AccountDisabledOrExpired,
            "账号已停用或过期",
        ));
    }
    if user.expires_at.is_some_and(|expires_at| expires_at <= now) {
        return Err(CoreError::coded(
            ErrorCode::AccountDisabledOrExpired,
            "账号已到期",
        ));
    }
    Ok(())
}

/// 频道是否对所有账号公开可用。
pub fn ensure_channel_public(channel: &Channel) -> Result<(), CoreError> {
    if channel.status != ChannelStatus::Active || channel.visibility != "public" {
        return Err(CoreError::coded(ErrorCode::NotFound, "频道不存在"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn user(status: UserStatus, expires_at: Option<DateTime<Utc>>) -> AppUser {
        AppUser {
            id: 1,
            username: Some("alice".into()),
            display_name: "Alice".into(),
            email: None,
            phone: None,
            status,
            plan_id: Some(99),
            locale: "zh-Hans-CN".into(),
            theme: "auto".into(),
            expires_at,
            remark: None,
            points_balance: 0,
            has_password: true,
            account_setup_required: false,
            subscription_token_masked: "ab****yz".into(),
            subscription_token_version: 1,
            play_credential_version: 1,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    #[test]
    fn account_status_and_expiry_gate_playback_but_plan_does_not() {
        let now = Utc.with_ymd_and_hms(2026, 12, 5, 12, 0, 0).unwrap();
        assert!(ensure_user_can_play(&user(UserStatus::Active, None), now).is_ok());
        assert!(ensure_user_can_play(&user(UserStatus::Suspended, None), now).is_err());
        assert!(ensure_user_can_play(&user(UserStatus::Expired, None), now).is_err());
        assert!(ensure_user_can_play(
            &user(UserStatus::Active, Some(now - chrono::Duration::seconds(1))),
            now
        )
        .is_err());
    }
}
