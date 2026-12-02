//! 短时效播放地址签名（§6.4 / §8）。
//!
//! `play_url` 携带 `exp`、`session`、`sig`（HMAC-SHA256），默认 300s，
//! 可绑 IP 段或 UA 前缀；上游真实地址不下发给客户端。
//! 格式：`{base}?exp={exp}&session={session_uid}&sig={hex(hmac)}`
//! 其中 `hmac = HMAC-SHA256(secret, "{session_uid}|{channel_id}|{exp}")`。
// 作者: Passwd Word

use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// 签发播放地址。`base` 是平台自己的播放代理地址（如 `/p/{channel_id}.m3u8`），
/// 不是上游真实地址。
pub fn sign_play_url(
    secret: &[u8],
    base: &str,
    session_uid: &str,
    channel_id: i64,
    exp_epoch: i64,
) -> String {
    let msg = format!("{session_uid}|{channel_id}|{exp_epoch}");
    let mut mac = HmacSha256::new_from_slice(secret).expect("hmac key");
    mac.update(msg.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    let sep = if base.contains('?') { "&" } else { "?" };
    format!("{base}{sep}exp={exp_epoch}&session={session_uid}&sig={sig}")
}

/// 校验播放地址签名与有效期。返回 `true` 当且仅当签名正确且 `now <= exp`。
pub fn verify_play_url(
    secret: &[u8],
    session_uid: &str,
    channel_id: i64,
    exp_epoch: i64,
    sig_hex: &str,
    now_epoch: i64,
) -> bool {
    if now_epoch > exp_epoch {
        return false;
    }
    let msg = format!("{session_uid}|{channel_id}|{exp_epoch}");
    let mut mac = HmacSha256::new_from_slice(secret).expect("hmac key");
    mac.update(msg.as_bytes());
    let expected = mac.finalize().into_bytes();
    let Ok(given) = hex::decode(sig_hex) else {
        return false;
    };
    // 等时比较，避免时序侧信道。
    expected.len() == given.len()
        && expected
            .iter()
            .zip(given.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

/// 订阅 M3U 用的 Token 绑定签名（v0.1.10，问题 1）。
///
/// 与会话签名同一 HMAC-SHA256 原语、同一 `play_secret`，但消息域用
/// `tk|` 前缀与 Token id 绑定——会话签名（`{session_uid}|...`）与
/// Token 签名永远无法互认。订阅 M3U 是静态文件，无法携带 300s 的播放
/// 会话签名，故按 Token 签发、有效期 7 天封顶（见
/// `handlers::me::subscription_m3u`）；播放并发仍由 `/playback/start`
/// 控制，`/p` 只负责按 Token 授权取流。
/// 格式：`{base}?exp={exp}&tk={token_id}&sig={hex(hmac)}`
/// 其中 `hmac = HMAC-SHA256(secret, "tk|{token_id}|{channel_id}|{exp}")`。
pub fn sign_token_play_url(
    secret: &[u8],
    base: &str,
    token_id: i64,
    channel_id: i64,
    exp_epoch: i64,
) -> String {
    let msg = format!("tk|{token_id}|{channel_id}|{exp_epoch}");
    let mut mac = HmacSha256::new_from_slice(secret).expect("hmac key");
    mac.update(msg.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    let sep = if base.contains('?') { "&" } else { "?" };
    format!("{base}{sep}exp={exp_epoch}&tk={token_id}&sig={sig}")
}

/// 校验 Token 绑定播放地址签名与有效期（与 `verify_play_url` 同规则）。
pub fn verify_token_play_url(
    secret: &[u8],
    token_id: i64,
    channel_id: i64,
    exp_epoch: i64,
    sig_hex: &str,
    now_epoch: i64,
) -> bool {
    if now_epoch > exp_epoch {
        return false;
    }
    let msg = format!("tk|{token_id}|{channel_id}|{exp_epoch}");
    let mut mac = HmacSha256::new_from_slice(secret).expect("hmac key");
    mac.update(msg.as_bytes());
    let expected = mac.finalize().into_bytes();
    let Ok(given) = hex::decode(sig_hex) else {
        return false;
    };
    expected.len() == given.len()
        && expected
            .iter()
            .zip(given.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify() {
        let secret = b"test-secret";
        let url = sign_play_url(secret, "/p/12.m3u8", "sess-1", 12, 1_700_000_300);
        assert!(url.contains("exp=1700000300"));
        let sig = url.split("sig=").nth(1).unwrap();
        assert!(verify_play_url(
            secret,
            "sess-1",
            12,
            1_700_000_300,
            sig,
            1_700_000_000
        ));
        assert!(!verify_play_url(
            secret,
            "sess-1",
            12,
            1_700_000_300,
            sig,
            1_700_000_301
        ));
        assert!(!verify_play_url(
            secret,
            "sess-2",
            12,
            1_700_000_300,
            sig,
            1_700_000_000
        ));
        assert!(!verify_play_url(
            b"wrong",
            "sess-1",
            12,
            1_700_000_300,
            sig,
            1_700_000_000
        ));
    }

    #[test]
    fn token_sign_and_verify() {
        let secret = b"test-secret";
        let url = sign_token_play_url(secret, "/p/12.m3u8", 7, 12, 1_700_000_300);
        assert!(url.contains("exp=1700000300"));
        assert!(url.contains("tk=7"));
        let sig = url.split("sig=").nth(1).unwrap();
        assert!(verify_token_play_url(
            secret,
            7,
            12,
            1_700_000_300,
            sig,
            1_700_000_000
        ));
        // 过期、换 Token、换频道、换密钥都应失败。
        assert!(!verify_token_play_url(
            secret,
            7,
            12,
            1_700_000_300,
            sig,
            1_700_000_301
        ));
        assert!(!verify_token_play_url(
            secret,
            8,
            12,
            1_700_000_300,
            sig,
            1_700_000_000
        ));
        assert!(!verify_token_play_url(
            secret,
            7,
            13,
            1_700_000_300,
            sig,
            1_700_000_000
        ));
        assert!(!verify_token_play_url(
            b"wrong",
            7,
            12,
            1_700_000_300,
            sig,
            1_700_000_000
        ));
        // 会话签名与 Token 签名不可互认（消息域不同）。
        assert!(!verify_play_url(
            secret,
            "7",
            12,
            1_700_000_300,
            sig,
            1_700_000_000
        ));
    }
}
