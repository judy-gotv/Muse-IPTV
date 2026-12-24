//! v0.1.14 用户绑定播放地址签名。
//!
//! 订阅中的频道地址绑定 user、channel、subscription_token_version、
//! play_credential_version（v0.1.18 H1）与 exp，不包含订阅 Token；
//! 用户改 Token 后 version 递增，改密/重置/logout-all/封号后凭据版本
//! 递增，旧播放地址立即失效。
//! 清单改写出的分片地址另绑定播放实例 uid，防止跨实例或跨频道复用。
// 作者: Passwd Word

use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

fn signature(secret: &[u8], message: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(message.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

fn verify(secret: &[u8], message: &str, exp: i64, sig: &str, now_unix: i64) -> bool {
    if exp < now_unix {
        return false;
    }
    let expected = signature(secret, message);
    if expected.len() != sig.len() {
        return false;
    }
    expected
        .bytes()
        .zip(sig.bytes())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

/// 签发订阅/门户清单地址：
/// `{base}?u={user_id}&v={version}&exp={exp}&sig={sig}`。
/// 签名消息含 play_credential_version（v0.1.18 H1），但 URL 不新增
/// 查询参数：校验时凭据版本取自当前用户记录（见 proxy 的验签顺序），
/// 版本递增后旧地址签名即失效。
pub fn sign_user_play_url(
    secret: &[u8],
    base: &str,
    user_id: i64,
    channel_id: i64,
    subscription_token_version: i64,
    play_credential_version: i64,
    exp_unix: i64,
) -> String {
    let message = format!(
        "user-play|{user_id}|{channel_id}|{subscription_token_version}|{play_credential_version}|{exp_unix}"
    );
    format!(
        "{base}?u={user_id}&v={subscription_token_version}&exp={exp_unix}&sig={}",
        signature(secret, &message)
    )
}

/// 校验用户绑定清单地址签名与有效期。
#[allow(clippy::too_many_arguments)]
pub fn verify_user_play_url(
    secret: &[u8],
    user_id: i64,
    channel_id: i64,
    subscription_token_version: i64,
    play_credential_version: i64,
    exp_unix: i64,
    sig: &str,
    now_unix: i64,
) -> bool {
    let message = format!(
        "user-play|{user_id}|{channel_id}|{subscription_token_version}|{play_credential_version}|{exp_unix}"
    );
    verify(secret, &message, exp_unix, sig, now_unix)
}

/// 签发绑定播放实例的分片代理地址。`base` 不带 query；返回完整 query。
#[allow(clippy::too_many_arguments)]
pub fn sign_segment_url(
    secret: &[u8],
    base: &str,
    instance_uid: &str,
    user_id: i64,
    channel_id: i64,
    subscription_token_version: i64,
    exp_unix: i64,
    upstream_url: &str,
) -> String {
    let message = format!(
        "segment|{instance_uid}|{user_id}|{channel_id}|{subscription_token_version}|{exp_unix}|{upstream_url}"
    );
    format!(
        "{base}?instance={instance_uid}&u={user_id}&ch={channel_id}&v={subscription_token_version}&exp={exp_unix}&url={}&sig={}",
        urlencoding(upstream_url),
        signature(secret, &message)
    )
}

/// 校验分片代理地址签名与有效期。
#[allow(clippy::too_many_arguments)]
pub fn verify_segment_url(
    secret: &[u8],
    instance_uid: &str,
    user_id: i64,
    channel_id: i64,
    subscription_token_version: i64,
    exp_unix: i64,
    upstream_url: &str,
    sig: &str,
    now_unix: i64,
) -> bool {
    let message = format!(
        "segment|{instance_uid}|{user_id}|{channel_id}|{subscription_token_version}|{exp_unix}|{upstream_url}"
    );
    verify(secret, &message, exp_unix, sig, now_unix)
}

/// RFC 3986 unreserved 之外全部百分号编码（分片上游 URL 入 query 用）。
fn urlencoding(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_play_url_binds_user_channel_version_and_exp() {
        let secret = b"test-secret";
        let url = sign_user_play_url(secret, "/p/12.m3u8", 7, 12, 3, 1, 1_700_000_300);
        let sig = url.rsplit("sig=").next().unwrap();
        assert!(verify_user_play_url(
            secret,
            7,
            12,
            3,
            1,
            1_700_000_300,
            sig,
            1_700_000_000
        ));
        assert!(!verify_user_play_url(
            secret,
            7,
            12,
            4,
            1,
            1_700_000_300,
            sig,
            1_700_000_000
        ));
        assert!(!verify_user_play_url(
            secret,
            8,
            12,
            3,
            1,
            1_700_000_300,
            sig,
            1_700_000_000
        ));
        assert!(!verify_user_play_url(
            secret,
            7,
            13,
            3,
            1,
            1_700_000_300,
            sig,
            1_700_000_000
        ));
        assert!(!verify_user_play_url(
            secret,
            7,
            12,
            3,
            1,
            1_700_000_300,
            sig,
            1_700_000_301
        ));
    }

    /// v0.1.18 H1 回归：签发后凭据版本递增，旧地址立即失效
    ///（订阅 Token 版本不变也一样）；新版本签发的地址可正常校验。
    #[test]
    fn user_play_url_rejected_after_play_credential_version_bump() {
        let secret = b"test-secret";
        let url = sign_user_play_url(secret, "/p/12.m3u8", 7, 12, 3, 1, 1_700_000_300);
        let sig = url.rsplit("sig=").next().unwrap();
        // 凭据版本 1 → 2：旧地址被拒。
        assert!(!verify_user_play_url(
            secret,
            7,
            12,
            3,
            2,
            1_700_000_300,
            sig,
            1_700_000_000
        ));
        // 用新版本重新签发：可校验。
        let url2 = sign_user_play_url(secret, "/p/12.m3u8", 7, 12, 3, 2, 1_700_000_300);
        let sig2 = url2.rsplit("sig=").next().unwrap();
        assert!(verify_user_play_url(
            secret,
            7,
            12,
            3,
            2,
            1_700_000_300,
            sig2,
            1_700_000_000
        ));
        // 订阅 Token 版本不变、凭据版本回退到 1 时新地址同样被拒。
        assert!(!verify_user_play_url(
            secret,
            7,
            12,
            3,
            1,
            1_700_000_300,
            sig2,
            1_700_000_000
        ));
    }

    #[test]
    fn segment_url_binds_instance_and_upstream() {
        let secret = b"test-secret";
        let upstream = "https://cdn.example.com/a/b.ts?x=1&y=2";
        let url = sign_segment_url(
            secret,
            "/p/seg",
            "instance-1",
            7,
            12,
            3,
            1_700_000_300,
            upstream,
        );
        let sig = url.rsplit("sig=").next().unwrap();
        assert!(verify_segment_url(
            secret,
            "instance-1",
            7,
            12,
            3,
            1_700_000_300,
            upstream,
            sig,
            1_700_000_000
        ));
        assert!(!verify_segment_url(
            secret,
            "instance-2",
            7,
            12,
            3,
            1_700_000_300,
            upstream,
            sig,
            1_700_000_000
        ));
        assert!(!verify_segment_url(
            secret,
            "instance-1",
            7,
            12,
            3,
            1_700_000_300,
            "https://cdn.example.com/other.ts",
            sig,
            1_700_000_000
        ));
    }
}
