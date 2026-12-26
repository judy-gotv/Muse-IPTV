//! v0.1.14 用户绑定播放地址签名。
//!
//! 订阅中的频道地址绑定 user、channel、subscription_token_version、
//! play_credential_version（v0.1.18 H1）与 exp，不包含订阅 Token；
//! 用户改 Token 后 version 递增，改密/重置/logout-all/封号后凭据版本
//! 递增，旧播放地址立即失效。
//! 清单改写出的分片地址另绑定播放实例 uid，防止跨实例或跨频道复用。
//!
//! v0.1.20（H-1）：分片上游地址不再明文 percent-encode 进 URL——
//! 改为不透明加密 token（encrypt-then-MAC，密钥由签名密钥经
//! HMAC-SHA256 域分离派生，随机 nonce，密文与实例/用户/频道/版本/
//! exp 上下文一起认证）。客户端解码 token 拿不到上游地址，无法
//! 绕过扣费/租约/吊销直连上游。
//! v0.1.20（H-3）：清单地址新增 `cv`（play_credential_version）
//! 查询参数，验签成为纯计算、可在查账号之前完成；旧地址无 `cv`
//! 时调用方走预认证限流 + 统一错误的兼容路径。
// 作者: Passwd Word

use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

fn hmac_bytes(secret: &[u8], message: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(message);
    mac.finalize().into_bytes().into()
}

fn signature(secret: &[u8], message: &str) -> String {
    hex::encode(hmac_bytes(secret, message.as_bytes()))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

fn verify(secret: &[u8], message: &str, exp: i64, sig: &str, now_unix: i64) -> bool {
    if exp < now_unix {
        return false;
    }
    let expected = signature(secret, message);
    ct_eq(expected.as_bytes(), sig.as_bytes())
}

/// 签发订阅/门户清单地址：
/// `{base}?u={user_id}&v={version}&cv={play_credential_version}&exp={exp}&sig={sig}`。
/// 签名消息含 play_credential_version（v0.1.18 H1）；v0.1.20 起该
/// 版本也进 URL 的 `cv` 参数，验签不依赖 DB 状态（H-3），校验后
/// 再与库中当前版本比对，版本递增后旧地址即失效。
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
        "{base}?u={user_id}&v={subscription_token_version}&cv={play_credential_version}&exp={exp_unix}&sig={}",
        signature(secret, &message)
    )
}

/// 校验用户绑定清单地址签名与有效期（纯计算，不查库）。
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

// ---------------------------------------------------------------------------
// H-1：分片上游地址不透明 token（encrypt-then-MAC）
//
// 构造（无新增依赖，用现有 hmac/sha2/rand）：
// - 派生密钥：enc_key = HMAC(secret, "segment-token-enc-v1")，
//   mac_key = HMAC(secret, "segment-token-mac-v1")（域分离，签名
//   密钥本身不直接作加密密钥）；
// - 加密：随机 16 字节 nonce，密钥流 block_i =
//   HMAC(enc_key, nonce || i_be32)，明文 XOR 密钥流（HMAC 作 PRF
//   的 CTR 模式）；
// - 认证：tag = HMAC(mac_key, 上下文 || nonce || 密文)，上下文含
//   instance/user/channel/version/exp，token 跨实例/跨频道/过期
//   复用时 tag 校验即失败；
// - 编码：base64url(nonce || 密文 || tag)，无填充，URL 安全。
// 解密先验 tag（等时比较）再解密钥流，任一步失败返回 None。
// ---------------------------------------------------------------------------

const SEGMENT_NONCE_LEN: usize = 16;
const SEGMENT_TAG_LEN: usize = 32;

fn segment_context(
    instance_uid: &str,
    user_id: i64,
    channel_id: i64,
    subscription_token_version: i64,
    exp_unix: i64,
) -> String {
    format!("segment-token-v1|{instance_uid}|{user_id}|{channel_id}|{subscription_token_version}|{exp_unix}")
}

fn segment_keystream(enc_key: &[u8; 32], nonce: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut counter: u32 = 0;
    while out.len() < len {
        let mut msg = Vec::with_capacity(nonce.len() + 4);
        msg.extend_from_slice(nonce);
        msg.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(&hmac_bytes(enc_key, &msg));
        counter += 1;
    }
    out.truncate(len);
    out
}

/// 把上游地址加密成不透明 token（见模块头构造说明）。
#[allow(clippy::too_many_arguments)]
fn encrypt_segment_token(
    secret: &[u8],
    instance_uid: &str,
    user_id: i64,
    channel_id: i64,
    subscription_token_version: i64,
    exp_unix: i64,
    upstream_url: &str,
) -> String {
    let enc_key = hmac_bytes(secret, b"segment-token-enc-v1");
    let mac_key = hmac_bytes(secret, b"segment-token-mac-v1");
    let mut nonce = [0u8; SEGMENT_NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce);
    let plain = upstream_url.as_bytes();
    let stream = segment_keystream(&enc_key, &nonce, plain.len());
    let cipher: Vec<u8> = plain
        .iter()
        .zip(stream.iter())
        .map(|(p, k)| p ^ k)
        .collect();
    let context = segment_context(
        instance_uid,
        user_id,
        channel_id,
        subscription_token_version,
        exp_unix,
    );
    let mut tag_msg = Vec::with_capacity(context.len() + 1 + nonce.len() + cipher.len());
    tag_msg.extend_from_slice(context.as_bytes());
    tag_msg.push(0);
    tag_msg.extend_from_slice(&nonce);
    tag_msg.extend_from_slice(&cipher);
    let tag = hmac_bytes(&mac_key, &tag_msg);
    let mut raw = Vec::with_capacity(nonce.len() + cipher.len() + tag.len());
    raw.extend_from_slice(&nonce);
    raw.extend_from_slice(&cipher);
    raw.extend_from_slice(&tag);
    base64url_encode(&raw)
}

/// 解密分片 token 还原上游地址：tag 不符（篡改/跨上下文复用）、
/// 编码非法、明文非 UTF-8 一律返回 `None`。
#[allow(clippy::too_many_arguments)]
pub fn decrypt_segment_token(
    secret: &[u8],
    instance_uid: &str,
    user_id: i64,
    channel_id: i64,
    subscription_token_version: i64,
    exp_unix: i64,
    token: &str,
) -> Option<String> {
    let raw = base64url_decode(token)?;
    if raw.len() < SEGMENT_NONCE_LEN + SEGMENT_TAG_LEN + 1 {
        return None;
    }
    let (nonce, rest) = raw.split_at(SEGMENT_NONCE_LEN);
    let (cipher, tag) = rest.split_at(rest.len() - SEGMENT_TAG_LEN);
    let mac_key = hmac_bytes(secret, b"segment-token-mac-v1");
    let context = segment_context(
        instance_uid,
        user_id,
        channel_id,
        subscription_token_version,
        exp_unix,
    );
    let mut tag_msg = Vec::with_capacity(context.len() + 1 + nonce.len() + cipher.len());
    tag_msg.extend_from_slice(context.as_bytes());
    tag_msg.push(0);
    tag_msg.extend_from_slice(nonce);
    tag_msg.extend_from_slice(cipher);
    let expected = hmac_bytes(&mac_key, &tag_msg);
    if !ct_eq(&expected, tag) {
        return None;
    }
    let enc_key = hmac_bytes(secret, b"segment-token-enc-v1");
    let stream = segment_keystream(&enc_key, nonce, cipher.len());
    let plain: Vec<u8> = cipher
        .iter()
        .zip(stream.iter())
        .map(|(c, k)| c ^ k)
        .collect();
    String::from_utf8(plain).ok()
}

/// 签发绑定播放实例的分片代理地址。`base` 不带 query；返回完整 query。
/// 上游地址只以加密 token 形式出现在 `t=` 参数里（H-1），`sig`
/// 覆盖上下文与 token，验签链路不变（先验 sig、再解密 token）。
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
    let token = encrypt_segment_token(
        secret,
        instance_uid,
        user_id,
        channel_id,
        subscription_token_version,
        exp_unix,
        upstream_url,
    );
    let message = format!(
        "segment|{instance_uid}|{user_id}|{channel_id}|{subscription_token_version}|{exp_unix}|{token}"
    );
    format!(
        "{base}?instance={instance_uid}&u={user_id}&ch={channel_id}&v={subscription_token_version}&exp={exp_unix}&t={token}&sig={}",
        signature(secret, &message)
    )
}

/// 校验分片代理地址签名与有效期（`token` 为 `t=` 参数原文）。
#[allow(clippy::too_many_arguments)]
pub fn verify_segment_url(
    secret: &[u8],
    instance_uid: &str,
    user_id: i64,
    channel_id: i64,
    subscription_token_version: i64,
    exp_unix: i64,
    token: &str,
    sig: &str,
    now_unix: i64,
) -> bool {
    let message = format!(
        "segment|{instance_uid}|{user_id}|{channel_id}|{subscription_token_version}|{exp_unix}|{token}"
    );
    verify(secret, &message, exp_unix, sig, now_unix)
}

/// base64url（RFC 4648 §5）无填充编码。
fn base64url_encode(raw: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(raw.len().div_ceil(3) * 4);
    for chunk in raw.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[n as usize & 63] as char);
        }
    }
    out
}

/// base64url 无填充解码；非法字符/长度返回 `None`（全函数，不 panic）。
fn base64url_decode(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some(u32::from(c - b'A')),
            b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    let bytes = s.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3 + 3);
    for chunk in bytes.chunks(4) {
        let mut n: u32 = 0;
        for (i, c) in chunk.iter().enumerate() {
            n |= val(*c)? << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query_param<'a>(url: &'a str, key: &str) -> &'a str {
        url.split(['?', '&'])
            .find_map(|kv| kv.strip_prefix(&format!("{key}=")))
            .unwrap_or_else(|| panic!("param {key} missing in {url}"))
    }

    #[test]
    fn user_play_url_binds_user_channel_version_and_exp() {
        let secret = b"test-secret";
        let url = sign_user_play_url(secret, "/p/12.m3u8", 7, 12, 3, 1, 1_700_000_300);
        // H-3：cv 进 URL，验签纯计算。
        assert_eq!(query_param(&url, "cv"), "1");
        let sig = query_param(&url, "sig");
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
        let sig = query_param(&url, "sig");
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
        let sig2 = query_param(&url2, "sig");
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

    /// H-1：分片 URL 不含上游地址明文（原样/percent-encode/base64
    /// 明文都不行），token 只能凭密钥+同上下文解密还原。
    #[test]
    fn segment_url_hides_upstream_and_roundtrips() {
        let secret = b"test-secret";
        let upstream = "https://cdn.example.com/a/b.ts?token=upstream-secret&x=1";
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
        assert!(!url.contains("cdn.example.com"), "{url}");
        assert!(!url.contains("upstream-secret"), "{url}");
        assert!(!url.contains("url="), "{url}");
        // base64 明文也不得出现。
        assert!(
            !url.contains(&base64url_encode(upstream.as_bytes())),
            "{url}"
        );
        let token = query_param(&url, "t");
        let sig = query_param(&url, "sig");
        assert!(verify_segment_url(
            secret,
            "instance-1",
            7,
            12,
            3,
            1_700_000_300,
            token,
            sig,
            1_700_000_000
        ));
        assert_eq!(
            decrypt_segment_token(secret, "instance-1", 7, 12, 3, 1_700_000_300, token).as_deref(),
            Some(upstream)
        );
        // 随机 nonce：同上游两次签发 token 不同（不可按 token 关联）。
        let url2 = sign_segment_url(
            secret,
            "/p/seg",
            "instance-1",
            7,
            12,
            3,
            1_700_000_300,
            upstream,
        );
        assert_ne!(query_param(&url2, "t"), token);
    }

    /// H-1：token 跨实例/用户/频道/版本/exp 复用、篡改、换密钥
    /// 全部解密失败；sig 同样绑定 token 与上下文。
    #[test]
    fn segment_token_rejects_tamper_and_cross_context() {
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
        let token = query_param(&url, "t").to_string();
        let sig = query_param(&url, "sig").to_string();
        for (inst, u, ch, v, exp) in [
            ("instance-2", 7, 12, 3, 1_700_000_300),
            ("instance-1", 8, 12, 3, 1_700_000_300),
            ("instance-1", 7, 13, 3, 1_700_000_300),
            ("instance-1", 7, 12, 4, 1_700_000_300),
            ("instance-1", 7, 12, 3, 1_700_000_600),
        ] {
            assert_eq!(
                decrypt_segment_token(secret, inst, u, ch, v, exp, &token),
                None,
                "cross-context {inst}/{u}/{ch}/{v}/{exp} must fail"
            );
            assert!(!verify_segment_url(
                secret,
                inst,
                u,
                ch,
                v,
                exp,
                &token,
                &sig,
                1_700_000_000
            ));
        }
        // 篡改 token 任一字符。
        let mut tampered = token.clone().into_bytes();
        let mid = tampered.len() / 2;
        tampered[mid] = if tampered[mid] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(tampered).unwrap();
        assert_eq!(
            decrypt_segment_token(secret, "instance-1", 7, 12, 3, 1_700_000_300, &tampered),
            None
        );
        // 换密钥、垃圾 token。
        assert_eq!(
            decrypt_segment_token(
                b"other-secret",
                "instance-1",
                7,
                12,
                3,
                1_700_000_300,
                &token
            ),
            None
        );
        for junk in ["", "!!!", "a", "AAAA", "aGVsbG8"] {
            assert_eq!(
                decrypt_segment_token(secret, "instance-1", 7, 12, 3, 1_700_000_300, junk),
                None,
                "junk token {junk:?}"
            );
        }
        // 过期 sig 被拒（token 本身无过期概念，exp 在上下文与 sig 里）。
        assert!(!verify_segment_url(
            secret,
            "instance-1",
            7,
            12,
            3,
            1_700_000_300,
            &token,
            &sig,
            1_700_000_301
        ));
    }

    #[test]
    fn base64url_roundtrip_vectors() {
        for raw in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
            assert_eq!(base64url_decode(&base64url_encode(raw)).unwrap(), raw);
        }
        assert_eq!(base64url_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64url_decode("Zm9vYmFy").unwrap(), b"foobar");
        assert_eq!(base64url_decode("a"), None);
        assert_eq!(base64url_decode("ab=c"), None);
    }
}
