//! v0.1.14 账号与订阅 Token 的纯规则。
//!
//! - 登录身份是用户名/邮箱 + 密码；订阅 Token 只用于获取订阅。
//! - 订阅 Token 为能在用户界面反复显示和复制而明文存库，但绝不写日志
//!   或审计值；列表只展示脱敏形态。
//! - 门户会话 Cookie 值仍只存 SHA-256 哈希。
// 作者: Passwd Word

use rand::RngCore;
use sha2::{Digest, Sha256};

/// 规范化用户名：去首尾空白并转小写。
pub fn normalize_username(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

/// 用户名规则：3–32 位，仅小写字母、数字、点、下划线、连字符；
/// 必须以字母或数字开头和结尾。入参应先经 [`normalize_username`]。
pub fn validate_username(username: &str) -> bool {
    let len = username.len();
    if !(3..=32).contains(&len) {
        return false;
    }
    let bytes = username.as_bytes();
    let edge_ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    edge_ok(bytes[0])
        && edge_ok(bytes[len - 1])
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// 自定义订阅 Token 规则：8–64 位，仅 `[A-Za-z0-9_-]`。
pub fn validate_subscription_token(token: &str) -> bool {
    (8..=64).contains(&token.len())
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// 生成随机订阅 Token：32 位 URL 安全字符（约 192 bit 熵）。
pub fn generate_subscription_token() -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes
        .iter()
        .map(|b| ALPHABET[(*b & 63) as usize] as char)
        .collect()
}

/// 订阅 Token 脱敏展示：只保留首尾各 2 位。
pub fn mask_subscription_token(token: &str) -> String {
    let chars: Vec<char> = token.chars().collect();
    if chars.len() <= 4 {
        return "****".to_string();
    }
    format!(
        "{}{}****{}{}",
        chars[0],
        chars[1],
        chars[chars.len() - 2],
        chars[chars.len() - 1]
    )
}

/// 生成 256 bit 门户会话 Cookie 值；DB 只存其 SHA-256。
pub fn generate_session_value() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// SHA-256(会话值)，入库用。
pub fn hash_session_value(plain: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(plain.as_bytes());
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn username_rules() {
        assert_eq!(normalize_username("  Alice_01 "), "alice_01");
        assert!(validate_username("alice_01"));
        assert!(validate_username("a.b-c"));
        assert!(!validate_username("ab"));
        assert!(!validate_username("-alice"));
        assert!(!validate_username("alice-"));
        assert!(!validate_username("alice@example.com"));
        assert!(!validate_username("用户名字"));
    }

    #[test]
    fn subscription_token_rules() {
        assert!(validate_subscription_token("abcd1234"));
        assert!(validate_subscription_token("A_b-C123456789"));
        assert!(!validate_subscription_token("short"));
        assert!(!validate_subscription_token("has space123"));
        assert!(!validate_subscription_token("has/slash123"));
        let generated = generate_subscription_token();
        assert_eq!(generated.len(), 32);
        assert!(validate_subscription_token(&generated));
        assert_ne!(generate_subscription_token(), generated);
        assert_eq!(mask_subscription_token("abcdefgh"), "ab****gh");
        assert_eq!(mask_subscription_token("abc"), "****");
    }

    #[test]
    fn session_value_is_256_bit() {
        let value = generate_session_value();
        assert_eq!(value.len(), 64);
        assert_eq!(hash_session_value(&value), hash_session_value(&value));
        assert_ne!(
            hash_session_value(&generate_session_value()),
            hash_session_value(&value)
        );
    }
}
