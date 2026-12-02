//! Token 生成与哈希（§4.3 / §13）。
//!
//! - 明文格式 `tk_live_<32 hex>`（64 位熵以上，`rand` 密码学随机）。
//! - DB 只存 SHA-256（`hash_token`），`token_prefix` 存 `tk_live_` 之后的首 8 个
//!   hex 字符用于索引/展示（N14；此前已入库的行全是常量 `"tk_live_"`，不迁移）。
// 作者: Passwd Word

use rand::RngCore;
use sha2::{Digest, Sha256};

pub const TOKEN_PREFIX_STR: &str = "tk_live_";

/// 生成一个新的长期 Token 明文。调用方必须当场展示一次，永不入库。
pub fn generate_token() -> String {
    let mut bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("{}{}", TOKEN_PREFIX_STR, hex::encode(bytes))
}

/// SHA-256(明文)，入库用。
pub fn hash_token(plain: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(plain.as_bytes());
    h.finalize().into()
}

/// `tk_live_` 之后的首 8 个 hex 字符（N14：此前取的是含字面量在内的
/// 前 8 位，恒为 `"tk_live_"`，无法区分 Token；见 §6.2）。
/// 不以 `tk_live_` 开头的输入回退到前 8 位（旧行为）。
/// 注意：此前已入库的行的 `token_prefix` 全是常量 `"tk_live_"`，不做
/// 数据迁移——新 Token 起生效；限流 key 按用户出示的明文现算，立即生效。
pub fn token_prefix(plain: &str) -> String {
    match plain.strip_prefix(TOKEN_PREFIX_STR) {
        Some(rest) => rest.chars().take(8).collect(),
        None => plain.chars().take(8).collect(),
    }
}

/// 生成 256 bit 会话 Cookie 值（§4.3：`iptv_portal_sid`，DB 只存哈希）。
pub fn generate_session_value() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// 生成一次性登录票据（§4.3：60s 单次消费）。
pub fn generate_ticket() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_roundtrip() {
        let t = generate_token();
        assert!(t.starts_with(TOKEN_PREFIX_STR));
        assert_eq!(t.len(), TOKEN_PREFIX_STR.len() + 48);
        let h1 = hash_token(&t);
        let h2 = hash_token(&t);
        assert_eq!(h1, h2);
        assert_ne!(hash_token(&generate_token()), h1);
        assert_eq!(token_prefix(&t).len(), 8);
    }

    #[test]
    fn token_prefix_skips_literal() {
        // N14：前缀是 `tk_live_` 之后的首 8 个 hex 字符，不再恒为字面量。
        let t = generate_token();
        let prefix = token_prefix(&t);
        assert_ne!(prefix, TOKEN_PREFIX_STR);
        assert_eq!(
            prefix,
            &t[TOKEN_PREFIX_STR.len()..TOKEN_PREFIX_STR.len() + 8]
        );
        assert!(prefix.chars().all(|c| c.is_ascii_hexdigit()));
        // 两个 Token 的前缀不同（可区分）；无此前缀的输入回退到前 8 位。
        assert_ne!(token_prefix(&generate_token()), prefix);
        assert_eq!(token_prefix("abcdefgh12345678"), "abcdefgh");
    }

    #[test]
    fn session_value_is_256_bit() {
        assert_eq!(generate_session_value().len(), 64);
        assert_eq!(generate_ticket().len(), 32);
    }
}
