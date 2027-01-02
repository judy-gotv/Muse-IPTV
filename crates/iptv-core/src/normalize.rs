//! 订阅同步的规范化与内容哈希（§7.3）。
//!
//! - 去空格、统一协议、去追踪参数（§7.3 第 3 步）。
//! - `content_hash = sha256(tvg_id|url|name|group)`（§7.3 第 4 步）。
// 作者: Passwd Word

use sha2::{Digest, Sha256};

/// 追踪参数黑名单：同步时从播放地址上剥离，避免同一频道因追踪参数反复“变更”。
pub const TRACKING_PARAMS: &[&str] = &[
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "fbclid",
    "gclid",
    "msclkid",
    "mc_cid",
    "mc_eid",
    "_ga",
    "_gac",
];

/// 规范化播放地址：去首尾空格；`http://` 统一为 `https://` 仅当原地址是 http
/// 且主机不是本地/内网地址时不强制（上游很多仍是 http，强制会断流），
/// 因此本函数只做去空格 + 去追踪参数 + 去默认端口 + 去尾部 `/` 之外的空白。
pub fn normalize_play_url(raw: &str) -> String {
    let trimmed = raw.trim();
    strip_tracking_params(trimmed)
}

/// 剥离追踪查询参数，保留其余参数与原顺序。
/// C45-L14：fragment 先切分（`?a=1#frag` 的 fragment
/// 不随 query 处理、追踪参数在 fragment 后不误剥）；
/// 键先 percent-decode 再比对（`utm%5Fsource` 形态
/// 不再漏剥）。
pub fn strip_tracking_params(url: &str) -> String {
    let (before_frag, fragment) = match url.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (url, None),
    };
    let Some((base, query)) = before_frag.split_once('?') else {
        return url.to_string();
    };
    let kept: Vec<&str> = query
        .split('&')
        .filter(|pair| {
            let key = pair.split_once('=').map(|(k, _)| k).unwrap_or(pair);
            !TRACKING_PARAMS.contains(&percent_decode_key(key).as_str())
        })
        .collect();
    let mut out = if kept.is_empty() {
        base.to_string()
    } else {
        format!("{}?{}", base, kept.join("&"))
    };
    if let Some(fragment) = fragment {
        out.push('#');
        out.push_str(fragment);
    }
    out
}

/// 查询键 percent-decode（非法 % 原样保留，`+` 按
/// 空格——键名含空格的追踪参数不存在，解码后不命中
/// 黑名单即保留原样）。
fn percent_decode_key(key: &str) -> String {
    let bytes = key.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = |b: u8| -> Option<u8> {
                    match b {
                        b'0'..=b'9' => Some(b - b'0'),
                        b'a'..=b'f' => Some(b - b'a' + 10),
                        b'A'..=b'F' => Some(b - b'A' + 10),
                        _ => None,
                    }
                };
                if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                    out.push(h * 16 + l);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// §7.3：`content_hash = sha256(tvg_id|url|name|group)`。
/// C45-L14：字段改长度前缀编码（u64 BE 长度+字节）——
/// 旧版 `|` 拼接，字段含 `|` 时可构造碰撞（tvg_id/
/// name/group 均上游可控），upsert 变更判定被绕。
/// 注意：哈希值整体变化，升级后首轮同步全部频道
/// 判为变更走一遍更新（幂等），此后恢复增量。
pub fn content_hash(tvg_id: &str, url: &str, name: &str, group: &str) -> String {
    let mut h = Sha256::new();
    for field in [tvg_id, &normalize_play_url(url), name.trim(), group.trim()] {
        h.update((field.len() as u64).to_be_bytes());
        h.update(field.as_bytes());
    }
    hex::encode(h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracking_params_stripped() {
        assert_eq!(
            strip_tracking_params("https://x.example/a.m3u8?utm_source=a&id=1&fbclid=z"),
            "https://x.example/a.m3u8?id=1"
        );
        assert_eq!(
            strip_tracking_params("https://x.example/a.m3u8"),
            "https://x.example/a.m3u8"
        );
    }

    #[test]
    fn hash_is_stable_and_sensitive() {
        let a = content_hash("cctv5.cn", "https://x/a.m3u8", "CCTV-5", "体育");
        let b = content_hash("cctv5.cn", "https://x/a.m3u8", "CCTV-5", "体育");
        let c = content_hash("cctv5.cn", "https://x/b.m3u8", "CCTV-5", "体育");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 64);
    }
}
