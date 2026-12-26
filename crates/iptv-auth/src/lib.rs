//! 密码哈希、会话、TOTP、限流（开发文档 §1.1、§2、§13）。
//!
//! - 管理员密码：Argon2id（PHC 串入库，永不明文）。
//! - TOTP：RFC 6238 自研实现（HMAC-SHA1 + Base32），不依赖 `totp-rs` 的
//!   版本 API；含 RFC 6238 测试向量单测。
//! - IP 脱敏：`192.168.1.23` → `192.168.***.**`（§4.1 门户展示）。
// 作者: Passwd Word

use argon2::password_hash::{
    rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString,
};
use argon2::Argon2;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type HmacSha1 = Hmac<Sha1>;

/// 账号密码哈希（Argon2id，默认参数；管理员与门户用户共用）。
pub fn hash_password(password: &str) -> Result<String, argon2::password_hash::Error> {
    let salt = SaltString::generate(&mut OsRng);
    Ok(Argon2::default()
        .hash_password(password.as_bytes(), &salt)?
        .to_string())
}

/// 校验账号密码。哈希损坏时返回 false（不抛错，避免登录口信息泄露）。
pub fn verify_password(hash: &str, password: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// N12：管理员登录时序拉平用的固定假哈希（Argon2id，`Argon2::default()`
/// 参数；明文无人知道、永不用于登录，只烧时间）。
/// 用户不存在时仍对它跑一次 `verify_password` 再返回 401，耗时与真实
/// 校验同一量级，否则可用响应时间差枚举管理员用户名。
pub const DUMMY_PASSWORD_HASH: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$yYwjos7APi/1yaj3RIGKoA$fD7OTeuU0u7scg5JWCBvM7uR8Vwl8aOVW3FN3LWCSY0";

// ---------------------------------------------------------------------------
// Argon2 异步接口（v0.1.17）：Argon2id 是纯 CPU 活，直接在 async handler
// 里跑会占住 tokio 工作线程、拖垮整站；一律走 `spawn_blocking`，并用
// 全局信号量限流（默认 2 并发，`IPTV_ARGON2_CONCURRENCY` 可覆盖
// 1..=8，非法值回落默认）。信号量满时立即返回，不排队：调用方按
// 503 处理（登录/注册/改密/建管理员），不让登录口成为放大器。
// ---------------------------------------------------------------------------

/// `verify_password_async` 的结果：`Ok(bool)` 为校验结论，
/// `Overloaded` 为信号量已满（调用方返回 503）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Argon2Outcome {
    Ok(bool),
    Overloaded,
}

/// Argon2 信号量并发数（进程内只读一次环境变量，后续调用共用）。
fn argon2_permits() -> usize {
    std::env::var("IPTV_ARGON2_CONCURRENCY")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|n| (1..=8).contains(n))
        .unwrap_or(2)
}

fn argon2_semaphore() -> &'static tokio::sync::Semaphore {
    static SEM: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    SEM.get_or_init(|| tokio::sync::Semaphore::new(argon2_permits()))
}

/// 异步哈希密码：信号量满时立即 `Err(anyhow!("argon2 overloaded"))`。
pub async fn hash_password_async(password: &str) -> anyhow::Result<String> {
    let permit = argon2_semaphore()
        .try_acquire()
        .map_err(|_| anyhow::anyhow!("argon2 overloaded"))?;
    let password = password.to_string();
    tokio::task::spawn_blocking(move || {
        // permit 带进阻塞线程：哈希跑完才释放，限流覆盖整段 CPU 活。
        let _permit = permit;
        hash_password(&password).map_err(|e| anyhow::anyhow!("argon2 hash failed: {e}"))
    })
    .await
    .map_err(|e| anyhow::anyhow!("argon2 task failed: {e}"))?
}

/// 异步校验密码：信号量满时返回 `Argon2Outcome::Overloaded`（不抛错，
/// 调用方据此返回 503；哈希损坏仍返回 `Ok(false)`，与同步版一致）。
pub async fn verify_password_async(hash: &str, password: &str) -> Argon2Outcome {
    let Ok(permit) = argon2_semaphore().try_acquire() else {
        return Argon2Outcome::Overloaded;
    };
    let hash = hash.to_string();
    let password = password.to_string();
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        verify_password(&hash, &password)
    })
    .await
    {
        Ok(matched) => Argon2Outcome::Ok(matched),
        Err(_) => Argon2Outcome::Ok(false),
    }
}

/// M-K（v0.1.19）：dummy 时序拉平校验——不占 Argon2 信号量。
/// 此前未知用户/无密码/未知管理员都走同一信号量跑满一次
/// Argon2，轮换 identifier+IP 可占满 2 许可让合法登录持续 503，
/// 且过载时 dummy 被忽略、时序拉平也失效。改固定成本填充：
/// 迭代 HMAC-SHA256 烧少量 CPU + 睡到固定时长（约一次 Argon2id
/// 默认参数校验的量级），不占许可、不占 blocking 池；合法登录
/// 的许可与 CPU 不受 dummy 洪泛影响。结论恒为 false（调用方
/// 本就只烧时间后返回 401）。
pub async fn verify_dummy_password_async(password: &str) {
    use hmac::Mac as _;
    let started = Instant::now();
    // 固定成本 CPU 填充（与密码长度无关的迭代次数）。
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(DUMMY_PASSWORD_HASH.as_bytes())
        .expect("hmac key");
    mac.update(password.as_bytes());
    let mut acc = mac.finalize().into_bytes();
    for _ in 0..4096 {
        let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(&acc).expect("hmac key");
        mac.update(DUMMY_PASSWORD_HASH.as_bytes());
        acc = mac.finalize().into_bytes();
    }
    std::hint::black_box(acc);
    // 睡到固定总时长，拉平与真实校验的响应时间量级。
    const DUMMY_TARGET: Duration = Duration::from_millis(50);
    if let Some(rest) = DUMMY_TARGET.checked_sub(started.elapsed()) {
        tokio::time::sleep(rest).await;
    }
}

/// SHA-256 hex（会话哈希与客户端指纹用）。
pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(data))
}

/// IP 脱敏：保留前两段（IPv4）或前 4 组（IPv6），其余打码。
pub fn mask_ip(ip: &str) -> String {
    if let Ok(addr) = ip.parse::<std::net::IpAddr>() {
        match addr {
            std::net::IpAddr::V4(v4) => {
                let o = v4.octets();
                format!("{}.{}.***.**", o[0], o[1])
            }
            std::net::IpAddr::V6(v6) => {
                let s = v6.segments();
                format!("{:x}:{:x}:{:x}:{:x}::****", s[0], s[1], s[2], s[3])
            }
        }
    } else {
        "***".to_string()
    }
}

// ---------------------------------------------------------------------------
// TOTP（RFC 6238）
// ---------------------------------------------------------------------------

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut buf: u32 = 0;
    let mut bits = 0;
    for &b in data {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32_ALPHABET[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32_ALPHABET[((buf << (5 - bits)) & 31) as usize] as char);
    }
    while out.len() % 8 != 0 {
        out.push('=');
    }
    out
}

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits = 0;
    for c in s.trim_end_matches('=').chars() {
        let v = BASE32_ALPHABET
            .iter()
            .position(|&x| x as char == c.to_ascii_uppercase())? as u32;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

/// 生成 TOTP 密钥（160 bit，Base32）。
pub fn generate_totp_secret() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 20];
    rand::thread_rng().fill_bytes(&mut bytes);
    base32_encode(&bytes)
}

pub struct Totp {
    secret: Vec<u8>,
    digits: u32,
    step: u64,
}

impl Totp {
    pub fn new(secret_base32: &str) -> Option<Self> {
        Some(Self {
            secret: base32_decode(secret_base32)?,
            digits: 6,
            step: 30,
        })
    }

    pub fn code_at(&self, unix_secs: u64) -> String {
        let counter = unix_secs / self.step;
        let mut mac = HmacSha1::new_from_slice(&self.secret).expect("hmac key");
        mac.update(&counter.to_be_bytes());
        let hash = mac.finalize().into_bytes();
        let offset = (hash[hash.len() - 1] & 0x0f) as usize;
        let code = (((hash[offset] & 0x7f) as u32) << 24)
            | ((hash[offset + 1] as u32) << 16)
            | ((hash[offset + 2] as u32) << 8)
            | (hash[offset + 3] as u32);
        let modulus = 10u32.pow(self.digits);
        format!("{:0width$}", code % modulus, width = self.digits as usize)
    }

    /// 校验当前码，允许前后 1 步漂移（`window = 1`）。
    pub fn verify(&self, code: &str, now_unix: u64) -> bool {
        if code.len() != self.digits as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        for delta in [0i64, -1, 1] {
            let t = (now_unix as i64 + delta * self.step as i64).max(0) as u64;
            if self.code_at(t) == code {
                return true;
            }
        }
        false
    }

    pub fn provisioning_uri(&self, account: &str, issuer: &str) -> String {
        format!(
            "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits=6&period=30",
            url_encode(issuer),
            url_encode(account),
            base32_encode(&self.secret),
            url_encode(issuer)
        )
    }
}

fn url_encode(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '-' | '_' | '.' | '~' => c.to_string(),
            _ => format!("%{:02X}", c as u32),
        })
        .collect()
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// 内存限流（§13：按 IP / 账号标识限流），登录口轻量实现。
// ---------------------------------------------------------------------------

pub struct RateLimiter {
    limit: u32,
    window: Duration,
    buckets: Mutex<RateLimiterInner>,
    max_buckets: usize,
}

struct RateLimiterInner {
    buckets: HashMap<String, (u32, Instant)>,
    /// 上次全表清理时刻（M-J：不再每次 check 全表 retain）。
    last_prune: Instant,
    /// check 计数（抽样清理节拍）。
    checks: u64,
}

/// M-J（v0.1.19）：桶数上限——窗口内不同 key 无界堆积（分布式
/// IP 轮换）时内存有界；满时抽样淘汰（见 `check`）。
pub const RATE_LIMITER_MAX_BUCKETS: usize = 20_000;

impl RateLimiter {
    pub fn new(limit: u32, window_secs: u64) -> Self {
        Self::with_max_buckets(limit, window_secs, RATE_LIMITER_MAX_BUCKETS)
    }

    fn with_max_buckets(limit: u32, window_secs: u64, max_buckets: usize) -> Self {
        Self {
            limit,
            window: Duration::from_secs(window_secs),
            buckets: Mutex::new(RateLimiterInner {
                buckets: HashMap::new(),
                last_prune: Instant::now(),
                checks: 0,
            }),
            max_buckets,
        }
    }

    /// 命中一次；超限返回 false。
    /// M-J（v0.1.19）：清理改抽样/按需——此前每次 check 持全局
    /// Mutex 全表 `retain`，segment 高频下锁内扫描串行化所有
    /// 分片请求。现在：① 每窗口时长最多一次全表清理；② 每
    /// 256 次 check 抽样清一小批过期桶；③ 新 key 且桶数达上限
    /// 时抽样淘汰过期/最旧桶，桶数有界。已存在 key 的计数路径
    /// 不做任何扫描。
    pub fn check(&self, key: &str) -> bool {
        let mut inner = self.buckets.lock().unwrap();
        let now = Instant::now();
        inner.checks = inner.checks.wrapping_add(1);
        // ① 周期性全表清理（至多每窗口一次，摊薄到高频路径可忽略）。
        if now.duration_since(inner.last_prune) >= self.window {
            inner
                .buckets
                .retain(|_, (_, t)| now.duration_since(*t) <= self.window);
            inner.last_prune = now;
        } else if inner.checks % 256 == 0 {
            // ② 抽样清理：只扫前 256 个桶里的过期项。
            let expired: Vec<String> = inner
                .buckets
                .iter()
                .take(256)
                .filter(|(_, (_, t))| now.duration_since(*t) > self.window)
                .map(|(k, _)| k.clone())
                .collect();
            for k in expired {
                inner.buckets.remove(&k);
            }
        }
        if let Some(entry) = inner.buckets.get_mut(key) {
            if now.duration_since(entry.1) > self.window {
                *entry = (1, now);
                return true;
            }
            if entry.0 >= self.limit {
                return false;
            }
            entry.0 += 1;
            return true;
        }
        // ③ 新 key 且达上限：抽样淘汰——先清样本内过期桶，仍满
        // 则淘汰样本内最旧的一个（有界 O(样本)，不全表扫描）。
        if inner.buckets.len() >= self.max_buckets {
            let mut oldest: Option<(String, Instant)> = None;
            let mut expired: Vec<String> = Vec::new();
            for (k, (_, t)) in inner.buckets.iter().take(128) {
                if now.duration_since(*t) > self.window {
                    expired.push(k.clone());
                } else if oldest.as_ref().is_none_or(|(_, ot)| *t < *ot) {
                    oldest = Some((k.clone(), *t));
                }
            }
            for k in expired {
                inner.buckets.remove(&k);
            }
            if inner.buckets.len() >= self.max_buckets {
                if let Some((k, _)) = oldest {
                    inner.buckets.remove(&k);
                }
            }
        }
        inner.buckets.insert(key.to_string(), (1, now));
        true
    }

    /// v0.1.20（H-3/H-4 预认证失败限流）：只查不计数——该 key 在
    /// 当前窗口内是否已达上限。失败桶用法：请求进 DB/验密之前先
    /// `is_limited` 拦截，失败后 `record_failure` 记一笔，成功不
    /// 占桶（合法流量不被失败预算误伤，猜测流量在查库前被挡）。
    pub fn is_limited(&self, key: &str) -> bool {
        let inner = self.buckets.lock().unwrap();
        match inner.buckets.get(key) {
            Some((count, started)) => {
                Instant::now().duration_since(*started) <= self.window && *count >= self.limit
            }
            None => false,
        }
    }

    /// v0.1.20：记一笔失败（与 `check` 同计数语义，忽略返回值——
    /// 已达上限时计数停在上限，`is_limited` 持续为真直至窗口过期）。
    pub fn record_failure(&self, key: &str) {
        let _ = self.check(key);
    }

    /// m25：清掉某 key 的计数（成功登录后调用，成功不占限流桶）。
    pub fn reset(&self, key: &str) {
        let mut inner = self.buckets.lock().unwrap();
        inner.buckets.remove(key);
    }

    /// 仅测试用：当前桶数。
    #[cfg(test)]
    pub(crate) fn bucket_count(&self) -> usize {
        self.buckets.lock().unwrap().buckets.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 两个 async Argon2 单测共用全局信号量（默认 2 许可），并行跑会
    /// 互相挤占致假失败；用测试内互斥锁串行化。
    fn argon2_test_lock() -> &'static tokio::sync::Mutex<()> {
        static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
        LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
    }

    #[test]
    fn password_roundtrip() {
        let h = hash_password("correct horse battery staple").unwrap();
        assert!(verify_password(&h, "correct horse battery staple"));
        assert!(!verify_password(&h, "wrong"));
        assert!(!verify_password("not-a-hash", "x"));
    }

    #[tokio::test]
    async fn password_async_roundtrip() {
        let _guard = argon2_test_lock().lock().await;
        let h = hash_password_async("correct horse battery staple")
            .await
            .unwrap();
        assert!(matches!(
            verify_password_async(&h, "correct horse battery staple").await,
            Argon2Outcome::Ok(true)
        ));
        assert!(matches!(
            verify_password_async(&h, "wrong").await,
            Argon2Outcome::Ok(false)
        ));
        assert!(matches!(
            verify_password_async("not-a-hash", "x").await,
            Argon2Outcome::Ok(false)
        ));
    }

    #[tokio::test]
    async fn argon2_semaphore_overload() {
        let _guard = argon2_test_lock().lock().await;
        // v0.1.17：占满全部许可后，下一次 verify 立即 Overloaded（不排队）。
        // 并行单测可能偷占许可：占满失败就重试，最多 5 轮。
        let permits = std::env::var("IPTV_ARGON2_CONCURRENCY")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|n| (1..=8).contains(n))
            .unwrap_or(2);
        for _ in 0..5 {
            let mut holders = Vec::new();
            for _ in 0..permits {
                holders.push(tokio::spawn(hash_password_async("overload-holder")));
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            let outcome = verify_password_async(DUMMY_PASSWORD_HASH, "x").await;
            // 回收占位任务（无论成败都 join，避免泄漏到下一轮）。
            for h in holders {
                let _ = h.await;
            }
            if outcome == Argon2Outcome::Overloaded {
                return;
            }
        }
        panic!("argon2 semaphore never reported Overloaded with {permits} permits held");
    }

    #[test]
    fn totp_rfc6238_vectors() {
        // RFC 6238 附录 B：secret = "12345678901234567890" 的 ASCII，
        // Base32 为 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ。
        let totp = Totp::new("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        assert_eq!(totp.code_at(59), "287082");
        assert_eq!(totp.code_at(1_111_111_109), "081804");
        assert_eq!(totp.code_at(1_111_111_111), "050471");
        assert!(totp.verify("287082", 59));
        assert!(!totp.verify("287083", 59));
    }

    #[test]
    fn mask_ip_cases() {
        assert_eq!(mask_ip("192.168.1.23"), "192.168.***.**");
        assert_eq!(mask_ip("10.0.0.1"), "10.0.***.**");
        assert_eq!(mask_ip("garbage"), "***");
    }

    #[test]
    fn rate_limiter_blocks() {
        let rl = RateLimiter::new(2, 60);
        assert!(rl.check("ip-1"));
        assert!(rl.check("ip-1"));
        assert!(!rl.check("ip-1"));
        assert!(rl.check("ip-2"));
    }

    #[test]
    fn rate_limiter_reset_clears_key() {
        // m25：成功登录后重置该 key，成功不占限流桶；其他 key 不受影响。
        let rl = RateLimiter::new(2, 60);
        assert!(rl.check("admin-login:alice:1.2.3.4"));
        assert!(rl.check("admin-login:alice:1.2.3.4"));
        assert!(!rl.check("admin-login:alice:1.2.3.4"));
        rl.reset("admin-login:alice:1.2.3.4");
        assert!(rl.check("admin-login:alice:1.2.3.4"));
        assert!(rl.check("admin-login:alice:1.2.3.4"));
    }

    #[test]
    fn rate_limiter_bucket_count_is_capped() {
        // M-J：不同 key 无界堆积时桶数有界（抽样淘汰），已存在
        // key 的计数不受淘汰影响。
        let rl = RateLimiter::with_max_buckets(2, 60, 8);
        assert!(rl.check("keep"));
        assert!(rl.check("keep"));
        for i in 0..100 {
            assert!(rl.check(&format!("flood-{i}")));
            assert!(rl.bucket_count() <= 8, "buckets must stay capped");
        }
    }

    #[tokio::test]
    async fn dummy_verify_does_not_occupy_argon2_permits() {
        // M-K：占满全部 Argon2 许可时 dummy 仍按固定成本完成
        // （不返回 Overloaded、不排队等许可）。
        let _guard = argon2_test_lock().lock().await;
        let permits = argon2_permits();
        let mut holders = Vec::new();
        for _ in 0..permits {
            holders.push(tokio::spawn(hash_password_async("dummy-holder")));
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        let started = Instant::now();
        verify_dummy_password_async("whatever").await;
        assert!(
            started.elapsed() >= std::time::Duration::from_millis(40),
            "dummy must burn fixed cost for timing flattening"
        );
        for h in holders {
            let _ = h.await;
        }
    }

    #[test]
    fn rate_limiter_failure_bucket_peek_and_record() {
        // H-3/H-4：is_limited 只查不计数（多次 peek 不占桶），
        // record_failure 记满后才拦截，其他 key 不受影响。
        let rl = RateLimiter::new(3, 60);
        for _ in 0..10 {
            assert!(!rl.is_limited("sub-fail:1.2.3.4"));
        }
        rl.record_failure("sub-fail:1.2.3.4");
        rl.record_failure("sub-fail:1.2.3.4");
        assert!(!rl.is_limited("sub-fail:1.2.3.4"));
        rl.record_failure("sub-fail:1.2.3.4");
        assert!(rl.is_limited("sub-fail:1.2.3.4"));
        assert!(!rl.is_limited("sub-fail:5.6.7.8"));
        rl.reset("sub-fail:1.2.3.4");
        assert!(!rl.is_limited("sub-fail:1.2.3.4"));
    }

    #[test]
    fn rate_limiter_prunes_expired_buckets() {
        // N13：过期桶在下一次 `check` 时被顺带清掉，不随不同 key 无界增长。
        let rl = RateLimiter::new(2, 1);
        assert!(rl.check("admin-login:alice:1.2.3.4"));
        assert!(rl.check("admin-login:bob:1.2.3.4"));
        assert_eq!(rl.bucket_count(), 2);
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert!(rl.check("admin-login:carol:1.2.3.4"));
        assert_eq!(rl.bucket_count(), 1, "过期桶应被清掉，只剩新 key");
        // 过期后旧 key 从 1 重新计数，不再被旧桶挡住。
        assert!(rl.check("admin-login:alice:1.2.3.4"));
    }
}
