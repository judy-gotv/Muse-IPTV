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

/// A35-M2：哈希专用单许可门——改密/补设/注册的哈希最多
/// 占 1 个 Argon2 全局许可，2 个已登录账号循环改密也
/// 占不满全部许可，登录验密始终至少剩 1 个许可可用。
/// 并发哈希在门外有界等待（5 秒）而非立即 503，合法
/// 并发注册/改密不误伤；等待者不占全局许可。
fn argon2_hash_gate() -> &'static tokio::sync::Semaphore {
    static GATE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    &GATE
}

/// 异步哈希密码：门/信号量有界等待 5 秒仍满时
/// `Err(anyhow!("argon2 overloaded"))`。
pub async fn hash_password_async(password: &str) -> anyhow::Result<String> {
    let wait = std::time::Duration::from_secs(5);
    let hash_permit = tokio::time::timeout(wait, argon2_hash_gate().acquire())
        .await
        .map_err(|_| anyhow::anyhow!("argon2 overloaded"))?
        .map_err(|_| anyhow::anyhow!("argon2 overloaded"))?;
    let permit = tokio::time::timeout(wait, argon2_semaphore().acquire())
        .await
        .map_err(|_| anyhow::anyhow!("argon2 overloaded"))?
        .map_err(|_| anyhow::anyhow!("argon2 overloaded"))?;
    let password = password.to_string();
    tokio::task::spawn_blocking(move || {
        // permit 带进阻塞线程：哈希跑完才释放，限流覆盖整段 CPU 活。
        let _hash_permit = hash_permit;
        let _permit = permit;
        hash_password(&password).map_err(|e| anyhow::anyhow!("argon2 hash failed: {e}"))
    })
    .await
    .map_err(|e| {
        // 低14（v0.1.26）：JoinError（阻塞任务 panic/取消）必须留日志，
        // 不能与普通哈希失败混为一谈静默吞掉。
        tracing::error!("argon2 hash task join failed: {e}");
        anyhow::anyhow!("argon2 task failed: {e}")
    })?
}

/// v0.1.26（中5）：Argon2 信号量当前是否已满。未知账号路径在跑
/// dummy 前先探一次：过载时与真实账号同回 503，避免「真实账号
/// 503、未知账号 401」的存在性预言机。探针只 try_acquire 后
/// 立即释放，不占许可；与真实校验之间存在竞态窗口，但过载
/// 持续期间两条路径的响应类别一致。
pub fn argon2_is_overloaded() -> bool {
    argon2_semaphore().try_acquire().is_err()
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
        Err(e) => {
            // 低14（v0.1.26）：JoinError 当密码错误返回（不泄漏内部
            // 状态给登录口），但必须留 error 日志供定位阻塞池故障。
            tracing::error!("argon2 verify task join failed: {e}");
            Argon2Outcome::Ok(false)
        }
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
/// v0.1.26（中5）：dummy 目标时长按本机一次真实 Argon2id 校验
/// 实测校准（进程内只测一次）。此前写死 50ms：慢机器上真实校验
/// 远超 50ms、快机器上又短于 50ms，时序差仍可枚举账号。校准
/// 在阻塞池跑一次 dummy 哈希校验（不占 Argon2 信号量许可——
/// 校准只发生一次，不构成洪泛面），结果钳制在 20–500ms。
async fn dummy_target_duration() -> Duration {
    static TARGET: tokio::sync::OnceCell<Duration> = tokio::sync::OnceCell::const_new();
    *TARGET
        .get_or_init(|| async {
            let measured = tokio::task::spawn_blocking(|| {
                let started = Instant::now();
                std::hint::black_box(verify_password(DUMMY_PASSWORD_HASH, "calibration"));
                started.elapsed()
            })
            .await
            .unwrap_or_else(|e| {
                tracing::error!("argon2 dummy calibration task failed: {e}");
                Duration::from_millis(50)
            });
            measured.clamp(Duration::from_millis(20), Duration::from_millis(500))
        })
        .await
}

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
    // 睡到校准后的总时长，拉平与真实校验的响应时间量级。
    let target = dummy_target_duration().await;
    if let Some(rest) = target.checked_sub(started.elapsed()) {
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
        let secret = base32_decode(secret_base32)?;
        // 低13（v0.1.26）：空/过短 secret 的码可预测（空 secret 时
        // 任何人都能算出当前码），直接视为坏 secret 拒绝构造。
        // 本系统配给的 secret 为 160 bit（20 字节），下限 10 字节
        // 只挡空串与明显损坏值。
        if secret.len() < 10 {
            return None;
        }
        Some(Self {
            secret,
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
        self.verify_counter(code, now_unix).is_some()
    }

    /// 同 `verify`，命中时返回命中的时间步计数器（供重放防护记账）。
    fn verify_counter(&self, code: &str, now_unix: u64) -> Option<u64> {
        if code.len() != self.digits as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        for delta in [0i64, -1, 1] {
            let t = (now_unix as i64 + delta * self.step as i64).max(0) as u64;
            let expected = self.code_at(t);
            // 等时比较：普通 == 会泄漏逐字节时序。
            let eq = expected
                .bytes()
                .zip(code.bytes())
                .fold(0u8, |acc, (a, b)| acc | (a ^ b));
            if eq == 0 {
                return Some(t / self.step);
            }
        }
        None
    }

    /// 低2（v0.1.26）TOTP 重放防护：同一 secret 的同一时间步码
    /// 只接受一次。90 秒窗口（前后 1 步）内截获的码不能二次登录。
    /// 状态为进程内最小实现：`sha256(账号+secret) -> 已接受计数器集`，
    /// 只记哈希不记 secret 本身；表有界（超上限清掉旧计数器条目）。
    /// 多实例部署时各实例独立记账（单端口单 API 进程为默认形态，
    /// 跨实例重放窗口仍受 90 秒有效期约束）。
    pub fn verify_once(&self, code: &str, now_unix: u64) -> bool {
        self.verify_once_for("", code, now_unix)
    }

    /// A-L10（v0.1.31 审计）：重放记账按账号+secret——旧版
    /// 只按 secret，共用同一 secret 的两个管理员互相封堵
    /// （一人登录后另一人同码被判重放）。account_key 传
    /// 管理员 id 等稳定标识。
    /// A35-L5：记账改精确计数器集（不再记最大值）——未来
    /// 步码也记账防其步内重放，且不封堵当前步合法码
    /// （旧版未来码不记账可重放；记最大值又会封堵当前码）。
    pub fn verify_once_for(&self, account_key: &str, code: &str, now_unix: u64) -> bool {
        let Some(counter) = self.verify_counter(code, now_unix) else {
            return false;
        };
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(account_key.as_bytes());
        hasher.update([0u8]);
        hasher.update(&self.secret);
        let key = hex::encode(hasher.finalize());
        static ACCEPTED: std::sync::OnceLock<Mutex<HashMap<String, Vec<u64>>>> =
            std::sync::OnceLock::new();
        let table = ACCEPTED.get_or_init(|| Mutex::new(HashMap::new()));
        let mut guard = table.lock().unwrap_or_else(|e| e.into_inner());
        let now_counter = now_unix / self.step;
        // 有界：条目过多时清掉计数器明显过期的（当前步 -10 以前）。
        if guard.len() >= 4096 {
            let floor = now_counter.saturating_sub(10);
            guard.retain(|_, used| {
                used.retain(|c| *c >= floor);
                !used.is_empty()
            });
        }
        let used = guard.entry(key).or_default();
        // 只保留窗口附近计数器（前后 1 步 + 未来步提前接受）。
        used.retain(|c| *c + 2 >= now_counter);
        if used.contains(&counter) {
            return false;
        }
        used.push(counter);
        true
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

    /// 中4（v0.1.26）：桶 key 一律哈希截断后入库——调用方拼的
    /// key 可能含无长度校验的 identifier（单 key 近 2MB），原样
    /// 存 HashMap 是内存放大面。SHA-256 前 16 字节 hex（32 字符）
    /// 碰撞概率可忽略，桶语义不变。
    fn bucket_key(key: &str) -> String {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(key.as_bytes());
        hex::encode(&digest[..16])
    }

    /// 命中一次；超限返回 false。
    /// M-J（v0.1.19）：清理改抽样/按需——此前每次 check 持全局
    /// Mutex 全表 `retain`，segment 高频下锁内扫描串行化所有
    /// 分片请求。现在：① 每窗口时长最多一次全表清理；② 每
    /// 256 次 check 抽样清一小批过期桶；③ 新 key 且桶数达上限
    /// 时抽样淘汰过期/最旧桶，桶数有界。已存在 key 的计数路径
    /// 不做任何扫描。
    pub fn check(&self, key: &str) -> bool {
        let key = &Self::bucket_key(key);
        let mut inner = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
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
        // 则淘汰样本内计数最低的一个（同计数取最旧）。中4
        // （v0.1.26）：此前只看新旧，洪泛新 key 可把受害者已接近
        // 上限的登录失败桶挤掉、重置其计数；避开高计数桶后，
        // 被淘汰的只是低计数（多为洪泛自身）桶。
        if inner.buckets.len() >= self.max_buckets {
            let mut victim: Option<(String, u32, Instant)> = None;
            let mut expired: Vec<String> = Vec::new();
            for (k, (count, t)) in inner.buckets.iter().take(256) {
                if now.duration_since(*t) > self.window {
                    expired.push(k.clone());
                } else if victim
                    .as_ref()
                    .is_none_or(|(_, vc, vt)| *count < *vc || (*count == *vc && *t < *vt))
                {
                    victim = Some((k.clone(), *count, *t));
                }
            }
            for k in expired {
                inner.buckets.remove(&k);
            }
            if inner.buckets.len() >= self.max_buckets {
                if let Some((k, _, _)) = victim {
                    inner.buckets.remove(&k);
                }
            }
        }
        inner.buckets.insert(key.clone(), (1, now));
        true
    }

    /// v0.1.20（H-3/H-4 预认证失败限流）：只查不计数——该 key 在
    /// 当前窗口内是否已达上限。失败桶用法：请求进 DB/验密之前先
    /// `is_limited` 拦截，失败后 `record_failure` 记一笔，成功不
    /// 占桶（合法流量不被失败预算误伤，猜测流量在查库前被挡）。
    pub fn is_limited(&self, key: &str) -> bool {
        let inner = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        match inner.buckets.get(&Self::bucket_key(key)) {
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
        let mut inner = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        inner.buckets.remove(&Self::bucket_key(key));
    }

    /// v0.1.26（中7 账号失败桶渐进延迟）：当前窗口内该 key 的
    /// 计数（过期/不存在为 0），只读不计数。
    pub fn failure_count(&self, key: &str) -> u32 {
        let inner = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        match inner.buckets.get(&Self::bucket_key(key)) {
            Some((count, started)) if Instant::now().duration_since(*started) <= self.window => {
                *count
            }
            _ => 0,
        }
    }

    /// 仅测试用：当前桶数。
    #[cfg(test)]
    pub(crate) fn bucket_count(&self) -> usize {
        self.buckets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .buckets
            .len()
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
        // v0.1.17：占满全部许可后，下一次 verify 立即
        // Overloaded（不排队）。A35-M2：哈希有单许可门，
        // 不能再用多路 hash 占满全局许可，直接持信号量。
        let permits = argon2_permits() as u32;
        let _held = argon2_semaphore()
            .acquire_many(permits)
            .await
            .expect("acquire all argon2 permits");
        assert_eq!(
            verify_password_async(DUMMY_PASSWORD_HASH, "x").await,
            Argon2Outcome::Overloaded
        );
        assert!(argon2_is_overloaded());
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
    fn totp_replay_and_empty_secret_rejected() {
        // 低2/低13（v0.1.26）：同一码第二次 verify_once 拒绝；
        // 空/短 secret 构造失败。
        assert!(Totp::new("").is_none());
        assert!(Totp::new("GEZDGNBV").is_none());
        let totp = Totp::new(&generate_totp_secret()).unwrap();
        let now = now_unix();
        let code = totp.code_at(now);
        assert!(totp.verify_once(&code, now));
        assert!(!totp.verify_once(&code, now), "同一 TOTP 码不得重放");
        // 下一时间步的新码仍可接受。
        let next = totp.code_at(now + 30);
        if next != code {
            assert!(totp.verify_once(&next, now + 30));
        }
    }

    #[test]
    fn totp_future_code_recorded_without_blocking_current() {
        // A35-L5：未来步码提前接受后记账——其步内重放被拒，
        // 且当前步合法码不被未来计数器封堵。
        let totp = Totp::new(&generate_totp_secret()).unwrap();
        let base = (now_unix() / 30) * 30;
        let current = totp.code_at(base);
        let future = totp.code_at(base + 30);
        if current == future {
            return; // 极小概率同码，跳过本轮断言
        }
        assert!(totp.verify_once_for("future-test", &future, base));
        assert!(totp.verify_once_for("future-test", &current, base));
        assert!(!totp.verify_once_for("future-test", &future, base + 30));
        assert!(!totp.verify_once_for("future-test", &current, base));
    }

    #[test]
    fn rate_limiter_eviction_keeps_high_count_bucket() {
        // 中4（v0.1.26）：桶满洪泛时淘汰低计数桶，受害者高计数
        // 失败桶不被挤掉重置。
        let rl = RateLimiter::with_max_buckets(5, 60, 8);
        for _ in 0..5 {
            rl.record_failure("victim");
        }
        assert!(rl.is_limited("victim"));
        for i in 0..200 {
            assert!(rl.check(&format!("flood-{i}")));
        }
        assert!(rl.is_limited("victim"), "高计数桶不得被洪泛淘汰");
        assert_eq!(rl.failure_count("victim"), 5);
        // 超长 key 哈希截断后正常计数。
        let long = "x".repeat(100_000);
        assert!(rl.check(&long));
        assert_eq!(rl.failure_count(&long), 1);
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
            // v0.1.26 校准后目标为本机实测 Argon2 时长（钳制
            // 20–500ms），下限断言随钳制下限走。
            started.elapsed() >= std::time::Duration::from_millis(18),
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
