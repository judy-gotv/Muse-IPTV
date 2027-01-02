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

/// A35-M2/A37-L10：哈希许可门——哈希最多占「全局许可-1」
/// 个，登录验密始终至少剩 1 个许可可用（旧版写死单许可：
/// 全局许可调大时哈希吞吐被单许可饿死；全局许可=1 时
/// 「至少剩 1 个」注释不成立，哈希照样占满唯一许可，
/// 靠验密侧有界等待兜底，见 verify_password_async）。
/// 并发哈希在门外有界等待（5 秒）而非立即 503，合法
/// 并发注册/改密不误伤；等待者不占全局许可。
fn argon2_hash_gate_permits(total: usize) -> usize {
    total.saturating_sub(1).max(1)
}

/// A42-M5：argon2 等待队列上限——旧版 acquire 队列无界，
/// 登录洪泛可堆积任意多等待任务（内存/任务放大）。超上限
/// 立即 Overloaded（验密侧仍补齐 1 秒时序，见下）。
fn argon2_waiter_cap() -> usize {
    argon2_permits().saturating_mul(32).max(32)
}

struct Argon2Waiter(&'static std::sync::atomic::AtomicUsize);

impl Argon2Waiter {
    fn try_enter(counter: &'static std::sync::atomic::AtomicUsize) -> Option<Self> {
        use std::sync::atomic::Ordering;
        if counter.fetch_add(1, Ordering::SeqCst) >= argon2_waiter_cap() {
            counter.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Self(counter))
    }
}

impl Drop for Argon2Waiter {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

fn argon2_verify_waiters() -> &'static std::sync::atomic::AtomicUsize {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    &N
}

fn argon2_hash_waiters() -> &'static std::sync::atomic::AtomicUsize {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    &N
}

/// A42-M5：过载响应统一时长——未知账号探针过载时与已知
/// 账号验密等满 1 秒同口径，不再「未知立即 503、已知等
/// 1 秒」成存在性时序预言机。
pub async fn argon2_overload_wait() {
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
}

fn argon2_hash_gate() -> &'static tokio::sync::Semaphore {
    static GATE: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    GATE.get_or_init(|| tokio::sync::Semaphore::new(argon2_hash_gate_permits(argon2_permits())))
}

/// 异步哈希密码：门/信号量有界等待 5 秒仍满时
/// `Err(anyhow!("argon2 overloaded"))`。
pub async fn hash_password_async(password: &str) -> anyhow::Result<String> {
    // A42-M5：两段等待共用一个 5 秒总期限（旧版各等 5 秒，
    // 持 hash 门等全局许可最长约 10 秒，连带注册/改密 503）；
    // 等待队列有上限，超限立即 overloaded。
    let Some(_waiter) = Argon2Waiter::try_enter(argon2_hash_waiters()) else {
        return Err(anyhow::anyhow!("argon2 overloaded"));
    };
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let hash_permit = tokio::time::timeout_at(deadline, argon2_hash_gate().acquire())
        .await
        .map_err(|_| anyhow::anyhow!("argon2 overloaded"))?
        .map_err(|_| anyhow::anyhow!("argon2 overloaded"))?;
    let permit = tokio::time::timeout_at(deadline, argon2_semaphore().acquire())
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
    // A44-L5：探针同时看验密等待队列——有等待者说明许可
    // 持续被占，未知账号走 dummy 立即回 401 而已知账号
    // 排队 1 秒回 503 的时序差收窄（竞态窗口仍在，见记录）。
    argon2_verify_waiters().load(std::sync::atomic::Ordering::SeqCst) > 0
        || argon2_semaphore().try_acquire().is_err()
}

/// 异步校验密码：信号量满时返回 `Argon2Outcome::Overloaded`（不抛错，
/// 调用方据此返回 503；哈希损坏仍返回 `Ok(false)`，与同步版一致）。
pub async fn verify_password_async(hash: &str, password: &str) -> Argon2Outcome {
    // A37-L10：有界等待（1 秒）而非立即 503——全局许可=1
    // 时哈希占满唯一许可，立即 503 会让合法登录在一次
    // 注册/改密期间必挂；等一轮 Argon2 时长通常即拿到。
    // 持续过载仍在 1 秒后回 Overloaded（503），不无限排队。
    // A42-M5：等待队列有上限；无论队列满立即拒还是等满
    // 1 秒超时，Overloaded 总时长统一约 1 秒（与未知账号
    // 探针的 argon2_overload_wait 同口径，堵时序预言机）。
    let started = Instant::now();
    let waiter = Argon2Waiter::try_enter(argon2_verify_waiters());
    let permit = match waiter {
        Some(_waiter) => {
            match tokio::time::timeout(
                std::time::Duration::from_secs(1),
                argon2_semaphore().acquire(),
            )
            .await
            {
                Ok(Ok(permit)) => Some(permit),
                _ => None,
            }
        }
        None => None,
    };
    let Some(permit) = permit else {
        if let Some(rest) = std::time::Duration::from_secs(1).checked_sub(started.elapsed()) {
            tokio::time::sleep(rest).await;
        }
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
    let started = Instant::now();
    // A42-M5：4096 次 HMAC 移到 blocking 池——旧版在 async
    // worker 上跑，dummy 洪泛可饱和执行线程拖垮整站。
    // A44-L5：dummy 阻塞任务有界（64 路）——旧版队列无界，
    // 分布式 dummy 洪泛可堆积 blocking 队列；满时跳过 CPU
    // 填充只睡满目标时长，时序口径不变。密码只截前 1024
    // 字节进 HMAC（成本固定，超长串不再整串克隆进队列）。
    static DUMMY_INFLIGHT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    struct DummyGuard;
    impl Drop for DummyGuard {
        fn drop(&mut self) {
            DUMMY_INFLIGHT.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
    let guard = if DUMMY_INFLIGHT.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < 64 {
        Some(DummyGuard)
    } else {
        DUMMY_INFLIGHT.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        None
    };
    let password: String = password.chars().take(1024).collect();
    if guard.is_some() {
        let _ = tokio::task::spawn_blocking(move || {
            let _guard = guard;
            use hmac::Mac as _;
            // 固定成本 CPU 填充（与密码长度无关的迭代次数）。
            let mut mac =
                hmac::Hmac::<sha2::Sha256>::new_from_slice(DUMMY_PASSWORD_HASH.as_bytes())
                    .expect("hmac key");
            mac.update(password.as_bytes());
            let mut acc = mac.finalize().into_bytes();
            for _ in 0..4096 {
                let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(&acc).expect("hmac key");
                mac.update(DUMMY_PASSWORD_HASH.as_bytes());
                acc = mac.finalize().into_bytes();
            }
            std::hint::black_box(acc);
        })
        .await;
    }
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
        if guard.len() >= 512 {
            let floor = now_counter.saturating_sub(10);
            guard.retain(|_, used| {
                used.retain(|c| *c >= floor);
                !used.is_empty()
            });
        }
        // A42-L12：表满且清理后仍满时新账号 fail-closed，
        // 不再无界增长（4096 个活跃管理员才可能触及）。
        if guard.len() >= 4096 && !guard.contains_key(&key) {
            return false;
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
    // A42-L12：按 UTF-8 字节百分号编码——旧版按 char 码点
    // 编码，非 ASCII 账号/issuer 生成错误 URI。
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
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

/// A37-L9：滑动窗口桶——当前窗口计数 + 上一窗口计数，
/// 有效计数按上一窗口剩余权重折算（固定窗口在窗口边界
/// 可双倍突发：上一窗末尾打满 + 下一窗开头打满）。
#[derive(Clone, Copy)]
struct Bucket {
    curr: u32,
    prev: u32,
    window_start: Instant,
}

impl Bucket {
    fn new(now: Instant) -> Self {
        Self {
            curr: 0,
            prev: 0,
            window_start: now,
        }
    }

    /// 把桶滚动到 `now` 所在窗口（跨 1 窗 curr→prev，
    /// 跨 ≥2 窗清零）。
    fn roll(&mut self, now: Instant, window: Duration) {
        let elapsed = now.duration_since(self.window_start);
        if elapsed >= window * 2 {
            self.curr = 0;
            self.prev = 0;
            self.window_start = now;
        } else if elapsed >= window {
            self.prev = self.curr;
            self.curr = 0;
            self.window_start += window;
        }
    }

    /// 折算有效计数（上一窗口按剩余比例加权）。
    fn effective(&self, now: Instant, window: Duration) -> f64 {
        let elapsed = now.duration_since(self.window_start).as_secs_f64();
        let w = window.as_secs_f64();
        if w <= 0.0 || elapsed >= w * 2.0 {
            return 0.0;
        }
        if elapsed >= w {
            // 尚未 roll 的读路径：curr 已成上一窗口。
            return self.curr as f64 * (1.0 - (elapsed - w) / w);
        }
        self.prev as f64 * (1.0 - elapsed / w) + self.curr as f64
    }

    fn expired(&self, now: Instant, window: Duration) -> bool {
        now.duration_since(self.window_start) >= window * 2
    }
}

struct RateLimiterInner {
    buckets: HashMap<String, Bucket>,
    /// 上次全表清理时刻（M-J：不再每次 check 全表 retain）。
    last_prune: Instant,
    /// check 计数（抽样清理节拍）。
    checks: u64,
    /// A44-L2：抽样窗口轮转游标——旧版恒扫迭代前 1024
    /// 桶，样本外过期桶可长期滞留使表恒满。
    sample_cursor: usize,
}

/// M-J（v0.1.19）：桶数上限——窗口内不同 key 无界堆积（分布式
/// IP 轮换）时内存有界；满时抽样淘汰（见 `check`）。
pub const RATE_LIMITER_MAX_BUCKETS: usize = 20_000;

/// A37-L9：桶满且样本内无可淘汰桶时，新 key 共用的溢出
/// 桶 key（哈希后入库，与普通 key 同空间但不可被外部
/// key 命中——外部 key 先经 bucket_key 哈希）。
const OVERFLOW_BUCKET: &str = "\0overflow";

/// A42-L3：`RateLimiter::check_reserved` 的预记令牌。
pub struct RateReservation {
    bucket: String,
    window_start: Instant,
}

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
                sample_cursor: 0,
            }),
            max_buckets,
        }
    }

    /// 中4（v0.1.26）：桶 key 一律哈希后入库——调用方拼的
    /// key 可能含无长度校验的 identifier（单 key 近 2MB），原样
    /// 存 HashMap 是内存放大面。A42-L13：用完整 SHA-256 hex
    /// （旧版截 128 bit，理论碰撞面消除；20k 桶多占约 1MB）。
    fn bucket_key(key: &str) -> String {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(key.as_bytes()))
    }

    /// A42-M2：key 的有效计数（已哈希 key）——自身桶不存在
    /// 且表已满时，计数落在共享溢出桶，peek 必须能感知
    /// （旧版 is_limited/failure_count 对溢出不可见：失败桶
    /// 被洪泛填满后受害者渐进延迟失效、订阅预记退不回）。
    /// A44-M2/A45-L3：溢出桶独立衰减——窗口取正常窗口
    /// 的 1/8（下限 5 秒）。旧版溢出桶与正常桶同窗口，
    /// 填满后单 IP 约 6 次/分钟轮换标识即可把溢出维持
    /// 在上限、集体锁死所有无自身桶的标识；1/4 窗维持
    /// 成本约 20 次/分钟仍低于单 IP 聚合上限 30/分钟，
    /// 1/8 窗后 login（5/60 秒）维持需约 40 次/分钟、
    /// account_fail（60/600 秒）约 48 次/分钟，均超单
    /// IP 聚合上限，单 IP 维持不住。
    fn overflow_window(window: Duration) -> Duration {
        (window / 8).max(Duration::from_secs(5)).min(window)
    }

    fn effective_locked(
        inner: &RateLimiterInner,
        hashed_key: &str,
        now: Instant,
        window: Duration,
        max_buckets: usize,
    ) -> f64 {
        if let Some(bucket) = inner.buckets.get(hashed_key) {
            return bucket.effective(now, window);
        }
        if inner.buckets.len() >= max_buckets {
            if let Some(overflow) = inner.buckets.get(OVERFLOW_BUCKET) {
                return overflow.effective(now, Self::overflow_window(window));
            }
        }
        0.0
    }

    /// 抽样清理过期桶（A42-L13：不再每窗口持锁全表 retain
    /// 扫 20k 桶；过期桶靠抽样 + 满表淘汰回收，桶数有界）。
    fn prune_sample(inner: &mut RateLimiterInner, now: Instant, window: Duration) {
        inner.checks = inner.checks.wrapping_add(1);
        if inner.checks % 256 == 0 {
            // A44-L2：样本窗口轮转（游标每轮推进 1024），
            // 全表桶最终都会被扫到，不再恒看迭代前 1024。
            let len = inner.buckets.len().max(1);
            let start = inner.sample_cursor % len;
            inner.sample_cursor = start.wrapping_add(1024);
            let expired: Vec<String> = inner
                .buckets
                .iter()
                .enumerate()
                .filter(|(i, _)| {
                    let rel = (i + len - start) % len;
                    rel < 1024
                })
                .filter(|(_, (_, b))| b.expired(now, window))
                .map(|(_, (k, _))| k.clone())
                .collect();
            for k in expired {
                inner.buckets.remove(&k);
            }
            inner.last_prune = now;
        }
    }

    /// A45-L1③：reset 建的零桶保护期——零计数且窗口
    /// 起点在一个窗口内者不作淘汰 victim（旧版零桶
    /// effective=0 是最低 victim，新 key 洪泛优先淘汰
    /// 成功者零桶、豁免被轻易打掉回溢出）。过期桶不
    /// 在此列，照常回收。
    fn is_protected_zero(bucket: &Bucket, now: Instant, window: Duration) -> bool {
        bucket.curr == 0 && bucket.prev == 0 && now.duration_since(bucket.window_start) < window
    }

    /// 在已锁定的表内记一次（已哈希 key）；返回实际落桶的
    /// key（自身或溢出桶），超限返回 None 不记。
    fn record_locked(
        inner: &mut RateLimiterInner,
        hashed_key: &str,
        now: Instant,
        window: Duration,
        limit: u32,
        max_buckets: usize,
    ) -> Option<String> {
        if inner.buckets.contains_key(hashed_key) {
            return Self::record_in(&mut inner.buckets, hashed_key, now, window, limit)
                .then(|| hashed_key.to_string());
        }
        // 新 key 且达上限：抽样淘汰——先清样本内过期桶，
        // 再淘汰样本内有效计数最低且 ≤2 的一个；无可淘汰
        // 者落共享溢出桶（集体限流，不重置任何已有桶）。
        if inner.buckets.len() >= max_buckets {
            let mut victim: Option<(String, f64)> = None;
            let mut expired: Vec<String> = Vec::new();
            // A44-L2/M2：淘汰样本轮转；可淘汰阈值随 limit
            // 放宽（max(2, limit/4)）——旧版恒 ≤2，攻击者把
            // 20k 桶各填 3 次即无可淘汰、新 key 全落溢出；
            // 放宽后填满成本约 limit/4 倍，高计数受害者桶
            // （接近 limit）仍受保护不被淘汰重置。
            let evict_cap = (limit as f64 / 4.0).max(2.0);
            let len = inner.buckets.len().max(1);
            let start = inner.sample_cursor % len;
            inner.sample_cursor = start.wrapping_add(1024);
            for (i, (k, b)) in inner.buckets.iter().enumerate() {
                if (i + len - start) % len >= 1024 {
                    continue;
                }
                if k == OVERFLOW_BUCKET {
                    continue;
                }
                if b.expired(now, window) {
                    expired.push(k.clone());
                } else if !Self::is_protected_zero(b, now, window) {
                    let eff = b.effective(now, window);
                    if eff <= evict_cap && victim.as_ref().is_none_or(|(_, ve)| eff < *ve) {
                        victim = Some((k.clone(), eff));
                    }
                }
            }
            for k in expired {
                inner.buckets.remove(&k);
            }
            if inner.buckets.len() >= max_buckets {
                match victim {
                    Some((k, _)) => {
                        inner.buckets.remove(&k);
                    }
                    None => {
                        // A44-M2：溢出桶按加速衰减窗口记账。
                        return Self::record_in(
                            &mut inner.buckets,
                            OVERFLOW_BUCKET,
                            now,
                            Self::overflow_window(window),
                            limit,
                        )
                        .then(|| OVERFLOW_BUCKET.to_string());
                    }
                }
            }
        }
        Self::record_in(&mut inner.buckets, hashed_key, now, window, limit)
            .then(|| hashed_key.to_string())
    }

    /// 命中一次；超限返回 false。
    /// M-J（v0.1.19）/A37-L9：滑动窗口折算（边界双倍突发
    /// 消除）；淘汰只动有效计数 ≤2 的桶，样本内无可淘汰桶
    /// 时新 key 落共享溢出桶集体限流，已有桶计数永不因
    /// 洪泛被清。A42-M2：溢出计数对 peek/refund 可见。
    pub fn check(&self, key: &str) -> bool {
        self.check_at(key, Instant::now())
    }

    fn check_at(&self, key: &str, now: Instant) -> bool {
        let hashed = Self::bucket_key(key);
        let mut inner = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_sample(&mut inner, now, self.window);
        Self::record_locked(
            &mut inner,
            &hashed,
            now,
            self.window,
            self.limit,
            self.max_buckets,
        )
        .is_some()
    }

    /// A45-L2：回滚一笔刚记的账（check_pair 次记失败
    /// 时）——扣 curr；桶为本笔新建且回零则删桶，不留
    /// 受保护零桶占位。
    fn rollback_locked(inner: &mut RateLimiterInner, bucket_key: &str, existed_before: bool) {
        if let Some(bucket) = inner.buckets.get_mut(bucket_key) {
            bucket.curr = bucket.curr.saturating_sub(1);
            if !existed_before && bucket.curr == 0 && bucket.prev == 0 {
                inner.buckets.remove(bucket_key);
            }
        }
    }

    /// A42-L2/A45-L2：双桶原子记账——双锁内实记两笔，
    /// 次记失败回滚首记，整笔不记。旧版先 peek 预测
    /// 落桶再双记：表满但样本有可淘汰桶时预测双落溢出
    /// 误拒（实际可经淘汰各建自身桶），len=max-1 双新
    /// key 时预测各落自身、次记落溢出失败却已消耗首记。
    /// 实记以 record_locked 的淘汰/溢出判定为准，无预测
    /// 不一致。`other` 可与 self 同一限流器（两 key 同
    /// 表，同 key 记两笔与旧顺序 check 语义一致）。锁序
    /// 按地址定序防死锁。
    pub fn check_pair(&self, key: &str, other: &RateLimiter, other_key: &str) -> bool {
        let now = Instant::now();
        let hashed = Self::bucket_key(key);
        let other_hashed = Self::bucket_key(other_key);
        if std::ptr::eq(self, other) {
            let mut inner = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
            Self::prune_sample(&mut inner, now, self.window);
            let hashed_existed = inner.buckets.contains_key(&hashed);
            let overflow_existed = inner.buckets.contains_key(OVERFLOW_BUCKET);
            let Some(first_bucket) = Self::record_locked(
                &mut inner,
                &hashed,
                now,
                self.window,
                self.limit,
                self.max_buckets,
            ) else {
                return false;
            };
            let first_existed = if first_bucket == OVERFLOW_BUCKET {
                overflow_existed
            } else {
                hashed_existed
            };
            if Self::record_locked(
                &mut inner,
                &other_hashed,
                now,
                self.window,
                self.limit,
                self.max_buckets,
            )
            .is_none()
            {
                Self::rollback_locked(&mut inner, &first_bucket, first_existed);
                return false;
            }
            return true;
        }
        // 按地址定序加锁。
        let (first, second, swapped) =
            if (self as *const Self as usize) < (other as *const Self as usize) {
                (self, other, false)
            } else {
                (other, self, true)
            };
        let mut first_inner = first.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let mut second_inner = second.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let (self_inner, other_inner) = if swapped {
            (&mut *second_inner, &mut *first_inner)
        } else {
            (&mut *first_inner, &mut *second_inner)
        };
        Self::prune_sample(self_inner, now, self.window);
        Self::prune_sample(other_inner, now, other.window);
        let hashed_existed = self_inner.buckets.contains_key(&hashed);
        let overflow_existed = self_inner.buckets.contains_key(OVERFLOW_BUCKET);
        let Some(first_bucket) = Self::record_locked(
            self_inner,
            &hashed,
            now,
            self.window,
            self.limit,
            self.max_buckets,
        ) else {
            return false;
        };
        let first_existed = if first_bucket == OVERFLOW_BUCKET {
            overflow_existed
        } else {
            hashed_existed
        };
        if Self::record_locked(
            other_inner,
            &other_hashed,
            now,
            other.window,
            other.limit,
            other.max_buckets,
        )
        .is_none()
        {
            Self::rollback_locked(self_inner, &first_bucket, first_existed);
            return false;
        }
        true
    }

    /// A42-L3：预记令牌——记下实际落桶（自身/溢出）与窗口
    /// 起点，退还时只退同一窗口的同一桶，不跨窗口误退
    /// 他人计数（旧 refund 无条件扣当前窗口）。
    pub fn check_reserved(&self, key: &str) -> Option<RateReservation> {
        let now = Instant::now();
        let hashed = Self::bucket_key(key);
        let mut inner = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        Self::prune_sample(&mut inner, now, self.window);
        let bucket = Self::record_locked(
            &mut inner,
            &hashed,
            now,
            self.window,
            self.limit,
            self.max_buckets,
        )?;
        let window_start = inner
            .buckets
            .get(&bucket)
            .map(|b| b.window_start)
            .unwrap_or(now);
        Some(RateReservation {
            bucket,
            window_start,
        })
    }

    pub fn refund_reserved(&self, reservation: &RateReservation) {
        let now = Instant::now();
        let mut inner = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        // A44-M2：溢出桶窗口与正常桶不同，退还按落桶窗口算。
        let window = if reservation.bucket == OVERFLOW_BUCKET {
            Self::overflow_window(self.window)
        } else {
            self.window
        };
        if let Some(bucket) = inner.buckets.get_mut(&reservation.bucket) {
            // 窗口已滚动（起点变了）：预记属于上一窗口，
            // 退 prev 折算部分；跨 ≥2 窗已过期无操作。
            if bucket.window_start == reservation.window_start {
                if now.duration_since(bucket.window_start) < window * 2 {
                    bucket.curr = bucket.curr.saturating_sub(1);
                }
            } else if bucket.window_start == reservation.window_start + window {
                bucket.prev = bucket.prev.saturating_sub(1);
            }
        }
    }

    /// 在桶内记一次（不存在则建）；有效计数已达上限时
    /// 不记、返回 false。
    fn record_in(
        buckets: &mut HashMap<String, Bucket>,
        key: &str,
        now: Instant,
        window: Duration,
        limit: u32,
    ) -> bool {
        let bucket = buckets
            .entry(key.to_string())
            .or_insert_with(|| Bucket::new(now));
        bucket.roll(now, window);
        if bucket.effective(now, window) >= limit as f64 {
            return false;
        }
        bucket.curr = bucket.curr.saturating_add(1);
        true
    }

    /// v0.1.20（H-3/H-4 预认证失败限流）：只查不计数——该 key 在
    /// 当前窗口内是否已达上限。失败桶用法：请求进 DB/验密之前先
    /// `is_limited` 拦截，失败后 `record_failure` 记一笔，成功不
    /// 占桶（合法流量不被失败预算误伤，猜测流量在查库前被挡）。
    /// A42-M2：表满且自身无桶时按溢出桶判定（fail-closed
    /// 集体限流，与 check 落溢出桶口径一致）。
    pub fn is_limited(&self, key: &str) -> bool {
        self.is_limited_at(key, Instant::now())
    }

    fn is_limited_at(&self, key: &str, now: Instant) -> bool {
        let inner = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        Self::effective_locked(
            &inner,
            &Self::bucket_key(key),
            now,
            self.window,
            self.max_buckets,
        ) >= self.limit as f64
    }

    /// v0.1.20：记一笔失败（与 `check` 同计数语义，忽略返回值——
    /// 已达上限时计数停在上限，`is_limited` 持续为真直至窗口过期）。
    pub fn record_failure(&self, key: &str) {
        let _ = self.check(key);
    }

    /// m25：清掉某 key 的计数（成功登录后调用，成功不占限流桶）。
    /// A44-M2：自身无桶且表满时建自身零桶豁免——旧版计数
    /// 落在溢出桶时 reset 清不掉，成功登录者仍被溢出集体
    /// 锁死。建桶优先淘汰样本内低计数桶；无可淘汰者直接
    /// 插入（reset 只在验密成功后调用，增长受成功认证
    /// 钳制，过期桶由抽样清理回收）。
    pub fn reset(&self, key: &str) {
        let now = Instant::now();
        let hashed = Self::bucket_key(key);
        let mut inner = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if inner.buckets.remove(&hashed).is_some() {
            // 原有自身桶：清掉即恢复零计数；表满时下次记账
            // 可能落溢出，故同样建零桶占位豁免。
            if inner.buckets.len() < self.max_buckets {
                return;
            }
        } else if inner.buckets.len() < self.max_buckets {
            return;
        }
        if inner.buckets.len() >= self.max_buckets {
            // A45-L1①②：victim 搜索接轮转游标（旧版恒扫
            // 迭代前 1024，前段全高计数时恒无 victim 走
            // 超限插入）；样本内优先过期桶、其次最低有效
            // 计数（跳过受保护零桶，见 is_protected_zero）。
            let evict_cap = (self.limit as f64 / 4.0).max(2.0);
            let len = inner.buckets.len().max(1);
            let start = inner.sample_cursor % len;
            inner.sample_cursor = start.wrapping_add(1024);
            let mut victim: Option<(String, f64)> = None;
            for (i, (k, b)) in inner.buckets.iter().enumerate() {
                if (i + len - start) % len >= 1024 || k == OVERFLOW_BUCKET {
                    continue;
                }
                if b.expired(now, self.window) {
                    victim = Some((k.clone(), -1.0));
                    break;
                }
                if Self::is_protected_zero(b, now, self.window) {
                    continue;
                }
                let eff = b.effective(now, self.window);
                if eff <= evict_cap && victim.as_ref().is_none_or(|(_, ve)| eff < *ve) {
                    victim = Some((k.clone(), eff));
                }
            }
            if let Some((victim, _)) = victim {
                inner.buckets.remove(&victim);
            } else if inner.buckets.len() >= self.max_buckets + 1024 {
                // A45-L1①：超限插入设硬顶——无可淘汰者时
                // 桶数至多 max+1024，不再无界增长（自助
                // 注册+逐个登录批量制造零桶也封顶）；本次
                // 不建豁免桶，成功者仍受溢出桶集体限流，
                // 抽样清理回收过期桶后恢复。
                return;
            }
        }
        inner.buckets.insert(hashed, Bucket::new(now));
    }

    /// v0.1.26（中7 账号失败桶渐进延迟）：当前窗口内该 key 的
    /// 折算计数（过期/不存在为 0），只读不计数。A42-M2：表满
    /// 无自身桶时回溢出桶计数（渐进延迟不因洪泛失效）；
    /// A42-L13：向下取整（旧版 ceil 使衰减中的计数延迟档位
    /// 偏慢掉档）。
    pub fn failure_count(&self, key: &str) -> u32 {
        self.failure_count_at(key, Instant::now())
    }

    fn failure_count_at(&self, key: &str, now: Instant) -> u32 {
        let inner = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        Self::effective_locked(
            &inner,
            &Self::bucket_key(key),
            now,
            self.window,
            self.max_buckets,
        )
        .floor() as u32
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
        // N13/A37-L9：滑动窗口下桶保留两窗（prev 折算），
        // 两窗后过期桶在下一次 check 时被顺带清掉。
        let rl = RateLimiter::new(2, 60);
        let t0 = Instant::now();
        assert!(rl.check_at("admin-login:alice:1.2.3.4", t0));
        assert!(rl.check_at("admin-login:bob:1.2.3.4", t0));
        assert_eq!(rl.bucket_count(), 2);
        // 一窗后仍在 prev 折算期，不清。
        let t1 = t0 + Duration::from_secs(61);
        assert!(rl.check_at("admin-login:carol:1.2.3.4", t1));
        assert_eq!(rl.bucket_count(), 3);
        // A42-L13：两窗后过期桶靠抽样清理（不再每窗口全表
        // retain）；过期 key 计数语义已清零（见下），桶行
        // 由抽样/满表淘汰回收。
        let t2 = t0 + Duration::from_secs(121);
        assert!(rl.check_at("admin-login:dave:1.2.3.4", t2));
        assert_eq!(rl.failure_count_at("admin-login:alice:1.2.3.4", t2), 0);
        // 过期后旧 key 从 1 重新计数，不再被旧桶挡住。
        assert!(rl.check_at("admin-login:alice:1.2.3.4", t2));
        assert_eq!(rl.failure_count_at("admin-login:alice:1.2.3.4", t2), 1);
    }

    #[test]
    fn rate_limiter_sliding_window_no_double_burst() {
        // A37-L9：窗口边界不再双倍突发——上一窗末尾打满后，
        // 下一窗开头有效计数仍接近上限，须等权重衰减。
        let rl = RateLimiter::new(2, 60);
        let t0 = Instant::now();
        let late = t0 + Duration::from_secs(59);
        assert!(rl.check_at("k", t0));
        assert!(rl.check_at("k", late));
        assert!(!rl.check_at("k", late));
        // 跨窗 1 秒：prev 权重约 59/60，有效计数约 1.97，
        // 只放行 1 次（固定窗口会放行 2 次）。
        let next = t0 + Duration::from_secs(61);
        assert!(rl.check_at("k", next));
        assert!(!rl.check_at("k", next), "滑动窗口不得双倍突发");
        assert!(rl.is_limited_at("k", next));
        // 半窗后 prev 权重减半，有效计数约 1+1=2 仍满；
        // 整窗后 prev 消失恢复。
        let later = t0 + Duration::from_secs(121);
        assert!(!rl.is_limited_at("k", later));
        assert!(rl.check_at("k", later));
    }

    #[test]
    fn rate_limiter_refund_and_overflow_bucket() {
        // A37-L3：refund 退还预记计数。
        let rl = RateLimiter::new(2, 60);
        assert!(rl.check("sub-fail:1.2.3.4"));
        assert!(rl.check("sub-fail:1.2.3.4"));
        assert!(rl.is_limited("sub-fail:1.2.3.4"));
        // A44-L1：无生产调用的 refund(key) 已删（自身桶
        // curr=0 时误退溢出桶），退还只走预记令牌。
        let reservation = rl.check_reserved("sub-fail:9.9.9.9").unwrap();
        rl.refund_reserved(&reservation);
        assert_eq!(rl.failure_count("sub-fail:9.9.9.9"), 0);
        // A37-L9：桶满且已有桶计数都 >2 时新 key 落溢出桶
        // 集体限流，已有高计数桶不被淘汰重置。
        let rl = RateLimiter::with_max_buckets(5, 60, 4);
        for i in 0..4 {
            for _ in 0..5 {
                rl.record_failure(&format!("victim-{i}"));
            }
        }
        // 溢出桶上限同为 5：前 5 个新 key 放行，之后集体 429。
        for i in 0..5 {
            assert!(rl.check(&format!("new-{i}")), "new-{i}");
        }
        assert!(!rl.check("new-6"), "溢出桶满后新 key 集体限流");
        for i in 0..4 {
            assert_eq!(rl.failure_count(&format!("victim-{i}")), 5);
            assert!(rl.is_limited(&format!("victim-{i}")));
        }
    }

    #[test]
    fn rate_limiter_overflow_visible_to_peek_and_refund() {
        // A42-M2：表满新 key 落溢出桶后，is_limited/
        // failure_count/refund 都能感知溢出计数。
        let rl = RateLimiter::with_max_buckets(3, 60, 2);
        for i in 0..2 {
            for _ in 0..3 {
                rl.record_failure(&format!("victim-{i}"));
            }
        }
        // 预记落溢出桶。
        let reservation = rl.check_reserved("newcomer").expect("overflow reserve");
        assert_eq!(rl.failure_count("newcomer"), 1);
        rl.check("another");
        rl.check("third");
        assert!(rl.is_limited("never-seen"), "溢出桶满对新 key 可见");
        assert_eq!(rl.failure_count("never-seen"), 3);
        // 退还预记（溢出桶）后不再满。
        rl.refund_reserved(&reservation);
        assert!(!rl.is_limited("never-seen"));
        assert_eq!(rl.failure_count("never-seen"), 2);
        // A44-M2：reset 无自身桶且表满时建零桶豁免，不再
        // 被溢出计数锁死；他人新 key 仍看溢出计数。
        rl.reset("never-seen");
        assert_eq!(rl.failure_count("never-seen"), 0);
        assert_eq!(rl.failure_count("someone-else"), 2);
    }

    #[test]
    fn rate_limiter_check_pair_no_partial_consumption() {
        // A42-L2：双桶一满时另一桶不被连带消耗。
        let a = RateLimiter::new(1, 60);
        let b = RateLimiter::new(5, 60);
        assert!(a.check_pair("k1", &b, "k2"));
        assert!(!a.check_pair("k1", &b, "k2"), "a 桶已满");
        assert_eq!(b.failure_count("k2"), 1, "b 桶不得连带消耗");
        // 同一限流器两 key。
        let c = RateLimiter::new(1, 60);
        assert!(c.check_pair("x", &c, "y"));
        assert!(!c.check_pair("x", &c, "z"));
        assert_eq!(c.failure_count("z"), 0);
    }

    #[test]
    fn rate_limiter_check_pair_same_overflow_no_partial() {
        // A44-L1：两 key 同落溢出且只剩一格时整笔拒绝，
        // 不消耗首笔。
        let rl = RateLimiter::with_max_buckets(3, 60, 1);
        for _ in 0..3 {
            rl.record_failure("victim");
        }
        assert!(rl.check("new-1"));
        assert!(rl.check("new-2"));
        // 溢出有效计数 2，limit 3：双记需两格，只剩一格。
        assert!(!rl.check_pair("new-3", &rl, "new-4"));
        assert_eq!(rl.failure_count("new-5"), 2, "首笔不得被消耗");
        // 单记仍可吃掉最后一格。
        assert!(rl.check("new-3"));
        assert!(rl.is_limited("new-6"));
    }

    #[test]
    fn rate_limiter_overflow_decays_faster() {
        // A44-M2：溢出桶窗口为正常窗口 1/4（60s→15s），
        // 16 秒后溢出计数已滚入 prev 折算大幅衰减，正常
        // 桶同期仍接近满。
        let rl = RateLimiter::with_max_buckets(5, 60, 1);
        for _ in 0..5 {
            rl.record_failure("victim");
        }
        for i in 0..5 {
            assert!(rl.check(&format!("new-{i}")));
        }
        assert!(rl.is_limited("never-seen"));
        let later = Instant::now() + Duration::from_secs(16);
        assert!(
            !rl.is_limited_at("never-seen", later),
            "溢出计数应已衰减到上限以下"
        );
        assert!(rl.is_limited_at("victim", later), "正常桶仍满");
    }

    #[test]
    fn argon2_hash_gate_permits_leaves_one_for_verify() {
        // A37-L10：哈希门许可 = 全局-1（下限 1）。
        assert_eq!(argon2_hash_gate_permits(1), 1);
        assert_eq!(argon2_hash_gate_permits(2), 1);
        assert_eq!(argon2_hash_gate_permits(8), 7);
    }
}
