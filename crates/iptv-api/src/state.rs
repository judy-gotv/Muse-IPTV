//! 应用状态与配置（开发文档 §3、§10、§13）。
//!
//! 配置全部走环境变量（§3.2 的系统设置是运行期 DB 配置，两者分层）：
//! - `DATABASE_URL`：默认 `sqlite://iptv.db`（单机演示）；生产用
//!   `postgres://…` / `mysql://…`，只改配置不改代码（§10）。
//! - `PLAY_SECRET` / `ADMIN_SECRET`：必须非空（N3/M-C，fail-closed）。
//!   空字符串视同未设；最终仍为空时 `from_env` 直接 panic 拒绝启动，
//!   绝不静默随机生成。Docker/compose 路径由 `deploy/entrypoint.sh`
//!   在数据卷 `/app/data/.secrets` 生成一次并持久化复用；裸机路径由
//!   `install.sh` 首次安装写入 `.env`。轮换：删持久文件 + 重启，
//!   全体会话随之失效。
//! - `PORTAL_BASE_URL`：无 Host 头时生成订阅地址的回退 origin。
//! - `BIND_ADDR`：默认 `127.0.0.1:8080`（v0.1.17：API 只绑回环，
//!   对外只走网关；旧默认 `0.0.0.0:8080` 会把 API 直接暴露公网）。
//! - `IPTV_CORS_ORIGINS`：m14，逗号分隔的允许跨域源列表（§13）；默认空 =
//!   只同源，浏览器跨域调用一律不放行。注意：即使配了源，也绝不配
//!   `allow_credentials`——会话 Cookie 只走同源网关（SameSite=Lax），
//!   跨域凭据访问不在设计内；配了源也只放行无凭据的读请求。
// 作者: Passwd Word

use iptv_i18n::I18n;
use iptv_store::Store;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct Config {
    pub database_url: String,
    pub play_secret: String,
    pub admin_secret: String,
    pub portal_base_url: String,
    pub bind_addr: String,
    /// m14：CORS 允许源列表（`IPTV_CORS_ORIGINS` 逗号分隔）；空 = 只同源。
    pub cors_origins: Vec<String>,
}

/// m14：解析 `IPTV_CORS_ORIGINS`（逗号分隔）：去空白、去空项、去末尾 `/`
///（`https://example.com/` 与 `https://example.com` 是同一源，CORS 比对
/// 按精确字符串来，尾斜杠会让命中失败）。
pub fn parse_cors_origins(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

impl Config {
    /// N3 纵深防御：空字符串视同未设（`std::env::var` 对“已设但为空”
    /// 返回 `Ok("")`，直接收下会让空串成为 HMAC 密钥）。
    /// A-L9（v0.1.31 审计）：另验熵——长度 <32 字节的弱
    /// 密钥可离线爆破伪造超管会话/播放签名，视同未配置
    /// 拒绝启动（entrypoint/install 生成的均为 64 位 hex，
    /// 不受影响；手工弱密钥须换强密钥后重启）。
    fn secret_from_env(name: &str) -> Option<String> {
        std::env::var(name).ok().filter(|s| {
            // A32-L3：只验长度挡不住 "aaaa…a"（32 字节）这类
            // 低熵密钥——再验不同字节数（随机 hex/base64 远
            // 超过 12，重复字符/短周期串远低于此）。
            let distinct = s
                .bytes()
                .collect::<std::collections::HashSet<u8>>()
                .len();
            if s.len() < 32 || distinct < 12 {
                if !s.is_empty() {
                    eprintln!(
                        "{name} 过短或熵不足（{} 字节、{distinct} 种字节，要求至少 32 字节随机密钥），拒绝以弱密钥启动",
                        s.len()
                    );
                }
                false
            } else {
                true
            }
        })
    }

    pub fn from_env() -> Self {
        // N3/M-C fail-closed：密钥最终仍为空时拒绝启动，绝不静默随机
        // 生成（随机生成会让当次部署看似正常、重启后会话与播放地址
        // 全部失效）。正常部署由 entrypoint.sh / install.sh 事先备好
        // 密钥并传入；裸跑本二进制请显式设置环境变量。
        let play_secret = Self::secret_from_env("PLAY_SECRET").unwrap_or_else(|| {
            panic!(
                "PLAY_SECRET 未配置、为空、过短或熵不足：拒绝以弱密钥启动。\
                 请设置 PLAY_SECRET 环境变量，或由 deploy/entrypoint.sh \
                 在数据卷生成并持久化后启动"
            )
        });
        let admin_secret = Self::secret_from_env("ADMIN_SECRET").unwrap_or_else(|| {
            panic!(
                "ADMIN_SECRET 未配置、为空、过短或熵不足：拒绝以弱密钥启动。\
                 请设置 ADMIN_SECRET 环境变量，或由 deploy/entrypoint.sh \
                 在数据卷生成并持久化后启动"
            )
        });
        // A32-L3：两把密钥同值时播放签名密钥泄漏即等同
        // 管理员会话密钥，拒绝启动（生成式部署两把独立生成）。
        if play_secret == admin_secret {
            panic!("PLAY_SECRET 与 ADMIN_SECRET 不能相同：请分别生成两把独立的随机密钥后重启");
        }
        Self {
            database_url: std::env::var("DATABASE_URL")
                .unwrap_or_else(|_| "sqlite://iptv.db".to_string()),
            play_secret,
            admin_secret,
            portal_base_url: std::env::var("PORTAL_BASE_URL")
                .unwrap_or_else(|_| "http://127.0.0.1:8081".to_string()),
            bind_addr: std::env::var("BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_string()),
            cors_origins: std::env::var("IPTV_CORS_ORIGINS")
                .map(|v| parse_cors_origins(&v))
                .unwrap_or_default(),
        }
    }
}

/// Prometheus 风格计数器（§14.4 可观测性；`/metrics` 输出）。
#[derive(Default)]
pub struct Metrics {
    pub http_requests: AtomicU64,
    pub playback_starts: AtomicU64,
    pub points_charges: AtomicU64,
    pub sync_triggers: AtomicU64,
    /// v0.1.26（中1）：审计写失败计数（此前全部静默吞，积分追溯
    /// 断链无感知）。`/metrics` 输出，失败同时打 error 日志。
    pub audit_write_failures: AtomicU64,
}

/// A45-M3/C45-L13①：订阅清单缓存条目双时间戳——
/// `loaded_started` 为加载开始时刻（stale 上限 300 秒
/// 从此起算，数据陈旧有界），`loaded_at` 为加载完成
/// 时刻（新鲜窗 15 秒从此起算，慢加载成功至少换来
/// 一段新鲜窗，不再出生即过期背靠背重载）。
#[derive(Clone)]
pub struct SubChannelsEntry {
    pub loaded_started: std::time::Instant,
    pub loaded_at: std::time::Instant,
    pub channels: Arc<Vec<iptv_store::SubscriptionChannel>>,
}

/// C45-M1：在飞流钉住的一代清单（计数 + 清单本身 +
/// 加载开始时刻）——代数满时可回已登记的最新代
/// （stale 上限内）而非 429 全站，见 me.rs。
pub struct SubGeneration {
    pub count: usize,
    pub loaded_started: std::time::Instant,
    pub channels: Arc<Vec<iptv_store::SubscriptionChannel>>,
}

/// A44-M1/C44-M4/M5：订阅清单缓存状态。`failed_at` 为
/// 最近加载失败时刻（负缓存窗内不再重试全量加载）；
/// `waiters` 为无 stale 可回时等单飞加载的请求数
/// （有界，RAII 守卫递减）；`generations` 为在飞流
/// 钉住的清单代（key=Arc 指针，限代数防慢读流多代
/// Arc 同时驻留放大内存）。
#[derive(Default)]
pub struct SubChannelsCache {
    pub entry: Option<SubChannelsEntry>,
    pub failed_at: Option<std::time::Instant>,
    pub waiters: usize,
    pub generations: std::collections::HashMap<usize, SubGeneration>,
}

/// A44-M5/L13：known-good 缓存（条目 + owner 二级索引）。
#[derive(Default)]
pub struct KnownGoodCache {
    /// sha256(精确键|IP) → (过期时刻, sha256(精确键), 账号 id)。
    pub entries: std::collections::HashMap<String, (std::time::Instant, String, i64)>,
    /// sha256(精确键) → 条目 key 集（失效按 owner 直删）。
    pub by_owner: std::collections::HashMap<String, std::collections::HashSet<String>>,
}

impl KnownGoodCache {
    pub fn insert(
        &mut self,
        entry_key: String,
        exp: std::time::Instant,
        owner_hash: String,
        account_id: i64,
    ) {
        if let Some((_, old_owner, _)) = self.entries.get(&entry_key) {
            if *old_owner != owner_hash {
                // A45-L5②：换 owner 后旧 owner 空集即删，
                // 不随标识复用轮次缓慢累积。
                let old_owner = old_owner.clone();
                if let Some(set) = self.by_owner.get_mut(&old_owner) {
                    set.remove(&entry_key);
                    if set.is_empty() {
                        self.by_owner.remove(&old_owner);
                    }
                }
            }
        }
        self.by_owner
            .entry(owner_hash.clone())
            .or_default()
            .insert(entry_key.clone());
        self.entries
            .insert(entry_key, (exp, owner_hash, account_id));
    }

    pub fn forget_owner(&mut self, owner_hash: &str) {
        if let Some(keys) = self.by_owner.remove(owner_hash) {
            for key in keys {
                self.entries.remove(&key);
            }
        }
    }

    /// A45-L5①：按账号 id 清全部条目——改名/删号与并发
    /// 登录竞态下按标识清可能漏掉新标识条目，按 id 清
    /// 不依赖标识快照；rowid 复用+标识复用时旧条目不
    /// 再重新生效。条目上限 1 万，线性扫可接受（改名/
    /// 删号/重置低频）。user/admin id 同空间过清只丢
    /// 优先通道，不影响鉴权。
    pub fn forget_account(&mut self, account_id: i64) {
        let keys: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, (_, _, id))| *id == account_id)
            .map(|(k, _)| k.clone())
            .collect();
        for key in keys {
            if let Some((_, owner, _)) = self.entries.remove(&key) {
                if let Some(set) = self.by_owner.get_mut(&owner) {
                    set.remove(&key);
                    if set.is_empty() {
                        self.by_owner.remove(&owner);
                    }
                }
            }
        }
    }

    pub fn retain_unexpired(&mut self, now: std::time::Instant) {
        let expired: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, (exp, _, _))| *exp <= now)
            .map(|(k, _)| k.clone())
            .collect();
        for key in expired {
            if let Some((_, owner, _)) = self.entries.remove(&key) {
                if let Some(set) = self.by_owner.get_mut(&owner) {
                    set.remove(&key);
                    if set.is_empty() {
                        self.by_owner.remove(&owner);
                    }
                }
            }
        }
    }
}

/// A44-L13：订阅 Token known-good 缓存（条目 + user 索引）。
#[derive(Default)]
pub struct SubTokenGoodCache {
    /// sha256(token) → (过期时刻, user_id)。
    pub entries: std::collections::HashMap<String, (std::time::Instant, i64)>,
    pub by_user: std::collections::HashMap<i64, std::collections::HashSet<String>>,
}

impl SubTokenGoodCache {
    pub fn insert(&mut self, token_hash: String, exp: std::time::Instant, user_id: i64) {
        if let Some((_, old_user)) = self.entries.get(&token_hash) {
            if *old_user != user_id {
                // A45-L5②：换 user 后旧 user 空集即删。
                let old_user = *old_user;
                if let Some(set) = self.by_user.get_mut(&old_user) {
                    set.remove(&token_hash);
                    if set.is_empty() {
                        self.by_user.remove(&old_user);
                    }
                }
            }
        }
        self.by_user
            .entry(user_id)
            .or_default()
            .insert(token_hash.clone());
        self.entries.insert(token_hash, (exp, user_id));
    }

    pub fn remove(&mut self, token_hash: &str) {
        if let Some((_, user_id)) = self.entries.remove(token_hash) {
            if let Some(set) = self.by_user.get_mut(&user_id) {
                set.remove(token_hash);
                if set.is_empty() {
                    self.by_user.remove(&user_id);
                }
            }
        }
    }

    pub fn forget_user(&mut self, user_id: i64) {
        if let Some(keys) = self.by_user.remove(&user_id) {
            for key in keys {
                self.entries.remove(&key);
            }
        }
    }

    pub fn retain_unexpired(&mut self, now: std::time::Instant) {
        let expired: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, (exp, _))| *exp <= now)
            .map(|(k, _)| k.clone())
            .collect();
        for key in expired {
            self.remove(&key);
        }
    }
}

pub struct AppState {
    pub store: Arc<Store>,
    pub i18n: Arc<I18n>,
    pub config: Arc<Config>,
    pub metrics: Arc<Metrics>,
    /// 登录口限流（§13：IP / 账号标识 / 管理员账号）：
    /// `login_limiter` 按复合 key 计（5 次/分钟），IP 聚合桶
    /// 按 IP 聚合计（30 次/分钟），两者都过才放行。三类登录共用一个
    /// "unknown" 桶是 M2 的 bug：单端口部署下所有登录都经门户/后台中转，
    /// 不分桶时全站每分钟只能登录 5 人次。
    pub login_limiter: Arc<iptv_auth::RateLimiter>,
    /// v0.1.26（中7）：三入口 IP 聚合桶分开——此前用户登录/注册/
    /// 管理员登录共用一只 30/分钟 IP 桶，同 NAT 一人刷满全员
    /// （含管理员）被拒。各 30 次/分钟，互不挤占。
    pub user_login_ip_limiter: Arc<iptv_auth::RateLimiter>,
    pub register_ip_limiter: Arc<iptv_auth::RateLimiter>,
    pub admin_login_ip_limiter: Arc<iptv_auth::RateLimiter>,
    /// v0.1.26（中7）/中1（v0.1.27）：账号维度失败桶——
    /// 分布式 IP 对同一账号猜密码的渐进延迟依据。未知标识
    /// 同记同延迟、无硬 429（存在性预言机/锁死超管已除）。
    pub account_fail_limiter: Arc<iptv_auth::RateLimiter>,
    /// v0.1.17：订阅/播放限流（§13，三只桶分开计，互不挤占）：
    /// - `sub_limiter`：`/sub/{token}.m3u` 按 IP+Token，60 次/分钟；
    /// - `manifest_limiter`：`/p/*.m3u8` 清单按用户+IP，600 次/分钟；
    /// - `segment_limiter`：`/p/seg` 分片按用户+IP，1800 次/分钟。
    ///
    /// 超限一律 42903（`ErrorCode::RateLimited`）。
    pub sub_limiter: Arc<iptv_auth::RateLimiter>,
    pub manifest_limiter: Arc<iptv_auth::RateLimiter>,
    pub segment_limiter: Arc<iptv_auth::RateLimiter>,
    /// v0.1.20（H-3/H-4）：预认证失败桶（按 IP，30 次/分钟）——
    /// 清单验签失败、订阅 Token 无效在查 DB 前先查此桶、失败后
    /// 记一笔；成功不占桶。防未授权枚举/Token 猜测打 DB。
    pub preauth_fail_limiter: Arc<iptv_auth::RateLimiter>,
    /// v0.1.20（改密验密限流）：已认证改密验当前密码的失败桶
    /// （按 user 与按 IP 双 key，10 次/分钟）；窃会话者不能不限速
    /// 猜当前密码。成功改密后重置 user key。
    pub password_verify_limiter: Arc<iptv_auth::RateLimiter>,
    /// 低6（v0.1.27）：Token 修改验密独立失败桶——旧版与改密
    /// 共用 password_verify_limiter，窃会话刷 Token 验密失败
    /// 可锁死合法用户改密（反之亦然）。
    pub token_verify_limiter: Arc<iptv_auth::RateLimiter>,
    /// 低2（v0.1.27）：本进程已确认写过 points.charge 审计的
    /// 播放实例集——AlreadyCharged 时免查库补审计判定；
    /// 有界（满时清空，清空后至多多查一次库）。
    pub audited_charge_instances: std::sync::Mutex<std::collections::HashSet<String>>,
    /// v0.1.26（H-1）：订阅 Token 修改/重置尝试桶（按 user 与按
    /// IP 双 key，10 次/分钟）——占用 oracle 不再不限速。
    pub token_change_limiter: Arc<iptv_auth::RateLimiter>,
    /// v0.1.26（中6）：playback start/stop 按用户限流（60/分钟）。
    pub playback_limiter: Arc<iptv_auth::RateLimiter>,
    /// v0.1.26（中6）：playback heartbeat 按用户限流（240/分钟，
    /// 正常心跳 30 秒一次，留足余量）。
    pub heartbeat_limiter: Arc<iptv_auth::RateLimiter>,
    /// v0.1.26（中2）：EPG 查询按用户限流（120/分钟）。
    pub epg_limiter: Arc<iptv_auth::RateLimiter>,
    /// v0.1.26（H-4）：播放代理并发信号量——全局上限防慢滴流
    /// 堆积耗尽 FD/任务；每用户上限防单账号占满全局。
    pub proxy_global_semaphore: Arc<tokio::sync::Semaphore>,
    pub proxy_user_semaphores:
        std::sync::Mutex<std::collections::HashMap<i64, std::sync::Weak<tokio::sync::Semaphore>>>,
    /// m-uptask + N5 (v0.1.6)：异步上传任务注册表已落库（`upload_task` 表，
    /// V8 迁移）；`UploadTaskRegistry` 只持 `Arc<Store>`，自身无内存任务表，
    /// 重启后进度仍可查，过期任务由 API 进程后台任务定期清理。
    pub upload_tasks: crate::upload_tasks::UploadTaskRegistry,
    /// 低9（v0.1.27）：上传/paste 共用并发信号量（最多 2）。
    /// 放 AppState 而非全局 static：生产单实例语义不变，
    /// 测试多实例互不串扰。
    pub upload_semaphore: Arc<tokio::sync::Semaphore>,
    /// A-M2（v0.1.31 审计）：同账号在途验密串行信号量表
    /// （key=账号失败桶 key，Weak 引用可回收）——渐进延迟
    /// 前置+串行后，分布式并行猜测对单账号吞吐被钳到
    /// 约 1/(延迟+Argon2)，不再只占当前连接可并行绕过。
    pub account_verify_semaphores: std::sync::Mutex<
        std::collections::HashMap<String, std::sync::Weak<tokio::sync::Semaphore>>,
    >,
    /// A-L2：扣费审计补写 per-instance 串行锁表，防并发
    /// AlreadyCharged 双查双写重复审计行。
    pub charge_audit_semaphores: std::sync::Mutex<
        std::collections::HashMap<String, std::sync::Weak<tokio::sync::Semaphore>>,
    >,
    /// A-L1/A42-L4：订阅 Token 近期验证成功缓存（sha256(token)
    /// → (过期时刻, user_id)；带 user_id 供改/重置 Token、
    /// 停用时按用户整表失效）。失败桶满时只有缓存命中的合法 Token 才
    /// 继续查 DB，其余直接 429 不打 DB；缓存只绕过失败桶
    /// 门、仍查 DB 鉴权，Token 撤销即时生效。A44-L13：
    /// 带 owner→keys 二级索引，失效不再全表 retain。
    pub sub_token_good_cache: std::sync::Mutex<SubTokenGoodCache>,
    /// A32-M1：近期成功登录过的 (精确标识, IP) 哈希集
    /// （sha256 → (过期时刻, sha256(精确键), 账号 id)，7 天）。
    /// 分布式刷满串行许可队列时，常用 IP 的合法登录走优先
    /// 通道（不排队、不吃渐进延迟），不被 429 锁死；新 IP
    /// 仍走串行+延迟。只存哈希，不存标识/IP 明文。A35-L1：
    /// 值带精确键哈希，改密时可按账号整表失效该账号的
    /// 已知好 IP（旧 IP 不再绕队列）。A44-M5：值绑账号 id，
    /// 标识被新账号复用时旧条目不给新账号优先通道。
    /// A44-L13：owner→keys 二级索引，失效不再全表 retain。
    pub login_known_good_ips: std::sync::Mutex<KnownGoodCache>,
    /// A35-M2：改密/补设尝试桶（按 user 与按 IP 双 key，
    /// 成功失败都计数）——已登录账号循环改密烧 Argon2
    /// 此前不限速。user 5 次/分钟、IP 30 次/分钟共用一桶
    /// 两种 key 前缀区分上限取小者不合适，故分两桶。
    pub password_change_user_limiter: Arc<iptv_auth::RateLimiter>,
    pub password_change_ip_limiter: Arc<iptv_auth::RateLimiter>,
    /// A35-M3：订阅生成每用户限流（30 次/分钟，跨 IP
    /// 聚合）——此前只有 IP+Token 桶，分布式 IP 可放大
    /// 全量频道拉取+HMAC+M3U 生成。
    pub sub_user_limiter: Arc<iptv_auth::RateLimiter>,
    /// A35-M3：订阅生成每用户并发信号量表（key=user id，
    /// 每用户 2 并发，Weak 可回收）。
    pub sub_user_semaphores: std::sync::Mutex<
        std::collections::HashMap<String, std::sync::Weak<tokio::sync::Semaphore>>,
    >,
    /// A35-L14：登录失败审计写入限速（全局 300 次/分钟）
    /// ——失败审计防灌表，超速只丢审计不影响登录判定。
    pub login_fail_audit_limiter: Arc<iptv_auth::RateLimiter>,
    /// A37-L8：登录失败审计按 IP 子限速（20 次/分钟）——
    /// 旧版只有全局桶，单 IP 洪泛可打满全局预算掩盖真实
    /// 失败审计；子桶先钳单 IP，全局预算留给其他来源。
    pub login_fail_audit_ip_limiter: Arc<iptv_auth::RateLimiter>,
    /// A37-M3/A42-M3：订阅生成全局并发信号量（32）——频道
    /// 清单走共享缓存（见 sub_channels_cache），单流内存
    /// 只有分块，慢读占许可不再让全站订阅 429（旧版 4 路
    /// 慢读即可占满）；许可在清单加载后取得、持有到下载结束。
    pub sub_global_semaphore: Arc<tokio::sync::Semaphore>,
    /// A42-M3/A44-M1：订阅频道清单共享缓存（15 秒 TTL，
    /// 单飞加载+失败负缓存+stale-if-error，见 me.rs）——
    /// 旧版每次订阅全量物化 49.5 万台占 DB 池+内存，
    /// 4 路并发即占池大半；现全站共用一份 Arc 清单，
    /// 频道变更最迟 15 秒反映到订阅。状态锁为 std Mutex
    /// 只罩字段读写，加载走独立单飞锁不持状态锁。
    pub sub_channels_cache: std::sync::Mutex<SubChannelsCache>,
    /// A44-M1：订阅清单单飞加载锁（try_lock 判 leader，
    /// 等待者有界且优先回 stale，不串行重试全量加载）。
    /// A45-L11：Arc 化——leader 加载移 spawn 后台任务
    /// 持 owned guard，请求取消不中断加载。
    pub sub_channels_load_lock: Arc<tokio::sync::Mutex<()>>,
    /// A44-L13：串行信号量等待者计数（key 哈希 → 等待数）
    /// ——同 key 等待队列有界，洪泛不再无界堆积 handler。
    pub keyed_semaphore_waiters: std::sync::Mutex<std::collections::HashMap<String, usize>>,
    /// A42-L8/L9：管理员 hash 路径（建用户/重置密码/建
    /// 管理员）与 Token 明文查看限流（按管理员 id 分 key
    /// 前缀，30 次/分钟）——旧版无限流，低权限管理员可
    /// 循环占 argon2 门 / 灌审计表。
    pub admin_action_limiter: Arc<iptv_auth::RateLimiter>,
    /// A42-L11：管理员会话吊销表（admin_id → 吊销时刻
    /// epoch；该时刻前签发的无状态 Cookie 一律拒绝）。
    /// 改角色/TOTP 重置/删管理员时写入；进程内表，重启
    /// 后旧 Cookie 恢复（12 小时过期兜底，多实例各自记账）。
    pub admin_revoked_before: std::sync::Mutex<std::collections::HashMap<i64, i64>>,
    /// A37-M4/A42-M4：频道/用户列表与搜索限流（120 次/分钟，
    /// 门户按用户、后台按管理员分 key）——空 q/group-only/
    /// 后台列表同样计数，LIKE 全表扫不再可饱和连接池。
    pub channel_search_limiter: Arc<iptv_auth::RateLimiter>,
    /// A37-L12：审计导出全局并发信号量（2）——导出逐批
    /// 流式生成，许可持有到下载结束/断开；旧版整份 CSV
    /// 进内存且无并发钳制，多管理员并发导出可叠内存与
    /// 连接池占用。
    pub audit_export_semaphore: Arc<tokio::sync::Semaphore>,
    /// A44-L12：门户无效 Cookie 按 IP 失败桶（300 次/分钟）
    /// ——旧版无效 Cookie 洪泛每请求打 DB（会话+用户+设置
    /// 查询）无 IP 桶，API 直连面残余。
    pub portal_auth_fail_limiter: Arc<iptv_auth::RateLimiter>,
    /// A44-L12：无效会话 Cookie 哈希负缓存（60 秒）——同一
    /// 无效 Cookie 重复请求不打 DB。
    pub portal_invalid_cookie_cache:
        std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>,
}

/// v0.1.26（H-4）：播放代理全局并发上限（清单+分片在途请求）。
pub const PROXY_GLOBAL_MAX_CONCURRENT: usize = 512;
/// v0.1.26（H-4）：单用户播放代理并发上限（多设备/多频道留余量，
/// 但单账号慢滴流占不满全局）。
pub const PROXY_USER_MAX_CONCURRENT: usize = 32;

impl AppState {
    /// v0.1.26（H-4）：取某用户的代理并发信号量（Weak 引用表，
    /// 无在途请求时条目可回收；表过大时顺手清死条目）。
    pub fn proxy_user_semaphore(&self, user_id: i64) -> Arc<tokio::sync::Semaphore> {
        // 低4 同款：锁中毒不 panic（信号量表可安全继续用）。
        let mut map = self
            .proxy_user_semaphores
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(sem) = map.get(&user_id).and_then(|w| w.upgrade()) {
            return sem;
        }
        if map.len() >= 10_000 {
            map.retain(|_, w| w.strong_count() > 0);
        }
        let sem = Arc::new(tokio::sync::Semaphore::new(PROXY_USER_MAX_CONCURRENT));
        map.insert(user_id, Arc::downgrade(&sem));
        sem
    }

    /// 取 key 对应的串行信号量（Weak 表，表过大清死条目）。
    pub fn keyed_semaphore(
        map: &std::sync::Mutex<
            std::collections::HashMap<String, std::sync::Weak<tokio::sync::Semaphore>>,
        >,
        key: &str,
    ) -> Arc<tokio::sync::Semaphore> {
        Self::keyed_semaphore_with_permits(map, key, 1)
    }

    pub fn keyed_semaphore_with_permits(
        map: &std::sync::Mutex<
            std::collections::HashMap<String, std::sync::Weak<tokio::sync::Semaphore>>,
        >,
        key: &str,
        permits: usize,
    ) -> Arc<tokio::sync::Semaphore> {
        // A42-H1：表 key 一律哈希——调用方 key 含登录标识，
        // 整串存表时换不同大标识可滞留 GB 级 key 不释放。
        let hashed_key = iptv_auth::sha256_hex(key.as_bytes());
        let key = hashed_key.as_str();
        let mut map = map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sem) = map.get(key).and_then(|w| w.upgrade()) {
            return sem;
        }
        if map.len() >= 10_000 {
            map.retain(|_, w| w.strong_count() > 0);
        }
        // A35-L12：满表且全是活条目时不再无界插入（洪泛
        // 不同 key 可把表撑爆内存）——溢出 key 共用溢出
        // 信号量（串行化更严，不放大并发）。
        // A37-L1：溢出信号量按（表, 许可数）分开——旧版
        // 全进程一只单许可，账号验密/订阅生成/扣费审计
        // 三种用途溢出时互相耦合串行，且许可数被压成 1。
        // 以表地址+许可数为键登记 Weak，表释放后条目可回收；
        // 地址复用且旧溢出仍在途时短暂共用同许可数溢出
        // 信号量，只影响溢出洪泛期的串行程度，不放大并发。
        if map.len() >= 10_000 {
            type OverflowRegistry = std::sync::Mutex<
                std::collections::HashMap<(usize, usize), std::sync::Weak<tokio::sync::Semaphore>>,
            >;
            static OVERFLOW: std::sync::OnceLock<OverflowRegistry> = std::sync::OnceLock::new();
            let registry = OVERFLOW.get_or_init(|| std::sync::Mutex::new(Default::default()));
            let mut registry = registry.lock().unwrap_or_else(|e| e.into_inner());
            let reg_key = (&*map as *const _ as usize, permits.max(1));
            if let Some(sem) = registry.get(&reg_key).and_then(|w| w.upgrade()) {
                return sem;
            }
            registry.retain(|_, w| w.strong_count() > 0);
            let sem = Arc::new(tokio::sync::Semaphore::new(permits.max(1)));
            registry.insert(reg_key, Arc::downgrade(&sem));
            return sem;
        }
        let sem = Arc::new(tokio::sync::Semaphore::new(permits.max(1)));
        map.insert(key.to_string(), Arc::downgrade(&sem));
        sem
    }

    pub async fn new(config: Config) -> anyhow::Result<Self> {
        let store = Arc::new(Store::connect(&config.database_url).await?);
        store.migrate().await?;
        // 种子默认系统设置（不存在才写，不覆盖已有配置）。
        for (k, v) in iptv_core::default_settings() {
            if store.get_setting(&k).await?.is_none() {
                store.set_setting(&k, &v).await?;
            }
        }
        Ok(Self {
            store: store.clone(),
            i18n: Arc::new(I18n::new()),
            config: Arc::new(config),
            metrics: Arc::new(Metrics::default()),
            // §13：登录口限流 5 次/分钟/复合 key；另按 IP 聚合 30 次/分钟，
            // 防单 IP 在多账号间轮换刷登录。
            login_limiter: Arc::new(iptv_auth::RateLimiter::new(5, 60)),
            user_login_ip_limiter: Arc::new(iptv_auth::RateLimiter::new(30, 60)),
            register_ip_limiter: Arc::new(iptv_auth::RateLimiter::new(30, 60)),
            admin_login_ip_limiter: Arc::new(iptv_auth::RateLimiter::new(30, 60)),
            account_fail_limiter: Arc::new(iptv_auth::RateLimiter::new(60, 600)),
            sub_limiter: Arc::new(iptv_auth::RateLimiter::new(60, 60)),
            manifest_limiter: Arc::new(iptv_auth::RateLimiter::new(600, 60)),
            segment_limiter: Arc::new(iptv_auth::RateLimiter::new(1800, 60)),
            preauth_fail_limiter: Arc::new(iptv_auth::RateLimiter::new(30, 60)),
            password_verify_limiter: Arc::new(iptv_auth::RateLimiter::new(10, 60)),
            token_verify_limiter: Arc::new(iptv_auth::RateLimiter::new(10, 60)),
            audited_charge_instances: std::sync::Mutex::new(std::collections::HashSet::new()),
            token_change_limiter: Arc::new(iptv_auth::RateLimiter::new(10, 60)),
            playback_limiter: Arc::new(iptv_auth::RateLimiter::new(60, 60)),
            heartbeat_limiter: Arc::new(iptv_auth::RateLimiter::new(240, 60)),
            epg_limiter: Arc::new(iptv_auth::RateLimiter::new(120, 60)),
            proxy_global_semaphore: Arc::new(tokio::sync::Semaphore::new(
                PROXY_GLOBAL_MAX_CONCURRENT,
            )),
            proxy_user_semaphores: std::sync::Mutex::new(std::collections::HashMap::new()),
            upload_tasks: crate::upload_tasks::UploadTaskRegistry::new(store.clone()),
            upload_semaphore: Arc::new(tokio::sync::Semaphore::new(2)),
            account_verify_semaphores: std::sync::Mutex::new(std::collections::HashMap::new()),
            charge_audit_semaphores: std::sync::Mutex::new(std::collections::HashMap::new()),
            sub_token_good_cache: std::sync::Mutex::new(SubTokenGoodCache::default()),
            login_known_good_ips: std::sync::Mutex::new(KnownGoodCache::default()),
            password_change_user_limiter: Arc::new(iptv_auth::RateLimiter::new(5, 60)),
            password_change_ip_limiter: Arc::new(iptv_auth::RateLimiter::new(30, 60)),
            sub_user_limiter: Arc::new(iptv_auth::RateLimiter::new(30, 60)),
            sub_user_semaphores: std::sync::Mutex::new(std::collections::HashMap::new()),
            login_fail_audit_limiter: Arc::new(iptv_auth::RateLimiter::new(300, 60)),
            login_fail_audit_ip_limiter: Arc::new(iptv_auth::RateLimiter::new(20, 60)),
            sub_global_semaphore: Arc::new(tokio::sync::Semaphore::new(32)),
            sub_channels_cache: std::sync::Mutex::new(SubChannelsCache::default()),
            sub_channels_load_lock: Arc::new(tokio::sync::Mutex::new(())),
            keyed_semaphore_waiters: std::sync::Mutex::new(std::collections::HashMap::new()),
            admin_action_limiter: Arc::new(iptv_auth::RateLimiter::new(30, 60)),
            admin_revoked_before: std::sync::Mutex::new(std::collections::HashMap::new()),
            channel_search_limiter: Arc::new(iptv_auth::RateLimiter::new(120, 60)),
            audit_export_semaphore: Arc::new(tokio::sync::Semaphore::new(2)),
            portal_auth_fail_limiter: Arc::new(iptv_auth::RateLimiter::new(300, 60)),
            portal_invalid_cookie_cache: std::sync::Mutex::new(std::collections::HashMap::new()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    // 环境变量是进程全局的：串行化，避免并行单测互相干扰。
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn empty_secret_is_treated_as_unset() {
        let _guard = ENV_LOCK.lock().unwrap();
        std::env::set_var("PLAY_SECRET", "");
        assert_eq!(Config::secret_from_env("PLAY_SECRET"), None);
        std::env::remove_var("PLAY_SECRET");
        assert_eq!(Config::secret_from_env("PLAY_SECRET"), None);
    }

    #[test]
    fn nonempty_secret_is_accepted() {
        let _guard = ENV_LOCK.lock().unwrap();
        // A-L9：弱密钥（<32 字节）视同未配置拒绝。
        std::env::set_var("PLAY_SECRET", "test-dummy-secret");
        assert_eq!(Config::secret_from_env("PLAY_SECRET"), None);
        let strong = "0123456789abcdef0123456789abcdef";
        std::env::set_var("PLAY_SECRET", strong);
        assert_eq!(
            Config::secret_from_env("PLAY_SECRET").as_deref(),
            Some(strong)
        );
        std::env::remove_var("PLAY_SECRET");
    }
}
