//! 后台任务 Worker（开发文档 §3.1、§7.3、§6.3）。
//!
//! 循环任务（m21：tokio-cron-scheduler 调度，`WORKER_CRON_SCHEDULE`
//! 每 15 秒一档，与原 15s interval 轮询同节奏；多实例安全靠 DB 认领：
//! `next_sync_at <= now` 的源先被 `update_source_sync` 置为 syncing 状态，
//! 其他实例看到 status=syncing 且未超时则跳过）：
//! - 订阅同步：按 `next_sync_at` 取任务 → 拉取 → 解析 → 规范化 → 差异分类 →
//!   抽样健康探测 → 写 sync_log → 更新 next_sync_at；失败退避
//!   1m → 5m → 30m → 2h，上限 6 次，连续失败告警（§7.3）。
//! - EPG 同步：拉 XMLTV → 按 tvg-id 匹配频道 → 入库节目。
//! - 会话过期清理：心跳停止 90s 的播放会话 DB 状态同步为 `expired`（§6.3 / §16）。
//! - 审计清理：保留 180 天（§13）。
// 作者: Passwd Word

use chrono::{Duration, Utc};
use iptv_core::{
    allow_timeout_fallback, is_cross_origin_safe_header, is_sensitive_header, pin_targets,
    redact_url_for_log, redact_urls_in_text, redirect_allowed, same_origin,
};
use iptv_epg::parse_xmltv_with_deadline;
use iptv_m3u::parse_m3u_with_deadline;
use iptv_store::{ChannelRepository, EpgProgramInput, EpgRepository, NewAuditLog, Store};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration as StdDuration;
use tokio_cron_scheduler::{Job, JobScheduler};

/// m21：Worker 定时表达式（croner，秒在首位）：每 15 秒一档
/// （:00/:15/:30/:45），与原 `tokio::time::interval(15s)` 轮询同节奏。
pub const WORKER_CRON_SCHEDULE: &str = "*/15 * * * * *";

/// N6：连续跳过多少轮升级为 error 日志 + 计一次告警（见 `skip_alerts`）。
pub const SKIP_ALERT_THRESHOLD: u64 = 3;

/// v0.1.17 清理分频：`expire_stale_sessions` 最多每 60 秒跑一次
/// （调度每 15 秒一档，函数内凭上次执行时间戳节流）。
pub const EXPIRE_SESSIONS_INTERVAL_SECS: i64 = 60;

/// v0.1.17 清理分频：`cleanup_audit` 与 `cleanup_expired_records`
/// 每天最多跑一次。
pub const DAILY_CLEANUP_INTERVAL_SECS: i64 = 86400;

/// v0.1.17 认领心跳间隔：同步进行中每 5 分钟续租一次。
pub const CLAIM_HEARTBEAT_SECS: u64 = 300;

/// v0.1.17 认领陈旧窗口：与 store 的 15 分钟规则一致——持有者
/// 超过此时长未更新即视为崩溃，认领可被他人接管；心跳消耗 token
/// 后，租约也靠同一窗口的 `updated_at`/`last_sync_at` 继续保护。
pub const CLAIM_STALE_SECS: u64 = 900;

/// v0.1.17 单步故障注入位（仅测试）：`run_once_inner` 每步先查
/// 对应位，置位即模拟该步失败，验证其余步不受影响。
pub const STEP_SYNC_SOURCES: u64 = 1 << 0;
pub const STEP_SYNC_EPG: u64 = 1 << 1;
pub const STEP_EXPIRE_SESSIONS: u64 = 1 << 2;
pub const STEP_CLEANUP_AUDIT: u64 = 1 << 3;
pub const STEP_CLEANUP_EXPIRED: u64 = 1 << 4;
/// C37-M2：待转存台标队列处理步（故障注入位）。
pub const STEP_MIRROR_LOGOS: u64 = 1 << 5;

/// C37-M2：待转存台标组（同 logo_url 一组频道）。
/// 旧版轮转游标作用于一次性候选集：被跳过者下轮不在
/// added/changed 候选集里永久直链。现入队持久保留（进程
/// 内），每轮 worker 独立处理步消费；重启后靠查库扫直链
/// 重建（见 `scan_direct_logos`），不再依赖候选集重现。
#[derive(Clone)]
struct PendingLogo {
    url: String,
    ids: Vec<i64>,
    /// 已实际尝试转存次数（预算顺延不计）；封顶后放弃
    /// 保留直链，毒台标不永久占队列槽。
    attempts: u32,
    /// C44-L2：写回 deadline 内未执行的块——从未真正尝试
    /// 写回，即使同 URL 因其他块封顶登记负缓存也不连带
    /// 放弃（drain/requeue/清队时豁免负缓存过滤）；真正
    /// 进入批次尝试后清位。
    writeback_retry: bool,
    /// C45-L4：已下载+上传成功、只差写回的转存 URL——
    /// 写回未执行/失败回队时携带，下批只写回不再重新
    /// 下载+上传（旧版每轮重做且可能长期排写回队尾）。
    mirrored_url: Option<String>,
}

/// C37-L6：待转存队列上限（组数/频道 id 总数）——分组
/// 内存有界，超限丢弃并 warn，不随频道量无界增长。
const LOGO_QUEUE_MAX_GROUPS: usize = 5000;
const LOGO_QUEUE_MAX_IDS: usize = 50_000;
/// 单组 id 上限（同图频道再多也分批写回，其余下轮扫库再入队）。
const LOGO_GROUP_MAX_IDS: usize = 3000;
/// 台标尝试次数上限（失败保留直链）。
const LOGO_MAX_ATTEMPTS: u32 = 3;
/// C42-M1：放弃组负缓存——attempts 封顶放弃的 URL 在
/// TTL 内不再被扫库/入队重新捞起（旧版扫库重入队 attempts
/// 清零，毒台标永久循环）。TTL 到期后可再试（上游可能已修）。
const LOGO_ABANDONED_TTL_SECS: u64 = 6 * 3600;
/// C44-L10：负缓存容量 5000→20000——毒 URL 超容量时淘汰
/// 最早到期者会被截断扫库以 attempts=0 捞回低频重试；
/// 扩容把该循环门槛抬高 4 倍（URL 已限长 2048，内存
/// 有界）。超 20000 仍有淘汰循环残余，靠扫库节流限频。
const LOGO_ABANDONED_MAX: usize = 20_000;
/// C44-L1：扫库完成后的周期重扫间隔——负缓存 TTL 到期、
/// requeue 超限丢弃、管理员新建频道直链台标靠重扫恢复
/// 入队（旧版 scan_done 后永不再扫，只能等源同步/重启）。
const LOGO_RESCAN_INTERVAL_SECS: i64 = 3600;
/// C44-L4：台标批次冷却——批次结束至少间隔此时长才起
/// 下一批，长轮次期间不再每 15 秒一档连续整批与源同步/
/// EPG 抢 DB 与 S3 带宽。
const LOGO_BATCH_COOLDOWN_SECS: i64 = 60;
/// C44-L5：EPG 索引缓存 TTL——须盖住 busy 5 分钟重试
/// （旧 300 秒恰在重试时过期，免重扫常落空）；频道变更
/// 至多迟此时长被 EPG 匹配（EPG 周期 6 小时级）。
const EPG_INDEX_TTL_SECS: u64 = 660;
/// C44-L5：EPG busy 字节缓存 TTL（盖住 5 分钟重试）。
const EPG_FETCH_CACHE_TTL_SECS: u64 = 600;

type EpgFetchCache =
    std::sync::Mutex<std::collections::HashMap<i64, (String, std::time::Instant, Vec<u8>)>>;
type EpgIndexCache = std::sync::Mutex<Option<(std::time::Instant, Arc<EpgChannelIndex>)>>;

/// C42-M5：单张台标转存结论——Busy（内部排队）与真失败
/// 分开，Busy 不计 attempts。
/// C44-L2：写回结论拆两路——failed_ids 是实际执行且
/// 失败/超时的块（计 attempts），unattempted_ids 是
/// deadline 内未执行的块（不计、不连带放弃）。旧版两路
/// 同组，任一块真失败即整组 attempts+1，未尝试 id 在
/// attempts=2 时一并放弃登记负缓存。
struct LogoWriteback {
    failed_ids: Vec<i64>,
    unattempted_ids: Vec<i64>,
}

enum LogoMirrorOutcome {
    Mirrored(String),
    Failed,
    Busy,
}

#[derive(Clone)]
pub struct Worker {
    pub store: Arc<Store>,
    /// 连续失败次数（源 id → 次数），用于退避进档（§7.3 第 9 步）。
    /// 只是缓存：worker 重启后按 `sync_log` 恢复（M18，见 `load_failures`）。
    failures: Arc<std::sync::Mutex<std::collections::HashMap<i64, u32>>>,
    /// 上一轮 `run_once` 是否仍在跑：cron 档到期时若上一轮未完则跳过，
    /// 保持原 interval 循环“一次只跑一轮”的语义（重叠的清理/同步无意义）。
    round_running: Arc<AtomicBool>,
    /// 已完成轮数（调度单测的观测点；跳过不计）。
    rounds: Arc<AtomicU64>,
    /// N6：已跳过轮数（metrics 风格，与 `rounds` 同款 `AtomicU64`）。
    skipped_rounds: Arc<AtomicU64>,
    /// N6：当前连续跳过轮数（跑一轮即清零）。
    consecutive_skips: Arc<AtomicU64>,
    /// N6：连续跳过达到 `SKIP_ALERT_THRESHOLD` 而记 error 的次数。
    skip_alerts: Arc<AtomicU64>,
    /// v0.1.17 清理分频：三类清理各自上次执行时间戳（Unix 秒，
    /// 0 = 未执行过），`claim_throttle_slot` 凭它节流。
    last_expire_sessions: Arc<AtomicI64>,
    last_cleanup_audit: Arc<AtomicI64>,
    last_cleanup_expired: Arc<AtomicI64>,
    /// C37-M2：待转存台标队列（FIFO，跨源/跨轮共享）。
    pending_logos: Arc<std::sync::Mutex<std::collections::VecDeque<PendingLogo>>>,
    /// C37-M2：直链台标扫库是否已完成（截断时不置位，
    /// 队列排空后下轮再扫补齐）。
    logo_scan_done: Arc<AtomicBool>,
    /// C37-M2：直链扫库节流槽（失败 10 分钟重试）。
    logo_last_scan: Arc<AtomicI64>,
    /// C44-L1：上次完整扫库时刻（Unix 秒，0=未完成过）——
    /// scan_done 后满 `LOGO_RESCAN_INTERVAL_SECS` 周期重扫。
    logo_last_full_scan: Arc<AtomicI64>,
    /// C44-L4：上次台标批次结束时刻（Unix 秒，0=未跑过），
    /// 批次冷却判定用。
    logo_last_batch_end: Arc<AtomicI64>,
    /// C45-L3：上批组数（冷却自适应：小批短冷却）。
    logo_last_batch_groups: Arc<AtomicU64>,
    /// C44-L4：各步失败/panic 累计（健康可见性——独立步
    /// panic 旧版只剩 runtime 默认输出，不进任何计数）。
    step_failures: Arc<AtomicU64>,
    /// C42-M1：放弃台标负缓存（URL → 到期时刻）。
    logo_abandoned: Arc<std::sync::Mutex<std::collections::HashMap<Arc<str>, std::time::Instant>>>,
    /// C42-L1：台标批次单飞标志——并发 process 只跑一批，
    /// 其余直接返回（队列留给在跑批次/下一轮），同 URL
    /// 不再被多批重复下载上传。
    logo_processing: Arc<AtomicBool>,
    /// C42-M2：源/EPG 步单飞标志——长轮次占住 round 时
    /// 跳过轮次可独立 spawn 这两步，不被 join! 最慢步饿死；
    /// 标志防独立步与正常轮次同名步重叠。
    step_sources_running: Arc<AtomicBool>,
    step_epg_running: Arc<AtomicBool>,
    /// C42-L11：EPG busy 时缓存已拉取字节（源 id →
    /// (URL, 时刻, 字节)），5 分钟重试免重下载；上限 2 源。
    epg_fetch_cache: Arc<EpgFetchCache>,
    /// C42-L11/C44-L5：EPG 匹配索引短缓存（660 秒）——busy 重试
    /// 不再全表重扫 match_keys 重建索引。
    epg_index_cache: Arc<EpgIndexCache>,
    /// v0.1.17 单步故障注入（仅测试）：置位见 `STEP_*` 常量。
    #[cfg(test)]
    fail_steps: Arc<AtomicU64>,
    /// N6 故障注入（仅测试）：下一轮 `run_once_inner` 开头强制 panic，
    /// 用于验证 panic 后标志复位、下一轮仍能跑。
    #[cfg(test)]
    panic_next_round: Arc<AtomicBool>,
}

/// N6：`round_running` 的 RAII 复位守卫：`run_once_inner` panic 时
/// 析构仍会把标志复位，下一轮 cron 档不再被误判为“上一轮仍在跑”。
struct RoundGuard {
    flag: Arc<AtomicBool>,
}

impl Drop for RoundGuard {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::SeqCst);
    }
}

/// C42-M2/L1：单步单飞守卫（RAII 复位，panic 不毒化）。
struct StepGuard {
    flag: Arc<AtomicBool>,
}

impl StepGuard {
    fn try_acquire(flag: &Arc<AtomicBool>) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
            .then(|| Self { flag: flag.clone() })
    }
}

impl Drop for StepGuard {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::SeqCst);
    }
}

/// C44-L4：台标批次结束时刻守卫——批次任何出口（含
/// 心跳 token 丢失提前返回/panic）都记结束时刻，冷却
/// 判定不漏。
struct LogoBatchEndGuard {
    last_end: Arc<AtomicI64>,
    last_groups: Arc<AtomicU64>,
    groups: u64,
}

impl Drop for LogoBatchEndGuard {
    fn drop(&mut self) {
        self.last_groups.store(self.groups, Ordering::SeqCst);
        self.last_end
            .store(Utc::now().timestamp(), Ordering::SeqCst);
    }
}

/// C45-L3：批次冷却按上批组数自适应——小批短冷却
/// （20 组 5 秒），满批（200 组）仍 50 秒级；旧版恒
/// 60 秒，批快时吞吐上限约 200 组/分钟、管理员新建
/// 直链台标恢复顺延。
fn logo_batch_cooldown_secs(last_groups: u64) -> i64 {
    ((last_groups / 4) as i64).clamp(5, LOGO_BATCH_COOLDOWN_SECS)
}

/// C42-L10：认领 token 已丢（被他人接管）——不是源失败，
/// 不计退避/失败次数。
/// C44-L12：只认本 crate 两处 bail 的确切前缀——旧版子串
/// 匹配，上游错误文本含 "claim token lost" 即误判接管而
/// 免退避。context 包裹时内层消息仍以该前缀开头。
fn is_claim_token_lost(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        let msg = c.to_string();
        msg.starts_with("sync claim token lost for source ")
            || msg.starts_with("epg sync claim token lost for source ")
    })
}

/// v0.1.17 清理分频节流槽：上次执行距今不足 `interval_secs` 返回
/// false（本轮跳过，不算失败）；否则以 CAS 占下本次执行权返回 true。
/// 并发调用只一人得手；占槽后执行失败也不回滚——下次执行仍按间隔来。
fn claim_throttle_slot(last: &AtomicI64, interval_secs: i64) -> bool {
    let now = Utc::now().timestamp();
    let prev = last.load(Ordering::SeqCst);
    // 低4（v0.1.27）：时钟回拨后 prev 在未来——视为到期，
    // 不再等回拨量+间隔才恢复清理。
    if prev <= now && now - prev < interval_secs {
        return false;
    }
    last.compare_exchange(prev, now, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
}

/// C44-L1：扫库是否到期——未完成过（截断/未扫）恒到期
/// （另守 10 分钟节流槽）；完整扫过后满周期重扫，负缓存
/// TTL 到期/丢弃组/管理员新建直链台标由此恢复入队。
/// 时钟回拨（last 在未来）视为到期，与节流槽同口径。
fn logo_rescan_due(scan_done: bool, last_full_scan: i64, now: i64) -> bool {
    !scan_done || last_full_scan > now || now - last_full_scan >= LOGO_RESCAN_INTERVAL_SECS
}

/// C-M4（v0.1.31 审计）：解析类 spawn_blocking 并发上限
/// ——timeout 弃任务的僵尸仍占许可，后续解析排队/超时，
/// 不无限累积占满 blocking 线程池+内存。
fn parse_blocking_semaphore() -> &'static Arc<tokio::sync::Semaphore> {
    static SEM: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    SEM.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(2)))
}

/// C32-L13：解析许可有界等待——等待者上限 8、等待
/// 上限 60 秒快速失败（C37-M4 配比放宽：源并发 4+EPG 2
/// 时旧 4 等待者/30 秒易纯排队 busy），僵尸任务占许可
/// 时不再无限排队保留 20MB 响应体。deadline 在拿到许可
/// 后才起算（C32-M5，与 M3U/EPG 口径一致）。busy 不计
/// 源失败（见 `is_parse_busy`）。
async fn acquire_parse_permit() -> anyhow::Result<tokio::sync::OwnedSemaphorePermit> {
    static WAITERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    use std::sync::atomic::Ordering;
    if WAITERS.fetch_add(1, Ordering::SeqCst) >= 8 {
        WAITERS.fetch_sub(1, Ordering::SeqCst);
        anyhow::bail!("parse busy (too many waiters)");
    }
    // C35-L9：等待计数 RAII 复位——等待 future 被外层取消
    // （fetch 总预算 timeout）时旧版 fetch_sub 不执行，
    // WAITERS 泄漏至上限后解析永久 busy。
    struct WaiterGuard;
    impl Drop for WaiterGuard {
        fn drop(&mut self) {
            WAITERS.fetch_sub(1, Ordering::SeqCst);
        }
    }
    let _waiter = WaiterGuard;
    let result = tokio::time::timeout(
        StdDuration::from_secs(60),
        parse_blocking_semaphore().clone().acquire_owned(),
    )
    .await;
    match result {
        Ok(Ok(p)) => Ok(p),
        Ok(Err(_)) => anyhow::bail!("parse semaphore closed"),
        Err(_) => anyhow::bail!("parse busy (wait timeout)"),
    }
}

/// C37-M4：错误是否为内部解析排队 busy——纯内部排队不
/// 计源失败（旧版连续 6 次 busy 停同步 30 天）。调用方
/// 据此走短重试且不写 failed 同步日志。
fn is_parse_busy(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.to_string().starts_with("parse busy"))
}

/// v0.1.17 同步认领租约（订阅源）：`claim_source_sync_token` 发的
/// token 在同步期间持有；心跳与完成回写都经
/// `update_source_sync_claimed` 带 token 条件执行，token 对不上
/// 说明已被他人接管，不得回写。
///
/// store 的 `update_source_sync_claimed` 在 status="syncing" 时保留
/// token 并刷新 `sync_claimed_at`，只有完成回写才清 token；因此心跳
/// 可反复用同一 token 续租，token 失效（返回 false）说明已被他人
/// 接管，调用方须中止同步。
///
/// H4（v0.1.18）：心跳改为后台任务——认领成功即起一个每 5 分钟续租
/// 一次的独立 task（长单步操作如 20 MB 拉取、50k 台 upsert 不再依赖
/// 检查点续租）；主流程结束时取消 task。后台任务续租失败（DB 瞬断）
/// 只记 warn 继续重试，不杀整轮同步；续租返回 false（token 被他人
/// 接管）时置 `token_lost` 并退出，主流程在检查点读到即中止，且
/// `finish` 不再写回陈旧状态。检查点的 `maybe_heartbeat` 保留作
/// 兜底：后台任务已死时直接补一次续租（DB 错误同样 warn 继续，
/// token 失效才中止）。
struct SourceSyncClaim {
    store: Arc<Store>,
    id: i64,
    token: String,
    /// 同步周期：心跳时 `next_sync_at` 续到 now + interval。
    interval: Duration,
    last_heartbeat: std::time::Instant,
    /// 后台心跳任务共享的“token 已丢”标志。
    token_lost: Arc<AtomicBool>,
    /// 后台心跳任务句柄：`finish` / `Drop` 时 abort，避免同步结束
    /// 后任务继续续租、把认领无限期占住。
    heartbeat_task: Option<tokio::task::AbortHandle>,
}

/// H4/M-D：认领后台心跳的续租目标（订阅源带同步周期，EPG 无）。
#[derive(Clone, Copy)]
enum ClaimHeartbeatKind {
    Source(Duration),
    Epg,
}

/// H4：认领后台心跳任务：每 5 分钟调一次条件续租；DB 瞬断只记 warn
/// 继续等下一轮（不杀同步）；续租返回 false 说明 token 已被他人
/// 接管，置 `token_lost` 并退出，由主流程在检查点中止。
/// `CLAIM_STALE_SECS=900` 的陈旧窗口不变：5 分钟一跳，15 分钟内
/// 至少 3 次续租机会。M-D（v0.1.19）：泛化给 EPG——此前 EPG
/// 只有检查点心跳，大 XMLTV 单步（拉取/解析/入库）超 15 分钟
/// 会被接管双跑。
fn spawn_claim_heartbeat(
    store: Arc<Store>,
    id: i64,
    token: String,
    kind: ClaimHeartbeatKind,
    token_lost: Arc<AtomicBool>,
) -> tokio::task::AbortHandle {
    spawn_claim_heartbeat_every(
        store,
        id,
        token,
        kind,
        token_lost,
        StdDuration::from_secs(CLAIM_HEARTBEAT_SECS),
    )
}

fn spawn_claim_heartbeat_every(
    store: Arc<Store>,
    id: i64,
    token: String,
    kind: ClaimHeartbeatKind,
    token_lost: Arc<AtomicBool>,
    heartbeat: StdDuration,
) -> tokio::task::AbortHandle {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(heartbeat).await;
            let result = match kind {
                ClaimHeartbeatKind::Source(interval) => {
                    store
                        .update_source_sync_claimed(
                            id,
                            &token,
                            Utc::now() + interval,
                            "syncing",
                            None,
                        )
                        .await
                }
                ClaimHeartbeatKind::Epg => {
                    store
                        .update_epg_source_sync_claimed(id, &token, "syncing")
                        .await
                }
            };
            match result {
                Ok(true) => {}
                Ok(false) => {
                    tracing::warn!(
                        "sync claim heartbeat: token lost for source {id}, stopping heartbeat"
                    );
                    token_lost.store(true, Ordering::SeqCst);
                    return;
                }
                Err(e) => {
                    tracing::warn!("sync claim heartbeat for source {id} failed: {e:#}");
                }
            }
        }
    })
    .abort_handle()
}

impl SourceSyncClaim {
    fn new(store: Arc<Store>, id: i64, token: String, interval: Duration) -> Self {
        let token_lost = Arc::new(AtomicBool::new(false));
        let heartbeat_task = Some(spawn_claim_heartbeat(
            store.clone(),
            id,
            token.clone(),
            ClaimHeartbeatKind::Source(interval),
            token_lost.clone(),
        ));
        Self {
            store,
            id,
            token,
            interval,
            last_heartbeat: std::time::Instant::now(),
            token_lost,
            heartbeat_task,
        }
    }

    /// 停掉后台心跳任务（`finish` 与 `Drop` 共用）。
    fn stop_heartbeat(&mut self) {
        if let Some(handle) = self.heartbeat_task.take() {
            handle.abort();
        }
    }

    /// 检查点心跳（H4）：后台任务负责每 5 分钟续租；这里只做两件事——
    /// token 已丢（后台任务置位）即返回 Err 中止同步；距上次成功心跳
    /// 满 5 分钟（后台任务可能已死）则直接补一次续租：DB 错误记 warn
    /// 继续（一次 DB 抖动不再杀死整轮同步），token 失效返回 Err。
    async fn maybe_heartbeat(&mut self) -> anyhow::Result<()> {
        if self.token_lost.load(Ordering::SeqCst) {
            anyhow::bail!("sync claim token lost for source {}", self.id);
        }
        if self.last_heartbeat.elapsed() < StdDuration::from_secs(CLAIM_HEARTBEAT_SECS) {
            return Ok(());
        }
        match self
            .store
            .update_source_sync_claimed(
                self.id,
                &self.token,
                Utc::now() + self.interval,
                "syncing",
                None,
            )
            .await
        {
            Ok(true) => {
                self.last_heartbeat = std::time::Instant::now();
                Ok(())
            }
            Ok(false) => {
                self.token_lost.store(true, Ordering::SeqCst);
                anyhow::bail!("sync claim token lost for source {}", self.id);
            }
            Err(e) => {
                tracing::warn!(
                    "sync claim heartbeat for source {} failed (continuing): {e:#}",
                    self.id
                );
                Ok(())
            }
        }
    }

    /// 完成回写（只记日志，不返回 Err——写回失败不改变同步本身的结果，
    /// `sync_log` 里已有结论）。H4：先停后台心跳，再验 token 是否仍
    /// 有效——已丢（被他人接管）时直接跳过写回（旧持有者不得覆盖新
    /// 持有者的状态），只记 warn；未丢时仍走带 token 的条件写回，
    /// 返回 false（写回瞬间被抢）同样只记 warn、不覆盖。
    async fn finish(&mut self, status: &str, error: Option<&str>, next: chrono::DateTime<Utc>) {
        self.stop_heartbeat();
        if self.token_lost.load(Ordering::SeqCst) {
            tracing::warn!(
                "sync claim token lost for source {}, status {status} not written back (stale holder)",
                self.id
            );
            return;
        }
        // C-L8：回写失败退避重试 3 次——旧版一次失败即卡
        // syncing 到陈旧窗口（15 分钟）才恢复。
        for attempt in 1..=3 {
            match self
                .store
                .update_source_sync_claimed(self.id, &self.token, next, status, error)
                .await
            {
                Ok(true) => return,
                Ok(false) => {
                    tracing::warn!(
                        "sync claim token lost for source {}, status {status} not written back",
                        self.id
                    );
                    return;
                }
                Err(e) => {
                    tracing::warn!(
                        "sync status writeback for source {} failed ({attempt}/3): {e:#}",
                        self.id
                    );
                    if attempt < 3 {
                        tokio::time::sleep(StdDuration::from_millis(200 * attempt)).await;
                    }
                }
            }
        }
    }

    /// 仅测试：把上次心跳时间拨到 5 分钟前，强制下一次
    /// `maybe_heartbeat` 真调库（验证 token 丢失时的中止路径）。
    #[cfg(test)]
    fn force_heartbeat_due(&mut self) {
        self.last_heartbeat =
            std::time::Instant::now() - StdDuration::from_secs(CLAIM_HEARTBEAT_SECS + 60);
    }
}

impl Drop for SourceSyncClaim {
    fn drop(&mut self) {
        self.stop_heartbeat();
    }
}

/// v0.1.17 同步认领租约（EPG 源）：与 `SourceSyncClaim` 同款逻辑，
/// 差别只在 store 接口（EPG 没有同步周期，`next` 不参与认领；
/// 陈旧判定用 `sync_claimed_at`）。心跳保留 token，见上。
/// M-D（v0.1.19）：同订阅源起后台心跳任务，长单步不再靠检查点。
struct EpgSyncClaim {
    store: Arc<Store>,
    id: i64,
    token: String,
    last_heartbeat: std::time::Instant,
    token_lost: Arc<AtomicBool>,
    heartbeat_task: Option<tokio::task::AbortHandle>,
}

impl EpgSyncClaim {
    fn new(store: Arc<Store>, id: i64, token: String) -> Self {
        let token_lost = Arc::new(AtomicBool::new(false));
        let heartbeat_task = Some(spawn_claim_heartbeat(
            store.clone(),
            id,
            token.clone(),
            ClaimHeartbeatKind::Epg,
            token_lost.clone(),
        ));
        Self {
            store,
            id,
            token,
            last_heartbeat: std::time::Instant::now(),
            token_lost,
            heartbeat_task,
        }
    }

    fn stop_heartbeat(&mut self) {
        if let Some(handle) = self.heartbeat_task.take() {
            handle.abort();
        }
    }

    /// 条件心跳（同 `SourceSyncClaim::maybe_heartbeat`）：后台任务
    /// 已丢 token 即中止；5 分钟未到直接返回；到期补一次续租。
    /// DB 错误记 warn 继续，只有 token 失效才返回 Err。
    async fn maybe_heartbeat(&mut self) -> anyhow::Result<()> {
        if self.token_lost.load(Ordering::SeqCst) {
            anyhow::bail!("epg sync claim token lost for source {}", self.id);
        }
        if self.last_heartbeat.elapsed() < StdDuration::from_secs(CLAIM_HEARTBEAT_SECS) {
            return Ok(());
        }
        match self
            .store
            .update_epg_source_sync_claimed(self.id, &self.token, "syncing")
            .await
        {
            Ok(true) => {
                self.last_heartbeat = std::time::Instant::now();
                Ok(())
            }
            Ok(false) => {
                self.token_lost.store(true, Ordering::SeqCst);
                anyhow::bail!("epg sync claim token lost for source {}", self.id);
            }
            Err(e) => {
                tracing::warn!(
                    "epg sync claim heartbeat for source {} failed (continuing): {e:#}",
                    self.id
                );
                Ok(())
            }
        }
    }

    /// C44-L12：强制 DB 复核 token（不等 5 分钟心跳档）——
    /// EPG 入库前调用，缩小「已接管仍整批入库」的窗口；
    /// 入库中途丢失已提交 chunk 不回滚（upsert 幂等、
    /// 新持有者整源重导兜底），靠逐 chunk 标志检查止损。
    async fn verify_token(&mut self) -> anyhow::Result<()> {
        if self.token_lost.load(Ordering::SeqCst) {
            anyhow::bail!("epg sync claim token lost for source {}", self.id);
        }
        match self
            .store
            .update_epg_source_sync_claimed(self.id, &self.token, "syncing")
            .await
        {
            Ok(true) => {
                self.last_heartbeat = std::time::Instant::now();
                Ok(())
            }
            Ok(false) => {
                self.token_lost.store(true, Ordering::SeqCst);
                anyhow::bail!("epg sync claim token lost for source {}", self.id);
            }
            // C45-L9：DB 瞬时错误按心跳口径 warn 继续——
            // 旧版直接 Err 整源 failed 退避 1 小时且已拉
            // 字节不进缓存要重下；token_lost 标志仍查，
            // 入库逐 chunk 心跳止损。
            Err(e) => {
                tracing::warn!(
                    "epg sync claim verify for source {} failed (continuing): {e:#}",
                    self.id
                );
                Ok(())
            }
        }
    }

    /// 完成回写（同 `SourceSyncClaim::finish`：只记日志，不返回
    /// Err；先停后台心跳，token 已丢时不写回覆盖接管者）。
    async fn finish(&mut self, status: &str) {
        self.stop_heartbeat();
        if self.token_lost.load(Ordering::SeqCst) {
            tracing::warn!(
                "epg sync claim token lost for source {}, status {status} not written back (stale holder)",
                self.id
            );
            return;
        }
        // C-L8：同订阅源 finish，退避重试 3 次。
        for attempt in 1..=3 {
            match self
                .store
                .update_epg_source_sync_claimed(self.id, &self.token, status)
                .await
            {
                Ok(true) => return,
                Ok(false) => {
                    tracing::warn!(
                        "epg sync claim token lost for source {}, status {status} not written back",
                        self.id
                    );
                    return;
                }
                Err(e) => {
                    tracing::warn!(
                        "epg sync status writeback for source {} failed ({attempt}/3): {e:#}",
                        self.id
                    );
                    if attempt < 3 {
                        tokio::time::sleep(StdDuration::from_millis(200 * attempt)).await;
                    }
                }
            }
        }
    }
}

impl Drop for EpgSyncClaim {
    fn drop(&mut self) {
        self.stop_heartbeat();
    }
}

impl Worker {
    pub fn new(store: Arc<Store>) -> Self {
        Self {
            store,
            failures: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            round_running: Arc::new(AtomicBool::new(false)),
            rounds: Arc::new(AtomicU64::new(0)),
            skipped_rounds: Arc::new(AtomicU64::new(0)),
            consecutive_skips: Arc::new(AtomicU64::new(0)),
            skip_alerts: Arc::new(AtomicU64::new(0)),
            last_expire_sessions: Arc::new(AtomicI64::new(0)),
            last_cleanup_audit: Arc::new(AtomicI64::new(0)),
            last_cleanup_expired: Arc::new(AtomicI64::new(0)),
            pending_logos: Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new())),
            logo_scan_done: Arc::new(AtomicBool::new(false)),
            logo_last_scan: Arc::new(AtomicI64::new(0)),
            logo_last_full_scan: Arc::new(AtomicI64::new(0)),
            logo_last_batch_end: Arc::new(AtomicI64::new(0)),
            logo_last_batch_groups: Arc::new(AtomicU64::new(0)),
            step_failures: Arc::new(AtomicU64::new(0)),
            logo_abandoned: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            logo_processing: Arc::new(AtomicBool::new(false)),
            step_sources_running: Arc::new(AtomicBool::new(false)),
            step_epg_running: Arc::new(AtomicBool::new(false)),
            epg_fetch_cache: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            epg_index_cache: Arc::new(std::sync::Mutex::new(None)),
            #[cfg(test)]
            fail_steps: Arc::new(AtomicU64::new(0)),
            #[cfg(test)]
            panic_next_round: Arc::new(AtomicBool::new(false)),
        }
    }

    /// 已完成的 `run_once` 轮数。
    pub fn rounds_completed(&self) -> u64 {
        self.rounds.load(Ordering::Relaxed)
    }

    /// N6：已跳过的 `run_once` 轮数（上一轮仍在跑时 cron 档跳过）。
    pub fn rounds_skipped(&self) -> u64 {
        self.skipped_rounds.load(Ordering::Relaxed)
    }

    /// N6：当前连续跳过轮数（跑一轮即清零）。
    pub fn consecutive_skips(&self) -> u64 {
        self.consecutive_skips.load(Ordering::Relaxed)
    }

    /// N6：连续跳过达到 `SKIP_ALERT_THRESHOLD` 而记 error 的次数。
    pub fn skip_alerts(&self) -> u64 {
        self.skip_alerts.load(Ordering::Relaxed)
    }

    /// C44-L4：各步失败/panic 累计次数（健康可见性）。
    pub fn step_failures(&self) -> u64 {
        self.step_failures.load(Ordering::Relaxed)
    }

    /// v0.1.17（仅测试）：上次过期会话清理时间戳（Unix 秒）。
    #[cfg(test)]
    fn last_expire_sessions_ts(&self) -> i64 {
        self.last_expire_sessions.load(Ordering::Relaxed)
    }

    /// v0.1.17（仅测试）：上次审计清理时间戳（Unix 秒）。
    #[cfg(test)]
    fn last_cleanup_audit_ts(&self) -> i64 {
        self.last_cleanup_audit.load(Ordering::Relaxed)
    }

    /// v0.1.17（仅测试）：上次过期记录清理时间戳（Unix 秒）。
    #[cfg(test)]
    fn last_cleanup_expired_ts(&self) -> i64 {
        self.last_cleanup_expired.load(Ordering::Relaxed)
    }

    /// v0.1.17（仅测试）：模拟某步失败（`STEP_*` 位），下一轮
    /// `run_once_inner` 里该步直接返回注入错误。
    #[cfg(test)]
    fn fail_step(&self, bit: u64) {
        self.fail_steps.fetch_or(bit, Ordering::SeqCst);
    }

    /// N6 故障注入（仅测试）：让下一轮 `run_once_inner` 开头 panic。
    #[cfg(test)]
    fn inject_panic_once(&self) {
        self.panic_next_round.store(true, Ordering::SeqCst);
    }

    /// 失败退避档位（§7.3）：1m → 5m → 30m → 2h（按连续失败次数进档）。
    async fn backoff_for(&self, source_id: i64) -> i64 {
        // C35-L1：record_failure 已把本次计入，n=1 是首次
        // 失败应退避 60 秒——旧版映射使首败即 300 秒，与
        // 记录的 1m→5m→30m→2h 档位不符。
        backoff_secs(self.load_failures(source_id).await)
    }

    /// 连续失败次数：内存有即用；没有（worker 刚重启）就按 `sync_log`
    /// 最近连续 failed 行恢复（M18），再写回内存当缓存。
    /// 封顶 6 次：满 6 次即停同步，重启后不应带着更大的旧数回来。
    async fn load_failures(&self, source_id: i64) -> u32 {
        {
            let failures = self.failures.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(n) = failures.get(&source_id) {
                return *n;
            }
        }
        // C-L8：DB 错误不再静默当 0 次重置退避——记 warn、
        // 按保守档位 3 返回且不写缓存，下次重试真查。
        let n = match self.store.consecutive_sync_failures(source_id).await {
            Ok(n) => n.min(6),
            Err(e) => {
                tracing::warn!(
                    "load sync failures for source {source_id} failed, assuming 3: {e:#}"
                );
                return 3;
            }
        };
        self.failures
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(source_id, n);
        n
    }

    async fn record_failure(&self, source_id: i64) -> u32 {
        // 先恢复（本次失败尚未写入 sync_log，库里数 +1 即本次累计）。
        let base = self.load_failures(source_id).await;
        let mut failures = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        // 低4：缓存有界——超限清空（可从 sync_log 重载）。
        if failures.len() > 10_000 {
            failures.clear();
        }
        let n = failures.entry(source_id).or_insert(base);
        *n += 1;
        *n
    }

    fn record_success(&self, source_id: i64) {
        self.failures
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&source_id);
    }

    /// 带逐跳 SSRF 校验的请求（M17① + N2）：每跳先 `resolve_checked_ip`
    ///（解析一次、校验该组 IP 后取其中一个），再用 `pinned_client` 把
    /// 连接固定到该 IP（`ClientBuilder::resolve` 覆盖本次解析，reqwest
    /// 不再二次解析同一主机名，DNS 重绑定无窗口；TLS SNI/Host 仍用原
    /// 主机名）；3xx 带 Location 时解析相对地址后继续，最多跟 3 跳
    /// （与旧 `Policy::limited(3)` 同限）。无 Location 的 3xx 直接返
    /// 回响应（由调用方按状态码处理）。
    /// 客户端每跳新建：重定向目标 host 不同，固定值也不同；订阅/EPG
    /// 拉取本就是低频操作，复用连接池的收益可忽略。重定向仍由本函数
    /// 手动跟（Policy::none）：`Policy::limited(3)` 只限跳数，302 跳
    /// 到内网仍会被跟进（M3 残留），故不能再交给客户端自动跟。
    async fn fetch_checked(
        method: reqwest::Method,
        url: &str,
        headers: Option<&serde_json::Map<String, serde_json::Value>>,
    ) -> anyhow::Result<reqwest::Response> {
        let mut current = url.to_string();
        // 中29：跨源后只留安全名单头（旧版只剥 7 个敏感头，
        // X-Custom-Token 等自定义凭证跨源泄漏）。
        let mut strip_custom = false;
        for _ in 0..=3 {
            // C35-L4：全部已校验 IP，连接失败逐个回退。
            let ips = iptv_core::resolve_checked_ips(&current).await?;
            let parsed = reqwest::Url::parse(&current)?;
            // 转发头先收集（回退重试需重建请求）。
            let mut hop_headers: Vec<(String, String)> = Vec::new();
            if let Some(headers) = headers {
                // 中29 转发侧校验：数量/长度/CRLF/hop-by-hop
                // 不合法的头直接跳过（入库校验归 handler，这里
                // 防存量脏数据让 reqwest panic 或走私请求头）。
                // C-L5：大小写变体重复头只发首个（JSON Map
                // 只按原样键去重，X-Foo/x-foo 会双发）。
                let mut seen_headers = std::collections::HashSet::new();
                // C32-L7：截断/跳过计数 warn，不再静默。
                let mut skipped_headers = headers.len().saturating_sub(32);
                for (k, v) in headers.iter().take(32) {
                    if !seen_headers.insert(k.to_ascii_lowercase()) {
                        continue;
                    }
                    if strip_custom && !is_cross_origin_safe_header(k) {
                        continue;
                    }
                    if !valid_forward_header(k, v.as_str().unwrap_or("")) {
                        skipped_headers += 1;
                        continue;
                    }
                    if let Some(v) = v.as_str() {
                        hop_headers.push((k.clone(), v.to_string()));
                    }
                }
                if skipped_headers > 0 {
                    tracing::warn!(
                        "fetch_checked skipped {skipped_headers} forward header(s) (over limit or invalid)"
                    );
                }
            }
            // C42-L8/C45-L7：头 stall 超时换 IP 重发走
            // core 共享判定（path token 段一并禁重发，
            // 旧版只看 query/userinfo/安全头）。
            let allow_timeout_fallback =
                allow_timeout_fallback(&parsed, hop_headers.iter().map(|(k, _)| k.as_str()));
            let mut resp = None;
            let mut last_err: Option<anyhow::Error> = None;
            for (i, ip) in ips.iter().enumerate() {
                let client = pinned_client(&parsed, *ip);
                // C32-L8：声明只接受可解编码。
                let mut req = client
                    .request(method.clone(), &current)
                    .header(reqwest::header::ACCEPT_ENCODING, "gzip, deflate");
                for (k, v) in &hop_headers {
                    req = req.header(k.as_str(), v.as_str());
                }
                // C37-M6：单 IP 等响应头上限 15 秒，头 stall
                // 回退下一已校验 IP（旧版无头超时，首 IP stall
                // 靠 30 秒 read_timeout 整单失败）；候选已在
                // ssrf 截断 4 个，带凭证请求不无限重发。
                match tokio::time::timeout(StdDuration::from_secs(15), req.send()).await {
                    Ok(Ok(r)) => {
                        resp = Some(r);
                        break;
                    }
                    Ok(Err(e)) => {
                        let retryable = e.is_connect() && i + 1 < ips.len();
                        last_err = Some(e.into());
                        if !retryable {
                            break;
                        }
                    }
                    Err(_) => {
                        last_err = Some(anyhow::anyhow!("upstream header timed out"));
                        if i + 1 >= ips.len() || !allow_timeout_fallback {
                            break;
                        }
                    }
                }
            }
            let resp = match resp {
                Some(r) => r,
                None => return Err(last_err.unwrap_or_else(|| anyhow::anyhow!("fetch failed"))),
            };
            if resp.status().is_redirection() {
                let Some(loc) = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string())
                else {
                    return Ok(resp);
                };
                let base = reqwest::Url::parse(&current)?;
                let next = base.join(&loc)?;
                // 低10/C45-L7：降级判定按本跳实际发送头
                // （已剥离/无效头不误禁；Referer 也算
                // 降级敏感头）。本跳未发的凭证不会在
                // 下一跳明文发出。
                let has_sensitive = hop_headers.iter().any(|(k, _)| {
                    is_sensitive_header(k)
                        || !is_cross_origin_safe_header(k)
                        || k.eq_ignore_ascii_case("referer")
                });
                if !redirect_allowed(&base, &next, has_sensitive) {
                    anyhow::bail!("redirect downgrade with credentials refused");
                }
                let mut next = next;
                if !same_origin(&base, &next) {
                    strip_custom = true;
                    // 低10：跨源剥 Location userinfo。
                    let _ = next.set_username("");
                    let _ = next.set_password(None);
                }
                current = next.to_string();
                continue;
            }
            return Ok(resp);
        }
        anyhow::bail!("too many redirects");
    }
}

/// 中29：转发头合法性（名 token 字符、值无 CRLF、长度
/// 有界、非 hop-by-hop）。不合法跳过该头，不整源失败。
fn valid_forward_header(name: &str, value: &str) -> bool {
    if name.is_empty() || name.len() > 128 || value.len() > 4096 {
        return false;
    }
    // 低5：值限可见 ASCII + HTAB（非 ASCII 存量头跳过，
    // 不让 reqwest 整单报错）。
    if value
        .bytes()
        .any(|b| !(b == b'\t' || (0x20..=0x7e).contains(&b)))
    {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "host"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
            // C-L5：代理凭证头永不转发（同源也不发）。
            | "proxy-authorization"
            | "proxy-authenticate"
            // 低2：accept-encoding/range 不转发（拉取侧自管）。
            | "accept-encoding"
            | "range"
    ) {
        return false;
    }
    name.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    })
}

/// N2：按校验过的 IP 建客户端（`ClientBuilder::resolve` 覆盖本次 DNS
/// 解析；字面 IP 主机无需固定，见 `pin_target`）。重定向目标 host
/// 不同故每跳新建，见 `Worker::fetch_checked`。
fn pinned_client(url: &reqwest::Url, ip: std::net::IpAddr) -> reqwest::Client {
    pinned_client_with_timeouts(
        url,
        ip,
        StdDuration::from_secs(5),
        StdDuration::from_secs(30),
    )
}

/// M-H（v0.1.19）：连接超时 + 读空闲超时，去掉 30 秒总超时——
/// 20MB 订阅/EPG/logo 在慢速但持续出流的上游总时长可远超 30 秒，
/// 总超时必失败、6 次后停同步 30 天；读空闲超时只杀真正卡死的
/// 连接，`read_capped` 的字节上限仍兜底总量。
fn pinned_client_with_timeouts(
    url: &reqwest::Url,
    ip: std::net::IpAddr,
    connect_timeout: StdDuration,
    read_timeout: StdDuration,
) -> reqwest::Client {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(connect_timeout)
        .read_timeout(read_timeout)
        .user_agent(format!("Muse-IPTV-Worker/{}", iptv_core::VERSION))
        // M-E：强制直连，禁用环境代理（reqwest 默认读 http_proxy 等；
        // 走 CONNECT 隧道时 DNS 由代理做，`resolve` 的固定值不生效，
        // N2 的 TOCTOU 保护会被静默绕过）。上游只能经代理到达时走
        // 应用自身的订阅代理（`Subscription.proxyId`），不依赖环境代理。
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none());
    for (host, addr) in pin_targets(url, ip) {
        builder = builder.resolve(&host, addr);
    }
    builder.build().expect("http client")
}

impl Worker {
    /// 主循环：m21 改走 tokio-cron-scheduler（`WORKER_CRON_SCHEDULE`
    /// 每 15 秒一档）。启动时先立即跑一轮（原 interval 首 tick 立即触发），
    /// 随后调度器接管；`migrate` 与认领行为在 `main.rs` / `run_once` 里，
    /// 本函数不改。调度器在后台跑，本任务挂起直至进程退出。
    pub async fn run_forever(&self) -> anyhow::Result<()> {
        // C37-H1：启动预热自有地址表（后台刷新），首轮同步/
        // 首个播放不等冷启动 collect。
        iptv_core::ssrf::warm_self_addresses();
        if let Err(e) = self.run_once().await {
            tracing::error!("worker round failed: {e:#}");
        }
        let sched = self.build_scheduler().await?;
        sched.start().await?;
        tracing::info!("worker scheduler started ({WORKER_CRON_SCHEDULE})");
        std::future::pending::<()>().await;
        #[allow(unreachable_code)]
        Ok(())
    }

    /// 按 `WORKER_CRON_SCHEDULE` 装配调度器（不启动）：每档触发一次
    /// `run_once`，失败只记日志，不停调度器。
    pub async fn build_scheduler(&self) -> anyhow::Result<JobScheduler> {
        self.build_scheduler_with(WORKER_CRON_SCHEDULE).await
    }

    /// 同 `build_scheduler`，表达式可换（单测用 1 秒档验证触发）。
    pub async fn build_scheduler_with(&self, schedule: &str) -> anyhow::Result<JobScheduler> {
        let sched = JobScheduler::new().await?;
        let worker = self.clone();
        let job = Job::new_async(schedule, move |_uuid, _lock| {
            let worker = worker.clone();
            Box::pin(async move {
                if let Err(e) = worker.run_once().await {
                    tracing::error!("worker round failed: {e:#}");
                }
            })
        })?;
        sched.add(job).await?;
        Ok(sched)
    }

    /// 一轮活：订阅/EPG 同步认领、过期会话清理、审计保留、过期票据
    /// 清理（原 15s interval 每轮做的事，一项不丢）。上一轮仍在跑时
    /// 本轮跳过（cron 档到期不排队）。
    ///
    /// N6：`round_running` 由 `RoundGuard` 在 `Drop` 时复位，且
    /// `run_once_inner` 包在 `catch_unwind` 里——轮内 panic 不再把
    /// 标志留在 `true` 上导致后续每轮都跳过；panic 转为 `Err` 返回，
    /// 由调用方（`run_forever` / cron 任务）记 error 日志，调度器继续跑。
    pub async fn run_once(&self) -> anyhow::Result<()> {
        use futures_util::FutureExt;
        if self.round_running.swap(true, Ordering::SeqCst) {
            let skipped = self.skipped_rounds.fetch_add(1, Ordering::Relaxed) + 1;
            let streak = self.consecutive_skips.fetch_add(1, Ordering::Relaxed) + 1;
            if streak >= SKIP_ALERT_THRESHOLD {
                // 每轮 streak 只在首次达到阈值时计一次告警；达到阈值后
                // 的每次跳过都记 error 日志，不再静默 debug。
                if streak == SKIP_ALERT_THRESHOLD {
                    self.skip_alerts.fetch_add(1, Ordering::Relaxed);
                }
                tracing::error!(
                    "worker round skipped {streak} times in a row (total skipped {skipped}): previous round still running"
                );
            } else {
                tracing::debug!("worker round skipped: previous round still running");
            }
            // C37-M5：清理步独立调度——长步（单源 30 分钟
            // 预算）占住 round_running 期间，会话过期/审计/
            // 过期记录清理仍按各自节流槽执行，不再饿死。
            // 节流 CAS 防与在跑轮次的同名步重复执行。
            // C42-M2：源/EPG/台标步同样独立——旧版只放行
            // 清理，单源 30 分钟/EPG 40 分钟级长轮次期间新
            // 到期源/EPG/台标全等 join! 最慢步。现跳过轮次
            // 把三步 spawn 成独立任务（单飞标志防与在跑轮次
            // 同名步重叠，DB 认领防同源双跑），本轮立即返回。
            self.spawn_independent_steps();
            self.run_cleanup_steps().await;
            return Ok(());
        }
        let _guard = RoundGuard {
            flag: self.round_running.clone(),
        };
        let r = std::panic::AssertUnwindSafe(self.run_once_inner())
            .catch_unwind()
            .await;
        // 显式释放守卫：先复位标志，再计轮数 / 清零连续跳过。
        drop(_guard);
        self.consecutive_skips.store(0, Ordering::Relaxed);
        match r {
            Ok(Ok(())) => {
                self.rounds.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Ok(Err(e)) => Err(e),
            Err(payload) => {
                let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                    (*s).to_string()
                } else if let Some(s) = payload.downcast_ref::<String>() {
                    s.clone()
                } else {
                    "unknown panic".to_string()
                };
                tracing::error!("worker round panicked: {msg}");
                anyhow::bail!("worker round panicked: {msg}");
            }
        }
    }

    /// v0.1.17：跑一轮里的某一步。测试注入位（`STEP_*`）置位时直接
    /// 返回注入错误（不执行该步）；其余情况执行传入的 future。
    async fn run_step<F>(&self, name: &str, bit: u64, fut: F) -> anyhow::Result<()>
    where
        F: std::future::Future<Output = anyhow::Result<()>>,
    {
        // C44-L4：单步 panic 在步内捕获转 Err 并计数——旧版
        // 正常轮次 join! 内一步 panic 掀翻整轮（其余步被
        // drop），独立 spawn 步 panic 只剩 runtime 输出。
        use futures_util::FutureExt;
        let result = std::panic::AssertUnwindSafe(async {
            self.maybe_fail_step(bit, name).await?;
            fut.await
        })
        .catch_unwind()
        .await;
        let result = match result {
            Ok(r) => r,
            Err(payload) => {
                let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                    (*s).to_string()
                } else if let Some(s) = payload.downcast_ref::<String>() {
                    s.clone()
                } else {
                    "unknown panic".to_string()
                };
                tracing::error!("worker step {name} panicked: {msg}");
                Err(anyhow::anyhow!("worker step {name} panicked: {msg}"))
            }
        };
        if result.is_err() {
            self.step_failures.fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    /// v0.1.17（仅测试）：`fail_steps` 对应位置位即模拟该步失败。
    #[cfg(test)]
    async fn maybe_fail_step(&self, bit: u64, name: &str) -> anyhow::Result<()> {
        if self.fail_steps.load(Ordering::Relaxed) & bit != 0 {
            anyhow::bail!("injected failure of step {name} (test)");
        }
        Ok(())
    }

    /// 生产构建的空实现（与测试版同签名，`run_step` 两边共用）。
    #[cfg(not(test))]
    async fn maybe_fail_step(&self, _bit: u64, _name: &str) -> anyhow::Result<()> {
        Ok(())
    }

    async fn run_once_inner(&self) -> anyhow::Result<()> {
        // N6 故障注入（仅测试，见 `inject_panic_once`）。
        #[cfg(test)]
        if self.panic_next_round.swap(false, Ordering::SeqCst) {
            panic!("injected worker round panic (N6 fault-injection test)");
        }
        // v0.1.17：五步各自独立捕获错误记 error 日志继续，不再用 `?`
        // 串联——一步失败（DB 瞬断、单源异常）不再连累整轮；只有五步
        // 全失败才返回 Err（调度器才认为本轮失败）。
        // C35-M5：各步并发跑——旧版整轮串行，单源 30 分钟
        // 拉取预算拖住 EPG/会话过期/清理。清理类靠节流槽
        // CAS 防重入，同步类靠 DB 认领，并发安全。
        // C37-M2：待转存台标队列独立成步，不再只挂在源同步
        // 的候选集上。
        let (r_sources, r_epg, r_expire, r_audit, r_expired, r_logos) = tokio::join!(
            self.run_guarded_step(
                "sync_due_sources",
                STEP_SYNC_SOURCES,
                &self.step_sources_running,
                self.sync_due_sources(),
            ),
            self.run_guarded_step(
                "sync_due_epg",
                STEP_SYNC_EPG,
                &self.step_epg_running,
                self.sync_due_epg(),
            ),
            self.run_step(
                "expire_stale_sessions",
                STEP_EXPIRE_SESSIONS,
                self.expire_stale_sessions(),
            ),
            self.run_step("cleanup_audit", STEP_CLEANUP_AUDIT, self.cleanup_audit()),
            self.run_step(
                "cleanup_expired_records",
                STEP_CLEANUP_EXPIRED,
                self.cleanup_expired_records(),
            ),
            self.run_step(
                "mirror_pending_logos",
                STEP_MIRROR_LOGOS,
                self.process_pending_logos(None),
            ),
        );
        let mut failures: Vec<String> = Vec::new();
        for (name, r) in [
            ("sync_due_sources", r_sources),
            ("sync_due_epg", r_epg),
            ("expire_stale_sessions", r_expire),
            ("cleanup_audit", r_audit),
            ("cleanup_expired_records", r_expired),
            ("mirror_pending_logos", r_logos),
        ] {
            if let Err(e) = r {
                failures.push(format!("{name}: {e:#}"));
            }
        }
        for f in &failures {
            tracing::error!("worker step failed: {f}");
        }
        if failures.len() == 6 {
            anyhow::bail!("all worker steps failed: {}", failures.join("; "));
        }
        Ok(())
    }

    /// C42-M2：跳过轮次独立 spawn 源/EPG/台标三步。
    /// 单飞标志已占（正常轮次或上一独立任务在跑）则不
    /// 重复 spawn；任务失败只记日志。
    fn spawn_independent_steps(&self) {
        if let Some(guard) = StepGuard::try_acquire(&self.step_sources_running) {
            let worker = self.clone();
            tokio::spawn(async move {
                let _guard = guard;
                if let Err(e) = worker
                    .run_step(
                        "sync_due_sources",
                        STEP_SYNC_SOURCES,
                        worker.sync_due_sources(),
                    )
                    .await
                {
                    tracing::error!("independent sync_due_sources step failed: {e:#}");
                }
            });
        }
        if let Some(guard) = StepGuard::try_acquire(&self.step_epg_running) {
            let worker = self.clone();
            tokio::spawn(async move {
                let _guard = guard;
                if let Err(e) = worker
                    .run_step("sync_due_epg", STEP_SYNC_EPG, worker.sync_due_epg())
                    .await
                {
                    tracing::error!("independent sync_due_epg step failed: {e:#}");
                }
            });
        }
        // 台标步单飞在 process_pending_logos 内（logo_processing），
        // 这里直接 spawn，忙时它自行快速返回。
        let worker = self.clone();
        tokio::spawn(async move {
            if let Err(e) = worker
                .run_step(
                    "mirror_pending_logos",
                    STEP_MIRROR_LOGOS,
                    worker.process_pending_logos(None),
                )
                .await
            {
                tracing::error!("independent mirror_pending_logos step failed: {e:#}");
            }
        });
    }

    /// C42-M2：正常轮次内带单飞标志跑一步——独立任务已在
    /// 跑同名步时本轮跳过（不算失败），轮次不再等它。
    async fn run_guarded_step<F>(
        &self,
        name: &str,
        bit: u64,
        flag: &Arc<AtomicBool>,
        fut: F,
    ) -> anyhow::Result<()>
    where
        F: std::future::Future<Output = anyhow::Result<()>>,
    {
        let Some(_guard) = StepGuard::try_acquire(flag) else {
            tracing::debug!("worker step {name} already running independently, skipping");
            return Ok(());
        };
        self.run_step(name, bit, fut).await
    }

    /// C37-M5：清理三步（会话过期/审计/过期记录）独立入口
    /// ——正常轮次内并发跑，轮次被长步占住跳过时也单独跑，
    /// 各步节流槽 CAS 保证不重复。失败只记日志。
    async fn run_cleanup_steps(&self) {
        let (r_expire, r_audit, r_expired) = tokio::join!(
            self.run_step(
                "expire_stale_sessions",
                STEP_EXPIRE_SESSIONS,
                self.expire_stale_sessions(),
            ),
            self.run_step("cleanup_audit", STEP_CLEANUP_AUDIT, self.cleanup_audit()),
            self.run_step(
                "cleanup_expired_records",
                STEP_CLEANUP_EXPIRED,
                self.cleanup_expired_records(),
            ),
        );
        for (name, r) in [
            ("expire_stale_sessions", r_expire),
            ("cleanup_audit", r_audit),
            ("cleanup_expired_records", r_expired),
        ] {
            if let Err(e) = r {
                tracing::error!("worker cleanup step {name} failed: {e:#}");
            }
        }
    }

    /// 同步所有到期的订阅源（§7.3）。认领是原子的（`claim_source_sync`）：
    /// 另一实例正在同步的源认领失败即跳过，不再先查后置。
    pub async fn sync_due_sources(&self) -> anyhow::Result<()> {
        let sources = self.store.list_sources().await?;
        let now = Utc::now();
        let mut due_sources = Vec::new();
        for source in sources {
            if !source.enabled {
                continue;
            }
            // 低4：next_sync_at 远超 now+2 个周期（时钟回拨/
            // 脏数据）视为到期，不再长期停同步。
            let due = source
                .next_sync_at
                .map(|t| {
                    t <= now
                        || t > now
                            + Duration::seconds(
                                source.sync_interval_sec.clamp(300, 2_592_000) * 2 + 3600,
                            )
                })
                .unwrap_or(true);
            if !due {
                continue;
            }
            due_sources.push(source);
        }
        // C35-M5：到期源并发同步（上限 4）——单源慢拉取
        // 不再串行拖住其余源；认领 token 防同源双跑，解析
        // 许可（2）仍钳 CPU/内存峰值。
        let sem = Arc::new(tokio::sync::Semaphore::new(4));
        let mut set = tokio::task::JoinSet::new();
        for source in due_sources {
            let worker = self.clone();
            let sem = sem.clone();
            set.spawn(async move {
                let _permit = sem.acquire_owned().await.ok();
                if let Err(e) = worker.sync_source(&source).await {
                    tracing::error!(
                        "sync source {} failed: {}",
                        source.id,
                        redact_urls_in_text(&format!("{e:#}"))
                    );
                }
            });
        }
        while let Some(joined) = set.join_next().await {
            if let Err(e) = joined {
                // C45-L11：子任务 panic 计入 step_failures。
                self.step_failures.fetch_add(1, Ordering::Relaxed);
                tracing::error!("sync source task failed: {e}");
            }
        }
        Ok(())
    }

    /// 单源同步（§7.3 九步）。
    pub async fn sync_source(&self, source: &iptv_dto::PlaylistSource) -> anyhow::Result<()> {
        let Some(url) = source.url.clone() else {
            return Ok(()); // 本地上传源无 URL，不参与远程同步
        };
        // N10：同步周期须能换算成 Duration——库里若是旧的超大值（限幅前写入），
        // 返回错误而不是 panic（与 API 的 run_upload_task 同款防护）。
        let interval = Duration::try_seconds(source.sync_interval_sec).ok_or_else(|| {
            anyhow::anyhow!(
                "sync_interval_sec out of range: {}",
                source.sync_interval_sec
            )
        })?;
        // v0.1.17：带 token 原子认领（`claim_source_sync_token`）——
        // 认领失败说明另一实例正在同步；成功后同步期间的心跳与完成
        // 回写都经 `SourceSyncClaim` 带 token 条件执行。
        // M1（v0.1.18）：`sync_log` 在认领成功后才建——认领失败不再
        // 留下一行永久 `running` 的孤儿日志（此前先建 log 后认领，
        // 每轮认领失败都残留一行）。
        let (claimed, token) = self
            .store
            .claim_source_sync_token(source.id, Utc::now() + interval)
            .await?;
        if !claimed {
            return Ok(());
        }
        let Some(token) = token else {
            tracing::warn!("source {} claimed without token", source.id);
            return Ok(());
        };
        // M-D（v0.1.19）：先构造 claim（起后台心跳）再建 log——
        // 建 log 失败时走 claim.finish 释放认领，不再卡 syncing
        // 满 15 分钟（此前 `?` 直接返回、claim 对象尚未构造）。
        let mut claim = SourceSyncClaim::new(self.store.clone(), source.id, token, interval);
        let log_id = match self.store.create_sync_log(source.id).await {
            Ok(id) => id,
            Err(e) => {
                claim
                    .finish(
                        "failed",
                        Some(&format!("create sync log failed: {e}")),
                        Utc::now() + interval,
                    )
                    .await;
                return Err(e);
            }
        };
        let result = self.sync_source_inner(source, &url, &mut claim).await;
        match result {
            Ok((added, updated, removed)) => {
                self.record_success(source.id);
                // M-D：finish log 失败也先 claim.finish 释放认领，
                // 再报 log 错误（此前 `?` 跳过 finish、心跳被 Drop
                // abort、状态不回写卡 15 分钟）。
                let log_result = self
                    .store
                    .finish_sync_log(log_id, "ok", added, updated, removed, None)
                    .await;
                claim.finish("ok", None, Utc::now() + interval).await;
                log_result?;
            }
            Err(e) if is_parse_busy(&e) => {
                // C37-M4：内部解析排队 busy 不计源失败——不
                // record_failure、同步日志记 skipped（连续
                // 失败计数跳过非 failed/ok 行）、源状态保留
                // 上次结论，5 分钟后重试。旧版计失败，连续
                // 6 次纯排队停同步 30 天。
                tracing::warn!(
                    "source {} sync deferred (parse busy), retry in 5m",
                    source.id
                );
                if let Err(log_err) = self
                    .store
                    .finish_sync_log(log_id, "skipped", 0, 0, 0, Some("parse busy, deferred"))
                    .await
                {
                    tracing::warn!(
                        "finish sync log for source {} failed: {log_err:#}",
                        source.id
                    );
                }
                let prior = match source.last_status.as_deref() {
                    Some("ok") => "ok",
                    Some("failed") => "failed",
                    _ => "pending",
                };
                claim
                    .finish(
                        prior,
                        Some("parse busy, deferred"),
                        Utc::now() + Duration::minutes(5),
                    )
                    .await;
                return Ok(());
            }
            Err(e) if is_claim_token_lost(&e) => {
                // C42-L10：认领被他人接管不是源失败——不
                // record_failure/不退避（旧版 mirror_logos
                // 心跳 token 丢失走 record_failure 退避，
                // 连续接管可把源停同步）。日志记 skipped，
                // claim.finish 因 token_lost 自行跳过写回。
                tracing::warn!(
                    "source {} sync aborted (claim token lost), not counted as failure",
                    source.id
                );
                if let Err(log_err) = self
                    .store
                    .finish_sync_log(log_id, "skipped", 0, 0, 0, Some("claim token lost"))
                    .await
                {
                    tracing::warn!(
                        "finish sync log for source {} failed: {log_err:#}",
                        source.id
                    );
                }
                let prior = match source.last_status.as_deref() {
                    Some("ok") => "ok",
                    Some("failed") => "failed",
                    _ => "pending",
                };
                claim
                    .finish(
                        prior,
                        Some("claim token lost"),
                        Utc::now() + Duration::minutes(5),
                    )
                    .await;
                return Ok(());
            }
            Err(e) => {
                // 低30：错误串进 last_error/sync_log/审计前剥掉
                // 上游 URL 的 userinfo/query（reqwest 错误常带
                // 完整 URL，token 藏 query 里）。
                // C45-L12：重定向后 URL（含 query token）
                // 一并脱敏，不只 replace 源 URL 原文。
                let msg = redact_urls_in_text(&e.to_string());
                let failures = self.record_failure(source.id).await;
                // M-D：同上，finish log 失败只记 warn、仍走下面的
                // claim.finish 释放认领，原同步错误优先返回。
                if let Err(log_err) = self
                    .store
                    .finish_sync_log(log_id, "failed", 0, 0, 0, Some(&msg))
                    .await
                {
                    tracing::warn!(
                        "finish sync log for source {} failed: {log_err:#}",
                        source.id
                    );
                }
                if failures >= 6 {
                    // M9：连续失败满 6 次即停同步（§7.3 上限 6 次），源标记失败、
                    // 下次同步推迟 30 天（人工“立即同步”可恢复）；写审计留痕。
                    let capped_msg =
                        format!("连续失败 {failures} 次，已停止自动同步（上限 6 次）: {msg}");
                    claim
                        .finish("failed", Some(&capped_msg), Utc::now() + Duration::days(30))
                        .await;
                    if let Err(audit_err) = self
                        .store
                        .write_audit(&NewAuditLog {
                            actor: "system:worker".to_string(),
                            actor_role: None,
                            action: "source.sync_stopped".to_string(),
                            object_type: "source".to_string(),
                            object_id: source.id.to_string(),
                            before_json: None,
                            after_json: Some(serde_json::json!({
                                "failures": failures,
                                "error": msg,
                            })),
                            ip_address: None,
                        })
                        .await
                    {
                        // C-L8：审计写失败留日志，不再 let _ 吞。
                        tracing::warn!("write sync_stopped audit failed: {audit_err:#}");
                    }
                    return Err(e);
                }
                // M1：连续失败达到 `alert_threshold_failed_syncs`（默认 3 次）
                // 即写一条告警审计（未到停同步的 6 次上限前先告警）。
                if failures as i64
                    == self
                        .store
                        .get_setting_i64("alert_threshold_failed_syncs")
                        .await
                {
                    if let Err(audit_err) = self
                        .store
                        .write_audit(&NewAuditLog {
                            actor: "system:worker".to_string(),
                            actor_role: None,
                            action: "source.sync_alert".to_string(),
                            object_type: "source".to_string(),
                            object_id: source.id.to_string(),
                            before_json: None,
                            after_json: Some(serde_json::json!({
                                "failures": failures,
                                "error": msg,
                            })),
                            ip_address: None,
                        })
                        .await
                    {
                        tracing::warn!("write sync_alert audit failed: {audit_err:#}");
                    }
                }
                // 失败退避：1m → 5m → 30m → 2h（按连续失败次数取档）。
                let backoff = self.backoff_for(source.id).await;
                claim
                    .finish(
                        "failed",
                        Some(&msg),
                        Utc::now() + Duration::seconds(backoff),
                    )
                    .await;
                return Err(e);
            }
        }
        Ok(())
    }

    async fn sync_source_inner(
        &self,
        source: &iptv_dto::PlaylistSource,
        url: &str,
        claim: &mut SourceSyncClaim,
    ) -> anyhow::Result<(i64, i64, i64)> {
        // SSRF 校验（§13）+ 逐跳重校验在 `fetch_checked` 内做（M17①）：
        // 仅 http/https，解析后目标 IP 不在私网段，重定向目标同款重验。
        // M4 边读边累计上限（20 MB）+ H-7 单源总预算：慢滴流
        // 超时返回 Err，走既有失败退避，不再无限挂住整轮。
        let fetched = fetch_capped(
            reqwest::Method::GET,
            url,
            source.http_headers.as_object(),
            FETCH_MAX_BYTES,
        )
        .await?;
        if !fetched.status.is_success() {
            anyhow::bail!("subscription fetch failed: {}", fetched.status);
        }
        let bytes = fetched.bytes;
        // v0.1.17：拉取完成即条件心跳——token 已失效（被他人接管）
        // 时在此中止，不再继续解析/入库。
        claim.maybe_heartbeat().await?;
        // C-M4：blocking 并发信号量+解析 deadline；C-L4：
        // 订阅 gzip 魔数解压（旧版整包乱码解析 0 台）。
        let permit = acquire_parse_permit().await?;
        let deadline = std::time::Instant::now() + StdDuration::from_secs(120);
        let outcome = tokio::time::timeout(
            StdDuration::from_secs(130),
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let bytes = maybe_gunzip_capped(&bytes, EPG_GUNZIP_MAX_BYTES, Some(deadline))?;
                let text = String::from_utf8_lossy(&bytes);
                parse_m3u_with_deadline(&text, Some(deadline))
                    .ok_or_else(|| anyhow::anyhow!("m3u parse deadline exceeded"))
            }),
        )
        .await
        .map_err(|_| anyhow::anyhow!("m3u parse timed out"))?
        .map_err(|e| anyhow::anyhow!("m3u parse task failed: {e}"))??;
        // 低32：解析 errors 不再静默丢弃——记计数+首条样本；
        // x-tvg-url 记录可见（自动建 EPG 源属产品决策，不在此
        // 擅自落库）。
        if !outcome.errors.is_empty() {
            tracing::warn!(
                "source {} m3u parse: {} error(s), first: line {} {}",
                source.id,
                outcome.errors.len(),
                outcome.errors[0].line,
                outcome.errors[0].message
            );
        }
        if let Some(epg_url) = &outcome.x_tvg_url {
            tracing::info!(
                "source {} m3u x-tvg-url: {}",
                source.id,
                redact_url_for_log(epg_url)
            );
        }
        let existing = self.store.count_channels_for_source(source.id).await?;
        if let Some(reason) = source_sync_rejection(existing, outcome.channels.len() as i64) {
            anyhow::bail!("{reason}");
        }
        // C-M5：解析截断跳过 missing 判定，尾部频道不被
        // 误判消失停用/删除；截断记 warn 可见。
        if outcome.dropped_channels > 0 {
            tracing::warn!(
                "source {} m3u truncated: {} channels dropped, missing check skipped",
                source.id,
                outcome.dropped_channels
            );
        }
        let sync = self
            .store
            .upsert_channels_with_options(source.id, outcome.channels, outcome.dropped_channels > 0)
            .await?;
        // v0.1.17：每批 upsert 完成时条件心跳续租（upsert 是单次
        // store 调用，批内无法续租；心跳只在距上次满 5 分钟时真调库）。
        claim.maybe_heartbeat().await?;
        // m9：新增/变更频道的台标转存对象存储（§7.2）。未配置存储时
        // `mirror_logos` 直接返回，直链行为不变；单张转存失败只记日志、
        // 保留直链，不影响同步结果。转存是长过程，每张后条件心跳。
        self.mirror_logos(&sync, claim).await?;
        // 抽样健康探测（§7.3 第 7 步）：前 5 个新增/变更频道 HEAD + manifest 前 1 KB。
        // m20：以 `ChannelRepository` trait 为依赖（泛型约束），不依赖具体 `Store`。
        probe_sample(&*self.store, &sync.added_channels).await;
        claim.maybe_heartbeat().await?;
        Ok((sync.added, sync.updated, sync.removed))
    }

    /// m9 台标转存：本轮新增/变更频道的台标先入待转存队列
    /// （C37-M2），再消费队列一批。未配置存储直接返回。
    /// 心跳 token 失效向上传播中止本轮同步。
    async fn mirror_logos(
        &self,
        sync: &iptv_store::SyncOutcome,
        claim: &mut SourceSyncClaim,
    ) -> anyhow::Result<()> {
        if iptv_core::S3Config::from_env().is_none() {
            return Ok(());
        }
        // C35-L6 同 logo_url 分组；C37-L6 分组内存有界：
        // 组数/id 总数/单组 id/URL 长度全封顶，超限 warn 丢弃
        // （下轮扫库可再入队），id 去重（同频道可同时出现在
        // added/metadata/url 三类样本里，旧版重复写回）。
        let mut groups: Vec<(String, Vec<i64>)> = Vec::new();
        let mut group_idx: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        let mut total_ids = 0usize;
        let mut dropped = 0usize;
        for ch in sync
            .added_channels
            .iter()
            .chain(sync.metadata_changed.iter())
            .chain(sync.url_changed.iter())
        {
            let Some(url) = ch
                .logo_url
                .as_deref()
                .map(str::trim)
                .filter(|u| !u.is_empty() && u.len() <= 2048)
            else {
                continue;
            };
            if total_ids >= LOGO_QUEUE_MAX_IDS {
                dropped += 1;
                continue;
            }
            match group_idx.get(url) {
                Some(&i) => {
                    if groups[i].1.len() >= LOGO_GROUP_MAX_IDS {
                        dropped += 1;
                    } else if !groups[i].1.contains(&ch.id) {
                        groups[i].1.push(ch.id);
                        total_ids += 1;
                    }
                }
                None => {
                    if groups.len() >= LOGO_QUEUE_MAX_GROUPS {
                        dropped += 1;
                        continue;
                    }
                    group_idx.insert(url.to_string(), groups.len());
                    groups.push((url.to_string(), vec![ch.id]));
                    total_ids += 1;
                }
            }
        }
        if dropped > 0 {
            tracing::warn!("logo mirror grouping capped: dropped {dropped} channel(s)");
        }
        self.enqueue_logos(groups);
        self.process_pending_logos(Some(claim)).await
    }

    /// C37-M2/L6：入队合并——同 URL 已在队列则合并 id
    /// （去重、封顶），队列组数/id 总数封顶超限丢弃 warn。
    /// C42-M1：URL 是否在放弃负缓存内（未到期）。生产
    /// 路径走快照（C44-L10），此单查仅测试用。
    #[cfg(test)]
    fn logo_is_abandoned(&self, url: &str) -> bool {
        let now = std::time::Instant::now();
        let mut map = self
            .logo_abandoned
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match map.get(url) {
            Some(exp) if *exp > now => true,
            Some(_) => {
                map.remove(url);
                false
            }
            None => false,
        }
    }

    /// C44-L10：负缓存未到期 URL 快照（顺手清过期）——
    /// 扫库/入队一次取快照查表，旧版扫库对每频道逐个取
    /// 负缓存锁（49.5 万次/扫）。
    /// C45-L2：快照键为 Arc<str> 克隆（指针计数），
    /// 容量 20000 时不再整表克隆长 URL 字符串。
    fn logo_abandoned_snapshot(&self) -> std::collections::HashSet<Arc<str>> {
        let now = std::time::Instant::now();
        let mut map = self
            .logo_abandoned
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.retain(|_, exp| *exp > now);
        map.keys().cloned().collect()
    }

    /// C42-M1：登记放弃组负缓存（有界：满则先清过期，
    /// 仍满淘汰最早到期者）。
    /// C44-M1：登记时清掉队列里同 URL 的已排队组（并发
    /// 入队的 attempts=0 组）——旧版它们绕过负缓存照常
    /// 再下载 3 轮并顺延 TTL。writeback_retry 组豁免
    /// （C44-L2 未尝试写回不连带放弃）。锁序：先放负缓存
    /// 锁再取队列锁，与入队/回队（先查负缓存后取队列）
    /// 一致，不死锁；登记后新入队被负缓存挡、登记前已
    /// 入队被本次清队移除，两路都关。
    fn logo_mark_abandoned(&self, url: &str) {
        let now = std::time::Instant::now();
        {
            let mut map = self
                .logo_abandoned
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if map.len() >= LOGO_ABANDONED_MAX && !map.contains_key(url) {
                map.retain(|_, exp| *exp > now);
                if map.len() >= LOGO_ABANDONED_MAX {
                    if let Some(oldest) = map
                        .iter()
                        .min_by_key(|(_, exp)| **exp)
                        .map(|(k, _)| k.clone())
                    {
                        map.remove(&oldest);
                    }
                }
            }
            map.insert(
                Arc::from(url),
                now + StdDuration::from_secs(LOGO_ABANDONED_TTL_SECS),
            );
        }
        let mut queue = self.pending_logos.lock().unwrap_or_else(|e| e.into_inner());
        queue.retain(|g| g.url != url || g.writeback_retry || g.mirrored_url.is_some());
    }

    /// C45-M2：同 URL 已成功转存时清负缓存登记——成功
    /// 后其余频道 id 不再被 6 小时负缓存挡在直链。
    fn logo_clear_abandoned(&self, url: &str) {
        self.logo_abandoned
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(url);
    }

    /// C45-L2：队列锁内复查负缓存（快照与取队列锁之间
    /// 登记放弃时清队扑空的竞态窗）——锁序 queue →
    /// abandoned；mark_abandoned 两锁先后取不嵌套，
    /// 无死锁。返回仍被负缓存挡住的 URL 集。
    fn logo_abandoned_recheck<'a>(
        &self,
        urls: impl IntoIterator<Item = &'a str>,
    ) -> std::collections::HashSet<String> {
        let now = std::time::Instant::now();
        let map = self
            .logo_abandoned
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        urls.into_iter()
            .filter(|url| map.get(*url).is_some_and(|exp| *exp > now))
            .map(|url| url.to_string())
            .collect()
    }

    fn enqueue_logos(&self, groups: Vec<(String, Vec<i64>)>) {
        if groups.is_empty() {
            return;
        }
        // C42-M1：负缓存内 URL 不再入队（attempts 不清零重来）。
        // C44-L10：一次快照查表，不逐组取锁。
        let abandoned = self.logo_abandoned_snapshot();
        let groups: Vec<(String, Vec<i64>)> = groups
            .into_iter()
            .filter(|(url, _)| !abandoned.contains(url.as_str()))
            .collect();
        if groups.is_empty() {
            return;
        }
        let mut queue = self.pending_logos.lock().unwrap_or_else(|e| e.into_inner());
        // C45-L2：队列锁内复查负缓存，快照后登记的放弃
        // URL 不再照常入队占位。
        let blocked = self.logo_abandoned_recheck(groups.iter().map(|(url, _)| url.as_str()));
        let groups: Vec<(String, Vec<i64>)> = groups
            .into_iter()
            .filter(|(url, _)| !blocked.contains(url))
            .collect();
        if groups.is_empty() {
            return;
        }
        let mut total_ids: usize = queue.iter().map(|g| g.ids.len()).sum();
        // C42-L5：先建 URL→下标索引再合并——旧版每组线性
        // find + ids contains，5000 组约 25M 次字符串比较
        // 全程持队列锁。
        // C45-L1：合并只认 attempts=0 且非 writeback_retry
        // 且未转存组——旧版新 id 并入 attempts=2 组一次
        // 失败即随组封顶放弃（实际只试 1 次），或搭
        // writeback 豁免组绕负缓存过滤；不合资格时新建
        // attempts=0 组独立计次。
        let mut index: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        for (i, g) in queue.iter().enumerate() {
            if g.attempts == 0 && !g.writeback_retry && g.mirrored_url.is_none() {
                index.entry(g.url.clone()).or_insert(i);
            }
        }
        let mut dropped = 0usize;
        for (url, ids) in groups {
            if let Some(&i) = index.get(&url) {
                let existing = &mut queue[i];
                let mut seen: std::collections::HashSet<i64> =
                    existing.ids.iter().copied().collect();
                for id in ids {
                    if existing.ids.len() >= LOGO_GROUP_MAX_IDS || total_ids >= LOGO_QUEUE_MAX_IDS {
                        dropped += 1;
                    } else if seen.insert(id) {
                        existing.ids.push(id);
                        total_ids += 1;
                    }
                }
                continue;
            }
            if queue.len() >= LOGO_QUEUE_MAX_GROUPS || total_ids >= LOGO_QUEUE_MAX_IDS {
                dropped += ids.len();
                continue;
            }
            let mut ids = ids;
            // 入队 ids 自身去重（调用方分组已去重，防御存量路径）。
            let mut seen = std::collections::HashSet::new();
            ids.retain(|id| seen.insert(*id));
            let before = ids.len();
            ids.truncate(LOGO_GROUP_MAX_IDS.min(LOGO_QUEUE_MAX_IDS - total_ids));
            dropped += before - ids.len();
            total_ids += ids.len();
            index.insert(url.clone(), queue.len());
            queue.push_back(PendingLogo {
                url,
                ids,
                attempts: 0,
                writeback_retry: false,
                mirrored_url: None,
            });
        }
        if dropped > 0 {
            tracing::warn!("logo pending queue capped: dropped {dropped} channel(s)");
        }
    }

    /// C37-M2：查库扫直链台标入队——进程重启后队列为空时
    /// 重建（旧版被轮转跳过者下轮不在候选集永久直链）。
    /// 已转存者以公开前缀识别跳过；收集封顶截断时不置
    /// scan_done，队列排空后下轮再扫补齐。扫库失败节流
    /// 10 分钟重试，不每轮锤 DB。
    /// C44-L1：完整扫过后满 `LOGO_RESCAN_INTERVAL_SECS`
    /// 周期重扫（旧版 scan_done 后永不再扫，负缓存 TTL
    /// 到期/requeue 丢弃/管理员新建直链台标无恢复路径）。
    async fn scan_direct_logos(&self, cfg: &iptv_core::S3Config) {
        if !logo_rescan_due(
            self.logo_scan_done.load(Ordering::SeqCst),
            self.logo_last_full_scan.load(Ordering::SeqCst),
            Utc::now().timestamp(),
        ) {
            return;
        }
        if !claim_throttle_slot(&self.logo_last_scan, 600) {
            return;
        }
        let channels = match self.store.list_all_public_channels().await {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!("logo direct scan failed: {e:#}");
                return;
            }
        };
        let mirrored_prefix = cfg.public_url("logos/");
        // C44-L10：负缓存一次快照，扫库逐频道查表不取锁。
        let abandoned = self.logo_abandoned_snapshot();
        let mut groups: Vec<(String, Vec<i64>)> = Vec::new();
        let mut group_idx: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        let mut total_ids = 0usize;
        let mut truncated = false;
        for ch in &channels {
            let Some(url) = ch
                .logo_url
                .as_deref()
                .map(str::trim)
                .filter(|u| !u.is_empty() && u.len() <= 2048)
            else {
                continue;
            };
            if url.starts_with(&mirrored_prefix)
                || !(url.starts_with("http://") || url.starts_with("https://"))
            {
                continue;
            }
            // C42-M1：放弃组负缓存内跳过且不算截断——全是
            // 毒台标时 scan 可正常完成，不再无限全表重扫。
            if abandoned.contains(url) {
                continue;
            }
            if total_ids >= LOGO_QUEUE_MAX_IDS {
                truncated = true;
                break;
            }
            match group_idx.get(url) {
                Some(&i) => {
                    if groups[i].1.len() >= LOGO_GROUP_MAX_IDS {
                        truncated = true;
                    } else if !groups[i].1.contains(&ch.id) {
                        groups[i].1.push(ch.id);
                        total_ids += 1;
                    }
                }
                None => {
                    if groups.len() >= LOGO_QUEUE_MAX_GROUPS {
                        truncated = true;
                        break;
                    }
                    group_idx.insert(url.to_string(), groups.len());
                    groups.push((url.to_string(), vec![ch.id]));
                    total_ids += 1;
                }
            }
        }
        tracing::info!(
            "logo direct scan: {} group(s), {total_ids} channel(s), truncated={truncated}",
            groups.len()
        );
        self.enqueue_logos(groups);
        if !truncated {
            self.logo_scan_done.store(true, Ordering::SeqCst);
            // C44-L1：记完整扫库时刻，周期重扫以此起算。
            self.logo_last_full_scan
                .store(Utc::now().timestamp(), Ordering::SeqCst);
        } else {
            self.logo_scan_done.store(false, Ordering::SeqCst);
        }
        // C42-M1：截断不再清节流槽——旧版队列排空下轮立即
        // 全量重扫（全表物化），毒台标 attempts 清零永久
        // 循环。现截断重扫守 10 分钟节流，负缓存挡毒组。
    }

    /// C37-M2/M3：消费待转存队列一批（至多
    /// `LOGO_MIRROR_PER_SYNC` 组，FIFO 不再轮转游标误跳）。
    /// 全程 deadline：120 秒内启动新尝试、180 秒内完成
    /// 下载/上传、210 秒内完成写回——写回段纳入 deadline
    /// （旧版大组逐 id 写回在 deadline 外可拖数小时占源槽）。
    /// 未启动/超时未完者回队首下轮继续；实际尝试失败计
    /// attempts，封顶放弃保留直链。写回走 store 真条件
    /// 更新（WHERE logo_url=源直链），管理员新台标不被
    /// 盖回、无复核竞态窗。
    async fn process_pending_logos(
        &self,
        mut claim: Option<&mut SourceSyncClaim>,
    ) -> anyhow::Result<()> {
        let Some(cfg) = iptv_core::S3Config::from_env() else {
            return Ok(());
        };
        // C42-L1：批次单飞——mirror_logos（4 源并发）与独立
        // 台标步同时进来时只跑一批，其余直接返回（队列留给
        // 在跑批次/下一轮独立步），同 URL 不重复下载上传。
        let Some(_processing) = StepGuard::try_acquire(&self.logo_processing) else {
            tracing::debug!("logo batch already processing, skipping concurrent batch");
            return Ok(());
        };
        {
            let empty = self
                .pending_logos
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty();
            if empty {
                self.scan_direct_logos(&cfg).await;
            }
        }
        // C44-L4/C45-L3：批次冷却——距上批结束不足冷却
        // （按上批组数自适应）不起新批（队列留待下档；
        // 源同步 mirror_logos 同受冷却，入队不受影响）。
        let last_end = self.logo_last_batch_end.load(Ordering::SeqCst);
        let now = Utc::now().timestamp();
        let cooldown = logo_batch_cooldown_secs(self.logo_last_batch_groups.load(Ordering::SeqCst));
        if last_end != 0 && last_end <= now && now - last_end < cooldown {
            tracing::debug!("logo batch cooldown, skipping");
            return Ok(());
        }
        let batch: Vec<PendingLogo> = {
            let drained: Vec<PendingLogo> = {
                let mut queue = self.pending_logos.lock().unwrap_or_else(|e| e.into_inner());
                let take = queue.len().min(iptv_core::logo_store::LOGO_MIRROR_PER_SYNC);
                queue.drain(..take).collect()
            };
            // C44-M1：drain 时过滤负缓存——先前入队的同 URL
            // 组在放弃登记后不再照常下载（writeback_retry
            // 未尝试写回组豁免，C44-L2）。
            let abandoned = self.logo_abandoned_snapshot();
            let drained: Vec<PendingLogo> = drained
                .into_iter()
                .filter(|g| {
                    g.writeback_retry
                        || g.mirrored_url.is_some()
                        || !abandoned.contains(g.url.as_str())
                })
                .collect();
            // C42-L1/C44-M1/L2：批内同 URL 同 attempts 同
            // 豁免位才合并（一次下载写回全部 id）；attempts
            // 不同者不合并——旧版 min 合并把已失败组被并发
            // 入队的 attempts=0 组清零，毒台标永不封顶；
            // 分开后各组独立计次，任一组封顶登记负缓存时
            // 清队+drain 过滤关掉其余组。写回未尝试组与
            // 已计次组分开，未尝试 id 不连带放弃。
            // C44-L3：超单组上限的 overflow id 按 URL 聚合
            // 后分块成组回队尾——旧版逐 id 成组可瞬间冲爆
            // 5000 组上限被丢弃、下批被单 id 组占满。
            let mut merged: Vec<PendingLogo> = Vec::new();
            let mut idx_of: std::collections::HashMap<(String, u32, bool), usize> =
                std::collections::HashMap::new();
            let mut overflow: Vec<PendingLogo> = Vec::new();
            let mut overflow_idx: std::collections::HashMap<(String, u32, bool), usize> =
                std::collections::HashMap::new();
            for g in drained {
                let key = (g.url.clone(), g.attempts, g.writeback_retry);
                match idx_of.get(&key) {
                    Some(&i) => {
                        let target = &mut merged[i];
                        // C45-L4：同 URL 任一组已转存，合并组
                        // 采纳 mirrored_url 只写回不重下。
                        if target.mirrored_url.is_none() {
                            target.mirrored_url = g.mirrored_url.clone();
                        }
                        for id in g.ids {
                            if target.ids.len() < LOGO_GROUP_MAX_IDS && !target.ids.contains(&id) {
                                target.ids.push(id);
                            } else if !target.ids.contains(&id) {
                                match overflow_idx.get(&key) {
                                    Some(&oi) => {
                                        if !overflow[oi].ids.contains(&id) {
                                            overflow[oi].ids.push(id);
                                        }
                                    }
                                    None => {
                                        overflow_idx.insert(key.clone(), overflow.len());
                                        overflow.push(PendingLogo {
                                            url: g.url.clone(),
                                            ids: vec![id],
                                            attempts: g.attempts,
                                            writeback_retry: g.writeback_retry,
                                            mirrored_url: target.mirrored_url.clone(),
                                        });
                                    }
                                }
                            }
                        }
                    }
                    None => {
                        idx_of.insert(key, merged.len());
                        merged.push(g);
                    }
                }
            }
            if !overflow.is_empty() {
                let overflow_groups: Vec<PendingLogo> = overflow
                    .into_iter()
                    .flat_map(|g| {
                        g.ids
                            .chunks(LOGO_GROUP_MAX_IDS)
                            .map(|chunk| PendingLogo {
                                url: g.url.clone(),
                                ids: chunk.to_vec(),
                                attempts: g.attempts,
                                writeback_retry: g.writeback_retry,
                                mirrored_url: g.mirrored_url.clone(),
                            })
                            .collect::<Vec<_>>()
                    })
                    .collect();
                self.requeue_logos(overflow_groups, false);
            }
            // 真正进入批次尝试后豁免位清掉：本批失败/顺延
            // 回队不再绕负缓存（写回未尝试子集会重新置位）。
            for g in &mut merged {
                g.writeback_retry = false;
            }
            merged
        };
        if batch.is_empty() {
            return Ok(());
        }
        let _batch_end = LogoBatchEndGuard {
            last_end: self.logo_last_batch_end.clone(),
            last_groups: self.logo_last_batch_groups.clone(),
            groups: batch.len() as u64,
        };
        // 全局并发 4（跨源/跨步共享，源并发后不放大）。
        static LOGO_SEM: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> =
            std::sync::OnceLock::new();
        let sem = LOGO_SEM
            .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(4)))
            .clone();
        let start = tokio::time::Instant::now();
        let launch_deadline = start + StdDuration::from_secs(120);
        let mirror_deadline = start + StdDuration::from_secs(180);
        let writeback_deadline = start + StdDuration::from_secs(210);
        // (组下标, 结果)：None=尝试失败，Some(None)=预算顺延未启动。
        let mut set = tokio::task::JoinSet::new();
        let mut finished: std::collections::HashMap<usize, Option<LogoMirrorOutcome>> =
            std::collections::HashMap::new();
        for (idx, group) in batch.iter().enumerate() {
            // C45-L4：已转存只差写回的组不重新下载+上传，
            // 直接进成功分类写回。
            if let Some(new_url) = &group.mirrored_url {
                finished.insert(idx, Some(LogoMirrorOutcome::Mirrored(new_url.clone())));
                continue;
            }
            let cfg = cfg.clone();
            let sem = sem.clone();
            let url = group.url.clone();
            set.spawn(async move {
                let _permit = sem.acquire_owned().await.ok();
                if tokio::time::Instant::now() >= launch_deadline {
                    return (idx, None);
                }
                let outcome = Self::mirror_one_logo(&cfg, &url, mirror_deadline).await;
                (idx, Some(outcome))
            });
        }
        loop {
            let remaining = mirror_deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                if !set.is_empty() {
                    tracing::warn!("logo mirror deadline exceeded, aborting remaining tasks");
                    set.abort_all();
                }
                break;
            }
            match tokio::time::timeout(remaining, set.join_next()).await {
                Ok(Some(Ok((idx, result)))) => {
                    finished.insert(idx, result);
                }
                Ok(Some(Err(e))) => {
                    // C45-L11：子任务 panic 计入 step_failures，
                    // 不只剩 join error 日志。
                    self.step_failures.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!("logo mirror task failed: {e}");
                }
                Ok(None) => break,
                Err(_) => {
                    tracing::warn!("logo mirror deadline exceeded, aborting remaining tasks");
                    set.abort_all();
                    break;
                }
            }
            if let Some(c) = claim.as_deref_mut() {
                if let Err(e) = c.maybe_heartbeat().await {
                    // token 已丢：未写回的组全部回队，向上中止。
                    let requeue: Vec<PendingLogo> = batch.clone();
                    self.requeue_logos(requeue, true);
                    return Err(e);
                }
            }
        }
        // C45-M2：分类前先汇总同 URL 成功结论——同 URL
        // 不同 attempts 组同批并发时，任一组成功则同 URL
        // 不登记负缓存（并清已有登记），失败/busy/顺延
        // 组 id 并入成功写回。旧版失败组在分类段先登记
        // 负缓存清队，台标明明已转存却 6 小时保持直链。
        let mut success_url_of: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        for (idx, group) in batch.iter().enumerate() {
            if let Some(Some(LogoMirrorOutcome::Mirrored(new_url))) = finished.get(&idx) {
                success_url_of
                    .entry(group.url.clone())
                    .or_insert_with(|| new_url.clone());
            }
        }
        for url in success_url_of.keys() {
            self.logo_clear_abandoned(url);
        }
        // 分类：成功待写回 / 失败计次或放弃 / 顺延回队首。
        let mut successes: Vec<(PendingLogo, String)> = Vec::new();
        let mut requeue_front: Vec<PendingLogo> = Vec::new();
        let mut requeue_back: Vec<PendingLogo> = Vec::new();
        for (idx, group) in batch.into_iter().enumerate() {
            // 同 URL 已有成功组：本组 id 并入成功写回
            // （不计次、不登记负缓存、不回队重下）。
            if let Some(new_url) = success_url_of.get(&group.url) {
                let new_url = new_url.clone();
                match successes.iter_mut().find(|(g, _)| g.url == group.url) {
                    Some((existing, _)) => {
                        for id in group.ids {
                            if !existing.ids.contains(&id) {
                                existing.ids.push(id);
                            }
                        }
                    }
                    None => successes.push((group, new_url)),
                }
                continue;
            }
            match finished.remove(&idx) {
                Some(Some(LogoMirrorOutcome::Mirrored(new_url))) => {
                    successes.push((group, new_url))
                }
                Some(Some(LogoMirrorOutcome::Busy)) => {
                    // C42-M5：内部排队 busy 不计 attempts，回队尾
                    // 下轮再试（旧版 3 次纯排队即放弃转存）。
                    requeue_back.push(group);
                }
                Some(Some(LogoMirrorOutcome::Failed)) => {
                    // 实际尝试失败：计次，封顶放弃保留直链。
                    let mut group = group;
                    group.attempts += 1;
                    if group.attempts >= LOGO_MAX_ATTEMPTS {
                        // C42-M1：放弃登记负缓存，扫库不再捞回。
                        self.logo_mark_abandoned(&group.url);
                        tracing::info!(
                            "logo kept direct after {} attempts for {} channel(s): {}",
                            group.attempts,
                            group.ids.len(),
                            redact_url_for_log(&group.url)
                        );
                    } else {
                        requeue_back.push(group);
                    }
                }
                // 未启动（预算顺延）或被 deadline abort：不计次回队首。
                Some(None) | None => requeue_front.push(group),
            }
        }
        self.requeue_logos(requeue_front, true);
        // 失败/busy 组回队尾保留 attempts（同 URL 并发入队
        // 组与本组分开计次，见批内合并注）。
        self.requeue_logos(requeue_back, false);
        // 写回段：批量条件更新、全程 deadline 内。同 URL
        // 成功组已在分类段合并，写回失败封顶登记负缓存
        // 时无同批成功组被连带（C45-M2 写回段同理）。
        let mut writeback_failed: Vec<PendingLogo> = Vec::new();
        let mut successes = successes.into_iter().peekable();
        while let Some((group, new_url)) = successes.next() {
            let wb = self
                .writeback_logo_group(&group, &new_url, writeback_deadline)
                .await;
            // C44-L2：真失败块计次封顶放弃；未执行块单独
            // 成组不计次、置豁免位回队，不连带放弃（旧版
            // 同组 attempts+1，未尝试 id 一并登记负缓存）。
            // C45-L4：两路都携带 mirrored_url，下批只
            // 写回不再重新下载+上传。
            if !wb.failed_ids.is_empty() {
                let mut g = group.clone();
                g.ids = wb.failed_ids;
                g.attempts += 1;
                g.mirrored_url = Some(new_url.clone());
                if g.attempts < LOGO_MAX_ATTEMPTS {
                    writeback_failed.push(g);
                } else {
                    self.logo_mark_abandoned(&g.url);
                    tracing::warn!(
                        "logo writeback abandoned after {} attempts: {}",
                        g.attempts,
                        redact_url_for_log(&g.url)
                    );
                }
            }
            if !wb.unattempted_ids.is_empty() {
                let mut g = group.clone();
                g.ids = wb.unattempted_ids;
                g.writeback_retry = true;
                g.mirrored_url = Some(new_url.clone());
                writeback_failed.push(g);
            }
            if let Some(c) = claim.as_deref_mut() {
                if let Err(e) = c.maybe_heartbeat().await {
                    // token 已丢：未写回组回队首，向上中止
                    // （携带 mirrored_url，下批只写回）。
                    let rest: Vec<PendingLogo> = successes
                        .map(|(mut g, url)| {
                            g.mirrored_url = Some(url);
                            g
                        })
                        .collect();
                    self.requeue_logos(rest, true);
                    self.requeue_logos(writeback_failed, false);
                    return Err(e);
                }
            }
        }
        self.requeue_logos(writeback_failed, false);
        Ok(())
    }

    /// C42-L4：统一回队（队首保持原相对序/队尾）——组数
    /// 与 id 总数双上限，超限丢弃必须 warn（旧版回队首
    /// 静默丢组、writeback_failed 回队不查上限可超限）。
    fn requeue_logos(&self, groups: Vec<PendingLogo>, front: bool) {
        if groups.is_empty() {
            return;
        }
        // C44-M1：回队过滤负缓存——同批另一组封顶登记后，
        // 本组（busy/顺延/未封顶失败）不再回队绕过负缓存
        // 再下载并顺延 TTL。writeback_retry 未尝试组豁免。
        let abandoned = self.logo_abandoned_snapshot();
        let groups: Vec<PendingLogo> = groups
            .into_iter()
            .filter(|g| {
                g.writeback_retry || g.mirrored_url.is_some() || !abandoned.contains(g.url.as_str())
            })
            .collect();
        if groups.is_empty() {
            return;
        }
        let mut queue = self.pending_logos.lock().unwrap_or_else(|e| e.into_inner());
        // C45-L2：队列锁内复查（快照后登记的放弃不回队；
        // writeback_retry/已转存组豁免同上）。
        let blocked = self.logo_abandoned_recheck(groups.iter().map(|g| g.url.as_str()));
        let groups: Vec<PendingLogo> = groups
            .into_iter()
            .filter(|g| g.writeback_retry || g.mirrored_url.is_some() || !blocked.contains(&g.url))
            .collect();
        if groups.is_empty() {
            return;
        }
        let mut total_ids: usize = queue.iter().map(|g| g.ids.len()).sum();
        let mut dropped_groups = 0usize;
        let mut dropped_ids = 0usize;
        let mut accepted: Vec<PendingLogo> = Vec::new();
        for mut g in groups {
            if queue.len() + accepted.len() >= LOGO_QUEUE_MAX_GROUPS
                || total_ids >= LOGO_QUEUE_MAX_IDS
            {
                dropped_groups += 1;
                dropped_ids += g.ids.len();
                continue;
            }
            if total_ids + g.ids.len() > LOGO_QUEUE_MAX_IDS {
                let keep = LOGO_QUEUE_MAX_IDS - total_ids;
                dropped_ids += g.ids.len() - keep;
                g.ids.truncate(keep);
            }
            total_ids += g.ids.len();
            accepted.push(g);
        }
        if front {
            for g in accepted.into_iter().rev() {
                queue.push_front(g);
            }
        } else {
            for g in accepted {
                queue.push_back(g);
            }
        }
        if dropped_groups > 0 || dropped_ids > 0 {
            tracing::warn!(
                "logo requeue capped: dropped {dropped_groups} group(s)/{dropped_ids} channel(s) (periodic rescan will re-enqueue if not abandoned)"
            );
        }
    }

    /// C37-M3 真条件写回：单条 UPDATE ... WHERE
    /// TRIM(logo_url)=源直链 原子判定（store 接口分块
    /// 500 id），管理员新台标/已转存者不被盖回且不算
    /// 失败；旧版逐 id 先查后无条件更新有竞态窗且大组
    /// 逐 id 往返。deadline 内逐块执行，失败/超时块的
    /// id 返回重试。更新行数不判失败（条件不命中=
    /// 已被改动，算完成跳过）。
    async fn writeback_logo_group(
        &self,
        group: &PendingLogo,
        new_url: &str,
        deadline: tokio::time::Instant,
    ) -> LogoWriteback {
        let mut failed: Vec<i64> = Vec::new();
        let mut unattempted: Vec<i64> = Vec::new();
        for chunk in group.ids.chunks(500) {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                // C44-L2：未执行块单独一路，不计次不连带放弃。
                unattempted.extend_from_slice(chunk);
                continue;
            }
            match tokio::time::timeout(
                remaining.min(StdDuration::from_secs(30)),
                self.store
                    .update_channel_logo_urls_if_current(chunk, &group.url, new_url),
            )
            .await
            {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => {
                    tracing::warn!(
                        "logo conditional writeback {} channel(s) failed: {e:#}",
                        chunk.len()
                    );
                    failed.extend_from_slice(chunk);
                }
                Err(_) => {
                    tracing::warn!(
                        "logo conditional writeback {} channel(s) timed out",
                        chunk.len()
                    );
                    failed.extend_from_slice(chunk);
                }
            }
        }
        LogoWriteback {
            failed_ids: failed,
            unattempted_ids: unattempted,
        }
    }

    /// 单张台标：下载走本 crate 的 `fetch_checked`（N2 固定
    /// IP 逐跳重验），上传走 core 带 deadline 版；任一步
    /// 失败返回 `None`（保留直链，不影响同步）。
    async fn mirror_one_logo(
        cfg: &iptv_core::S3Config,
        logo_url: &str,
        deadline: tokio::time::Instant,
    ) -> LogoMirrorOutcome {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return LogoMirrorOutcome::Busy;
        }
        // C42-M5：台标拉取走独立解压许可（fetch_kind=Logo），
        // 不再与源/EPG 抢全局 parse 许可（2）；排队 busy
        // 单独返回不计 attempts。
        let fetched = match fetch_capped_with_budget_kind(
            reqwest::Method::GET,
            logo_url,
            None,
            iptv_core::LOGO_MAX_BYTES,
            LOGO_FETCH_BUDGET.min(remaining),
            FetchKind::Logo,
        )
        .await
        {
            Ok(f) => f,
            Err(e) => {
                if is_parse_busy(&e) {
                    tracing::debug!(
                        "logo fetch {} deferred (decompress busy)",
                        redact_url_for_log(logo_url)
                    );
                    return LogoMirrorOutcome::Busy;
                }
                tracing::warn!(
                    "logo fetch {} failed: {}",
                    redact_url_for_log(logo_url),
                    redact_urls_in_text(&format!("{e:#}"))
                );
                return LogoMirrorOutcome::Failed;
            }
        };
        if !fetched.status.is_success() {
            tracing::warn!(
                "logo fetch {} failed: {}",
                redact_url_for_log(logo_url),
                fetched.status
            );
            return LogoMirrorOutcome::Failed;
        }
        match iptv_core::logo_store::upload_logo_with_deadline(
            cfg,
            &fetched.bytes,
            fetched.content_type.as_deref(),
            logo_url,
            deadline,
        )
        .await
        {
            Ok(url) => LogoMirrorOutcome::Mirrored(url),
            Err(e) => {
                tracing::warn!(
                    "logo upload {} failed: {}",
                    redact_url_for_log(logo_url),
                    redact_urls_in_text(&format!("{e:#}"))
                );
                LogoMirrorOutcome::Failed
            }
        }
    }

    /// EPG 同步：拉 XMLTV → 按 tvg-id 匹配频道 → 入库。
    /// v0.1.17：每源带 token 认领（`claim_epg_source_sync`），单源
    /// 失败（拉取/解析/入库/心跳）只记日志、标 failed，继续下一个源；
    /// 只有列源本身失败才返回 Err（由 `run_once_inner` 记为一步失败）。
    pub async fn sync_due_epg(&self) -> anyhow::Result<()> {
        // C44-L5：过期缓存主动释放——fetch 字节（至多
        // 2×20MB）与匹配索引旧版过期不释放、无后续 busy
        // 时永久驻留。每轮入口顺手清过期（锁内 O(条目)，
        // 条目极少）。
        {
            let mut cache = self
                .epg_fetch_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            cache.retain(|_, (_, at, _)| {
                at.elapsed() < StdDuration::from_secs(EPG_FETCH_CACHE_TTL_SECS)
            });
        }
        {
            let mut cache = self
                .epg_index_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if cache
                .as_ref()
                .is_some_and(|(at, _)| at.elapsed() >= StdDuration::from_secs(EPG_INDEX_TTL_SECS))
            {
                *cache = None;
            }
        }
        // 先查源列表：没有 EPG 源时直接返回，不加载全部频道匹配键。
        // 否则每轮（15 秒）都要全表扫一次频道（82 万台时 4–8 秒），既浪费
        // 又长时间占着 SQLite 读锁、拖慢 API 的写入。
        let sources: Vec<_> = self
            .store
            .list_epg_sources()
            .await?
            .into_iter()
            .filter(|s| epg_source_due(s, Utc::now()))
            .collect();
        if sources.is_empty() {
            return Ok(());
        }
        // M7/H-3：开局一次查出全部频道匹配键并预建索引
        // （tvg 精确 + 规范化名/tvg 精确），匹配 O(1) 查表，
        // 不再每节目全表子串扫描。
        // C42-L11/C44-L5：索引短缓存 TTL 660 秒——盖住
        // busy 5 分钟重试（旧 300 秒恰在重试时过期）不再
        // 全表重扫 match_keys 重建（频道变更至多迟 11 分钟
        // 被 EPG 匹配，EPG 周期本身 6 小时级）。
        let index = {
            let cached = self
                .epg_index_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .filter(|(at, _)| at.elapsed() < StdDuration::from_secs(EPG_INDEX_TTL_SECS))
                .map(|(_, idx)| idx.clone());
            match cached {
                Some(idx) => idx,
                None => {
                    let match_keys = self.store.list_channel_match_keys().await?;
                    // C45-L10：索引构建移 spawn_blocking——
                    // 49.5 万 match_keys 逐条 normalize 不再
                    // 在 async 线程同步跑抢 runtime。
                    let idx = Arc::new(
                        tokio::task::spawn_blocking(move || EpgChannelIndex::build(&match_keys))
                            .await
                            .map_err(|e| anyhow::anyhow!("epg index build task failed: {e}"))?,
                    );
                    *self
                        .epg_index_cache
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) =
                        Some((std::time::Instant::now(), idx.clone()));
                    idx
                }
            }
        };
        // C35-M5：EPG 源并发导入（上限 2，解析许可同钳）——
        // 单源慢拉取不再串行拖住其余 EPG 源。
        let sem = Arc::new(tokio::sync::Semaphore::new(2));
        let mut set = tokio::task::JoinSet::new();
        for source in sources {
            let store = self.store.clone();
            let index = index.clone();
            let fetch_cache = self.epg_fetch_cache.clone();
            let sem = sem.clone();
            set.spawn(async move {
                let _permit = sem.acquire_owned().await.ok();
                // v0.1.17：认领失败（另一实例正在同步该源）或认领本身出错
                // 都跳过该源、继续下一个；认领成功才导入，导入结束带 token
                // 条件回写（`EpgSyncClaim::finish`）。
                let (claimed, token) = match store.claim_epg_source_sync(source.id).await {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::error!("epg claim source {} failed: {e:#}", source.id);
                        return;
                    }
                };
                if !claimed {
                    return;
                }
                let Some(token) = token else {
                    tracing::warn!("epg source {} claimed without token", source.id);
                    return;
                };
                let mut claim = EpgSyncClaim::new(store.clone(), source.id, token);
                match import_epg_source(&*store, &source, &index, &mut claim, &fetch_cache).await {
                    Ok(EpgImportOutcome::Ok) => claim.finish("ok").await,
                    // C37-M4：parse busy 记 busy，5 分钟后到期
                    // 重试（epg_source_due），不记 failed 退避 1 小时。
                    Ok(EpgImportOutcome::Busy) => claim.finish("busy").await,
                    Ok(EpgImportOutcome::ClaimLost) => {
                        tracing::warn!(
                            "epg source {} import aborted (claim token lost), status not written back",
                            source.id
                        );
                    }
                    Ok(EpgImportOutcome::Failed) => claim.finish("failed").await,
                    Err(e) => {
                        tracing::error!("epg source {} failed: {e:#}", source.id);
                        claim.finish("failed").await;
                    }
                }
            });
        }
        while let Some(joined) = set.join_next().await {
            if let Err(e) = joined {
                self.step_failures.fetch_add(1, Ordering::Relaxed);
                tracing::error!("epg sync task failed: {e}");
            }
        }
        Ok(())
    }

    /// 播放实例空闲超时标 `expired`：取 `session_timeout_sec` 与
    /// 120 秒一次播放窗口的较大者，避免第三方播放器在窗口内被提前过期。
    /// v0.1.17 清理分频：最多每 60 秒跑一次（调度每 15 秒一档，
    /// 函数内凭上次执行时间戳节流；跳过返回 Ok，不算失败）。
    pub async fn expire_stale_sessions(&self) -> anyhow::Result<()> {
        if !claim_throttle_slot(&self.last_expire_sessions, EXPIRE_SESSIONS_INTERVAL_SECS) {
            return Ok(());
        }
        let timeout = self.store.get_setting_i64("session_timeout_sec").await;
        // N10：设置值须能换算成 Duration——超大旧值回退到默认值并告警，
        // 不 panic（本函数失败会连累整轮同步，故不用 Err 中断）。
        let timeout_d = match Duration::try_seconds(timeout.max(1)) {
            Some(d) => d,
            None => {
                tracing::warn!("session_timeout_sec out of range ({timeout}), using default 90s");
                Duration::seconds(90)
            }
        };
        let cutoff = Utc::now() - timeout_d.max(Duration::seconds(120));
        let n = self.store.expire_stale_sessions(cutoff).await?;
        if n > 0 {
            tracing::info!("expired {n} stale playback sessions");
        }
        Ok(())
    }

    /// 审计保留 `audit_retention_days`（§13；默认 180 天，读系统设置）。
    /// v0.1.17 清理分频：每天最多跑一次（函数内节流；跳过返回 Ok）。
    pub async fn cleanup_audit(&self) -> anyhow::Result<()> {
        if !claim_throttle_slot(&self.last_cleanup_audit, DAILY_CLEANUP_INTERVAL_SECS) {
            return Ok(());
        }
        let days = self.store.get_setting_i64("audit_retention_days").await;
        // v0.1.20：与 log_retention_days 同款读侧校验——不在
        // 1..=3650（0/负数/超大旧值）回退默认 180 天，不再
        // `max(1)` 静默变成保留 1 天删绝大部分审计。
        let days_d = audit_retention_duration(days);
        let before = Utc::now() - days_d;
        let n = self.store.delete_old_audit(before).await?;
        if n > 0 {
            tracing::info!("cleaned {n} old audit rows");
        }
        Ok(())
    }

    /// 清理保留期外的扣费凭据、播放实例/会话与门户会话。
    /// 保留 30 天，长于 7 天订阅播放签名，避免删凭据后旧地址重扣/免费续播。
    /// M1（v0.1.18）：另按 `log_retention_days` 设置（默认 90 天）清理
    /// `playback_event` 与 `sync_log`（`sync_log` 每源保留最近 5 行）。
    /// v0.1.17 清理分频：每天最多跑一次（函数内节流；跳过返回 Ok）。
    pub async fn cleanup_expired_records(&self) -> anyhow::Result<()> {
        if !claim_throttle_slot(&self.last_cleanup_expired, DAILY_CLEANUP_INTERVAL_SECS) {
            return Ok(());
        }
        let cutoff = Utc::now() - Duration::days(30);
        let log_days = self.store.get_setting_i64("log_retention_days").await;
        let log_days_d = log_retention_duration(log_days);
        let log_cutoff = Utc::now() - log_days_d;
        let outcome = self
            .store
            .cleanup_expired_records(cutoff, log_cutoff)
            .await?;
        if outcome.point_charges > 0
            || outcome.playback_leases > 0
            || outcome.playback_sessions > 0
            || outcome.portal_sessions > 0
            || outcome.playback_events > 0
            || outcome.sync_logs > 0
        {
            tracing::info!(
                "cleaned expired records: point_charges={} playback_leases={} playback_sessions={} portal_sessions={} playback_events={} sync_logs={}",
                outcome.point_charges,
                outcome.playback_leases,
                outcome.playback_sessions,
                outcome.portal_sessions,
                outcome.playback_events,
                outcome.sync_logs
            );
        }
        Ok(())
    }
}

/// M-N（v0.1.19）：`log_retention_days` 读侧校验——不在
/// 1..=3650（0/负数/超大旧值）回退默认 90 天并告警，不再
/// `max(1)` 静默变成保留 1 天删日志。写侧限幅见 admin handler。
/// v0.1.20：`audit_retention_days` 读侧校验——不在 1..=3650
/// 回退默认 180 天并告警（写侧限幅见 admin handler 限幅表）。
fn audit_retention_duration(days: i64) -> Duration {
    if (1..=3650).contains(&days) {
        Duration::days(days)
    } else {
        tracing::warn!("audit_retention_days out of range ({days}), using default 180 days");
        Duration::days(180)
    }
}

fn log_retention_duration(log_days: i64) -> Duration {
    if (1..=3650).contains(&log_days) {
        Duration::days(log_days)
    } else {
        tracing::warn!("log_retention_days out of range ({log_days}), using default 90 days");
        Duration::days(90)
    }
}

/// 抽样健康探测（§7.3 第 7 步，m20）：前 5 个新增/变更频道 HEAD + 取
/// manifest 前 1 KB 校验可解析性；结果写回频道行（M8，`last_checked_at` /
/// `last_available`），不再只打日志丢弃。非 http(s) 端点（RTMP/RTSP）
/// 不在 HTTP 探测范围内，不写回（保持“未探测”）。
///
/// 存储访问只经 `ChannelRepository` trait（泛型约束），不依赖具体
/// `Store`——`sync_source_inner` 以 `&*self.store` 传入，trait 层真实
/// 接线而非摆设；换实现只需换传入对象。
async fn probe_sample<R: ChannelRepository>(repo: &R, channels: &[iptv_dto::Channel]) {
    // 低29：整轮抽样探测总预算（5 台 × 单台预算之外再封顶，
    // 慢上游不拖住同步轮尾巴）。
    let _ = tokio::time::timeout(
        StdDuration::from_secs(180),
        probe_sample_inner(repo, channels),
    )
    .await;
}

async fn probe_sample_inner<R: ChannelRepository>(repo: &R, channels: &[iptv_dto::Channel]) {
    for ch in channels.iter().take(5) {
        let endpoints = match repo.list_endpoints(ch.id).await {
            Ok(e) => e,
            Err(_) => continue,
        };
        let Some(ep) = endpoints.into_iter().find(|e| e.is_primary) else {
            continue;
        };
        let Ok(url) = reqwest::Url::parse(&ep.url) else {
            continue;
        };
        if url.scheme() != "http" && url.scheme() != "https" {
            continue;
        }
        // C35-L11：单台一个总预算罩 HEAD+GET 两段（旧版各
        // 60 秒叠加、双拉取喂 H1 类取消面）；清单地址免 HEAD
        // 直接 GET 取头判定，只拉一次。
        let channel_deadline = tokio::time::Instant::now() + PROBE_FETCH_BUDGET;
        let is_manifest_url = url.path().to_ascii_lowercase().ends_with(".m3u8")
            || url.path().to_ascii_lowercase().ends_with(".m3u");
        let available = if is_manifest_url {
            fetch_manifest_head_ok(&ep.url, channel_deadline).await
        } else {
            let remaining = channel_deadline.saturating_duration_since(tokio::time::Instant::now());
            let head = tokio::time::timeout(
                remaining,
                Worker::fetch_checked(reqwest::Method::HEAD, &ep.url, None),
            )
            .await;
            match head {
                Err(_) => false,
                Ok(Err(e)) => {
                    tracing::warn!("probe channel {} failed: {e}", ch.id);
                    false
                }
                Ok(Ok(resp)) if resp.status().is_success() => {
                    fetch_manifest_head_ok(&ep.url, channel_deadline).await
                }
                Ok(Ok(resp)) => {
                    // C32-L8：HEAD 不被支持（405/501）回退 GET
                    // 取头判定，不直接误标不可用。
                    if matches!(resp.status().as_u16(), 405 | 501) {
                        fetch_manifest_head_ok(&ep.url, channel_deadline).await
                    } else {
                        tracing::info!(
                            "probe channel {} {} -> {}",
                            ch.id,
                            redact_url_for_log(&ep.url),
                            resp.status()
                        );
                        false
                    }
                }
            }
        };
        // C37-L5：写回前复核主端点未变——探测期间管理员/
        // 同步已换端点时，旧快照结论不盖到新端点上。
        match repo.list_endpoints(ch.id).await {
            Ok(eps) => {
                let current = eps.into_iter().find(|e| e.is_primary);
                if current.as_ref().map(|e| e.url.as_str()) != Some(ep.url.as_str()) {
                    tracing::info!(
                        "probe channel {} endpoint changed during probe, skipping record",
                        ch.id
                    );
                    continue;
                }
            }
            Err(_) => continue,
        }
        if let Err(e) = repo.record_channel_probe(ch.id, available).await {
            tracing::warn!("record probe channel {} failed: {e:#}", ch.id);
        }
    }
}

/// 取上游前 1 KB：清单地址（.m3u8）须含 `#EXTM3U` 才算可解析；
/// 其他地址只要返回非空体即算可达。同样走 `fetch_checked`，
/// 重定向目标逐跳重校验（M17①）。
async fn fetch_manifest_head_ok(url: &str, deadline: tokio::time::Instant) -> bool {
    // H-7/C35-L11：与 HEAD 共用单台 deadline，不再另给
    // 一份 60 秒叠加。
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        return false;
    }
    tokio::time::timeout(remaining, fetch_manifest_head_inner(url))
        .await
        .unwrap_or_default()
}

async fn fetch_manifest_head_inner(url: &str) -> bool {
    let Ok(resp) = Worker::fetch_checked(reqwest::Method::GET, url, None).await else {
        return false;
    };
    if !resp.status().is_success() {
        return false;
    }
    // C37-L5：先取最终 URL/Content-Type 再读体。
    let final_url = resp.url().clone();
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    use futures_util::StreamExt;
    let mut first_kb = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        match chunk {
            Ok(c) => {
                let need = 1024usize.saturating_sub(first_kb.len());
                first_kb.extend_from_slice(&c[..c.len().min(need)]);
                if first_kb.len() >= 1024 {
                    break;
                }
            }
            Err(_) => return false,
        }
    }
    let text = String::from_utf8_lossy(&first_kb);
    // C32-L8/C37-L5：清单判定看初始与重定向后最终 URL 的
    // path 后缀（.m3u8/.m3u，query 里带后缀不误判）或
    // mpegurl Content-Type；旧版 .m3u 任意 2xx（含 HTML
    // 错误页）标可用。非清单 2xx 算可达，但 text/html
    // 错误页不算（媒体端点回 HTML 即上游异常）。
    let path_is_manifest = |u: &reqwest::Url| {
        let path = u.path().to_ascii_lowercase();
        path.ends_with(".m3u8") || path.ends_with(".m3u")
    };
    let is_manifest = reqwest::Url::parse(url).is_ok_and(|u| path_is_manifest(&u))
        || path_is_manifest(&final_url)
        || content_type.contains("mpegurl");
    if is_manifest {
        // C42-L12：#EXTM3U 须为首个非空行——HTML 错误页
        // 正文含 "#EXTM3U" 串不再标可用；空体同样不可用。
        let first = text
            .trim_start_matches('\u{feff}')
            .lines()
            .find(|l| !l.trim().is_empty())
            .map(str::trim);
        matches!(first, Some(l) if l == "#EXTM3U" || l.starts_with("#EXTM3U ") || l.starts_with("#EXTM3U\t"))
    } else {
        // C42-L12：非清单 2xx 空体不标可用（与注释一致）。
        !first_kb.is_empty() && !content_type.starts_with("text/html")
    }
}

/// C37-M4：EPG 导入结论——Busy 与 Failed 分开，内部排队
/// 不按源失败退避。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EpgImportOutcome {
    Ok,
    Failed,
    Busy,
    /// C42-L10：认领被接管，不记 failed、不写回状态。
    ClaimLost,
}

/// 单个 EPG 源的拉取 → 匹配 → 入库（m20）：存储访问只经 `EpgRepository`
/// trait（泛型约束），频道匹配键由调用方一次查出传入（M7 内存匹配）。
/// 拉取/解析失败只跳过该源；映射查询、节目入库
/// 与认领心跳失败返回 Err（调用方标 failed 并继续下一个源）。
/// v0.1.17：节目分批入库（每批 500 条，与 store 内部分批一致），
/// 每批后条件心跳续租；token 失效即中止本源导入。
async fn import_epg_source<E: EpgRepository>(
    epg: &E,
    source: &iptv_dto::EpgSource,
    index: &EpgChannelIndex,
    claim: &mut EpgSyncClaim,
    fetch_cache: &Arc<EpgFetchCache>,
) -> anyhow::Result<EpgImportOutcome> {
    // C42-L11：busy 重试命中字节缓存则免重下载（URL 一致
    // 且 10 分钟内；取出即删，成功/失败都不留陈旧字节）。
    // C45-L10：携带原始拉取时刻，busy 回缓存不刷新
    // 时间戳（旧版每轮 busy 续命，陈旧字节永不过期）。
    let cached_raw: Option<(std::time::Instant, Vec<u8>)> = {
        let mut cache = fetch_cache.lock().unwrap_or_else(|e| e.into_inner());
        match cache.remove(&source.id) {
            Some((url, at, bytes))
                if url == source.url
                    && at.elapsed() < StdDuration::from_secs(EPG_FETCH_CACHE_TTL_SECS) =>
            {
                Some((at, bytes))
            }
            _ => None,
        }
    };
    // M3/M17①：EPG 拉取与订阅同款逐跳 SSRF 校验（此前完全无校验，
    // 之后只验首跳；现每跳重验，失败即跳过该源）。
    // M4 边读边累计上限（20 MB）+ H-7 单源总预算：慢滴流超时
    // 记本源 failed（Ok(false)），不挂住整轮 EPG 同步。
    let (raw, raw_fetched_at) =
        match cached_raw {
            Some((at, bytes)) => (bytes, at),
            None => {
                let fetched =
                    match fetch_capped(reqwest::Method::GET, &source.url, None, FETCH_MAX_BYTES)
                        .await
                    {
                        Ok(f) => f,
                        Err(e) => {
                            // C37-M4：拉取段解压排队 busy 同样顺延不记失败。
                            if is_parse_busy(&e) {
                                tracing::warn!(
                                    "epg {} decompress busy, deferring",
                                    redact_url_for_log(&source.url)
                                );
                                return Ok(EpgImportOutcome::Busy);
                            }
                            tracing::warn!(
                                "epg fetch {} blocked/failed: {}",
                                redact_url_for_log(&source.url),
                                redact_urls_in_text(&format!("{e:#}"))
                            );
                            return Ok(EpgImportOutcome::Failed);
                        }
                    };
                if !fetched.status.is_success() {
                    return Ok(EpgImportOutcome::Failed);
                }
                (fetched.bytes, std::time::Instant::now())
            }
        };
    // 中6（v0.1.27）：gunzip+XMLTV 解析移 blocking 线程并
    // 纳入与匹配共用的总预算——旧版在 async 线程同步跑，
    // 64MB 解压+解析可冻住整个 Worker。超时记 failed；
    // blocking 任务本身不被杀（跑完自弃），Worker 继续。
    // C32-M5：信号量等待与 parse deadline 分离——等待
    // 有界快速失败，拿到许可后 deadline 才起算（旧版
    // 排队吃掉同一 120 秒，许可到手即过期）。
    let permit = match acquire_parse_permit().await {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(
                "epg {} parse busy ({e}), deferring",
                redact_url_for_log(&source.url)
            );
            // C42-L11：缓存已拉字节，5 分钟重试免重下载
            // （上限 2 源，满则淘汰最旧）。
            {
                let mut cache = fetch_cache.lock().unwrap_or_else(|e| e.into_inner());
                // C44-L5：先清过期再算容量，过期字节不占槽。
                cache.retain(|_, (_, at, _)| {
                    at.elapsed() < StdDuration::from_secs(EPG_FETCH_CACHE_TTL_SECS)
                });
                if cache.len() >= 2 && !cache.contains_key(&source.id) {
                    if let Some(oldest) = cache
                        .iter()
                        .min_by_key(|(_, (_, at, _))| *at)
                        .map(|(k, _)| *k)
                    {
                        cache.remove(&oldest);
                    }
                }
                cache.insert(source.id, (source.url.clone(), raw_fetched_at, raw));
            }
            return Ok(EpgImportOutcome::Busy);
        }
    };
    let deadline = std::time::Instant::now() + EPG_MATCH_BUDGET;
    let parse_task = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let bytes = maybe_gunzip_capped(&raw, EPG_GUNZIP_MAX_BYTES, Some(deadline))?;
        parse_xmltv_with_deadline(&bytes, Some(deadline)).map_err(anyhow::Error::from)
    });
    let data = match tokio::time::timeout(EPG_MATCH_BUDGET, parse_task).await {
        Ok(Ok(Ok(d))) => d,
        Ok(Ok(Err(e))) => {
            tracing::warn!(
                "epg gunzip/parse {} failed: {}",
                redact_url_for_log(&source.url),
                redact_urls_in_text(&format!("{e:#}"))
            );
            return Ok(EpgImportOutcome::Failed);
        }
        Ok(Err(e)) => {
            tracing::warn!(
                "epg parse task {} failed: {e}",
                redact_url_for_log(&source.url)
            );
            return Ok(EpgImportOutcome::Failed);
        }
        Err(_) => {
            tracing::warn!(
                "epg {} gunzip/parse exceeded budget, marking failed",
                redact_url_for_log(&source.url)
            );
            return Ok(EpgImportOutcome::Failed);
        }
    };
    // 中28：零节目记 failed（旧版记 ok，6 小时后才重试，
    // 空/错误页源长期假健康）。
    if data.programmes.is_empty() {
        tracing::warn!(
            "epg {} has zero programmes, marking failed",
            redact_url_for_log(&source.url)
        );
        return Ok(EpgImportOutcome::Failed);
    }
    // C32-L9：无效条目（坏时间/空 channel/无标题）计数
    // 可见；占比过半判 failed（源数据大面积损坏）。
    if data.invalid > 0 {
        tracing::warn!(
            "epg {} has {} invalid entries ({} valid programmes)",
            redact_url_for_log(&source.url),
            data.invalid,
            data.programmes.len()
        );
        if data.invalid * 2 > data.programmes.len() + data.invalid {
            tracing::warn!(
                "epg {} invalid entries majority, marking failed",
                redact_url_for_log(&source.url)
            );
            return Ok(EpgImportOutcome::Failed);
        }
    }
    let mapped: std::collections::HashMap<String, i64> = epg
        .list_epg_channel_maps(Some(source.id), None)
        .await?
        .into_iter()
        .filter_map(|m| match (m.tvg_id, m.channel_id) {
            (Some(t), Some(c)) => Some((t, c)),
            _ => None,
        })
        .collect();
    // XMLTV channel id → display-name（prog.channel 命名与库
    // 不一致时用显示名规范化精确匹配兜底）。
    // 低7：同 id 多 display-name 先到先得（旧 collect 后者
    // 覆盖，匹配结果随文件顺序漂移）。
    let mut display_names: std::collections::HashMap<&str, &str> = std::collections::HashMap::new();
    for c in data
        .channels
        .iter()
        .filter(|c| !c.display_name.trim().is_empty())
    {
        display_names
            .entry(c.id.as_str())
            .or_insert(c.display_name.as_str());
    }
    // H-3：按 prog.channel 记忆化 + 索引查表 + 单源匹配
    // 总时限——旧版每个未命中节目对全部频道两次子串扫描，
    // 命名不一致的源可挂死整个 Worker 小时级。
    // 中6：匹配与 gunzip/解析共用同一 deadline。
    let mut memo: std::collections::HashMap<String, Option<i64>> = std::collections::HashMap::new();
    let mut inputs = Vec::new();
    for (i, prog) in data.programmes.into_iter().enumerate() {
        if i % 1024 == 1023 && std::time::Instant::now() > deadline {
            tracing::warn!(
                "epg {} matching exceeded budget, marking failed",
                redact_url_for_log(&source.url)
            );
            return Ok(EpgImportOutcome::Failed);
        }
        let channel_id = match memo.get(&prog.channel) {
            Some(v) => *v,
            None => {
                let v = index.resolve(&mapped, &prog.channel).or_else(|| {
                    display_names
                        .get(prog.channel.as_str())
                        .and_then(|name| index.resolve_normalized(name))
                });
                memo.insert(prog.channel.clone(), v);
                v
            }
        };
        if let Some(channel_id) = channel_id {
            inputs.push(EpgProgramInput {
                channel_id,
                tvg_id: Some(prog.channel),
                title: prog.title,
                description: prog.desc,
                category: prog.category,
                start_at: prog.start,
                stop_at: prog.stop,
            });
        }
    }
    // 中28：零匹配记 failed（命名全不一致/映射缺失时假 ok
    // 会掩盖问题 6 小时）。
    if inputs.is_empty() {
        tracing::warn!(
            "epg {} matched zero channels, marking failed",
            redact_url_for_log(&source.url)
        );
        return Ok(EpgImportOutcome::Failed);
    }
    // C42-L10/C44-L12：入库前强制 DB 复核 token（不等
    // 心跳档），token 丢失单独结论，不走 Err→failed；
    // 此时尚未入库，无半导入。
    if let Err(e) = claim.verify_token().await {
        if is_claim_token_lost(&e) {
            tracing::warn!(
                "epg {} claim lost before import, nothing imported",
                redact_url_for_log(&source.url)
            );
            return Ok(EpgImportOutcome::ClaimLost);
        }
        return Err(e);
    }
    let dropped = data.dropped;
    // C32-M5：入库段独立预算（匹配 deadline 不再约束
    // 入库，入库也不无限跑）；超限记 failed，已入库
    // 部分保留。
    let import_deadline = std::time::Instant::now() + StdDuration::from_secs(600);
    let mut total: u64 = 0;
    // 中6：into_iter 分块，避免 drain(..500) 反复搬移尾部。
    let mut iter = inputs.into_iter();
    loop {
        let chunk: Vec<EpgProgramInput> = iter.by_ref().take(EPG_IMPORT_BATCH).collect();
        if chunk.is_empty() {
            break;
        }
        if std::time::Instant::now() > import_deadline {
            tracing::warn!(
                "epg {} import exceeded budget after {total} programmes, marking failed",
                redact_url_for_log(&source.url)
            );
            return Ok(EpgImportOutcome::Failed);
        }
        // C44-L12：每 chunk 入库前查 token 标志（后台心跳
        // 置位即止损，不再多写一批）；已提交 chunk 不回滚
        // （upsert 幂等，新持有者整源重导），半导入留痕。
        if let Err(e) = claim.maybe_heartbeat().await {
            if is_claim_token_lost(&e) {
                tracing::warn!(
                    "epg {} claim lost mid-import after {total} programmes (partial import kept, new holder re-imports)",
                    redact_url_for_log(&source.url)
                );
                return Ok(EpgImportOutcome::ClaimLost);
            }
            return Err(e);
        }
        total += epg.upsert_epg_programs(chunk).await?;
    }
    tracing::info!(
        "epg {} imported {} programmes",
        redact_url_for_log(&source.url),
        total
    );
    // C-M5：解析截断（dropped>0）数据照常入库，但记
    // failed 走 1 小时退避重试，不再假 ok 静默缺节目。
    if dropped > 0 {
        tracing::warn!(
            "epg {} truncated: {dropped} entries dropped, marking failed",
            redact_url_for_log(&source.url)
        );
        return Ok(EpgImportOutcome::Failed);
    }
    Ok(EpgImportOutcome::Ok)
}

/// H-3：单源 EPG 匹配总时限（索引查表下正常毫秒级；时限
/// 只兜极端节目量/病理输入，超时记 failed 走退避）。
pub const EPG_MATCH_BUDGET: StdDuration = StdDuration::from_secs(120);

/// 中28：gzip 解压上限（压缩体已受 20MB 拉取上限，解压后
/// 64MB 封顶防炸弹）。
pub const EPG_GUNZIP_MAX_BYTES: usize = 64 * 1024 * 1024;

/// C-M4/C-L4：gzip 魔数解压带上限+deadline（EPG 与订阅
/// 共用；解压循环查时限主动退出）。
fn maybe_gunzip_capped(
    bytes: &[u8],
    cap: usize,
    deadline: Option<std::time::Instant>,
) -> anyhow::Result<Vec<u8>> {
    // 低7（v0.1.27）：只认 gzip 魔数——.gz 后缀/Content-Type
    // 误标的明文 XML 不再必失败；多成员 gzip 用
    // MultiGzDecoder 全读（旧 GzDecoder 只读首成员截断）。
    if !bytes.starts_with(&[0x1f, 0x8b]) {
        return Ok(bytes.to_vec());
    }
    use std::io::Read;
    let mut decoder = flate2::read::MultiGzDecoder::new(bytes);
    let mut out = Vec::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        if deadline.is_some_and(|d| std::time::Instant::now() > d) {
            anyhow::bail!("gunzip deadline exceeded");
        }
        let n = decoder.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if out.len() + n > cap {
            anyhow::bail!("gunzipped payload too large (max {cap} bytes)");
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

/// v0.1.17：EPG 单源分批入库的每批大小（与 store 内部分批一致）。
pub const EPG_IMPORT_BATCH: usize = 500;

/// 订阅源骤降守卫：拉到 0 台一律拒绝；原有 >=100 台且新量不足一半
/// 拒绝本轮、保留旧数据（上游错误页/截断不许清空频道库）。
pub fn source_sync_rejection(existing: i64, fetched: i64) -> Option<String> {
    if fetched <= 0 {
        return Some(format!(
            "订阅源拉取结果为 0 台，拒绝本轮同步并保留原有 {existing} 台"
        ));
    }
    if existing >= 100 && fetched * 2 < existing {
        return Some(format!(
            "订阅源频道骤降（原有 {existing} 台，本轮仅 {fetched} 台），拒绝本轮同步并保留旧数据"
        ));
    }
    None
}

/// EPG 同步间隔：成功后 6 小时，失败后 1 小时退避；从未同步立即到期。
pub fn epg_source_due(source: &iptv_dto::EpgSource, now: chrono::DateTime<Utc>) -> bool {
    let Some(last) = source.last_sync_at else {
        return true;
    };
    let interval = match source.last_status.as_deref() {
        Some("failed") => Duration::hours(1),
        // C37-M4：内部排队 busy 5 分钟后重试。
        Some("busy") => Duration::minutes(5),
        _ => Duration::hours(6),
    };
    // 低4：last 超前 now+interval（时钟回拨）视为到期。
    last > now + interval || last + interval <= now
}

/// H-3：EPG 频道匹配索引——tvg-id 精确表 + 规范化
/// （小写、去空白/连字符/下划线）name/tvg 精确表，构建
/// 一次、查表 O(1)。旧子串回退已取消（低27：channel="1"
/// 命中任意含 1 的频道，且 O(节目×频道) 可挂死 Worker）；
/// 规范化精确匹配保留 "CCTV-5"/"cctv5" 类命名差异的命中。
pub struct EpgChannelIndex {
    by_tvg_id: std::collections::HashMap<String, i64>,
    /// 低7（v0.1.27）：规范化键碰撞不同频道时记 None
    /// （ambiguous）不误配——旧版先到先得静默配错频道。
    by_normalized: std::collections::HashMap<String, Option<i64>>,
}

fn normalize_epg_key(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '_' && *c != '.')
        .flat_map(|c| c.to_lowercase())
        .collect()
}

impl EpgChannelIndex {
    pub fn build(match_keys: &[(i64, Option<String>, String, i64)]) -> Self {
        let mut by_tvg_id = std::collections::HashMap::new();
        let mut by_normalized = std::collections::HashMap::new();
        // match_keys 按 sort_weight DESC、id ASC：tvg 精确
        // 先到先得；规范化键碰撞不同 id 标 ambiguous。
        fn insert_normalized(
            map: &mut std::collections::HashMap<String, Option<i64>>,
            key: String,
            id: i64,
        ) {
            if key.is_empty() {
                return;
            }
            match map.get(&key) {
                None => {
                    map.insert(key, Some(id));
                }
                Some(Some(existing)) if *existing != id => {
                    map.insert(key, None);
                }
                _ => {}
            }
        }
        for (id, tvg_id, name, _w) in match_keys {
            if let Some(t) = tvg_id {
                by_tvg_id.entry(t.clone()).or_insert(*id);
                insert_normalized(&mut by_normalized, normalize_epg_key(t), *id);
            }
            insert_normalized(&mut by_normalized, normalize_epg_key(name), *id);
        }
        Self {
            by_tvg_id,
            by_normalized,
        }
    }

    /// 映射 > tvg 精确 > 规范化精确。
    pub fn resolve(
        &self,
        mapped: &std::collections::HashMap<String, i64>,
        epg_channel: &str,
    ) -> Option<i64> {
        if epg_channel.trim().is_empty() {
            return None;
        }
        if let Some(id) = mapped.get(epg_channel) {
            return Some(*id);
        }
        if let Some(id) = self.by_tvg_id.get(epg_channel) {
            return Some(*id);
        }
        self.resolve_normalized(epg_channel)
    }

    pub fn resolve_normalized(&self, name: &str) -> Option<i64> {
        let key = normalize_epg_key(name);
        if key.is_empty() {
            return None;
        }
        self.by_normalized.get(&key).copied().flatten()
    }
}

/// m19：EPG 节目 → 频道的匹配优先级（纯函数，可单测；
/// 内部建索引后查表，批量匹配请直接用 `EpgChannelIndex`
/// + 记忆化，见 `import_epg_source`）。
///
/// 优先级：`epg_channel_map` 映射命中，其次 tvg-id 精确命中，
/// 再次规范化（小写去分隔符）name/tvg 精确命中。子串回退
/// 已取消（H-3/低27）。
pub fn resolve_epg_channel(
    mapped: &std::collections::HashMap<String, i64>,
    by_tvg_id: &std::collections::HashMap<String, i64>,
    match_keys: &[(i64, Option<String>, String, i64)],
    epg_channel: &str,
) -> Option<i64> {
    if epg_channel.trim().is_empty() {
        return None;
    }
    if let Some(id) = mapped.get(epg_channel) {
        return Some(*id);
    }
    if let Some(id) = by_tvg_id.get(epg_channel) {
        return Some(*id);
    }
    EpgChannelIndex::build(match_keys).resolve_normalized(epg_channel)
}

/// 失败退避档位表（§7.3 第 9 步）：连续失败 0/1/2/3+ 次 → 60/300/1800/7200 秒。
/// 实际进档由 `Worker::backoff_for` 按连续失败计数取档；计数以 `sync_log`
/// 为准持久化，内存只是缓存（M18）。
pub const BACKOFF_STEPS_SEC: [i64; 4] = [60, 300, 1800, 7200];

/// C35-L1：连续失败次数（含本次）→ 退避秒数，首败 60 秒。
fn backoff_secs(failures: u32) -> i64 {
    match failures {
        0 | 1 => BACKOFF_STEPS_SEC[0],
        2 => BACKOFF_STEPS_SEC[1],
        3 => BACKOFF_STEPS_SEC[2],
        _ => BACKOFF_STEPS_SEC[3],
    }
}

/// 远程拉取的单响应上限（§7.1：订阅与 EPG 均为 20 MB；本地上传不限大小，
/// 不走这条路）。边读边累计，超限立即断流（M4）。
pub const FETCH_MAX_BYTES: usize = 20 * 1024 * 1024;

/// H-7（v0.1.20）：单源拉取总预算——连接 5s + 读空闲 30s 之外
/// 再加宽松总时限。慢滴流（每 29 秒滴 1 字节）此前可无限挂住
/// 整轮 worker、永不失败永不退避；现在超时即 Err，订阅源走
/// 既有失败退避、EPG 标 failed、logo 保留直链。20MB 上限在
/// 30 分钟内只需约 11KB/s，正常慢源不受影响。
pub const FETCH_TOTAL_BUDGET: StdDuration = StdDuration::from_secs(30 * 60);
/// 单张台标拉取总预算。C35-M6：60→30 秒——前 4 张慢台标
/// 不再吃光 120 秒批预算，批内至少轮转多波。
pub const LOGO_FETCH_BUDGET: StdDuration = StdDuration::from_secs(30);
/// 健康探测（取前 1KB）总预算。
pub const PROBE_FETCH_BUDGET: StdDuration = StdDuration::from_secs(60);

/// 一次带总预算拉取的结果（非 2xx 时不读 body，`bytes` 为空）。
#[derive(Debug)]
struct Fetched {
    status: reqwest::StatusCode,
    content_type: Option<String>,
    bytes: Vec<u8>,
}

/// C42-M5：拉取类别——台标解压走独立许可，不与源/EPG
/// 抢全局 parse 许可（2）。
#[derive(Clone, Copy, PartialEq, Eq)]
enum FetchKind {
    Normal,
    Logo,
}

/// C42-M5：台标解压独立信号量（4，与台标批并发同宽）；
/// 等待受拉取预算约束，超时报 parse busy（不计 attempts）。
async fn acquire_logo_decompress_permit(
    budget: StdDuration,
) -> anyhow::Result<tokio::sync::OwnedSemaphorePermit> {
    static SEM: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    let sem = SEM
        .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(4)))
        .clone();
    match tokio::time::timeout(budget, sem.acquire_owned()).await {
        Ok(Ok(p)) => Ok(p),
        _ => anyhow::bail!("parse busy (logo decompress wait timeout)"),
    }
}

/// H-7：`fetch_checked`（逐跳 SSRF 校验+固定 IP）+ `read_capped`
/// 全程套总预算超时；超时丢弃 future 关闭连接并返回 Err。
async fn fetch_capped_with_budget(
    method: reqwest::Method,
    url: &str,
    headers: Option<&serde_json::Map<String, serde_json::Value>>,
    limit: usize,
    budget: StdDuration,
) -> anyhow::Result<Fetched> {
    fetch_capped_with_budget_kind(method, url, headers, limit, budget, FetchKind::Normal).await
}

async fn fetch_capped_with_budget_kind(
    method: reqwest::Method,
    url: &str,
    headers: Option<&serde_json::Map<String, serde_json::Value>>,
    limit: usize,
    budget: StdDuration,
    kind: FetchKind,
) -> anyhow::Result<Fetched> {
    let fetch_deadline = std::time::Instant::now() + budget;
    let fetch = async move {
        let resp = Worker::fetch_checked(method, url, headers).await?;
        let status = resp.status();
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.to_string());
        // C37-L2：多条 Content-Encoding 头合并（旧版只读首条）。
        let content_encoding = {
            let joined = resp
                .headers()
                .get_all(reqwest::header::CONTENT_ENCODING)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .collect::<Vec<_>>()
                .join(",");
            (!joined.is_empty()).then_some(joined)
        };
        let raw_bytes = if status.is_success() {
            read_capped(resp, limit).await?
        } else {
            Vec::new()
        };
        // C32-L8：Content-Encoding 解压（deflate/gzip
        // 链）；br 明确失败（已声明只接受 gzip/deflate）。
        // C35-M4：解压占解析许可且带 deadline 自检——外层
        // 总预算 timeout 弃任务后不留僵尸占线程/许可。
        // C37-M4：identity/空编码不占解析许可、不进 blocking
        // （旧版只要有 Content-Encoding 头就取许可，identity
        // 也排队并可能 busy 误杀整源）。
        // C45-L12：非 2xx 不解压空体——旧版带
        // Content-Encoding 的错误页报解压失败掩盖真实
        // HTTP 状态。
        let needs_decompress = status.is_success()
            && content_encoding.as_deref().is_some_and(|enc| {
                enc.split(',')
                    .map(|t| t.trim())
                    .any(|t| !t.is_empty() && !t.eq_ignore_ascii_case("identity"))
            });
        let bytes = match content_encoding.as_deref() {
            _ if !needs_decompress => raw_bytes,
            None => raw_bytes,
            Some(enc) => {
                let enc = enc.to_string();
                // C42-M5：台标独立许可 + 解压上限=台标上限
                // （5MB，旧版 64MB 解压完才在上传段被拒）；
                // 源/EPG 仍全局 parse 许可 + 64MB 上限。
                let (permit, cap) = match kind {
                    FetchKind::Logo => {
                        let remaining =
                            fetch_deadline.saturating_duration_since(std::time::Instant::now());
                        (acquire_logo_decompress_permit(remaining).await?, limit)
                    }
                    FetchKind::Normal => (acquire_parse_permit().await?, EPG_GUNZIP_MAX_BYTES),
                };
                let deadline = fetch_deadline;
                tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    decompress_content_encoding_capped(raw_bytes, &enc, Some(deadline), cap)
                })
                .await
                .map_err(|e| anyhow::anyhow!("decompress task failed: {e}"))??
            }
        };
        Ok::<Fetched, anyhow::Error>(Fetched {
            status,
            content_type,
            bytes,
        })
    };
    match tokio::time::timeout(budget, fetch).await {
        Ok(result) => result,
        Err(_) => anyhow::bail!(
            "fetch total budget exceeded ({}s): {}",
            budget.as_secs(),
            redact_url_for_log(url)
        ),
    }
}

/// C32-L8：按 Content-Encoding 逆序链式解压，解压后
/// 上限 64MB（与 EPG gunzip 上限一致）。
#[cfg(test)]
fn decompress_content_encoding(
    bytes: Vec<u8>,
    encoding: &str,
    deadline: Option<std::time::Instant>,
) -> anyhow::Result<Vec<u8>> {
    decompress_content_encoding_capped(bytes, encoding, deadline, EPG_GUNZIP_MAX_BYTES)
}

fn decompress_content_encoding_capped(
    bytes: Vec<u8>,
    encoding: &str,
    deadline: Option<std::time::Instant>,
    cap: usize,
) -> anyhow::Result<Vec<u8>> {
    use std::io::Read as _;
    let tokens: Vec<String> = encoding
        .split(',')
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty() && t != "identity")
        .collect();
    // C35-M4：编码链层数上限 3，嵌套解压不再无界放大。
    if tokens.len() > 3 {
        anyhow::bail!("content-encoding chain too deep ({} layers)", tokens.len());
    }
    // C35-M4：分块解压查 deadline，弃任务后主动退出。
    fn read_capped_deadline(
        mut r: Box<dyn std::io::Read + '_>,
        deadline: Option<std::time::Instant>,
        cap: usize,
    ) -> anyhow::Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            if deadline.is_some_and(|d| std::time::Instant::now() > d) {
                anyhow::bail!("decompress deadline exceeded");
            }
            let n = r.read(&mut buf)?;
            if n == 0 {
                break;
            }
            if out.len() + n > cap {
                anyhow::bail!("decompressed payload too large");
            }
            out.extend_from_slice(&buf[..n]);
        }
        Ok(out)
    }
    let mut cur = bytes;
    for token in tokens.iter().rev() {
        let out = match token.as_str() {
            "gzip" | "x-gzip" => read_capped_deadline(
                Box::new(flate2::read::MultiGzDecoder::new(&cur[..])),
                deadline,
                cap,
            )?,
            "deflate" => {
                // zlib 包装优先，失败回退 raw deflate；deadline
                // 超限不回退重试。
                match read_capped_deadline(
                    Box::new(flate2::read::ZlibDecoder::new(&cur[..])),
                    deadline,
                    cap,
                ) {
                    Ok(out) => out,
                    Err(e) => {
                        // C37-L2：超限/deadline 不回退 raw 重解。
                        if deadline.is_some_and(|d| std::time::Instant::now() > d)
                            || e.to_string().contains("too large")
                        {
                            return Err(e);
                        }
                        read_capped_deadline(
                            Box::new(flate2::read::DeflateDecoder::new(&cur[..])),
                            deadline,
                            cap,
                        )?
                    }
                }
            }
            other => anyhow::bail!("unsupported content-encoding: {other}"),
        };
        cur = out;
    }
    Ok(cur)
}

/// 订阅/EPG 拉取：默认总预算 `FETCH_TOTAL_BUDGET`。
async fn fetch_capped(
    method: reqwest::Method,
    url: &str,
    headers: Option<&serde_json::Map<String, serde_json::Value>>,
    limit: usize,
) -> anyhow::Result<Fetched> {
    fetch_capped_with_budget(method, url, headers, limit, FETCH_TOTAL_BUDGET).await
}

/// 流式读响应体，累计超 `limit` 立即报错中断，不继续消费上游。
async fn read_capped(resp: reqwest::Response, limit: usize) -> anyhow::Result<Vec<u8>> {
    use futures_util::StreamExt;
    let mut buf = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if buf.len() + chunk.len() > limit {
            anyhow::bail!("response too large (max {limit} bytes)");
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// 起一个本地 HTTP stub：每个连接读到请求头结束（`\r\n\r\n`）后
    /// 回固定响应并关闭连接。返回监听地址。
    async fn spawn_stub(ip: std::net::IpAddr, response: String) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind((ip, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let response = response.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let mut req = Vec::new();
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                req.extend_from_slice(&buf[..n]);
                                if req.windows(4).any(|w| w == b"\r\n\r\n") {
                                    break;
                                }
                            }
                        }
                    }
                    let _ = sock.write_all(response.as_bytes()).await;
                });
            }
        });
        addr
    }

    fn http_ok(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        )
    }

    /// 进程环境变量（代理开关/NO_PROXY）是全局共享的：改动它们的测试
    /// 必须串行，否则一个测试恢复环境变量会关掉另一个正在跑的测试的
    /// 开关（M-E 回归测试引入第二个 `TestSwitchGuard` 使用方后，
    /// `fetch_checked_loopback_redirect_and_switch` 在 ① 即报
    /// "url host is private"，实测撞上）。持锁的测试全程独占环境变量。
    static ENV_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// 测试开关的 RAII 守卫：`IPTV_TEST_ALLOW_PRIVATE_UPSTREAMS` 是进
    /// 程环境变量，测试 panic 时也要恢复，避免污染同进程其他测试。
    struct TestSwitchGuard {
        prev: Option<String>,
    }

    impl TestSwitchGuard {
        fn set() -> Self {
            let prev = std::env::var("IPTV_TEST_ALLOW_PRIVATE_UPSTREAMS").ok();
            std::env::set_var("IPTV_TEST_ALLOW_PRIVATE_UPSTREAMS", "1");
            Self { prev }
        }
    }

    impl Drop for TestSwitchGuard {
        fn drop(&mut self) {
            match &self.prev {
                Some(v) => std::env::set_var("IPTV_TEST_ALLOW_PRIVATE_UPSTREAMS", v),
                None => std::env::remove_var("IPTV_TEST_ALLOW_PRIVATE_UPSTREAMS"),
            }
        }
    }

    /// 把域名追加进 `NO_PROXY`/`no_proxy` 的 RAII 守卫（只追加已有
    /// 值、不替换，drop 时恢复原值）。reqwest 在 `Client::build` 时
    /// 读代理环境变量，守卫须在建客户端之前生效。
    struct NoProxyGuard {
        prev_upper: Option<String>,
        prev_lower: Option<String>,
    }

    impl NoProxyGuard {
        fn append(domain: &str) -> Self {
            let prev_upper = std::env::var("NO_PROXY").ok();
            let prev_lower = std::env::var("no_proxy").ok();
            let add = |prev: &Option<String>| match prev {
                Some(v) if !v.is_empty() => format!("{v},{domain}"),
                _ => domain.to_string(),
            };
            std::env::set_var("NO_PROXY", add(&prev_upper));
            std::env::set_var("no_proxy", add(&prev_lower));
            Self {
                prev_upper,
                prev_lower,
            }
        }
    }

    impl Drop for NoProxyGuard {
        fn drop(&mut self) {
            match &self.prev_upper {
                Some(v) => std::env::set_var("NO_PROXY", v),
                None => std::env::remove_var("NO_PROXY"),
            }
            match &self.prev_lower {
                Some(v) => std::env::set_var("no_proxy", v),
                None => std::env::remove_var("no_proxy"),
            }
        }
    }

    /// N2 核心行为：固定后的客户端实际连向校验过的 IP。
    /// `pinned.test` 在 DNS 里不存在（沙箱 DNS 也解析不到它）：未经
    /// 固定的请求必然失败；固定到回环 stub 的 IP 后，请求必须打到
    /// 本地 stub 并返回其响应——证明 `ClientBuilder::resolve` 的覆盖
    /// 真的生效，而不是又走了一次 DNS。
    /// 注意：沙箱设了出口代理环境变量（`http_proxy` 等），reqwest
    /// 默认会走代理——`pinned.test` 不在 `NO_PROXY` 里时请求根本到
    /// 不了本地 stub。测试内把该域名追加进 `NO_PROXY`/`no_proxy`
    /// （只追加、不替换已有项，同进程并行的其他测试不受影响）。
    #[tokio::test]
    async fn pinned_client_connects_to_validated_ip() {
        let _env = ENV_TEST_LOCK.lock().await;
        let _no_proxy = NoProxyGuard::append("pinned.test");
        let loopback = std::net::IpAddr::from([127, 0, 0, 1]);
        let addr = spawn_stub(loopback, http_ok("pinned-ok")).await;
        let url = reqwest::Url::parse(&format!("http://pinned.test:{}/x", addr.port())).unwrap();
        let client = pinned_client(&url, addr.ip());
        let resp = client.get(url).send().await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "pinned-ok");
    }

    /// M-E 回归测试用的最小 CONNECT 代理 stub：监听回环地址；收到
    /// `CONNECT host:port` 后记下目标、回 `200` 并把字节流中继到真实
    /// 目标（于是即使同进程并行测试的请求误走本代理也能正常完成，
    /// 只影响 CONNECT 记录的断言本身）。
    async fn spawn_connect_recorder() -> (std::net::SocketAddr, Arc<std::sync::Mutex<Vec<String>>>)
    {
        let listener = tokio::net::TcpListener::bind((std::net::IpAddr::from([127, 0, 0, 1]), 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let targets: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = targets.clone();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let seen = seen.clone();
                tokio::spawn(async move {
                    handle_proxy_conn(sock, seen).await;
                });
            }
        });
        (addr, targets)
    }

    async fn handle_proxy_conn(
        mut sock: tokio::net::TcpStream,
        seen: Arc<std::sync::Mutex<Vec<String>>>,
    ) {
        let mut buf = [0u8; 4096];
        let mut req = Vec::new();
        loop {
            match sock.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    req.extend_from_slice(&buf[..n]);
                    if req.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
            }
        }
        let text = String::from_utf8_lossy(&req);
        let first = text.lines().next().unwrap_or("");
        let mut parts = first.split_whitespace();
        if parts.next() != Some("CONNECT") {
            // 非 CONNECT（绝对形式 GET 等）：直接关闭，调用方会报错。
            return;
        }
        let Some(target) = parts.next().map(|s| s.to_string()) else {
            return;
        };
        seen.lock().unwrap().push(target.clone());
        let Ok(mut upstream) = tokio::net::TcpStream::connect(target.as_str()).await else {
            let _ = sock
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return;
        };
        if sock
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }
        let _ = tokio::io::copy_bidirectional(&mut sock, &mut upstream).await;
    }

    /// M-E 回归测试用的代理环境守卫：把 `http_proxy`/`https_proxy`
    ///（大小写与 `ALL_PROXY`）指向记录 CONNECT 的 stub，并把 `NO_PROXY`
    /// 置空（沙箱默认 `NO_PROXY` 含 127.0.0.1，否则回环目标会绕过代理、
    /// 测不到 CONNECT）。drop 时恢复原值。
    struct HttpProxyGuard {
        prev: Vec<(&'static str, Option<String>)>,
    }

    impl HttpProxyGuard {
        fn set(proxy_addr: std::net::SocketAddr) -> Self {
            const KEYS: [&str; 8] = [
                "http_proxy",
                "https_proxy",
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
                "all_proxy",
                "NO_PROXY",
                "no_proxy",
            ];
            let proxy_url = format!("http://127.0.0.1:{}/", proxy_addr.port());
            let mut prev = Vec::new();
            for k in KEYS {
                prev.push((k, std::env::var(k).ok()));
                let v = if k == "NO_PROXY" || k == "no_proxy" {
                    String::new()
                } else {
                    proxy_url.clone()
                };
                std::env::set_var(k, v);
            }
            Self { prev }
        }
    }

    impl Drop for HttpProxyGuard {
        fn drop(&mut self) {
            for (k, v) in &self.prev {
                match v {
                    Some(v) => std::env::set_var(k, v),
                    None => std::env::remove_var(k),
                }
            }
        }
    }

    /// M-E 回归：`http_proxy` 已设置时，pinned client 仍直连校验过的 IP，
    /// 不向代理发 `CONNECT <原主机名>`。用 `fetch_checked` 走订阅拉取
    /// 全程（解析+校验+固定+发送），目标为回环 stub；代理 stub 记录
    /// CONNECT 目标并中继——修复前会记录到 `CONNECT 127.0.0.1:<port>`，
    /// 修复后记录为空且响应仍为直连 stub 的内容。
    #[tokio::test]
    async fn pinned_client_ignores_http_proxy() {
        let _env = ENV_TEST_LOCK.lock().await;
        let _switch = TestSwitchGuard::set();
        let v4 = std::net::IpAddr::from([127, 0, 0, 1]);
        let stub = spawn_stub(v4, http_ok("fetch-ok")).await;
        let (proxy_addr, connects) = spawn_connect_recorder().await;
        let _proxy = HttpProxyGuard::set(proxy_addr);
        let url = format!("http://127.0.0.1:{}/x.m3u", stub.port());
        let resp = Worker::fetch_checked(reqwest::Method::GET, &url, None)
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "fetch-ok");
        // 直连断言：代理 stub 全程未收到发往本目标的 CONNECT。
        let target = format!("127.0.0.1:{}", stub.port());
        let seen = connects.lock().unwrap();
        assert!(
            !seen.iter().any(|t| t == &target),
            "pinned client must connect directly, but proxy saw CONNECT: {seen:?}"
        );
    }

    /// N2 接线：`fetch_checked` 走“解析+校验+固定”全程，且开关语义
    /// 不变。同一测试函数内顺序执行各阶段，避免多测试并行改进程环境
    /// 变量竞态：① 开关开时回环拉取成功；② IPv6 回环同样成功；
    /// ③ 302 重定向逐跳重新固定，终点响应可达；④ 开关关时回环被拒。
    #[tokio::test]
    async fn fetch_checked_loopback_redirect_and_switch() {
        let _env = ENV_TEST_LOCK.lock().await;
        let v4 = std::net::IpAddr::from([127, 0, 0, 1]);
        let v6 = std::net::IpAddr::from([0, 0, 0, 0, 0, 0, 0, 1]);
        let _guard = TestSwitchGuard::set();

        // ① 回环 v4 拉取成功。
        let addr = spawn_stub(v4, http_ok("fetch-ok")).await;
        let url = format!("http://127.0.0.1:{}/x.m3u", addr.port());
        let resp = Worker::fetch_checked(reqwest::Method::GET, &url, None)
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "fetch-ok");

        // ② 回环 v6（字面 IPv6）拉取成功。
        let addr6 = spawn_stub(v6, http_ok("fetch-ok-v6")).await;
        let url6 = format!("http://[::1]:{}/x.m3u", addr6.port());
        let resp = Worker::fetch_checked(reqwest::Method::GET, &url6, None)
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "fetch-ok-v6");

        // ③ 302 跳到另一回环端口：每跳重新解析+校验+固定，终点可达。
        let final_addr = spawn_stub(v4, http_ok("redirect-ok")).await;
        let redirect = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{}/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            final_addr.port()
        );
        let redirect_addr = spawn_stub(v4, redirect).await;
        let url = format!("http://127.0.0.1:{}/start", redirect_addr.port());
        let resp = Worker::fetch_checked(reqwest::Method::GET, &url, None)
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "redirect-ok");

        // ④ 开关关时回环必须被拒（开关只放行 IP 段，关掉即恢复拦截）。
        drop(_guard);
        assert!(Worker::fetch_checked(reqwest::Method::GET, &url, None)
            .await
            .is_err());
    }

    /// m21：cron 表达式可解析、调度器装配后任务真的触发。
    /// 1 秒一档的计数任务在 2.5 秒内至少触发一次；`WORKER_CRON_SCHEDULE`
    ///（15 秒档）本身也要能建成 Job（表达式合法）。
    #[tokio::test]
    async fn cron_scheduler_fires_job() {
        use std::sync::atomic::AtomicUsize;
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        let mut sched = JobScheduler::new().await.unwrap();
        let job = Job::new_async("*/1 * * * * *", move |_uuid, _lock| {
            let h = h.clone();
            Box::pin(async move {
                h.fetch_add(1, Ordering::Relaxed);
            })
        })
        .unwrap();
        sched.add(job).await.unwrap();
        sched.start().await.unwrap();
        tokio::time::sleep(StdDuration::from_millis(2500)).await;
        sched.shutdown().await.unwrap();
        assert!(
            hits.load(Ordering::Relaxed) >= 1,
            "1s cron job should have fired at least once in 2.5s"
        );
        // 生产表达式本身必须合法（只建 Job，不启动）。
        assert!(
            Job::new_async(WORKER_CRON_SCHEDULE, |_uuid, _lock| Box::pin(async move {})).is_ok()
        );
    }

    static WORKER_TEST_DB_COUNTER: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(0);

    /// m21：`build_scheduler_with` 装配出的调度器真的驱动 `run_once`。
    /// 空库（无源/无 EPG）上一轮是空操作但必须成功完成并计轮数。
    #[tokio::test]
    async fn scheduler_drives_run_once() {
        let n = WORKER_TEST_DB_COUNTER.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("iptv-worker-test-{}-{n}.db", std::process::id()));
        let url = format!("sqlite://{}?mode=rwc", path.display());
        let store = Arc::new(
            iptv_store::Store::connect(&url)
                .await
                .expect("Store::connect"),
        );
        store.migrate().await.expect("migrate");
        let worker = Worker::new(store);
        let mut sched = worker
            .build_scheduler_with("*/1 * * * * *")
            .await
            .expect("build_scheduler_with");
        sched.start().await.expect("scheduler start");
        tokio::time::sleep(StdDuration::from_millis(2500)).await;
        sched.shutdown().await.expect("scheduler shutdown");
        let rounds = worker.rounds_completed();
        let _ = std::fs::remove_file(&path);
        assert!(
            rounds >= 1,
            "scheduler should have driven run_once at least once in 2.5s, got {rounds}"
        );
    }

    /// 建一个空库 Worker（无源/无 EPG）：一轮是空操作但必须成功。
    /// 返回 worker 与库文件路径（调用方在测试末尾删文件）。
    async fn empty_worker() -> (Worker, std::path::PathBuf) {
        let n = WORKER_TEST_DB_COUNTER.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("iptv-worker-test-{}-{n}.db", std::process::id()));
        let url = format!("sqlite://{}?mode=rwc", path.display());
        let store = Arc::new(
            iptv_store::Store::connect(&url)
                .await
                .expect("Store::connect"),
        );
        store.migrate().await.expect("migrate");
        (Worker::new(store), path)
    }

    /// M-N：log_retention_days 读侧 1..=3650 外回退 90 天。
    #[test]
    fn log_retention_days_falls_back_to_default() {
        assert_eq!(log_retention_duration(90), Duration::days(90));
        assert_eq!(log_retention_duration(1), Duration::days(1));
        assert_eq!(log_retention_duration(3650), Duration::days(3650));
        assert_eq!(log_retention_duration(0), Duration::days(90));
        assert_eq!(log_retention_duration(-1), Duration::days(90));
        assert_eq!(log_retention_duration(3651), Duration::days(90));
        assert_eq!(log_retention_duration(i64::MAX), Duration::days(90));
    }

    /// v0.1.20：audit_retention_days 读侧 1..=3650 外回退 180 天
    /// （与 log_retention_days 同款，不再 max(1) 删绝大部分审计）。
    #[test]
    fn audit_retention_days_falls_back_to_default() {
        assert_eq!(audit_retention_duration(180), Duration::days(180));
        assert_eq!(audit_retention_duration(1), Duration::days(1));
        assert_eq!(audit_retention_duration(3650), Duration::days(3650));
        assert_eq!(audit_retention_duration(0), Duration::days(180));
        assert_eq!(audit_retention_duration(-30), Duration::days(180));
        assert_eq!(audit_retention_duration(3651), Duration::days(180));
        assert_eq!(audit_retention_duration(i64::MAX), Duration::days(180));
    }

    /// H-7：慢滴流（每 200ms 滴 2 字节、总时长远超预算）被总
    /// 预算截断返回 Err，而不是靠 30s 读空闲超时无限挂住；
    /// 预算内正常响应不受影响。
    #[tokio::test]
    async fn fetch_capped_total_budget_cuts_slow_drip() {
        let _env = ENV_TEST_LOCK.lock().await;
        let _switch = TestSwitchGuard::set();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nab",
                        )
                        .await;
                    for _ in 0..49 {
                        tokio::time::sleep(StdDuration::from_millis(200)).await;
                        if sock.write_all(b"cd").await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        let url = format!("http://127.0.0.1:{}/x.m3u", addr.port());
        let started = std::time::Instant::now();
        let err = fetch_capped_with_budget(
            reqwest::Method::GET,
            &url,
            None,
            FETCH_MAX_BYTES,
            StdDuration::from_millis(600),
        )
        .await
        .expect_err("slow drip must exceed total budget");
        assert!(
            err.to_string().contains("total budget"),
            "unexpected error: {err:#}"
        );
        assert!(
            started.elapsed() < StdDuration::from_secs(3),
            "budget must cut the drip promptly, took {:?}",
            started.elapsed()
        );
        // 预算足够时同一滴流的短响应正常返回（stub 固定响应）。
        let stub = spawn_stub(std::net::IpAddr::from([127, 0, 0, 1]), http_ok("fetch-ok")).await;
        let fetched = fetch_capped_with_budget(
            reqwest::Method::GET,
            &format!("http://127.0.0.1:{}/x.m3u", stub.port()),
            None,
            FETCH_MAX_BYTES,
            StdDuration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(fetched.status, 200);
        assert_eq!(fetched.bytes, b"fetch-ok");
    }

    /// M-D：EPG 后台心跳续租——认领后把 sync_claimed_at 拨旧到
    /// 陈旧窗口外，短间隔心跳应把它刷回现在（长单步不被接管）。
    #[tokio::test]
    async fn epg_claim_background_heartbeat_renews() {
        let (worker, path) = empty_worker().await;
        let store = worker.store.clone();
        let src = store
            .create_epg_source("epg-hb", "https://example.com/epg.xml")
            .await
            .unwrap();
        let (claimed, token) = store.claim_epg_source_sync(src.id).await.unwrap();
        assert!(claimed);
        let token = token.unwrap();
        // 拨旧认领时间（模拟长单步已跑很久）。
        let old = Utc::now().timestamp() - 1000;
        sqlx::query("UPDATE epg_source SET sync_claimed_at = ? WHERE id = ?")
            .bind(old)
            .bind(src.id)
            .execute(store.pool())
            .await
            .unwrap();
        let token_lost = Arc::new(AtomicBool::new(false));
        let handle = spawn_claim_heartbeat_every(
            store.clone(),
            src.id,
            token,
            ClaimHeartbeatKind::Epg,
            token_lost.clone(),
            StdDuration::from_millis(50),
        );
        tokio::time::sleep(StdDuration::from_millis(220)).await;
        handle.abort();
        assert!(!token_lost.load(Ordering::SeqCst));
        let claimed_at: Option<i64> =
            sqlx::query_scalar("SELECT sync_claimed_at FROM epg_source WHERE id = ?")
                .bind(src.id)
                .fetch_one(store.pool())
                .await
                .unwrap();
        assert!(
            claimed_at.unwrap() > old + 900,
            "heartbeat must renew sync_claimed_at, got {claimed_at:?}"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// M-H：pinned client 读空闲超时而非总超时——慢速滴流（每
    /// 300ms 一块、总时长超过读超时）仍能读完。
    #[tokio::test]
    async fn pinned_client_read_timeout_is_idle_not_total() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nab",
                    )
                    .await;
                for chunk in [&b"cd"[..], &b"ef"[..]] {
                    tokio::time::sleep(StdDuration::from_millis(300)).await;
                    let _ = sock.write_all(chunk).await;
                }
            }
        });
        let url = reqwest::Url::parse(&format!("http://127.0.0.1:{}/x.m3u", addr.port())).unwrap();
        let client = pinned_client_with_timeouts(
            &url,
            std::net::IpAddr::from([127, 0, 0, 1]),
            StdDuration::from_secs(5),
            StdDuration::from_millis(450),
        );
        let started = std::time::Instant::now();
        let body = client.get(url).send().await.unwrap().text().await.unwrap();
        assert_eq!(body, "abcdef");
        assert!(
            started.elapsed() > StdDuration::from_millis(450),
            "total time exceeds read timeout yet succeeds (idle semantics)"
        );
    }

    /// N6 故障注入：`run_once_inner` 强制 panic 后，`run_once` 返回 Err
    /// 而不是把 panic 抛给调用方；`round_running` 已复位，下一轮仍能
    /// 正常跑完并计轮数。
    #[tokio::test]
    async fn round_recovers_after_panic_in_run_once_inner() {
        let (worker, path) = empty_worker().await;
        worker.inject_panic_once();
        let r = worker.run_once().await;
        assert!(r.is_err(), "panicking round should report Err, got {r:?}");
        assert!(
            !worker.round_running.load(Ordering::SeqCst),
            "round_running must reset after panic"
        );
        assert_eq!(worker.rounds_completed(), 0);
        let r2 = worker.run_once().await;
        assert!(r2.is_ok(), "next round after panic must still run: {r2:?}");
        assert_eq!(worker.rounds_completed(), 1);
        assert_eq!(worker.consecutive_skips(), 0);
        let _ = std::fs::remove_file(&path);
    }

    /// N6：连续跳过计数与阈值告警。把 `round_running` 置 true 模拟上一轮
    /// 未完，连调 `SKIP_ALERT_THRESHOLD` 次 `run_once` 均跳过；达到阈值
    /// 计一次告警；放开标志后下一轮正常跑，连续跳过清零。
    #[tokio::test]
    async fn skipped_rounds_count_and_alert_threshold() {
        let (worker, path) = empty_worker().await;
        worker.round_running.store(true, Ordering::SeqCst);
        for _ in 0..SKIP_ALERT_THRESHOLD {
            assert!(worker.run_once().await.is_ok());
        }
        assert_eq!(worker.rounds_skipped(), SKIP_ALERT_THRESHOLD);
        assert_eq!(worker.consecutive_skips(), SKIP_ALERT_THRESHOLD);
        assert_eq!(worker.skip_alerts(), 1);
        worker.round_running.store(false, Ordering::SeqCst);
        assert!(worker.run_once().await.is_ok());
        assert_eq!(worker.rounds_completed(), 1);
        assert_eq!(worker.consecutive_skips(), 0);
        assert_eq!(worker.rounds_skipped(), SKIP_ALERT_THRESHOLD);
        let _ = std::fs::remove_file(&path);
    }

    /// m19：映射命中优先于 tvg-id 精确命中——EPG 频道 `epg.cctv5`
    /// 明明与频道 1 的 tvg-id `cctv5.cn` 不同，映射指到频道 2 就用 2；
    /// 无映射时仍走精确 tvg-id 与名称子串回落。
    #[test]
    fn resolve_epg_channel_prefers_map_over_tvg_id() {
        use std::collections::HashMap;
        let mapped: HashMap<String, i64> = [("epg.cctv5".to_string(), 2)].into_iter().collect();
        let by_tvg_id: HashMap<String, i64> = [("cctv5.cn".to_string(), 1)].into_iter().collect();
        let keys = vec![
            (1, Some("cctv5.cn".to_string()), "CCTV-5".to_string(), 10),
            (2, Some("cctv5b.cn".to_string()), "CCTV-5+".to_string(), 9),
        ];
        // 映射命中：即使 tvg-id 精确命中频道 1，也用映射的频道 2。
        assert_eq!(
            resolve_epg_channel(&mapped, &by_tvg_id, &keys, "epg.cctv5"),
            Some(2)
        );
        // 无映射：精确 tvg-id 命中频道 1。
        assert_eq!(
            resolve_epg_channel(&mapped, &by_tvg_id, &keys, "cctv5.cn"),
            Some(1)
        );
        // 无映射无精确命中：名称子串回落（"CCTV-5" 含 "CCTV-5"）。
        assert_eq!(
            resolve_epg_channel(&HashMap::new(), &by_tvg_id, &keys, "CCTV-5"),
            Some(1)
        );
        // 全无命中：None。
        assert_eq!(
            resolve_epg_channel(&HashMap::new(), &by_tvg_id, &keys, "nope"),
            None
        );
    }
    /// v0.1.17：节流槽——区间内第二次调用不占槽；上次执行超过
    /// 间隔后可再次占槽；每天一次的清理同款逻辑（86400 秒）。
    #[test]
    fn throttle_slot_claims_once_per_interval() {
        let last = AtomicI64::new(0);
        assert!(claim_throttle_slot(&last, 60));
        assert!(!claim_throttle_slot(&last, 60));
        last.store(Utc::now().timestamp() - 61, Ordering::SeqCst);
        assert!(claim_throttle_slot(&last, 60));
        assert!(!claim_throttle_slot(&last, 60));
        let daily = AtomicI64::new(0);
        assert!(claim_throttle_slot(&daily, 86400));
        assert!(!claim_throttle_slot(&daily, 86400));
    }

    /// v0.1.17：单步失败不中断其余步——只让订阅同步一步失败时本轮
    /// 仍 Ok 并计轮数；六步全失败时本轮返回 Err、不计轮数。
    #[tokio::test]
    async fn run_once_step_failure_isolated() {
        let (worker, path) = empty_worker().await;
        worker.fail_step(STEP_SYNC_SOURCES);
        assert!(worker.run_once().await.is_ok());
        assert_eq!(worker.rounds_completed(), 1);
        worker.fail_step(STEP_SYNC_EPG);
        worker.fail_step(STEP_EXPIRE_SESSIONS);
        worker.fail_step(STEP_CLEANUP_AUDIT);
        worker.fail_step(STEP_CLEANUP_EXPIRED);
        worker.fail_step(STEP_MIRROR_LOGOS);
        assert!(worker.run_once().await.is_err());
        assert_eq!(worker.rounds_completed(), 1);
        let _ = std::fs::remove_file(&path);
    }

    /// v0.1.17：清理分频节流——60 秒/每天一次的清理在间隔内再次
    /// 调用时直接返回 Ok 且不推进上次执行时间戳。
    #[tokio::test]
    async fn cleanup_steps_throttled_within_interval() {
        let (worker, path) = empty_worker().await;
        assert_eq!(worker.last_expire_sessions_ts(), 0);
        worker.expire_stale_sessions().await.unwrap();
        let t1 = worker.last_expire_sessions_ts();
        assert!(t1 > 0);
        worker.expire_stale_sessions().await.unwrap();
        assert_eq!(worker.last_expire_sessions_ts(), t1);
        worker.cleanup_audit().await.unwrap();
        let a1 = worker.last_cleanup_audit_ts();
        assert!(a1 > 0);
        worker.cleanup_audit().await.unwrap();
        assert_eq!(worker.last_cleanup_audit_ts(), a1);
        worker.cleanup_expired_records().await.unwrap();
        let e1 = worker.last_cleanup_expired_ts();
        assert!(e1 > 0);
        worker.cleanup_expired_records().await.unwrap();
        assert_eq!(worker.last_cleanup_expired_ts(), e1);
        let _ = std::fs::remove_file(&path);
    }

    /// v0.1.17 认领测试固件：建一个远程订阅源并认领，返回（源 id，token）。
    async fn claim_test_source(store: &Arc<Store>) -> (i64, String) {
        let src = store
            .create_source(&iptv_dto::CreateSourceRequest {
                name: "认领测试源".to_string(),
                url: Some("https://example.com/list.m3u".to_string()),
                sync_interval_sec: Some(3600),
                http_headers: None,
                epg_url: None,
                on_missing: None,
                auto_enable_new: None,
                enabled: Some(true),
            })
            .await
            .unwrap();
        let (claimed, token) = store
            .claim_source_sync_token(src.id, Utc::now() + Duration::seconds(3600))
            .await
            .unwrap();
        assert!(claimed);
        (src.id, token.unwrap())
    }

    /// v0.1.17：把认领行的 `updated_at` 拨旧 `secs_ago` 秒（模拟
    /// 持有者长时间未更新），验证超期后重新认领。仅测试用原始 SQL。
    async fn age_source_claim_row(store: &Arc<Store>, id: i64, secs_ago: i64) {
        let ts = Utc::now().timestamp() - secs_ago;
        sqlx::query("UPDATE playlist_source SET updated_at = ? WHERE id = ?")
            .bind(ts)
            .bind(id)
            .execute(store.pool())
            .await
            .unwrap();
    }

    /// v0.1.17：把 EPG 认领行的 `last_sync_at` 拨旧（陈旧判定用它）。
    async fn age_epg_claim_row(store: &Arc<Store>, id: i64, secs_ago: i64) {
        let ts = Utc::now().timestamp() - secs_ago;
        sqlx::query("UPDATE epg_source SET last_sync_at = ? WHERE id = ?")
            .bind(ts)
            .bind(id)
            .execute(store.pool())
            .await
            .unwrap();
    }

    /// v0.1.17：心跳续租成功（但 store 的 claimed 写回会清掉 token），
    /// 心跳（status="syncing"）保留 token：续租后原 token 仍可完成回写。
    #[tokio::test]
    async fn sync_claim_heartbeat_preserves_token_and_finish_succeeds() {
        let (worker, path) = empty_worker().await;
        let store = worker.store.clone();
        let (id, token) = claim_test_source(&store).await;
        let mut claim =
            SourceSyncClaim::new(store.clone(), id, token.clone(), Duration::seconds(3600));
        // 未到 5 分钟：心跳是空操作。
        claim.maybe_heartbeat().await.unwrap();
        // 强制到 5 分钟后：心跳续租成功，token 保留。
        claim.last_heartbeat = std::time::Instant::now() - StdDuration::from_secs(301);
        claim.maybe_heartbeat().await.unwrap();
        assert_eq!(claim.token, token);
        // 原 token 仍可带条件写回（完成回写会清 token）。
        assert!(store
            .update_source_sync_claimed(
                id,
                &token,
                Utc::now() + Duration::seconds(3600),
                "ok",
                None
            )
            .await
            .unwrap());
        // token 已被完成回写清掉：claim.finish 再写回失败只记日志，
        // 源状态已是 ok。
        claim
            .finish("ok", None, Utc::now() + Duration::seconds(3600))
            .await;
        let src = store
            .list_sources()
            .await
            .unwrap()
            .into_iter()
            .find(|s| s.id == id)
            .unwrap();
        assert_eq!(src.last_status.as_deref(), Some("ok"));
        let _ = std::fs::remove_file(&path);
    }

    /// v0.1.17：token 已失效（被他人/别路写回消耗）时心跳返回 Err，
    /// 调用方须中止同步。
    #[tokio::test]
    async fn sync_claim_token_loss_aborts_heartbeat() {
        let (worker, path) = empty_worker().await;
        let store = worker.store.clone();
        let (id, token) = claim_test_source(&store).await;
        // 模拟 token 失效：该 token 已被一次 claimed 写回消耗掉。
        assert!(store
            .update_source_sync_claimed(
                id,
                &token,
                Utc::now() + Duration::seconds(3600),
                "ok",
                None
            )
            .await
            .unwrap());
        let mut claim = SourceSyncClaim::new(store.clone(), id, token, Duration::seconds(3600));
        claim.last_heartbeat = std::time::Instant::now() - StdDuration::from_secs(301);
        assert!(claim.maybe_heartbeat().await.is_err());
        let _ = std::fs::remove_file(&path);
    }

    /// v0.1.18 H4：认领被他人抢占（token 被换掉）后，旧持有者的
    /// `finish` 不得写回状态（只记 warn）；`maybe_heartbeat` 在
    /// token 丢失时返回 Err，中止同步。
    #[tokio::test]
    async fn stale_claim_holder_does_not_write_back() {
        let (worker, path) = empty_worker().await;
        let store = worker.store.clone();
        let (id, token) = claim_test_source(&store).await;
        let mut claim = SourceSyncClaim::new(store.clone(), id, token, Duration::seconds(3600));
        // 模拟另一持有者抢占：直接把认领 token 换掉。
        sqlx::query("UPDATE playlist_source SET sync_claim_token = 'stolen' WHERE id = ?")
            .bind(id)
            .execute(store.pool())
            .await
            .unwrap();
        // finish 不得覆盖 last_status（仍为认领时的 'syncing'）。
        claim
            .finish("ok", None, Utc::now() + Duration::seconds(3600))
            .await;
        let src = store.get_source(id).await.unwrap().unwrap();
        assert_eq!(src.last_status.as_deref(), Some("syncing"));
        // 心跳检查点：token 已丢即中止（force_heartbeat_due 让它真调库）。
        let mut claim2 = SourceSyncClaim::new(
            store.clone(),
            id,
            "stale-token".to_string(),
            Duration::seconds(3600),
        );
        claim2.force_heartbeat_due();
        let r = claim2.maybe_heartbeat().await;
        assert!(r.is_err(), "heartbeat with stolen token must abort: {r:?}");
        let _ = std::fs::remove_file(&path);
    }

    /// v0.1.17：心跳保留 token，即使认领行被拨旧 901 秒（过 15 分钟
    /// 保护窗口），同一 token 仍可续租并完成回写。
    #[tokio::test]
    async fn sync_claim_reclaims_after_stale_window() {
        let (worker, path) = empty_worker().await;
        let store = worker.store.clone();
        let (id, token) = claim_test_source(&store).await;
        let mut claim =
            SourceSyncClaim::new(store.clone(), id, token.clone(), Duration::seconds(3600));
        claim.last_heartbeat = std::time::Instant::now() - StdDuration::from_secs(301);
        claim.maybe_heartbeat().await.unwrap();
        // 心跳刚把 updated_at 刷成现在：先把它拨旧到 901 秒前，
        // 模拟保护窗口已过、尚无人接管。
        age_source_claim_row(&store, id, 901).await;
        claim.last_heartbeat = std::time::Instant::now() - StdDuration::from_secs(901);
        claim.maybe_heartbeat().await.unwrap();
        assert_eq!(claim.token, token);
        claim
            .finish("ok", None, Utc::now() + Duration::seconds(3600))
            .await;
        let src = store
            .list_sources()
            .await
            .unwrap()
            .into_iter()
            .find(|s| s.id == id)
            .unwrap();
        assert_eq!(src.last_status.as_deref(), Some("ok"));
        let _ = std::fs::remove_file(&path);
    }

    /// v0.1.17：EPG 认领同款——心跳保留 token，原 token 仍可完成回写；
    /// token 失效时心跳返回 Err。
    #[tokio::test]
    async fn epg_claim_heartbeat_and_token_loss() {
        let (worker, path) = empty_worker().await;
        let store = worker.store.clone();
        let epg = store
            .create_epg_source("认领 EPG", "https://example.com/epg.xml")
            .await
            .unwrap();
        let (claimed, token) = store.claim_epg_source_sync(epg.id).await.unwrap();
        assert!(claimed);
        let token = token.unwrap();
        let mut claim = EpgSyncClaim::new(store.clone(), epg.id, token.clone());
        claim.last_heartbeat = std::time::Instant::now() - StdDuration::from_secs(301);
        claim.maybe_heartbeat().await.unwrap();
        assert_eq!(claim.token, token);
        assert!(store
            .update_epg_source_sync_claimed(epg.id, &token, "ok")
            .await
            .unwrap());
        claim.finish("ok").await;
        let src = store
            .list_epg_sources()
            .await
            .unwrap()
            .into_iter()
            .find(|s| s.id == epg.id)
            .unwrap();
        assert_eq!(src.last_status.as_deref(), Some("ok"));

        // token 失效分支：另建一源，token 被消耗后心跳必须 Err。
        let epg2 = store
            .create_epg_source("认领 EPG 2", "https://example.com/epg2.xml")
            .await
            .unwrap();
        let (claimed, token2) = store.claim_epg_source_sync(epg2.id).await.unwrap();
        assert!(claimed);
        let token2 = token2.unwrap();
        assert!(store
            .update_epg_source_sync_claimed(epg2.id, &token2, "ok")
            .await
            .unwrap());
        let mut claim2 = EpgSyncClaim::new(store.clone(), epg2.id, token2);
        claim2.last_heartbeat = std::time::Instant::now() - StdDuration::from_secs(301);
        assert!(claim2.maybe_heartbeat().await.is_err());
        let _ = std::fs::remove_file(&path);
    }

    /// v0.1.17：EPG 认领行拨旧 901 秒后，同一 token 仍可续租并完成回写。
    #[tokio::test]
    async fn epg_claim_reclaims_after_stale_window() {
        let (worker, path) = empty_worker().await;
        let store = worker.store.clone();
        let epg = store
            .create_epg_source("认领 EPG", "https://example.com/epg.xml")
            .await
            .unwrap();
        let (claimed, token) = store.claim_epg_source_sync(epg.id).await.unwrap();
        assert!(claimed);
        let token = token.unwrap();
        let mut claim = EpgSyncClaim::new(store.clone(), epg.id, token.clone());
        claim.last_heartbeat = std::time::Instant::now() - StdDuration::from_secs(301);
        claim.maybe_heartbeat().await.unwrap();
        age_epg_claim_row(&store, epg.id, 901).await;
        claim.last_heartbeat = std::time::Instant::now() - StdDuration::from_secs(901);
        claim.maybe_heartbeat().await.unwrap();
        assert_eq!(claim.token, token);
        claim.finish("ok").await;
        let src = store
            .list_epg_sources()
            .await
            .unwrap()
            .into_iter()
            .find(|s| s.id == epg.id)
            .unwrap();
        assert_eq!(src.last_status.as_deref(), Some("ok"));
        let _ = std::fs::remove_file(&path);
    }

    /// v0.1.17：`sync_source_inner` 在拉取完成后先条件心跳——token
    /// 已失效时在入库前中止，不写任何频道。
    #[tokio::test]
    async fn sync_source_inner_aborts_on_lost_token() {
        let _env = ENV_TEST_LOCK.lock().await;
        let _switch = TestSwitchGuard::set();
        let (worker, path) = empty_worker().await;
        let store = worker.store.clone();
        let v4 = std::net::IpAddr::from([127, 0, 0, 1]);
        let m3u = "#EXTM3U\n#EXTINF:-1,CCTV-1\nhttp://example.com/1.m3u8\n";
        let addr = spawn_stub(v4, http_ok(m3u)).await;
        let url = format!("http://127.0.0.1:{}/list.m3u", addr.port());
        let src = store
            .create_source(&iptv_dto::CreateSourceRequest {
                name: "内层中止源".to_string(),
                url: Some(url.clone()),
                sync_interval_sec: Some(3600),
                http_headers: None,
                epg_url: None,
                on_missing: None,
                auto_enable_new: None,
                enabled: Some(true),
            })
            .await
            .unwrap();
        let (claimed, token) = store
            .claim_source_sync_token(src.id, Utc::now() + Duration::seconds(3600))
            .await
            .unwrap();
        assert!(claimed);
        let token = token.unwrap();
        // 模拟 token 失效：该 token 已被一次 claimed 写回消耗掉。
        assert!(store
            .update_source_sync_claimed(
                src.id,
                &token,
                Utc::now() + Duration::seconds(3600),
                "ok",
                None
            )
            .await
            .unwrap());
        let mut claim = SourceSyncClaim::new(store.clone(), src.id, token, Duration::seconds(3600));
        claim.last_heartbeat = std::time::Instant::now() - StdDuration::from_secs(301);
        let r = worker.sync_source_inner(&src, &url, &mut claim).await;
        assert!(r.is_err(), "lost token must abort the sync: {r:?}");
        assert_eq!(store.count_channels_for_source(src.id).await.unwrap(), 0);
        let _ = std::fs::remove_file(&path);
    }

    /// v0.1.17：EPG 单源失败不中断整轮——第一个源拉取失败（连接被拒）
    /// 标 failed，第二个源（有效 XMLTV、无匹配频道）仍导入并标 ok，
    /// `sync_due_epg` 本身返回 Ok。
    #[tokio::test]
    async fn sync_due_epg_single_source_failure_does_not_stop_round() {
        let _env = ENV_TEST_LOCK.lock().await;
        let _switch = TestSwitchGuard::set();
        let (worker, path) = empty_worker().await;
        let store = worker.store.clone();
        let bad = store
            .create_epg_source("坏 EPG", "http://127.0.0.1:1/epg.xml")
            .await
            .unwrap();
        let v4 = std::net::IpAddr::from([127, 0, 0, 1]);
        let xmltv = r#"<?xml version="1.0" encoding="UTF-8"?>
<tv>
<channel id="cctv1"><display-name>CCTV-1</display-name></channel>
<programme start="20261210000000 +0000" stop="20261210010000 +0000" channel="cctv1"><title>News</title></programme>
</tv>"#;
        let addr = spawn_stub(v4, http_ok(xmltv)).await;
        let good = store
            .create_epg_source(
                "好 EPG",
                &format!("http://127.0.0.1:{}/epg.xml", addr.port()),
            )
            .await
            .unwrap();
        // 中28（v0.1.26）：零匹配记 failed，故先种一台 tvg-id=cctv1
        // 的频道让好源真匹配上节目、合法标 ok。
        let src = store
            .create_source(&iptv_dto::CreateSourceRequest {
                name: "种频道".to_string(),
                url: Some("https://example.com/list.m3u".to_string()),
                sync_interval_sec: None,
                http_headers: None,
                epg_url: None,
                on_missing: None,
                auto_enable_new: None,
                enabled: Some(true),
            })
            .await
            .unwrap();
        store
            .upsert_channels(
                src.id,
                vec![iptv_m3u::NormalizedChannel {
                    tvg_id: Some("cctv1".to_string()),
                    name: "CCTV-1".to_string(),
                    logo: None,
                    group: None,
                    url: "https://example.com/cctv1.m3u8".to_string(),
                    catchup: None,
                    catchup_source: None,
                    vlc_opts: Vec::new(),
                    kodi_props: Vec::new(),
                }],
            )
            .await
            .unwrap();
        assert!(worker.sync_due_epg().await.is_ok());
        let sources = store.list_epg_sources().await.unwrap();
        let bad_status = sources
            .iter()
            .find(|s| s.id == bad.id)
            .unwrap()
            .last_status
            .clone();
        let good_status = sources
            .iter()
            .find(|s| s.id == good.id)
            .unwrap()
            .last_status
            .clone();
        assert_eq!(bad_status.as_deref(), Some("failed"));
        assert_eq!(good_status.as_deref(), Some("ok"));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn source_sync_guard_and_epg_due() {
        assert!(source_sync_rejection(2900, 0).is_some());
        assert!(source_sync_rejection(0, 0).is_some());
        assert!(source_sync_rejection(2900, 1000).is_some());
        assert!(source_sync_rejection(2900, 1450).is_none());
        assert!(source_sync_rejection(50, 10).is_none());
        assert!(source_sync_rejection(2900, 2900).is_none());
        let now = Utc::now();
        let mk = |last, status: Option<&str>| iptv_dto::EpgSource {
            id: 1,
            name: "e".into(),
            url: "https://example.com/epg.xml".into(),
            last_sync_at: last,
            last_status: status.map(|v| v.to_string()),
        };
        assert!(epg_source_due(&mk(None, None), now));
        assert!(!epg_source_due(
            &mk(Some(now - Duration::hours(5)), Some("ok")),
            now
        ));
        assert!(epg_source_due(
            &mk(Some(now - Duration::hours(7)), Some("ok")),
            now
        ));
        assert!(!epg_source_due(
            &mk(Some(now - Duration::minutes(30)), Some("failed")),
            now
        ));
        assert!(epg_source_due(
            &mk(Some(now - Duration::hours(2)), Some("failed")),
            now
        ));
        // 空 epg_channel 不许子串误配
        let keys = vec![(1, Some("cctv1".to_string()), "CCTV-1".to_string(), 10)];
        assert_eq!(
            resolve_epg_channel(
                &std::collections::HashMap::new(),
                &std::collections::HashMap::new(),
                &keys,
                ""
            ),
            None
        );
    }

    #[test]
    fn parse_busy_and_epg_busy_due() {
        // C37-M4：busy 识别（含 context 链）与 EPG busy 5 分钟到期。
        assert!(is_parse_busy(&anyhow::anyhow!("parse busy (wait timeout)")));
        assert!(is_parse_busy(
            &anyhow::anyhow!("parse busy (too many waiters)").context("sync source")
        ));
        assert!(!is_parse_busy(&anyhow::anyhow!("fetch failed")));
        let now = Utc::now();
        let mut src = iptv_dto::EpgSource {
            id: 1,
            name: "epg".to_string(),
            url: "http://example.com/epg.xml".to_string(),
            last_sync_at: Some(now - Duration::minutes(6)),
            last_status: Some("busy".to_string()),
        };
        assert!(epg_source_due(&src, now));
        src.last_sync_at = Some(now - Duration::minutes(4));
        assert!(!epg_source_due(&src, now));
    }

    #[tokio::test]
    async fn skipped_round_still_runs_cleanup() {
        // C37-M5：round_running 占住时跳过轮次仍跑清理步。
        let (worker, path) = empty_worker().await;
        worker.round_running.store(true, Ordering::SeqCst);
        assert!(worker.run_once().await.is_ok());
        assert_eq!(worker.rounds_skipped(), 1);
        assert!(worker.last_expire_sessions_ts() > 0);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn logo_queue_merges_and_caps() {
        // C37-M2/L6：同 URL 合并去重，队列保留待下轮消费。
        let (worker, path) = empty_worker().await;
        worker.enqueue_logos(vec![
            ("http://example.com/a.png".to_string(), vec![1, 2]),
            ("http://example.com/a.png".to_string(), vec![2, 3]),
            ("http://example.com/b.png".to_string(), vec![4]),
        ]);
        {
            let queue = worker.pending_logos.lock().unwrap();
            assert_eq!(queue.len(), 2);
            assert_eq!(queue[0].ids, vec![1, 2, 3]);
        }
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn logo_enqueue_no_merge_into_attempted_or_exempt() {
        // C45-L1：新 id 不并入 attempts>0 / writeback
        // 豁免组，新建 attempts=0 组独立计次。
        let (worker, path) = empty_worker().await;
        worker.requeue_logos(
            vec![
                PendingLogo {
                    url: "http://example.com/a.png".to_string(),
                    ids: vec![1],
                    attempts: 2,
                    writeback_retry: false,
                    mirrored_url: None,
                },
                PendingLogo {
                    url: "http://example.com/b.png".to_string(),
                    ids: vec![2],
                    attempts: 0,
                    writeback_retry: true,
                    mirrored_url: Some("https://cdn.example.com/b.png".to_string()),
                },
            ],
            false,
        );
        worker.enqueue_logos(vec![
            ("http://example.com/a.png".to_string(), vec![3]),
            ("http://example.com/b.png".to_string(), vec![4]),
        ]);
        {
            let queue = worker.pending_logos.lock().unwrap();
            assert_eq!(queue.len(), 4);
            assert_eq!(queue[0].ids, vec![1]);
            assert_eq!(queue[2].ids, vec![3]);
            assert_eq!(queue[2].attempts, 0);
            assert_eq!(queue[3].ids, vec![4]);
            assert!(!queue[3].writeback_retry);
        }
        // C45-L3：冷却自适应。
        assert_eq!(logo_batch_cooldown_secs(0), 5);
        assert_eq!(logo_batch_cooldown_secs(20), 5);
        assert_eq!(logo_batch_cooldown_secs(100), 25);
        assert_eq!(logo_batch_cooldown_secs(200), 50);
        assert_eq!(logo_batch_cooldown_secs(10_000), 60);
        // C45-M2：成功清负缓存登记。
        worker.logo_mark_abandoned("http://example.com/c.png");
        assert!(worker.logo_is_abandoned("http://example.com/c.png"));
        worker.logo_clear_abandoned("http://example.com/c.png");
        assert!(!worker.logo_is_abandoned("http://example.com/c.png"));
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn logo_abandoned_negative_cache_blocks_requeue() {
        // C42-M1：放弃组负缓存内扫库/入队不再捞回。
        let (worker, path) = empty_worker().await;
        worker.logo_mark_abandoned("http://example.com/poison.png");
        assert!(worker.logo_is_abandoned("http://example.com/poison.png"));
        worker.enqueue_logos(vec![
            ("http://example.com/poison.png".to_string(), vec![1]),
            ("http://example.com/ok.png".to_string(), vec![2]),
        ]);
        {
            let queue = worker.pending_logos.lock().unwrap();
            assert_eq!(queue.len(), 1);
            assert_eq!(queue[0].url, "http://example.com/ok.png");
        }
        // C42-L4：回队上限——超组数丢弃不超限。
        let many: Vec<PendingLogo> = (0..LOGO_QUEUE_MAX_GROUPS + 5)
            .map(|i| PendingLogo {
                url: format!("http://example.com/{i}.png"),
                ids: vec![i as i64],
                attempts: 0,
                writeback_retry: false,
                mirrored_url: None,
            })
            .collect();
        worker.requeue_logos(many, false);
        assert!(worker.pending_logos.lock().unwrap().len() <= LOGO_QUEUE_MAX_GROUPS);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn claim_token_lost_predicate() {
        // C42-L10：token 丢失与真失败区分。
        assert!(is_claim_token_lost(&anyhow::anyhow!(
            "sync claim token lost for source 1"
        )));
        assert!(is_claim_token_lost(
            &anyhow::anyhow!("epg sync claim token lost for source 2").context("import")
        ));
        assert!(!is_claim_token_lost(&anyhow::anyhow!("fetch failed")));
        // C44-L12：上游文本含该子串不误判接管。
        assert!(!is_claim_token_lost(&anyhow::anyhow!(
            "upstream said: claim token lost, retry later"
        )));
        assert!(!is_claim_token_lost(&anyhow::anyhow!(
            "sync claim token lost"
        )));
    }

    #[test]
    fn logo_rescan_due_periodic() {
        // C44-L1：未完成恒到期；完成后满周期才重扫；回拨到期。
        assert!(logo_rescan_due(false, 0, 1_000_000));
        assert!(!logo_rescan_due(true, 1_000_000, 1_000_000 + 3599));
        assert!(logo_rescan_due(true, 1_000_000, 1_000_000 + 3600));
        assert!(logo_rescan_due(true, 2_000_000, 1_000_000));
    }

    #[tokio::test]
    async fn logo_abandoned_purges_queued_and_requeue_filters() {
        // C44-M1：放弃登记清掉已排队同 URL 组；回队过滤
        // 负缓存；writeback_retry 未尝试组豁免（C44-L2）。
        let (worker, path) = empty_worker().await;
        worker.enqueue_logos(vec![
            ("http://example.com/poison.png".to_string(), vec![1]),
            ("http://example.com/ok.png".to_string(), vec![2]),
        ]);
        worker.logo_mark_abandoned("http://example.com/poison.png");
        {
            let queue = worker.pending_logos.lock().unwrap();
            assert_eq!(queue.len(), 1);
            assert_eq!(queue[0].url, "http://example.com/ok.png");
        }
        // 已排队 attempts=0 组回队（同批另一组已封顶）被过滤。
        worker.requeue_logos(
            vec![
                PendingLogo {
                    url: "http://example.com/poison.png".to_string(),
                    ids: vec![3],
                    attempts: 0,
                    writeback_retry: false,
                    mirrored_url: None,
                },
                PendingLogo {
                    url: "http://example.com/poison.png".to_string(),
                    ids: vec![4],
                    attempts: 2,
                    writeback_retry: true,
                    mirrored_url: None,
                },
            ],
            false,
        );
        {
            let queue = worker.pending_logos.lock().unwrap();
            assert_eq!(queue.len(), 2);
            assert_eq!(queue[1].ids, vec![4]);
            assert!(queue[1].writeback_retry);
        }
        // 豁免组在再次登记放弃时不被清队。
        worker.logo_mark_abandoned("http://example.com/poison.png");
        assert_eq!(worker.pending_logos.lock().unwrap().len(), 2);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn worker_step_panic_counted_not_fatal() {
        // C44-L4：单步 panic 转 Err 并计数，不掀翻调用方。
        let (worker, path) = empty_worker().await;
        let r = worker
            .run_step("panic_step", 0, async { panic!("boom") })
            .await;
        assert!(r.is_err());
        assert_eq!(worker.step_failures(), 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn backoff_and_encoding_chain_limits() {
        // C35-L1：首败 60 秒起档。
        assert_eq!(backoff_secs(1), 60);
        assert_eq!(backoff_secs(2), 300);
        assert_eq!(backoff_secs(3), 1800);
        assert_eq!(backoff_secs(6), 7200);
        // C35-M4：编码链超 3 层拒绝；过期 deadline 立即退出。
        assert!(
            decompress_content_encoding(vec![1, 2, 3], "gzip, gzip, gzip, gzip", None).is_err()
        );
        assert!(decompress_content_encoding(
            vec![1, 2, 3],
            "gzip",
            Some(std::time::Instant::now() - StdDuration::from_secs(1)),
        )
        .is_err());
    }
}
