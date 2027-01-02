//! SSRF 校验（开发文档 §13）：拉取目标只允许公网 http/https 地址。
//!
//! 由 `iptv-worker` 与 `iptv-api`（`proxy.rs`）共用，校验逻辑只此一份，
//! 避免两处各自手写后漂移。N2：仅靠请求前校验不够——解析与建连之间
//! 存在 TOCTOU 窗口（DNS 重绑定）；调用方须走 `resolve_checked_ip`
//! 解析一次并拿到校验过的 IP，再用 `pin_target`
//! 的返回值经 `ClientBuilder::resolve` 把连接固定到该 IP（reqwest 的
//! 覆盖只替换 DNS 解析，TLS SNI/Host 仍用原主机名）。重定向目标须由
//! 调用方逐跳重新解析+校验+固定（M17①），不要只校验首跳。
// 作者: Passwd Word

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration as StdDuration;

/// DNS 解析超时（v0.1.17）：`resolve_host_ips` 与所有经它的校验路径
/// 最多等 5 秒，超时按“拒绝”处理，不让一次挂起的解析拖住同步轮次。
pub const DNS_TIMEOUT_SECS: u64 = 5;

/// 该 IP 是否禁止作为拉取目标：私网、回环、链路本地、未指定、组播、
// 广播、文档/基准测试/保留段、CGNAT 共享段；v6 另加唯一本地与单播链路本地。
pub fn ip_is_blocked(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                // 以下三段在 1.89 仍不稳定（`ip` 特性），手写段判断：
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 基准测试 198.18.0.0/15
                || o[0] >= 240 // 保留段 240.0.0.0/4
                || (o[0] == 100 && (64..=127).contains(&o[1])) // CGNAT 共享段 100.64.0.0/10
                // N18：`0.0.0.0/8`（如 0.1.2.3；`is_unspecified` 只拦 0.0.0.0
                // 本身）与 `192.0.0.0/24`（含 192.0.0.170/171 NAT64 知名地址）。
                || o[0] == 0 // 0.0.0.0/8
                // 低1（v0.1.27）：192.0.0.0/24 特殊段——旧条件
                // (192, 0) 实际封了整个 192.0.0.0/16，误封公网。
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        }
        IpAddr::V6(v6) => {
            // IPv4 映射/兼容地址解包后按 IPv4 段判定（::ffff:127.0.0.1 必须拦）。
            // C35-L2：内嵌 IPv4 落禁段才直接拦；内嵌公网时不提前
            // 返回，继续走下方 v6 段判定——旧版提前 return 使自定义
            // NAT64 前缀本身落在文档/ULA 等禁段时绕过段判定。
            if let Some(v4) = v6.to_ipv4_mapped().or_else(|| {
                let seg = v6.segments();
                (seg[..5] == [0, 0, 0, 0, 0] && seg[5] == 0 && !(seg[6] == 0 && seg[7] <= 1)).then(
                    || {
                        std::net::Ipv4Addr::new(
                            (seg[6] >> 8) as u8,
                            seg[6] as u8,
                            (seg[7] >> 8) as u8,
                            seg[7] as u8,
                        )
                    },
                )
            }) {
                if ip_is_blocked(IpAddr::V4(v4)) {
                    return true;
                }
            }
            // v0.1.17：IPv6 过渡前缀解包后递归判段——过渡地址内嵌的
            // IPv4 落在禁段时必须拦，否则 6to4/Teredo/NAT64 可绕过
            // SSRF 校验直连内网。
            if let Some(v4) = transition_embedded_ipv4(v6) {
                if ip_is_blocked(IpAddr::V4(v4)) {
                    return true;
                }
            }
            // C32-L3：Teredo 服务端 IPv4（第 5-8 字节）落禁
            // 段同样拦——连接实际先打服务端地址。
            let seg = v6.segments();
            if seg[0] == 0x2001 && seg[1] == 0x0000 {
                let o = v6.octets();
                let server = Ipv4Addr::new(o[4], o[5], o[6], o[7]);
                // 服务端 0.0.0.0 为未指定占位（无服务端可打），
                // 不因占位误拦内嵌公网的 Teredo 地址。
                if !server.is_unspecified() && ip_is_blocked(IpAddr::V4(server)) {
                    return true;
                }
            }
            // C32-L3：自定义 NAT64 前缀（env 声明 /96 前缀，
            // 逗号分隔，如 2001:db8:64::）内嵌 IPv4 判段。
            if let Some(v4) = custom_nat64_embedded(v6) {
                if ip_is_blocked(IpAddr::V4(v4)) {
                    return true;
                }
            }
            // 低1（v0.1.27）：ISATAP 接口标识 0000:5efe:a.b.c.d
            // 内嵌 IPv4 落禁段同样拦（任意前缀下都可能出现）。
            let seg = v6.segments();
            if seg[4] == 0 && seg[5] == 0x5efe {
                let o = v6.octets();
                if ip_is_blocked(IpAddr::V4(Ipv4Addr::new(o[12], o[13], o[14], o[15]))) {
                    return true;
                }
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.is_multicast()
                // N18：IPv6 文档段 2001:db8::/32（`is_documentation` 在
                // v6 分支此前未调，手写段判断与 v4 分支保持一致）。
                || (seg[0] == 0x2001 && seg[1] == 0x0db8)
                // 低1（v0.1.27）：特殊前缀补齐——site-local
                // fec0::/10（已弃用）、discard 100::/64、基准
                // 2001:2::/48、ORCHIDv2 2001:20::/28、SRv6 SID
                // 5f00::/16、文档段 3fff::/20，均非公网单播。
                || (seg[0] & 0xffc0) == 0xfec0
                || (seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0)
                || (seg[0] == 0x2001 && seg[1] == 0x0002)
                || (seg[0] == 0x2001 && (seg[1] & 0xfff0) == 0x0020)
                || seg[0] == 0x5f00
                || (seg[0] & 0xfff0) == 0x3ff0
        }
    }
}

/// v0.1.17：IPv6 过渡前缀内嵌的 IPv4（RFC 3056 6to4、RFC 4380 Teredo、
/// RFC 6052 NAT64 知名段）。返回 `None` 表示不是过渡地址。
fn transition_embedded_ipv4(v6: std::net::Ipv6Addr) -> Option<Ipv4Addr> {
    let seg = v6.segments();
    let o = v6.octets();
    // 6to4 `2002::/16`：内嵌 IPv4 在地址第 3–6 字节（`2002:<v4>::/48`）。
    if seg[0] == 0x2002 {
        return Some(Ipv4Addr::new(o[2], o[3], o[4], o[5]));
    }
    // Teredo `2001::/32`：内嵌 IPv4 在最后 4 字节，按位取反后才是
    // 真实客户端地址（`2001:0000::/32`，其后依次是服务端 IPv4、
    // 标志、混淆端口、混淆客户端 IPv4）。
    if seg[0] == 0x2001 && seg[1] == 0x0000 {
        return Some(Ipv4Addr::new(!o[12], !o[13], !o[14], !o[15]));
    }
    // NAT64 知名段 `64:ff9b::/96`：内嵌 IPv4 在最后 4 字节。
    if seg[0] == 0x0064
        && seg[1] == 0xff9b
        && seg[2] == 0
        && seg[3] == 0
        && seg[4] == 0
        && seg[5] == 0
    {
        return Some(Ipv4Addr::new(o[12], o[13], o[14], o[15]));
    }
    // 低1（v0.1.27）：NAT64 本地用段 `64:ff9b:1::/48` 按
    // RFC 6052 /48 规则编码——内嵌 IPv4 前 16 位在第 7–8
    // 字节、u 字节（第 9 字节）为 0、后 16 位在第 10–11
    // 字节。旧判定要求第 4–6 段全零，与真实编码错位
    // （真编码漏拦、假形态误拦）。
    if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001 {
        return Some(Ipv4Addr::new(o[6], o[7], o[9], o[10]));
    }
    None
}

/// C32-L3：自定义 NAT64 /96 前缀（`IPTV_NAT64_PREFIXES`
/// 逗号分隔 IPv6 前缀地址）内嵌 IPv4。进程内只解析一次。
fn custom_nat64_embedded(v6: std::net::Ipv6Addr) -> Option<Ipv4Addr> {
    static PREFIXES: std::sync::OnceLock<Vec<[u16; 6]>> = std::sync::OnceLock::new();
    let prefixes = PREFIXES.get_or_init(|| {
        std::env::var("IPTV_NAT64_PREFIXES")
            .map(|list| {
                list.split(',')
                    .filter_map(|item| {
                        let item = item.trim().trim_end_matches("/96");
                        item.parse::<std::net::Ipv6Addr>().ok().map(|a| {
                            let seg = a.segments();
                            [seg[0], seg[1], seg[2], seg[3], seg[4], seg[5]]
                        })
                    })
                    .collect()
            })
            .unwrap_or_default()
    });
    let seg = v6.segments();
    if prefixes.iter().any(|p| p == &seg[..6]) {
        let o = v6.octets();
        Some(Ipv4Addr::new(o[12], o[13], o[14], o[15]))
    } else {
        None
    }
}

pub fn is_private_host(host: &str) -> bool {
    // 域名先放行（解析后校验在 reqwest 层无法拦截，故只拦字面 IP）。
    // `Url::host_str()` 对 IPv6 字面量返回带括号的形式（`[::1]`），
    // 先去括号再解析，否则字面 IPv6 永远判不成 IP。
    if let Ok(ip) = strip_ip_brackets(host).parse::<IpAddr>() {
        return ip_is_blocked(ip);
    }
    false
}

/// `Url::host_str()` 对 IPv6 字面量返回带括号的形式（`[::1]`），
/// `IpAddr::from_str` 与 `lookup_host` 都不接受括号；去括号后再用。
/// 域名与 IPv4 不受影响。
fn strip_ip_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

/// 把 host 解析成全部 IP：字面 IP 直接返回单元素；域名走异步 DNS。
/// 解析失败返回 Err（调用方应按“拒绝”处理，不要按“放行”处理）。
/// v0.1.17：DNS 最多等 `DNS_TIMEOUT_SECS` 秒，超时同样返回 Err。
pub async fn resolve_host_ips(host: &str, port: u16) -> anyhow::Result<Vec<IpAddr>> {
    resolve_host_ips_with_timeout(host, port, StdDuration::from_secs(DNS_TIMEOUT_SECS)).await
}

/// `resolve_host_ips` 的超时可配版（单测用短超时验证超时逻辑存在，
/// 不依赖真实网络挂起）。
pub async fn resolve_host_ips_with_timeout(
    host: &str,
    port: u16,
    timeout: StdDuration,
) -> anyhow::Result<Vec<IpAddr>> {
    let host = strip_ip_brackets(host);
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    // 零预算即无时间解析：直接拒绝，避免 tokio::time::timeout(0)
    // 的首轮 poll 竞态（沙箱 DNS 劫持下解析可瞬间回包）。
    if timeout.is_zero() {
        return Err(anyhow::anyhow!("dns lookup timed out for {host}"));
    }
    let addrs = tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| anyhow::anyhow!("dns lookup timed out for {host}"))??;
    Ok(addrs.map(|a| a.ip()).collect())
}

/// 两组 IP 是否有交集（M17③：同一主机名两次解析的子集可能因轮询顺序
/// 不同而不同，故只在“两侧都只解析出一个 IP”时才要求严格相等，
/// 见 `proxy.rs`；多 IP 场景用 `all_ips_public` 兜底）。
pub fn ips_overlap(a: &[IpAddr], b: &[IpAddr]) -> bool {
    a.iter().any(|ip| b.contains(ip))
}

/// 该组 IP 是否全部不在禁段（任一命中即 false）。
pub fn all_ips_public(ips: &[IpAddr]) -> bool {
    !ips.is_empty() && ips.iter().all(|ip| !ip_is_blocked(*ip))
}

/// 仅供测试的放行开关：`IPTV_TEST_ALLOW_PRIVATE_UPSTREAMS=1` 时跳过私网
/// IP 段校验。**生产绝不能设置**：沙箱 DNS 把域名劫持到 198.18/15，
/// 且沙箱仅有的本地地址全在禁段，不开开关就无法在沙箱内做正向播放
/// 冒烟；正向播放须在真实服务器（正常 DNS）上再验一次。
/// 注意：开关读的是进程环境变量，单元测试里开关它会与同进程并行的
/// 阻塞断言竞态，故不在此写开关的单元测试，改为冒烟脚本整进程设置后验证。
pub fn test_allow_private_upstreams() -> bool {
    std::env::var("IPTV_TEST_ALLOW_PRIVATE_UPSTREAMS").is_ok_and(|v| v == "1")
}

/// C-M3（v0.1.31 审计）：敏感非 HTTP 端口封堵下沉到 SSRF
/// 统一入口——旧版只装在分片路径，清单切备/Worker 拉取/
/// 台标下载仍可打任意公网敏感端口（盲打 SSRF）。合法
/// IPTV 源不会跑在 SSH/DB/缓存端口上。
pub const BLOCKED_PORTS: &[u16] = &[
    // C32-L1：单份维护并补齐常见非 HTTP 服务端口（媒体
    // 端口 554/1935/8000/8080/8888 等不在此列）。
    // C37-L8：再补 Kerberos/NNTP/NetBIOS/SMTPS/LDAPS/VMware/
    // FTPS/Oracle/Squid/SIP-TLS/Kibana/CouchDB/InfluxDB/
    // Webmin/syslog-TLS 等明确非媒体服务端口；IPTV 面板常用
    // 的 8080/8880/25461 等不在此列，避免误封合法源。
    21, 22, 23, 25, 53, 88, 110, 111, 119, 135, 137, 138, 139, 143, 161, 162, 179, 389, 427, 445,
    465, 512, 513, 514, 515, 587, 631, 636, 749, 873, 902, 989, 990, 993, 995, 1080, 1194, 1433,
    1434, 1521, 1723, 2049, 2181, 2375, 2376, 2379, 2380, 3128, 3260, 3306, 3389, 3690, 4369, 4444,
    4646, 5060, 5061, 5432, 5601, 5672, 5900, 5984, 5985, 5986, 6000, 6379, 6443, 6514, 7001, 7199,
    8020, 8086, 8200, 8500, 9042, 9160, 9200, 9300, 9418, 9870, 10000, 10250, 10255, 10256, 11211,
    15672, 26379, 27017, 27018, 27019, 50070,
];

pub fn port_is_blocked(url: &url::Url) -> bool {
    url.port().is_some_and(|p| BLOCKED_PORTS.contains(&p))
}

/// 中1（v0.1.27）：本机自有地址集——分片 host 放宽到任意公网
/// 后，上游清单可把分片指向服务器自身公网 IP 上的本机服务
/// （网关/API 绑 0.0.0.0 时经公网 IP 回连不命中私网段）。
/// 地址来源：① 全部接口地址（Linux /proc 枚举，含多网卡/
/// 次要 IP/IPv6 稳定地址，C-M1）；② UDP connect 出口探测；
/// ③ 本机 hostname 解析；④ 环境变量
/// `IPTV_SELF_PUBLIC_ADDRESSES`（逗号分隔 IP/域名，NAT 后
/// 公网地址靠它声明）。60 秒缓存 + singleflight 刷新
/// （C-M2：过期瞬间并发只刷新一次，失败保留旧表并缩短
/// 重试间隔，不缓存残缺表满 60 秒）。
struct SelfAddrCache {
    at: std::time::Instant,
    addrs: Vec<IpAddr>,
    /// C32-M2：含部分失败并入的旧条目最迟此刻丢弃。
    stale_deadline: Option<std::time::Instant>,
    fail_streak: u32,
    partial_cold: bool,
    /// C37-L3：partial 且新表为空时陈旧上限已被短延的次数。
    /// 旧版每次刷新都再延 60 秒，解析长期失败时陈旧 IP 被
    /// 永久误封；封顶后丢弃旧表（warn 可见），误封有界。
    stale_extensions: u32,
}

static SELF_CACHE: std::sync::Mutex<Option<SelfAddrCache>> = std::sync::Mutex::new(None);
static SELF_REFRESHING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// C37-H1/L7：后台刷新完成通知——waiter 等通知而非 100ms
/// 轮询抢锁；刷新在 spawn 任务里跑，调用方 timeout 取消
/// 等待不取消刷新本身，冷启动缓存终能填充。
static SELF_NOTIFY: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// C37-L3：陈旧表短延上限（每次 60 秒，约 1 小时量级）。
const SELF_STALE_MAX_EXTENSIONS: u32 = 60;

/// C35-H1：刷新 leader 的 RAII 守卫——同步刷新 future 被外层
/// timeout 取消（proxy 以 5 秒包 resolve_checked_ip，而 collect
/// 内 DNS 本身 5 秒超时）或 panic 时 Drop 仍复位标志；旧版
/// CAS 置位后 await、复位在后，取消即永久毒化：缓存为空时
/// 所有播放永久 502，有旧表时永久返回过期表。
struct SelfRefreshGuard {
    flag: &'static std::sync::atomic::AtomicBool,
}

impl SelfRefreshGuard {
    fn try_acquire() -> Option<Self> {
        Self::try_acquire_on(&SELF_REFRESHING)
    }

    fn try_acquire_on(flag: &'static std::sync::atomic::AtomicBool) -> Option<Self> {
        use std::sync::atomic::Ordering;
        flag.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
            .then_some(Self { flag })
    }
}

impl Drop for SelfRefreshGuard {
    fn drop(&mut self) {
        self.flag.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

/// 缓存表在 `now` 是否可直接返回：新鲜期内，或过期但未超陈旧
/// 上限（SWR）。C35-M1：退避新鲜期不得越过 stale_deadline——
/// 旧版 partial 刷新不断刷新 at，age<退避 TTL 在 deadline 后
/// 仍返回旧表约 60 秒；并发 waiter 也不得无条件拿超限旧表。
fn self_cache_usable(c: &SelfAddrCache, now: std::time::Instant) -> Option<bool> {
    // 返回 Some(true)=新鲜，Some(false)=SWR 可用，None=超限不可用。
    if c.stale_deadline.is_some_and(|d| now >= d) {
        return None;
    }
    let age = now.duration_since(c.at);
    let fresh_ttl = if c.partial_cold {
        StdDuration::from_secs(10)
    } else if c.fail_streak > 0 {
        // C35-L1：退避档位与记录一致 10→20→40→60（旧版
        // 10<<streak 实际是 20→40→60，与注释/记录不符）。
        StdDuration::from_secs(match c.fail_streak {
            1 => 10,
            2 => 20,
            3 => 40,
            _ => 60,
        })
    } else {
        StdDuration::from_secs(60)
    };
    if age < fresh_ttl {
        return Some(true);
    }
    // C42-M4：完整表（无残缺/无失败退避）idle 超 600 秒
    // 仍 SWR 返回旧表并后台刷新——旧版 age>600 直接不可用，
    // 首请求等 collect（含 5 秒 DNS）被 proxy 5 秒包取消
    // 502。SWR 上限放宽到 24 小时：刷新在后台照常跑并写回，
    // 旧表只桥接刷新窗口；残缺/退避表仍守 600 秒陈旧上限。
    let complete = c.stale_deadline.is_none() && c.fail_streak == 0 && !c.partial_cold;
    let within_stale = c.stale_deadline.map(|d| now < d).unwrap_or(
        age < StdDuration::from_secs(600) || (complete && age < StdDuration::from_secs(24 * 3600)),
    );
    within_stale.then_some(false)
}

/// C37-H1：启动预热——进程启动时（worker `run_forever` 等）
/// 提前触发一次后台刷新，首个播放请求不必等冷启动 collect。
/// 无可用缓存或已过期才刷；已有刷新在跑则不重复 spawn。
pub fn warm_self_addresses() {
    let now = std::time::Instant::now();
    let usable_fresh = SELF_CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .is_some_and(|c| self_cache_usable(c, now) == Some(true));
    if !usable_fresh {
        spawn_self_refresh();
    }
}

/// C37-H1：刷新一律 spawn 到后台任务（singleflight）——旧版
/// 冷启动 leader 在调用方 future 内同步 collect，proxy 以
/// 5 秒 timeout 包 `resolve_checked_ips` 时 collect（内含
/// 5 秒 DNS + 接口枚举 + 文件读）每轮被取消、缓存永不填充、
/// 全部播放永久 502。spawn 后调用方超时只取消等待，刷新
/// 照常写回缓存，下一请求即命中。返回是否新起了刷新。
fn spawn_self_refresh() -> bool {
    let Some(guard) = SelfRefreshGuard::try_acquire() else {
        return false;
    };
    tokio::spawn(async move {
        let _guard = guard;
        // C42-L6：刷新 panic 也通知 waiter——旧版 panic 时
        // notify 不执行，waiter 等满 8 秒才回循环重 spawn。
        // 内层 spawn 的 JoinError 即 panic 信号（core 无
        // futures-util，不为 catch_unwind 加依赖）。
        if tokio::spawn(refresh_self_addresses()).await.is_err() {
            tracing::warn!("self-address refresh panicked; waiters notified to retry");
        }
        SELF_NOTIFY.notify_waiters();
    });
    true
}

async fn self_addresses() -> Vec<IpAddr> {
    use std::time::Instant;
    // C37-H1：冷启动/旧表超限也走后台刷新，调用方只等
    // Notify（C37-L7，不再 100ms 轮询抢锁）。等待被外层
    // timeout 取消不影响后台刷新写回。轮次有界：单轮等
    // 8 秒（collect 正常 ≤ 约 5 秒 DNS + 枚举），刷新任务
    // panic/被杀时下一轮重新 spawn。
    for _round in 0..3 {
        // 先登记通知再查缓存/spawn，避免刷新恰在查与等之间
        // 完成而漏唤醒（enable 后 notify_waiters 必达）。
        let notified = SELF_NOTIFY.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let now = Instant::now();
        // 判定结果先出锁再 await（MutexGuard 不跨 await，
        // 否则 future 非 Send）。
        enum CacheDecision {
            Fresh(Vec<IpAddr>),
            Stale(Vec<IpAddr>, bool),
            Unusable,
        }
        let decision = {
            let cache = SELF_CACHE.lock().unwrap_or_else(|e| e.into_inner());
            match cache.as_ref() {
                Some(c) => match self_cache_usable(c, now) {
                    Some(true) => CacheDecision::Fresh(c.addrs.clone()),
                    Some(false) => {
                        // C44-L6：完整表 idle 超 600 秒标记
                        // idle_long（见下）。
                        let idle_long = c.stale_deadline.is_none()
                            && c.fail_streak == 0
                            && !c.partial_cold
                            && now.duration_since(c.at) > StdDuration::from_secs(600);
                        CacheDecision::Stale(c.addrs.clone(), idle_long)
                    }
                    None => CacheDecision::Unusable,
                },
                None => CacheDecision::Unusable,
            }
        };
        match decision {
            CacheDecision::Fresh(addrs) => return addrs,
            CacheDecision::Stale(addrs, idle_long) => {
                // C32-M1：过期未超陈旧上限先用旧表+后台刷新，
                // 调用方不排队。C44-L6：完整表 idle 超 600
                // 秒时例外——idle 期新增的本机公网 IP 不在
                // 旧表内，立即 SWR 返回会让首请求清单
                // hairpin 到新 IP。此时等后台刷新完成再
                // 返回新表；刷新超时/失败仍回旧表不 502。
                // A45-L14/C45-L8：等待压到 4 秒——proxy 以
                // 5 秒包 resolve_checked_ips，旧版等 6 秒
                // 时刷新耗时 5-6 秒的首请求被外层取消回
                // 502（既没等到新表也没回旧表）。
                spawn_self_refresh();
                if idle_long {
                    let _ = tokio::time::timeout(StdDuration::from_secs(4), notified).await;
                    let refreshed = SELF_CACHE
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .as_ref()
                        .filter(|c| self_cache_usable(c, std::time::Instant::now()) == Some(true))
                        .map(|c| c.addrs.clone());
                    if let Some(addrs) = refreshed {
                        return addrs;
                    }
                }
                return addrs;
            }
            CacheDecision::Unusable => {}
        }
        spawn_self_refresh();
        let _ = tokio::time::timeout(StdDuration::from_secs(8), notified).await;
        // 唤醒/超时后回循环复查：刷新写回的表恒可用
        // （refresh 各分支都写可用表），正常一轮即返回。
    }
    // 三轮仍拿不到可用表（刷新任务反复 panic 等极端情况）：
    // 返回现缓存（可能为空/超限）并再触发后台刷新，不在
    // 调用方内同步 collect 重蹈 C37-H1 取消面。
    // C42-L7：fail-open 必须可见——旧版静默返回空/超限表，
    // 自有封堵失效无人知。
    tracing::warn!(
        "self-address table unavailable after 3 refresh waits; returning cached table as-is (hairpin protection may be incomplete)"
    );
    spawn_self_refresh();
    SELF_CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|c| c.addrs.clone())
        .unwrap_or_default()
}

async fn refresh_self_addresses() -> Vec<IpAddr> {
    let (mut fresh, partial_failure) = collect_self_addresses().await;
    let now = std::time::Instant::now();
    let mut cache = SELF_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let old = cache.take();
    let (addrs, stale_deadline, fail_streak, partial_cold, stale_extensions) = match (
        partial_failure,
        old,
    ) {
        (false, _) => (fresh, None, 0, false, 0),
        (true, Some(old)) => {
            let deadline = old
                .stale_deadline
                .unwrap_or(old.at + StdDuration::from_secs(600));
            if now < deadline {
                fresh.extend(old.addrs);
                fresh.sort();
                fresh.dedup();
                (
                    fresh,
                    Some(deadline),
                    old.fail_streak + 1,
                    false,
                    old.stale_extensions,
                )
            } else if fresh.is_empty() && old.stale_extensions < SELF_STALE_MAX_EXTENSIONS {
                // C35-M7：刷新残缺且新表为空时丢弃旧表等于
                // 自有封堵全失效（fail-open）；保留旧表并把
                // 陈旧上限短延 60 秒重试，warn 可见不静默。
                // C37-L3：短延封顶——旧版无限短延，解析长期
                // 失败时陈旧 IP 永久误封合法上游。
                tracing::warn!(
                        "self-address refresh partial with empty result; keeping {} stale entries for 60s (extension {}/{})",
                        old.addrs.len(),
                        old.stale_extensions + 1,
                        SELF_STALE_MAX_EXTENSIONS
                    );
                (
                    old.addrs,
                    Some(now + StdDuration::from_secs(60)),
                    old.fail_streak + 1,
                    false,
                    old.stale_extensions + 1,
                )
            } else if fresh.is_empty() {
                // C37-L3：短延封顶已达，丢弃陈旧表（空表
                // partial_cold 快速重试），误封就此有界；
                // warn 明示封堵面缩小，不静默 fail-open。
                tracing::warn!(
                        "self-address refresh partial with empty result past {} stale extensions; dropping {} stale entries",
                        SELF_STALE_MAX_EXTENSIONS,
                        old.addrs.len()
                    );
                (fresh, None, old.fail_streak + 1, true, 0)
            } else {
                // C35-M7：超陈旧上限丢弃旧条目须可见——旧版
                // 静默丢弃，封堵面缩小无人知。
                let dropped = old.addrs.iter().filter(|a| !fresh.contains(a)).count();
                if dropped > 0 {
                    tracing::warn!(
                        "self-address refresh partial past stale deadline; dropping {dropped} stale entries"
                    );
                }
                // 旧条目已丢弃，剩余为本轮新收集，陈旧时钟
                // 重置（否则 deadline 在过去使新表永不可用、
                // 每请求同步重刷）。
                (fresh, None, old.fail_streak + 1, false, 0)
            }
        }
        // C32-M2：冷启动残缺表只缓存 10 秒快速重试。
        (true, None) => (fresh, None, 1, true, 0),
    };
    *cache = Some(SelfAddrCache {
        at: now,
        addrs: addrs.clone(),
        stale_deadline,
        fail_streak,
        partial_cold,
        stale_extensions,
    });
    addrs
}

/// 收集自有地址；返回 (地址集, 是否有解析失败)。
async fn collect_self_addresses() -> (Vec<IpAddr>, bool) {
    let mut addrs: Vec<IpAddr> = Vec::new();
    // ① 全部接口地址（Linux）。C32-L2：同步 /proc 读取
    // 移 spawn_blocking，不阻塞 async 运行时。
    // C32-M3：默认网关/hosts 宿主条目一并枚举。
    // C35-M7：partial_failure 判定补全——spawn_blocking 失败、
    // 接口枚举两源皆不可读、env 条目无效/超限截断都算残缺，
    // 旧版只认 DNS 失败，残缺表被当完整表缓存满 60 秒。
    let mut partial_failure = false;
    match tokio::task::spawn_blocking(|| {
        let (mut v, partial) = interface_addresses();
        v.extend(host_side_addresses());
        (v, partial)
    })
    .await
    {
        Ok((local, partial)) => {
            addrs.extend(local);
            partial_failure |= partial;
        }
        Err(_) => partial_failure = true,
    }
    // ② 出口接口地址：UDP connect 只定路由不发包。
    for (bind, peer) in [
        ("0.0.0.0:0", "8.8.8.8:80"),
        ("[::]:0", "[2001:4860:4860::8888]:80"),
    ] {
        if let Ok(sock) = std::net::UdpSocket::bind(bind) {
            if sock.connect(peer).is_ok() {
                if let Ok(local) = sock.local_addr() {
                    addrs.push(local.ip());
                }
            }
        }
    }
    // ③ hostname 解析。
    let mut names: Vec<String> = Vec::new();
    if let Ok(h) = std::fs::read_to_string("/etc/hostname") {
        let h = h.trim().to_string();
        if !h.is_empty() {
            names.push(h);
        }
    }
    if let Ok(h) = std::env::var("HOSTNAME") {
        if !h.trim().is_empty() {
            names.push(h.trim().to_string());
        }
    }
    // ④ 配置的公网 IP/域名（C-L10：容忍 [ipv6]、host:port
    // 形态，无效条目打 warn 不静默失效；条数上限 32 防单次
    // 刷新条数×5 秒串行解析，C-M2）。
    if let Ok(list) = std::env::var("IPTV_SELF_PUBLIC_ADDRESSES") {
        let items: Vec<&str> = list
            .split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .collect();
        if items.len() > 32 {
            partial_failure = true;
            tracing::warn!(
                "IPTV_SELF_PUBLIC_ADDRESSES has {} entries, only first 32 used",
                items.len()
            );
        }
        for item in items.into_iter().take(32) {
            match parse_self_address_item(item) {
                Some(Ok(ip)) => addrs.push(ip),
                Some(Err(name)) => names.push(name),
                None => {
                    partial_failure = true;
                    tracing::warn!("IPTV_SELF_PUBLIC_ADDRESSES entry {item:?} ignored (invalid)")
                }
            }
        }
    }
    names.sort();
    names.dedup();
    // 并发解析全部名字，单次刷新总耗时约一个 DNS 超时。
    let mut set = tokio::task::JoinSet::new();
    for name in names {
        set.spawn(async move { resolve_host_ips(&name, 80).await });
    }
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(Ok(ips)) => addrs.extend(ips),
            _ => partial_failure = true,
        }
    }
    addrs.sort();
    addrs.dedup();
    addrs.retain(|ip| !ip.is_unspecified());
    // C35-M7：warn 触发面扩大——旧版仅 /.dockerenv 存在才警告；
    // 容器标记多形态（podman/k8s cgroup）或收集不到任何公网
    // 自有地址（NAT 后宿主机公网 IP 不可见）且未声明 env 时，
    // 一次性警告回连封堵可能不完整。
    if std::env::var("IPTV_SELF_PUBLIC_ADDRESSES").is_err()
        && (in_container() || !addrs.iter().any(|ip| !ip_is_blocked(*ip)))
    {
        static WARNED: std::sync::Once = std::sync::Once::new();
        WARNED.call_once(|| {
            tracing::warn!(
                "no IPTV_SELF_PUBLIC_ADDRESSES declared and host public IP may not be enumerable; self-address hairpin protection may be incomplete (declare IPTV_SELF_PUBLIC_ADDRESSES behind NAT/container)"
            );
        });
    }
    (addrs, partial_failure)
}

/// C35-M7：容器环境判定多形态——docker/podman 标记文件 +
/// cgroup 路径含 docker/kubepods/containerd/lxc。
fn in_container() -> bool {
    if std::path::Path::new("/.dockerenv").exists()
        || std::path::Path::new("/run/.containerenv").exists()
    {
        return true;
    }
    std::fs::read_to_string("/proc/self/cgroup").is_ok_and(|cg| {
        ["docker", "kubepods", "containerd", "lxc"]
            .iter()
            .any(|m| cg.contains(m))
    })
}

/// C32-M3：容器宿主侧地址——/proc/net/route 默认网关
/// （小端 hex）+ /etc/hosts 的 host.docker.internal /
/// host.containers.internal 条目。
/// C35-M7：公网默认网关只在容器内才算宿主侧——裸机公网
/// 网关是运营商路由器，旧版无条件并入会误封以该 IP 托管
/// 的合法上游；私网/链路本地网关本就在禁段，并入无害保留。
fn host_side_addresses() -> Vec<IpAddr> {
    let mut out = Vec::new();
    let container = in_container();
    if let Ok(route) = std::fs::read_to_string("/proc/net/route") {
        for line in route.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 3 && cols[1] == "00000000" && cols[2] != "00000000" {
                if let Ok(v) = u32::from_str_radix(cols[2], 16) {
                    let o = v.to_le_bytes();
                    let ip = IpAddr::V4(Ipv4Addr::new(o[0], o[1], o[2], o[3]));
                    if container || ip_is_blocked(ip) {
                        out.push(ip);
                    }
                }
            }
        }
    }
    if let Ok(hosts) = std::fs::read_to_string("/etc/hosts") {
        for line in hosts.lines() {
            let line = line.split('#').next().unwrap_or("");
            let mut parts = line.split_whitespace();
            if let Some(ip) = parts.next() {
                if parts.any(|n| n == "host.docker.internal" || n == "host.containers.internal") {
                    if let Ok(ip) = ip.parse::<IpAddr>() {
                        out.push(ip);
                    }
                }
            }
        }
    }
    out
}

/// 解析 env 条目：IP 返回 Ok(ip)，域名返回 Err(name)，
/// 无效返回 None。容忍 `[ipv6]`、`ipv4:port`、`host:port`。
fn parse_self_address_item(item: &str) -> Option<Result<IpAddr, String>> {
    let item = item.trim();
    if item.is_empty() || item.contains(char::is_whitespace) || item.contains('/') {
        return None;
    }
    if let Ok(ip) = strip_ip_brackets(item).parse::<IpAddr>() {
        return Some(Ok(ip));
    }
    // C32-L3：[ipv6]:port 形态（旧版静默无效）。
    if let Some(rest) = item.strip_prefix('[') {
        if let Some((inner, port)) = rest.split_once("]:") {
            if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(ip) = inner.parse::<IpAddr>() {
                    return Some(Ok(ip));
                }
            }
        }
    }
    // host:port（单冒号且端口为数字）剥端口。
    let host = match item.rsplit_once(':') {
        Some((h, port))
            if !h.contains(':') && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) =>
        {
            h
        }
        _ => item,
    };
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(Ok(ip));
    }
    // 域名基本形态校验（标签字符集），明显无效的不进解析。
    if host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
        && host
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
    {
        return Some(Err(host.to_ascii_lowercase()));
    }
    None
}

/// 全部接口地址（Linux /proc 枚举，C-M1）：IPv4 走
/// fib_trie 的 host LOCAL 行，IPv6 走 if_inet6。非 Linux
/// 返回空（靠 UDP 探测+hostname+env 兜底）。
fn interface_addresses() -> (Vec<IpAddr>, bool) {
    let mut out = Vec::new();
    let trie = std::fs::read_to_string("/proc/net/fib_trie");
    if let Ok(trie) = &trie {
        out.extend(parse_fib_trie(trie));
    }
    let if6 = std::fs::read_to_string("/proc/net/if_inet6");
    if let Ok(if6) = &if6 {
        out.extend(parse_if_inet6(if6));
    }
    // C35-M7：Linux 上两源皆不可读 = 枚举残缺（非 Linux
    // 无 /proc 属预期，不算残缺，靠 UDP/hostname/env 兜底）。
    let partial = cfg!(target_os = "linux") && trie.is_err() && if6.is_err();
    (out, partial)
}

fn parse_fib_trie(text: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut pending: Option<Ipv4Addr> = None;
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("|-- ") {
            pending = rest.trim().parse::<Ipv4Addr>().ok();
        } else if t.contains("host LOCAL") {
            if let Some(ip) = pending.take() {
                out.push(IpAddr::V4(ip));
            }
        } else if t.starts_with('/') {
            pending = None;
        }
    }
    out
}

fn parse_if_inet6(text: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some(hex) = line.split_whitespace().next() else {
            continue;
        };
        if hex.len() != 32 {
            continue;
        }
        let mut octets = [0u8; 16];
        let mut ok = true;
        for i in 0..16 {
            match u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16) {
                Ok(v) => octets[i] = v,
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            out.push(IpAddr::V6(std::net::Ipv6Addr::from(octets)));
        }
    }
    out
}

/// 地址的全部等价形态（C-M1）：原样 + IPv4 映射/兼容/
/// 过渡前缀/ISATAP 内嵌 IPv4。自有比对时任一形态命中
/// 即算自有——过渡地址内嵌自有公网 IP 不再绕过。
fn address_forms(ip: IpAddr) -> Vec<IpAddr> {
    let mut forms = vec![ip];
    if let IpAddr::V6(v6) = ip {
        if let Some(v4) = v6.to_ipv4_mapped() {
            forms.push(IpAddr::V4(v4));
        }
        let seg = v6.segments();
        // IPv4 兼容 ::a.b.c.d（排除 :: 与 ::1）。
        if seg[..5] == [0, 0, 0, 0, 0] && seg[5] == 0 && !(seg[6] == 0 && seg[7] <= 1) {
            let o = v6.octets();
            forms.push(IpAddr::V4(Ipv4Addr::new(o[12], o[13], o[14], o[15])));
        }
        if let Some(v4) = transition_embedded_ipv4(v6) {
            forms.push(IpAddr::V4(v4));
        }
        // C32-L3：Teredo 服务端形态 + 自定义 NAT64 内嵌。
        if seg[0] == 0x2001 && seg[1] == 0x0000 {
            let o = v6.octets();
            forms.push(IpAddr::V4(Ipv4Addr::new(o[4], o[5], o[6], o[7])));
        }
        if let Some(v4) = custom_nat64_embedded(v6) {
            forms.push(IpAddr::V4(v4));
        }
        // ISATAP 0000:5efe:a.b.c.d。
        if seg[4] == 0 && seg[5] == 0x5efe {
            let o = v6.octets();
            forms.push(IpAddr::V4(Ipv4Addr::new(o[12], o[13], o[14], o[15])));
        }
    }
    forms
}

fn is_self_in(ip: IpAddr, self_addrs: &[IpAddr]) -> bool {
    // C35-L5：自有形态一次建集查表——旧版每自有地址重算
    // address_forms 并对 forms 线性 contains，二次方分配。
    let forms = address_forms(ip);
    if forms.iter().any(|f| self_addrs.contains(f)) {
        return true;
    }
    let self_forms: std::collections::HashSet<IpAddr> =
        self_addrs.iter().flat_map(|a| address_forms(*a)).collect();
    forms.iter().any(|f| self_forms.contains(f))
}

/// 目标 IP 是否命中本机自有地址（中1/C-M1）。
async fn is_self_address(ip: IpAddr) -> bool {
    is_self_in(ip, &self_addresses().await)
}

/// SSRF 校验（M3）：仅 http/https；把 host 解析成 IP 后逐一校验，
/// 任一解析结果落在禁段即拒绝。
///
/// 开关见 `test_allow_private_upstreams`（scheme 校验保留，只放行 IP 段）。
pub async fn check_url_allowed(url: &str) -> anyhow::Result<()> {
    let parsed = url::Url::parse(url)?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        anyhow::bail!("only http/https urls allowed");
    }
    // C-M3：敏感端口封堵所有路径统一（测试开关也不放行，
    // 与旧分片路径无条件封堵口径一致）。
    if port_is_blocked(&parsed) {
        anyhow::bail!("url port is blocked");
    }
    if test_allow_private_upstreams() {
        return Ok(());
    }
    let Some(host) = parsed.host_str() else {
        anyhow::bail!("url has no host");
    };
    if is_private_host(host) {
        anyhow::bail!("url host is private");
    }
    if let Ok(ip) = strip_ip_brackets(host).parse::<IpAddr>() {
        if is_self_address(ip).await {
            anyhow::bail!("url host is a self address");
        }
    }
    if strip_ip_brackets(host).parse::<IpAddr>().is_err() {
        // v0.1.17：域名解析收敛到 `resolve_host_ips`（同一 5 秒超时、
        // 同一条解析路径，不再直接调 `lookup_host`）。
        let port = parsed.port_or_known_default().unwrap_or(443);
        let ips = resolve_host_ips(host, port).await?;
        // 低10（v0.1.27）：空解析结果按拒绝处理（旧版循环
        // 不执行直接 Ok，语义过期）。
        if ips.is_empty() {
            anyhow::bail!("url resolves to no address");
        }
        // C-M2：批量判定一次取自有表，不逐 IP 重查缓存。
        let self_addrs = self_addresses().await;
        for ip in ips {
            if ip_is_blocked(ip) || is_self_in(ip, &self_addrs) {
                anyhow::bail!("url resolves to private address {ip}");
            }
        }
    }
    Ok(())
}

/// 解析一次并校验，返回校验通过的那个 IP（N2，`check_url_allowed` 的
/// “解析+返回”版）：仅 http/https；域名解析出的全部 IP 都须不在禁段
/// （任一命中即拒绝；空解析结果也拒绝——无 IP 可固定）；字面私网 IP
/// 同样拒绝。开关 `IPTV_TEST_ALLOW_PRIVATE_UPSTREAMS=1` 时只跳过 IP
/// 段校验（scheme 校验保留），仍须解析成功才能固定。
/// 返回首个 IP：多 IP 时只固定其中一个已校验通过的，调用方须把返回值
/// 经 `pin_target` 传给 `ClientBuilder::resolve`，不要再让客户端二
/// 次解析同一主机名。
pub async fn resolve_checked_ip(url: &str) -> anyhow::Result<IpAddr> {
    Ok(resolve_checked_ips(url).await?[0])
}

/// C35-L4：同 `resolve_checked_ip` 校验，返回全部已校验 IP
/// （去重保序）——调用方连接失败时可逐个回退固定其余 IP，
/// 旧版只固定首个，首 IP 不通即整单失败。校验口径不变：
/// 任一 IP 落禁段/自有即整单拒绝，不挑拣放行。
pub async fn resolve_checked_ips(url: &str) -> anyhow::Result<Vec<IpAddr>> {
    let parsed = url::Url::parse(url)?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        anyhow::bail!("only http/https urls allowed");
    }
    if port_is_blocked(&parsed) {
        anyhow::bail!("url port is blocked");
    }
    let Some(host) = parsed.host_str() else {
        anyhow::bail!("url has no host");
    };
    if is_private_host(host) && !test_allow_private_upstreams() {
        anyhow::bail!("url host is private");
    }
    let port = parsed.port_or_known_default().unwrap_or(443);
    let ips = resolve_host_ips(host, port).await?;
    if ips.is_empty() {
        anyhow::bail!("url resolves to no address");
    }
    if !test_allow_private_upstreams() {
        if let Some(bad) = ips.iter().find(|ip| ip_is_blocked(**ip)) {
            anyhow::bail!("url resolves to private address {bad}");
        }
        // 中1（v0.1.27）：解析到本机自有公网地址同样拒绝，
        // 分片/清单/源拉取共用此入口，一处封堵全路径。
        // C-M2：一次取表批量判定。
        let self_addrs = self_addresses().await;
        for ip in &ips {
            if is_self_in(*ip, &self_addrs) {
                anyhow::bail!("url resolves to a self address {ip}");
            }
        }
    }
    let mut uniq: Vec<IpAddr> = Vec::new();
    for ip in ips {
        if !uniq.contains(&ip) {
            uniq.push(ip);
        }
    }
    // C37-M6：回退候选截断 4 个——校验已覆盖全部解析结果
    // （任一禁段/自有整单拒绝，截断不放松封堵），但连接
    // 回退不再逐个重发带凭证请求打遍 DNS 返回的几十个 IP。
    // C42-L8：截断前按地址族交错——DNS 原序前 4 全是不可达
    // IPv6 时可用 IPv4 被截掉；交错后两族都进候选。
    let mut uniq = order_ip_candidates(uniq);
    uniq.truncate(MAX_IP_FALLBACK_CANDIDATES);
    Ok(uniq)
}

/// C37-M6：单跳连接回退最多尝试的已校验 IP 数。
pub const MAX_IP_FALLBACK_CANDIDATES: usize = 4;

/// C42-L8：候选 IP 按族交错（首元素所在族打头，族内保序）
/// ——Happy-Eyeballs 式排序，截断 4 个时两族都有机会，
/// 不再被 DNS 原序的同族长串挤掉另一族。
fn order_ip_candidates(ips: Vec<IpAddr>) -> Vec<IpAddr> {
    let first_is_v4 = ips.first().is_some_and(|ip| ip.is_ipv4());
    let (mut a, mut b): (Vec<IpAddr>, Vec<IpAddr>) = (Vec::new(), Vec::new());
    for ip in ips {
        if ip.is_ipv4() == first_is_v4 {
            a.push(ip);
        } else {
            b.push(ip);
        }
    }
    let mut out = Vec::with_capacity(a.len() + b.len());
    let mut ai = a.into_iter();
    let mut bi = b.into_iter();
    loop {
        match (ai.next(), bi.next()) {
            (Some(x), Some(y)) => {
                out.push(x);
                out.push(y);
            }
            (Some(x), None) => {
                out.push(x);
                out.extend(ai);
                break;
            }
            (None, Some(y)) => {
                out.push(y);
                out.extend(bi);
                break;
            }
            (None, None) => break,
        }
    }
    out
}

/// 中29：跨源重定向可保留的自定义头安全名单——名单外一律
/// 剥离（旧版只剥 7 个敏感头，X-Custom-Token 等自定义凭证
/// 头跨源原样转发泄漏）。名单只含无凭证语义的通用头；
/// User-Agent/Referer 是订阅源最常见的必需头。
pub fn is_cross_origin_safe_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        // C32-L7：Referer 跨源不保留（泄漏源站地址/路径）。
        "user-agent"
            | "accept"
            | "accept-language"
            | "accept-encoding"
            | "cache-control"
            | "pragma"
            | "range"
            | "if-modified-since"
            | "if-none-match"
    )
}

/// 低30：上游 URL 日志脱敏——只保留 scheme://host[:port]/path
/// 前段，剥掉 userinfo 与 query（token 常藏在 query 里）。
/// 解析失败返回占位串，绝不回显原文。
pub fn redact_url_for_log(raw: &str) -> String {
    let Ok(u) = url::Url::parse(raw) else {
        return "<invalid-url>".to_string();
    };
    let host = u.host_str().unwrap_or("");
    let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
    let path = u.path();
    let path = if path.len() > 80 {
        format!(
            "{}…",
            &path[..path
                .char_indices()
                .take_while(|(i, _)| *i < 80)
                .last()
                .map(|(i, c)| i + c.len_utf8())
                .unwrap_or(0)]
        )
    } else {
        path.to_string()
    };
    format!("{}://{host}{port}{path}", u.scheme())
}

/// 敏感请求头：跨源重定向时必须剥离，避免把上游凭证泄给第三方。
pub fn is_sensitive_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "authorization"
            | "cookie"
            | "proxy-authorization"
            | "x-api-key"
            | "api-key"
            | "x-auth-token"
            | "x-access-token"
    )
}

/// 两 URL 是否同源（scheme/host/有效端口一致）。
pub fn same_origin(a: &url::Url, b: &url::Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str().map(|h| h.to_ascii_lowercase())
            == b.host_str().map(|h| h.to_ascii_lowercase())
        && a.port_or_known_default() == b.port_or_known_default()
}

/// 重定向是否允许：https→http 降级且当前请求带凭证（URL userinfo 或
/// 敏感头）时拒绝，避免明文泄漏；其余由调用方跨源剥离敏感头后跟随。
pub fn redirect_allowed(from: &url::Url, to: &url::Url, has_sensitive_headers: bool) -> bool {
    let downgrade = from.scheme() == "https" && to.scheme() == "http";
    let has_url_credentials = !from.username().is_empty() || from.password().is_some();
    !(downgrade && (has_url_credentials || has_sensitive_headers))
}

/// 固定连接用的 DNS 覆盖（N2）：域名 host 返回 `(host, ip:port)`，
/// 供调用方 `ClientBuilder::resolve(&host, addr)`；字面 IP 返回 `None`
/// （无 DNS 可重绑定，reqwest 直连该 IP 即可）。reqwest 的覆盖只替换
/// DNS 解析：TLS SNI 与 Host 头仍用原主机名，证书校验不受影响。
/// host 统一小写：`url` 解析已把域名小写化，这里再防御一次，避免
/// 覆盖键大小写不一致导致回落到真实 DNS。
pub fn pin_target(url: &url::Url, ip: IpAddr) -> Option<(String, SocketAddr)> {
    let host = strip_ip_brackets(url.host_str()?).to_ascii_lowercase();
    if host.parse::<IpAddr>().is_ok() {
        return None;
    }
    let port = url.port_or_known_default().unwrap_or(443);
    Some((host, SocketAddr::new(ip, port)))
}

/// C45 尾点域名：host 带尾点（`example.com.`）时
/// reqwest 实际查询名与覆盖键是否一致未经实测——
/// 带点/去点两键都登记，任一查询形态都命中固定 IP，
/// 不回落真实 DNS 留重绑定窗口。调用方逐项
/// `ClientBuilder::resolve`。
pub fn pin_targets(url: &url::Url, ip: IpAddr) -> Vec<(String, SocketAddr)> {
    let Some((host, addr)) = pin_target(url, ip) else {
        return Vec::new();
    };
    let trimmed = host.trim_end_matches('.').to_string();
    if trimmed.is_empty() || trimmed == host {
        vec![(host, addr)]
    } else {
        vec![(host, addr), (trimmed, addr)]
    }
}

/// A45-L13/C45-L7：path 段是否疑似一次性 token。
/// 段先 percent-decode 再判形态（`%2B`/`%2F`/`%3D`
/// 编码形态旧版漏检）；含 `=`、base64 字符（`+`/`~`/
/// `:`）、或字母数字混合高熵短段（≥16 字符且字符
/// 种类 ≥10、含数字与字母）都算 token。已知静态段
/// （live/index/playlist 等）与纯数字段豁免，普通
/// 频道路径不误禁回退（误禁代价只是头超时不换 IP）。
fn path_segment_looks_like_token(seg: &str) -> bool {
    // percent-decode（非法 % 原样保留）。
    let bytes = seg.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = |b: u8| -> Option<u8> {
                match b {
                    b'0'..=b'9' => Some(b - b'0'),
                    b'a'..=b'f' => Some(b - b'a' + 10),
                    b'A'..=b'F' => Some(b - b'A' + 10),
                    _ => None,
                }
            };
            if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                decoded.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        decoded.push(bytes[i]);
        i += 1;
    }
    let seg = String::from_utf8_lossy(&decoded);
    // 剥已知静态扩展名后判 stem（`a1b2….ts` 的 stem）。
    let stem = match seg.rsplit_once('.') {
        Some((stem, ext))
            if matches!(
                ext.to_ascii_lowercase().as_str(),
                "ts" | "m2ts"
                    | "mts"
                    | "m4s"
                    | "mp4"
                    | "mov"
                    | "mkv"
                    | "webm"
                    | "aac"
                    | "mp3"
                    | "flac"
                    | "ogg"
                    | "opus"
                    | "wav"
                    | "m3u8"
                    | "m3u"
                    | "mpd"
                    | "key"
                    | "bin"
                    | "dat"
                    | "seg"
                    | "chunk"
                    | "part"
                    | "cmfv"
                    | "cmfa"
                    | "html"
                    | "php"
                    | "asp"
                    | "aspx"
                    | "jsp"
                    | "json"
                    | "xml"
                    | "txt"
            ) =>
        {
            stem
        }
        _ => &seg,
    };
    let lower = stem.to_ascii_lowercase();
    if stem.is_empty()
        || stem.bytes().all(|b| b.is_ascii_digit())
        || matches!(
            lower.as_str(),
            "live"
                | "hls"
                | "stream"
                | "streams"
                | "index"
                | "playlist"
                | "manifest"
                | "chunklist"
                | "media"
                | "video"
                | "audio"
                | "segment"
                | "segments"
                | "seg"
                | "file"
                | "files"
                | "play"
                | "channel"
                | "channels"
                | "tv"
                | "vod"
                | "dash"
                | "master"
                | "variant"
                | "quality"
                | "hd"
                | "sd"
                | "fhd"
                | "uhd"
                | "4k"
                | "1080p"
                | "720p"
                | "480p"
                | "360p"
                | "default"
                | "main"
                | "sub"
                | "source"
                | "output"
                | "input"
                | "cdn"
                | "edge"
        )
    {
        return false;
    }
    if stem.contains('=') {
        return true;
    }
    // base64 原生字符（+ / ~ :）出现在长段里。
    if stem.len() >= 12 && stem.bytes().any(|b| matches!(b, b'+' | b'~' | b':')) {
        return true;
    }
    if stem.len() < 16 {
        return false;
    }
    let has_digit = stem.bytes().any(|b| b.is_ascii_digit());
    let has_alpha = stem.bytes().any(|b| b.is_ascii_alphabetic());
    if !has_digit || !has_alpha {
        // 纯字母长段（频道名连写）不算；纯数字已豁免。
        // 例外：≥32 字符字母数字/-/_ 段旧口径保留。
        return stem.len() >= 32
            && stem
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    }
    let distinct: std::collections::HashSet<u8> = stem.bytes().collect();
    distinct.len() >= 10
        && stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'~'))
}

/// A45-L13/C45-L7：本跳请求是否可在头超时后换 IP
/// 重发（三处共用：proxy/worker/logo 下载）——无
/// query/userinfo、path 无疑似一次性 token 段、且本
/// 跳实际发送的头全为跨源安全头才允许。头超时后
/// 请求可能已达上游，带凭证重发可消费一次性 token；
/// 连接类错误（请求未发出）回退不受此限。
pub fn allow_timeout_fallback<'a>(
    url: &url::Url,
    hop_header_names: impl IntoIterator<Item = &'a str>,
) -> bool {
    let hop_sensitive = hop_header_names.into_iter().any(|n| {
        is_sensitive_header(n)
            || !is_cross_origin_safe_header(n)
            || n.eq_ignore_ascii_case("referer")
    });
    let path_has_token = url
        .path_segments()
        .map(|segments| segments.into_iter().any(path_segment_looks_like_token))
        .unwrap_or(false);
    !hop_sensitive
        && !path_has_token
        && url.query().is_none()
        && url.username().is_empty()
        && url.password().is_none()
}

/// C45-L12：错误文本里所有 http(s) URL 脱敏（剥
/// userinfo/query/fragment，路径截 80 字符）——
/// reqwest 错误常带重定向后完整 URL（含 query
/// token），只 replace 源 URL 原文挡不住。URL 以
/// 空白/引号/括号为界，尾随标点不吞。
pub fn redact_urls_in_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    loop {
        let http = rest.find("http://");
        let https = rest.find("https://");
        let start = match (http, https) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => break,
        };
        out.push_str(&rest[..start]);
        let tail = &rest[start..];
        let end = tail
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ']' | '}')
            })
            .unwrap_or(tail.len());
        let (mut url, _) = tail.split_at(end);
        // 尾随句读标点不属于 URL。
        while url.len() > 8 && url.ends_with(['.', ',', ';', ':']) {
            url = &url[..url.len() - 1];
        }
        let suffix = &tail[url.len()..end];
        out.push_str(&redact_url_for_log(url));
        out.push_str(suffix);
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn private_host_detection() {
        assert!(is_private_host("127.0.0.1"));
        assert!(is_private_host("10.0.0.5"));
        assert!(is_private_host("192.168.1.1"));
        assert!(!is_private_host("8.8.8.8"));
        assert!(!is_private_host("example.com"));
        // `Url::host_str()` 对 IPv6 字面量带括号，去括号后才能判成 IP。
        assert!(is_private_host("[::1]"));
        assert!(is_private_host("[::ffff:127.0.0.1]"));
        assert!(is_private_host("[::ffff:10.0.0.5]"));
        assert!(!is_private_host("[::ffff:8.8.8.8]"));
        assert!(!is_private_host("[2001:4860:4860::8888]"));
    }

    #[test]
    fn blocked_ranges() {
        // 链路本地 / 元数据服务 / CGNAT / 基准测试 / 保留段一律禁。
        for ip in [
            "169.254.169.254",
            "100.64.0.1",
            "198.18.0.1",
            "240.0.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "192.0.2.1",
            // N18：0.0.0.0/8 与 192.0.0.0/24、IPv6 文档段。
            "0.1.2.3",
            "192.0.0.170",
            "192.0.0.171",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "2001:db8::1",
            "2001:db8:85a3::8a2e:370:7334",
        ] {
            assert!(ip_is_blocked(ip.parse().unwrap()), "{ip} should be blocked");
        }
        assert!(!ip_is_blocked("8.8.8.8".parse().unwrap()));
        assert!(!ip_is_blocked("1.1.1.1".parse().unwrap()));
        assert!(!ip_is_blocked("2001:4860:4860::8888".parse().unwrap()));
    }

    #[test]
    fn transition_prefix_unpacking() {
        // v0.1.17：6to4 / Teredo / NAT64 解包后按内嵌 IPv4 递归判段。
        // 内嵌私网/回环/链路本地一律拦，内嵌公网不误拦。
        for ip in [
            // 6to4 2002::/16：内嵌 IPv4 在第 3–6 字节。
            "2002:7f00:1::",    // 127.0.0.1
            "2002:a00:1::",     // 10.0.0.1
            "2002:c0a8:101::",  // 192.168.1.1
            "2002:a9fe:a9fe::", // 169.254.169.254
            // Teredo 2001::/32：最后 4 字节按位取反才是真实地址。
            "2001::80ff:fffe", // ~127.0.0.1
            "2001::f5ff:ffff", // ~10.0.0.0
            "2001::5601:5601", // ~169.254.169.254（a9fe:a9fe 取反）
            // NAT64 64:ff9b::/96：最后 4 字节即内嵌地址；
            // 64:ff9b:1::/48 按 RFC 6052 /48 编码（v4 前 16 位
            // 在第 7-8 字节、u 字节为 0、后 16 位在第 10-11 字节）。
            "64:ff9b::7f00:1",        // 127.0.0.1
            "64:ff9b::a00:1",         // 10.0.0.1
            "64:ff9b:1:7f00:0:100::", // 127.0.0.1（/48 段）
            "64:ff9b:1:c0a8:1:100::", // 192.168.1.1（/48 段）
        ] {
            assert!(ip_is_blocked(ip.parse().unwrap()), "{ip} should be blocked");
        }
        for ip in [
            "2002:808:808::",        // 6to4 内嵌 8.8.8.8
            "2002:101:101::",        // 6to4 内嵌 1.1.1.1
            "2001::f7f7:f7f7",       // Teredo 内嵌 8.8.8.8（取反后）
            "2001::a9fe:a9fe",       // Teredo 内嵌 86.1.86.1（取反后）
            "64:ff9b::808:808",      // NAT64 内嵌 8.8.8.8
            "64:ff9b:1:808:8:800::", // NAT64 /48 内嵌 8.8.8.8
            "2001:4860:4860::8888",
        ] {
            assert!(
                !ip_is_blocked(ip.parse().unwrap()),
                "{ip} must not be blocked"
            );
        }
        // 字面量形式的 URL 校验同样走解包路径。
        assert!(is_private_host("[2002:7f00:1::]"));
        assert!(!is_private_host("[2002:808:808::]"));
        assert!(is_private_host("[64:ff9b::7f00:1]"));
    }

    #[tokio::test]
    async fn transition_prefix_url_check() {
        assert!(check_url_allowed("http://[2002:7f00:1::]/x.m3u")
            .await
            .is_err());
        assert!(check_url_allowed("http://[2001::80ff:fffe]/x.m3u")
            .await
            .is_err());
        assert!(check_url_allowed("http://[64:ff9b::7f00:1]/x.m3u")
            .await
            .is_err());
        assert!(check_url_allowed("http://[2002:808:808::]/x").await.is_ok());
        assert!(check_url_allowed("http://[64:ff9b::808:808]/x")
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn dns_lookup_timeout() {
        // v0.1.17：超时包装已接线——零超时下解析必然来不及完成
        //（`lookup_host` 首轮 poll 一定 Pending，走 blocking 线程），
        // 必须返回 Err 且不能挂起。用 1ms 测不可靠：沙箱 DNS 会把
        // 任意域名瞬间劫持解析到 198.18/15，1ms 内就能回包。
        let start = std::time::Instant::now();
        let r =
            resolve_host_ips_with_timeout("nonexistent.invalid", 80, StdDuration::from_millis(0))
                .await;
        assert!(r.is_err(), "timed-out lookup must error: {r:?}");
        assert!(
            start.elapsed() < StdDuration::from_secs(5),
            "dns lookup must not hang"
        );
        // 字面 IP 不走 DNS：零超时也不影响。
        let ips = resolve_host_ips_with_timeout("8.8.8.8", 80, StdDuration::from_millis(0))
            .await
            .unwrap();
        assert_eq!(ips.len(), 1);
    }

    #[test]
    fn ips_overlap_and_public() {
        let a: Vec<IpAddr> = vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))];
        let b: Vec<IpAddr> = vec![
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        ];
        assert!(ips_overlap(&a, &b));
        assert!(!ips_overlap(&a, &[IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))]));
        assert!(all_ips_public(&b));
        assert!(!all_ips_public(&[IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]));
        assert!(!all_ips_public(&[]));
    }

    #[tokio::test]
    async fn literal_ip_url_check() {
        assert!(check_url_allowed("http://127.0.0.1/x.m3u").await.is_err());
        assert!(
            check_url_allowed("http://169.254.169.254/latest/meta-data/")
                .await
                .is_err()
        );
        assert!(check_url_allowed("ftp://example.com/x").await.is_err());
        // 正向用字面公网 IP：不依赖外部 DNS（沙箱 DNS 会把域名劫持到
        // 198.18/15，域名正向用例在沙箱里无法断言）。
        assert!(check_url_allowed("http://8.8.8.8/x").await.is_ok());
    }

    #[tokio::test]
    async fn resolve_literal_ip() {
        let ips = resolve_host_ips("127.0.0.1", 80).await.unwrap();
        assert_eq!(ips.len(), 1);
        assert!(ips_overlap(
            &ips,
            &[IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))]
        ));
        // 带括号的 IPv6 字面量（`Url::host_str()` 的形式）同样直接返回。
        let ips = resolve_host_ips("[2001:4860:4860::8888]", 80)
            .await
            .unwrap();
        assert_eq!(ips.len(), 1);
        assert_eq!(ips[0], "2001:4860:4860::8888".parse::<IpAddr>().unwrap());
    }

    #[tokio::test]
    async fn resolve_checked_ip_literal() {
        // 字面公网 IP：不依赖外部 DNS，直接返回该 IP。
        assert_eq!(
            resolve_checked_ip("http://8.8.8.8/x").await.unwrap(),
            "8.8.8.8".parse::<IpAddr>().unwrap()
        );
        // 字面私网 IP 与非 http(s) 照样拒绝（开关未开）。
        assert!(resolve_checked_ip("http://127.0.0.1/x").await.is_err());
        assert!(resolve_checked_ip("http://10.0.0.5/x").await.is_err());
        assert!(resolve_checked_ip("ftp://8.8.8.8/x").await.is_err());
        // IPv6 字面地址同样走直连路径。
        assert_eq!(
            resolve_checked_ip("http://[2001:4860:4860::8888]/x")
                .await
                .unwrap(),
            "2001:4860:4860::8888".parse::<IpAddr>().unwrap()
        );
        assert!(resolve_checked_ip("http://[::1]/x").await.is_err());
    }

    #[test]
    fn pin_target_rules() {
        // 域名返回 (host, ip:port)，端口取 URL 端口。
        let url = url::Url::parse("http://example.com:8080/x").unwrap();
        assert_eq!(
            pin_target(&url, "93.184.216.34".parse().unwrap()),
            Some((
                "example.com".to_string(),
                "93.184.216.34:8080".parse().unwrap()
            ))
        );
        // 无显式端口时取 scheme 默认端口。
        let url = url::Url::parse("https://example.com/x").unwrap();
        assert_eq!(
            pin_target(&url, "93.184.216.34".parse().unwrap()),
            Some((
                "example.com".to_string(),
                "93.184.216.34:443".parse().unwrap()
            ))
        );
        // 字面 IP（v4/v6）不固定：无 DNS 可重绑定。
        let url = url::Url::parse("http://8.8.8.8/x").unwrap();
        assert_eq!(pin_target(&url, "8.8.8.8".parse().unwrap()), None);
        let url = url::Url::parse("http://[2001:4860:4860::8888]/x").unwrap();
        assert_eq!(
            pin_target(&url, "2001:4860:4860::8888".parse().unwrap()),
            None
        );
        // IPv6 固定地址正常构造。
        let url = url::Url::parse("http://example.com/x").unwrap();
        assert_eq!(
            pin_target(&url, "2001:4860:4860::8888".parse().unwrap()),
            Some((
                "example.com".to_string(),
                "[2001:4860:4860::8888]:80".parse().unwrap()
            ))
        );
    }
    #[test]
    fn self_address_forms_and_env_parse() {
        // C-M1：过渡/映射/ISATAP 内嵌自有 IP 命中。
        let self_addrs: Vec<IpAddr> = vec!["203.0.113.7".parse().unwrap()];
        for ip in [
            "203.0.113.7",
            "::ffff:203.0.113.7",
            "2002:cb00:7107::",   // 6to4 内嵌
            "64:ff9b::cb00:7107", // NAT64 内嵌
            "2001:db8::5efe:cb00:7107",
        ] {
            assert!(is_self_in(ip.parse().unwrap(), &self_addrs), "{ip}");
        }
        assert!(!is_self_in("203.0.113.8".parse().unwrap(), &self_addrs));
        // C-L10：env 条目形态容忍与无效判定。
        assert_eq!(
            parse_self_address_item("[2001:4860:4860::8888]"),
            Some(Ok("2001:4860:4860::8888".parse().unwrap()))
        );
        assert_eq!(
            parse_self_address_item("203.0.113.7:8081"),
            Some(Ok("203.0.113.7".parse().unwrap()))
        );
        assert_eq!(
            parse_self_address_item("Example.COM:443"),
            Some(Err("example.com".to_string()))
        );
        assert_eq!(parse_self_address_item("not a host!"), None);
        assert_eq!(parse_self_address_item("http://x.example"), None);
        // 接口枚举解析（fib_trie / if_inet6 样本）。
        let trie = "  +-- 203.0.113.0/24 2 0 2\n     |-- 203.0.113.7\n        /32 host LOCAL\n     |-- 203.0.113.255\n        /32 link BROADCAST\n";
        assert_eq!(
            parse_fib_trie(trie),
            vec!["203.0.113.7".parse::<IpAddr>().unwrap()]
        );
        let if6 = "20010486486000000000000000008888 02 40 00 80 eth0\n";
        assert_eq!(parse_if_inet6(if6).len(), 1);
    }

    #[tokio::test]
    async fn blocked_port_url_check() {
        // C-M3：敏感端口在统一入口封堵（清单/Worker/台标同享）。
        assert!(check_url_allowed("http://8.8.8.8:6379/x").await.is_err());
        assert!(resolve_checked_ip("http://8.8.8.8:22/x").await.is_err());
        assert!(check_url_allowed("http://8.8.8.8:8080/x").await.is_ok());
    }

    #[test]
    fn self_refresh_guard_and_stale_cap() {
        // C35-H1：守卫 Drop（含取消/panic 路径）复位标志
        // （独立标志测，不与并行用例抢全局 SELF_REFRESHING）。
        static FLAG: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        {
            let g = SelfRefreshGuard::try_acquire_on(&FLAG).expect("first acquire");
            assert!(SelfRefreshGuard::try_acquire_on(&FLAG).is_none());
            drop(g);
        }
        assert!(SelfRefreshGuard::try_acquire_on(&FLAG).is_some());
        // C35-M1：退避新鲜期内越过 stale_deadline 不可用。
        let now = std::time::Instant::now();
        let c = SelfAddrCache {
            at: now,
            addrs: vec!["8.8.8.8".parse().unwrap()],
            stale_deadline: Some(now - StdDuration::from_secs(1)),
            fail_streak: 1,
            partial_cold: false,
            stale_extensions: 0,
        };
        assert_eq!(self_cache_usable(&c, now), None);
        let c2 = SelfAddrCache {
            at: now - StdDuration::from_secs(120),
            addrs: vec!["8.8.8.8".parse().unwrap()],
            stale_deadline: None,
            fail_streak: 0,
            partial_cold: false,
            stale_extensions: 0,
        };
        assert_eq!(self_cache_usable(&c2, now), Some(false));
        // C42-M4：完整表 idle 1 小时仍 SWR（首请求不 502），
        // 超 24 小时才不可用；残缺表守 600 秒上限。
        let idle = SelfAddrCache {
            at: now - StdDuration::from_secs(3600),
            addrs: vec!["8.8.8.8".parse().unwrap()],
            stale_deadline: None,
            fail_streak: 0,
            partial_cold: false,
            stale_extensions: 0,
        };
        assert_eq!(self_cache_usable(&idle, now), Some(false));
        let ancient = SelfAddrCache {
            at: now - StdDuration::from_secs(25 * 3600),
            ..SelfAddrCache {
                at: now,
                addrs: vec![],
                stale_deadline: None,
                fail_streak: 0,
                partial_cold: false,
                stale_extensions: 0,
            }
        };
        assert_eq!(self_cache_usable(&ancient, now), None);
        // C42-L8：候选交错，两族都进前 4。
        let ordered = order_ip_candidates(vec![
            "2001:db8::1".parse().unwrap(),
            "2001:db8::2".parse().unwrap(),
            "2001:db8::3".parse().unwrap(),
            "2001:db8::4".parse().unwrap(),
            "8.8.8.8".parse().unwrap(),
        ]);
        assert!(ordered[..4].iter().any(|ip| ip.is_ipv4()));
        // C35-L3：k8s 等敏感端口封堵，媒体端口不误封。
        for p in [
            6443u16, 10250, 8500, 5985, 88, 465, 636, 1521, 3128, 5601, 10000,
        ] {
            assert!(BLOCKED_PORTS.contains(&p), "{p}");
        }
        for p in [554u16, 1935, 8000, 8080, 8888, 25461] {
            assert!(!BLOCKED_PORTS.contains(&p), "{p}");
        }
    }

    #[test]
    fn redirect_credential_rules() {
        let https = url::Url::parse("https://example.com/a").unwrap();
        let http = url::Url::parse("http://example.com/a").unwrap();
        let other = url::Url::parse("https://other.example/a").unwrap();
        assert!(same_origin(
            &https,
            &url::Url::parse("https://example.com:443/b").unwrap()
        ));
        assert!(!same_origin(&https, &other));
        assert!(!redirect_allowed(&https, &http, true));
        assert!(redirect_allowed(&https, &http, false));
        let cred = url::Url::parse("https://user:pass@example.com/a").unwrap();
        assert!(!redirect_allowed(&cred, &http, false));
        assert!(is_sensitive_header("Authorization"));
        assert!(is_sensitive_header("cookie"));
        assert!(!is_sensitive_header("user-agent"));
    }
}
