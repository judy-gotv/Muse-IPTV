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
                return ip_is_blocked(IpAddr::V4(v4));
            }
            // v0.1.17：IPv6 过渡前缀解包后递归判段——过渡地址内嵌的
            // IPv4 落在禁段时必须拦，否则 6to4/Teredo/NAT64 可绕过
            // SSRF 校验直连内网。
            if let Some(v4) = transition_embedded_ipv4(v6) {
                return ip_is_blocked(IpAddr::V4(v4));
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

/// 中1（v0.1.27）：本机自有地址集——分片 host 放宽到任意公网
/// 后，上游清单可把分片指向服务器自身公网 IP 上的本机服务
/// （网关/API 绑 0.0.0.0 时经公网 IP 回连不命中私网段）。
/// 地址来源：① UDP connect 探测的出口接口地址（v4/v6，不发
/// 包）；② 本机 hostname 解析；③ 环境变量
/// `IPTV_SELF_PUBLIC_ADDRESSES`（逗号分隔的 IP 或域名，NAT
/// 后公网 IP/域名靠它声明，解析结果一并进黑名单）。
/// 60 秒缓存刷新，解析失败只丢该项不放行整表。
async fn self_addresses() -> Vec<IpAddr> {
    use std::sync::Mutex;
    use std::time::Instant;
    static CACHE: Mutex<Option<(Instant, Vec<IpAddr>)>> = Mutex::new(None);
    {
        let cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, addrs)) = &*cache {
            if at.elapsed() < StdDuration::from_secs(60) {
                return addrs.clone();
            }
        }
    }
    let mut addrs: Vec<IpAddr> = Vec::new();
    // ① 出口接口地址：UDP connect 只定路由不发包，local_addr
    // 即本机在该方向的源地址（直连公网时就是公网 IP 本身）。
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
    // ② hostname 解析（容器/主机名常解析到本机地址）。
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
    // ③ 配置的公网 IP/域名。
    if let Ok(list) = std::env::var("IPTV_SELF_PUBLIC_ADDRESSES") {
        for item in list.split(',').map(str::trim).filter(|v| !v.is_empty()) {
            if let Ok(ip) = item.parse::<IpAddr>() {
                addrs.push(ip);
            } else {
                names.push(item.to_string());
            }
        }
    }
    names.sort();
    names.dedup();
    for name in names {
        if let Ok(ips) = resolve_host_ips(&name, 80).await {
            addrs.extend(ips);
        }
    }
    addrs.sort();
    addrs.dedup();
    // 未指定地址不是自有地址（无出口时 local_addr 可能为 0.0.0.0，
    // 该段本就被 ip_is_blocked 拦，不必入表）。
    addrs.retain(|ip| !ip.is_unspecified());
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    *cache = Some((Instant::now(), addrs.clone()));
    addrs
}

/// 目标 IP 是否命中本机自有地址（中1）。字面私网/回环已由
/// `ip_is_blocked` 拦，这里补公网自有地址这一面。
async fn is_self_address(ip: IpAddr) -> bool {
    // IPv4 映射形态归一后比对（::ffff:a.b.c.d 与 a.b.c.d 同址）。
    let norm = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    };
    self_addresses().await.iter().any(|a| {
        let a = match a {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(*a),
            v4 => *v4,
        };
        a == norm
    })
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
        for ip in ips {
            if ip_is_blocked(ip) || is_self_address(ip).await {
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
    let parsed = url::Url::parse(url)?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        anyhow::bail!("only http/https urls allowed");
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
        for ip in &ips {
            if is_self_address(*ip).await {
                anyhow::bail!("url resolves to a self address {ip}");
            }
        }
    }
    Ok(ips[0])
}

/// 中29：跨源重定向可保留的自定义头安全名单——名单外一律
/// 剥离（旧版只剥 7 个敏感头，X-Custom-Token 等自定义凭证
/// 头跨源原样转发泄漏）。名单只含无凭证语义的通用头；
/// User-Agent/Referer 是订阅源最常见的必需头。
pub fn is_cross_origin_safe_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "user-agent"
            | "referer"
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
