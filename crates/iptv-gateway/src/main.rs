//! 单端口网关（Muse-IPTV）。
//!
//! 对外只暴露一个端口（默认 `:8081`），按路径把请求分发给三个内部服务：
//! - `/admin` 与 `/admin/*` → 管理后台（后台路由本身就带 `/admin` 前缀，
//!   转发时**不剥离**，页面内所有链接与 POST 路径原样可用）
//! - `/api/v1/*`、`/sub/*`、`/p/*`、`/healthz`、`/metrics` → API
//! - 其余 `/api/*`（Leptos server function，`/api/<名><hash>`，无 `/v1/`）：
//!   带 `iptv_admin_sid` Cookie → 后台，无 → 门户（后台/门户各提供自己
//!   的 server fn；全送 API 的话 API 不认这些路径，全部 404）
//! - 其余（`/`、`/me`、`/channels`、`/watch/*`、`/design.css`…）→ 门户
//! - `/favicon.ico` → 网关直接回内嵌小图标（不转发，避免 404）
//!
//! 转发是流式的：请求/响应 body 直接透传不缓冲整包，`/p/*` 视频分片与
//! M3U multipart 上传都能过；`Range` / `Cookie` / `Set-Cookie` 原样透传；
//! `X-Forwarded-For` 写成直连客户端 IP（API 的 `client_ip` 取首位，
//! 限流与播放 IP 统计才能看到真实 IP）。注意：客户端自带的 XFF 不可信
//! （伪造首项可绕过按 IP 限流），网关默认**覆盖**为直连对端 IP；只有在
//! 网关前面还有一层自己可信的反代（nginx/Caddy 已写好 XFF）时，才设
//! `GATEWAY_TRUST_XFF=1` 并把反代 IP 写进 `GATEWAY_TRUSTED_PROXIES`，
//! 改为追加。**无剥离反代时开此开关等于放弃按 IP 限流**：只有前置反代
//! 会剥离客户端伪造的 XFF 并写入真实 IP 时才能开；否则攻击者伪造的 XFF
//! 首项会被 API 当作真实 IP。
//! 同理网关把入站 `Host` 原样写进 `X-Forwarded-Host` 转发给上游：
//! reqwest 按上游 URL 重写 Host（127.0.0.1:8080/18081/18082），API 的
//! CSRF 中间件拿 X-Forwarded-Host 与浏览器 Origin 比对，否则所有带
//! 会话 Cookie 的写请求都会因 host 失配被 403（v0.1.2 服务器实测 B6）。
//!
//! 环境变量：
//! - `GATEWAY_BIND_ADDR`（默认 `0.0.0.0:8081`）：对外监听地址
//! - `GATEWAY_TRUST_XFF`（默认 `0`）：为 `1` 时信任入站 XFF 并追加对端 IP，
//!   但只在对端 IP 属于 `GATEWAY_TRUSTED_PROXIES` 白名单时才追加
//! - `GATEWAY_TRUSTED_PROXIES`（默认空）：逗号分隔的可信反代 IP 列表；
//!   空 = 不信任任何入站 XFF，即开关开启后仍只写网关自己看到的对端 IP；
//!   解析失败的条目忽略并记 warning
//! - `IPTV_API_BASE`（默认 `http://127.0.0.1:8080`）
//! - `IPTV_PORTAL_BASE`（默认 `http://127.0.0.1:18081`）
//! - `IPTV_ADMIN_BASE`（默认 `http://127.0.0.1:18082`）
// 作者: Passwd Word

use axum::{
    body::Body,
    extract::{ConnectInfo, Request, State},
    http::{header, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::any,
    Router,
};
use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tower::{Layer, ServiceExt};
use tower_http::compression::CompressionLayer;

/// 逐跳头：不透传，由 reqwest / axum 各自重新生成。
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Upstream {
    Api,
    Portal,
    Admin,
}

/// 请求是否带管理员会话 Cookie（`iptv_admin_sid` 非空）。
/// Leptos server function 按此分流：后台与门户各提供自己的 server fn，
/// 网关只凭这一个 Cookie 区分（门户会话 Cookie 是 `iptv_portal_sid`，
/// 名字不同，不会串）。
fn has_admin_cookie(headers: &header::HeaderMap) -> bool {
    headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|cookies| {
            cookies.split(';').any(|part| {
                let mut kv = part.trim().splitn(2, '=');
                kv.next().is_some_and(|k| k.trim() == "iptv_admin_sid")
                    && kv.next().is_some_and(|v| !v.trim().is_empty())
            })
        })
}

/// 是否后台 hydrate 静态产物（F1，纯函数）：`/pkg/iptv-admin` 后须
/// 紧跟 `.`（`.js`/`.wasm`/`.css`/`.d.ts`）、`_`（`_bg.wasm`）或
/// 路径结束；`/pkg/iptv-administrator.js` 这类形似名不算后台产物。
fn is_admin_pkg_asset(path: &str) -> bool {
    match path.strip_prefix("/pkg/iptv-admin") {
        Some(rest) => rest.is_empty() || rest.starts_with('.') || rest.starts_with('_'),
        None => false,
    }
}

/// 按请求路径决定分流目标（纯函数，见文末测试）。
/// 注意边界：`/adminx`、`/apiary`、`/healthz2` 都不是后台/API 路径，
/// 必须落到门户；`/p`、`/api` 这类无尾斜杠的裸前缀也归 API。
/// `/api/v1/*` 归 API；Leptos server function 按前缀分流（问题 2，
/// v0.1.10 方案 1）：门户的 server fn 用 `/api/p/*`，后台的用
/// `/api/a/*`（`#[server(prefix = ...)]`），前缀即身份，不看 Cookie——
/// 同一浏览器同时带 `iptv_admin_sid` 与 `iptv_portal_sid` 时，门户的
/// server fn 请求不再被误送到后台（后台无此 fn 会返回 HTML 壳，门户
/// WASM 反序列化失败）。旧的 `/api/<名><hash>` 路径（无前缀，历史
/// 客户端/缓存）仍按管理员 Cookie 回退到后台/门户。
/// F1（v0.1.18）：后台 hydrate 产物 `/pkg/iptv-admin.*`（js/wasm/css）
/// 按文件名分流到后台，不再一律落门户——门户与后台分开部署（各用
/// 各的 site 目录）时，门户目录里没有后台产物，旧分流会让后台
/// hydrate 全部 404 静默失效；合并 site 目录部署时后台目录里同样
/// 有这份文件，分流到后台不回归。门户产物 `/pkg/iptv-portal.*`
/// 与其余 `/pkg/*` 仍落门户。
fn route_for(path: &str, headers: &header::HeaderMap) -> Upstream {
    if is_admin_pkg_asset(path) || path == "/admin" || path.starts_with("/admin/") {
        Upstream::Admin
    } else if path == "/api"
        || path == "/api/v1"
        || path.starts_with("/api/v1/")
        || path == "/p"
        || path.starts_with("/p/")
        || path == "/sub"
        || path.starts_with("/sub/")
        || path == "/healthz"
        || path == "/metrics"
    {
        Upstream::Api
    } else if path == "/api/p" || path.starts_with("/api/p/") {
        Upstream::Portal
    } else if path == "/api/a" || path.starts_with("/api/a/") {
        Upstream::Admin
    } else if path.starts_with("/api/") {
        if has_admin_cookie(headers) {
            Upstream::Admin
        } else {
            Upstream::Portal
        }
    } else {
        Upstream::Portal
    }
}

/// 百分号解码一段路径为字节（纯函数）：`%XX` 必须是合法十六进制，
/// 否则返回 `None`（畸形编码直接 400，不转发给上游猜）。
fn pct_decode_segment(seg: &str) -> Option<Vec<u8>> {
    let bytes = seg.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = seg.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Some(out)
}

/// 段字节规范化重编码（纯函数）：解码后按 RFC 3986 pchar 集合重编码，
/// `%61dmin` → `admin`、`%20` 保持 `%20`、双重编码 `%252F` 保持
/// `%252F`。路由/缓存/压缩判定与转发用同一条规范化路径，网关判定
/// 与上游实际命中不再分歧（G3）。
fn pct_encode_segment(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        let keep = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b':'
                    | b'@'
            );
        if keep {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// 路径归一（v0.1.19，N-G1/N-G2/G3，纯函数）：WHATWG 等价处理，
/// 结果同时用于路由/缓存/压缩/转发，上游 reqwest 再解析也不会变。
/// - 裸 `//` 归一为根 `/`；其余以 `//` 开头是 protocol-relative
///   （`//evil.com/`），返回 `None` 直接 400；
/// - 反斜杠（裸 `\` 或编码 `%5C`）一律拒绝：浏览器按 WHATWG 把
///   `/\evil.com` 解析成站外地址（N-G2 开放重定向）；
/// - 编码斜杠 `%2F` 拒绝：段内含 `/` 与分段判定必然分歧；
/// - 点段（`.`/`..`，含 `%2e` 变体）按 WHATWG 消除：
///   `/pkg/../me` → `/me`、`/pkg/%2e%2e/me` → `/me`，私有页不再
///   借 `/pkg/` 前缀被打上 public 缓存头（N-G1）；
/// - 其余段百分号解码后规范重编码（`%61dmin` → `admin`），
///   连续斜杠折叠，尾斜杠保留（尾斜杠归一另行处理）。
fn normalize_path(path: &str) -> Option<String> {
    if path.contains('\\') {
        return None;
    }
    if path.starts_with("//") && path != "//" {
        return None;
    }
    let mut stack: Vec<String> = Vec::new();
    let mut trailing_slash = path.ends_with('/');
    let segments: Vec<&str> = path.split('/').collect();
    let last_nonempty = segments.iter().rposition(|seg| !seg.is_empty());
    for (idx, raw) in segments.iter().enumerate() {
        if raw.is_empty() {
            continue;
        }
        let decoded = pct_decode_segment(raw)?;
        if decoded == b"." {
            trailing_slash = true;
            continue;
        }
        if decoded == b".." {
            stack.pop();
            trailing_slash = true;
            continue;
        }
        // 段内斜杠/反斜杠/控制字符：判定与转发必然分歧，直接拒绝。
        if decoded
            .iter()
            .any(|&b| b == b'/' || b == b'\\' || b < 0x20 || b == 0x7f)
        {
            return None;
        }
        trailing_slash = Some(idx) == last_nonempty && path.ends_with('/');
        stack.push(pct_encode_segment(&decoded));
    }
    let mut out = String::from("/");
    out.push_str(&stack.join("/"));
    if trailing_slash && !stack.is_empty() {
        out.push('/');
    }
    Some(out)
}

/// 尾斜杠归一目标（纯函数）：仅页面 GET/HEAD；`/api/`、`/sub/`、`/p/`、
/// `/pkg/` 不归一，`/healthz/` 归一到 `/healthz`，保留 query。
fn trailing_slash_redirect(method: &Method, path: &str, query: Option<&str>) -> Option<String> {
    if !matches!(*method, Method::GET | Method::HEAD) || path == "/" || !path.ends_with('/') {
        return None;
    }
    if path.starts_with("/api/")
        || path.starts_with("/sub/")
        || path.starts_with("/p/")
        || path.starts_with("/pkg/")
    {
        return None;
    }
    let trimmed = path.trim_end_matches('/');
    // N-G2 纵深防御：Location 绝不以 `/\`、`\/`、`//` 开头
    //（浏览器按 WHATWG 会把 `/\evil.com` 解析成站外地址）。
    // normalize_path 已拒绝反斜杠，此处再断言一层。
    if trimmed.is_empty()
        || trimmed.starts_with("/\\")
        || trimmed.starts_with("\\/")
        || trimmed.starts_with("//")
    {
        return None;
    }
    // /healthz/ 与页面路径同理归一；其余带点号的静态文件路径不归一。
    if trimmed != "/healthz"
        && trimmed
            .rsplit('/')
            .next()
            .is_some_and(|seg| seg.contains('.'))
    {
        return None;
    }
    Some(match query {
        Some(q) if !q.is_empty() => format!("{trimmed}?{q}"),
        _ => trimmed.to_string(),
    })
}

/// 静态资源缓存头（v0.1.19，N-G1，纯函数）：精确白名单——只认
/// 已知产物全名（portal/admin 的 js/wasm/css/d.ts）、`/design.css`
/// 与 `/vendor/hls.min.js`；任意 `/pkg/*`、任意 `.css` 结尾都不再
/// 补 public。文件名不带内容哈希，故不标 immutable，一小时 +
/// must-revalidate（升级后最迟一小时刷新）。
fn static_cache_control(path: &str) -> Option<&'static str> {
    const KNOWN: &[&str] = &[
        "/design.css",
        "/vendor/hls.min.js",
        "/pkg/iptv-portal.js",
        "/pkg/iptv-portal.wasm",
        "/pkg/iptv-portal_bg.wasm",
        "/pkg/iptv-portal.css",
        "/pkg/iptv-portal.d.ts",
        "/pkg/iptv-portal_bg.wasm.d.ts",
        "/pkg/iptv-admin.js",
        "/pkg/iptv-admin.wasm",
        "/pkg/iptv-admin_bg.wasm",
        "/pkg/iptv-admin.css",
        "/pkg/iptv-admin.d.ts",
        "/pkg/iptv-admin_bg.wasm.d.ts",
    ];
    if KNOWN.contains(&path) {
        Some("public, max-age=3600, must-revalidate")
    } else {
        None
    }
}

/// 缓存头补发判定（纯函数）：只在上游 2xx/304、白名单路径、且
/// 响应不带 Set-Cookie 时才补 public；错误页不补（会被 CDN/
/// 浏览器缓存），206 部分内容不补（避免把分片当整文件缓存）。
/// N2-G2：白名单精确化后静态产物与会话无关，带会话 Cookie 也
/// 照常补 public——旧规则让已登录用户（wasm 主要使用者）每次
/// 全量重下重压；Set-Cookie 守卫保留（带 Set-Cookie 的响应
/// 仍不进共享缓存）。路径先经 normalize_path 归一，私有页借
/// 点段/编码探针命不中白名单（N-G1）。
fn cache_control_for(status: StatusCode, path: &str, has_set_cookie: bool) -> Option<&'static str> {
    let cacheable_status = (status.is_success() && status != StatusCode::PARTIAL_CONTENT)
        || status == StatusCode::NOT_MODIFIED;
    if !cacheable_status || has_set_cookie {
        return None;
    }
    static_cache_control(path)
}

/// 上传超时豁免判定（纯函数，N2-G1）：只限 POST
/// `/admin/sources/upload`——旧实现不分方法，GET/PUT 等同路径
/// 请求也绕过 60 秒总超时无限挂起。
fn is_upload_request(method: &Method, path: &str) -> bool {
    *method == Method::POST && path == "/admin/sources/upload"
}

/// 压缩跳过判定（纯函数，入参必须是 `normalize_path` 的归一结果）：
/// 播放路径 `/p/*` 与订阅 `/sub/*`（`*.m3u` / `*.m3u8`，大小写
/// 不敏感）不压——分片流式透传，压缩会缓冲并增加首帧延迟；
/// 订阅清单每次动态生成，压了也省不下什么。归一后 `/%70/seg.ts`
/// 已是 `/p/seg.ts`，判定与路由/转发一致（G3）。
fn skip_compression(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    path == "/p"
        || path.starts_with("/p/")
        || path == "/sub"
        || path.starts_with("/sub/")
        || lower.ends_with(".m3u")
        || lower.ends_with(".m3u8")
}

/// 全站 gzip 压缩，但排除播放路径 `/p/*`：分片流式透传，压缩会缓冲
/// 并增加首帧延迟。谓词用 tower-http 默认（小响应/图片/SSE 不压）。
async fn compression_middleware(req: Request, next: Next) -> Response {
    // 与 proxy 同一条归一路径判定；归一失败（400 拒绝类）不压缩。
    let skip = match normalize_path(req.uri().path()) {
        Some(normalized) => skip_compression(&normalized),
        None => true,
    };
    if skip {
        return next.run(req).await;
    }
    let service = CompressionLayer::new().gzip(true).layer(next);
    match service.oneshot(req).await {
        Ok(resp) => resp.map(Body::new),
        Err(err) => match err {},
    }
}

struct Gate {
    client: reqwest::Client,
    /// v0.1.17：`/p/*` 专用客户端——不设总超时（300 秒只包 `proxy`
    /// 的 send，即建连 + 响应头；响应头之后的 body 流由
    /// `upstream_response` 的 30 秒空闲超时覆盖，见 G2），只设
    /// 连接超时 5 秒；分片慢速出流不被总超时误杀。
    p_client: reqwest::Client,
    api: String,
    portal: String,
    admin: String,
    /// 是否信任入站 XFF（网关前有可信反代时才开，默认 false：直接覆盖）。
    trust_xff: bool,
    /// N17：可信反代白名单（`GATEWAY_TRUSTED_PROXIES`）；只有对端 IP
    /// 在此列时，`trust_xff` 才追加入站 XFF。空 = 不信任任何入站 XFF。
    trusted_proxies: Vec<IpAddr>,
}

/// 解析 `GATEWAY_TRUSTED_PROXIES`（逗号分隔 IP）；解析失败的条目忽略并记 warning。
fn parse_trusted_proxies(value: &str) -> Vec<IpAddr> {
    value
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .filter_map(|s| match s.parse::<IpAddr>() {
            Ok(ip) => Some(ip),
            Err(_) => {
                tracing::warn!("gateway: ignoring invalid GATEWAY_TRUSTED_PROXIES entry {s:?}");
                None
            }
        })
        .collect()
}

/// 把 IPv4-mapped IPv6（`::ffff:1.2.3.4`）归一化为 IPv4 再比较，
/// 否则白名单里的 `127.0.0.1` 永远匹配不上 `::ffff:127.0.0.1`。
fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

/// N17：对端 IP 是否在可信反代白名单内（纯函数，见文末测试）。
fn peer_is_trusted(peer_ip: IpAddr, trusted: &[IpAddr]) -> bool {
    let peer = normalize_ip(peer_ip);
    trusted.iter().any(|t| normalize_ip(*t) == peer)
}

/// 出站 X-Forwarded-Proto 取值（v0.1.17，纯函数）：网关无 TLS，默认
/// 写 `http`；只有对端在可信反代白名单内、且入站头声明 https 时才写
/// `https`（客户端直连时自带的 proto 头一律不信任）。
fn forwarded_proto(peer_trusted: bool, incoming: Option<&str>) -> &'static str {
    if peer_trusted && incoming.is_some_and(|p| p.trim().eq_ignore_ascii_case("https")) {
        "https"
    } else {
        "http"
    }
}

/// 上游客户端（v0.1.17）：非 `/p/` 总超时 60 秒；`/p/` 不设总超时
///（300 秒包裹在 `proxy` 的 send 外层），只设连接超时 5 秒。
/// 两者都不跟随重定向：登录/票据兑换都是 302/303，网关必须把
/// 重定向原样交回浏览器，跟随了会把 303 吃成 200 登录页、
/// 还会丢掉 303 上的 Set-Cookie，会话永远建不起来。
fn build_upstream_client(total_timeout: Option<std::time::Duration>) -> reqwest::Client {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none());
    if let Some(t) = total_timeout {
        builder = builder.timeout(t);
    }
    builder.build().unwrap_or_else(|_| reqwest::Client::new())
}

impl Gate {
    fn base(&self, target: Upstream) -> &str {
        match target {
            Upstream::Api => &self.api,
            Upstream::Portal => &self.portal,
            Upstream::Admin => &self.admin,
        }
    }
}

/// 上游 base 非法的原因（纯函数，见文末测试）：`None` 表示合法。
/// 要求：能解析为绝对 URL、scheme 为 http/https、且有 host。
/// 例：`127.0.0.1:8080`（无 scheme）与 `localhost:8080`（scheme 被
/// 解析成 `localhost`）都会被拒——误配时网关若照常启动，之后每个
/// 转发请求都会 502（m28），必须在启动期就拦住。
fn upstream_base_error(value: &str) -> Option<String> {
    match reqwest::Url::parse(value) {
        Ok(url) if url.scheme() == "http" || url.scheme() == "https" => {
            // host_str() 要求非空：`http://` 这类空 host 必须拦住
            //（`http:///path` 按 WHATWG 解析 host 是 `path`，不在此拦）。
            if url.host_str().is_some_and(|h| !h.is_empty()) {
                None
            } else {
                Some("missing host".to_string())
            }
        }
        Ok(url) => Some(format!("scheme {:?} is not http/https", url.scheme())),
        Err(e) => Some(format!("not a valid absolute URL ({e})")),
    }
}

/// 校验一个上游 base；非法时打印明确错误（变量名、当前值、要求）并
/// 直接退出进程，拒绝启动。
fn validate_upstream_base(var: &str, value: &str) -> String {
    if let Some(why) = upstream_base_error(value) {
        eprintln!(
            "gateway: refusing to start: invalid {var}={value:?}: {why}; \
             expected an absolute URL with http:// or https:// scheme and a host, \
             e.g. http://127.0.0.1:8080"
        );
        std::process::exit(1);
    }
    value.to_string()
}

fn is_hop_by_hop(name: &str) -> bool {
    HOP_BY_HOP.contains(&name)
}

/// 上游 body 流空闲超时（v0.1.18，G2）：每 chunk 间 30 秒无数据即断流，
/// 与 API 侧 `segment_body_stream` 的 `BODY_IDLE_TIMEOUT` 同值。
/// 只用于 `/p/*`：`proxy` 的 300 秒超时只包 `send()`（等到响应头），
/// 此后慢速滴漏的 body 在此之前能在网关无限挂起；非 `/p` 路径
/// 仍走原样透传（本机上游，风险低），保持不变。
const UPSTREAM_BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// 上传双向空闲超时（N2-G1）：请求体（客户端上行）与响应体
/// （上游回包）任一方向 60 秒无数据即断，不设总超时（大文件
/// 慢上行不受影响，慢速滴漏占连接/内存被界定）。
const UPLOAD_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// 上游 body 流包一层空闲超时（纯组合子，见文末单测）：超时后流以
/// 一次 `Err`（`TimedOut`）终止后结束，axum 随即中断响应，客户端
/// 看到截断的 body 而非挂起；上游自身的错误原样转为 `io::Error`。
fn idle_timeout_stream<S, E>(
    stream: S,
    timeout: Duration,
) -> impl Stream<Item = Result<Bytes, std::io::Error>>
where
    S: Stream<Item = Result<Bytes, E>> + Send + Unpin + 'static,
    E: std::error::Error + Send + Sync + 'static,
{
    use futures_util::stream::unfold;
    unfold((stream, false), move |(mut s, done)| async move {
        if done {
            return None;
        }
        match tokio::time::timeout(timeout, s.next()).await {
            Ok(Some(Ok(chunk))) => Some((Ok(chunk), (s, false))),
            Ok(Some(Err(e))) => Some((Err(std::io::Error::other(e)), (s, true))),
            Ok(None) => None,
            Err(_) => Some((
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "upstream body idle timeout",
                )),
                (s, true),
            )),
        }
    })
}

/// 把一个上游响应原样流回客户端（只去掉逐跳头）。
/// `upload` 为真时响应体包上传空闲超时（N2-G1 双向之一）。
fn upstream_response(res: reqwest::Response, path: &str, upload: bool) -> Response {
    let status = res.status();
    let headers = res.headers().clone();
    let stream = res.bytes_stream();
    let mut out = Response::builder().status(status);
    for (name, value) in headers.iter() {
        if is_hop_by_hop(name.as_str()) {
            continue;
        }
        // 同名头（如 Set-Cookie）可能有多条，逐条追加。
        out = out.header(name, value);
    }
    if !headers.contains_key(header::CACHE_CONTROL) {
        if let Some(cc) = cache_control_for(status, path, headers.contains_key(header::SET_COOKIE))
        {
            out = out.header(header::CACHE_CONTROL, cc);
        }
    }
    // v0.1.18（G2）：`/p/*` 的 body 流包 30 秒空闲超时再回传；
    // N2-G1：上传响应体包 60 秒空闲超时；其余路径原样透传。
    let is_p = path == "/p" || path.starts_with("/p/");
    let body = if is_p {
        Body::from_stream(idle_timeout_stream(stream, UPSTREAM_BODY_IDLE_TIMEOUT))
    } else if upload {
        Body::from_stream(idle_timeout_stream(stream, UPLOAD_IDLE_TIMEOUT))
    } else {
        Body::from_stream(stream)
    };
    match out.body(body) {
        Ok(r) => r,
        Err(_) => (StatusCode::BAD_GATEWAY, "gateway: failed to build response").into_response(),
    }
}

/// 内嵌 favicon：16×16 蓝色圆角方块 + 白色 M 字（SVG，无需额外文件；
/// 浏览器接受 SVG favicon）。网关直接回 200，不再让它落到门户/后台 404。
const FAVICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><rect width="16" height="16" rx="3" fill="#2563eb"/><text x="8" y="12" font-size="10" text-anchor="middle" fill="#fff" font-family="sans-serif">M</text></svg>"##;

async fn proxy(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(gate): State<Arc<Gate>>,
    req: Request,
) -> Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    // v0.1.17：双斜杠归一——`//` 开头的 protocol-relative 路径直接
    // 400，不转发；其余连续斜杠压成一个后再路由/归一/转发。
    let Some(normalized) = normalize_path(uri.path()) else {
        return (StatusCode::BAD_REQUEST, "gateway: invalid path rejected").into_response();
    };
    let path = normalized.as_str();
    if path == "/favicon.ico" {
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "image/svg+xml")
            .header(header::CACHE_CONTROL, "public, max-age=3600")
            .body(Body::from(FAVICON_SVG))
            .unwrap_or_else(|_| (StatusCode::OK, FAVICON_SVG).into_response());
    }
    if let Some(location) = trailing_slash_redirect(&method, path, uri.query()) {
        return Response::builder()
            .status(StatusCode::PERMANENT_REDIRECT)
            .header(header::LOCATION, location)
            .body(Body::empty())
            .unwrap_or_else(|_| StatusCode::PERMANENT_REDIRECT.into_response());
    }
    let target = route_for(path, req.headers());
    let mut url = format!("{}{}", gate.base(target), path);
    if let Some(q) = uri.query() {
        url.push('?');
        url.push_str(q);
    }

    let (parts, body) = req.into_parts();
    // v0.1.17：`/p/*` 走专用客户端（无总超时，300 秒包裹在 send 外层，
    // 见下）；其余走 60 秒总超时客户端。
    let is_p = path == "/p" || path.starts_with("/p/");
    // N-G3：后台 M3U 上传不限大小，慢上行不能被 60 秒总超时截断，
    // 与 /p/* 同走无总超时客户端（连接超时仍 5 秒）。
    // N2-G1：豁免只限 POST 上传（见 is_upload_request），且改
    // 双向空闲超时（请求体/响应体/send 等待，见下），不再无限挂。
    let is_upload = is_upload_request(&method, path);
    let no_total_timeout = is_p || is_upload;
    let mut out = match reqwest::Method::from_bytes(method.as_str().as_bytes()) {
        Ok(m) => {
            if no_total_timeout {
                gate.p_client.request(m, &url)
            } else {
                gate.client.request(m, &url)
            }
        }
        Err(_) => {
            return (StatusCode::BAD_GATEWAY, "gateway: unsupported method").into_response();
        }
    };

    // 透传请求头：去掉 Host（reqwest 按上游 URL 自己写）与逐跳头；
    // Content-Length 去掉，流式 body 由 reqwest 用 chunked 发送。
    // x-forwarded-for / x-forwarded-host / x-real-ip /
    // x-forwarded-proto 由网关覆盖写入（客户端自带的不可信，见下），
    // 这里先跳过。
    let incoming_host = parts
        .headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let incoming_xff = parts
        .headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let incoming_proto = parts
        .headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    for (name, value) in parts.headers.iter() {
        let n = name.as_str();
        if n == "host"
            || n == "content-length"
            || n == "x-forwarded-for"
            || n == "x-forwarded-host"
            || n == "x-real-ip"
            || n == "x-forwarded-proto"
            || is_hop_by_hop(n)
        {
            continue;
        }
        out = out.header(name, value);
    }
    // X-Forwarded-For：默认直接写成直连对端 IP（客户端自带的 XFF 不可信，
    // 追加会让伪造的首项被 API 当作真实 IP，绕过按 IP 限流）；只有同时满足
    // `GATEWAY_TRUST_XFF=1` 且对端 IP 在 `GATEWAY_TRUSTED_PROXIES` 白名单内时，
    // 才追加到入站 XFF 之后（空名单 = 不信任任何入站 XFF）。
    let xff = if gate.trust_xff && peer_is_trusted(peer.ip(), &gate.trusted_proxies) {
        match incoming_xff {
            Some(prev) if !prev.trim().is_empty() => format!("{prev}, {}", peer.ip()),
            _ => peer.ip().to_string(),
        }
    } else {
        peer.ip().to_string()
    };
    if let Ok(v) = HeaderValue::from_str(&xff) {
        out = out.header("x-forwarded-for", v);
    }
    // X-Forwarded-Host：直接写成入站 Host（浏览器看到的网关地址，如
    // 46.38.157.125:8081；与 XFF 同理，客户端自带的值不可信，覆盖写入）。
    // API 的 CSRF 中间件拿它与 Origin 比对：reqwest 已把 Host 写成上游
    // 内网地址，不写这个头，所有带会话 Cookie 的写请求都会 403（B6）。
    if let Some(host) = incoming_host {
        if let Ok(v) = HeaderValue::from_str(&host) {
            out = out.header("x-forwarded-host", v);
        }
    }
    // X-Real-IP：无条件覆写为直连对端 IP（v0.1.17：客户端自带的值
    // 不可信；旧 `is_none()` 守卫会让伪造值直通上游）。
    if let Ok(v) = HeaderValue::from_str(&peer.ip().to_string()) {
        out = out.header("x-real-ip", v);
    }
    // X-Forwarded-Proto：无条件覆写（v0.1.17，同上）。网关本身无 TLS，
    // 默认写 `http`；只有对端在 `GATEWAY_TRUSTED_PROXIES` 白名单内、
    // 且反代声明入站为 https 时才写 `https`。
    let proto = forwarded_proto(
        peer_is_trusted(peer.ip(), &gate.trusted_proxies),
        incoming_proto.as_deref(),
    );
    if let Ok(v) = HeaderValue::from_str(proto) {
        out = out.header("x-forwarded-proto", v);
    }

    // 流式转发 body（不缓冲；空 body 的 GET/HEAD 同样走这条路）。
    let has_body = !matches!(method, Method::GET | Method::HEAD | Method::DELETE)
        || parts.headers.contains_key(header::CONTENT_LENGTH)
        || parts.headers.contains_key(header::TRANSFER_ENCODING);
    // N2-G1：上传请求体包空闲超时（客户端慢速滴漏 60 秒无数据
    // 即断流，send 随之失败）；progress 记录最近一次上行进展，
    // 供 send 看门狗判断上游是否在 body 发完后无限等响应头。
    let upload_progress = std::sync::Arc::new(std::sync::Mutex::new(std::time::Instant::now()));
    if has_body {
        if is_upload {
            let progress = upload_progress.clone();
            let stream = body.into_data_stream().map(move |chunk| {
                if let Ok(mut last) = progress.lock() {
                    *last = std::time::Instant::now();
                }
                chunk
            });
            out = out.body(reqwest::Body::wrap_stream(idle_timeout_stream(
                stream,
                UPLOAD_IDLE_TIMEOUT,
            )));
        } else {
            out = out.body(reqwest::Body::wrap_stream(body.into_data_stream()));
        }
    }

    // v0.1.17：`/p/*` 的 send 包 300 秒超时（只到响应头，分片慢速
    // 出流不被 60 秒客户端总超时误杀；响应头之后的 body 流另有
    // 30 秒空闲超时，见 `upstream_response`）；其余请求由客户端
    // 60 秒总超时覆盖。
    let res = if is_p {
        match tokio::time::timeout(std::time::Duration::from_secs(300), out.send()).await {
            Ok(r) => r,
            Err(_) => {
                return (StatusCode::GATEWAY_TIMEOUT, "gateway: upstream timed out")
                    .into_response();
            }
        }
    } else if is_upload {
        // N2-G1 send 看门狗：上行有进展就不设总限（大文件慢上行
        // 不误杀）；连续 UPLOAD_IDLE_TIMEOUT 无上行进展且上游
        // 还没回响应头（body 已发完上游挂死，或客户端停发被
        // 请求体空闲超时先断）即 504，不无限占用连接。
        let mut send_fut = Box::pin(out.send());
        loop {
            match tokio::time::timeout(Duration::from_secs(5), &mut send_fut).await {
                Ok(r) => break r,
                Err(_) => {
                    let idle = upload_progress
                        .lock()
                        .map(|last| last.elapsed())
                        .unwrap_or_default();
                    if idle > UPLOAD_IDLE_TIMEOUT {
                        return (StatusCode::GATEWAY_TIMEOUT, "gateway: upload idle timeout")
                            .into_response();
                    }
                }
            }
        }
    } else {
        out.send().await
    };
    match res {
        Ok(res) => upstream_response(res, path, is_upload),
        Err(e) => {
            tracing::warn!("gateway: upstream {target:?} {method} {path} failed: {e}");
            (
                StatusCode::BAD_GATEWAY,
                format!("gateway: upstream unreachable ({target:?})"),
            )
                .into_response()
        }
    }
}

#[tokio::main]
async fn main() {
    // 先读工作目录的 .env（不存在则忽略；已有环境变量优先，不会被覆盖）。
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let bind_addr =
        std::env::var("GATEWAY_BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8081".to_string());
    let api = validate_upstream_base(
        "IPTV_API_BASE",
        &std::env::var("IPTV_API_BASE").unwrap_or_else(|_| "http://127.0.0.1:8080".to_string()),
    );
    let portal = validate_upstream_base(
        "IPTV_PORTAL_BASE",
        &std::env::var("IPTV_PORTAL_BASE").unwrap_or_else(|_| "http://127.0.0.1:18081".to_string()),
    );
    let admin = validate_upstream_base(
        "IPTV_ADMIN_BASE",
        &std::env::var("IPTV_ADMIN_BASE").unwrap_or_else(|_| "http://127.0.0.1:18082".to_string()),
    );
    let gate = Arc::new(Gate {
        client: build_upstream_client(Some(std::time::Duration::from_secs(60))),
        p_client: build_upstream_client(None),
        api,
        portal,
        admin,
        trust_xff: std::env::var("GATEWAY_TRUST_XFF")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false),
        trusted_proxies: parse_trusted_proxies(
            &std::env::var("GATEWAY_TRUSTED_PROXIES").unwrap_or_default(),
        ),
    });
    // N17：trust 开关开了但白名单为空时，开关不起任何作用——明确告警，
    // 避免以为已信任反代而实际仍在覆盖 XFF。
    if gate.trust_xff && gate.trusted_proxies.is_empty() {
        tracing::warn!(
            "gateway: GATEWAY_TRUST_XFF=1 but GATEWAY_TRUSTED_PROXIES is empty: no inbound XFF is trusted"
        );
    }
    // 注意：`/{*rest}` 通配符不匹配裸根路径 `/`（axum 0.8 通配符要求
    // 至少一段），根路径必须单独注册，否则门户首页会落到 axum 的空 404。
    let app = Router::new()
        .route("/", any(proxy))
        .route("/{*rest}", any(proxy))
        .layer(middleware::from_fn(compression_middleware))
        .with_state(gate.clone());
    let listener = tokio::net::TcpListener::bind(&bind_addr).await.unwrap();
    tracing::info!(
        "gateway listening on {bind_addr} (api={} portal={} admin={})",
        gate.api,
        gate.portal,
        gate.admin
    );
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers_with_cookie(cookie: &str) -> header::HeaderMap {
        let mut h = header::HeaderMap::new();
        h.insert(
            header::COOKIE,
            header::HeaderValue::from_str(cookie).unwrap(),
        );
        h
    }

    fn no_headers() -> header::HeaderMap {
        header::HeaderMap::new()
    }

    #[test]
    fn upstream_base_validation() {
        // 合法：默认三值与带路径/端口的绝对 URL。
        assert_eq!(upstream_base_error("http://127.0.0.1:8080"), None);
        assert_eq!(upstream_base_error("http://127.0.0.1:18081"), None);
        assert_eq!(upstream_base_error("https://example.com:8443/api"), None);
        // 非法：无 scheme（m28 原案）、scheme 非 http/https、无 host。
        assert!(upstream_base_error("127.0.0.1:8080").is_some());
        assert!(upstream_base_error("localhost:8080").is_some());
        assert!(upstream_base_error("ftp://127.0.0.1:8080").is_some());
        assert!(upstream_base_error("http://").is_some());
        assert!(upstream_base_error("").is_some());
        // 注意：`http:///path` 按 WHATWG 解析 host 就是 `path`，是合法
        // 绝对 URL，不在此处拦（转发时 DNS 失败才报错，与误配无关）。
    }

    #[test]
    fn routes_admin_by_prefix() {
        let h = no_headers();
        assert_eq!(route_for("/admin", &h), Upstream::Admin);
        assert_eq!(route_for("/admin/", &h), Upstream::Admin);
        assert_eq!(route_for("/admin/login", &h), Upstream::Admin);
        assert_eq!(route_for("/admin/users", &h), Upstream::Admin);
    }

    #[test]
    fn routes_api_by_prefix() {
        let h = no_headers();
        assert_eq!(route_for("/api", &h), Upstream::Api);
        assert_eq!(route_for("/api/v1/openapi.json", &h), Upstream::Api);
        assert_eq!(route_for("/api/v1/admin/users", &h), Upstream::Api);
        assert_eq!(route_for("/p", &h), Upstream::Api);
        assert_eq!(route_for("/p/seg.ts", &h), Upstream::Api);
        assert_eq!(route_for("/sub/abcdefgh.m3u", &h), Upstream::Api);
        assert_eq!(route_for("/healthz", &h), Upstream::Api);
        assert_eq!(route_for("/metrics", &h), Upstream::Api);
    }

    #[test]
    fn routes_server_fn_by_admin_cookie() {
        // 旧形态 Leptos server function（/api/<名><hash>，无 /v1/，无前缀）：
        // 带管理员会话 Cookie 去后台，否则去门户；/api/v1/* 不受 Cookie 影响。
        let admin = headers_with_cookie("iptv_admin_sid=abc123; iptv_locale=zh-Hans-CN");
        let plain = no_headers();
        let portal_only = headers_with_cookie("iptv_portal_sid=xyz");
        assert_eq!(
            route_for("/api/admin_overview6854015780016577278", &admin),
            Upstream::Admin
        );
        assert_eq!(
            route_for("/api/admin_users6854015780016577278", &admin),
            Upstream::Admin
        );
        assert_eq!(
            route_for("/api/admin_overview6854015780016577278", &plain),
            Upstream::Portal
        );
        assert_eq!(
            route_for("/api/admin_overview6854015780016577278", &portal_only),
            Upstream::Portal
        );
        assert_eq!(route_for("/api/v1/admin/users", &admin), Upstream::Api);
        // 空值 Cookie 不算管理员会话。
        let empty = headers_with_cookie("iptv_admin_sid=; iptv_locale=en");
        assert_eq!(route_for("/api/admin_overview1", &empty), Upstream::Portal);
    }

    #[test]
    fn routes_server_fn_by_prefix() {
        // 问题 2（v0.1.10 方案 1）：带前缀的 server fn 按前缀分流，不看
        // Cookie。双 Cookie 会话里门户的 /api/p/* 必须回门户（不是后台）。
        let both = headers_with_cookie("iptv_admin_sid=abc123; iptv_portal_sid=xyz");
        let admin = headers_with_cookie("iptv_admin_sid=abc123");
        let plain = no_headers();
        assert_eq!(
            route_for("/api/p/api_devices6854015780016577278", &both),
            Upstream::Portal
        );
        assert_eq!(
            route_for("/api/p/api_usage6854015780016577278", &admin),
            Upstream::Portal
        );
        assert_eq!(
            route_for("/api/a/admin_overview6854015780016577278", &both),
            Upstream::Admin
        );
        assert_eq!(
            route_for("/api/a/admin_users6854015780016577278", &plain),
            Upstream::Admin
        );
        // 裸前缀本身也按前缀走。
        assert_eq!(route_for("/api/p", &both), Upstream::Portal);
        assert_eq!(route_for("/api/a", &plain), Upstream::Admin);
    }

    #[test]
    fn routes_portal_by_default_and_similar_names() {
        let h = no_headers();
        assert_eq!(route_for("/", &h), Upstream::Portal);
        assert_eq!(route_for("/t/abc123", &h), Upstream::Portal);
        assert_eq!(route_for("/me", &h), Upstream::Portal);
        assert_eq!(route_for("/channels", &h), Upstream::Portal);
        assert_eq!(route_for("/watch/1", &h), Upstream::Portal);
        assert_eq!(route_for("/design.css", &h), Upstream::Portal);
        // 形似但不是：前缀必须整段匹配。
        assert_eq!(route_for("/adminx", &h), Upstream::Portal);
        assert_eq!(route_for("/admin2/x", &h), Upstream::Portal);
        assert_eq!(route_for("/apiary", &h), Upstream::Portal);
        assert_eq!(route_for("/healthz2", &h), Upstream::Portal);
        assert_eq!(route_for("/p2/seg.ts", &h), Upstream::Portal);
    }

    #[test]
    fn routes_admin_pkg_assets_to_admin() {
        // F1：后台 hydrate 产物按文件名分流到后台，门户产物与其余
        // /pkg/* 仍落门户；形似名不误判。
        let h = no_headers();
        for p in [
            "/pkg/iptv-admin.js",
            "/pkg/iptv-admin.wasm",
            "/pkg/iptv-admin_bg.wasm",
            "/pkg/iptv-admin.css",
            "/pkg/iptv-admin.d.ts",
            "/pkg/iptv-admin_bg.wasm.d.ts",
        ] {
            assert_eq!(route_for(p, &h), Upstream::Admin, "{p}");
        }
        for p in [
            "/pkg/iptv-portal.js",
            "/pkg/iptv-portal.wasm",
            "/pkg/iptv-portal_bg.wasm",
            "/pkg/iptv-portal.css",
            "/pkg/hls.min.js",
            "/pkg/iptv-administrator.js",
            "/pkg/iptv-adminx.js",
            "/pkg/",
        ] {
            assert_eq!(route_for(p, &h), Upstream::Portal, "{p}");
        }
    }

    #[test]
    fn trusted_proxies_parse() {
        // N17：逗号分隔、去空白、非法条目忽略、空串为空。
        assert_eq!(
            parse_trusted_proxies("127.0.0.1, 10.0.0.1"),
            vec![
                "127.0.0.1".parse::<IpAddr>().unwrap(),
                "10.0.0.1".parse::<IpAddr>().unwrap(),
            ]
        );
        assert_eq!(
            parse_trusted_proxies("127.0.0.1, not-an-ip, ::1"),
            vec![
                "127.0.0.1".parse::<IpAddr>().unwrap(),
                "::1".parse::<IpAddr>().unwrap(),
            ]
        );
        assert!(parse_trusted_proxies("").is_empty());
        assert!(parse_trusted_proxies(" , ").is_empty());
    }

    #[test]
    fn peer_is_trusted_matches() {
        // N17：精确匹配、IPv4-mapped IPv6 归一化、空名单一律不信任。
        let trusted = parse_trusted_proxies("127.0.0.1, 2001:db8::1");
        assert!(peer_is_trusted("127.0.0.1".parse().unwrap(), &trusted));
        assert!(peer_is_trusted(
            "::ffff:127.0.0.1".parse().unwrap(),
            &trusted
        ));
        assert!(peer_is_trusted("2001:db8::1".parse().unwrap(), &trusted));
        assert!(!peer_is_trusted("127.0.0.2".parse().unwrap(), &trusted));
        assert!(!peer_is_trusted("10.0.0.1".parse().unwrap(), &trusted));
        assert!(!peer_is_trusted("127.0.0.1".parse().unwrap(), &[]));
    }
    #[test]
    fn trailing_slash_normalization() {
        assert_eq!(
            trailing_slash_redirect(&Method::GET, "/me/", Some("tab=points")),
            Some("/me?tab=points".to_string())
        );
        assert_eq!(
            trailing_slash_redirect(&Method::HEAD, "/admin/users/", None),
            Some("/admin/users".to_string())
        );
        assert_eq!(
            trailing_slash_redirect(&Method::GET, "/healthz/", None),
            Some("/healthz".to_string())
        );
        for p in [
            "/api/v1/me/",
            "/sub/token.m3u/",
            "/p/1.m3u8/",
            "/pkg/x.wasm/",
        ] {
            assert_eq!(trailing_slash_redirect(&Method::GET, p, None), None, "{p}");
        }
        // N-G2：Location 绝不以 /\ 开头（开放重定向探针）。
        assert_eq!(
            trailing_slash_redirect(&Method::GET, "/\\evil.com/", None),
            None
        );
        assert_eq!(trailing_slash_redirect(&Method::POST, "/me/", None), None);
        assert_eq!(trailing_slash_redirect(&Method::GET, "/", None), None);
        assert_eq!(trailing_slash_redirect(&Method::GET, "/me", None), None);
    }

    #[test]
    fn static_cache_headers() {
        // N-G1：精确白名单，已知产物才补 public。
        for p in [
            "/pkg/iptv-portal.js",
            "/pkg/iptv-portal_bg.wasm",
            "/pkg/iptv-admin.js",
            "/pkg/iptv-admin_bg.wasm",
            "/design.css",
            "/vendor/hls.min.js",
        ] {
            assert_eq!(
                static_cache_control(p),
                Some("public, max-age=3600, must-revalidate"),
                "{p}"
            );
        }
        // 任意 /pkg/*、任意 .css、私有页都不补。
        for p in [
            "/me",
            "/p/seg",
            "/pkg/anything.js",
            "/pkg/iptv-portal.js/extra",
            "/admin/users.css",
            "/x.css",
            "/pkg/",
        ] {
            assert!(static_cache_control(p).is_none(), "{p}");
        }
    }

    #[test]
    fn double_slash_normalization() {
        // v0.1.17：连续斜杠压成一个；裸 `//` 归一为根；其余 `//` 开头
        // 是 protocol-relative，返回 None（调用方直接 400，不转发）。
        assert_eq!(normalize_path("/me//x").as_deref(), Some("/me/x"));
        assert_eq!(
            normalize_path("/admin///users/").as_deref(),
            Some("/admin/users/")
        );
        assert_eq!(normalize_path("//").as_deref(), Some("/"));
        assert_eq!(normalize_path("/me").as_deref(), Some("/me"));
        assert_eq!(normalize_path("/").as_deref(), Some("/"));
        assert_eq!(normalize_path("//evil.com/x"), None);
        assert_eq!(normalize_path("///evil.com/"), None);
        assert_eq!(normalize_path("//me/"), None);
        assert_eq!(normalize_path("/me/").as_deref(), Some("/me/"));
    }

    #[test]
    fn normalize_dot_segments_and_encoded_probes() {
        // N-G1/N-G2/G3 探针：点段消除后路由/缓存判定与转发一致。
        let h = no_headers();
        for (raw, normalized, upstream) in [
            ("/pkg/../me", "/me", Upstream::Portal),
            ("/pkg/%2e%2e/me", "/me", Upstream::Portal),
            ("/pkg/%2E./me", "/me", Upstream::Portal),
            (
                "/pkg/iptv-admin.js/../../admin/users",
                "/admin/users",
                Upstream::Admin,
            ),
            (
                "/p/../api/v1/admin/users",
                "/api/v1/admin/users",
                Upstream::Api,
            ),
            ("/me/%2e%2e/admin/users", "/admin/users", Upstream::Admin),
            ("/%61dmin/users", "/admin/users", Upstream::Admin),
            ("/a/./b", "/a/b", Upstream::Portal),
            ("/a/b/..", "/a/", Upstream::Portal),
            ("/a/b/../", "/a/", Upstream::Portal),
            ("/me/.", "/me/", Upstream::Portal),
            ("/../me", "/me", Upstream::Portal),
            (
                "/pkg/iptv-portal%2ejs",
                "/pkg/iptv-portal.js",
                Upstream::Portal,
            ),
        ] {
            let n = normalize_path(raw).unwrap_or_else(|| panic!("{raw} 应可归一"));
            assert_eq!(n, normalized, "{raw}");
            assert_eq!(route_for(&n, &h), upstream, "{raw}");
            // 归一结果再归一不变（reqwest 二次解析也不会变）。
            assert_eq!(normalize_path(&n).as_deref(), Some(normalized), "{raw}");
        }
        // 私有页借点段不再命中静态白名单。
        let n = normalize_path("/pkg/../me").unwrap();
        assert!(static_cache_control(&n).is_none());
        // 反斜杠 / 编码斜杠 / 编码反斜杠 / 畸形编码一律拒绝。
        for raw in [
            "/\\evil.com/",
            "/\\evil.com",
            "/admin\\users",
            "/%2Fevil.com/",
            "/%2fevil.com/",
            "/a%2Fb",
            "/%5Cevil.com/",
            "/a%5cb",
            "/%zz",
            "/a%",
        ] {
            assert_eq!(normalize_path(raw), None, "{raw}");
        }
        // 双重编码保持原样（只解一层，不误判为斜杠）。
        assert_eq!(
            normalize_path("/%252Fevil.com/").as_deref(),
            Some("/%252Fevil.com/")
        );
        // 编码空格/中文保持规范编码，转发与判定一致。
        assert_eq!(normalize_path("/a%20b").as_deref(), Some("/a%20b"));
        assert_eq!(
            normalize_path("/channels/%E4%BD%93%E8%82%B2").as_deref(),
            Some("/channels/%E4%BD%93%E8%82%B2")
        );
    }

    #[test]
    fn routes_bare_sub_to_api() {
        // v0.1.17：`/sub` 裸路径归 API（此前只有 `/sub/*` 归 API，
        // 裸 `/sub` 会落到门户 404）。
        let h = no_headers();
        assert_eq!(route_for("/sub", &h), Upstream::Api);
        assert_eq!(route_for("/sub/", &h), Upstream::Api);
        assert_eq!(route_for("/sub/abcdefgh.m3u", &h), Upstream::Api);
    }

    #[test]
    fn forwarded_proto_values() {
        // v0.1.17：默认 http；只有可信反代 + 入站声明 https 才写 https；
        // 客户端直连时自带的 proto 头一律不信任。
        assert_eq!(forwarded_proto(false, Some("https")), "http");
        assert_eq!(forwarded_proto(false, None), "http");
        assert_eq!(forwarded_proto(true, None), "http");
        assert_eq!(forwarded_proto(true, Some("http")), "http");
        assert_eq!(forwarded_proto(true, Some("https")), "https");
        assert_eq!(forwarded_proto(true, Some("HTTPS")), "https");
        assert_eq!(forwarded_proto(true, Some(" https ")), "https");
    }

    #[test]
    fn cache_control_only_on_2xx() {
        // 缓存头只在上游 2xx/304 + 白名单 + 无 Set-Cookie 时补；
        // N2-G2：带会话 Cookie 也补（白名单产物与会话无关，
        // 判定函数不再看会话），Set-Cookie 守卫保留。
        let cc = Some("public, max-age=3600, must-revalidate");
        assert_eq!(
            cache_control_for(StatusCode::OK, "/pkg/iptv-portal_bg.wasm", false),
            cc
        );
        assert_eq!(
            cache_control_for(StatusCode::NOT_MODIFIED, "/pkg/iptv-portal_bg.wasm", false),
            cc,
            "304 也补 public，条件请求链不断"
        );
        assert_eq!(
            cache_control_for(StatusCode::OK, "/pkg/iptv-portal_bg.wasm", true),
            None,
            "响应带 Set-Cookie 不补 public"
        );
        assert_eq!(
            cache_control_for(
                StatusCode::PARTIAL_CONTENT,
                "/pkg/iptv-portal_bg.wasm",
                false
            ),
            None,
            "206 部分内容不补"
        );
        assert_eq!(
            cache_control_for(StatusCode::NOT_FOUND, "/pkg/iptv-portal_bg.wasm", false),
            None
        );
        assert_eq!(
            cache_control_for(
                StatusCode::INTERNAL_SERVER_ERROR,
                "/pkg/iptv-portal_bg.wasm",
                false
            ),
            None
        );
        assert_eq!(cache_control_for(StatusCode::OK, "/me", false), None);
    }

    #[test]
    fn upload_exemption_post_only() {
        // N2-G1：超时豁免只限 POST 上传路径。
        assert!(is_upload_request(&Method::POST, "/admin/sources/upload"));
        for m in [Method::GET, Method::PUT, Method::DELETE, Method::HEAD] {
            assert!(!is_upload_request(&m, "/admin/sources/upload"), "{m}");
        }
        assert!(!is_upload_request(&Method::POST, "/admin/sources/paste"));
        assert!(!is_upload_request(
            &Method::POST,
            "/admin/sources/upload/extra"
        ));
    }

    #[test]
    fn compression_skip_paths() {
        // 入参是归一后路径：/p/*、/sub/*、*.m3u/*.m3u8（大小写不敏感）不压。
        assert!(skip_compression("/p/seg.ts"));
        assert!(skip_compression("/p"));
        assert!(skip_compression("/sub/abcdefgh.m3u"));
        assert!(skip_compression("/sub"));
        assert!(skip_compression("/live/master.m3u8"));
        assert!(skip_compression("/live/MASTER.M3U8"));
        assert!(skip_compression("/x.m3u"));
        assert!(!skip_compression("/me"));
        assert!(!skip_compression("/design.css"));
        assert!(!skip_compression("/subx"));
        // G3：编码/点段先归一再判定，与路由/转发同一条路径。
        for raw in ["//p/seg.ts", "/%70/seg.ts", "/x/../p/seg.ts", "/p//seg.ts"] {
            // // 开头归一拒绝（400），中间件对拒绝类不压缩；
            // 其余归一后都落 /p/seg.ts 跳过压缩。
            match normalize_path(raw) {
                Some(n) => assert!(skip_compression(&n), "{raw} -> {n}"),
                None => assert!(raw.starts_with("//"), "{raw}"),
            }
        }
        let n = normalize_path("/me//x").unwrap();
        assert!(!skip_compression(&n));
    }

    #[tokio::test]
    async fn idle_timeout_stream_passes_through() {
        // 正常出流的 chunk 原样通过，不触发超时。
        let stream = futures_util::stream::iter(vec![
            Ok::<Bytes, std::io::Error>(Bytes::from_static(b"a")),
            Ok(Bytes::from_static(b"b")),
        ]);
        let items: Vec<_> = idle_timeout_stream(stream, Duration::from_millis(100))
            .collect()
            .await;
        assert_eq!(items.len(), 2);
        assert!(items.iter().all(|i| i.is_ok()));
    }

    #[tokio::test]
    async fn idle_timeout_stream_cuts_stalled_stream() {
        // 首 chunk 正常，随后永远不出数据：30 秒（测试用 50ms）空闲
        // 后流以一次 TimedOut Err 终止后结束，不再挂起。
        let stream =
            futures_util::stream::iter(vec![Ok::<Bytes, std::io::Error>(Bytes::from_static(b"a"))])
                .chain(futures_util::stream::pending::<Result<Bytes, std::io::Error>>());
        let items: Vec<_> = idle_timeout_stream(stream, Duration::from_millis(50))
            .collect()
            .await;
        assert_eq!(items.len(), 2, "首 chunk + 一次超时 Err 后结束");
        assert!(items[0].is_ok());
        let err = items[1].as_ref().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }
}
