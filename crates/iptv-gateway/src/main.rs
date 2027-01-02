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
//! `X-Forwarded-For` / `X-Real-IP` 写成网关解析出的真实客户端 IP
//! （单个 IP，不透传原始链）。注意：客户端自带的 XFF 不可信（伪造
//! 首项可绕过按 IP 限流），网关默认**覆盖**为直连对端 IP；只有在
//! 网关前面还有一层自己可信的反代时，才设 `GATEWAY_TRUST_XFF=1`
//! 并把反代 IP 写进 `GATEWAY_TRUSTED_PROXIES`。此时网关按可信链
//! 解析：入站 XFF 逐项做 IP 格式校验（非法项截断其左侧整段），
//! 从右向左跳过可信代理，首个不可信跳即客户端 IP；解析结果单个
//! 写回 XFF 与 X-Real-IP，伪造的左侧条目不会到达上游。接口约定：
//! 上游（API `client_ip`）看到的 XFF 首项即网关认定的客户端 IP；
//! API 若被直连暴露，须自行做同样的可信链解析，不能无条件信首项。
//! 同理网关把入站 `Host` 原样写进 `X-Forwarded-Host` 转发给上游：
//! reqwest 按上游 URL 重写 Host（127.0.0.1:8080/18081/18082），API 的
//! CSRF 中间件拿 X-Forwarded-Host 与浏览器 Origin 比对，否则所有带
//! 会话 Cookie 的写请求都会因 host 失配被 403（v0.1.2 服务器实测 B6）。
//!
//! 环境变量：
//! - `GATEWAY_BIND_ADDR`（默认 `0.0.0.0:8081`）：对外监听地址
//! - `GATEWAY_TRUST_XFF`（默认 `0`）：为 `1` 且对端 IP 属于
//!   `GATEWAY_TRUSTED_PROXIES` 白名单时，按可信链解析入站
//!   XFF（见上），解析出的单个客户端 IP 写回 XFF/X-Real-IP
//! - `GATEWAY_TRUSTED_PROXIES`（默认空）：逗号分隔的可信反代
//!   IP/CIDR 列表（如 `172.16.0.0/12`）；空 = 不信任任何入站
//!   XFF，即开关开启后仍只写网关自己看到的对端 IP；解析失败
//!   的条目忽略并记 warning。多跳反代要求最近一跳**覆写**
//!   `X-Forwarded-Proto`（网关取末项判定 https，追加形态下
//!   末项可能是 http，Secure/HSTS 不下发）
//! - `GATEWAY_MAX_CONNECTIONS`（默认 `1024`）：并发连接上限，
//!   其中至多 32 条（总量的 1/4）预留给 loopback 对端
//!   （本机 healthz 探针；可信 loopback 即同机反代最多
//!   吃预留一半），超限新连接直接关闭（慢速连接不无限堆积）
//! - `GATEWAY_MAX_CONN_PER_IP`（默认 `128`）：单 IP 并发连接
//!   上限（可信反代对端豁免）；单 IP 开满连接不饿死全站
//! - `GATEWAY_MAX_PER_IP`（默认 `64`）：单客户端 IP 并发
//!   请求上限，按池分别计数且各池另有子上限（静态 32、
//!   上传 4、后台/登录优先池 32、healthz 4）。未设信任
//!   反代时按直连对端计，反代/NAT 出口下所有用户共用对端
//!   IP——该部署形态须设 `GATEWAY_TRUST_XFF=1` +
//!   `GATEWAY_TRUSTED_PROXIES`，或调高此值（启动期有强警告）
//! - `GATEWAY_MAX_REQUESTS`（默认 `384`）：general 池并发
//!   请求上限（门户/API 普通请求）
//! - `GATEWAY_MAX_P_REQUESTS`（默认 `512`）：/p 长流池上限
//! - `GATEWAY_MAX_STATIC_REQUESTS`（默认 `128`）：静态产物/
//!   订阅子池上限（G37-M1：未鉴权慢读占满静态池不饿死
//!   登录/门户/后台）
//! - `GATEWAY_MAX_UPLOAD_REQUESTS`（默认 `32`）：上传子池上限
//! - `GATEWAY_MAX_PRIORITY_REQUESTS`（默认 `128`）：后台/
//!   播放/改密优先池上限（G44-M3/M4：未鉴权 auth 与
//!   后台 server fn 移出，general 洪泛不饿死后台/播放；
//!   G45-M1/M5：池内未鉴权可达入口——后台登录、播放
//!   start、退出、改密/补设/订阅 Token/设备下线表单——
//!   合计至多占池一半，后台 UI/心跳/admin·me API 写
//!   始终留有另一半）
//! - `GATEWAY_MAX_AUTH_REQUESTS`（默认 `64`）：未鉴权
//!   登录/注册/API auth 独立池（G44-M3，慢速占用只
//!   饿死登录本身，不连带后台；G45-L13：门户登录/
//!   注册仅 POST 入此池，GET 页面走 general）
//! - `GATEWAY_MAX_HEALTHZ_REQUESTS`（默认 `32`）：
//!   /healthz 独立池上限（G45-L12；其中 1/4 预留本机
//!   直连探针）
//! - 数值型 `GATEWAY_*` 环境变量口径（G45-L6）：空串/
//!   纯空白视为未设（compose `${VAR:-}` 透传不刷
//!   warning）；`0`/非法值不关池，警告后回落默认值——
//!   关池/封池不是受支持的运营形态
//! - `GATEWAY_RATE_<POOL>_PER_SEC`（POOL=GENERAL/P/
//!   STATIC/UPLOAD/PRIORITY/AUTH/HEALTHZ/METRICS/
//!   SERVERFN）：per-IP 令牌桶速率（G44-L9，共享出口
//!   可调高；默认见 rate_limit_for）
//! - `GATEWAY_MAX_METRICS_REQUESTS`（默认 `16`）：/metrics
//!   独立小池上限（G42-M2）
//! - `GATEWAY_MAX_SERVERFN_REQUESTS`（默认 `128`）：门户
//!   server fn（/api/p/*）独立池上限（G42-M2）
//! - `GATEWAY_MAX_PER_IP_STATIC/UPLOAD/PRIORITY/AUTH/P/
//!   HEALTHZ/METRICS/SERVERFN`（默认 `32/4/32/16/64/4/4/32`）：各池
//!   per-IP 子上限（G42-L2，另按池总量比例钳制）；共享
//!   出口部署可单独调高。per-IP 另有速率令牌桶（按池
//!   10–200 请求/秒，超限 429，G42-L7）
//!
//! FD 预算（G37-M3/G42-M3）：并发 socket 约为连接上限 +
//! 各请求池上限之和（每条在飞请求另占一条上游连接），
//! 再加空闲池 96 + 余量 64。默认 1024+384+512+128+32+
//! 128+64(auth)+32(healthz)+16+128 = 2448 + 160 = 2608，soft
//! nofile 建议 ≥ 4096（systemd `LimitNOFILE=65536` /
//! compose `ulimits`，install.sh unit 已带）；启动期读
//! RLIMIT_NOFILE，不足时自动按比例钳制连接与各池并
//! 明示生效值。
//! - `GATEWAY_HEADER_TIMEOUT_SECS`（默认 `10`，上限 300）：
//!   HTTP/1 请求头读取超时（秒），含 keep-alive 空闲等待；
//!   慢滴请求头到时断开
//! - `GATEWAY_DRAIN_SECS`（默认 `60`）：优雅停机排空上限（秒），
//!   须小于 systemd unit 的 `TimeoutStopSec`（默认 90 秒）
//!
//! 注意：网关不支持 WebSocket / SSE（upgrade 头剥离、CONNECT
//! 405；响应体空闲超时与墙钟上限会截断长连接）——当前无
//! 此类端点；将来加 SSE/WS 端点时须为其路径单独豁免
//! 空闲/墙钟上限并放行 upgrade。
//! per-IP 限流口径：IPv4 按 /32、IPv6 按 /64 聚合计数
//! （同一 /64 内轮换地址不绕过上限；链路本地 fe80::/10
//! 与回环按完整地址计）；healthz 池 32 中 8 条预留给
//! 本机直连探针（loopback 且非经可信反代转发，见
//! healthz_reserve_eligible），单 IP healthz 并发上限 4。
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
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "trailers",
    "transfer-encoding",
    "upgrade",
    // G-L6：Forwarded 家族不透传——网关自己覆写 XFF/XFH/XFP，
    // 客户端自带的 forwarded/x-forwarded-port 等一律丢弃，
    // 上游只认网关写的那套。
    "forwarded",
    "x-forwarded-by",
    "x-forwarded-port",
    "x-forwarded-server",
    "via",
];

/// Connection 头里点名的逐跳头（G-L6，纯函数）：`Connection:
/// X-Foo` 表示 X-Foo 只在本跳有效，转发时必须一并剥掉。
fn connection_named_headers(headers: &header::HeaderMap) -> Vec<String> {
    // G42-L6：非 UTF-8 值按字节 lossy 解析——合法头名
    // 都是 ASCII token，混入高字节不应整条跳过剥离。
    headers
        .get_all(header::CONNECTION)
        .iter()
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
        .flat_map(|v| {
            v.split(',')
                .map(|t| t.trim().to_ascii_lowercase())
                .collect::<Vec<_>>()
        })
        .filter(|t| !t.is_empty())
        .collect()
}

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
    // 遍历全部 Cookie 头（h2 可拆多个头）；值去空白与成对
    // 引号后判空。同名多值且值不一致（子域 cookie tossing
    // 投毒形态，与 portal/admin cookie_value 同口径）视为
    // 无管理员会话，不按首个生效误判分流。
    let mut found: Option<String> = None;
    for value in headers.get_all(header::COOKIE).iter() {
        let Ok(cookies) = value.to_str() else {
            continue;
        };
        for part in cookies.split(';') {
            let mut kv = part.trim().splitn(2, '=');
            if kv.next().is_some_and(|k| k.trim() == "iptv_admin_sid") {
                let v = kv.next().unwrap_or("").trim();
                let v = v
                    .strip_prefix('"')
                    .and_then(|rest| rest.strip_suffix('"'))
                    .unwrap_or(v)
                    .trim()
                    .to_string();
                match &found {
                    None => found = Some(v),
                    Some(prev) if *prev != v => return false,
                    Some(_) => {}
                }
            }
        }
    }
    found.is_some_and(|v| !v.is_empty())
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
    // G44-L10：长路径早拒——64KB 头列表塞数千段路径时
    // 归一逐段分配放大 CPU；合法路径远小于此上限。
    if path.len() > 8192 || path.bytes().filter(|b| *b == b'/').count() > 128 {
        return None;
    }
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
            .any(|&b| b == b'/' || b == b'\\' || b == b';' || b < 0x20 || b == 0x7f)
        {
            // ';' 是路径参数分隔符（..; 段上游可能按 .. 处理），
            // 判定与转发必然分歧，直接拒绝（旧 G3）。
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
    // G37-L8：/healthz/、/metrics/ 全方法归一（308 保方法），
    // 不再非 GET/HEAD 落门户 404；页面路径仍只 GET/HEAD。
    let infra = matches!(path, "/healthz/" | "/metrics/");
    if (!infra && !matches!(*method, Method::GET | Method::HEAD))
        || path == "/"
        || !path.ends_with('/')
    {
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
    // /healthz/、/metrics/ 与页面路径同理归一；其余带点号
    // 的静态文件路径不归一。
    if trimmed != "/healthz"
        && trimmed != "/metrics"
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

/// Cache-Control 是否含 public 指令（纯函数，指令级判定）。
fn cache_control_is_public(cc: &str) -> bool {
    cc.split(',')
        .any(|d| d.trim().eq_ignore_ascii_case("public"))
}

/// 响应 Cache-Control 最终决策（纯函数，N3-G3/G4）：返回 `Some`
/// 表示网关改写/补发该值，`None` 表示保留上游原样。
/// - 带 Set-Cookie 且上游无 CC 或标了 public → no-store（会话/CSRF
///   Cookie 响应不进共享缓存；上游静态文件恒 public+immutable 时
///   同样降级，G4）；
/// - portal/admin 非白名单路径（私有 SSR 页、server fn）上游无 CC
///   或标了 public → no-store（G3，退出后后退/共享缓存不留私有页）；
/// - 上游无 CC 时白名单静态产物补 public（见 cache_control_for）；
/// - 其余保留上游（API 自带 no-store、/p 分片不干预）。
///
/// Cache-Control 是否含 max-age/s-maxage（纯函数）：非 public
/// 但带 max-age 的私有响应同样会被浏览器/共享缓存留存。
fn cache_control_has_max_age(cc: &str) -> bool {
    cc.split(',').any(|d| {
        let d = d.trim().to_ascii_lowercase();
        d.starts_with("max-age") || d.starts_with("s-maxage")
    })
}

/// 解析上游 CC 的 max-age 秒数（纯函数，G37-L7）。
fn cache_control_max_age(cc: &str) -> Option<u64> {
    // G42-L4：兼认 s-maxage 与 `max-age = N` 空格形态，
    // 取所有可解析指令的最小值作 cap（共享缓存新鲜期
    // 不被改写放宽）。
    let mut best: Option<u64> = None;
    for d in cc.split(',') {
        let d = d.trim().to_ascii_lowercase();
        for name in ["s-maxage", "max-age"] {
            if let Some(rest) = d.strip_prefix(name) {
                let rest = rest.trim_start();
                if let Some(v) = rest.strip_prefix('=') {
                    if let Ok(n) = v.trim().trim_matches('"').parse::<u64>() {
                        best = Some(best.map_or(n, |b: u64| b.min(n)));
                    }
                }
            }
        }
    }
    best
}

fn response_cache_control(
    target: Upstream,
    status: StatusCode,
    path: &str,
    upstream_cc: Option<&str>,
    has_set_cookie: bool,
    has_authorization: bool,
    has_cookie: bool,
) -> Option<String> {
    let upstream_cacheable_early =
        upstream_cc.is_some_and(|cc| cache_control_is_public(cc) || cache_control_has_max_age(cc));
    // G-L2：错误页（4xx/5xx）上游标 public/max-age 也降级，
    // 升级前 404/500 不被共享缓存滞留（此前只覆盖无 CC 与
    // 非白名单门户/后台页）。
    if (status.is_client_error() || status.is_server_error()) && upstream_cacheable_early {
        return Some("no-store".to_string());
    }
    // G42-L4：Set-Cookie/Authorization 降级前置于带
    // Cookie 静态白名单分支——此前带 Cookie+Set-Cookie
    // 的静态 200 先命中 private 分支，Set-Cookie 响应
    // 被浏览器缓存（退出后后退可见），Authorization
    // 同理被 private 弱化。
    let upstream_cacheable =
        upstream_cc.is_some_and(|cc| cache_control_is_public(cc) || cache_control_has_max_age(cc));
    // G44-L4：private 无 max-age 形态同样降级——错误页/
    // Set-Cookie/私有 SSR 页标 private 时浏览器可按
    // Last-Modified 启发式新鲜期留存（改写分支会剥 LM）。
    let private_no_max_age = upstream_cc.is_some_and(|cc| {
        cc.split(',')
            .any(|d| d.trim().eq_ignore_ascii_case("private"))
            && !cache_control_has_max_age(cc)
    });
    if private_no_max_age
        && (status.is_client_error()
            || status.is_server_error()
            || has_set_cookie
            || has_authorization
            || has_cookie
            || (matches!(target, Upstream::Portal | Upstream::Admin)
                && static_cache_control(path).is_none()))
    {
        return Some("no-store".to_string());
    }
    if has_set_cookie && (upstream_cc.is_none() || upstream_cacheable) {
        return Some("no-store".to_string());
    }
    if has_authorization && upstream_cacheable {
        return Some("no-store".to_string());
    }
    // G-L2：请求带 Cookie 时静态白名单不进共享缓存——同一
    // URL 可能按会话返回不同内容，降 private（浏览器可存，
    // 共享缓存不可存）。
    if has_cookie
        && static_cache_control(path).is_some()
        && (upstream_cc.is_none() || upstream_cacheable_early)
        && status.is_success()
        && status != StatusCode::PARTIAL_CONTENT
    {
        // G37-L7：改写不放宽上游新鲜期——取 min(上游
        // max-age, 3600)，上游 private, max-age=60 不再
        // 被延长到 3600。
        let upstream_max = upstream_cc.and_then(cache_control_max_age).unwrap_or(3600);
        return Some(format!(
            "private, max-age={}, must-revalidate",
            upstream_max.min(3600)
        ));
    }
    // 白名单 206 带 public 或 max-age 都降级（G-L2：此前
    // 只查 public，max-age 分片可被当整文件缓存）。
    if status == StatusCode::PARTIAL_CONTENT
        && static_cache_control(path).is_some()
        && upstream_cacheable_early
    {
        return Some("no-store".to_string());
    }
    // G-L1：不只降级 public——带 max-age 的私有响应（无
    // public 指令）同样降级（Set-Cookie 分支见上前置）。
    if matches!(target, Upstream::Portal | Upstream::Admin)
        && static_cache_control(path).is_none()
        && (upstream_cc.is_none() || upstream_cacheable)
    {
        return Some("no-store".to_string());
    }
    // G-L1：API 非播放/订阅路径无 CC 时补 no-store（JSON 私有
    // 数据不进缓存；/p 分片与 /sub 清单由 API 自己定缓存）。
    if target == Upstream::Api
        && upstream_cc.is_none()
        && !(path.starts_with("/p/") || path.starts_with("/sub/"))
    {
        // 豁免只留 /p/、/sub/ 前缀形态；裸 /p、/sub 无 CC
        // 同样补 no-store。
        return Some("no-store".to_string());
    }
    // 白名单路径的错误/206 响应无 CC 时补 no-store：启发式/
    // 负缓存不滞留升级前 404，分片不当整文件缓存。
    if static_cache_control(path).is_some()
        && upstream_cc.is_none()
        && !((status.is_success() && status != StatusCode::PARTIAL_CONTENT)
            || status == StatusCode::NOT_MODIFIED)
    {
        return Some("no-store".to_string());
    }
    // G37-L7：/p、/sub 签名路径上游标 public/max-age 时
    // 强制降 private 短缓存，不进共享缓存（不靠 API 自律）。
    if (path == "/p" || path.starts_with("/p/") || path == "/sub" || path.starts_with("/sub/"))
        && upstream_cacheable
    {
        let upstream_max = upstream_cc.and_then(cache_control_max_age).unwrap_or(60);
        return Some(format!(
            "private, max-age={}, must-revalidate",
            upstream_max.min(60)
        ));
    }
    // G45-L9：带 Cookie 请求的上游 public/max-age
    // 响应一律降 private（API 个性化响应误标 public
    // 不进共享缓存，不靠上游自律）；改写分支会补
    // Vary: Cookie。
    if has_cookie && upstream_cacheable {
        let upstream_max = upstream_cc.and_then(cache_control_max_age).unwrap_or(3600);
        return Some(format!(
            "private, max-age={}, must-revalidate",
            upstream_max.min(3600)
        ));
    }
    if upstream_cc.is_none() {
        return cache_control_for(status, path, has_set_cookie).map(|v| v.to_string());
    }
    None
}

/// 给 Set-Cookie 值追加 Secure（纯函数，N3-G1）：已有 Secure 属性
/// （大小写不敏感）返回 None 不改写；否则在末尾追加 `; Secure`。
fn secure_cookie_value(value: &str) -> Option<String> {
    let has_secure = value
        .split(';')
        .skip(1)
        .any(|attr| attr.trim().eq_ignore_ascii_case("secure"));
    if has_secure {
        None
    } else {
        Some(format!("{}; Secure", value.trim_end()))
    }
}

/// 安全响应头补发（N3-G1/G5）：上游没设才补，不覆盖上游显式值。
/// https 时补 HSTS（只绑本域名，不带 includeSubDomains，避免误伤
/// 明文子域）；明文部署不补 HSTS/Secure，行为不变。
fn add_security_headers(headers: &mut header::HeaderMap, https: bool) {
    if !headers.contains_key(header::X_FRAME_OPTIONS) {
        headers.insert(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("SAMEORIGIN"),
        );
    }
    if !headers.contains_key(header::X_CONTENT_TYPE_OPTIONS) {
        headers.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
    }
    if https && !headers.contains_key(header::STRICT_TRANSPORT_SECURITY) {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000"),
        );
    }
    // G-L9：CSP + Referrer-Policy。此前只有 X-Frame-Options/
    // nosniff/HSTS。CSP 按本站实际需要放行：Leptos hydration
    // 内联脚本与内联样式、wasm 编译、频道 logo 外链图、hls.js
    // blob worker/media；其余默认同源，object/base/form 收紧。
    if !headers.contains_key(header::CONTENT_SECURITY_POLICY) {
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(
                "default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; \
                 style-src 'self' 'unsafe-inline'; img-src 'self' data: http: https:; \
                 media-src 'self' blob: http: https:; connect-src 'self' http: https:; \
                 worker-src 'self' blob:; font-src 'self' data:; object-src 'none'; \
                 base-uri 'self'; form-action 'self'; frame-ancestors 'self'",
            ),
        );
    }
    if !headers.contains_key(header::REFERRER_POLICY) {
        headers.insert(
            header::REFERRER_POLICY,
            HeaderValue::from_static("same-origin"),
        );
    }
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
        // 旧 G12：wasm 每请求现压 CPU 贵且收益小，跳过。
        || lower.ends_with(".wasm")
}

/// 全站 gzip 压缩，但排除播放路径 `/p/*`：分片流式透传，压缩会缓冲
/// 并增加首帧延迟。谓词用 tower-http 默认（小响应/图片/SSE 不压）。
/// G44-L10：归一路径经 Extension 只算一遍——压缩层
/// 算好后 conn_activity/proxy 复用，不再三遍归一。
#[derive(Clone)]
struct NormalizedPath(Option<String>);

async fn compression_middleware(mut req: Request, next: Next) -> Response {
    // 与 proxy 同一条归一路径判定；归一失败（400 拒绝类）不压缩。
    // G-L1：与 proxy 同一条归一（含已知前缀大小写），
    // /P/*、/SUB/* 不再被 gzip。
    // G37-L6：HEAD 不进压缩层（tower 会剥 Content-Length，
    // HEAD 拿不到大小）；带 Range 的请求不压（压缩后
    // Accept-Ranges 被剥、Range 语义与压缩表示不一致，
    // 静态文件续传失效）。
    let normalized = normalize_path(req.uri().path()).map(|p| normalize_known_prefix(&p));
    let skip = req.method() == Method::HEAD
        || req.headers().contains_key(header::RANGE)
        || match &normalized {
            Some(normalized) => skip_compression(normalized),
            None => true,
        };
    req.extensions_mut().insert(NormalizedPath(normalized));
    if skip {
        return next.run(req).await;
    }
    // 旧 G12：压缩层进程级缓存，不每请求新建。
    static LAYER: std::sync::OnceLock<CompressionLayer> = std::sync::OnceLock::new();
    let service = LAYER
        .get_or_init(|| CompressionLayer::new().gzip(true))
        .clone()
        .layer(next);
    match service.oneshot(req).await {
        Ok(resp) => {
            let mut resp = resp.map(Body::new);
            // G-L6：压缩后强 ETag 弱化（压缩表示与原表示
            // 字节不同，强 ETag 不得原样保留）；304 不带
            // Content-Encoding/Content-Length（无 body，
            // 带了会让缓存按压缩表示校验）。
            let status = resp.status();
            let headers = resp.headers_mut();
            if headers.contains_key(header::CONTENT_ENCODING) {
                if let Some(etag) = headers.get(header::ETAG).cloned() {
                    if let Ok(text) = etag.to_str() {
                        let text = text.trim();
                        if text.starts_with('"') {
                            if let Ok(weak) = HeaderValue::from_str(&format!("W/{text}")) {
                                headers.insert(header::ETAG, weak);
                            }
                        }
                    }
                }
                if status == StatusCode::NOT_MODIFIED {
                    headers.remove(header::CONTENT_ENCODING);
                    headers.remove(header::CONTENT_LENGTH);
                }
            }
            resp
        }
        Err(err) => match err {},
    }
}

struct Gate {
    /// 上游客户端：不设总超时（G-L7 口径统一），只设连接
    /// 超时 5 秒；响应头等待由 proxy 的 send 超时界定，
    /// body 流由 upstream_response 的空闲超时 + 墙钟上限
    /// 界定，慢速出流不被总超时误杀。
    p_client: reqwest::Client,
    api: String,
    portal: String,
    admin: String,
    /// 是否信任入站 XFF（网关前有可信反代时才开，默认 false：直接覆盖）。
    trust_xff: bool,
    /// N17：可信反代白名单（`GATEWAY_TRUSTED_PROXIES`，支持
    /// CIDR 条目）；只有对端 IP 在此列时，`trust_xff` 才信任
    /// 入站 XFF。空 = 不信任任何入站 XFF。
    trusted_proxies: Vec<TrustedProxy>,
    /// G-M3：请求级信号量分池——普通请求与 /p 长流分开，
    /// /p 慢连接占满不饿死登录/healthz；healthz 独立小池预留。
    general_permits: Arc<tokio::sync::Semaphore>,
    p_permits: Arc<tokio::sync::Semaphore>,
    /// G37-M1/L12：静态/订阅、上传、后台/登录各自子池，
    /// 长时占用/洪泛互不饿死（general 只剩门户/API 普通）。
    static_permits: Arc<tokio::sync::Semaphore>,
    upload_permits: Arc<tokio::sync::Semaphore>,
    priority_permits: Arc<tokio::sync::Semaphore>,
    /// G45-M1：优先池内未鉴权可达入口子配额（池总量
    /// 1/2，叠加在 priority permit 之外另取）：后台
    /// 登录/播放 start/退出/改密等慢速 trickle 至多
    /// 占池一半，后台 UI/心跳始终留有另一半。
    priority_unauth_permits: Arc<tokio::sync::Semaphore>,
    /// G42-M2：/metrics 独立小池、门户 server fn 独立池，
    /// general 慢速洪泛不再饿死 API 登录/server fn/metrics。
    metrics_permits: Arc<tokio::sync::Semaphore>,
    /// G44-L2：metrics 池内 loopback 预留子配额（总量
    /// 1/4），外部未鉴权请求填满普通 metrics 池时本机
    /// Prometheus 抓取仍有 permit（比照 healthz 预留）。
    metrics_reserve_permits: Arc<tokio::sync::Semaphore>,
    serverfn_permits: Arc<tokio::sync::Semaphore>,
    /// G45-M2：serverfn 池内后台预留（总量 1/4，从
    /// 普通 serverfn 池切出）：/api/a/* 与旧版带管理员
    /// Cookie 的 /api/<fn> 先取预留、满了再取普通池，
    /// 未鉴权 /api/p/* 填满普通池也饿不死后台 fn。
    serverfn_admin_reserve_permits: Arc<tokio::sync::Semaphore>,
    /// G44-M3：未鉴权 auth 独立池。
    auth_permits: Arc<tokio::sync::Semaphore>,
    /// G44-L9：各池 per-IP 速率（env 可调）。
    rate_limits: RateLimits,
    healthz_permits: Arc<tokio::sync::Semaphore>,
    /// G-M2：healthz 池内为本机直连探针预留的子配额
    /// （32 总量中 8 条），单 IP 占满普通 healthz 池时
    /// 探针仍有 permit。
    healthz_reserve_permits: Arc<tokio::sync::Semaphore>,
    /// G-L6：healthz 结果 1 秒短缓存，探针/扫描高频打
    /// /healthz 不每次穿透上游查 DB。
    healthz_cache: Arc<std::sync::Mutex<Option<HealthzCacheEntry>>>,
    /// G37-L3：healthz 缓存填充单飞（填充中标记 + 通知），
    /// 并发未命中不一起穿透打 DB。
    healthz_filling: Arc<(std::sync::Mutex<bool>, tokio::sync::Notify)>,
    /// G45-L2：healthz 单飞等待者计数（上限见 proxy），
    /// 等待期间不占 per-IP/池配额的任务放大有界。
    healthz_waiters: Arc<std::sync::atomic::AtomicUsize>,
    /// per-IP 并发上限按池分别计数（general/p/healthz 互不
    /// 抵消：同一 IP 的 /p 长流占满不再拒同 IP 登录/healthz，
    /// healthz 独立小额）。
    per_ip: Arc<std::sync::Mutex<std::collections::HashMap<(IpAddr, PoolKind), usize>>>,
    max_per_ip: usize,
    /// G42-L2：各池 per-IP 子上限（env 可调）与池总量
    /// （子上限按总量比例钳制，调小池总量单 IP 填不满）。
    per_ip_sub_caps: PerIpSubCaps,
    pool_totals: PoolTotals,
    /// G42-L7：per-IP 令牌桶速率上限（按池）。
    rate: Arc<std::sync::Mutex<RateTable>>,
    /// 连接活动表（对端地址 → 在飞请求数/最近活动）：连接
    /// 任务据此判定 h2 空闲连接（从未发请求/长期无活动且无
    /// 在飞）并回收，不让慢连接长期占连接 permit。
    /// G37-L5：键为连接唯一 id（accept 登记），同一对端
    /// IP:port 连到不同本地地址不再同键碰撞。
    conn_activity: Arc<std::sync::Mutex<std::collections::HashMap<u64, ConnActivity>>>,
    /// 未信任转发头 warning 按对端限频（每小时每对端至多
    /// 一条），不被任意扫描器先消耗掉全局唯一一次。
    warned_peers: Arc<std::sync::Mutex<WarnedPeers>>,
}

/// healthz 短缓存条目（时刻/状态/body/回放头）。G37-L3：
/// 回放头保留 Retry-After 等上游头（Set-Cookie 除外，
/// 不把会话 cookie 回放给其他客户端）。
type HealthzCacheEntry = (
    std::time::Instant,
    StatusCode,
    Bytes,
    Vec<(header::HeaderName, HeaderValue)>,
);

/// 请求池类别（per-IP 分池计数键）。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum PoolKind {
    General,
    P,
    Static,
    Upload,
    Priority,
    Healthz,
    Metrics,
    ServerFn,
    Auth,
}

/// G42-L2：各池 per-IP 子上限（env 可调，见文件头）。
#[derive(Clone, Copy)]
struct PerIpSubCaps {
    static_: usize,
    upload: usize,
    priority: usize,
    p: usize,
    healthz: usize,
    metrics: usize,
    serverfn: usize,
    auth: usize,
}

impl PerIpSubCaps {
    fn for_pool(&self, pool: PoolKind) -> usize {
        match pool {
            PoolKind::Static => self.static_,
            PoolKind::Upload => self.upload,
            PoolKind::Priority => self.priority,
            PoolKind::P => self.p,
            PoolKind::Healthz => self.healthz,
            PoolKind::Metrics => self.metrics,
            PoolKind::ServerFn => self.serverfn,
            PoolKind::Auth => self.auth,
            PoolKind::General => usize::MAX,
        }
    }
}

/// 各池总量（FD 钳制后的生效值）。
#[derive(Clone, Copy)]
struct PoolTotals {
    general: usize,
    p: usize,
    static_: usize,
    upload: usize,
    priority: usize,
    healthz: usize,
    metrics: usize,
    serverfn: usize,
    auth: usize,
}

impl PoolTotals {
    fn for_pool(&self, pool: PoolKind) -> usize {
        match pool {
            PoolKind::General => self.general,
            PoolKind::P => self.p,
            PoolKind::Static => self.static_,
            PoolKind::Upload => self.upload,
            PoolKind::Priority => self.priority,
            PoolKind::Healthz => self.healthz,
            PoolKind::Metrics => self.metrics,
            PoolKind::ServerFn => self.serverfn,
            PoolKind::Auth => self.auth,
        }
    }
    fn sum(&self) -> usize {
        self.general
            + self.p
            + self.static_
            + self.upload
            + self.priority
            + self.healthz
            + self.metrics
            + self.serverfn
            + self.auth
    }
}

/// G42-L7：per-IP 令牌桶。
struct RateBucket {
    tokens: f64,
    last: std::time::Instant,
}

/// 各池速率（令牌/秒，突发 = 2 秒量）：静态产物页加载
/// 并发多给宽，healthz/metrics/上传收紧。
/// G44-L9：各池速率（env 可调，默认同旧硬编码）。
#[derive(Clone, Copy)]
struct RateLimits {
    general: f64,
    p: f64,
    static_: f64,
    upload: f64,
    priority: f64,
    auth: f64,
    healthz: f64,
    metrics: f64,
    serverfn: f64,
}

impl Default for RateLimits {
    fn default() -> Self {
        Self {
            general: 50.0,
            p: 100.0,
            static_: 200.0,
            upload: 10.0,
            priority: 50.0,
            auth: 50.0,
            healthz: 20.0,
            metrics: 10.0,
            serverfn: 50.0,
        }
    }
}

fn rate_limit_for(pool: PoolKind, limits: &RateLimits) -> f64 {
    match pool {
        PoolKind::Static => limits.static_,
        PoolKind::P => limits.p,
        PoolKind::General => limits.general,
        PoolKind::Priority => limits.priority,
        PoolKind::ServerFn => limits.serverfn,
        PoolKind::Auth => limits.auth,
        PoolKind::Healthz => limits.healthz,
        PoolKind::Metrics => limits.metrics,
        PoolKind::Upload => limits.upload,
    }
}

/// G42-L7：令牌桶判定（纯函数核心）：返回是否放行并
/// 更新桶。表无界增长由调用方摊还清理。
fn rate_bucket_allow(bucket: &mut RateBucket, rate: f64, now: std::time::Instant) -> bool {
    let burst = rate * 2.0;
    let elapsed = now.duration_since(bucket.last).as_secs_f64();
    bucket.tokens = (bucket.tokens + elapsed * rate).min(burst);
    bucket.last = now;
    if bucket.tokens >= 1.0 {
        bucket.tokens -= 1.0;
        true
    } else {
        false
    }
}

/// 路径分池（纯函数，G37-M1/L12 + G42-M2/L2）：healthz
/// 独立、/p 长流、上传子池、静态产物/订阅子池、后台/
/// 登录/注册/API auth/后台 server fn 优先池、/metrics
/// 独立小池、门户 server fn 独立池，其余 general。
/// 尾斜杠形态先归一再分池（/healthz/、/login/ 不再落
/// general 瞬时占用）。`path` 须为归一结果；归一失败
/// 归 general（早期 400 响应瞬时释放）。
fn pool_kind_for(method: &Method, path: Option<&str>) -> PoolKind {
    // G42-L2：OPTIONS *（归一为 /*）/TRACE/CONNECT 是
    // 网关早期响应，归静态小池瞬时释放，不与 general
    // 正常请求同池竞争。
    if matches!(*method, Method::TRACE | Method::CONNECT)
        || (*method == Method::OPTIONS && path == Some("/*"))
    {
        return PoolKind::Static;
    }
    let Some(raw) = path else {
        return PoolKind::General;
    };
    // 尾斜杠归一（仅分池判定，转发路径不变）。
    let p = if raw.len() > 1 {
        raw.trim_end_matches('/')
    } else {
        raw
    };
    match p {
        "/healthz" => PoolKind::Healthz,
        "/metrics" => PoolKind::Metrics,
        "/favicon.ico" => PoolKind::Static,
        _ if p == "/p" || p.starts_with("/p/") => PoolKind::P,
        _ if is_upload_request(method, p) => PoolKind::Upload,
        _ if static_cache_control(p).is_some() || p == "/sub" || p.starts_with("/sub/") => {
            PoolKind::Static
        }
        // G44-M3：未鉴权 auth/登录/注册独立小池——慢速
        // 占用只饿死登录本身，不再与后台同池竞争（后台
        // HTML 登录在 /admin/* 优先池，auth 池被填满时
        // 管理员仍可登录）。后台 server fn 移 serverfn 池。
        _ if p == "/api/v1/auth"
            || p.starts_with("/api/v1/auth/")
            || p == "/api/v1/admin/auth"
            || p.starts_with("/api/v1/admin/auth/")
            // G45-L13：门户登录/注册仅 POST 入 Auth 池，
            // GET 页面走 general，慢读页面不再占满 Auth
            // 饿死 POST 登录。
            || (*method == Method::POST && matches!(p, "/login" | "/register")) =>
        {
            PoolKind::Auth
        }
        // G44-M4：播放 start/heartbeat/stop、改密、账号
        // 补设入优先池，general 慢速洪泛不再饿死在播
        // 心跳与改密（argon2）。
        _ if p == "/admin"
            || p.starts_with("/admin/")
            || p == "/api/v1/playback"
            || p.starts_with("/api/v1/playback/")
            // G45-M5：关键路径补齐——portal 改密/补设/
            // 订阅 Token/设备下线表单、/api/v1/admin/*
            //（auth 已在上分支入 Auth 池）、/api/v1/me/*
            // 写方法入优先池，general 洪泛不再饿死用户
            // 实际走的改密入口与直调 admin/me API。
            || matches!(
                p,
                "/logout"
                    | "/logout-all"
                    | "/me/password"
                    | "/me/account/setup"
                    | "/me/subscription-token"
                    | "/me/subscription-token/reset"
                    | "/api/v1/me/password"
                    | "/api/v1/me/account/setup"
            )
            || is_me_device_kick_path(p)
            || p == "/api/v1/admin"
            || p.starts_with("/api/v1/admin/")
            || ((p == "/api/v1/me" || p.starts_with("/api/v1/me/"))
                && matches!(
                    *method,
                    Method::POST | Method::PUT | Method::PATCH | Method::DELETE
                )) =>
        {
            PoolKind::Priority
        }
        // G44-M3/M4：新旧 server fn（/api/p、/api/a、旧版
        // 无前缀 /api/<fn>）统一 serverfn 池，不落 general。
        _ if p == "/api/p"
            || p.starts_with("/api/p/")
            || p == "/api/a"
            || p.starts_with("/api/a/")
            || (p.starts_with("/api/") && p != "/api/v1" && !p.starts_with("/api/v1/")) =>
        {
            PoolKind::ServerFn
        }
        _ => PoolKind::General,
    }
}

/// portal 设备下线表单路径 `/me/devices/{id}/kick`
///（纯函数，G45-M5）。
fn is_me_device_kick_path(p: &str) -> bool {
    let mut parts = p.split('/');
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next(), parts.next(), parts.next()),
        (Some(""), Some("me"), Some("devices"), Some(id), Some("kick"), None) if !id.is_empty()
    )
}

/// 优先池内未鉴权可达入口（纯函数，G45-M1）：这些
/// 路径无会话也可达（登录/start/退出/改密补设等），
/// 慢速 trickle 合计至多占优先池一半（子配额信号量
/// 在 proxy 叠加取得）；后台 UI/心跳/admin·me API
/// 不在此列。`path` 须为归一结果，尾斜杠先归一。
fn priority_unauth_entrance(path: &str) -> bool {
    let p = if path.len() > 1 {
        path.trim_end_matches('/')
    } else {
        path
    };
    matches!(
        p,
        "/admin/login"
            | "/admin/logout"
            | "/api/v1/playback/start"
            | "/logout"
            | "/logout-all"
            | "/me/password"
            | "/me/account/setup"
            | "/me/subscription-token"
            | "/me/subscription-token/reset"
            | "/api/v1/me/password"
            | "/api/v1/me/account/setup"
    ) || is_me_device_kick_path(p)
}

/// 后台 server fn 判定（纯函数，G45-M2）：新版
/// /api/a/* 前缀即身份；旧版无前缀 /api/<fn> 按
/// 管理员 Cookie（与 route_for 同口径，伪造 Cookie
/// 也只能进预留池、不能反过来饿死门户普通池）。
fn is_admin_serverfn(path: &str, has_admin_cookie: bool) -> bool {
    let p = if path.len() > 1 {
        path.trim_end_matches('/')
    } else {
        path
    };
    p == "/api/a"
        || p.starts_with("/api/a/")
        || (has_admin_cookie
            && p.starts_with("/api/")
            && p != "/api/v1"
            && !p.starts_with("/api/v1/")
            && p != "/api/p"
            && !p.starts_with("/api/p/"))
}

/// 锁中毒恢复（G-L11）：计数/守卫类锁中毒时取内部数据
/// 继续递减/清理，不因一次 panic 永久漏减配额。
fn lock_recover<'a, T>(m: &'a std::sync::Mutex<T>) -> std::sync::MutexGuard<'a, T> {
    match m.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// 单个请求流的进展记录（G-M2）：进展与无进展上限按流
/// 记，不再连接级共享——h2 兄弟流的 chunk 不再替僵尸流
/// 续命，上传流的长上限也不再抬高同连接其他流的上限。
struct StreamProgress {
    last_progress: std::time::Instant,
    max_stall: Duration,
    /// G37-L1：单流中止标记——连接任务发现本流僵尸而
    /// 兄弟流健康时置位，响应流下次 poll 返回 Err 只断
    /// 本流（h2 RST_STREAM），不硬回收整条连接。
    /// G42-M1：标记同时经请求 Extension 传给 proxy 的
    /// hold_permits 看门狗主动释放 permit；记录保留到
    /// 宽限期（abort_since + 120 秒）仍未被 poll 交付
    /// 即硬回收整连接，in_flight/连接占用有界。
    abort: Arc<std::sync::atomic::AtomicBool>,
    abort_since: Option<std::time::Instant>,
}

struct ConnActivity {
    in_flight: usize,
    last: std::time::Instant,
    /// 在飞请求流（stream_id -> 进展）；任一流无进展超过
    /// 其上限，连接任务硬回收整条连接。
    streams: std::collections::HashMap<u64, StreamProgress>,
    seen_request: bool,
}

/// 僵尸流 id 列表（纯函数，G37-L1）。
fn stalled_stream_ids(
    streams: &std::collections::HashMap<u64, StreamProgress>,
    now: std::time::Instant,
) -> Vec<u64> {
    streams
        .iter()
        .filter(|(_, s)| {
            s.abort_since.is_none() && now.duration_since(s.last_progress) > s.max_stall
        })
        .map(|(id, _)| *id)
        .collect()
}

/// 未信任转发头 warning 限频状态（G-M3）：表硬上限 +
/// 全局限频 + 摊还清理，轮换源 IP 不再无界增长/O(n²) 扫描。
struct WarnedPeers {
    map: std::collections::HashMap<IpAddr, std::time::Instant>,
    last_cleanup: std::time::Instant,
    last_global_warn: Option<std::time::Instant>,
}

impl WarnedPeers {
    fn new() -> Self {
        Self {
            map: std::collections::HashMap::new(),
            last_cleanup: std::time::Instant::now(),
            last_global_warn: None,
        }
    }

    /// 是否应打 warning：每对端每小时一条。表满 1024 时
    /// 新对端淘汰最旧条目入表（G-L4：攻击者占满表不再
    /// 压制合法反代误配警告），淘汰路径另按全局 10 秒
    /// 一条限频防日志洪水；合法对端至多等 10 秒而非
    /// 被占位压制一小时。
    fn should_warn(&mut self, peer: IpAddr, now: std::time::Instant) -> bool {
        // 摊还清理：至多每分钟扫一次过期条目。
        if self.map.len() >= 1024 && now.duration_since(self.last_cleanup) > Duration::from_secs(60)
        {
            self.last_cleanup = now;
            self.map
                .retain(|_, t| now.duration_since(*t) < Duration::from_secs(3600));
        }
        if let Some(t) = self.map.get(&peer) {
            if now.duration_since(*t) < Duration::from_secs(3600) {
                return false;
            }
        }
        if self.map.len() >= 1024 && !self.map.contains_key(&peer) {
            let due = self
                .last_global_warn
                .is_none_or(|t| now.duration_since(t) > Duration::from_secs(10));
            if !due {
                return false;
            }
            self.last_global_warn = Some(now);
            if let Some(oldest) = self.map.iter().min_by_key(|(_, t)| **t).map(|(ip, _)| *ip) {
                self.map.remove(&oldest);
            }
        }
        self.map.insert(peer, now);
        true
    }
}

/// per-IP 计数聚合键（G-M4）：IPv6 按 /64 聚合（家宽/云
/// 主机单个 /64 内轮换地址不绕过上限），IPv4 按 /32；
/// IPv4-mapped 先归一。
fn aggregate_ip(ip: IpAddr) -> IpAddr {
    match normalize_ip(ip) {
        // G45-L10：回环 v4 整个 127/8 一份配额（与连接
        // 侧 aggregate_conn_ip 同口径），本机进程轮换
        // 127.0.0.2… 不再绕过请求 per-IP/速率。
        IpAddr::V4(v4) if v4.is_loopback() => IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 0)),
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
            }
            // G45-L10：fe80 请求侧与连接侧同口径按 /64
            // 聚合（此前按完整地址计可轮换绕过）。
            let masked = u128::from(v6) & (u128::MAX << 64);
            IpAddr::V6(std::net::Ipv6Addr::from(masked))
        }
        v4 => v4,
    }
}

/// G42-L10：连接 per-IP 聚合——回环 v4 整个 127/8
/// 一份配额、fe80::/10 一份（本机进程轮换回环/链路
/// 本地地址不绕过连接上限）；请求 per-IP 保持
/// aggregate_ip 不变（healthz 探针配额独立）。
fn aggregate_conn_ip(ip: IpAddr) -> IpAddr {
    match normalize_ip(ip) {
        IpAddr::V4(v4) if v4.is_loopback() => IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 0)),
        IpAddr::V6(v6) if v6.is_loopback() => IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        // G44-L11：fe80 连接聚合改 /64——此前 fe80::/10
        // 全体一份配额，同链路一台主机占满饿死其余主机。
        IpAddr::V6(v6) if v6.is_unicast_link_local() => {
            IpAddr::V6(std::net::Ipv6Addr::from(u128::from(v6) & (u128::MAX << 64)))
        }
        other => aggregate_ip(other),
    }
}

/// G42-M3：FD 预算自动钳制（纯函数）：soft nofile
/// 不足以覆盖连接+各池+空闲池/余量（192）时按比例
/// 缩放连接与各池（各最小 1），并发上限与实际 FD
/// 对齐，不再先撞 EMFILE。返回 (连接, 各池)。
fn clamp_fd_budget(soft: u64, max_connections: usize, pools: PoolTotals) -> (usize, PoolTotals) {
    let available = soft.saturating_sub(192) as usize;
    let total = max_connections + pools.sum();
    if available >= total || total == 0 {
        return (max_connections, pools);
    }
    let scale = available as f64 / total as f64;
    let scaled = |n: usize| ((n as f64 * scale) as usize).max(1);
    (
        scaled(max_connections),
        PoolTotals {
            general: scaled(pools.general),
            p: scaled(pools.p),
            static_: scaled(pools.static_),
            upload: scaled(pools.upload),
            priority: scaled(pools.priority),
            healthz: scaled(pools.healthz),
            metrics: scaled(pools.metrics),
            serverfn: scaled(pools.serverfn),
            auth: scaled(pools.auth),
        },
    )
}

/// 可信反代条目：单 IP 或 CIDR 网段（如 Docker 网桥
/// `172.16.0.0/12`）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct TrustedProxy {
    addr: IpAddr,
    prefix_len: u8,
}

impl TrustedProxy {
    fn contains(&self, ip: IpAddr) -> bool {
        let ip = normalize_ip(ip);
        let addr = normalize_ip(self.addr);
        match (addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(host)) => {
                let prefix = self.prefix_len.min(32);
                if prefix == 0 {
                    return true;
                }
                let mask = u32::MAX << (32 - prefix);
                (u32::from(net) & mask) == (u32::from(host) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(host)) => {
                let prefix = self.prefix_len.min(128);
                if prefix == 0 {
                    return true;
                }
                let mask = u128::MAX << (128 - prefix);
                (u128::from(net) & mask) == (u128::from(host) & mask)
            }
            _ => false,
        }
    }
}

/// per-IP 并发计数守卫：Drop 时递减，归零移除条目。
struct PerIpGuard {
    map: Arc<std::sync::Mutex<std::collections::HashMap<(IpAddr, PoolKind), usize>>>,
    key: (IpAddr, PoolKind),
}

impl Drop for PerIpGuard {
    fn drop(&mut self) {
        let mut map = lock_recover(&self.map);
        if let Some(n) = map.get_mut(&self.key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                map.remove(&self.key);
            }
        }
    }
}

/// per-IP 分池上限（G42-L2）：min(全局 max_per_ip、
/// env 子上限、池总量比例)——调高 max_per_ip 时子上限
/// 仍由各自 env 决定（共享出口可单独调高静态//p 等），
/// 调小池总量时比例钳制使单 IP 填不满整池。比例与
/// 默认子上限对齐（静态/优先/serverfn 总量 1/4、/p 与
/// 上传 1/8、healthz 1/6、metrics 1/4）。
fn per_ip_limit_value(
    max_per_ip: usize,
    sub_cap: usize,
    pool_total: usize,
    pool: PoolKind,
) -> usize {
    let divisor = match pool {
        PoolKind::General => 1,
        PoolKind::Static
        | PoolKind::Priority
        | PoolKind::Metrics
        | PoolKind::ServerFn
        | PoolKind::Auth => 4,
        PoolKind::P | PoolKind::Upload => 8,
        PoolKind::Healthz => 6,
    };
    let proportional = (pool_total / divisor).max(1);
    max_per_ip.min(sub_cap).min(proportional).max(1)
}

fn per_ip_limit(gate: &Gate, pool: PoolKind) -> usize {
    per_ip_limit_value(
        gate.max_per_ip,
        gate.per_ip_sub_caps.for_pool(pool),
        gate.pool_totals.for_pool(pool),
        pool,
    )
}

/// 取 per-IP 分池计数守卫；超限返回 None（调用方回 503）。
fn acquire_per_ip(gate: &Arc<Gate>, ip: IpAddr, pool: PoolKind) -> Option<PerIpGuard> {
    let mut map = lock_recover(&gate.per_ip);
    let key = (aggregate_ip(ip), pool);
    let count = map.entry(key).or_insert(0);
    if *count >= per_ip_limit(gate, pool) {
        return None;
    }
    *count += 1;
    Some(PerIpGuard {
        map: gate.per_ip.clone(),
        key,
    })
}

/// G44-M2/G45-M3：令牌桶表硬上限 + 摊还清理 + 表满
/// 淘汰。旧实现表满后新 IP 走按池共享溢出桶，攻击者
/// 填满表并抽干溢出桶即可让一切新 IP 全体 429（老
/// IP 不受影响的隐蔽锁死）。现表满时从插入序最旧的
/// 一批（至多 64 个）里淘汰最久未活动者给新 IP 入
/// 表——被淘汰桶多半已回满令牌（与新桶等价），即便
/// 淘汰到活跃桶也只是让其下次以满桶重入（多给一次
/// 突发），不形成锁死；溢出桶只作淘汰无候选时的
/// 兜底。淘汰扫描有界 64，不持锁全表扫。
struct RateTable {
    map: std::collections::HashMap<(IpAddr, PoolKind), RateBucket>,
    overflow: std::collections::HashMap<PoolKind, RateBucket>,
    /// 插入序（淘汰候选来源）；清理后可能含已删键，
    /// 淘汰时跳过，超长时在清理步重建。
    order: std::collections::VecDeque<(IpAddr, PoolKind)>,
    last_cleanup: std::time::Instant,
    cap: usize,
}

impl RateTable {
    fn new() -> Self {
        Self::with_cap(16_384)
    }

    fn with_cap(cap: usize) -> Self {
        Self {
            map: std::collections::HashMap::new(),
            overflow: std::collections::HashMap::new(),
            order: std::collections::VecDeque::new(),
            last_cleanup: std::time::Instant::now(),
            cap: cap.max(1),
        }
    }

    /// 表满时淘汰一个条目腾位（G45-M3）：采样插入序
    /// 最旧至多 64 个仍在表内的键，淘汰其中最久未
    /// 活动者；其余采样键轮转到队尾。返回是否腾出。
    fn evict_one(&mut self) -> bool {
        let mut sampled: Vec<(IpAddr, PoolKind)> = Vec::new();
        while sampled.len() < 64 {
            match self.order.pop_front() {
                Some(key) if self.map.contains_key(&key) => sampled.push(key),
                Some(_) => continue,
                None => break,
            }
        }
        let Some(victim) = sampled
            .iter()
            .min_by_key(|key| self.map.get(*key).map(|b| b.last))
            .copied()
        else {
            return false;
        };
        for key in sampled {
            if key != victim {
                self.order.push_back(key);
            }
        }
        self.map.remove(&victim);
        true
    }

    fn allow(&mut self, ip: IpAddr, pool: PoolKind, rate: f64, now: std::time::Instant) -> bool {
        if self.map.len() > 8192 && now.duration_since(self.last_cleanup) > Duration::from_secs(60)
        {
            self.last_cleanup = now;
            self.map
                .retain(|_, b| now.duration_since(b.last) < Duration::from_secs(600));
            if self.order.len() > self.cap.saturating_mul(2) {
                let map = &self.map;
                self.order.retain(|key| map.contains_key(key));
            }
        }
        let key = (aggregate_ip(ip), pool);
        if !self.map.contains_key(&key) && self.map.len() >= self.cap && !self.evict_one() {
            // 淘汰无候选（表内键与插入序脱节的极端
            // 形态）才走共享溢出桶兜底。
            let bucket = self.overflow.entry(pool).or_insert(RateBucket {
                tokens: rate * 2.0,
                last: now,
            });
            return rate_bucket_allow(bucket, rate, now);
        }
        if !self.map.contains_key(&key) {
            self.order.push_back(key);
        }
        let bucket = self.map.entry(key).or_insert(RateBucket {
            tokens: rate * 2.0,
            last: now,
        });
        rate_bucket_allow(bucket, rate, now)
    }
}

fn rate_allow(gate: &Arc<Gate>, ip: IpAddr, pool: PoolKind) -> bool {
    let rate = rate_limit_for(pool, &gate.rate_limits);
    lock_recover(&gate.rate).allow(ip, pool, rate, std::time::Instant::now())
}

/// 把 permit/守卫绑到 body 流上（G-M3）：响应体流完/断开才
/// 释放，长流期间一直占池，不只占到响应头。
/// G-M1 墙钟看门狗：下游慢读时 hyper 不再 poll body 流，
/// 流内 idle/total 计时全部停摆——独立 timer task 到
/// `wall_clock` 后主动释放 permit/per-IP 守卫并标记中止，
/// 下次 poll 返回 TimedOut 断流。连接本身由连接任务的
/// 无进展回收兜底（见 StreamProgress）。
/// G42-M1：`external_abort` 是连接任务的僵尸流标记——
/// 看门狗轮询它，置位即主动 drop 内层上游流并释放
/// permit/per-IP，不再等慢读流下次 poll 才交付 abort
/// （此前 permit 占到墙钟，stall 回收被绕过）。
/// G42-L3：`extendable`（chunked 无 CL 响应）墙钟到时
/// 若传输速率达标（≥8KB/s 且近期有进展）动态延长，
/// 合法长 chunked 响应不被下限墙钟截断；绝对上限
/// 1.5×wall_clock 封顶（G45-L5），慢滴仍有界。
/// G44-M1：近 120 秒窗口传输速率（字节/秒，纯函数）。
/// 采样不足两个或窗口内无进展返回 0——前载后停滞的流
/// 累计平均再高也不续期。
fn recent_rate(
    samples: &std::collections::VecDeque<(std::time::Instant, u64)>,
    now: std::time::Instant,
) -> f64 {
    let window_start = now.checked_sub(Duration::from_secs(120));
    let mut iter = samples
        .iter()
        .filter(|(t, _)| window_start.is_none_or(|ws| *t >= ws));
    let Some((t0, c0)) = iter.next() else {
        return 0.0;
    };
    let Some((t1, c1)) = samples.back() else {
        return 0.0;
    };
    if t1 <= t0 || c1 <= c0 {
        return 0.0;
    }
    (c1 - c0) as f64 / t1.duration_since(*t0).as_secs_f64().max(1.0)
}

fn hold_permits_stream<S>(
    stream: S,
    permit: Vec<tokio::sync::OwnedSemaphorePermit>,
    ip_guard: Option<PerIpGuard>,
    wall_clock: Duration,
    external_abort: Option<Arc<std::sync::atomic::AtomicBool>>,
    extendable: bool,
) -> impl Stream<Item = Result<Bytes, std::io::Error>>
where
    S: Stream<Item = Result<Bytes, std::io::Error>> + Send + 'static,
{
    use futures_util::stream::unfold;
    let guards = Arc::new(std::sync::Mutex::new(Some((permit, ip_guard))));
    let aborted = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // G37-L2：内层流共享槽——看门狗到时直接 take 并 drop
    // 上游 body 流（客户端不再 poll 时也不滞留上游连接，
    // 池计数与实际占用一致），不只释放 permit。
    type InnerSlot = Arc<
        std::sync::Mutex<
            Option<std::pin::Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send>>>,
        >,
    >;
    let inner: InnerSlot = Arc::new(std::sync::Mutex::new(Some(Box::pin(stream))));
    // 进展（累计字节/最近 chunk/采样点）供 chunked 延长
    // 判定。G44-M1：采样点 (时刻, 累计) 至多每 100ms 一个、
    // 只留 120 秒窗口，续期看近期速率而非累计平均——
    // 前载字节不再替已死流续命。
    let progress = Arc::new(std::sync::Mutex::new((
        0u64,
        std::time::Instant::now(),
        std::collections::VecDeque::<(std::time::Instant, u64)>::new(),
    )));
    // 看门狗任务随流存活：流结束/被丢弃即 abort，不为
    // 每个已完成请求留一个长睡任务。
    struct AbortOnDrop(tokio::task::JoinHandle<()>);
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let watchdog = {
        let guards = guards.clone();
        let aborted = aborted.clone();
        let inner = inner.clone();
        let progress = progress.clone();
        let external_abort = external_abort.clone();
        AbortOnDrop(tokio::spawn(async move {
            let start = std::time::Instant::now();
            // G45-L5：延长绝对上限收紧到 1.5×墙钟（旧
            // 4×使慢读 permit 持有放大四倍）。
            let absolute_cap = start + wall_clock + wall_clock / 2;
            let mut deadline = start + wall_clock;
            loop {
                let now = std::time::Instant::now();
                let external = external_abort
                    .as_ref()
                    .is_some_and(|a| a.load(std::sync::atomic::Ordering::SeqCst));
                if external || now >= deadline {
                    if !external && extendable && now < absolute_cap {
                        // G42-L3/G44-M1：近期速率达标续期半个墙钟。
                        let recent = {
                            let prog = lock_recover(&progress);
                            recent_rate(&prog.2, now)
                        };
                        let last = lock_recover(&progress).1;
                        // G45-L5：续期要求最近 30 秒内有
                        // 进展，陈旧突发不再续期。
                        if recent >= 8192.0 && now.duration_since(last) < Duration::from_secs(30) {
                            deadline = (now + wall_clock / 2).min(absolute_cap);
                            continue;
                        }
                    }
                    let taken = lock_recover(&guards).take();
                    if taken.is_some() {
                        aborted.store(true, std::sync::atomic::Ordering::SeqCst);
                        // 主动断上游流（poll 停摆时槽里有流；
                        // 正在 await next 时槽空，靠 aborted
                        // 标记在 chunk 交付前复查终止，
                        // G42-L11）。
                        drop(lock_recover(&inner).take());
                        drop(taken);
                    }
                    return;
                }
                // 有外部 abort 要盯时 500ms 轮询；否则睡到
                // 墙钟（小响应看门狗开销即一次长睡任务，
                // G42-L11 记录口径，M1 主动释放依赖它）。
                // G45-L15：外部 abort 轮询放宽到 2 秒
                //（僵尸释放延迟可接受），高并发唤醒减 4 倍。
                let wait = if external_abort.is_some() {
                    Duration::from_secs(2).min(deadline - now)
                } else {
                    deadline - now
                };
                tokio::time::sleep(wait).await;
            }
        }))
    };
    unfold(
        (
            inner,
            guards,
            aborted,
            external_abort,
            progress,
            false,
            watchdog,
        ),
        move |(inner, guards, aborted, external_abort, progress, done, watchdog)| async move {
            if done {
                return None;
            }
            let is_aborted = aborted.load(std::sync::atomic::Ordering::SeqCst)
                || external_abort
                    .as_ref()
                    .is_some_and(|a| a.load(std::sync::atomic::Ordering::SeqCst));
            if is_aborted {
                return Some((
                    Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "response wall-clock limit exceeded",
                    )),
                    (
                        inner,
                        guards,
                        aborted,
                        external_abort,
                        progress,
                        true,
                        watchdog,
                    ),
                ));
            }
            let taken = lock_recover(&inner).take();
            let Some(mut s) = taken else {
                // 看门狗已断流。
                return Some((
                    Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "response wall-clock limit exceeded",
                    )),
                    (
                        inner,
                        guards,
                        aborted,
                        external_abort,
                        progress,
                        true,
                        watchdog,
                    ),
                ));
            };
            match s.next().await {
                Some(item) => {
                    // G42-L11：chunk 交付前复查 aborted——
                    // poll 正在 await 时看门狗释放了 permit，
                    // 本 chunk 不再多交付一截。
                    let is_aborted = aborted.load(std::sync::atomic::Ordering::SeqCst)
                        || external_abort
                            .as_ref()
                            .is_some_and(|a| a.load(std::sync::atomic::Ordering::SeqCst));
                    if is_aborted {
                        drop(s);
                        return Some((
                            Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "response wall-clock limit exceeded",
                            )),
                            (
                                inner,
                                guards,
                                aborted,
                                external_abort,
                                progress,
                                true,
                                watchdog,
                            ),
                        ));
                    }
                    if let Ok(chunk) = &item {
                        let mut p = lock_recover(&progress);
                        p.0 += chunk.len() as u64;
                        p.1 = std::time::Instant::now();
                        let now = p.1;
                        let cum = p.0;
                        match p.2.back_mut() {
                            Some((t, c)) if now.duration_since(*t) < Duration::from_millis(100) => {
                                *c = cum;
                            }
                            _ => p.2.push_back((now, cum)),
                        }
                        while p
                            .2
                            .front()
                            .is_some_and(|(t, _)| now.duration_since(*t) > Duration::from_secs(120))
                        {
                            p.2.pop_front();
                        }
                    }
                    *lock_recover(&inner) = Some(s);
                    Some((
                        item,
                        (
                            inner,
                            guards,
                            aborted,
                            external_abort,
                            progress,
                            false,
                            watchdog,
                        ),
                    ))
                }
                None => {
                    // 正常流完：立即释放守卫（看门狗随后取空）。
                    drop(lock_recover(&guards).take());
                    None
                }
            }
        },
    )
}

/// 解析 `GATEWAY_TRUSTED_PROXIES`（逗号分隔 IP 或 CIDR）；
/// 解析失败的条目忽略并记 warning。
fn parse_trusted_proxies(value: &str) -> Vec<TrustedProxy> {
    value
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .filter_map(|s| {
            let parsed = match s.split_once('/') {
                Some((addr, prefix)) => {
                    let addr = addr.trim().parse::<IpAddr>().ok()?;
                    let prefix_len = prefix.trim().parse::<u8>().ok()?;
                    // G-L8：IPv4-mapped CIDR（::ffff:172.16.0.0/120）
                    // 换算为 IPv4 前缀（/120 -> /24）；前缀 <96
                    // 语义无法换算，拒绝条目不静默失效。
                    let (addr, prefix_len) = match addr {
                        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                            Some(v4) if prefix_len >= 96 => {
                                (IpAddr::V4(v4), prefix_len - 96)
                            }
                            Some(_) => return None,
                            None => (addr, prefix_len),
                        },
                        v4 => (v4, prefix_len),
                    };
                    let max = if addr.is_ipv4() { 32 } else { 128 };
                    if prefix_len > max {
                        None
                    } else {
                        // G-L8：过宽 CIDR 等同信任所有对端，启动警告。
                        let wide = if addr.is_ipv4() {
                            prefix_len < 8
                        } else {
                            prefix_len < 32
                        };
                        if wide {
                            tracing::warn!(
                                "gateway: GATEWAY_TRUSTED_PROXIES entry {s:?} is very wide;                                  XFF/proto trust and per-IP limits can be spoofed by direct clients"
                            );
                        }
                        Some(TrustedProxy { addr, prefix_len })
                    }
                }
                None => s.parse::<IpAddr>().ok().map(|addr| TrustedProxy {
                    addr,
                    prefix_len: if addr.is_ipv4() { 32 } else { 128 },
                }),
            };
            if parsed.is_none() {
                tracing::warn!("gateway: ignoring invalid GATEWAY_TRUSTED_PROXIES entry {s:?}");
            }
            parsed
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
fn peer_is_trusted(peer_ip: IpAddr, trusted: &[TrustedProxy]) -> bool {
    trusted.iter().any(|t| t.contains(peer_ip))
}

/// 解析单个 XFF 条目（纯函数）：接受裸 IP、`ipv4:port`、
/// `[ipv6]:port` 三种形态（部分反代会带端口）；其余（主机名、
/// `unknown`、任意字符串）一律拒绝。IPv4-mapped IPv6 归一为 IPv4。
fn parse_xff_entry(entry: &str) -> Option<IpAddr> {
    let e = entry.trim();
    if let Ok(ip) = e.parse::<IpAddr>() {
        return Some(normalize_ip(ip));
    }
    if let Some(rest) = e.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        if port.parse::<u16>().is_ok() {
            return host.parse::<IpAddr>().ok().map(normalize_ip);
        }
        return None;
    }
    // ipv4:port（裸 IPv6 已在上面解析成功，这里只剩带端口形态）。
    if let Some((host, port)) = e.rsplit_once(':') {
        if port.parse::<u16>().is_ok() {
            if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
                return Some(IpAddr::V4(ip));
            }
        }
    }
    None
}

/// 解析真实客户端 IP（后端审计 9 网关侧，纯函数）：默认（未开信任
/// 或对端不在白名单）直接用直连对端，入站 XFF 完全忽略。信任模式
/// 下把入站 XFF 逐项校验：从右向左收集合法 IP，遇非法项即截断
/// （其左侧条目无法验证真伪，整段丢弃）；链尾追加对端 IP 后，
/// 从右跳过可信代理，首个不可信跳即客户端；全链可信时取最左
/// 合法项。条目数上限 32（只看最右 32 项），防超长头放大处理。
fn resolve_client_ip(
    peer_ip: IpAddr,
    incoming_xff: Option<&str>,
    trust_xff: bool,
    trusted: &[TrustedProxy],
) -> IpAddr {
    let peer = normalize_ip(peer_ip);
    if !trust_xff || !peer_is_trusted(peer, trusted) {
        return peer;
    }
    let mut chain: Vec<IpAddr> = Vec::new();
    if let Some(xff) = incoming_xff {
        // G44-L10：只切末 32 项——数万逗号的 XFF 不全量
        // collect（从尾数 31 个逗号定位起点）。
        let mut commas = 0usize;
        let mut start = 0usize;
        for (i, b) in xff.bytes().enumerate().rev() {
            if b == b',' {
                commas += 1;
                if commas == 32 {
                    start = i + 1;
                    break;
                }
            }
        }
        let entries: Vec<&str> = xff[start..].split(',').collect();
        for entry in entries.iter().rev() {
            match parse_xff_entry(entry) {
                Some(ip) => chain.push(ip),
                None => break,
            }
        }
        chain.reverse();
    }
    chain.push(peer);
    for hop in chain.iter().rev() {
        if !peer_is_trusted(*hop, trusted) {
            return *hop;
        }
    }
    // G-L10：全链可信时最左项是客户端自报（首个反代若 append
    // 而非覆写，伪造项就在最左）；取对端亲眼看到的上一跳
    //（倒数第二项），无上一跳时用对端本身。
    if chain.len() >= 2 {
        chain[chain.len() - 2]
    } else {
        peer
    }
}

/// 出站 X-Forwarded-Proto 取值（v0.1.17，纯函数）：网关无 TLS，默认
/// 写 `http`；只有对端在可信反代白名单内、且入站头声明 https 时才写
/// `https`（客户端直连时自带的 proto 头一律不信任）。多值取末项
/// （离网关最近的可信反代声明的入站协议，首项是客户端可伪造的
/// 自报值）；因此多跳部署要求最近一跳反代**覆写**而非追加
/// X-Forwarded-Proto——CDN(https)→nginx 追加 http 时末项为
/// http，Secure/HSTS 不下发，属部署口径而非网关误判。
fn forwarded_proto(peer_trusted: bool, incoming: Option<&str>) -> &'static str {
    // G-L2：多值 XFP 取最后一项——那是离网关最近的可信反代
    // 声明的入站协议；首项是客户端可伪造的自报值。
    let last = incoming.and_then(|p| p.rsplit(',').next());
    if peer_trusted && last.is_some_and(|p| p.trim().eq_ignore_ascii_case("https")) {
        "https"
    } else {
        "http"
    }
}

/// 上游客户端：不设总超时（G-L7/G37-M2 口径——send 看门狗
/// 按上行进展/等响应头分别界定，body 由空闲+墙钟界定），
/// 只设连接超时 5 秒。不跟随重定向：登录/票据兑换都是
/// 302/303，网关必须把重定向原样交回浏览器，跟随了会把
/// 303 吃成 200 登录页、还会丢掉 303 上的 Set-Cookie，
/// 会话永远建不起来。
fn build_upstream_client() -> reqwest::Client {
    let builder = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(5))
        // G-M3：上游连接池空闲上限，慢连接不无限堆积 socket。
        .pool_max_idle_per_host(32)
        .redirect(reqwest::redirect::Policy::none());
    // G-L11：构建失败不再静默降级为默认客户端（那会丢超时与
    // 禁重定向，登录 303 被吃成 200）；直接退出让部署方看见。
    match builder.build() {
        Ok(client) => client,
        Err(e) => {
            eprintln!("gateway: refusing to start: cannot build upstream HTTP client: {e}");
            std::process::exit(1);
        }
    }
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
            if url.host_str().is_none_or(|h| h.is_empty()) {
                return Some("missing host".to_string());
            }
            // G-L4/G-M4：userinfo/query/fragment/非根路径一律拒
            // ——转发是 base+path 直接拼接，带路径会拼错、带
            // userinfo 会把凭据写进启动日志与错误信息。
            if !url.username().is_empty() || url.password().is_some() {
                return Some("userinfo is not allowed".to_string());
            }
            if url.query().is_some() || url.fragment().is_some() {
                return Some("query/fragment is not allowed".to_string());
            }
            if url.path() != "/" && !url.path().is_empty() {
                return Some("path must be empty (base is scheme://host:port)".to_string());
            }
            None
        }
        Ok(url) => Some(format!("scheme {:?} is not http/https", url.scheme())),
        Err(e) => Some(format!("not a valid absolute URL ({e})")),
    }
}

/// 校验一个上游 base；非法时打印明确错误（变量名、当前值、要求）并
/// 直接退出进程，拒绝启动。
fn validate_upstream_base(var: &str, value: &str) -> String {
    if let Some(why) = upstream_base_error(value) {
        // 不打印原值：误配值可能含 userinfo 密码，错误路径
        // 同样脱敏，只给变量名与原因。
        eprintln!(
            "gateway: refusing to start: invalid {var}: {why}; \
             expected an absolute URL with http:// or https:// scheme and a host, \
             e.g. http://127.0.0.1:8080"
        );
        std::process::exit(1);
    }
    value.trim_end_matches('/').to_string()
}

fn is_hop_by_hop(name: &str) -> bool {
    HOP_BY_HOP.contains(&name)
}

/// `/p/*` 响应 body 空闲超时：每 chunk 间 30 秒无数据即
/// 断流（与 API 侧 segment_body_stream 同值）；非 /p 响应
/// 空闲 180 秒（见 upstream_response），全路径有界。
const UPSTREAM_BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// 上传双向空闲超时（N2-G1）：请求体（客户端上行）与响应体
/// （上游回包）任一方向 60 秒无数据即断，不设总超时（大文件
/// 慢上行不受影响，慢速滴漏占连接/内存被界定）。
const UPLOAD_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// 上传 body 已发完、等上游响应头的独立长上限（N3-G2）：admin
/// 转发 API 落盘建任务期间无上行进展，旧看门狗 60 秒误杀会回
/// 504 但任务可能已建，用户重试即重复导入；发完后给 600 秒。
const UPLOAD_RESPONSE_HEAD_TIMEOUT: Duration = Duration::from_secs(600);

/// 非上传路径请求体空闲超时：60 秒无上行进展即断流
/// （send 看门狗同口径，G37-M2）；响应体空闲另见
/// upstream_response（180 秒）。
const BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// `/p/*` 响应体总时长宽松上限（N3-G8）：单分片/清单响应再慢
/// 也不应超过 2 小时；与 API proxy 侧总预算协调——网关只做
/// 最后兜底，正常预算由 proxy 侧先触发。
const P_TOTAL_TIMEOUT: Duration = Duration::from_secs(2 * 60 * 60);

/// body 流包空闲超时 + 可选总时长上限（纯组合子，见文末单测）：
/// 任一超时后流以一次 `Err`（`TimedOut`）终止后结束，axum/reqwest
/// 随即中断，客户端看到截断的 body 而非挂起；上游自身的错误原样
/// 转为 `io::Error`。总时长从流创建起算（N3-G8）。
fn bounded_stream<S, E>(
    stream: S,
    idle: Duration,
    total: Option<Duration>,
) -> impl Stream<Item = Result<Bytes, std::io::Error>>
where
    S: Stream<Item = Result<Bytes, E>> + Send + 'static,
    E: std::error::Error + Send + Sync + 'static,
{
    use futures_util::stream::unfold;
    let stream = Box::pin(stream);
    let deadline = total.map(|t| tokio::time::Instant::now() + t);
    // G37-L2：空闲期限按上一 chunk 时刻绝对计算——poll
    // 间隔稀疏时不再每次 poll 重置 idle 窗口。
    // G42-L8：首次 poll 才起算——下游迟迟不首 poll
    //（h2 流控/调度延迟）不误截首 chunk。
    unfold(
        (stream, false, None::<tokio::time::Instant>),
        move |(mut s, done, last_chunk)| async move {
            if done {
                return None;
            }
            let now = tokio::time::Instant::now();
            let last_chunk = last_chunk.unwrap_or(now);
            let idle_deadline = last_chunk + idle;
            if idle_deadline <= now {
                return Some((
                    Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "body idle/total timeout",
                    )),
                    (s, true, Some(last_chunk)),
                ));
            }
            let mut wait = idle_deadline - now;
            if let Some(dl) = deadline {
                let remaining = dl.saturating_duration_since(now);
                if remaining.is_zero() {
                    return Some((
                        Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "body total duration exceeded",
                        )),
                        (s, true, Some(last_chunk)),
                    ));
                }
                wait = wait.min(remaining);
            }
            match tokio::time::timeout(wait, s.next()).await {
                Ok(Some(Ok(chunk))) => {
                    Some((Ok(chunk), (s, false, Some(tokio::time::Instant::now()))))
                }
                Ok(Some(Err(e))) => {
                    Some((Err(std::io::Error::other(e)), (s, true, Some(last_chunk))))
                }
                Ok(None) => None,
                Err(_) => Some((
                    Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "body idle/total timeout",
                    )),
                    (s, true, Some(last_chunk)),
                )),
            }
        },
    )
}

/// 只有空闲超时的便捷包装（请求体与非 /p 响应体用）。
fn idle_timeout_stream<S, E>(
    stream: S,
    timeout: Duration,
) -> impl Stream<Item = Result<Bytes, std::io::Error>>
where
    S: Stream<Item = Result<Bytes, E>> + Send + 'static,
    E: std::error::Error + Send + Sync + 'static,
{
    bounded_stream(stream, timeout, None)
}

/// 上传请求体进展（N3-G2）：最近一次上行 chunk 时刻 + body 是否
/// 已发完（流结束/出错）及其时刻，供 send 看门狗区分两种等待。
struct UploadProgress {
    last_chunk: std::time::Instant,
    completed_at: Option<std::time::Instant>,
    /// G-L3：流出错（客户端断开）与正常发完分开记——此前出错
    /// 也记完成，看门狗按「等响应头 600 秒」误判。
    failed: bool,
    started_at: std::time::Instant,
    /// G42-L8：正在 poll 等客户端数据的起始时刻；
    /// None = reqwest 未 poll（上游背压），上行 idle
    /// 不按客户端慢滴口径误杀。
    polling_since: Option<std::time::Instant>,
}

/// 给上传请求体流打进展标记：每 chunk 更新时刻，流结束（或出错）
/// 记完成时刻。只透传不改数据。
fn upload_progress_stream<S, E>(
    stream: S,
    progress: Arc<std::sync::Mutex<UploadProgress>>,
) -> impl Stream<Item = Result<Bytes, E>>
where
    S: Stream<Item = Result<Bytes, E>> + Send + 'static,
{
    use futures_util::stream::unfold;
    let stream = Box::pin(stream);
    unfold((stream, false), move |(mut s, done)| {
        let progress = progress.clone();
        async move {
            if done {
                return None;
            }
            lock_recover(&progress).polling_since = Some(std::time::Instant::now());
            let item = s.next().await;
            lock_recover(&progress).polling_since = None;
            match item {
                Some(Ok(chunk)) => {
                    lock_recover(&progress).last_chunk = std::time::Instant::now();
                    Some((Ok(chunk), (s, false)))
                }
                Some(Err(e)) => {
                    lock_recover(&progress).failed = true;
                    Some((Err(e), (s, true)))
                }
                None => {
                    lock_recover(&progress).completed_at = Some(std::time::Instant::now());
                    None
                }
            }
        }
    })
}

/// G42-L5：Location 消毒（纯函数）：`//evil/x`、
/// `/\evil/x` 等 protocol-relative 形态改写为站内
/// 路径（剥 authority 留 path+query），不把客户端
/// 导向外站；其余原样返回 None。
fn sanitize_location(text: &str) -> Option<String> {
    // G44-L5：任意 /、\ 组合开头（//、/\、\\、\\/）
    // 与 tab/CR/LF 混排形态（浏览器 URL 解析剥除）一律
    // 按 protocol-relative 改写站内路径。
    let cleaned: String = text
        .trim()
        .chars()
        .filter(|c| !matches!(c, '\t' | '\r' | '\n'))
        .collect();
    let bytes = cleaned.as_bytes();
    let is_slash = |b: u8| b == b'/' || b == b'\\';
    if bytes.len() >= 2 && is_slash(bytes[0]) && is_slash(bytes[1]) {
        let rest = &cleaned[2..];
        let path_start = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
        let tail = &rest[path_start..];
        let tail = tail.replace('\\', "/");
        return Some(if tail.is_empty() || tail.starts_with(['?', '#']) {
            format!("/{tail}")
        } else {
            tail
        });
    }
    // 单反斜杠开头：WHATWG 按 / 处理，规范化为站内路径。
    if cleaned.starts_with('\\') {
        return Some(cleaned.replace('\\', "/"));
    }
    // G45-L8：scheme 白名单——javascript:/data: 等
    // 非 http(s) scheme 一律改站内根，不原样透传。
    if let Some(colon) = cleaned.find(':') {
        let scheme = &cleaned[..colon];
        let scheme_like = !scheme.is_empty()
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
            && scheme
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic());
        if scheme_like
            && !scheme.eq_ignore_ascii_case("http")
            && !scheme.eq_ignore_ascii_case("https")
        {
            return Some("/".to_string());
        }
    }
    None
}

/// G44-L5：Refresh 头消毒（纯函数）：`5; url=//evil/x`
/// 的 url 部分按 Location 同口径改写；无 url 或站内
/// 形态返回 None 原样透传。
fn sanitize_refresh(text: &str) -> Option<String> {
    let (delay, rest) = text.split_once(';')?;
    let rest = rest.trim();
    // G45-L8：按 HTML Refresh 规范宽容解析——url 与
    // = 之间可有空白、大小写不限；无 url= 时整段
    // 即 URL（`0; //evil` 形态同样消毒）。
    let url = match rest.split_once('=') {
        Some((name, value)) if name.trim().eq_ignore_ascii_case("url") => value,
        _ => rest,
    };
    let url = url.trim().trim_matches(['"', '\'']);
    let clean = sanitize_location(url)?;
    Some(format!("{}; url={clean}", delay.trim()))
}

/// 把一个上游响应流回客户端：去逐跳头，https 时给 Set-Cookie
/// 追加 Secure（N3-G1），按 response_cache_control 补发/降级
/// Cache-Control（N3-G3/G4），补安全响应头（N3-G5）；body 全路径
/// 包空闲超时（后端审计 10），/p 另加总时长上限（N3-G8）。
#[allow(clippy::too_many_arguments)]
fn upstream_response(
    res: reqwest::Response,
    path: &str,
    upload: bool,
    target: Upstream,
    https: bool,
    has_authorization: bool,
    has_cookie: bool,
    permit: Vec<tokio::sync::OwnedSemaphorePermit>,
    ip_guard: Option<PerIpGuard>,
    upstream_base: &str,
    external_abort: Option<Arc<std::sync::atomic::AtomicBool>>,
    send_elapsed: Duration,
) -> Response {
    let status = res.status();
    let mut headers = res.headers().clone();
    let stream = res.bytes_stream();
    // G-L6：逐跳头 + Connection 点名的头一并剥掉。
    let named = connection_named_headers(&headers);
    let hop_names: Vec<header::HeaderName> = headers
        .keys()
        .filter(|name| is_hop_by_hop(name.as_str()) || named.iter().any(|n| n == name.as_str()))
        .cloned()
        .collect();
    for name in hop_names {
        headers.remove(&name);
    }
    if https && headers.contains_key(header::SET_COOKIE) {
        let cookies: Vec<HeaderValue> = headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| {
                // G-L2：非 UTF-8 Set-Cookie 按字节判 Secure 并
                // 追加，不再因 to_str 失败漏加。
                match v.to_str() {
                    Ok(text) => match secure_cookie_value(text) {
                        Some(new) => HeaderValue::from_str(&new).unwrap_or_else(|_| v.clone()),
                        None => v.clone(),
                    },
                    Err(_) => {
                        let bytes = v.as_bytes();
                        let has_secure = bytes
                            .split(|b| *b == b';')
                            .skip(1)
                            .any(|attr| attr.trim_ascii().eq_ignore_ascii_case(b"secure"));
                        if has_secure {
                            v.clone()
                        } else {
                            let mut new = bytes.to_vec();
                            new.extend_from_slice(b"; Secure");
                            HeaderValue::from_bytes(&new).unwrap_or_else(|_| v.clone())
                        }
                    }
                }
            })
            .collect();
        headers.remove(header::SET_COOKIE);
        for c in cookies {
            headers.append(header::SET_COOKIE, c);
        }
    }
    // 多值 Cache-Control 合并判定：只看首条会让第二条
    // public/max-age 原样进共享缓存。任一值非 UTF-8 时按
    // 无 CC 处理（网关补发决策覆盖，insert 会清掉全部旧值）。
    let cc_values: Vec<Option<&str>> = headers
        .get_all(header::CACHE_CONTROL)
        .iter()
        .map(|v| v.to_str().ok())
        .collect();
    let cc_non_utf8 = cc_values.iter().any(|v| v.is_none());
    let upstream_cc = if cc_values.is_empty() || cc_non_utf8 {
        None
    } else {
        Some(
            cc_values
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(", "),
        )
    };
    let signed_path =
        path == "/p" || path.starts_with("/p/") || path == "/sub" || path.starts_with("/sub/");
    // G42-L4：/p、/sub 上游 CC 非 UTF-8 时强制 private
    // 短缓存——此前按无 CC 豁免，畸形 CC 原样透传可能
    // 被共享缓存按 public 语义留存签名清单/分片。
    let cc_decision = if cc_non_utf8 && signed_path {
        Some("private, max-age=60, must-revalidate".to_string())
    } else {
        response_cache_control(
            target,
            status,
            path,
            upstream_cc.as_deref(),
            headers.contains_key(header::SET_COOKIE),
            has_authorization,
            has_cookie,
        )
    };
    if let Some(cc) = cc_decision {
        if let Ok(v) = HeaderValue::from_str(&cc) {
            headers.insert(header::CACHE_CONTROL, v);
        }
        // 网关改写 CC 时一并去掉 Expires，避免旧过期头与
        // no-store/public 决策冲突被缓存按 Expires 留存。
        headers.remove(header::EXPIRES);
        // G42-L4：no-store/错误响应改写时剥 Last-Modified，
        // 防启发式缓存按 LM 推算新鲜期留存 404/私有页。
        if cc.contains("no-store") || status.is_client_error() || status.is_server_error() {
            headers.remove(header::LAST_MODIFIED);
        }
        // G42-L4：改写决策依赖 Cookie/Authorization 时补
        // Vary，共享缓存不把带会话的 private/no-store
        // 决策串到无会话请求（反之亦然）。
        if has_cookie || has_authorization {
            let vary = headers
                .get(header::VARY)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let mut parts: Vec<&str> = vary
                .split(',')
                .map(|t| t.trim())
                .filter(|t| !t.is_empty())
                .collect();
            for name in ["Cookie", "Authorization"] {
                if !parts.iter().any(|t| t.eq_ignore_ascii_case(name)) {
                    parts.push(name);
                }
            }
            if let Ok(v) = HeaderValue::from_str(&parts.join(", ")) {
                headers.insert(header::VARY, v);
            }
        }
    } else if upstream_cc.is_none() && signed_path {
        // G-L4/G44-L4：/p、/sub 豁免补 CC，但无 CC 时剥
        // Expires 与 Last-Modified，共享缓存不按
        // Expires/启发式留存签名分片/清单。
        headers.remove(header::EXPIRES);
        headers.remove(header::LAST_MODIFIED);
    }
    // G37-L8：上游 Location 若是内网绝对地址（base 前缀），
    // 改写为站内相对路径，不泄漏/失效内网地址。
    if let Some(loc) = headers.get(header::LOCATION).cloned() {
        if let Ok(text) = loc.to_str() {
            if let Some(rest) = text.strip_prefix(upstream_base) {
                let rel = if rest.is_empty() {
                    "/".to_string()
                } else if rest.starts_with('/') || rest.starts_with('?') {
                    rest.to_string()
                } else {
                    format!("/{rest}")
                };
                if let Ok(v) = HeaderValue::from_str(&rel) {
                    headers.insert(header::LOCATION, v);
                }
            } else if let Some(rel) = sanitize_location(text) {
                // G42-L5：protocol-relative Location 改站内。
                if let Ok(v) = HeaderValue::from_str(&rel) {
                    headers.insert(header::LOCATION, v);
                }
            }
        }
    }
    // G44-L5：Refresh 头同 Location 消毒。
    if let Some(refresh) = headers.get("refresh").cloned() {
        if let Ok(text) = refresh.to_str() {
            if let Some(clean) = sanitize_refresh(text) {
                if let Ok(v) = HeaderValue::from_str(&clean) {
                    headers.insert("refresh", v);
                }
            }
        }
    }
    add_security_headers(&mut headers, https);
    let is_p = path == "/p" || path.starts_with("/p/");
    // G-L8：非 /p 响应体空闲放宽到 180 秒，慢下行（大清单/
    // 弱网）不被 60 秒截断；请求体空闲仍 60 秒。
    // G37-M1/L13：墙钟按路径收紧 + 按 Content-Length 分级
    // （合法大下载弱网不被一刀切截断，慢读 trickle 占用
    // 时长有界）：静态/订阅 10 分钟起、按 16KB/s 估算上限
    // 1 小时；其余 10 分钟起、32KB/s 上限 1 小时；/p 30
    // 分钟起、64KB/s 上限 2 小时；上传响应 6 小时（上传
    // 子池已隔离）。同一上限作墙钟看门狗。
    let content_length = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    let wall_by_size = |min_secs: u64, bytes_per_sec: u64, max_secs: u64| {
        let by_size = content_length.map(|cl| cl / bytes_per_sec).unwrap_or(0);
        Duration::from_secs(by_size.clamp(min_secs, max_secs))
    };
    // G42-L3：send 阶段耗时计入墙钟预算（共享预算，
    // 慢 send + 慢读不再叠加占用）；下限保合法响应
    // 读完（上传 30 分钟、其余 60 秒）。
    let deduct = |total: Duration| {
        let floor = if upload {
            Duration::from_secs(30 * 60)
        } else {
            Duration::from_secs(60)
        };
        total.saturating_sub(send_elapsed).max(floor.min(total))
    };
    let (idle, wall_clock) = if path == "/healthz" || path == "/metrics" {
        // G42-L1/G45-L4：healthz/metrics 响应墙钟/idle
        // 收紧到秒级（慢读不占小池到通用墙钟）。
        (Duration::from_secs(10), Duration::from_secs(30))
    } else if is_p {
        (
            UPSTREAM_BODY_IDLE_TIMEOUT,
            deduct(wall_by_size(30 * 60, 64 * 1024, P_TOTAL_TIMEOUT.as_secs())),
        )
    } else if upload {
        (
            UPLOAD_IDLE_TIMEOUT,
            deduct(Duration::from_secs(6 * 60 * 60)),
        )
    } else if static_cache_control(path).is_some() || path.starts_with("/sub/") {
        (
            Duration::from_secs(180),
            deduct(wall_by_size(10 * 60, 16 * 1024, 60 * 60)),
        )
    } else {
        (
            Duration::from_secs(180),
            deduct(wall_by_size(10 * 60, 32 * 1024, 60 * 60)),
        )
    };
    // G42-L3：chunked（无 CL）响应墙钟可按速率延长。
    // G44-M1：extendable 时 bounded_stream 只留 idle、
    // total 交看门狗独占——此前同一 total 双写，内层
    // 先到时截断，延长实际不生效而 permit 反被占满
    // 4×墙钟。非 extendable 仍双写（poll 驱动兜底）。
    // G45-L5：上传响应不 extendable（6 小时墙钟不再
    // 被速率延长放大）；healthz/metrics 同样不延长。
    let extendable =
        content_length.is_none() && !upload && path != "/healthz" && path != "/metrics";
    let bounded = bounded_stream(
        stream,
        idle,
        if extendable { None } else { Some(wall_clock) },
    );
    let body = Body::from_stream(hold_permits_stream(
        bounded,
        permit,
        ip_guard,
        wall_clock,
        external_abort,
        extendable,
    ));
    let mut out = Response::new(body);
    *out.status_mut() = status;
    *out.headers_mut() = headers;
    out
}

/// 网关自生成响应（400/502/504 等）：统一 no-store + 安全头，
/// https 时带 HSTS（错误页同样不进缓存、不被框嵌）。
fn gateway_response(status: StatusCode, msg: &'static str, https: bool) -> Response {
    let mut out = (status, msg).into_response();
    out.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    add_security_headers(out.headers_mut(), https);
    out
}

/// 超限 503（G-M3）：带 Retry-After，客户端/播放器知道退避，
/// 不再静默 drop 连接。
fn gateway_busy(https: bool) -> Response {
    let mut out = gateway_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "gateway: too many concurrent requests",
        https,
    );
    out.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
    out
}

/// 内嵌 favicon：16×16 蓝色圆角方块 + 白色 M 字（SVG，无需额外文件；
/// 浏览器接受 SVG favicon）。网关直接回 200，不再让它落到门户/后台 404。
const FAVICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><rect width="16" height="16" rx="3" fill="#2563eb"/><text x="8" y="12" font-size="10" text-anchor="middle" fill="#fff" font-family="sans-serif">M</text></svg>"##;

/// 已知前缀大小写归一（旧 G6，纯函数）：首段大小写不敏感命中
/// admin/api/p/sub/healthz/metrics/pkg/favicon.ico 时改小写，
/// `/Admin/users` 不再落门户 404；其余段（Token 等）原样保留。
/// `/api` 的第二段 v1 同样归一。
fn normalize_known_prefix(path: &str) -> String {
    // G-L8：已知路由段大小写归一（上下文限定词表）——
    // /ME、/Admin/Users、/admin/users/3/DELETE 与小写同
    // 路由，不再上游 404；任意段不无条件小写：订阅 Token
    //（/sub/{token}）、server fn 名、频道 id 等大小写
    // 敏感段不在词表内，原样保留。
    const PORTAL_FIRST: &[&str] = &[
        "me",
        "watch",
        "channels",
        "history",
        "settings",
        "help",
        "register",
        "login",
        "logout",
        "logout-all",
        "locale",
    ];
    const ADMIN_SECOND: &[&str] = &[
        "login",
        "logout",
        "locale",
        "users",
        "channels",
        "sources",
        "groups",
        "epg",
        "sessions",
        "plans",
        "admins",
        "audit",
        "settings",
        "upload-tasks",
        "upload-progress",
        "i18n-overrides",
    ];
    // 动作段（出现在已知资源段之后，含 id 段之后）。
    const ACTIONS: &[&str] = &[
        "update",
        "delete",
        "sync",
        "kick",
        "reset-totp",
        "batch-move",
        "batch-delete",
        "import-groups",
        "paste",
        "points",
        "distribute",
        "password",
        "subscription-token",
        "view",
        "reset",
        "upload",
        "maps",
        "devices",
        "account",
        "quality",
        "setup",
        "registration",
        "settings",
    ];
    // G44-L10：全小写路径（绝大多数）直接返回，不逐段分配。
    if !path.bytes().any(|b| b.is_ascii_uppercase()) {
        return path.to_string();
    }
    fn lower_if_in(seg: &mut String, vocab: &[&str]) {
        let lower = seg.to_ascii_lowercase();
        if vocab.contains(&lower.as_str()) {
            *seg = lower;
        }
    }
    let mut owned: Vec<String> = path.split('/').map(|p| p.to_string()).collect();
    if owned.len() <= 1 {
        return path.to_string();
    }
    let first = owned[1].to_ascii_lowercase();
    if matches!(
        first.as_str(),
        "admin"
            | "api"
            | "p"
            | "sub"
            | "healthz"
            | "metrics"
            | "pkg"
            | "favicon.ico"
            | "design.css"
            | "vendor"
    ) || PORTAL_FIRST.contains(&first.as_str())
    {
        owned[1] = first;
    }
    if owned[1] == "vendor" && owned.len() > 2 && owned[2].eq_ignore_ascii_case("hls.min.js") {
        owned[2] = "hls.min.js".to_string();
    }
    // 第二段归一：/api/P、/api/A、/api/V1 与小写同分流；
    // 其余 server fn 名大小写敏感不动。
    if owned[1] == "api" && owned.len() > 2 {
        lower_if_in(&mut owned[2], &["v1", "p", "a"]);
    }
    // G44-L13：/api/v1 第三段起按实际路由词表归一——
    // /API/V1/AUTH/LOGIN 与小写同分池同转发，不再落
    // general 且上游 404。id 段位置不归一（词表限定）。
    if owned[1] == "api" && owned.len() > 3 && owned[2] == "v1" {
        lower_if_in(
            &mut owned[3],
            &[
                "auth", "admin", "me", "playback", "channels", "epg", "openapi",
            ],
        );
        if owned.len() > 4 {
            let vocab: &[&str] = match owned[3].as_str() {
                "auth" => &["login", "logout", "logout-all", "register", "status"],
                "admin" => &[
                    "auth",
                    "me",
                    "users",
                    "channels",
                    "sources",
                    "groups",
                    "epg",
                    "sessions",
                    "plans",
                    "admins",
                    "audit",
                    "settings",
                    "stats",
                    "upload-tasks",
                    "i18n-overrides",
                ],
                "me" => &[
                    "account",
                    "password",
                    "settings",
                    "devices",
                    "history",
                    "plan",
                    "channels",
                    "subscription-token",
                ],
                "playback" => &["start", "heartbeat", "stop"],
                "epg" => &["now", "channels"],
                _ => &[],
            };
            lower_if_in(&mut owned[4], vocab);
            // 第五段起只认动作词表（id 后的动作段）。
            for seg in owned.iter_mut().skip(5) {
                lower_if_in(seg, ACTIONS);
                lower_if_in(
                    seg,
                    &[
                        "login",
                        "logout",
                        "register",
                        "export",
                        "overview",
                        "status",
                        "source-groups",
                        "maps",
                        "sources",
                    ],
                );
            }
        }
    }
    // /pkg 产物名归一：已知产物全名大小写不敏感命中时改
    // 小写；未知文件名不动。
    if owned[1] == "pkg" && owned.len() > 2 {
        lower_if_in(
            &mut owned[2],
            &[
                "iptv-portal.js",
                "iptv-portal.wasm",
                "iptv-portal_bg.wasm",
                "iptv-portal.css",
                "iptv-portal.d.ts",
                "iptv-portal_bg.wasm.d.ts",
                "iptv-admin.js",
                "iptv-admin.wasm",
                "iptv-admin_bg.wasm",
                "iptv-admin.css",
                "iptv-admin.d.ts",
                "iptv-admin_bg.wasm.d.ts",
            ],
        );
    }
    // 后台第二段 + 动作段归一（G37-L8 位置限定：紧跟资源
    // 段的只认 IMMEDIATE_ACTIONS 或末段动作；id 段之后
    // （下标 >=4）才认全动作词表——组名/源名恰为 "Upload"
    // 的 id 段不再被改小写命中另一路由）。
    if owned[1] == "admin" && owned.len() > 2 {
        lower_if_in(&mut owned[2], ADMIN_SECOND);
        if ADMIN_SECOND.contains(&owned[2].as_str()) {
            let last = owned.len() - 1;
            let parent = owned[2].clone();
            for (idx, seg) in owned.iter_mut().enumerate().skip(3) {
                if idx == 3 {
                    // G42-L9：idx==3 无论是否末段只认父资源
                    // 限定词表——/admin/groups/DELETE（组名
                    // DELETE）不再改小写命中另一路由；
                    // /admin/users/3/DELETE 的动作在 idx4
                    // 仍归一。词表按实际后台路由核对。
                    let _ = last;
                    let vocab: &[&str] = match parent.as_str() {
                        "sources" => &[
                            "upload",
                            "paste",
                            "batch-move",
                            "batch-delete",
                            "import-groups",
                        ],
                        "channels" => &["batch-move", "batch-delete", "import-groups"],
                        "users" => &["points"],
                        "settings" => &["registration"],
                        "epg" => &["maps", "sources"],
                        _ => &[],
                    };
                    lower_if_in(seg, vocab);
                } else {
                    lower_if_in(seg, ACTIONS);
                    lower_if_in(seg, ADMIN_SECOND);
                }
            }
        }
    }
    // 门户 me/watch 子段归一（同位置限定：/me/settings、
    // /me/devices/{id}/kick、/watch/{id}/quality）。
    if (owned[1] == "me" || owned[1] == "watch") && owned.len() > 2 {
        let is_me = owned[1] == "me";
        let last = owned.len() - 1;
        for (idx, seg) in owned.iter_mut().enumerate().skip(2) {
            if idx == 2 {
                // G42-L9：me 子段无论末段只认实际子路由；
                // watch 的 idx2 是频道 id，不归一。
                let _ = last;
                if is_me {
                    lower_if_in(
                        seg,
                        &[
                            "devices",
                            "settings",
                            "account",
                            "password",
                            "subscription-token",
                            "quality",
                        ],
                    );
                }
            } else {
                lower_if_in(seg, ACTIONS);
            }
        }
    }
    owned.join("/")
}

/// 日志路径脱敏（G-M4，纯函数）：订阅 Token、播放签名、票据
/// 都在路径里，上游失败日志只记路径形状不记凭据。
fn redact_path(path: &str) -> String {
    for prefix in ["/sub/", "/p/", "/t/"] {
        if path.starts_with(prefix) {
            return format!("{prefix}***");
        }
    }
    path.to_string()
}

/// 连接活动守卫：请求登记时立即创建（G-M1：覆盖
/// `next.run` 等响应头阶段，h2 RST_STREAM 取消/panic 时
/// Drop 照样递减，不再泄漏 in_flight），响应返回后随
/// body 流存活，流完/断开时 Drop 递减并移除本流记录。
/// 代次不匹配（端口已被新连接复用）时不动新连接计数
/// （G-L3）。
/// 连接唯一 id 经请求 Extension 注入（G37-L5）：accept 时
/// 分配，活动表按 id 键控——同一对端 IP:port 连到不同
/// 本地地址不再碰撞。axum ConnectInfo 只带对端地址，
/// id 由连接级中间件层写入 extensions。
struct ActivityGuard {
    map: Arc<std::sync::Mutex<std::collections::HashMap<u64, ConnActivity>>>,
    conn_id: u64,
    stream_id: u64,
}

impl Drop for ActivityGuard {
    fn drop(&mut self) {
        // G-L11：锁中毒也恢复内部数据完成递减，不漏减。
        let mut map = lock_recover(&self.map);
        if let Some(activity) = map.get_mut(&self.conn_id) {
            // G44-L8：记录已被僵尸回收提前移除时不重复递减。
            if activity.streams.remove(&self.stream_id).is_some() {
                activity.in_flight = activity.in_flight.saturating_sub(1);
            }
            activity.last = std::time::Instant::now();
        }
    }
}

/// 连接活动条目 RAII 清理（G37-L5）：连接任务 panic 时
/// Drop 照样移除条目，不再靠任务末尾代码（unwind 跳过）。
struct ConnActivityCleanup {
    map: Arc<std::sync::Mutex<std::collections::HashMap<u64, ConnActivity>>>,
    conn_id: u64,
}

impl Drop for ConnActivityCleanup {
    fn drop(&mut self) {
        lock_recover(&self.map).remove(&self.conn_id);
    }
}

/// 刷新某流的进展时刻（1 秒内不重复写，避免大流量锁
/// 竞争）；代次不匹配时忽略（G-L3）。
fn touch_stream(
    map: &Arc<std::sync::Mutex<std::collections::HashMap<u64, ConnActivity>>>,
    conn_id: u64,
    stream_id: u64,
    last_touch_ms: &std::sync::atomic::AtomicU64,
) {
    // G42-L7：先原子节流再取全局锁——小帧/高吞吐时
    // 每 chunk 不再必取 conn_activity 全局互斥。
    // G44-L7：单调时钟节流——墙钟 NTP 回拨时
    // saturating_sub 恒 0，进展永不写入、健康流被误判
    // 僵尸；改进程起点 Instant 的 elapsed 毫秒。
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let now_ms = START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64;
    let prev = last_touch_ms.load(std::sync::atomic::Ordering::Relaxed);
    if prev != 0 && now_ms.saturating_sub(prev) < 1000 {
        return;
    }
    if last_touch_ms
        .compare_exchange(
            prev,
            now_ms,
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
        )
        .is_err()
    {
        return;
    }
    let mut map = lock_recover(map);
    if let Some(a) = map.get_mut(&conn_id) {
        if let Some(s) = a.streams.get_mut(&stream_id) {
            if s.abort_since.is_none() {
                s.last_progress = std::time::Instant::now();
            }
        }
    }
}

/// 记录连接活动（请求开始 + 请求/响应 body 流持有期间），
/// 供连接任务回收 h2 空闲/从未发请求的慢连接与无进展流。
async fn conn_activity_middleware(
    State(gate): State<Arc<Gate>>,
    axum::extract::Extension(conn_id): axum::extract::Extension<u64>,
    req: Request,
    next: Next,
) -> Response {
    // 本请求无进展上限（G-M2 按流记）：上传计请求体进展
    // 后 720 秒足够（上行 idle 60 秒 + 发完等响应头 600 秒
    // + 余量），不再 6 小时；/p 360 秒（响应头等待上限
    // 300 秒）；其余 240 秒。
    let norm = req
        .extensions()
        .get::<NormalizedPath>()
        .and_then(|n| n.0.clone())
        .unwrap_or_default();
    let max_stall = if is_upload_request(req.method(), &norm) {
        Duration::from_secs(720)
    } else if norm == "/p" || norm.starts_with("/p/") {
        Duration::from_secs(360)
    } else {
        Duration::from_secs(240)
    };
    static STREAM_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let stream_id = STREAM_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let abort = Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        let mut map = lock_recover(&gate.conn_activity);
        let now = std::time::Instant::now();
        let activity = map.entry(conn_id).or_insert(ConnActivity {
            in_flight: 0,
            last: now,
            streams: std::collections::HashMap::new(),
            seen_request: false,
        });
        activity.in_flight += 1;
        activity.last = now;
        activity.streams.insert(
            stream_id,
            StreamProgress {
                last_progress: now,
                max_stall,
                abort: abort.clone(),
                abort_since: None,
            },
        );
        activity.seen_request = true;
    }
    // G-M1：守卫在 await 前创建，取消/panic 也递减。
    let guard = ActivityGuard {
        map: gate.conn_activity.clone(),
        conn_id,
        stream_id,
    };
    // 请求体进展同样刷新本流（上传慢滴由上行 idle 超时
    // 兜底，持续有进展的合法大上传不被误杀）。
    let (mut parts, body) = req.into_parts();
    // G42-M1：僵尸 abort 标记传给 proxy，hold_permits
    // 看门狗据此主动释放 permit（不等 poll 交付）。
    parts.extensions.insert(abort.clone());
    let last_touch = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let req_map = gate.conn_activity.clone();
    let req_touch = last_touch.clone();
    let req_stream =
        futures_util::stream::unfold(Box::pin(body.into_data_stream()), move |mut stream| {
            let req_map = req_map.clone();
            let req_touch = req_touch.clone();
            async move {
                use futures_util::StreamExt;
                let item = stream.next().await;
                if item.is_some() {
                    touch_stream(&req_map, conn_id, stream_id, &req_touch);
                }
                item.map(|item| (item, stream))
            }
        });
    let req = Request::from_parts(parts, Body::from_stream(req_stream));
    let resp = next.run(req).await;
    let (parts, body) = resp.into_parts();
    let progress_map = gate.conn_activity.clone();
    let stream = futures_util::stream::unfold(
        (Box::pin(body.into_data_stream()), guard, false),
        move |(mut stream, guard, done)| {
            let progress_map = progress_map.clone();
            let abort = abort.clone();
            let last_touch = last_touch.clone();
            async move {
                use futures_util::StreamExt;
                if done {
                    return None;
                }
                // G37-L1：本流被判定僵尸（兄弟流健康时只断
                // 本流），返回 Err 终止，hyper 发 RST_STREAM。
                if abort.load(std::sync::atomic::Ordering::SeqCst) {
                    return Some((
                        Err(axum::Error::new(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "stream stalled",
                        ))),
                        (stream, guard, true),
                    ));
                }
                let item = stream.next().await;
                if item.is_some() {
                    touch_stream(&progress_map, conn_id, stream_id, &last_touch);
                }
                item.map(|item| (item, (stream, guard, false)))
            }
        },
    );
    Response::from_parts(parts, Body::from_stream(stream))
}

/// Host/authority 归一（G-L9，纯函数）：小写、去尾点，
/// 只剥与当前 scheme 对应的默认端口（https 剥 :443、
/// http 剥 :80）——此前 80/443 同剥，http 下 example.com
/// 与 example.com:443 被误判同 host。
fn normalize_host_authority(v: &str, https: bool) -> String {
    let v = v.trim().to_ascii_lowercase();
    let default_port = if https { ":443" } else { ":80" };
    let v = v.strip_suffix(default_port).unwrap_or(&v);
    v.trim_end_matches('.').to_string()
}

/// healthz 预留子池资格（G-M3，纯函数）：loopback 直连
/// 且不是「经可信反代转发」的请求。同机反代部署下探针
/// 与反代同为 127.0.0.1 且都在可信名单时，靠转发头区分
/// ——反代转发来的外部请求带 X-Forwarded-* 走普通池，
/// 本机探针直连无转发头走预留池，预留不再失效。前提：
/// 反代按 README 示例写 X-Forwarded-For/Proto。
fn healthz_reserve_eligible(
    peer_loopback: bool,
    trust_xff: bool,
    peer_trusted: bool,
    has_forwarded_headers: bool,
) -> bool {
    peer_loopback && !(trust_xff && peer_trusted && has_forwarded_headers)
}

/// healthz 填充单飞守卫（G37-L3/G44-L1）：Drop 清位
/// + notify 等待者，RAII 防早退漏清。
struct FillingGuard {
    state: Arc<(std::sync::Mutex<bool>, tokio::sync::Notify)>,
}

impl Drop for FillingGuard {
    fn drop(&mut self) {
        *lock_recover(&self.state.0) = false;
        self.state.1.notify_waiters();
    }
}

async fn proxy(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    State(gate): State<Arc<Gate>>,
    req: Request,
) -> Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    // 先判定可信 proto（决定 Secure Cookie/HSTS/安全头），早期
    // 拒绝/重定向响应同样适用；入站 proto 只在对端可信时采信。
    let peer_trusted = peer_is_trusted(peer.ip(), &gate.trusted_proxies);
    // G-L2：proto 信任门与 XFF 一致——开关开且对端在白名单才
    // 采信（此前只看白名单，开关关时 proto 仍被信任）。
    let trust_forwarded = gate.trust_xff && peer_trusted;
    // 多个 XFP 头按序合并（G-L10：非 UTF-8 头使整组不可信，
    // 不再静默丢弃后用残余值判定）。
    let proto_values: Vec<Option<&str>> = req
        .headers()
        .get_all("x-forwarded-proto")
        .iter()
        .map(|v| v.to_str().ok())
        .collect();
    let incoming_proto = if proto_values.is_empty() || proto_values.iter().any(|v| v.is_none()) {
        None
    } else {
        Some(
            proto_values
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(", "),
        )
    };
    let proto = forwarded_proto(trust_forwarded, incoming_proto.as_deref());
    let https = proto == "https";
    // G-M2：入站带转发头但未被信任（多半是按 README 反代部署
    // 却没设 GATEWAY_TRUST_XFF/TRUSTED_PROXIES）时打一次
    // warning，Secure/HSTS/XFF 不生效的原因不再无声无息。
    if !trust_forwarded
        && (req.headers().contains_key("x-forwarded-for")
            || req.headers().contains_key("x-forwarded-proto"))
    {
        // 按对端限频（每小时每对端一条）：全局只打一次会被
        // 任意直连扫描器先消耗，真反代误配时不再提示。
        let should_warn = {
            let mut state = match gate.warned_peers.lock() {
                Ok(state) => state,
                Err(poisoned) => poisoned.into_inner(),
            };
            state.should_warn(aggregate_ip(peer.ip()), std::time::Instant::now())
        };
        if should_warn {
            tracing::warn!(
                "gateway: inbound X-Forwarded-* headers from {peer} are being ignored \
                 (GATEWAY_TRUST_XFF/TRUSTED_PROXIES not configured for this peer); \
                 Secure cookie/HSTS/client-IP will reflect the direct connection and \
                 per-IP limits apply to the direct peer. Behind a reverse proxy, set \
                 GATEWAY_TRUST_XFF=1 and GATEWAY_TRUSTED_PROXIES to the proxy IP/CIDR."
            );
        }
    }
    // G37-L9：可信对端未带 XFP 时 proto 静默 http（Secure/
    // HSTS 不下发）——限频警告，与「带头但不信任」对称。
    if trust_forwarded && incoming_proto.is_none() {
        let should_warn = {
            let mut state = lock_recover(&gate.warned_peers);
            state.should_warn(aggregate_ip(peer.ip()), std::time::Instant::now())
        };
        if should_warn {
            tracing::warn!(
                "gateway: trusted proxy {peer} sent no X-Forwarded-Proto; \
                 proto assumed http (Secure cookie/HSTS will not be issued). \
                 Configure the proxy to overwrite X-Forwarded-Proto."
            );
        }
    }
    // 客户端 IP 提前解析：早期返回（405/400/favicon/重定向）
    // 同样过请求池与 per-IP 计数，不再绕过限流口径。
    let incoming_xff = {
        let values: Vec<Option<&str>> = req
            .headers()
            .get_all("x-forwarded-for")
            .iter()
            .map(|v| v.to_str().ok())
            .collect();
        if values.is_empty() || values.iter().any(|v| v.is_none()) {
            None
        } else {
            Some(values.into_iter().flatten().collect::<Vec<_>>().join(", "))
        }
    };
    let client_ip = resolve_client_ip(
        peer.ip(),
        incoming_xff.as_deref(),
        gate.trust_xff,
        &gate.trusted_proxies,
    );
    // G45-L7：可信反代缺 XFF 时 client_ip=反代 IP
    // 全体共享 per-IP/速率——与缺 XFP 对称限频警告，
    // 不再无声无息。
    if trust_forwarded && incoming_xff.as_deref().is_none_or(|v| v.trim().is_empty()) {
        let should_warn = {
            let mut state = lock_recover(&gate.warned_peers);
            state.should_warn(aggregate_ip(peer.ip()), std::time::Instant::now())
        };
        if should_warn {
            tracing::warn!(
                "gateway: trusted proxy {peer} sent no X-Forwarded-For; \
                 client IP falls back to the proxy IP and all users share \
                 per-IP limits. Configure the proxy to overwrite \
                 X-Forwarded-For with the real client IP."
            );
        }
    }
    let normalized = req
        .extensions()
        .get::<NormalizedPath>()
        .map(|n| n.0.clone())
        .unwrap_or_else(|| normalize_path(uri.path()).map(|p| normalize_known_prefix(&p)));
    // 分池（G37-M1/L12，见 pool_kind_for）；per-IP 按池
    // 分别计数，互不抵消。
    let pool_kind = pool_kind_for(&method, normalized.as_deref());
    let has_forwarded_headers = req.headers().contains_key("x-forwarded-for")
        || req.headers().contains_key("x-forwarded-proto")
        || req.headers().contains_key("x-forwarded-host");
    // G42-L7：per-IP 速率令牌桶（并发上限之外再管
    // 请求速率，短连接洪泛不只靠连接/per-IP 并发兜底）。
    if !rate_allow(&gate, client_ip, pool_kind) {
        let mut out = gateway_response(
            StatusCode::TOO_MANY_REQUESTS,
            "gateway: rate limit exceeded",
            https,
        );
        out.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        return out;
    }
    // G42-L7：请求头数量上限（h2 无数量上限补位）。
    if req.headers().len() > 128 {
        return gateway_response(
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "gateway: too many headers",
            https,
        );
    }
    // G42-L5：absolute-form 校验——非 http scheme、
    // authority 内嵌 userinfo、无 Host 的 absolute-form
    //（HTTP/1.x）一律 400，不与 origin-form 口径分歧。
    if let Some(scheme) = uri.scheme_str() {
        if scheme != "http"
            || uri.authority().is_some_and(|a| a.as_str().contains('@'))
            || (req.version() != axum::http::Version::HTTP_2
                && !req.headers().contains_key(header::HOST))
        {
            return gateway_response(
                StatusCode::BAD_REQUEST,
                "gateway: invalid absolute-form request",
                https,
            );
        }
    } else if uri.authority().is_some_and(|a| a.as_str().contains('@')) {
        return gateway_response(StatusCode::BAD_REQUEST, "gateway: invalid authority", https);
    }
    let healthz_cacheable = normalized.as_deref() == Some("/healthz")
        && (method == Method::GET || method == Method::HEAD)
        && uri.query().is_none_or(|q| q.is_empty());
    // G42-L1：healthz 缓存命中在 per-IP 并发计数之前
    // 回放（豁免并发计数，速率由令牌桶管）；单飞等待
    // 先 enable notified 再查 filling 防漏唤醒；填充中
    // stale（≤10 秒）直接回放，无缓存等待放宽 10 秒。
    // G44-L1：单飞标记在缓存未命中判定处原子抢占
    // （取 per-IP/池许可之前），并发未命中不再全部
    // 穿透；抢不到等待/回放 stale，等待超时继续回放
    // stale 或重试抢占，不自行穿透。HEAD 不抢占
    // （不填缓存，此前置位却不填）。
    let mut _filling_guard: Option<FillingGuard> = None;
    if healthz_cacheable {
        let replay = |max_age: Duration| -> Option<Response> {
            let cached = lock_recover(&gate.healthz_cache)
                .clone()
                .filter(|(at, _, _, _)| at.elapsed() < max_age);
            cached.map(|(_, status, body, replay_headers)| {
                let body = if method == Method::HEAD {
                    Bytes::new()
                } else {
                    body
                };
                let mut out = Response::new(Body::from(body));
                *out.status_mut() = status;
                for (name, value) in replay_headers {
                    out.headers_mut().append(name, value);
                }
                out.headers_mut()
                    .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                add_security_headers(out.headers_mut(), https);
                out
            })
        };
        // G45-L2：等待者全局上限——等待不占 per-IP/池
        // 配额，超限直接回 stale/busy 不再挂等待循环。
        struct WaiterGuard(Arc<std::sync::atomic::AtomicUsize>);
        impl Drop for WaiterGuard {
            fn drop(&mut self) {
                self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let mut _waiter_guard: Option<WaiterGuard> = None;
        for _ in 0..3 {
            if let Some(out) = replay(Duration::from_secs(1)) {
                return out;
            }
            // G45-L2：HEAD 命中 stale（≤10 秒）直接回放
            // 不回源——HEAD 永不填缓存，旧实现每次穿透
            // 上游查 DB。
            if method == Method::HEAD {
                if let Some(out) = replay(Duration::from_secs(10)) {
                    return out;
                }
            }
            let notified = gate.healthz_filling.1.notified();
            tokio::pin!(notified);
            let _ = notified.as_mut().enable();
            // G45-L1：单次持锁内完成读-判-置原子抢占
            //（旧实现两次取锁，并发未命中可多路穿透，
            // 且 Drop 清位会误清另一填充者标记）。
            // HEAD 无 stale 时同样抢占单飞（不填缓存，
            // 但并发 HEAD 不一起穿透）。
            let claimed = {
                let mut filling = lock_recover(&gate.healthz_filling.0);
                if *filling {
                    false
                } else {
                    *filling = true;
                    true
                }
            };
            if claimed {
                _filling_guard = Some(FillingGuard {
                    state: gate.healthz_filling.clone(),
                });
                break;
            }
            if let Some(out) = replay(Duration::from_secs(10)) {
                return out;
            }
            if _waiter_guard.is_none() {
                if gate
                    .healthz_waiters
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                    >= 64
                {
                    gate.healthz_waiters
                        .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                    return gateway_busy(https);
                }
                _waiter_guard = Some(WaiterGuard(gate.healthz_waiters.clone()));
            }
            let _ = tokio::time::timeout(Duration::from_secs(10), notified).await;
            if let Some(out) = replay(Duration::from_secs(10)) {
                return out;
            }
        }
        if _filling_guard.is_none() {
            // 三轮仍有人填充且无 stale 可回放：回 busy
            // 让探针退避，不穿透打上游。
            if let Some(out) = replay(Duration::from_secs(10)) {
                return out;
            }
            return gateway_busy(https);
        }
    }
    let Some(ip_guard) = acquire_per_ip(&gate, client_ip, pool_kind) else {
        return gateway_busy(https);
    };
    // G45-M2：后台 server fn 先取预留、满了再取普通
    // serverfn 池；门户 fn 只取普通池（总量已切出
    // 预留 1/4），填满普通池饿不死后台。
    let admin_serverfn = pool_kind == PoolKind::ServerFn
        && normalized
            .as_deref()
            .is_some_and(|path| is_admin_serverfn(path, has_admin_cookie(req.headers())));
    let pool = match pool_kind {
        // G-M3：本机直连探针走预留子池（口径见
        // healthz_reserve_eligible；信任开关与名单三处
        // 统一为 trust_xff && peer_trusted）。
        PoolKind::Healthz
            if gate.pool_totals.healthz >= 2
                && healthz_reserve_eligible(
                    normalize_ip(peer.ip()).is_loopback(),
                    gate.trust_xff,
                    peer_trusted,
                    has_forwarded_headers,
                ) =>
        {
            &gate.healthz_reserve_permits
        }
        PoolKind::Healthz => &gate.healthz_permits,
        PoolKind::P => &gate.p_permits,
        PoolKind::Static => &gate.static_permits,
        PoolKind::Upload => &gate.upload_permits,
        PoolKind::Priority => &gate.priority_permits,
        PoolKind::Metrics
            if gate.pool_totals.metrics >= 2
                && healthz_reserve_eligible(
                    normalize_ip(peer.ip()).is_loopback(),
                    gate.trust_xff,
                    peer_trusted,
                    has_forwarded_headers,
                ) =>
        {
            &gate.metrics_reserve_permits
        }
        PoolKind::Metrics => &gate.metrics_permits,
        PoolKind::ServerFn => &gate.serverfn_permits,
        PoolKind::Auth => &gate.auth_permits,
        PoolKind::General => &gate.general_permits,
    };
    let mut permits: Vec<tokio::sync::OwnedSemaphorePermit> = Vec::new();
    if admin_serverfn {
        if let Ok(permit) = gate
            .serverfn_admin_reserve_permits
            .clone()
            .try_acquire_owned()
        {
            permits.push(permit);
        }
    }
    if permits.is_empty() {
        match pool.clone().try_acquire_owned() {
            Ok(permit) => permits.push(permit),
            Err(_) => return gateway_busy(https),
        }
    }
    // G45-M1：优先池未鉴权入口叠加子配额（至多池
    // 一半），trickle 填满子配额只拒同类入口，后台
    // UI/心跳仍有另一半池可用。
    if pool_kind == PoolKind::Priority
        && normalized.as_deref().is_some_and(priority_unauth_entrance)
    {
        match gate.priority_unauth_permits.clone().try_acquire_owned() {
            Ok(permit) => permits.push(permit),
            Err(_) => return gateway_busy(https),
        }
    }
    // G37-L8：OPTIONS * 是服务器级询问，网关直接回 Allow，
    // 不再归一为 /* 转发门户。
    if method == Method::OPTIONS && uri.path() == "*" {
        let mut out = gateway_response(StatusCode::OK, "", https);
        out.headers_mut().insert(
            header::ALLOW,
            HeaderValue::from_static("GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS"),
        );
        return out;
    }
    // G-L7：TRACE/CONNECT 不转发（TRACE 回显头、CONNECT 是
    // 隧道语义，网关都不是它们的代理）。
    if matches!(method, Method::TRACE | Method::CONNECT) {
        return gateway_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "gateway: method not allowed",
            https,
        );
    }
    // v0.1.17：双斜杠归一——`//` 开头的 protocol-relative 路径直接
    // 400，不转发；其余连续斜杠压成一个后再路由/归一/转发。
    let Some(normalized) = normalized else {
        return gateway_response(
            StatusCode::BAD_REQUEST,
            "gateway: invalid path rejected",
            https,
        );
    };
    // G45-L14：query 含 #/控制字符早拒——原样拼接后
    // reqwest 会把 # 后段当 fragment 截断，网关判定
    // 与上游实际收到 query 不一致。
    if uri
        .query()
        .is_some_and(|q| q.bytes().any(|b| b == b'#' || b < 0x20 || b == 0x7f))
    {
        return gateway_response(
            StatusCode::BAD_REQUEST,
            "gateway: invalid query rejected",
            https,
        );
    }
    let path = normalized.as_str();
    if path == "/favicon.ico" {
        if !matches!(method, Method::GET | Method::HEAD) {
            return gateway_response(
                StatusCode::METHOD_NOT_ALLOWED,
                "gateway: method not allowed",
                https,
            );
        }
        let mut out = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "image/svg+xml")
            .header(header::CACHE_CONTROL, "public, max-age=3600")
            .body(Body::from(FAVICON_SVG))
            .unwrap_or_else(|_| (StatusCode::OK, FAVICON_SVG).into_response());
        add_security_headers(out.headers_mut(), https);
        return out;
    }
    if let Some(location) = trailing_slash_redirect(&method, path, uri.query()) {
        let mut out = Response::builder()
            .status(StatusCode::PERMANENT_REDIRECT)
            .header(header::LOCATION, location)
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::empty())
            .unwrap_or_else(|_| StatusCode::PERMANENT_REDIRECT.into_response());
        add_security_headers(out.headers_mut(), https);
        return out;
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
    // G-L7：超时口径统一——全路径走无总超时客户端，
    // 响应头等待由 send 超时界定（/p 300 秒、其余 60
    // 秒、上传看门狗），body 由空闲超时 + 墙钟上限界定
    // （upstream_response）。此前普通路径 60 秒总超时含
    // body 读取，使 180 秒 body 空闲够不着，且裸 /sub
    // 与 /sub/ 口径不对称。
    let mut out = match reqwest::Method::from_bytes(method.as_str().as_bytes()) {
        Ok(m) => gate.p_client.request(m, &url),
        Err(_) => {
            return gateway_response(
                StatusCode::BAD_GATEWAY,
                "gateway: unsupported method",
                https,
            );
        }
    };

    // 透传请求头：去掉 Host（reqwest 按上游 URL 自己写）与逐跳头；
    // Content-Length 去掉，流式 body 由 reqwest 用 chunked 发送。
    // x-forwarded-for / x-forwarded-host / x-real-ip /
    // x-forwarded-proto 由网关覆盖写入（客户端自带的不可信，见下），
    // 这里先跳过。
    let host_header = parts
        .headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    // G-L3：h2 :authority / absolute-form authority 不再被
    // 忽略——Host 缺失时以 authority 写 X-Forwarded-Host；
    // 两者都在且不一致时拒绝（虚拟主机口径不分歧）。
    let authority_host = uri.authority().map(|a| match a.port_u16() {
        Some(port) => format!("{}:{port}", a.host()),
        None => a.host().to_string(),
    });
    if let (Some(h), Some(a)) = (&host_header, &authority_host) {
        if normalize_host_authority(h, https) != normalize_host_authority(a, https) {
            return gateway_response(
                StatusCode::BAD_REQUEST,
                "gateway: host/authority mismatch",
                https,
            );
        }
    }
    let incoming_host = host_header.or(authority_host);
    // G37-L9：写请求无 Host/authority（HTTP/1.0 裸请求）
    // 拒绝——XFH 无从写，上游 CSRF/Origin 回退内网地址
    // 判定必然分歧；读请求放行（不写 XFH）。
    if incoming_host.is_none()
        && matches!(
            method,
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        )
    {
        return gateway_response(StatusCode::BAD_REQUEST, "gateway: missing host", https);
    }
    let named = connection_named_headers(&parts.headers);
    for (name, value) in parts.headers.iter() {
        let n = name.as_str();
        if n == "host"
            || n == "content-length"
            // x-forwarded-* 全家族剥离（path/prefix/scheme/ssl
            // 等变体不透传，网关只写自己覆写的 for/host/proto）；
            // 真 IP 家族与原始 URL 家族同样不透传（纵深防御，
            // 上游将来读这些头也不会被客户端伪造）。
            || n.starts_with("x-forwarded-")
            || n == "x-real-ip"
            || n == "true-client-ip"
            || n == "cf-connecting-ip"
            // G37-L9：真 IP 家族全剥（上游当前不读，纵深防御）。
            || n == "x-client-ip"
            || n == "client-ip"
            || n == "fastly-client-ip"
            || n == "x-cluster-client-ip"
            || n == "cf-pseudo-ipv4"
            || n == "x-original-url"
            || n == "x-rewrite-url"
            // G42-L6：转发头纵深补全（上游将来读这些头
            // 也不会被客户端伪造）。
            || n == "x-forwarded"
            || n == "x-original-host"
            || n == "x-host"
            || n == "x-remote-ip"
            || n == "x-remote-addr"
            || n == "remote-addr"
            || n == "x-envoy-external-address"
            || n == "ali-cdn-real-ip"
            || n == "x-azure-clientip"
            || n == "x-original-forwarded-for"
            // G44-L6：真 IP/原始 host/proto 家族纵深补全。
            || n == "x-originating-ip"
            || n == "x-remote-host"
            || n == "x-remote-user"
            || n == "remote-user"
            || n == "x-scheme"
            || n == "x-proto"
            || n == "front-end-https"
            || n == "cf-visitor"
            || n == "x-proxyuser-ip"
            || n == "x-forwarded-ssl"
            || n == "x-url-scheme"
            // Expect 不转发：网关不向客户端回 100-continue，
            // 转发只会让 curl 等客户端每上传先等约 1 秒。
            || n == "expect"
            || is_hop_by_hop(n)
            || named.iter().any(|x| x == n)
        {
            continue;
        }
        // G37-L6：压缩响应 ETag 已弱化，浏览器回带 W/"..."
        // 做 If-None-Match 时剥弱前缀转发，上游精确比对
        // 也能命中 304（弱比较语义不变）。
        if n == "if-none-match" {
            if let Ok(text) = value.to_str() {
                let stripped = text
                    .split(',')
                    .map(|t| t.trim().strip_prefix("W/").unwrap_or(t.trim()))
                    .collect::<Vec<_>>()
                    .join(", ");
                out = out.header(name, stripped);
                continue;
            }
        }
        out = out.header(name, value);
    }
    // X-Forwarded-For / X-Real-IP：写网关解析出的单个真实客户端
    // IP（后端审计 9）：默认直连对端；信任模式按可信链从右取首个
    // 不可信跳，入站链逐项校验、非法项截断左侧，伪造条目不透传。
    if let Ok(v) = HeaderValue::from_str(&client_ip.to_string()) {
        out = out.header("x-forwarded-for", v.clone());
        out = out.header("x-real-ip", v);
    }
    // X-Forwarded-Host：直接写成入站 Host（浏览器看到的网关地址，如
    // 46.38.157.125:8081；与 XFF 同理，客户端自带的值不可信，覆盖写入）。
    // API 的 CSRF 中间件拿它与 Origin 比对：reqwest 已把 Host 写成上游
    // 内网地址，不写这个头，所有带会话 Cookie 的写请求都会 403（B6）。
    if let Some(host) = incoming_host {
        // G45-L14：Host 字符集校验——含空白/@/斜杠等
        // 非 host 字符不写 XFH（上游 CSRF/订阅 URL
        // 不被畸形 host 污染）。
        let host_ok = !host.is_empty()
            && host.len() <= 255
            && host.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']' | b'_')
            });
        if host_ok {
            if let Ok(v) = HeaderValue::from_str(&host) {
                out = out.header("x-forwarded-host", v);
            }
        }
    }
    // X-Forwarded-Proto：入口已判定（可信对端声明 https 才写 https，
    // 否则 http），无条件覆写客户端自带值。
    if let Ok(v) = HeaderValue::from_str(proto) {
        out = out.header("x-forwarded-proto", v);
    }

    // 流式转发 body（不缓冲；空 body 的 GET/HEAD 同样走这条路）。
    // G-L7：h2 用 DATA 帧承载 body、无 CL/TE 头是常态，
    // GET/HEAD/DELETE 带 body 不再静默丢弃，一律转发流。
    let has_body = !matches!(method, Method::GET | Method::HEAD | Method::DELETE)
        || parts.version == axum::http::Version::HTTP_2
        || parts.headers.contains_key(header::CONTENT_LENGTH)
        || parts.headers.contains_key(header::TRANSFER_ENCODING);
    // N2-G1/N3-G2：上传请求体包空闲超时（慢滴 60 秒无数据即断流）
    // 并打进展标记（最近 chunk + 是否发完），供 send 看门狗区分
    // 「body 未发完空闲」与「已发完等响应头」两种等待。
    // 后端审计 10：非上传请求体同样包 60 秒空闲超时，全路径有界。
    let upload_progress = Arc::new(std::sync::Mutex::new(UploadProgress {
        last_chunk: std::time::Instant::now(),
        completed_at: None,
        failed: false,
        started_at: std::time::Instant::now(),
        polling_since: None,
    }));
    if has_body {
        // G37-M2：全部带 body 请求打进展标记，send 看门狗
        // 据此区分上行中/等响应头（此前只有上传，普通慢
        // 上行被 send 总超时 60 秒误杀）。
        let stream = upload_progress_stream(body.into_data_stream(), upload_progress.clone());
        out = out.body(reqwest::Body::wrap_stream(idle_timeout_stream(
            stream,
            if normalized == "/healthz" || normalized == "/metrics" {
                Duration::from_secs(10)
            } else if is_upload {
                UPLOAD_IDLE_TIMEOUT
            } else {
                BODY_IDLE_TIMEOUT
            },
        )));
    } else {
        // 无 body：进展直接记完成，看门狗只等响应头。
        lock_recover(&upload_progress).completed_at = Some(std::time::Instant::now());
    }

    // G37-M2 send 看门狗（全路径）：reqwest send() 在响应头
    // 到达才 resolve、期间含请求体上传——旧实现非上传路径
    // 60 秒总超时包住整个 send，持续有进展但总时长 >60 秒
    // 的慢上行（粘贴大 M3U/批量导入/弱网表单）必 504。
    // 现统一看门狗形态：body 未发完只看上行空闲（60 秒无
    // 进展才断）；发完后等响应头单独计时（上传 600 秒、
    // /p 300 秒、其余 60 秒）；总时长宽松上限上传 6 小时、
    // 其余 1 小时（慢滴无限挂有界）。锁中毒走 lock_recover
    // （G37-L14：旧 unwrap_or_default 使看门狗永不超时）。
    // G42-L8：等响应头分级——API 写/server fn/后台
    // 慢操作（批量导入/同步/argon2）120 秒，其余 60。
    // G44-L2：healthz/metrics send 阶段收紧到秒级——
    // POST 慢上行 trickle 不再占池到通用 1 小时上限。
    let is_infra = normalized == "/healthz" || normalized == "/metrics";
    let head_timeout = if is_infra {
        Duration::from_secs(10)
    } else if is_upload {
        UPLOAD_RESPONSE_HEAD_TIMEOUT
    } else if is_p {
        Duration::from_secs(300)
    } else if normalized.starts_with("/api/a/")
        || normalized.starts_with("/api/p/")
        || normalized == "/admin"
        || normalized.starts_with("/admin/")
        // G45-L11：portal 登录/注册/改密等写表单并入
        // 120 秒档（argon2 排队期合法登录不先被网关
        // 504，与后台登录口径一致）。
        || matches!(normalized.as_str(), "/login" | "/register")
        || normalized.starts_with("/me/")
        || (normalized.starts_with("/api/v1/") && !matches!(method, Method::GET | Method::HEAD))
    {
        Duration::from_secs(120)
    } else {
        Duration::from_secs(60)
    };
    let send_total_cap = if is_infra {
        Duration::from_secs(30)
    } else if is_upload {
        Duration::from_secs(6 * 60 * 60)
    } else {
        Duration::from_secs(60 * 60)
    };
    let send_started = std::time::Instant::now();
    // G44-L8：send 阶段（等响应头/上游背压）查僵尸
    // abort 标记即时断，不靠连接宽限硬回收兜底。
    let send_abort = parts
        .extensions
        .get::<Arc<std::sync::atomic::AtomicBool>>()
        .cloned();
    let res = {
        let mut send_fut = Box::pin(out.send());
        loop {
            match tokio::time::timeout(Duration::from_secs(1), &mut send_fut).await {
                Ok(r) => break r,
                Err(_) => {
                    let (idle, completed_idle, failed, total, polling_idle) = {
                        let p = lock_recover(&upload_progress);
                        (
                            p.last_chunk.elapsed(),
                            p.completed_at.map(|t| t.elapsed()),
                            p.failed,
                            p.started_at.elapsed(),
                            p.polling_since.map(|t| t.elapsed()),
                        )
                    };
                    // G42-L8：上行 idle 只在正在 poll 等客户
                    // 端数据时按 60 秒断；reqwest 未 poll
                    //（上游背压/慢处理）放宽到 600 秒，
                    // 总上限仍兜底。
                    let timed_out = failed
                        || send_abort
                            .as_ref()
                            .is_some_and(|a| a.load(std::sync::atomic::Ordering::SeqCst))
                        || total > send_total_cap
                        || match completed_idle {
                            Some(done_idle) => done_idle > head_timeout,
                            None => match polling_idle {
                                Some(waiting) => {
                                    waiting
                                        > if is_infra {
                                            Duration::from_secs(10)
                                        } else {
                                            BODY_IDLE_TIMEOUT
                                        }
                                }
                                None => idle > Duration::from_secs(600),
                            },
                        };
                    if timed_out {
                        return gateway_response(
                            StatusCode::GATEWAY_TIMEOUT,
                            "gateway: upstream timed out",
                            https,
                        );
                    }
                }
            }
        }
    };
    match res {
        Ok(res) => {
            // G-L6/G37-L3：healthz 小响应限长读入 1 秒缓存
            // 后回放——只缓存成功状态（5xx 不缓存，恢复感知
            // 不延迟）；读取带 5 秒超时与 1MB 硬上限（CL 与
            // 实际 body 不符时不整包无界进内存）；回放头保留
            // Retry-After 等（Set-Cookie 不回放）。
            // G42-L1：chunked（无 CL）healthz 同样限长
            // 填充；超 8192 时已读部分与剩余流 chain
            // 回放，不再 502/不缓存。
            if healthz_cacheable
                && method == Method::GET
                && res.content_length().is_none_or(|len| len <= 8192)
            {
                let status = res.status();
                let replay_headers: Vec<(header::HeaderName, HeaderValue)> = res
                    .headers()
                    .iter()
                    .filter(|(name, _)| {
                        // G45-L3：CORS/Vary 头不进单条目
                        // 缓存回放（跨 Origin/Host 不串头）。
                        !is_hop_by_hop(name.as_str())
                            && *name != header::SET_COOKIE
                            && *name != header::CONTENT_LENGTH
                            && *name != header::CACHE_CONTROL
                            && *name != header::VARY
                            && !name.as_str().starts_with("access-control-")
                    })
                    .map(|(n, v)| (n.clone(), v.clone()))
                    .collect();
                let mut stream = res.bytes_stream();
                let mut buf = bytes::BytesMut::new();
                let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                let mut overflow = false;
                let mut overflow_chunk: Option<Bytes> = None;
                let mut failed = false;
                loop {
                    match tokio::time::timeout_at(deadline, stream.next()).await {
                        Ok(Some(Ok(chunk))) => {
                            if buf.len() + chunk.len() > 8192 {
                                // G44-L1：buf 只留 8192 字节，
                                // 超出部分单独 chain——单
                                // chunk 再大也不整块入 buf。
                                let keep = 8192 - buf.len();
                                buf.extend_from_slice(&chunk[..keep]);
                                overflow_chunk = Some(chunk.slice(keep..));
                                overflow = true;
                                break;
                            }
                            buf.extend_from_slice(&chunk);
                        }
                        Ok(Some(Err(_))) => {
                            failed = true;
                            break;
                        }
                        Ok(None) => break,
                        Err(_) => {
                            failed = true;
                            break;
                        }
                    }
                }
                if failed {
                    return gateway_response(
                        StatusCode::BAD_GATEWAY,
                        "gateway: upstream unreachable",
                        https,
                    );
                }
                let body = buf.freeze();
                if overflow {
                    let head = futures_util::stream::iter(
                        [Some(body), overflow_chunk]
                            .into_iter()
                            .flatten()
                            .map(Ok::<Bytes, std::io::Error>),
                    );
                    let rest = stream.map(|r| r.map_err(std::io::Error::other));
                    let chained = head.chain(rest);
                    let bounded = bounded_stream(
                        chained,
                        Duration::from_secs(10),
                        Some(Duration::from_secs(30)),
                    );
                    let held = hold_permits_stream(
                        bounded,
                        permits,
                        Some(ip_guard),
                        Duration::from_secs(30),
                        parts
                            .extensions
                            .get::<Arc<std::sync::atomic::AtomicBool>>()
                            .cloned(),
                        false,
                    );
                    let mut out = Response::new(Body::from_stream(held));
                    *out.status_mut() = status;
                    for (name, value) in replay_headers {
                        out.headers_mut().append(name, value);
                    }
                    out.headers_mut()
                        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                    add_security_headers(out.headers_mut(), https);
                    return out;
                }
                if status.is_success() {
                    let mut cache = lock_recover(&gate.healthz_cache);
                    *cache = Some((
                        std::time::Instant::now(),
                        status,
                        body.clone(),
                        replay_headers.clone(),
                    ));
                }
                let mut out = Response::new(Body::from(body));
                *out.status_mut() = status;
                for (name, value) in replay_headers {
                    out.headers_mut().append(name, value);
                }
                out.headers_mut()
                    .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                add_security_headers(out.headers_mut(), https);
                return out;
            }
            upstream_response(
                res,
                path,
                is_upload,
                target,
                https,
                parts.headers.contains_key(header::AUTHORIZATION),
                parts.headers.contains_key(header::COOKIE),
                permits,
                Some(ip_guard),
                gate.base(target),
                parts
                    .extensions
                    .get::<Arc<std::sync::atomic::AtomicBool>>()
                    .cloned(),
                send_started.elapsed(),
            )
        }
        Err(e) => {
            // G-M4/G-L8：日志路径脱敏、错误只记类别（reqwest
            // 错误串含完整 URL，订阅 Token/签名不进日志）；
            // 超时回 504 与不可达 502 分开。
            let kind = if e.is_timeout() {
                "timeout"
            } else if e.is_connect() {
                "connect"
            } else if e.is_request() {
                "request"
            } else {
                "other"
            };
            tracing::warn!(
                "gateway: upstream {target:?} {method} {} failed: {kind}",
                redact_path(path)
            );
            if e.is_timeout() {
                gateway_response(
                    StatusCode::GATEWAY_TIMEOUT,
                    "gateway: upstream timed out",
                    https,
                )
            } else {
                gateway_response(
                    StatusCode::BAD_GATEWAY,
                    "gateway: upstream unreachable",
                    https,
                )
            }
        }
    }
}

/// 解析正整数环境变量（非法/缺失回落默认并告警；G-L5：
/// 超上界钳制并告警，极端值不再让 Semaphore::new panic）。
fn parse_env_usize(var: &str, default: usize) -> usize {
    parse_env_usize_capped(var, default, 65_536)
}

fn parse_env_usize_capped(var: &str, default: usize, max: usize) -> usize {
    match std::env::var(var) {
        // G45-L6：空串/纯空白视为未设（compose 以
        // `${VAR:-}` 透传，未设变量不再各刷一条
        // invalid warn 淹没真误配）。
        Ok(v) if v.trim().is_empty() => default,
        Ok(v) => match v.trim().parse::<usize>() {
            Ok(n) if n > 0 && n <= max => n,
            Ok(n) if n > max => {
                tracing::warn!("gateway: {var}={n} exceeds max {max}, clamping");
                max
            }
            // G45-L6：0 不关池（明确语义，见文件头），
            // 与非法值同口径警告回落默认。
            _ => {
                tracing::warn!(
                    "gateway: ignoring invalid {var}={v:?} (0 does not disable the pool), using {default}"
                );
                default
            }
        },
        Err(_) => default,
    }
}

/// 解析 /proc/self/limits 的 soft nofile（纯函数，G37-M3）。
fn parse_nofile_soft(limits: &str) -> Option<u64> {
    for line in limits.lines() {
        if let Some(rest) = line.strip_prefix("Max open files") {
            let first = rest.split_whitespace().next()?;
            // G44-L3：unlimited 是充足而非未读到，不误报。
            if first.eq_ignore_ascii_case("unlimited") {
                return Some(u64::MAX);
            }
            return first.parse::<u64>().ok();
        }
    }
    None
}

#[tokio::main]
async fn main() {
    // 先读工作目录的 .env（不存在则忽略；已有环境变量优先，不会被覆盖）。
    // G-L11：打印实际加载路径，从错误目录启动不再静默读错配置。
    let dotenv_path = dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    match &dotenv_path {
        Some(path) => tracing::info!("gateway: loaded .env from {}", path.display()),
        None => tracing::info!("gateway: no .env file loaded (environment only)"),
    }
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
    // 池上限先解析（FD 预算钳制要用，G37-M3/G42-M3）。
    let mut pool_totals = PoolTotals {
        general: parse_env_usize_capped("GATEWAY_MAX_REQUESTS", 384, 8192),
        p: parse_env_usize_capped("GATEWAY_MAX_P_REQUESTS", 512, 8192),
        static_: parse_env_usize_capped("GATEWAY_MAX_STATIC_REQUESTS", 128, 8192),
        upload: parse_env_usize_capped("GATEWAY_MAX_UPLOAD_REQUESTS", 32, 8192),
        priority: parse_env_usize_capped("GATEWAY_MAX_PRIORITY_REQUESTS", 128, 8192),
        healthz: parse_env_usize_capped("GATEWAY_MAX_HEALTHZ_REQUESTS", 32, 8192),
        metrics: parse_env_usize_capped("GATEWAY_MAX_METRICS_REQUESTS", 16, 8192),
        serverfn: parse_env_usize_capped("GATEWAY_MAX_SERVERFN_REQUESTS", 128, 8192),
        auth: parse_env_usize_capped("GATEWAY_MAX_AUTH_REQUESTS", 64, 8192),
    };
    let mut max_connections = parse_env_usize("GATEWAY_MAX_CONNECTIONS", 1024);
    // G42-M3：soft nofile 不足时自动按比例钳制连接与
    // 各池并明示生效值（此前只警告，并发先撞 EMFILE）；
    // 读不到（非 Linux）明示未做比对，不再静默跳过。
    let soft_nofile = std::fs::read_to_string("/proc/self/limits")
        .ok()
        .and_then(|text| parse_nofile_soft(&text))
        // G44-L3：非 Linux 读不到时按保守默认 1024 钳制，
        // 不再只警告不钳制（EMFILE 形态保留）。
        // G45-L12：Linux /proc 不可读同样按保守值
        // 1024 钳制（旧实现只警告不钳制，/proc 受限
        // 容器先撞 EMFILE）。
        .or(Some(1024));
    match soft_nofile {
        Some(soft) => {
            let (conn, pools) = clamp_fd_budget(soft, max_connections, pool_totals);
            if conn != max_connections || pools.sum() != pool_totals.sum() {
                // G44-L3：极小 soft 钳完仍超预算时明示
                // 无法适配，不再称 clamping to fit。
                let fits = (conn + pools.sum()) as u64 + 192 <= soft;
                tracing::warn!(
                    "gateway: soft RLIMIT_NOFILE={soft} below concurrency FD budget; \
                     clamping max_connections {max_connections}->{conn} and request \
                     pools {}->{}{} (raise LimitNOFILE/ulimit to restore)",
                    pool_totals.sum(),
                    pools.sum(),
                    if fits {
                        " to fit"
                    } else {
                        "; still exceeds soft limit, cannot fit this concurrency"
                    }
                );
                max_connections = conn;
                pool_totals = pools;
            }
        }
        None => {
            tracing::warn!(
                "gateway: could not read soft RLIMIT_NOFILE (/proc/self/limits); \
                 FD budget check skipped, concurrency limits may exceed available FDs"
            );
        }
    }
    let per_ip_sub_caps = PerIpSubCaps {
        static_: parse_env_usize_capped("GATEWAY_MAX_PER_IP_STATIC", 32, 8192),
        upload: parse_env_usize_capped("GATEWAY_MAX_PER_IP_UPLOAD", 4, 8192),
        priority: parse_env_usize_capped("GATEWAY_MAX_PER_IP_PRIORITY", 32, 8192),
        p: parse_env_usize_capped("GATEWAY_MAX_PER_IP_P", 64, 8192),
        healthz: parse_env_usize_capped("GATEWAY_MAX_PER_IP_HEALTHZ", 4, 8192),
        metrics: parse_env_usize_capped("GATEWAY_MAX_PER_IP_METRICS", 4, 8192),
        serverfn: parse_env_usize_capped("GATEWAY_MAX_PER_IP_SERVERFN", 32, 8192),
        auth: parse_env_usize_capped("GATEWAY_MAX_PER_IP_AUTH", 16, 8192),
    };
    let gate = Arc::new(Gate {
        p_client: build_upstream_client(),
        api,
        portal,
        admin,
        trust_xff: match std::env::var("GATEWAY_TRUST_XFF") {
            // 开关值 trim 后再判（"1 " 带空格不再失效）。
            Ok(v) if v.trim() == "1" || v.trim().eq_ignore_ascii_case("true") => true,
            Ok(v)
                if v.trim() == "0"
                    || v.trim().eq_ignore_ascii_case("false")
                    || v.trim().is_empty() =>
            {
                false
            }
            Ok(v) => {
                // G-L5：开关非法值不再静默当关。
                tracing::warn!(
                    "gateway: ignoring invalid GATEWAY_TRUST_XFF={v:?} (expected 1/0), treating as off"
                );
                false
            }
            Err(_) => false,
        },
        trusted_proxies: parse_trusted_proxies(
            &std::env::var("GATEWAY_TRUSTED_PROXIES").unwrap_or_default(),
        ),
        general_permits: Arc::new(tokio::sync::Semaphore::new(pool_totals.general)),
        p_permits: Arc::new(tokio::sync::Semaphore::new(pool_totals.p)),
        static_permits: Arc::new(tokio::sync::Semaphore::new(pool_totals.static_)),
        upload_permits: Arc::new(tokio::sync::Semaphore::new(pool_totals.upload)),
        priority_permits: Arc::new(tokio::sync::Semaphore::new(pool_totals.priority)),
        // G45-M1：未鉴权入口子配额 = 优先池一半（池
        // 总量 1 时为 1，不比池本身更严）。
        priority_unauth_permits: Arc::new(tokio::sync::Semaphore::new(
            (pool_totals.priority / 2).max(1).min(pool_totals.priority),
        )),
        // G44-L2/L3：metrics/healthz 子池分配合计不超
        // 总量（总量 1 时预留 0、普通池 1；总量>=2 时
        // 预留至少 1）。
        metrics_permits: Arc::new(tokio::sync::Semaphore::new(
            pool_totals.metrics
                - (pool_totals.metrics / 4).min(pool_totals.metrics.saturating_sub(1)),
        )),
        metrics_reserve_permits: Arc::new(tokio::sync::Semaphore::new(
            (pool_totals.metrics / 4).min(pool_totals.metrics.saturating_sub(1)),
        )),
        // G45-M2：serverfn 总量切出 1/4 作后台预留
        //（总量 1 时预留 0、普通池 1；总量>=2 预留
        // 至少 1），普通+预留合计不超总量。
        serverfn_permits: Arc::new(tokio::sync::Semaphore::new(
            pool_totals.serverfn
                - (pool_totals.serverfn / 4)
                    .max(1)
                    .min(pool_totals.serverfn.saturating_sub(1)),
        )),
        serverfn_admin_reserve_permits: Arc::new(tokio::sync::Semaphore::new(
            (pool_totals.serverfn / 4)
                .max(1)
                .min(pool_totals.serverfn.saturating_sub(1)),
        )),
        auth_permits: Arc::new(tokio::sync::Semaphore::new(pool_totals.auth)),
        rate_limits: RateLimits {
            general: parse_env_usize_capped("GATEWAY_RATE_GENERAL_PER_SEC", 50, 100_000) as f64,
            p: parse_env_usize_capped("GATEWAY_RATE_P_PER_SEC", 100, 100_000) as f64,
            static_: parse_env_usize_capped("GATEWAY_RATE_STATIC_PER_SEC", 200, 100_000) as f64,
            upload: parse_env_usize_capped("GATEWAY_RATE_UPLOAD_PER_SEC", 10, 100_000) as f64,
            priority: parse_env_usize_capped("GATEWAY_RATE_PRIORITY_PER_SEC", 50, 100_000) as f64,
            auth: parse_env_usize_capped("GATEWAY_RATE_AUTH_PER_SEC", 50, 100_000) as f64,
            healthz: parse_env_usize_capped("GATEWAY_RATE_HEALTHZ_PER_SEC", 20, 100_000) as f64,
            metrics: parse_env_usize_capped("GATEWAY_RATE_METRICS_PER_SEC", 10, 100_000) as f64,
            serverfn: parse_env_usize_capped("GATEWAY_RATE_SERVERFN_PER_SEC", 50, 100_000) as f64,
        },
        healthz_permits: Arc::new(tokio::sync::Semaphore::new(
            pool_totals.healthz
                - (pool_totals.healthz / 4).min(pool_totals.healthz.saturating_sub(1)),
        )),
        healthz_reserve_permits: Arc::new(tokio::sync::Semaphore::new(
            (pool_totals.healthz / 4).min(pool_totals.healthz.saturating_sub(1)),
        )),
        healthz_cache: Arc::new(std::sync::Mutex::new(None)),
        healthz_filling: Arc::new((std::sync::Mutex::new(false), tokio::sync::Notify::new())),
        healthz_waiters: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        per_ip: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        // G37-L10：默认 64（general 池 384 的 1/6，少数源
        // 填不满）；共享出口部署可调高（启动警告明示）。
        max_per_ip: parse_env_usize_capped("GATEWAY_MAX_PER_IP", 64, 8192),
        per_ip_sub_caps,
        pool_totals,
        rate: Arc::new(std::sync::Mutex::new(RateTable::new())),
        conn_activity: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        warned_peers: Arc::new(std::sync::Mutex::new(WarnedPeers::new())),
    });
    // G37-L10：默认 128（总量 1024 的 1/8）。
    let max_conn_per_ip = parse_env_usize_capped("GATEWAY_MAX_CONN_PER_IP", 128, 65_536);
    // G37-L16：drain 上限启动期解析（非法值警告不拖到停机）。
    let drain_secs = parse_env_usize_capped("GATEWAY_DRAIN_SECS", 60, 3600) as u64;
    // G44-L12：drain 超过 systemd 默认 TimeoutStopSec
    // 90 秒时启动警告（systemd 会先 SIGKILL）。
    if drain_secs > 90 {
        tracing::warn!(
            "gateway: GATEWAY_DRAIN_SECS={drain_secs} exceeds systemd default \
             TimeoutStopSec=90; raise TimeoutStopSec in the unit or drain will be cut short"
        );
    }
    // G44-L9：启动期打印各池 per-IP 生效值，env 子上限
    // 被比例/max 钳制时 warn 明示（此前静默压回）。
    for (name, pool) in [
        ("general", PoolKind::General),
        ("p", PoolKind::P),
        ("static", PoolKind::Static),
        ("upload", PoolKind::Upload),
        ("priority", PoolKind::Priority),
        ("auth", PoolKind::Auth),
        ("healthz", PoolKind::Healthz),
        ("metrics", PoolKind::Metrics),
        ("serverfn", PoolKind::ServerFn),
    ] {
        let effective = per_ip_limit(&gate, pool);
        let sub_cap = gate.per_ip_sub_caps.for_pool(pool);
        tracing::info!(
            "gateway: pool {name} total={} per-ip effective={effective} rate={}/s",
            gate.pool_totals.for_pool(pool),
            rate_limit_for(pool, &gate.rate_limits)
        );
        if sub_cap != usize::MAX && sub_cap > effective {
            tracing::warn!(
                "gateway: pool {name} per-IP sub-cap {sub_cap} clamped to {effective} \
                 by pool-total proportion / GATEWAY_MAX_PER_IP"
            );
        }
    }
    if max_connections < 16 {
        // G37-L4：小配置连接预留与请求级预留口径脱节警告。
        tracing::warn!(
            "gateway: GATEWAY_MAX_CONNECTIONS={max_connections} is very small; \
             loopback reserve may be 0-3 while healthz request reserve is 8"
        );
    }
    if !gate.trust_xff {
        // 未信任反代时 per-IP 上限按直连对端计：反代/NAT/校园
        // 网出口下所有用户共用一个对端 IP，上限即近似全局
        // 上限——启动期强警告，部署方据此设信任或调高上限。
        // G-M5：连接上限口径一并明示（256 连接约 42 个并发
        // 浏览器用户，超限连接在 accept 处直接关闭无响应）。
        tracing::warn!(
            "gateway: GATEWAY_TRUST_XFF is off: per-IP request limit {} per pool and \
             per-IP connection limit {} (of {} total) apply to the direct peer IP; \
             behind a reverse proxy or shared NAT egress all users share one peer and \
             may hit them together (excess connections are closed at accept with no \
             HTTP response). Set GATEWAY_TRUST_XFF=1 + GATEWAY_TRUSTED_PROXIES \
             (IP or CIDR list), or raise GATEWAY_MAX_PER_IP / GATEWAY_MAX_CONN_PER_IP / \
             GATEWAY_MAX_CONNECTIONS.",
            gate.max_per_ip,
            max_conn_per_ip,
            max_connections
        );
    }
    // N17：trust 开关开了但白名单为空时，开关不起任何作用——明确告警，
    // 避免以为已信任反代而实际仍在覆盖 XFF。
    if gate.trust_xff && gate.trusted_proxies.is_empty() {
        tracing::warn!(
            "gateway: GATEWAY_TRUST_XFF=1 but GATEWAY_TRUSTED_PROXIES is empty: no inbound XFF is trusted"
        );
    }
    // 注意：`/{*rest}` 通配符不匹配裸根路径 `/`（axum 0.8 通配符要求
    // 至少一段），根路径必须单独注册，否则门户首页会落到 axum 的空 404。
    // G37-L13：conn_activity 在压缩层内侧——进展 touch 在
    // 上游 chunk 到达时记，不等 gzip 缓冲吐出（此前压缩
    // 缓冲期间进展对 stall 判定不可见，合法慢流被误回收）。
    let app = Router::new()
        .route("/", any(proxy))
        .route("/{*rest}", any(proxy))
        .layer(middleware::from_fn_with_state(
            gate.clone(),
            conn_activity_middleware,
        ))
        .layer(middleware::from_fn(compression_middleware))
        .with_state(gate.clone());
    let listener = match tokio::net::TcpListener::bind(&bind_addr).await {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!(
                "gateway: refusing to start: cannot bind GATEWAY_BIND_ADDR={bind_addr:?}: {e}"
            );
            std::process::exit(1);
        }
    };
    // 后端审计 10：自管 accept 循环——并发连接上限（超限直接关，
    // 慢速连接不无限堆积）+ HTTP/1 请求头读取超时（含 keep-alive
    // 空闲等待，慢滴请求头到时断开）+ HTTP/2 keepalive/并发流
    // 上限。axum::serve 不暴露这些参数，故用 hyper-util auto
    // builder 直连，ConnectInfo 注入与 axum::serve 完全一致。
    let header_timeout =
        Duration::from_secs(parse_env_usize_capped("GATEWAY_HEADER_TIMEOUT_SECS", 10, 300) as u64);
    tracing::info!(
        "gateway listening on {bind_addr} (api={} portal={} admin={} max_connections={max_connections} header_timeout={header_timeout:?})",
        gate.api,
        gate.portal,
        gate.admin
    );
    // 连接级上限：全局 max_connections 中预留一小部分给
    // loopback 对端（本机 healthz 探针），单 IP 连接数另设
    // 上限——单 IP 开满连接不再饿死 healthz/登录，新连接
    // 在 accept 处按 IP 先拒。可信反代对端豁免 per-IP 连接
    // 上限（其后是全部用户，accept 处看不到真实客户端 IP）。
    // G-L8：预留池与 reserve 严格一致，小配置不超发。
    // G37-L4：小配置 reserve 至少 1（max>=4 时），探针不
    // 因 reserve=0 被连接上限饿死。
    let reserve = if max_connections >= 4 {
        (max_connections / 4).clamp(1, 32)
    } else {
        0
    };
    // G44-L11：可信反代连接预留（总量 1/8，从 general
    // 划出）——混合部署下直连填满 general 时反代后
    // 用户仍有连接可用（此前只有 3/4 上限帽无预留）。
    let trusted_reserve = if max_connections >= 16 {
        (max_connections / 8).clamp(1, 128)
    } else {
        0
    };
    let semaphore = Arc::new(tokio::sync::Semaphore::new(
        max_connections
            .saturating_sub(reserve)
            .saturating_sub(trusted_reserve),
    ));
    let trusted_reserve_semaphore = Arc::new(tokio::sync::Semaphore::new(trusted_reserve));
    let reserve_semaphore = Arc::new(tokio::sync::Semaphore::new(reserve));
    // G-M3：可信 loopback（同机反代）最多吃预留的一半
    // （子配额），另一半留给非可信 loopback 探针（如
    // 127.0.0.2 直连，见 README/healthcheck 口径）。
    let trusted_reserve_cap = Arc::new(tokio::sync::Semaphore::new((reserve / 2).max(1)));
    // G42-L10：可信反代连接子配额（总量 3/4，混合部署
    // 给直连留 1/4）；非可信 loopback 总量封顶（单机
    // 进程占不满全部连接；同机反代走可信配额不走此帽）。
    let trusted_conn_cap = Arc::new(tokio::sync::Semaphore::new(
        (max_connections * 3 / 4).max(1),
    ));
    let loopback_conn_cap = Arc::new(tokio::sync::Semaphore::new((reserve + 64).clamp(1, 128)));
    let conn_per_ip: Arc<std::sync::Mutex<std::collections::HashMap<IpAddr, usize>>> =
        Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
    let make_service = app.into_make_service_with_connect_info::<SocketAddr>();
    let mut builder =
        hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
    builder
        .http1()
        .header_read_timeout(header_timeout)
        .max_headers(128)
        // G37-L11：h1 读缓冲上限与 h2 头列表 64KB 对齐
        // （默认约 418KB，1024 条慢滴大头部理论 400MB）。
        .max_buf_size(64 * 1024)
        .timer(hyper_util::rt::TokioTimer::new());
    builder
        .http2()
        .keep_alive_interval(Duration::from_secs(30))
        .keep_alive_timeout(Duration::from_secs(10))
        .max_concurrent_streams(32u32)
        // h2 头列表上限与 reset 流上限显式设值，不用默认
        // 无界/大值；无请求头的慢连接由连接活动回收兜底。
        .max_header_list_size(64 * 1024)
        .max_pending_accept_reset_streams(Some(16))
        .max_local_error_reset_streams(Some(16))
        .timer(hyper_util::rt::TokioTimer::new());
    let builder = Arc::new(builder);
    // 优雅停机：SIGINT/SIGTERM 后停 accept，并通知每条在飞
    // 连接 graceful shutdown（h1 关 keep-alive、h2 发
    // GOAWAY），等排空上限 GATEWAY_DRAIN_SECS（默认
    // 60 秒）再退出——systemd unit 的 TimeoutStopSec
    // 须大于排空上限（默认 90 秒满足默认排空），长流
    // 在排空期内自然结束、不被硬切。
    let mut connections = tokio::task::JoinSet::new();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let shutdown = async {
        let ctrl_c = tokio::signal::ctrl_c();
        #[cfg(unix)]
        {
            let mut term =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("install SIGTERM handler");
            tokio::select! {
                _ = ctrl_c => {}
                _ = term.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = ctrl_c.await;
        }
    };
    tokio::pin!(shutdown);
    let mut accept_errors = 0u32;
    // G37-L16：退避改 select 内 timer——退避期间停机信号
    // 立即处理，不再 sleep 在 select 外延迟至多 3.2 秒；
    // 定期回收已完成连接任务（无新连接时 JoinSet 不滞留）。
    let mut backoff_until: Option<tokio::time::Instant> = None;
    let mut reap_tick = tokio::time::interval(Duration::from_secs(30));
    loop {
        let (stream, peer) = tokio::select! {
            _ = &mut shutdown => {
                tracing::info!("gateway: shutdown signal received, draining connections");
                let _ = shutdown_tx.send(true);
                break;
            }
            _ = reap_tick.tick() => {
                while connections.try_join_next().is_some() {}
                continue;
            }
            _ = async {
                match backoff_until {
                    Some(t) => tokio::time::sleep_until(t).await,
                    None => std::future::pending::<()>().await,
                }
            }, if backoff_until.is_some() => {
                backoff_until = None;
                continue;
            }
            accepted = listener.accept(), if backoff_until.is_none() => match accepted {
                Ok(v) => {
                    accept_errors = 0;
                    v
                }
                Err(e) => {
                    // 旧 G9：accept 连续失败指数退避，不刷屏。
                    accept_errors += 1;
                    if accept_errors == 1 || accept_errors % 10 == 0 {
                        tracing::warn!("gateway: accept failed ({accept_errors} in a row): {e}");
                    }
                    let backoff = Duration::from_millis(100u64 << accept_errors.min(5));
                    backoff_until = Some(tokio::time::Instant::now() + backoff);
                    continue;
                }
            },
        };
        // per-IP 连接计数（可信反代豁免）。
        let peer_ip = normalize_ip(peer.ip());
        let trusted_peer = gate.trust_xff && peer_is_trusted(peer_ip, &gate.trusted_proxies);
        let conn_ip_guard = if trusted_peer {
            None
        } else {
            let mut map = match conn_per_ip.lock() {
                Ok(map) => map,
                Err(poisoned) => poisoned.into_inner(),
            };
            // G-M4/G42-L10：连接计数 IPv6 /64 聚合，
            // 回环 127/8 与 fe80::/10 各一份配额。
            let count = map.entry(aggregate_conn_ip(peer_ip)).or_insert(0);
            if *count >= max_conn_per_ip {
                tracing::debug!("gateway: per-IP connection limit reached, closing {peer}");
                drop(stream);
                continue;
            }
            *count += 1;
            Some(ConnIpGuard {
                map: conn_per_ip.clone(),
                ip: aggregate_conn_ip(peer_ip),
            })
        };
        // G42-L10：连接配额帽先行（可信反代 3/4、非可信
        // loopback 封顶），守卫随连接任务持有。
        let conn_cap_guard = if trusted_peer {
            match trusted_conn_cap.clone().try_acquire_owned() {
                Ok(g) => Some(g),
                Err(_) => {
                    tracing::debug!("gateway: trusted connection cap reached, closing {peer}");
                    drop(stream);
                    continue;
                }
            }
        } else if peer_ip.is_loopback() {
            match loopback_conn_cap.clone().try_acquire_owned() {
                Ok(g) => Some(g),
                Err(_) => {
                    tracing::debug!("gateway: loopback connection cap reached, closing {peer}");
                    drop(stream);
                    continue;
                }
            }
        } else {
            None
        };
        // G-M3：信任口径统一为 trust_xff && 名单（与 proto/
        // per-IP 豁免一致，此前预留只看名单不看开关）。
        // 非可信 loopback 用全部预留；可信 loopback（同机
        // 反代）先取子配额再取预留，最多吃一半。
        let permit = match semaphore.clone().try_acquire_owned() {
            Ok(permit) => (permit, None),
            Err(_) if peer_ip.is_loopback() && !trusted_peer => {
                match reserve_semaphore.clone().try_acquire_owned() {
                    Ok(permit) => (permit, None),
                    Err(_) => {
                        tracing::debug!("gateway: connection limit reached, closing {peer}");
                        drop(stream);
                        continue;
                    }
                }
            }
            Err(_) if trusted_peer && !peer_ip.is_loopback() => {
                match trusted_reserve_semaphore.clone().try_acquire_owned() {
                    Ok(permit) => (permit, None),
                    Err(_) => {
                        tracing::debug!("gateway: connection limit reached, closing {peer}");
                        drop(stream);
                        continue;
                    }
                }
            }
            Err(_) if peer_ip.is_loopback() && trusted_peer => {
                match trusted_reserve_cap.clone().try_acquire_owned() {
                    Ok(cap) => match reserve_semaphore.clone().try_acquire_owned() {
                        Ok(permit) => (permit, Some(cap)),
                        Err(_) => {
                            tracing::debug!("gateway: connection limit reached, closing {peer}");
                            drop(stream);
                            continue;
                        }
                    },
                    Err(_) => {
                        tracing::debug!("gateway: connection limit reached, closing {peer}");
                        drop(stream);
                        continue;
                    }
                }
            }
            Err(_) => {
                tracing::debug!("gateway: connection limit reached, closing {peer}");
                drop(stream);
                continue;
            }
        };
        let make_service = make_service.clone();
        let builder = builder.clone();
        let activity = gate.conn_activity.clone();
        // G37-L5：连接唯一 id 登记（键控活动表）。
        static CONN_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let conn_id = CONN_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        {
            let mut map = lock_recover(&activity);
            map.insert(
                conn_id,
                ConnActivity {
                    in_flight: 0,
                    last: std::time::Instant::now(),
                    streams: std::collections::HashMap::new(),
                    seen_request: false,
                },
            );
        }
        let mut conn_shutdown = shutdown_rx.clone();
        // 回收已结束的连接任务，JoinSet 不无界累积。
        while connections.try_join_next().is_some() {}
        connections.spawn(async move {
            let _permit = permit;
            let _conn_ip_guard = conn_ip_guard;
            let _conn_cap_guard = conn_cap_guard;
            // G37-L5：RAII 清理活动条目（panic 也执行）。
            let _activity_cleanup = ConnActivityCleanup {
                map: activity.clone(),
                conn_id,
            };
            let svc = match make_service.oneshot(peer).await {
                Ok(svc) => svc,
                Err(e) => match e {},
            };
            // G37-L5：连接 id 注入每请求 extensions。
            let svc = tower::ServiceBuilder::new()
                .layer(axum::Extension(conn_id))
                .service(svc);
            let io = hyper_util::rt::TokioIo::new(stream);
            let conn = builder
                .serve_connection(io, hyper_util::service::TowerToHyperService::new(svc))
                .into_owned();
            tokio::pin!(conn);
            let started = std::time::Instant::now();
            let mut tick = tokio::time::interval(Duration::from_secs(15));
            tick.tick().await;
            loop {
                tokio::select! {
                    result = &mut conn => {
                        if let Err(e) = result {
                            tracing::debug!("gateway: connection from {peer} ended: {e}");
                        }
                        break;
                    }
                    _ = conn_shutdown.changed() => {
                        if *conn_shutdown.borrow() {
                            conn.as_mut().graceful_shutdown();
                            // G44-L12：单连接排空超时（与总
                            // 排空上限同值），不只靠外层兜底。
                            let _ = tokio::time::timeout(
                                Duration::from_secs(drain_secs),
                                &mut conn,
                            )
                            .await;
                            break;
                        }
                    }
                    _ = tick.tick() => {
                        // h2 慢连接回收：从未发过请求且连接已
                        // 60 秒、或无在飞请求且 120 秒无活动，
                        // 判定空闲占位，graceful 关闭。h1 的
                        // header_read_timeout 更早生效，此处
                        // 主要覆盖 h2（无头读取超时）。
                        // G-M1：有在飞请求但响应长时间无进展
                        // （下游慢读占位，poll 驱动计时停摆）
                        // 硬回收连接，permit/per-IP/连接一并
                        // 释放；判定在锁内一次读完即复查
                        // （G-L9 竞态面收窄到锁内快照）。
                        enum Recycle {
                            None,
                            Graceful,
                            Hard,
                        }
                        let recycle = {
                            let mut map = lock_recover(&activity);
                            match map.get_mut(&conn_id) {
                                None => {
                                    if started.elapsed() > Duration::from_secs(60) {
                                        Recycle::Graceful
                                    } else {
                                        Recycle::None
                                    }
                                }
                                Some(a) if a.in_flight > 0 => {
                                    // G37-L1/G42-M1：僵尸流与健康
                                    // 兄弟流并存时只中止僵尸流
                                    // （置 abort 标记，hold_permits
                                    // 看门狗主动释放 permit，不连
                                    // 带 RST 健康流）；记录保留
                                    // 宽限 120 秒，仍未被 poll
                                    // 交付即硬回收整连接；全部流
                                    // 都僵尸立即硬回收兜底。
                                    let now = std::time::Instant::now();
                                    {
                                        // G44-L8：僵尸流记录在 abort
                                        // 时即移除并递减 in_flight
                                        // （ActivityGuard Drop 不重复
                                        // 递减），不再留 120 秒宽限
                                        // 后硬回收连带健康兄弟流。
                                        let stalled = stalled_stream_ids(&a.streams, now);
                                        let live = a
                                            .streams
                                            .values()
                                            .filter(|s| s.abort_since.is_none())
                                            .count();
                                        if stalled.is_empty() {
                                            Recycle::None
                                        } else if stalled.len() >= live {
                                            Recycle::Hard
                                        } else {
                                            for id in stalled {
                                                if let Some(s) = a.streams.remove(&id) {
                                                    s.abort.store(
                                                        true,
                                                        std::sync::atomic::Ordering::SeqCst,
                                                    );
                                                    a.in_flight =
                                                        a.in_flight.saturating_sub(1);
                                                }
                                            }
                                            Recycle::None
                                        }
                                    }
                                }
                                Some(a) => {
                                    let idle = if a.seen_request {
                                        a.last.elapsed() > Duration::from_secs(120)
                                    } else {
                                        started.elapsed() > Duration::from_secs(60)
                                    };
                                    if idle {
                                        Recycle::Graceful
                                    } else {
                                        Recycle::None
                                    }
                                }
                            }
                        };
                        match recycle {
                            Recycle::Graceful => {
                                tracing::debug!("gateway: closing idle connection from {peer}");
                                conn.as_mut().graceful_shutdown();
                                let _ = tokio::time::timeout(Duration::from_secs(5), &mut conn).await;
                                break;
                            }
                            Recycle::Hard => {
                                tracing::warn!(
                                    "gateway: closing stalled connection from {peer} (no response progress)"
                                );
                                break;
                            }
                            Recycle::None => {}
                        }
                    }
                }
            }
            // 活动条目由 _activity_cleanup RAII 移除。
        });
    }
    // 排空在飞连接（上限启动期已解析，见上）。
    // G44-L12：排空期第二次信号直接退出，运维可强制。
    let second_signal = async {
        let ctrl_c = tokio::signal::ctrl_c();
        #[cfg(unix)]
        {
            let mut term =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("install SIGTERM handler");
            tokio::select! {
                _ = ctrl_c => {}
                _ = term.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = ctrl_c.await;
        }
    };
    let drain = async { while connections.join_next().await.is_some() {} };
    tokio::select! {
        _ = second_signal => {
            tracing::warn!("gateway: second shutdown signal, exiting immediately");
        }
        result = tokio::time::timeout(Duration::from_secs(drain_secs), drain) => {
            if result.is_err() {
                tracing::warn!("gateway: drain timed out, exiting with connections still open");
            }
        }
    }
}

/// per-IP 连接计数守卫：Drop 时递减，归零移除条目。
struct ConnIpGuard {
    map: Arc<std::sync::Mutex<std::collections::HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl Drop for ConnIpGuard {
    fn drop(&mut self) {
        let mut map = lock_recover(&self.map);
        if let Some(n) = map.get_mut(&self.ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                map.remove(&self.ip);
            }
        }
    }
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
        assert_eq!(upstream_base_error("https://example.com:8443"), None);
        // G-L4：带路径/userinfo/query 的 base 拒绝。
        assert!(upstream_base_error("https://example.com:8443/api").is_some());
        assert!(upstream_base_error("http://user:pass@127.0.0.1:8080").is_some());
        assert!(upstream_base_error("http://127.0.0.1:8080/?x=1").is_some());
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
                TrustedProxy {
                    addr: "127.0.0.1".parse().unwrap(),
                    prefix_len: 32
                },
                TrustedProxy {
                    addr: "10.0.0.1".parse().unwrap(),
                    prefix_len: 32
                },
            ]
        );
        assert_eq!(
            parse_trusted_proxies("127.0.0.1, not-an-ip, ::1"),
            vec![
                TrustedProxy {
                    addr: "127.0.0.1".parse().unwrap(),
                    prefix_len: 32
                },
                TrustedProxy {
                    addr: "::1".parse().unwrap(),
                    prefix_len: 128
                },
            ]
        );
        // CIDR 条目（Docker 网桥形态）与非法前缀。
        let cidr = parse_trusted_proxies("172.16.0.0/12, 10.0.0.0/33, 2001:db8::/32");
        assert_eq!(cidr.len(), 2);
        assert!(peer_is_trusted("172.20.1.2".parse().unwrap(), &cidr));
        assert!(!peer_is_trusted("172.32.1.2".parse().unwrap(), &cidr));
        assert!(peer_is_trusted("2001:db8::5".parse().unwrap(), &cidr));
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
    fn redact_and_prefix_normalization() {
        // G-M4：凭据路径脱敏，普通路径原样。
        assert_eq!(redact_path("/sub/secret123.m3u"), "/sub/***");
        assert_eq!(redact_path("/p/signed/seg.ts"), "/p/***");
        assert_eq!(redact_path("/admin/users"), "/admin/users");
        // 旧 G6：已知前缀大小写归一，Token 段不动。
        assert_eq!(normalize_known_prefix("/Admin/users"), "/admin/users");
        assert_eq!(normalize_known_prefix("/API/V1/me"), "/api/v1/me");
        assert_eq!(normalize_known_prefix("/sub/AbC123.m3u"), "/sub/AbC123.m3u");
        assert_eq!(normalize_known_prefix("/channels"), "/channels");
        // 第二段与 pkg 产物名、上传路径大小写归一。
        assert_eq!(normalize_known_prefix("/api/P/fn1"), "/api/p/fn1");
        assert_eq!(normalize_known_prefix("/api/A/fn1"), "/api/a/fn1");
        assert_eq!(
            normalize_known_prefix("/pkg/iptv-ADMIN.js"),
            "/pkg/iptv-admin.js"
        );
        assert_eq!(
            normalize_known_prefix("/Admin/Sources/Upload"),
            "/admin/sources/upload"
        );
        assert_eq!(normalize_known_prefix("/api/SomeFn"), "/api/SomeFn");
        // 旧 G3：分号段拒绝。
        assert!(normalize_path("/admin/..;/users").is_none());
    }

    #[test]
    fn connection_named_and_cache_max_age() {
        let mut h = header::HeaderMap::new();
        h.insert(
            header::CONNECTION,
            header::HeaderValue::from_static("X-Foo, keep-alive"),
        );
        assert_eq!(connection_named_headers(&h), vec!["x-foo", "keep-alive"]);
        // G-L1：非 public 带 max-age 的私有响应降级 no-store。
        assert_eq!(
            response_cache_control(
                Upstream::Portal,
                StatusCode::OK,
                "/me",
                Some("private, max-age=600"),
                false,
                false,
                false
            ),
            Some("no-store".to_string())
        );
        assert_eq!(
            response_cache_control(
                Upstream::Api,
                StatusCode::OK,
                "/api/v1/me",
                None,
                false,
                false,
                false
            ),
            Some("no-store".to_string())
        );
        assert_eq!(
            response_cache_control(
                Upstream::Api,
                StatusCode::OK,
                "/p/seg.ts",
                None,
                false,
                false,
                false
            ),
            None
        );
        // 裸 /p、/sub 无 CC 补 no-store；白名单错误/206 补 no-store。
        assert_eq!(
            response_cache_control(
                Upstream::Api,
                StatusCode::OK,
                "/p",
                None,
                false,
                false,
                false
            ),
            Some("no-store".to_string())
        );
        assert_eq!(
            response_cache_control(
                Upstream::Api,
                StatusCode::OK,
                "/sub",
                None,
                false,
                false,
                false
            ),
            Some("no-store".to_string())
        );
        assert_eq!(
            response_cache_control(
                Upstream::Portal,
                StatusCode::NOT_FOUND,
                "/pkg/iptv-portal.js",
                None,
                false,
                false,
                false
            ),
            Some("no-store".to_string())
        );
        assert_eq!(
            response_cache_control(
                Upstream::Portal,
                StatusCode::PARTIAL_CONTENT,
                "/pkg/iptv-portal.js",
                None,
                false,
                false,
                false
            ),
            Some("no-store".to_string())
        );
    }

    #[test]
    fn admin_cookie_multi_header_and_quotes() {
        // h2 多 Cookie 头：第二个头里的管理员会话能被看见。
        let mut h = header::HeaderMap::new();
        h.append(
            header::COOKIE,
            header::HeaderValue::from_static("iptv_locale=en"),
        );
        h.append(
            header::COOKIE,
            header::HeaderValue::from_static("iptv_admin_sid=abc"),
        );
        assert!(has_admin_cookie(&h));
        // 引号空值与重复首空次实：首个同名生效，判无会话。
        assert!(!has_admin_cookie(&headers_with_cookie(
            "iptv_admin_sid=\"\""
        )));
        assert!(!has_admin_cookie(&headers_with_cookie(
            "iptv_admin_sid=; iptv_admin_sid=abc"
        )));
        assert!(has_admin_cookie(&headers_with_cookie(
            "iptv_admin_sid=\"abc\""
        )));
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
        // G-L2：多值取最后一项（最近可信反代声明），首项可伪造。
        assert_eq!(forwarded_proto(true, Some("https, http")), "http");
        assert_eq!(forwarded_proto(true, Some("http, https")), "https");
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

    #[test]
    fn xff_trusted_chain_resolution() {
        // 后端审计 9：默认/对端不可信忽略入站 XFF；信任模式从右
        // 跳过可信代理取首个不可信跳，伪造左侧条目不被采信。
        let trusted = parse_trusted_proxies("127.0.0.1, 10.0.0.1");
        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        // 未开信任：直连对端。
        assert_eq!(
            resolve_client_ip(peer, Some("1.2.3.4"), false, &trusted),
            peer
        );
        // 对端不在白名单：直连对端。
        assert_eq!(
            resolve_client_ip("8.8.8.8".parse().unwrap(), Some("1.2.3.4"), true, &trusted),
            "8.8.8.8".parse::<IpAddr>().unwrap()
        );
        // 正常链：客户端 + 可信代理，取客户端。
        assert_eq!(
            resolve_client_ip(peer, Some("1.2.3.4, 10.0.0.1"), true, &trusted),
            "1.2.3.4".parse::<IpAddr>().unwrap()
        );
        // 伪造首项 + 真实客户端 + 可信代理：从右取首个不可信
        // 是真实客户端，伪造项被跳过。
        assert_eq!(
            resolve_client_ip(peer, Some("6.6.6.6, 1.2.3.4, 10.0.0.1"), true, &trusted),
            "1.2.3.4".parse::<IpAddr>().unwrap()
        );
        // 非法项截断左侧：非法项右侧的可信代理成为最左已知跳，
        // 全链可信取它，左侧伪造不采信。
        assert_eq!(
            resolve_client_ip(peer, Some("6.6.6.6, not-an-ip, 10.0.0.1"), true, &trusted),
            "10.0.0.1".parse::<IpAddr>().unwrap()
        );
        // 全非法/空：回落对端。
        assert_eq!(
            resolve_client_ip(peer, Some("unknown"), true, &trusted),
            peer
        );
        assert_eq!(resolve_client_ip(peer, None, true, &trusted), peer);
        assert_eq!(resolve_client_ip(peer, Some(""), true, &trusted), peer);
        // 带端口形态与 IPv6。
        assert_eq!(
            resolve_client_ip(peer, Some("1.2.3.4:5678, 10.0.0.1"), true, &trusted),
            "1.2.3.4".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            resolve_client_ip(peer, Some("[2001:db8::5]:443, 10.0.0.1"), true, &trusted),
            "2001:db8::5".parse::<IpAddr>().unwrap()
        );
        // G-L10：全链可信取对端亲眼看到的上一跳，不取最左自报项。
        assert_eq!(
            resolve_client_ip(peer, Some("10.0.0.1, 127.0.0.1"), true, &trusted),
            "127.0.0.1".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn secure_cookie_appending() {
        // N3-G1：无 Secure 追加，已有（任意大小写）不重复。
        assert_eq!(
            secure_cookie_value("sid=abc; Path=/; HttpOnly; SameSite=Lax").as_deref(),
            Some("sid=abc; Path=/; HttpOnly; SameSite=Lax; Secure")
        );
        assert_eq!(secure_cookie_value("sid=abc; Path=/; Secure"), None);
        assert_eq!(secure_cookie_value("sid=abc; secure; Path=/"), None);
        // 值里含 secure 字样不误判为属性。
        assert!(secure_cookie_value("sid=secure123; Path=/").is_some());
    }

    #[test]
    fn response_cache_control_decisions() {
        // N3-G3：portal/admin 非白名单无 CC 补 no-store；上游
        // public 同样降级；上游 private/no-store 保留。
        assert_eq!(
            response_cache_control(
                Upstream::Portal,
                StatusCode::OK,
                "/me",
                None,
                false,
                false,
                false
            ),
            Some("no-store".to_string())
        );
        assert_eq!(
            response_cache_control(
                Upstream::Admin,
                StatusCode::OK,
                "/api/a/x",
                Some("public, max-age=60"),
                false,
                false,
                false
            ),
            Some("no-store".to_string())
        );
        // G44-L4：private 无 max-age 私有页降 no-store
        // （此前保留，启发式缓存可留存）。
        assert_eq!(
            response_cache_control(
                Upstream::Portal,
                StatusCode::OK,
                "/me",
                Some("private"),
                false,
                false,
                false
            ),
            Some("no-store".to_string())
        );
        // N3-G4：白名单静态 + Set-Cookie + 上游 public/immutable
        // 降级 no-store；无 Set-Cookie 时保留上游。
        assert_eq!(
            response_cache_control(
                Upstream::Portal,
                StatusCode::OK,
                "/vendor/hls.min.js",
                Some("public, max-age=31536000, immutable"),
                true,
                false,
                false
            ),
            Some("no-store".to_string())
        );
        assert_eq!(
            response_cache_control(
                Upstream::Portal,
                StatusCode::OK,
                "/vendor/hls.min.js",
                Some("public, max-age=31536000, immutable"),
                false,
                false,
                false
            ),
            None
        );
        // 白名单无 CC 无 Set-Cookie 补 public；API 无 CC 不干预。
        assert_eq!(
            response_cache_control(
                Upstream::Portal,
                StatusCode::OK,
                "/pkg/iptv-portal.js",
                None,
                false,
                false,
                false
            ),
            Some("public, max-age=3600, must-revalidate".to_string())
        );
        assert_eq!(
            response_cache_control(
                Upstream::Api,
                StatusCode::OK,
                "/p/seg.ts",
                None,
                false,
                false,
                false
            ),
            None
        );
        // API 带 Set-Cookie 无 CC 也补 no-store。
        assert_eq!(
            response_cache_control(
                Upstream::Api,
                StatusCode::OK,
                "/api/v1/me",
                None,
                true,
                false,
                false
            ),
            Some("no-store".to_string())
        );
    }

    #[tokio::test]
    async fn bounded_stream_total_cap() {
        // N3-G8：持续有数据但超过总时长上限也断流。
        let stream = futures_util::stream::unfold(0u32, |n| async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            Some((Ok::<Bytes, std::io::Error>(Bytes::from_static(b"x")), n + 1))
        });
        let items: Vec<_> = bounded_stream(
            stream,
            Duration::from_secs(5),
            Some(Duration::from_millis(100)),
        )
        .collect()
        .await;
        assert!(items.len() >= 2);
        let last = items.last().unwrap();
        assert_eq!(
            last.as_ref().unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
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

    #[test]
    fn aggregate_ip_v6_slash64() {
        // G-M4：同一 /64 聚合，不同 /64 分开，v4 精确。
        assert_eq!(
            aggregate_ip("2001:db8:1:2::1".parse().unwrap()),
            aggregate_ip("2001:db8:1:2:ffff::9".parse().unwrap())
        );
        assert_ne!(
            aggregate_ip("2001:db8:1:2::1".parse().unwrap()),
            aggregate_ip("2001:db8:1:3::1".parse().unwrap())
        );
        assert_eq!(
            aggregate_ip("192.0.2.1".parse().unwrap()),
            "192.0.2.1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            aggregate_ip("::ffff:192.0.2.1".parse().unwrap()),
            "192.0.2.1".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn healthz_per_ip_limit_small() {
        assert_eq!(per_ip_limit_value(128, 4, 32, PoolKind::Healthz), 4);
        assert_eq!(
            per_ip_limit_value(128, usize::MAX, 384, PoolKind::General),
            128
        );
        assert_eq!(per_ip_limit_value(2, 4, 32, PoolKind::Healthz), 2);
    }

    #[test]
    fn warned_peers_capped() {
        let mut state = WarnedPeers::new();
        let now = std::time::Instant::now();
        for i in 0..1024u32 {
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(i));
            assert!(state.should_warn(ip, now));
        }
        assert_eq!(state.map.len(), 1024);
        // 表满后新对端淘汰最旧入表，淘汰路径全局限频 10 秒一条。
        let extra: IpAddr = "203.0.113.1".parse().unwrap();
        assert!(state.should_warn(extra, now));
        assert_eq!(state.map.len(), 1024);
        let extra2: IpAddr = "203.0.113.2".parse().unwrap();
        assert!(!state.should_warn(extra2, now));
        // 已记录对端一小时内不重复。
        assert!(!state.should_warn(IpAddr::V4(std::net::Ipv4Addr::from(1u32)), now));
    }

    #[test]
    fn normalize_design_and_vendor_case() {
        assert_eq!(normalize_known_prefix("/DESIGN.CSS"), "/design.css");
        assert_eq!(
            normalize_known_prefix("/Vendor/HLS.min.js"),
            "/vendor/hls.min.js"
        );
        // G-L1：大写 /P、/SUB 归一后跳压缩。
        assert!(skip_compression(&normalize_known_prefix("/P/seg.ts")));
        assert!(skip_compression(&normalize_known_prefix("/SUB/token")));
    }

    #[test]
    fn trusted_proxies_mapped_cidr() {
        // G-L8：::ffff:172.16.0.0/120 换算 /24。
        let trusted = parse_trusted_proxies("::ffff:172.16.0.0/120");
        assert_eq!(trusted.len(), 1);
        assert!(peer_is_trusted("172.16.0.9".parse().unwrap(), &trusted));
        assert!(!peer_is_trusted("172.16.1.9".parse().unwrap(), &trusted));
        // 前缀 <96 无法换算，条目拒绝。
        assert!(parse_trusted_proxies("::ffff:172.16.0.0/64").is_empty());
    }

    #[test]
    fn cache_control_authorization_downgrade() {
        assert_eq!(
            response_cache_control(
                Upstream::Api,
                StatusCode::OK,
                "/api/v1/me",
                Some("public, max-age=60"),
                false,
                true,
                false
            ),
            Some("no-store".to_string())
        );
        assert_eq!(
            response_cache_control(
                Upstream::Portal,
                StatusCode::PARTIAL_CONTENT,
                "/pkg/iptv-portal_bg.wasm",
                Some("public, max-age=3600"),
                false,
                false,
                false
            ),
            Some("no-store".to_string())
        );
    }

    #[test]
    fn stream_stall_is_per_stream() {
        // G-M2：兄弟流有进展不掩盖僵尸流；上限按流记。
        let now = std::time::Instant::now();
        let mut streams = std::collections::HashMap::new();
        streams.insert(
            1,
            StreamProgress {
                last_progress: now - Duration::from_secs(300),
                max_stall: Duration::from_secs(240),
                abort: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                abort_since: None,
            },
        );
        streams.insert(
            2,
            StreamProgress {
                last_progress: now,
                max_stall: Duration::from_secs(720),
                abort: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                abort_since: None,
            },
        );
        // G37-L1：只报僵尸流 id，健康兄弟流不在列。
        assert_eq!(stalled_stream_ids(&streams, now), vec![1]);
        streams.remove(&1);
        assert!(stalled_stream_ids(&streams, now).is_empty());
    }

    #[test]
    fn healthz_reserve_eligibility() {
        // G-M3：同机反代转发（可信 + 转发头）走普通池；
        // 本机探针直连（无转发头）走预留池，哪怕同在
        // 可信名单；信任开关关时名单不影响资格。
        assert!(healthz_reserve_eligible(true, true, true, false));
        assert!(!healthz_reserve_eligible(true, true, true, true));
        assert!(healthz_reserve_eligible(true, false, true, true));
        assert!(healthz_reserve_eligible(true, true, false, true));
        assert!(!healthz_reserve_eligible(false, false, false, false));
    }

    #[test]
    fn aggregate_link_local_not_shared() {
        // G45-L10：fe80 请求侧与连接侧同口径按 /64
        // 聚合（同 /64 共享、异 /64 不共享）。
        let a: IpAddr = "fe80::1".parse().unwrap();
        let b: IpAddr = "fe80::2".parse().unwrap();
        assert_eq!(aggregate_ip(a), aggregate_ip(b));
        let e: IpAddr = "fe80:0:0:1::1".parse().unwrap();
        assert_ne!(aggregate_ip(a), aggregate_ip(e));
        let c: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let d: IpAddr = "2001:db8:1:2::99".parse().unwrap();
        assert_eq!(aggregate_ip(c), aggregate_ip(d));
    }

    #[test]
    fn normalize_known_routes_second_segment() {
        // G-L8：已知路由段归一，Token/server fn 名不动。
        assert_eq!(normalize_known_prefix("/ME/Devices"), "/me/devices");
        assert_eq!(
            normalize_known_prefix("/Admin/Users/3/DELETE"),
            "/admin/users/3/delete"
        );
        assert_eq!(
            normalize_known_prefix("/admin/EPG/Maps/5/Delete"),
            "/admin/epg/maps/5/delete"
        );
        assert_eq!(
            normalize_known_prefix("/WATCH/42/QUALITY"),
            "/watch/42/quality"
        );
        assert_eq!(
            normalize_known_prefix("/sub/AbC-Token_XyZ"),
            "/sub/AbC-Token_XyZ"
        );
        assert_eq!(normalize_known_prefix("/api/SomeFn"), "/api/SomeFn");
    }

    #[test]
    fn host_authority_default_port_by_scheme() {
        // G-L9：只剥 scheme 对应默认端口。
        assert_eq!(
            normalize_host_authority("Example.COM:80", false),
            "example.com"
        );
        assert_eq!(
            normalize_host_authority("example.com:443", false),
            "example.com:443"
        );
        assert_eq!(
            normalize_host_authority("example.com:443", true),
            "example.com"
        );
        assert_eq!(
            normalize_host_authority("example.com:80", true),
            "example.com:80"
        );
        assert_eq!(
            normalize_host_authority("example.com.", false),
            "example.com"
        );
    }

    #[test]
    fn cache_control_cookie_and_error_downgrade() {
        // G-L2：带 Cookie 静态白名单降 private；错误页
        // public 降 no-store；206 max-age 降 no-store。
        assert_eq!(
            response_cache_control(
                Upstream::Portal,
                StatusCode::OK,
                "/design.css",
                Some("public, max-age=3600"),
                false,
                false,
                true
            ),
            Some("private, max-age=3600, must-revalidate".to_string())
        );
        assert_eq!(
            response_cache_control(
                Upstream::Api,
                StatusCode::NOT_FOUND,
                "/api/v1/nope",
                Some("public, max-age=60"),
                false,
                false,
                false
            ),
            Some("no-store".to_string())
        );
        assert_eq!(
            response_cache_control(
                Upstream::Portal,
                StatusCode::PARTIAL_CONTENT,
                "/pkg/iptv-portal_bg.wasm",
                Some("max-age=3600"),
                false,
                false,
                false
            ),
            Some("no-store".to_string())
        );
    }

    #[test]
    fn pool_kind_classification() {
        // G37-M1/L12：静态/订阅、上传、优先（后台/登录）、
        // healthz、/p 各归子池，其余 general。
        assert_eq!(
            pool_kind_for(&Method::GET, Some("/healthz")),
            PoolKind::Healthz
        );
        assert_eq!(pool_kind_for(&Method::GET, Some("/p/seg.ts")), PoolKind::P);
        assert_eq!(
            pool_kind_for(&Method::POST, Some("/admin/sources/upload")),
            PoolKind::Upload
        );
        assert_eq!(
            pool_kind_for(&Method::GET, Some("/favicon.ico")),
            PoolKind::Static
        );
        assert_eq!(
            pool_kind_for(&Method::GET, Some("/pkg/iptv-portal.wasm")),
            PoolKind::Static
        );
        assert_eq!(
            pool_kind_for(&Method::GET, Some("/sub/abcdefgh.m3u")),
            PoolKind::Static
        );
        assert_eq!(
            pool_kind_for(&Method::GET, Some("/admin")),
            PoolKind::Priority
        );
        assert_eq!(pool_kind_for(&Method::POST, Some("/login")), PoolKind::Auth);
        assert_eq!(
            pool_kind_for(&Method::GET, Some("/channels")),
            PoolKind::General
        );
        assert_eq!(pool_kind_for(&Method::GET, None), PoolKind::General);
    }

    #[test]
    fn per_ip_subpool_limits() {
        // G37-M1：子池 per-IP 子上限不随 general 配置放大。
        assert_eq!(
            per_ip_limit_value(64, usize::MAX, 384, PoolKind::General),
            64
        );
        assert_eq!(per_ip_limit_value(64, 32, 128, PoolKind::Static), 32);
        assert_eq!(per_ip_limit_value(64, 4, 32, PoolKind::Upload), 4);
        assert_eq!(per_ip_limit_value(64, 32, 128, PoolKind::Priority), 32);
        assert_eq!(per_ip_limit_value(64, 64, 512, PoolKind::P), 64);
        assert_eq!(per_ip_limit_value(2, 32, 128, PoolKind::Static), 2);
    }

    #[test]
    fn cache_control_private_caps() {
        // G37-L7：/p、/sub 上游 public 长缓存强制降 private
        // 且 max-age 封顶 60；带 Cookie 静态取 min(上游,3600)。
        assert_eq!(
            response_cache_control(
                Upstream::Api,
                StatusCode::OK,
                "/p/seg.ts",
                Some("public, max-age=86400"),
                false,
                false,
                false
            ),
            Some("private, max-age=60, must-revalidate".to_string())
        );
        assert_eq!(
            response_cache_control(
                Upstream::Api,
                StatusCode::OK,
                "/sub/abcdefgh.m3u",
                Some("public, max-age=30"),
                false,
                false,
                false
            ),
            Some("private, max-age=30, must-revalidate".to_string())
        );
        assert_eq!(
            response_cache_control(
                Upstream::Portal,
                StatusCode::OK,
                "/design.css",
                Some("public, max-age=86400"),
                false,
                false,
                true
            ),
            Some("private, max-age=3600, must-revalidate".to_string())
        );
    }

    #[test]
    fn normalize_action_position_limits() {
        // G37-L8：组名 "Upload" 在 id 段不被改小写；新词表
        // registration/settings/upload-progress 归一。
        assert_eq!(
            normalize_known_prefix("/admin/groups/Upload/update"),
            "/admin/groups/Upload/update"
        );
        assert_eq!(
            normalize_known_prefix("/ADMIN/SETTINGS/REGISTRATION"),
            "/admin/settings/registration"
        );
        assert_eq!(
            normalize_known_prefix("/admin/UPLOAD-PROGRESS/abc123"),
            "/admin/upload-progress/abc123"
        );
        assert_eq!(normalize_known_prefix("/ME/SETTINGS"), "/me/settings");
        assert_eq!(
            normalize_known_prefix("/admin/sources/9/UPLOAD"),
            "/admin/sources/9/upload"
        );
    }

    #[test]
    fn parse_nofile_soft_line() {
        // G37-M3：/proc/self/limits 解析。
        let text = "Limit Soft Hard Units\nMax open files            1024                 1048576              files\n";
        assert_eq!(parse_nofile_soft(text), Some(1024));
        assert_eq!(parse_nofile_soft("Max processes  10 10"), None);
        // G44-L3：unlimited = 充足。
        assert_eq!(
            parse_nofile_soft("Max open files            unlimited            unlimited"),
            Some(u64::MAX)
        );
    }

    #[tokio::test]
    async fn bounded_stream_idle_absolute_deadline() {
        // G37-L2：poll 稀疏（下游慢读）不重置空闲期限——
        // 首 chunk 后等超过 idle 再 poll，应直接超时断流，
        // 而不是重新等满一个 idle 窗口。
        let stream = futures_util::stream::unfold(0u32, |n| async move {
            if n == 0 {
                Some((Ok::<Bytes, std::io::Error>(Bytes::from_static(b"x")), 1))
            } else {
                std::future::pending::<Option<(Result<Bytes, std::io::Error>, u32)>>().await
            }
        });
        let mut bounded = Box::pin(bounded_stream(stream, Duration::from_millis(80), None));
        assert!(bounded.next().await.unwrap().is_ok());
        tokio::time::sleep(Duration::from_millis(150)).await;
        let started = std::time::Instant::now();
        let item = bounded.next().await.unwrap();
        assert!(item.is_err());
        assert!(started.elapsed() < Duration::from_millis(60));
    }

    #[tokio::test]
    async fn hold_permits_watchdog_drops_inner_stream() {
        // G37-L2：墙钟到时看门狗主动 drop 内层上游流，
        // 即使下游从不再 poll。
        struct DropFlag(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = DropFlag(dropped.clone());
        let stream = futures_util::stream::unfold(flag, |flag| async move {
            let _keep = &flag;
            std::future::pending::<Option<(Result<Bytes, std::io::Error>, DropFlag)>>().await
        });
        let held = hold_permits_stream(
            stream,
            Vec::new(),
            None,
            Duration::from_millis(50),
            None,
            false,
        );
        // 不 poll held，只等看门狗。
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
        drop(held);
    }

    #[test]
    fn g42_pool_classification() {
        // G42-M2/L2：auth/server fn/metrics 新池、尾斜杠归一、
        // OPTIONS */TRACE 归静态小池。
        // G44-M3：auth 独立池、后台 server fn 移 serverfn。
        assert_eq!(
            pool_kind_for(&Method::POST, Some("/api/v1/auth/login")),
            PoolKind::Auth
        );
        assert_eq!(
            pool_kind_for(&Method::POST, Some("/api/v1/admin/auth/login")),
            PoolKind::Auth
        );
        assert_eq!(
            pool_kind_for(&Method::POST, Some("/api/a/admin_users1")),
            PoolKind::ServerFn
        );
        assert_eq!(
            pool_kind_for(&Method::POST, Some("/api/p/api_me1")),
            PoolKind::ServerFn
        );
        assert_eq!(
            pool_kind_for(&Method::GET, Some("/metrics")),
            PoolKind::Metrics
        );
        assert_eq!(
            pool_kind_for(&Method::GET, Some("/metrics/")),
            PoolKind::Metrics
        );
        assert_eq!(
            pool_kind_for(&Method::GET, Some("/healthz/")),
            PoolKind::Healthz
        );
        // G45-L13：GET 登录页走 general，仅 POST 入 Auth。
        assert_eq!(
            pool_kind_for(&Method::GET, Some("/login/")),
            PoolKind::General
        );
        assert_eq!(
            pool_kind_for(&Method::POST, Some("/login/")),
            PoolKind::Auth
        );
        assert_eq!(pool_kind_for(&Method::GET, Some("/sub")), PoolKind::Static);
        assert_eq!(
            pool_kind_for(&Method::OPTIONS, Some("/*")),
            PoolKind::Static
        );
        assert_eq!(pool_kind_for(&Method::TRACE, Some("/me")), PoolKind::Static);
        assert_eq!(
            pool_kind_for(&Method::GET, Some("/api/v1/channels")),
            PoolKind::General
        );
    }

    #[test]
    fn g42_per_ip_proportional_and_fd_clamp() {
        // G42-L2：调小池总量比例钳制；env 子上限可单独调高。
        assert_eq!(per_ip_limit_value(64, 32, 16, PoolKind::Static), 4);
        assert_eq!(per_ip_limit_value(256, 128, 512, PoolKind::Static), 128);
        assert_eq!(per_ip_limit_value(64, 4, 16, PoolKind::Metrics), 4);
        // G42-M3：soft=1024 时约缩到 35%，充足时不变。
        let pools = PoolTotals {
            general: 384,
            p: 512,
            static_: 128,
            upload: 32,
            priority: 128,
            healthz: 32,
            metrics: 16,
            serverfn: 128,
            auth: 64,
        };
        let (conn, clamped) = clamp_fd_budget(1024, 1024, pools);
        assert!(
            conn < 400 && clamped.sum() < 500,
            "{conn} {}",
            clamped.sum()
        );
        assert!(conn + clamped.sum() <= 1024);
        let (conn2, same) = clamp_fd_budget(65536, 1024, pools);
        assert_eq!(conn2, 1024);
        assert_eq!(same.sum(), pools.sum());
    }

    #[test]
    fn g42_location_and_vocab_and_conn_ip() {
        assert_eq!(
            sanitize_location("//evil.example/x?y=1").as_deref(),
            Some("/x?y=1")
        );
        assert_eq!(sanitize_location("//evil.example").as_deref(), Some("/"));
        assert_eq!(sanitize_location("/me"), None);
        assert_eq!(sanitize_location("https://example.com/x"), None);
        // G42-L9：末段组名不改小写，id 后动作仍归一。
        assert_eq!(
            normalize_known_prefix("/admin/groups/DELETE"),
            "/admin/groups/DELETE"
        );
        assert_eq!(
            normalize_known_prefix("/admin/users/3/DELETE"),
            "/admin/users/3/delete"
        );
        assert_eq!(
            normalize_known_prefix("/admin/epg/SOURCES"),
            "/admin/epg/sources"
        );
        assert_eq!(
            normalize_known_prefix("/admin/channels/BATCH-DELETE"),
            "/admin/channels/batch-delete"
        );
        assert_eq!(normalize_known_prefix("/me/SETTINGS"), "/me/settings");
        assert_eq!(normalize_known_prefix("/watch/DELETE"), "/watch/DELETE");
        // G42-L10：回环/fe80 连接聚合。
        assert_eq!(
            aggregate_conn_ip("127.0.0.2".parse().unwrap()),
            aggregate_conn_ip("127.5.0.9".parse().unwrap())
        );
        // G44-L11：fe80 连接聚合 /64，同 /64 同键、异 /64 异键。
        assert_eq!(
            aggregate_conn_ip("fe80::1".parse().unwrap()),
            aggregate_conn_ip("fe80::9".parse().unwrap())
        );
        assert_ne!(
            aggregate_conn_ip("fe80::1".parse().unwrap()),
            aggregate_conn_ip("fe80:0:0:1::1".parse().unwrap())
        );
        assert_ne!(
            aggregate_conn_ip("192.0.2.1".parse().unwrap()),
            aggregate_conn_ip("192.0.2.2".parse().unwrap())
        );
    }

    #[test]
    fn g42_rate_bucket_and_cache_order() {
        let now = std::time::Instant::now();
        let mut bucket = RateBucket {
            tokens: 2.0,
            last: now,
        };
        assert!(rate_bucket_allow(&mut bucket, 10.0, now));
        assert!(rate_bucket_allow(&mut bucket, 10.0, now));
        assert!(!rate_bucket_allow(&mut bucket, 10.0, now));
        assert!(rate_bucket_allow(
            &mut bucket,
            10.0,
            now + Duration::from_millis(200)
        ));
        // G42-L4：Set-Cookie 静态带 Cookie 不再 private 先行。
        assert_eq!(
            response_cache_control(
                Upstream::Portal,
                StatusCode::OK,
                "/pkg/iptv-portal.js",
                Some("public, max-age=3600"),
                true,
                false,
                true
            )
            .as_deref(),
            Some("no-store")
        );
        assert_eq!(
            response_cache_control(
                Upstream::Portal,
                StatusCode::OK,
                "/pkg/iptv-portal.js",
                Some("public, max-age=3600"),
                false,
                true,
                true
            )
            .as_deref(),
            Some("no-store")
        );
        // s-maxage/空格形态 cap。
        assert_eq!(
            cache_control_max_age("public, s-maxage=30, max-age = 3600"),
            Some(30)
        );
        assert_eq!(cache_control_max_age("max-age = 45"), Some(45));
    }

    #[test]
    fn g44_pool_isolation() {
        // G44-M3/M4：auth 独立、playback/改密优先、旧
        // server fn 入 serverfn、后台仍优先。
        for (path, want) in [
            ("/register", PoolKind::Auth),
            ("/api/v1/playback/start", PoolKind::Priority),
            ("/api/v1/playback/heartbeat", PoolKind::Priority),
            ("/api/v1/me/password", PoolKind::Priority),
            ("/api/v1/me/account/setup", PoolKind::Priority),
            ("/admin/users", PoolKind::Priority),
            ("/api/old_fn_hash", PoolKind::ServerFn),
            ("/api/v1/channels", PoolKind::General),
            // G45-M5：me 写方法入优先（本表全 POST）。
            ("/api/v1/me", PoolKind::Priority),
        ] {
            assert_eq!(pool_kind_for(&Method::POST, Some(path)), want, "{path}");
        }
    }

    #[test]
    fn g44_location_refresh_and_cache_private() {
        // G44-L5：反斜杠组合与 Refresh 消毒。
        assert_eq!(
            sanitize_location("\\\\evil.example/x").as_deref(),
            Some("/x")
        );
        assert_eq!(
            sanitize_location("\\/evil.example/x").as_deref(),
            Some("/x")
        );
        assert_eq!(
            sanitize_location("/\\evil.example/x").as_deref(),
            Some("/x")
        );
        assert_eq!(
            sanitize_location("\\evil.example").as_deref(),
            Some("/evil.example")
        );
        assert_eq!(
            sanitize_refresh("5; url=//evil.example/x").as_deref(),
            Some("5; url=/x")
        );
        assert_eq!(sanitize_refresh("5; url=/me"), None);
        // G44-L4：private 无 max-age 私有/错误/Set-Cookie 降级。
        assert_eq!(
            response_cache_control(
                Upstream::Portal,
                StatusCode::OK,
                "/me",
                Some("private"),
                false,
                false,
                true
            )
            .as_deref(),
            Some("no-store")
        );
        assert_eq!(
            response_cache_control(
                Upstream::Api,
                StatusCode::NOT_FOUND,
                "/api/v1/nope",
                Some("private"),
                false,
                false,
                false
            )
            .as_deref(),
            Some("no-store")
        );
    }

    #[test]
    fn g44_api_v1_case_normalization() {
        // G44-L13：第三段起词表归一，id 段不动。
        assert_eq!(
            normalize_known_prefix("/API/V1/AUTH/LOGIN"),
            "/api/v1/auth/login"
        );
        assert_eq!(
            normalize_known_prefix("/api/V1/Playback/Start"),
            "/api/v1/playback/start"
        );
        assert_eq!(
            normalize_known_prefix("/api/v1/admin/USERS/3/DELETE"),
            "/api/v1/admin/users/3/delete"
        );
        assert_eq!(
            normalize_known_prefix("/api/v1/channels/AbC"),
            "/api/v1/channels/AbC"
        );
    }

    #[test]
    fn g44_rate_table_cap_and_recent_rate() {
        // G45-M3：表满后新 IP 淘汰最旧条目入表（不再
        // 落共享溢出桶被抽干锁死），表长仍封顶。
        let now = std::time::Instant::now();
        let mut table = RateTable::new();
        for i in 0..16_384u32 {
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(i));
            assert!(table.allow(ip, PoolKind::General, 50.0, now));
        }
        assert_eq!(table.map.len(), 16_384);
        let extra: IpAddr = "203.0.113.9".parse().unwrap();
        assert!(table.allow(extra, PoolKind::General, 50.0, now));
        assert_eq!(table.map.len(), 16_384);
        assert!(table.map.contains_key(&(extra, PoolKind::General)));
        assert!(table.overflow.is_empty());
        // G44-M1：前载后停滞近期速率 0；稳定传输达标。
        let mut samples = std::collections::VecDeque::new();
        samples.push_back((now - Duration::from_secs(300), 0));
        samples.push_back((now - Duration::from_secs(290), 10_000_000));
        assert_eq!(recent_rate(&samples, now), 0.0);
        let mut steady = std::collections::VecDeque::new();
        steady.push_back((now - Duration::from_secs(60), 0));
        steady.push_back((now, 60 * 16_384));
        assert!(recent_rate(&steady, now) >= 8192.0);
    }

    #[tokio::test]
    async fn g44_chunked_extendable_not_cut_by_bounded_total() {
        // G44-M1/L14 组合回归：chunked 流 bounded 只留
        // idle、墙钟看门狗按近期速率延长——持续出流
        // 超过初始墙钟不被截断，流完正常结束。
        let stream = futures_util::stream::unfold(0u32, |n| async move {
            if n >= 25 {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            Some((
                Ok::<Bytes, std::io::Error>(Bytes::from(vec![b'x'; 4096])),
                n + 1,
            ))
        });
        let bounded = bounded_stream(stream, Duration::from_secs(5), None);
        let held = hold_permits_stream(
            bounded,
            Vec::new(),
            None,
            // G45-L5：绝对上限 1.5x 墙钟（600ms），流总长约 500ms。
            Duration::from_millis(400),
            None,
            true,
        );
        let items: Vec<_> = held.collect().await;
        assert_eq!(items.len(), 25);
        assert!(items.iter().all(|i| i.is_ok()));
    }

    #[test]
    fn g45_pool_and_subquota_classification() {
        // G45-M5：portal 表单/admin·me API 写入优先；
        // me GET 仍 general；admin auth 仍 Auth。
        for (method, path, want) in [
            (Method::POST, "/me/password", PoolKind::Priority),
            (Method::POST, "/me/account/setup", PoolKind::Priority),
            (Method::POST, "/me/subscription-token", PoolKind::Priority),
            (
                Method::POST,
                "/me/subscription-token/reset",
                PoolKind::Priority,
            ),
            (Method::POST, "/me/devices/42/kick", PoolKind::Priority),
            (Method::POST, "/api/v1/admin/users", PoolKind::Priority),
            (Method::GET, "/api/v1/admin/users", PoolKind::Priority),
            (Method::POST, "/api/v1/admin/auth/login", PoolKind::Auth),
            (
                Method::POST,
                "/api/v1/me/devices/42/kick",
                PoolKind::Priority,
            ),
            (Method::PUT, "/api/v1/me", PoolKind::Priority),
            (Method::GET, "/api/v1/me", PoolKind::General),
            (Method::GET, "/register", PoolKind::General),
            (Method::POST, "/register", PoolKind::Auth),
        ] {
            assert_eq!(pool_kind_for(&method, Some(path)), want, "{method} {path}");
        }
        // G45-M1：未鉴权入口子配额分类（心跳/后台 UI
        // 不在内）。
        for path in [
            "/admin/login",
            "/api/v1/playback/start",
            "/logout",
            "/me/password",
            "/api/v1/me/account/setup",
            "/me/devices/42/kick",
        ] {
            assert!(priority_unauth_entrance(path), "{path}");
        }
        for path in [
            "/admin/users",
            "/api/v1/playback/heartbeat",
            "/api/v1/playback/stop",
            "/api/v1/admin/users",
        ] {
            assert!(!priority_unauth_entrance(path), "{path}");
        }
        // G45-M2：后台 server fn 分类。
        assert!(is_admin_serverfn("/api/a/admin_users1", false));
        assert!(is_admin_serverfn("/api/old_fn_hash", true));
        assert!(!is_admin_serverfn("/api/old_fn_hash", false));
        assert!(!is_admin_serverfn("/api/p/api_me1", true));
        assert!(!is_admin_serverfn("/api/v1/me", true));
    }

    #[test]
    fn g45_rate_table_eviction_and_aggregate() {
        // G45-M3：小表满后新 IP 入表、被抽干的旧桶
        // 不锁死新 IP；连续新 IP 轮换不溢出。
        let now = std::time::Instant::now();
        let mut table = RateTable::with_cap(4);
        for i in 0..4u8 {
            let ip = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, i));
            assert!(table.allow(ip, PoolKind::Auth, 1.0, now));
        }
        // 抽干表内桶（突发 2 已用 1，再用 1 后拒绝）。
        let first = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 0));
        assert!(table.allow(first, PoolKind::Auth, 1.0, now));
        assert!(!table.allow(first, PoolKind::Auth, 1.0, now));
        let extra: IpAddr = "203.0.113.9".parse().unwrap();
        assert!(table.allow(extra, PoolKind::Auth, 1.0, now));
        assert!(table.map.contains_key(&(extra, PoolKind::Auth)));
        assert_eq!(table.map.len(), 4);
        assert!(table.overflow.is_empty());
        // G45-L10：回环 127/8 与 fe80 /64 聚合。
        assert_eq!(
            aggregate_ip("127.0.0.2".parse().unwrap()),
            aggregate_ip("127.0.0.1".parse().unwrap())
        );
        assert_eq!(
            aggregate_ip("fe80::1".parse().unwrap()),
            aggregate_ip("fe80::2".parse().unwrap())
        );
        // G45-L8：Refresh 空白/无 url= 与 scheme 白名单。
        assert_eq!(
            sanitize_refresh("0; url = //evil.example/x").as_deref(),
            Some("0; url=/x")
        );
        assert_eq!(
            sanitize_refresh("0; //evil.example/x").as_deref(),
            Some("0; url=/x")
        );
        assert_eq!(
            sanitize_location("javascript:alert(1)").as_deref(),
            Some("/")
        );
        assert_eq!(sanitize_location("https://example.com/x"), None);
        assert_eq!(sanitize_location("/me"), None);
        // G45-L9：带 Cookie 的 API public 降 private。
        assert_eq!(
            response_cache_control(
                Upstream::Api,
                StatusCode::OK,
                "/api/v1/me",
                Some("public, max-age=300"),
                false,
                false,
                true
            )
            .as_deref(),
            Some("private, max-age=300, must-revalidate")
        );
    }

    #[tokio::test]
    async fn g42_external_abort_releases_permit_without_poll() {
        // G42-M1：外部 abort 置位后看门狗主动释放 permit，
        // 不等下游 poll。
        let sem = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = sem.clone().try_acquire_owned().unwrap();
        let abort = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stream = futures_util::stream::pending::<Result<Bytes, std::io::Error>>();
        let held = hold_permits_stream(
            stream,
            vec![permit],
            None,
            Duration::from_secs(3600),
            Some(abort.clone()),
            false,
        );
        assert_eq!(sem.available_permits(), 0);
        abort.store(true, std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(2400)).await;
        assert_eq!(sem.available_permits(), 1);
        drop(held);
    }
}
