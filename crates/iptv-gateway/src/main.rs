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
//! - `GATEWAY_TRUST_XFF`（默认 `0`）：为 `1` 时信任入站 XFF 并追加对端 IP，
//!   但只在对端 IP 属于 `GATEWAY_TRUSTED_PROXIES` 白名单时才追加
//! - `GATEWAY_TRUSTED_PROXIES`（默认空）：逗号分隔的可信反代 IP 列表；
//!   空 = 不信任任何入站 XFF，即开关开启后仍只写网关自己看到的对端 IP；
//!   解析失败的条目忽略并记 warning
//! - `GATEWAY_MAX_CONNECTIONS`（默认 `1024`）：并发连接上限，超限
//!   新连接直接关闭（慢速连接不无限堆积）
//! - `GATEWAY_HEADER_TIMEOUT_SECS`（默认 `10`）：HTTP/1 请求头读取
//!   超时（秒），含 keep-alive 空闲等待；慢滴请求头到时断开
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
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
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

fn response_cache_control(
    target: Upstream,
    status: StatusCode,
    path: &str,
    upstream_cc: Option<&str>,
    has_set_cookie: bool,
) -> Option<&'static str> {
    // G-L1：不只降级 public——带 max-age 的私有响应（无
    // public 指令）此前原样保留，退出后后退仍能看到。
    let upstream_cacheable =
        upstream_cc.is_some_and(|cc| cache_control_is_public(cc) || cache_control_has_max_age(cc));
    if has_set_cookie && (upstream_cc.is_none() || upstream_cacheable) {
        return Some("no-store");
    }
    if matches!(target, Upstream::Portal | Upstream::Admin)
        && static_cache_control(path).is_none()
        && (upstream_cc.is_none() || upstream_cacheable)
    {
        return Some("no-store");
    }
    // G-L1：API 非播放/订阅路径无 CC 时补 no-store（JSON 私有
    // 数据不进缓存；/p 分片与 /sub 清单由 API 自己定缓存）。
    if target == Upstream::Api
        && upstream_cc.is_none()
        && !(path == "/p" || path.starts_with("/p/") || path == "/sub" || path.starts_with("/sub/"))
    {
        return Some("no-store");
    }
    if upstream_cc.is_none() {
        return cache_control_for(status, path, has_set_cookie);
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
async fn compression_middleware(req: Request, next: Next) -> Response {
    // 与 proxy 同一条归一路径判定；归一失败（400 拒绝类）不压缩。
    let skip = match normalize_path(req.uri().path()) {
        Some(normalized) => skip_compression(&normalized),
        None => true,
    };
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
    /// G-M3：请求级信号量分池——普通请求与 /p 长流分开，
    /// /p 慢连接占满不饿死登录/healthz；healthz 独立小池预留。
    general_permits: Arc<tokio::sync::Semaphore>,
    p_permits: Arc<tokio::sync::Semaphore>,
    healthz_permits: Arc<tokio::sync::Semaphore>,
    /// G-M3：per-IP 并发上限（按网关认定的客户端 IP 计数）。
    per_ip: Arc<std::sync::Mutex<std::collections::HashMap<IpAddr, usize>>>,
    max_per_ip: usize,
}

/// per-IP 并发计数守卫：Drop 时递减，归零移除条目。
struct PerIpGuard {
    map: Arc<std::sync::Mutex<std::collections::HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl Drop for PerIpGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.map.lock() {
            if let Some(n) = map.get_mut(&self.ip) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    map.remove(&self.ip);
                }
            }
        }
    }
}

/// 把 permit/守卫绑到 body 流上（G-M3）：响应体流完/断开才
/// 释放，长流期间一直占池，不只占到响应头。
fn hold_permits_stream<S>(
    stream: S,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ip_guard: Option<PerIpGuard>,
) -> impl Stream<Item = Result<Bytes, std::io::Error>>
where
    S: Stream<Item = Result<Bytes, std::io::Error>> + Send + 'static,
{
    use futures_util::stream::unfold;
    let stream = Box::pin(stream);
    unfold(
        (stream, permit, ip_guard),
        move |(mut s, permit, ip_guard)| async move {
            s.next().await.map(|item| (item, (s, permit, ip_guard)))
        },
    )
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
    trusted: &[IpAddr],
) -> IpAddr {
    let peer = normalize_ip(peer_ip);
    if !trust_xff || !peer_is_trusted(peer, trusted) {
        return peer;
    }
    let mut chain: Vec<IpAddr> = Vec::new();
    if let Some(xff) = incoming_xff {
        let entries: Vec<&str> = xff.split(',').collect();
        let start = entries.len().saturating_sub(32);
        for entry in entries[start..].iter().rev() {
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
/// `https`（客户端直连时自带的 proto 头一律不信任）。多跳时入站值
/// 形如 `https, http`，取首项（最外层客户端实际用的协议）。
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

/// 上游客户端（v0.1.17）：非 `/p/` 总超时 60 秒；`/p/` 不设总超时
///（300 秒包裹在 `proxy` 的 send 外层），只设连接超时 5 秒。
/// 两者都不跟随重定向：登录/票据兑换都是 302/303，网关必须把
/// 重定向原样交回浏览器，跟随了会把 303 吃成 200 登录页、
/// 还会丢掉 303 上的 Set-Cookie，会话永远建不起来。
fn build_upstream_client(total_timeout: Option<std::time::Duration>) -> reqwest::Client {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(5))
        // G-M3：上游连接池空闲上限，慢连接不无限堆积 socket。
        .pool_max_idle_per_host(32)
        .redirect(reqwest::redirect::Policy::none());
    if let Some(t) = total_timeout {
        builder = builder.timeout(t);
    }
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
        eprintln!(
            "gateway: refusing to start: invalid {var}={value:?}: {why}; \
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

/// 上传 body 已发完、等上游响应头的独立长上限（N3-G2）：admin
/// 转发 API 落盘建任务期间无上行进展，旧看门狗 60 秒误杀会回
/// 504 但任务可能已建，用户重试即重复导入；发完后给 600 秒。
const UPLOAD_RESPONSE_HEAD_TIMEOUT: Duration = Duration::from_secs(600);

/// 非 /p、非上传路径的请求/响应体空闲超时（后端审计 10）：全路径
/// 覆盖慢滴流，不再只有 /p 与上传有界（非 /p 另有客户端 60 秒
/// 总超时兜底，此处显式界定 body 段空闲）。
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
    unfold((stream, false), move |(mut s, done)| async move {
        if done {
            return None;
        }
        let mut wait = idle;
        if let Some(dl) = deadline {
            let remaining = dl.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Some((
                    Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "body total duration exceeded",
                    )),
                    (s, true),
                ));
            }
            wait = wait.min(remaining);
        }
        match tokio::time::timeout(wait, s.next()).await {
            Ok(Some(Ok(chunk))) => Some((Ok(chunk), (s, false))),
            Ok(Some(Err(e))) => Some((Err(std::io::Error::other(e)), (s, true))),
            Ok(None) => None,
            Err(_) => Some((
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "body idle/total timeout",
                )),
                (s, true),
            )),
        }
    })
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
            match s.next().await {
                Some(Ok(chunk)) => {
                    if let Ok(mut p) = progress.lock() {
                        p.last_chunk = std::time::Instant::now();
                    }
                    Some((Ok(chunk), (s, false)))
                }
                Some(Err(e)) => {
                    if let Ok(mut p) = progress.lock() {
                        p.failed = true;
                    }
                    Some((Err(e), (s, true)))
                }
                None => {
                    if let Ok(mut p) = progress.lock() {
                        p.completed_at = Some(std::time::Instant::now());
                    }
                    None
                }
            }
        }
    })
}

/// 把一个上游响应流回客户端：去逐跳头，https 时给 Set-Cookie
/// 追加 Secure（N3-G1），按 response_cache_control 补发/降级
/// Cache-Control（N3-G3/G4），补安全响应头（N3-G5）；body 全路径
/// 包空闲超时（后端审计 10），/p 另加总时长上限（N3-G8）。
fn upstream_response(
    res: reqwest::Response,
    path: &str,
    upload: bool,
    target: Upstream,
    https: bool,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ip_guard: Option<PerIpGuard>,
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
    let upstream_cc = headers
        .get(header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    if let Some(cc) = response_cache_control(
        target,
        status,
        path,
        upstream_cc.as_deref(),
        headers.contains_key(header::SET_COOKIE),
    ) {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cc));
    }
    add_security_headers(&mut headers, https);
    let is_p = path == "/p" || path.starts_with("/p/");
    // G-L8：非 /p 响应体空闲放宽到 180 秒，慢下行（大清单/
    // 弱网）不被 60 秒截断；请求体空闲仍 60 秒。
    let bounded = if is_p {
        bounded_stream(stream, UPSTREAM_BODY_IDLE_TIMEOUT, Some(P_TOTAL_TIMEOUT))
    } else if upload {
        bounded_stream(stream, UPLOAD_IDLE_TIMEOUT, None)
    } else {
        bounded_stream(stream, Duration::from_secs(180), None)
    };
    let body = Body::from_stream(hold_permits_stream(bounded, permit, ip_guard));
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
    let mut parts: Vec<&str> = path.split('/').collect();
    if parts.len() > 1 {
        let first = parts[1].to_ascii_lowercase();
        if matches!(
            first.as_str(),
            "admin" | "api" | "p" | "sub" | "healthz" | "metrics" | "pkg" | "favicon.ico"
        ) && first != parts[1]
        {
            // 用 owned 重组，避免借用问题。
            let mut owned: Vec<String> = parts.iter().map(|p| p.to_string()).collect();
            owned[1] = first;
            if owned.len() > 2 && owned[1] == "api" && owned[2].eq_ignore_ascii_case("v1") {
                owned[2] = "v1".to_string();
            }
            return owned.join("/");
        }
        if parts[1] == "api"
            && parts.len() > 2
            && parts[2].eq_ignore_ascii_case("v1")
            && parts[2] != "v1"
        {
            let mut owned: Vec<String> = parts.iter().map(|p| p.to_string()).collect();
            owned[2] = "v1".to_string();
            return owned.join("/");
        }
    }
    let _ = &mut parts;
    path.to_string()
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
        static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if !WARNED.swap(true, std::sync::atomic::Ordering::SeqCst) {
            tracing::warn!(
                "gateway: inbound X-Forwarded-* headers from {peer} are being ignored                  (GATEWAY_TRUST_XFF/TRUSTED_PROXIES not configured for this peer);                  Secure cookie/HSTS/client-IP will reflect the direct connection.                  Behind a reverse proxy, set GATEWAY_TRUST_XFF=1 and                  GATEWAY_TRUSTED_PROXIES to the proxy IP."
            );
        }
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
    let Some(normalized) = normalize_path(uri.path()).map(|p| normalize_known_prefix(&p)) else {
        return gateway_response(
            StatusCode::BAD_REQUEST,
            "gateway: invalid path rejected",
            https,
        );
    };
    let path = normalized.as_str();
    if path == "/favicon.ico" {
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
    let incoming_host = parts
        .headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    // XFF 可能拆在多个头里，按序合并再做可信链解析（只取首个头
    // 会漏掉后段真实跳数）。
    let incoming_xff = {
        // G-L10：任一 XFF 头非 UTF-8 则整组不可信（此前丢弃
        // 该头、用残余链判定，可被构造绕过）。
        let values: Vec<Option<&str>> = parts
            .headers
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
    let named = connection_named_headers(&parts.headers);
    for (name, value) in parts.headers.iter() {
        let n = name.as_str();
        if n == "host"
            || n == "content-length"
            || n == "x-forwarded-for"
            || n == "x-forwarded-host"
            || n == "x-real-ip"
            || n == "x-forwarded-proto"
            || is_hop_by_hop(n)
            || named.iter().any(|x| x == n)
        {
            continue;
        }
        out = out.header(name, value);
    }
    // X-Forwarded-For / X-Real-IP：写网关解析出的单个真实客户端
    // IP（后端审计 9）：默认直连对端；信任模式按可信链从右取首个
    // 不可信跳，入站链逐项校验、非法项截断左侧，伪造条目不透传。
    let client_ip = resolve_client_ip(
        peer.ip(),
        incoming_xff.as_deref(),
        gate.trust_xff,
        &gate.trusted_proxies,
    );
    if let Ok(v) = HeaderValue::from_str(&client_ip.to_string()) {
        out = out.header("x-forwarded-for", v.clone());
        out = out.header("x-real-ip", v);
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
    // X-Forwarded-Proto：入口已判定（可信对端声明 https 才写 https，
    // 否则 http），无条件覆写客户端自带值。
    if let Ok(v) = HeaderValue::from_str(proto) {
        out = out.header("x-forwarded-proto", v);
    }

    // G-M3：请求级限流分池。healthz 独立小池（/p 长流占满也
    // 不饿死健康检查）；/p 与普通请求分池；per-IP 上限防单
    // 客户端占满。超限回 503 + Retry-After。permit 随响应
    // body 流持有到流完（见 upstream_response）。
    let pool = if path == "/healthz" {
        &gate.healthz_permits
    } else if is_p {
        &gate.p_permits
    } else {
        &gate.general_permits
    };
    let permit = match pool.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => return gateway_busy(https),
    };
    let ip_guard = {
        let mut map = match gate.per_ip.lock() {
            Ok(map) => map,
            Err(poisoned) => poisoned.into_inner(),
        };
        let count = map.entry(client_ip).or_insert(0);
        if *count >= gate.max_per_ip {
            return gateway_busy(https);
        }
        *count += 1;
        PerIpGuard {
            map: gate.per_ip.clone(),
            ip: client_ip,
        }
    };

    // 流式转发 body（不缓冲；空 body 的 GET/HEAD 同样走这条路）。
    let has_body = !matches!(method, Method::GET | Method::HEAD | Method::DELETE)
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
    }));
    if has_body {
        if is_upload {
            let stream = upload_progress_stream(body.into_data_stream(), upload_progress.clone());
            out = out.body(reqwest::Body::wrap_stream(idle_timeout_stream(
                stream,
                UPLOAD_IDLE_TIMEOUT,
            )));
        } else {
            out = out.body(reqwest::Body::wrap_stream(idle_timeout_stream(
                body.into_data_stream(),
                BODY_IDLE_TIMEOUT,
            )));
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
                return gateway_response(
                    StatusCode::GATEWAY_TIMEOUT,
                    "gateway: upstream timed out",
                    https,
                );
            }
        }
    } else if is_upload {
        // N3-G2 send 看门狗：body 未发完时只看上行空闲（大文件慢
        // 上行有进展就不误杀，连续 60 秒无进展即 504）；body 已发
        // 完等响应头改用独立长上限 600 秒（admin 转发落盘建任务
        // 期间无上行进展，旧逻辑 60 秒误杀致重复导入）。
        let mut send_fut = Box::pin(out.send());
        loop {
            match tokio::time::timeout(Duration::from_secs(5), &mut send_fut).await {
                Ok(r) => break r,
                Err(_) => {
                    let (idle, completed_idle, failed, total) = upload_progress
                        .lock()
                        .map(|p| {
                            (
                                p.last_chunk.elapsed(),
                                p.completed_at.map(|t| t.elapsed()),
                                p.failed,
                                p.started_at.elapsed(),
                            )
                        })
                        .unwrap_or_default();
                    // G-L3：出错立即放弃（不再等 600 秒）；总时长
                    // 宽松上限 6 小时，慢滴无限挂有界。
                    let timed_out = failed
                        || total > Duration::from_secs(6 * 60 * 60)
                        || match completed_idle {
                            Some(done_idle) => done_idle > UPLOAD_RESPONSE_HEAD_TIMEOUT,
                            None => idle > UPLOAD_IDLE_TIMEOUT,
                        };
                    if timed_out {
                        return gateway_response(
                            StatusCode::GATEWAY_TIMEOUT,
                            "gateway: upload timed out",
                            https,
                        );
                    }
                }
            }
        }
    } else {
        out.send().await
    };
    match res {
        Ok(res) => upstream_response(
            res,
            path,
            is_upload,
            target,
            https,
            Some(permit),
            Some(ip_guard),
        ),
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
        Ok(v) => match v.trim().parse::<usize>() {
            Ok(n) if n > 0 && n <= max => n,
            Ok(n) if n > max => {
                tracing::warn!("gateway: {var}={n} exceeds max {max}, clamping");
                max
            }
            _ => {
                tracing::warn!("gateway: ignoring invalid {var}={v:?}, using {default}");
                default
            }
        },
        Err(_) => default,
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
        trust_xff: match std::env::var("GATEWAY_TRUST_XFF") {
            Ok(v) if v == "1" || v.eq_ignore_ascii_case("true") => true,
            Ok(v) if v == "0" || v.eq_ignore_ascii_case("false") || v.trim().is_empty() => false,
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
        general_permits: Arc::new(tokio::sync::Semaphore::new(parse_env_usize_capped(
            "GATEWAY_MAX_REQUESTS",
            384,
            8192,
        ))),
        p_permits: Arc::new(tokio::sync::Semaphore::new(parse_env_usize_capped(
            "GATEWAY_MAX_P_REQUESTS",
            512,
            8192,
        ))),
        healthz_permits: Arc::new(tokio::sync::Semaphore::new(32)),
        per_ip: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        max_per_ip: parse_env_usize_capped("GATEWAY_MAX_PER_IP", 128, 8192),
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
    // 后端审计 10：自管 accept 循环——并发连接上限（超限直接关，
    // 慢速连接不无限堆积）+ HTTP/1 请求头读取超时（含 keep-alive
    // 空闲等待，慢滴请求头到时断开）+ HTTP/2 keepalive/并发流
    // 上限。axum::serve 不暴露这些参数，故用 hyper-util auto
    // builder 直连，ConnectInfo 注入与 axum::serve 完全一致。
    let max_connections = parse_env_usize("GATEWAY_MAX_CONNECTIONS", 1024);
    let header_timeout =
        Duration::from_secs(parse_env_usize_capped("GATEWAY_HEADER_TIMEOUT_SECS", 10, 3600) as u64);
    tracing::info!(
        "gateway listening on {bind_addr} (api={} portal={} admin={} max_connections={max_connections} header_timeout={header_timeout:?})",
        gate.api,
        gate.portal,
        gate.admin
    );
    let semaphore = Arc::new(tokio::sync::Semaphore::new(max_connections));
    let make_service = app.into_make_service_with_connect_info::<SocketAddr>();
    let mut builder =
        hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
    builder
        .http1()
        .header_read_timeout(header_timeout)
        .timer(hyper_util::rt::TokioTimer::new());
    builder
        .http2()
        .keep_alive_interval(Duration::from_secs(30))
        .keep_alive_timeout(Duration::from_secs(10))
        .max_concurrent_streams(32u32)
        .timer(hyper_util::rt::TokioTimer::new());
    let builder = Arc::new(builder);
    // 旧 G9：优雅停机——SIGINT/SIGTERM 后停 accept、等在飞
    // 连接排空（上限 10 秒）再退出，systemd 重启不硬切长流。
    let mut connections = tokio::task::JoinSet::new();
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
    loop {
        let (stream, peer) = tokio::select! {
            _ = &mut shutdown => {
                tracing::info!("gateway: shutdown signal received, draining connections");
                break;
            }
            accepted = listener.accept() => match accepted {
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
                    tokio::time::sleep(backoff).await;
                    continue;
                }
            },
        };
        let Ok(permit) = semaphore.clone().try_acquire_owned() else {
            tracing::debug!("gateway: connection limit reached, closing {peer}");
            drop(stream);
            continue;
        };
        let make_service = make_service.clone();
        let builder = builder.clone();
        // 回收已结束的连接任务，JoinSet 不无界累积。
        while connections.try_join_next().is_some() {}
        connections.spawn(async move {
            let _permit = permit;
            let svc = match make_service.oneshot(peer).await {
                Ok(svc) => svc,
                Err(e) => match e {},
            };
            let io = hyper_util::rt::TokioIo::new(stream);
            let conn = builder
                .serve_connection(io, hyper_util::service::TowerToHyperService::new(svc))
                .into_owned();
            if let Err(e) = conn.await {
                tracing::debug!("gateway: connection from {peer} ended: {e}");
            }
        });
    }
    // 排空在飞连接（上限 10 秒，超时直接退出）。
    let drain = async { while connections.join_next().await.is_some() {} };
    if tokio::time::timeout(Duration::from_secs(10), drain)
        .await
        .is_err()
    {
        tracing::warn!("gateway: drain timed out, exiting with connections still open");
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
            ),
            Some("no-store")
        );
        assert_eq!(
            response_cache_control(Upstream::Api, StatusCode::OK, "/api/v1/me", None, false),
            Some("no-store")
        );
        assert_eq!(
            response_cache_control(Upstream::Api, StatusCode::OK, "/p/seg.ts", None, false),
            None
        );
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
            response_cache_control(Upstream::Portal, StatusCode::OK, "/me", None, false),
            Some("no-store")
        );
        assert_eq!(
            response_cache_control(
                Upstream::Admin,
                StatusCode::OK,
                "/api/a/x",
                Some("public, max-age=60"),
                false
            ),
            Some("no-store")
        );
        assert_eq!(
            response_cache_control(
                Upstream::Portal,
                StatusCode::OK,
                "/me",
                Some("private"),
                false
            ),
            None
        );
        // N3-G4：白名单静态 + Set-Cookie + 上游 public/immutable
        // 降级 no-store；无 Set-Cookie 时保留上游。
        assert_eq!(
            response_cache_control(
                Upstream::Portal,
                StatusCode::OK,
                "/vendor/hls.min.js",
                Some("public, max-age=31536000, immutable"),
                true
            ),
            Some("no-store")
        );
        assert_eq!(
            response_cache_control(
                Upstream::Portal,
                StatusCode::OK,
                "/vendor/hls.min.js",
                Some("public, max-age=31536000, immutable"),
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
                false
            ),
            Some("public, max-age=3600, must-revalidate")
        );
        assert_eq!(
            response_cache_control(Upstream::Api, StatusCode::OK, "/p/seg.ts", None, false),
            None
        );
        // API 带 Set-Cookie 无 CC 也补 no-store。
        assert_eq!(
            response_cache_control(Upstream::Api, StatusCode::OK, "/api/v1/me", None, true),
            Some("no-store")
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
}
