# Muse-IPTV — 全 Rust IPTV 播放平台（v0.1.47）

> 基础架构源自开发文档 v1.2（`~/workspace/user/files/IPTV____________Rust.md`）；
> v0.1.14 的账号、订阅 Token 与积分播放语义以本文件及 `docs/` 为准，
> 取代 v1.2 中旧 Token 登录、票据、并发与设备绑定机制。
> 作者：Passwd Word

后端 Axum + 前端 Leptos SSR + WASM hydration，共享同一套 DTO；
用户名/邮箱 + 密码账号、每用户一个仅用于获取 M3U 的订阅 Token、
按绑定用户积分扣费的播放、M3U/远程订阅源同步、XMLTV EPG、
后台 RBAC 与审计、五种语言 i18n、Apple HIG 级设计系统。
运行时不再使用 Redis。

## 一键安装

```sh
# Linux / macOS（自动识别架构，校验 SHA-256，装 systemd 服务）
curl -fsSL https://raw.githubusercontent.com/judy-gotv/Muse-IPTV/main/install.sh | sh
```

```powershell
# Windows（管理员 PowerShell）
irm https://raw.githubusercontent.com/judy-gotv/Muse-IPTV/main/install.ps1 | iex
```

安装脚本会打印**只显示一次**的管理员账号密码，请妥善保存。
或从 [Releases](https://github.com/judy-gotv/Muse-IPTV/releases) 下载对应架构包。

升级前脚本自动备份旧二进制/site/.env（Windows 还含计划任务定义）并做
DB 快照，健康检查失败自动回滚。备份与本体同盘（只保留最近 2 份真备份，
含明文密钥的 env.bak 与 DB 快照），盘坏/误删时与本体同失——重要数据请
另行异地备份（如定期把数据目录与 .env 拷到另一台机器）。
完整性默认靠同源 SHA256SUMS；装有已登录的 `gh` 时脚本还会做构建溯源
（attestation）校验，严格校验请先 `gh auth login` 再跑安装脚本，不要加
`--skip-attestation` / `-SkipAttestation`。健康检查默认等 120 秒（大库迁移需要
更久时设环境变量 `IPTV_INSTALL_HEALTH_SECS=<秒>` 再跑脚本）。
`--no-service` / `-NoService` 未做健康检查：不写版本号、不清理旧备份
与 DB 快照，手动启动验证通过后再自行删除。多个 `--prefix` 共用同一
份配置目录，不支持并行多装。已是最新版时脚本会抽查五二进制与
site/pkg 完整性，缺失会报错并提示 `--reinstall` / `-Reinstall` 修复。

## Docker 部署

镜像 `ghcr.io/judy-gotv/muse-iptv:latest`（amd64/arm64），一个容器跑全部五个服务，
对外只暴露**网关一个端口 :8081**：门户 `/`、后台 `/admin`、API `/api/*` 与 `/healthz`
全走它；API :8080 与门户/后台 :18081/:18082 只在容器内，宿主看不到。数据在 `/app/data`（默认 SQLite）。
分流细节：`/api/v1/*` 走 API；其余 `/api/*` 是 Leptos server function（`/api/<名><hash>`），带管理员 Cookie 去后台、否则去门户。

```sh
docker pull ghcr.io/judy-gotv/muse-iptv:latest

# 首次启动必须设 IPTV_ADMIN_PASSWORD，否则建不出管理员账号
docker run -d \
  --name muse-iptv \
  --restart unless-stopped \
  -p 8081:8081 \
  -v muse-iptv-data:/app/data \
  -e IPTV_ADMIN_USER=admin \
  -e IPTV_ADMIN_PASSWORD=改成你的密码 \
  ghcr.io/judy-gotv/muse-iptv:latest
```

- 门户：`http://服务器IP:8081`（用户名/邮箱 + 密码登录；后台开启
  `allow_public_registration` 时可自助注册，默认开启）
- 后台：`http://服务器IP:8081/admin`（管理员登录）
- 健康检查：`curl http://127.0.0.1:8081/healthz`
- OpenAPI：`http://服务器IP:8081/api/v1/openapi.json`；指标：`http://服务器IP:8081/metrics`
- 看日志：`docker logs -f muse-iptv`；停掉：`docker stop -t 75 muse-iptv`
  （网关排空默认 60 秒，Docker 默认 10 秒停机宽限会强杀在途请求；
  compose 已设 `stop_grace_period: 75s`，`docker run` 需自带
  `--stop-timeout 75` 或停机时 `-t 75`）
- 升级：`docker pull ghcr.io/judy-gotv/muse-iptv:latest` 后先
  `docker stop -t 75 muse-iptv`（等网关排空，不要 `docker rm -f` 强杀
  在途请求）再 `docker rm muse-iptv`，按上面命令重跑（数据在 volume
  里，不丢）。compose 升级同理用 `docker compose stop`（已设 75 秒
  宽限）后再 `up -d`。数据卷与宿主同盘，重要数据请另行异地备份。

### 域名反代（只指一个端口）

网关后面直接挂域名，nginx 与 Caddy 各一行配置：

```nginx
# nginx：域名反代到网关 :8081（/admin、/api、/p 全在同一个 server 里）
server {
    listen 443 ssl;
    server_name tv.example.com;
    # ssl_certificate / ssl_certificate_key ……
    location / {
        proxy_pass http://127.0.0.1:8081;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_buffering off;          # /p/* 视频分片边下边播，不等整包
        client_max_body_size 0;       # 后台 M3U 上传不限大小（0=不限制），与应用口径一致
    }
}
```

```caddy
# Caddy：同一件事一行就够
tv.example.com {
    reverse_proxy 127.0.0.1:8081
}
```

反代后把 `PORTAL_BASE_URL` 改成域名（`https://tv.example.com`），无可用
Host 头时生成的订阅地址才会回退到该域名；改完重启容器生效。

**反代部署必须同时设置信任变量**，否则网关不采信入站
`X-Forwarded-For` / `X-Forwarded-Proto`（日志会打一条 warning）：
真实客户端 IP 会被记成反代 IP（全站共用一个限流 IP），且 https
下不追加 Cookie `Secure`、不下发 HSTS。在 `.env`（或容器环境变量）里加：

```sh
GATEWAY_TRUST_XFF=1
GATEWAY_TRUSTED_PROXIES=127.0.0.1
```

`GATEWAY_TRUSTED_PROXIES` 写反代连到网关时用的源 IP（同机 nginx/Caddy
通常是 `127.0.0.1`；反代在另一容器/主机时写它的实际源 IP，多个逗号分隔）。
前提是反代会覆写/追加真实客户端 IP（如上例 `proxy_set_header
X-Forwarded-For $proxy_add_x_forwarded_for` + `X-Forwarded-Proto $scheme`，
Caddy `reverse_proxy` 默认即如此）；没有这层可信反代时不要开此开关，
开等于放弃按 IP 限流。设置后 API 的限流与播放 IP 统计看到的是真实客户端 IP。

同机反代时 healthz 探针口径：探针与反代同为 `127.0.0.1` 时，网关按
转发头区分——反代转发来的请求带 `X-Forwarded-For`/`X-Forwarded-Proto`
走普通 healthz 池，本机探针直连网关 loopback 且**不带转发头**走预留
子池，不会被外部流量占满。连接级预留同理：可信 loopback（反代）最多
吃预留一半，探针改用 `127.0.0.2` 直连（Linux 回环段，网关绑
`0.0.0.0` 时可达；可信名单写 `127.0.0.1` 精确 IP、不要写
`127.0.0.0/8`）可独占另一半。替代口径：直接探 API 本机端口
`http://127.0.0.1:8080/healthz`（绕过网关，只验 API 本身）。

### Docker Compose

```sh
cp .env.example deploy/.env   # 取消注释 IPTV_ADMIN_USER/PASSWORD 并设强密码（示例无生效默认口令；注意 Compose 读 deploy/.env，仓库根 .env 不会被读取）
docker compose -f deploy/docker-compose.yml up -d
```

compose 专属变量写在 `deploy/.env`：`IPTV_PORT`（宿主端口，默认
8081）、`IPTV_BIND`（宿主绑定地址，默认 `0.0.0.0`，反代时设
`127.0.0.1`）、`IPTV_IMAGE_TAG`（镜像标签，默认 `latest`，生产
建议钉发版号）。

### 环境变量

| 变量 | 默认 | 说明 |
|---|---|---|
| `IPTV_ADMIN_USER` / `IPTV_ADMIN_PASSWORD` | admin / 空 | 首次启动建超管；密码为空建不出账号 |
| `DATABASE_URL` | `sqlite:///app/data/iptv.db` | 改 PostgreSQL/MySQL 见 `.env.example` |
| `PLAY_SECRET` / `ADMIN_SECRET` | 空（Docker 入口自动生成并持久化） | Docker 入口在 `/app/data/.secrets` 生成一次持久化（chmod 600），显式环境变量优先；删文件 + 重启即轮换，全体会话失效；未设且无入口生成时 API 拒绝启动，不再静默随机生成 |
| `PORTAL_BASE_URL` | `http://127.0.0.1:8081` | 无可用 Host 头时生成订阅地址的回退 origin；远程访问改成服务器 IP/域名 |
| `IPTV_PORT` | 8081 | compose 映射到宿主的端口（只映射网关一个） |
| `GATEWAY_BIND_ADDR` | `0.0.0.0:8081` | 网关监听地址 |
| `GATEWAY_TRUST_XFF` / `GATEWAY_TRUSTED_PROXIES` | `0` / 空 | 信任入站 XFF 的开关 + 可信反代白名单（逗号分隔 IP 或 CIDR，如 `127.0.0.1`、`172.16.0.0/12`；空 = 不信任任何入站 XFF）。**无剥离反代时开此开关等于放弃按 IP 限流**：只有前置反代会剥离客户端伪造的 XFF 并写入真实 IP 时才能开 |
| `GATEWAY_MAX_REQUESTS` / `GATEWAY_MAX_P_REQUESTS` / `GATEWAY_MAX_STATIC_REQUESTS` / `GATEWAY_MAX_UPLOAD_REQUESTS` / `GATEWAY_MAX_PRIORITY_REQUESTS` / `GATEWAY_MAX_PER_IP` | 384 / 512 / 128 / 32 / 128 / 64 | 网关请求级并发上限：普通 / 播放 `/p/` / 静态+订阅 / 上传 / 优先（后台+登录）子池 / 单 IP（每池分别计，子池另有 per-IP 子上限）。未设可信反代时全站共用反代 IP，单 IP 上限即全站上限，须先设上面两个信任变量或调高此值 |
| `GATEWAY_MAX_CONN_PER_IP` / `GATEWAY_MAX_CONNECTIONS` | 128 / 1024 | 网关连接级上限：单 IP 并发连接 / 全局并发连接（可信反代对端豁免单 IP 连接上限）。大 NAT/未设信任的反代后全部用户共用一个对端 IP，128 即全站连接天花板，须设信任变量或调高。全局连接+各池上限之和须小于进程 nofile 软上限（compose 已设 65536；systemd 直装加 `LimitNOFILE=65536`），网关启动时比对并警告 |
| `GATEWAY_HEADER_TIMEOUT_SECS` | 10 | HTTP/1 请求头读取超时（秒） |
| `GATEWAY_DRAIN_SECS` | 60 | 网关优雅停机排空上限（秒）。停机预算须大于排空：compose `stop_grace_period=75s`、systemd `TimeoutStopSec=75`、entrypoint 等待 70s；排空调到 60 以上须同步调高三处 |
| `IPTV_PORTAL_ADDR` / `IPTV_ADMIN_ADDR` | `127.0.0.1:18081` / `127.0.0.1:18082` | 门户/后台内部监听地址（.env 方式部署时用） |
| `S3_ENDPOINT` / `S3_BUCKET` / `S3_ACCESS_KEY` / `S3_SECRET_KEY` | 空（不转存） | 台标转存对象存储（§7.2）：四项全配才启用，转存 128px/256px 两档缩略图，`logo_url` 指 256px 档（`logos/thumbs/<sha256>.<ext>`），原图不另存；SVG 不转存（只留直链），下载字节做魔数校验；缺一即保持上游直链；`S3_REGION` 缺省 `us-east-1`，`S3_PUBLIC_BASE_URL` 可选（公开访问前缀，如 CDN 域名） |
| `IPTV_CORS_ORIGINS` | 空（只同源） | CORS 允许源，逗号分隔，如 `https://app.example.com`；写请求仍须过 CSRF 双提交/Origin 检查，且永不配 `allow_credentials`（会话 Cookie 只走同源网关） |
| `IPTV_NAT64_PREFIXES` | 空 | 自定义 NAT64 /96 前缀（逗号分隔），内嵌 IPv4 按私有地址做 SSRF 判定 |
| `IPTV_ARGON2_CONCURRENCY` | 2 | Argon2 并发许可数（1-8），登录/哈希 CPU 上限 |
| `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY`（及小写同名） | 空 | 出站代理（拉订阅/EPG/分片/logo）；compose 大小写都透传，小写未设回落大写 |
| `RUST_LOG` | `error` | 日志级别（tracing EnvFilter 格式）；排查设 `info`/`debug` |
| `TZ` | `UTC` | 时区，如 `Asia/Shanghai`，影响日志与 EPG 时间 |


## 快速开始（源码）

```sh
cp .env.example .env   # 取消注释 IPTV_ADMIN_USER/PASSWORD 并设强密码（示例无生效默认口令；各二进制启动时自动读工作目录的 .env）
cargo run -p iptv-api      # 后端，内部 :8080（默认 SQLite ./data/iptv.db）
cargo run -p iptv-worker   # 同步/探测/清理
cargo run -p iptv-portal   # 门户，内部 :18081（.env 里 IPTV_PORTAL_ADDR）
cargo run -p iptv-admin    # 后台，内部 :18082（.env 里 IPTV_ADMIN_ADDR）
cargo run -p iptv-gateway  # 网关，对外 :8081（.env 里 GATEWAY_BIND_ADDR）
```

对外只用网关一个端口：门户 `http://127.0.0.1:8081`、后台 `http://127.0.0.1:8081/admin`。

- 健康检查：`curl http://127.0.0.1:8081/healthz`
- OpenAPI：`http://127.0.0.1:8081/api/v1/openapi.json`
- 指标：`http://127.0.0.1:8081/metrics`

## 架构（文档 §1）

```text
单端口网关 iptv-gateway（对外 :8081，内部按路径分流）
  ├─ 用户端门户 Leptos SSR+WASM  /、/me 等           → 内部 :18081
  ├─ 后端 API 服务 Axum（账号/订阅/频道/积分播放）    → 内部 :8080
  │     /api/v1/*、/sub/{token}.m3u、/p/*、/healthz、/metrics
  │     （其余 /api/* 是 Leptos server function，带管理员 Cookie 去后台、否则去门户）
  └─ 管理后台 Leptos SSR+WASM  /admin/*             → 内部 :18082
        │
        ▼
  关系型数据库 SQLx Any（PG / MySQL / SQLite）
        │
  Worker（订阅源同步/EPG/探测/过期清理）
```

Workspace 14 个 crate：`iptv-core` / `iptv-dto` / `iptv-store` /
`iptv-m3u` / `iptv-epg` / `iptv-auth` / `iptv-i18n` / `iptv-gateway` /
`iptv-design` / `iptv-api` / `iptv-worker` / `iptv-ui` / `iptv-portal` / `iptv-admin`，
另有 `xtask`（`cargo xtask i18n-check`）。旧 `iptv-concurrency` 已删除，
部署不再需要 Redis 或 `REDIS_URL`。

## 关键语义

- **账号登录**：门户只接受用户名/邮箱 + 密码（密码只存 Argon2id 哈希）；
  自助注册由后台设置 `allow_public_registration` 控制（默认开启），新注册
  积分由 `default_registration_points` 决定（默认 500，存量用户不补发）。
  会话 Cookie `iptv_portal_sid` 为 256 bit 随机值、DB 只存哈希，默认
  7 天滑动续期，记住设备默认 90 天。旧 Token 登录与登录票据已失效。
- **订阅 Token**：每用户恰好一个，只用于 `GET /sub/{token}.m3u` 获取
  全部 `active` 且 `visibility=public` 的频道；不参与登录、票据、设备、
  并发、到期、分组、权限、功能开关或扣费。用户可在已登录的 `/me`
  自定义（8–64 位 `[A-Za-z0-9_-]`、全局唯一；冲突返回 HTTP 409、
  格式非法返回 HTTP 422）或随机重置。改 Token 后旧订阅地址失效，
  已签发的播放地址也因 Token 版本递增而失效。列表只显示脱敏值；
  明文只经本人或有权限管理员的专用响应返回，仍须按凭据保管。
- **积分播放**：播放绑定到用户而非订阅 Token。一次播放由同
  `user + channel + IP/UA 指纹` 的持续活动定义；换频道、换指纹或
  超过 120 秒无活动即算新一次。开始播放与请求清单只检查余额，
  首个成功分片送达前原子扣除 `points_cost_per_playback`（默认 1）；
  余额不足返回业务码 `40201` 且不送分片，上游失败不扣费，同一
  播放实例不重复扣费。不再有并发路数或绑定设备上限。
- **账号状态与套餐**：`suspended`、`expired` 或账号 `expires_at`
  已到期的用户会被拒绝获取订阅与播放；套餐仅作资料/期限展示，
  不拦截订阅或播放，也不决定频道分组与功能。
- **播放地址**：订阅 M3U 内的频道地址是 7 天有效的用户绑定签名
  （绑定 user、channel、订阅 Token 版本与到期时间，HMAC-SHA256），
  不包含订阅 Token；门户 `playback/start` 返回的地址使用同一签名
  形式，默认有效期由 `play_url_ttl_sec` 决定（默认 300 秒）。
  上游真实地址不下发；`/p/{id}.m3u8` 与 `/p/seg` 做签名代理并
  做 SSRF 目标校验。
- **存量迁移（V12）**：存量用户自动生成订阅 Token，存量门户会话
  迁移到 `user_id`；缺 username/password 的存量用户可在已登录
  `/me` 补设。旧订阅失效；`user_token`、`login_ticket`、
  `device_binding` 表仅保留历史数据，运行时不再使用。
- **订阅源同步**（§7，后台导入频道，与用户订阅 Token 无关）：BOM/CRLF 容错、逐条报错、内容哈希比对、差异分类
  （新增/元数据变更/URL 变更/消失）、消失按 `disable`（默认）或 `delete`、
  失败退避 1m → 5m → 30m → 2h。
- **后台**（§5）：Argon2id + TOTP 登录；角色超管/运营/客服/只读，权限矩阵在服务端
  校验；全部写操作写审计（含前后快照，保留 180 天）。
- **i18n**（§12）：`zh-Hans-CN`（默认，简体中文）/ `zh-Hant-TW` / `en` / `ja` / `ko`，
  另有伪本地化 `en-XA`；判定顺序 用户设置 → Cookie → Accept-Language → 默认；
  错误 `message` 本地化、`code` 永远不变。语言选项只显示名称（繁体中文/简体中文/
  English/日本語/한국어），不显示代码。
- **数据库**（§10）：SQLx Any，同一套代码跑 PostgreSQL / MySQL / SQLite，
  只改 `DATABASE_URL`；迁移按 `migrations/{postgres,mysql,sqlite}/` 分目录，
  v0.1.14 为 V12；PG/MySQL 契约测试靠 CI 各跑一遍（§16），本地
  SQLite 结果不能替代 PG/MySQL 验证。

## 与文档的偏差（诚实说明，不假装 1:1）

| 项 | 文档要求 | 本实现 | 原因 |
|---|---|---|---|
| 账号与播放（v0.1.14） | v1.2 的 Token 登录、票据、并发/设备上限、Redis Lua | 用户名/邮箱 + 密码；订阅 Token 只取 M3U；按用户积分与 120 秒活动窗口扣费；无 Redis | 用户已批准的新机制，取代 v1.2 §4/§6 的旧语义 |
| 日期/数字格式化 | `icu4x`（`icu_datetime`/`icu_decimal`） | `chrono` 按 locale 的惯用格式 + Fluent 复数规则 | 减依赖、保编译；格式覆盖 §12.6 的日期/数字/千分位，时区按用户设置 |
| 校验 | `validator` crate | 手写校验（DTO/API 层） | 同上；含用户名、订阅 Token 格式与同步周期 ≥300s 等规则 |
| 指标 | `metrics` + Prometheus 导出器 | 手写 `/metrics` 文本（Prometheus 格式，AtomicU64 计数器） | 同上；格式兼容 Prometheus 抓取 |
| 定时任务 | `tokio-cron-scheduler` | `tokio::time::interval`（15s 扫一轮）+ DB 认领 | 同上；语义一致（多实例安全） |
| 分析库 | ClickHouse / ScyllaDB | `playback_event` 表为默认事件库；ClickHouse/Scylla 未接 | 旁路库，不影响主库选择（§10.3）；事件表结构已按月分区友好设计 |
| Tauri 壳 | Tauri 2 跨端壳 | `deploy/tauri-shell/` 只含配置与入口（需 Tauri CLI 构建） | 壳本身是部署形态，不在主 CI 编译；门户/后台同一份 WASM 前端可直接装壳 |
| Leptos hydrate | SSR + hydration | SSR 已实现并可独立运行；WASM hydrate 需 `cargo leptos build`（wasm target）生成 `pkg/` | 主 CI 只验 SSR；hydrate 在 `ci.yml` 外单独验证，见 `docs/ACCEPTANCE.md` |
| SF 字体/图标 | SF Pro / SF Symbols | 系统字体栈 + Inter/Noto 回退；Lucide 风格开源图标 | §11.2 授权红线：SF 字体与符号不得跨端打包 |
| 默认语言 | §12 默认 `zh-Hant-TW`（繁体） | 默认 `zh-Hans-CN`（简体中文）；语言选项显示名称不显示代码 | 用户 2026-11-26 决定；V5 迁移把已部署库的 `default_locale` 改成 `zh-Hans-CN` |

## 历史 SQLite 冒烟（2026-11-25，v0.1.14 前机制）

以下仅为历史记录：当时本地实跑 23/23 通过，覆盖旧 Token、票据与并发
机制；这些入口和错误语义在 v0.1.14 已失效，不能作为当前版本验收证据。
当前验收项见 [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md)，须以 v0.1.14
实现对应的测试/CI 结果为准。

当时冒烟修掉的真 bug（历史记录）：

- SQLite 首次启动打不开库：sqlx 默认 `create_if_missing=false`，`Store::connect`
  对无 mode 参数的 sqlite URL 补 `?mode=rwc`。
- axum 0.8 不允许 `/p/{channel_id}.m3u8`（一段内参数+后缀混写）：路由改
  `/p/{*rest}`，handler 内拆 id 与后缀。
- 管理员 Cookie 写了 `Path=/admin`，浏览器不发给 `/api/v1/admin/*`：改 `Path=/`。
- （仅历史，v0.1.14 已删除该路径）旧 `list_channels_for_token` 曾把空
  `allowed_groups` 当成“零频道”，与旧授权函数矛盾；当前频道可见性只看
  `status=active` 与 `visibility=public`，不再有 Token 分组授权。
- `from_fn` 中间件拿不到 `with_state` 的 state：metrics 计数长期是 0，且错误
  本地化中间件不生效；两者改 `from_fn_with_state`。
- CI 引用的 `cargo test -p iptv-store --test contract` 目标不存在：新增
  `crates/iptv-store/tests/contract.rs`（无 DATABASE_URL 时跳过）。

其余 §0–§16 的逐项验收见 [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md)。

## 常用命令

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p xtask -- i18n-check   # 语言包 key 齐全性 + 占位符一致性
```

## 发布

打 tag 即发版：先把仓库根 `Cargo.toml` 的 `version` 改成与 tag 一致的版本号
（`iptv_core::VERSION` 与 `/healthz` 自报版本都取自它，漏改会发出版号不符的
包），再 `git tag vX.Y.Z && git push origin vX.Y.Z` → Release 工作流打出
6 个架构包（linux x86_64/aarch64/armv7、macOS x86_64/arm64、windows x86_64）
+ SHA256SUMS；每个包内含 5 个二进制 + 前端 hydrate 产物 `site/`（/pkg/*.js，
由 cargo-leptos 构建，门户/后台的语言切换与全部 WASM 交互靠它；Docker
工作流推多架构镜像 `ghcr.io/judy-gotv/muse-iptv:<tag>`（amd64/arm64）。

## 安全

- 全站 HTTPS + HSTS（生产用 Rustls 终结，见部署文档）；用户与管理员
  密码只存 Argon2id 哈希；会话 Cookie 的明文只下发浏览器、DB 只存
  哈希，Cookie 为 HttpOnly + SameSite=Lax。订阅 Token 能直接换取
  订阅，必须按凭据保管：列表脱敏、明文只经本人或有权限管理员的
  专用响应返回，泄露后应在 `/me` 立即自定义或随机重置。
- SSRF：订阅源仅 http/https，目标私网 IP 拒绝；本地 M3U 上传不限大小（流式落盘+逐行解析）；登录按 IP 与账号标识限流。
- 仅接入有授权的源，提供下架与黑名单机制，日志脱敏（§13）。
- 密钥：Docker 入口在 `/app/data/.secrets` 持久化生成一次（显式环境变量优先）；删文件 + 重启即轮换，全体会话失效。未设密钥时 API 拒绝启动，不再静默随机生成。
- SQLite 以 WAL 模式运行：备份、迁移或拷库时须把主库 + `-wal` + `-shm` 三个文件一起复制，只拷主库会丢失已提交但尚未检查点回主库的数据。
- SSRF 固定 IP 的三处 pinned client 强制直连，不读 `http_proxy`/`https_proxy`/`NO_PROXY` 等环境代理；上游只能经代理到达时走应用自身的订阅代理（`Subscription.proxyId`），不得依赖环境代理。
