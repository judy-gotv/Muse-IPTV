# Muse-IPTV — 全 Rust IPTV 播放平台

> 按开发文档 v1.2（`~/workspace/user/files/IPTV____________Rust.md`）逐项实现。
> 作者：Passwd Word

后端 Axum + 前端 Leptos SSR + WASM hydration，共享同一套 DTO；
Token 自动登录门户、按 Token 的并发控制（Redis Lua）、M3U/远程订阅同步、
XMLTV EPG、后台 RBAC 与审计、五种语言 i18n、Apple HIG 级设计系统。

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

- 门户：`http://服务器IP:8081`（票据登录 / 粘贴 Token 登录）
- 后台：`http://服务器IP:8081/admin`（管理员登录）
- 健康检查：`curl http://127.0.0.1:8081/healthz`
- OpenAPI：`http://服务器IP:8081/api/v1/openapi.json`；指标：`http://服务器IP:8081/metrics`
- 看日志：`docker logs -f muse-iptv`；停掉：`docker stop muse-iptv`
- 升级：`docker pull ghcr.io/judy-gotv/muse-iptv:latest` 后 `docker rm -f muse-iptv`，再按上面命令重跑（数据在 volume 里，不丢）。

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
        client_max_body_size 20m;     # 后台 M3U 上传上限
    }
}
```

```caddy
# Caddy：同一件事一行就够
tv.example.com {
    reverse_proxy 127.0.0.1:8081
}
```

反代后把 `PORTAL_BASE_URL` 改成域名（`https://tv.example.com`），票据链接才会指到域名上；
改完重启容器生效。网关收到 `X-Forwarded-For` 会追加直连 IP 再往后传，API 的限流与播放 IP 统计看到的仍是真实客户端 IP。

### Docker Compose

```sh
cp .env.example .env   # 改 IPTV_ADMIN_PASSWORD
docker compose -f deploy/docker-compose.yml up -d
```

### 环境变量

| 变量 | 默认 | 说明 |
|---|---|---|
| `IPTV_ADMIN_USER` / `IPTV_ADMIN_PASSWORD` | admin / 空 | 首次启动建超管；密码为空建不出账号 |
| `DATABASE_URL` | `sqlite:///app/data/iptv.db` | 改 PostgreSQL/MySQL 见 `.env.example` |
| `PLAY_SECRET` / `ADMIN_SECRET` | 空（Docker 入口自动生成并持久化） | Docker 入口在 `/app/data/.secrets` 生成一次持久化（chmod 600），显式环境变量优先；删文件 + 重启即轮换，全体会话失效；未设且无入口生成时 API 拒绝启动，不再静默随机生成 |
| `PORTAL_BASE_URL` | `http://127.0.0.1:8081` | 票据链接用的门户地址；远程访问改成服务器 IP/域名 |
| `IPTV_PORT` | 8081 | compose 映射到宿主的端口（只映射网关一个） |
| `GATEWAY_BIND_ADDR` | `0.0.0.0:8081` | 网关监听地址 |
| `GATEWAY_TRUST_XFF` / `GATEWAY_TRUSTED_PROXIES` | `0` / 空 | 信任入站 XFF 的开关 + 可信反代白名单（逗号分隔 IP；空 = 不信任任何入站 XFF）。**无剥离反代时开此开关等于放弃按 IP 限流**：只有前置反代会剥离客户端伪造的 XFF 并写入真实 IP 时才能开 |
| `IPTV_PORTAL_ADDR` / `IPTV_ADMIN_ADDR` | `0.0.0.0:18081` / `0.0.0.0:18082` | 门户/后台内部监听地址（.env 方式部署时用） |
| `S3_ENDPOINT` / `S3_BUCKET` / `S3_ACCESS_KEY` / `S3_SECRET_KEY` | 空（不转存） | 台标转存对象存储（§7.2）：四项全配才启用，转存 128px/256px 两档缩略图，`logo_url` 指 256px 档（`logos/thumbs/<sha256>.<ext>`），原图不另存；SVG 不转存（只留直链），下载字节做魔数校验；缺一即保持上游直链；`S3_REGION` 缺省 `us-east-1`，`S3_PUBLIC_BASE_URL` 可选（公开访问前缀，如 CDN 域名） |
| `IPTV_CORS_ORIGINS` | 空（只同源） | CORS 允许源，逗号分隔，如 `https://app.example.com`；写请求仍须过 CSRF 双提交/Origin 检查，且永不配 `allow_credentials`（会话 Cookie 只走同源网关） |


## 快速开始（源码）

```sh
cp .env.example .env   # 改 IPTV_ADMIN_PASSWORD（各二进制启动时自动读工作目录的 .env）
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
  ├─ 用户端门户 Leptos SSR+WASM  /、/t/{ticket}     → 内部 :18081
  ├─ 后端 API 服务 Axum（鉴权/并发/频道/播放）      → 内部 :8080
  │     /api/v1/*、/p/*、/healthz、/metrics
  │     （其余 /api/* 是 Leptos server function，带管理员 Cookie 去后台、否则去门户）
  └─ 管理后台 Leptos SSR+WASM  /admin/*             → 内部 :18082
        │                │
        ▼                ▼
  关系型数据库 SQLx Any       Redis（会话/并发/限流）
  （PG / MySQL / SQLite）     （不配则内存兜底，同语义）
        │                │
  ClickHouse / ScyllaDB（可选分析库）  Worker（同步/EPG/探测）
```

Workspace 15 个 crate（文档 §1.1）：`iptv-core` / `iptv-dto` / `iptv-store` /
`iptv-m3u` / `iptv-epg` / `iptv-auth` / `iptv-concurrency` / `iptv-i18n` / `iptv-gateway` /
`iptv-design` / `iptv-api` / `iptv-worker` / `iptv-ui` / `iptv-portal` / `iptv-admin`，
另有 `xtask`（`cargo xtask i18n-check`）。

## 关键语义

- **Token 登录**（§4）：长期 Token `tk_live_…` 只存 SHA-256，明文只展示一次；
  门户默认用一次性票据 `/t/{ticket}`（60s、单次消费、可绑 IP 段），兑换成功 302 到
  干净 URL；会话 Cookie `iptv_portal_sid`（256 bit，DB 只存哈希），7 天滑动续期，
  记住设备 90 天。
- **并发**（§6）：`max_concurrent_sessions` = 同时播放路数，第 N+1 路返 `42901`；
  `max_bound_devices` = 绑定设备总数；Redis Lua 原子扣减（§6.3 脚本逐字落地），
  无 Redis 时内存实现跑同一语义；心跳 30s，90s 未心跳自动释放，DB 会话同步为 `expired`。
- **播放地址**（§8）：`play_url` 带 `exp` / `session` / `sig`（HMAC-SHA256，300s），
  上游真实地址不下发；`/p/{id}.m3u8` 与 `/p/seg` 做签名代理，SSRF 校验目标 host。
- **订阅同步**（§7）：BOM/CRLF 容错、逐条报错、内容哈希比对、差异分类
  （新增/元数据变更/URL 变更/消失）、消失按 `disable`（默认）或 `delete`、
  失败退避 1m → 5m → 30m → 2h。
- **后台**（§5）：Argon2id + TOTP 登录；角色超管/运营/客服/只读，权限矩阵在服务端
  校验；全部写操作写审计（含前后快照，保留 180 天）。
- **i18n**（§12）：`zh-Hans-CN`（默认，简体中文）/ `zh-Hant-TW` / `en` / `ja` / `ko`，
  另有伪本地化 `en-XA`；判定顺序 用户设置 → Cookie → Accept-Language → 默认；
  错误 `message` 本地化、`code` 永远不变。语言选项只显示名称（繁体中文/简体中文/
  English/日本語/한국어），不显示代码。
- **数据库**（§10）：SQLx Any，同一套代码跑 PostgreSQL / MySQL / SQLite，
  只改 `DATABASE_URL`；迁移按 `migrations/{postgres,mysql,sqlite}/` 分目录；
  契约测试在 CI 对 PG 与 MySQL 各跑一遍（§16）。

## 与文档的偏差（诚实说明，不假装 1:1）

| 项 | 文档要求 | 本实现 | 原因 |
|---|---|---|---|
| 日期/数字格式化 | `icu4x`（`icu_datetime`/`icu_decimal`） | `chrono` 按 locale 的惯用格式 + Fluent 复数规则 | 减依赖、保编译；格式覆盖 §12.6 的日期/数字/千分位，时区按用户设置 |
| 校验 | `validator` crate | 手写校验（DTO 层） | 同上；规则与文档一致（必填、并发 ≥1、同步周期 ≥300s 等） |
| 指标 | `metrics` + Prometheus 导出器 | 手写 `/metrics` 文本（Prometheus 格式，AtomicU64 计数器） | 同上；格式兼容 Prometheus 抓取 |
| 定时任务 | `tokio-cron-scheduler` | `tokio::time::interval`（15s 扫一轮）+ DB 认领 | 同上；语义一致（多实例安全） |
| 分析库 | ClickHouse / ScyllaDB | `playback_event` 表为默认事件库；ClickHouse/Scylla 未接 | 旁路库，不影响主库选择（§10.3）；事件表结构已按月分区友好设计 |
| Tauri 壳 | Tauri 2 跨端壳 | `deploy/tauri-shell/` 只含配置与入口（需 Tauri CLI 构建） | 壳本身是部署形态，不在主 CI 编译；门户/后台同一份 WASM 前端可直接装壳 |
| Leptos hydrate | SSR + hydration | SSR 已实现并可独立运行；WASM hydrate 需 `cargo leptos build`（wasm target）生成 `pkg/` | 主 CI 只验 SSR；hydrate 在 `ci.yml` 外单独验证，见 `docs/ACCEPTANCE.md` |
| SF 字体/图标 | SF Pro / SF Symbols | 系统字体栈 + Inter/Noto 回退；Lucide 风格开源图标 | §11.2 授权红线：SF 字体与符号不得跨端打包 |
| 默认语言 | §12 默认 `zh-Hant-TW`（繁体） | 默认 `zh-Hans-CN`（简体中文）；语言选项显示名称不显示代码 | 用户 2026-11-26 决定；V5 迁移把已部署库的 `default_locale` 改成 `zh-Hans-CN` |

## SQLite 冒烟（2026-11-25，本地实跑，23/23 通过）

`target/debug/iptv-api` + SQLite 实库，脚本见 `/tmp/smoke.py`（CI 的 SQLite
冒烟另见 `ci.yml`）：healthz、超管登录、建套餐/用户/Token（并发=2）、建频道、
M3U 上传（1 条入库、坏行逐条报错）、票据建→302 兑换→二次兑换 40101、粘贴
Token 登录、我的频道、播放 start×2 成功、第 3 路 42901、heartbeat/stop 释放
后可再播、审计有记录、错误 code 与语言无关且 message 随 Accept-Language 变
（40302：zh「Token 已停用或過期」/ en「Token disabled or expired」）。

冒烟修掉的真 bug（均已回归通过，不遮掩）：

- SQLite 首次启动打不开库：sqlx 默认 `create_if_missing=false`，`Store::connect`
  对无 mode 参数的 sqlite URL 补 `?mode=rwc`。
- axum 0.8 不允许 `/p/{channel_id}.m3u8`（一段内参数+后缀混写）：路由改
  `/p/{*rest}`，handler 内拆 id 与后缀。
- 管理员 Cookie 写了 `Path=/admin`，浏览器不发给 `/api/v1/admin/*`：改 `Path=/`。
- `list_channels_for_token` 把空 `allowed_groups` 当成“零频道”，与
  `authorize_channel`（空 = 全部组）矛盾：改为一致，store 测试同步改断言。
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

- 全站 HTTPS + HSTS（生产用 Rustls 终结，见部署文档）；Token 只存 SHA-256；
  管理员密码 Argon2id；会话 Cookie HttpOnly + SameSite=Lax。
- SSRF：订阅仅 http/https，目标私网 IP 拒绝；本地 M3U 上传不限大小（流式落盘+逐行解析）；按 IP/Token/账号三维限流。
- 仅接入有授权的源，提供下架与黑名单机制，日志脱敏（§13）。
- 密钥：Docker 入口在 `/app/data/.secrets` 持久化生成一次（显式环境变量优先）；删文件 + 重启即轮换，全体会话失效。未设密钥时 API 拒绝启动，不再静默随机生成。
- SQLite 以 WAL 模式运行：备份、迁移或拷库时须把主库 + `-wal` + `-shm` 三个文件一起复制，只拷主库会丢失已提交但尚未检查点回主库的数据。
- SSRF 固定 IP 的三处 pinned client 强制直连，不读 `http_proxy`/`https_proxy`/`NO_PROXY` 等环境代理；上游只能经代理到达时走应用自身的订阅代理（`Subscription.proxyId`），不得依赖环境代理。
