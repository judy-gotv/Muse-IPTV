# 内部契约（v0.1.14）

> 各 crate 并行开发时以此文件为准，改动契约先改此文件再改代码。
> 本文件取代开发文档 v1.2 中旧 Token 登录、登录票据、并发/设备上限、
> Redis Lua 与 Token 分组/功能授权契约。旧表与旧名称只在迁移历史中出现，
> 运行时不得再依赖。

## v0.1.14 核心语义

- 登录身份是用户账号：用户名/邮箱 + 密码，密码只存 Argon2id 哈希。
  门户会话绑定 `user_id`；旧 Token 登录与登录票据已失效。
- 每用户恰好一个订阅 Token，只用于 `GET /sub/{token}.m3u` 获取全部
  `status=active` 且 `visibility=public` 的频道。它不参与登录、票据、
  设备、并发、到期、分组、权限、功能开关或扣费。
- 用户可在已登录 `/me` 自定义订阅 Token（8–64 位
  `[A-Za-z0-9_-]`、全局唯一；冲突 HTTP 409、格式非法 HTTP 422），
  或随机重置。每次修改递增 `subscription_token_version`，旧订阅地址
  与已签发播放地址随即失效。
- 订阅 M3U 内的频道地址是 7 天有效的用户绑定签名，绑定 user、
  channel、订阅 Token 版本与到期时间，不包含订阅 Token。门户
  `playback/start` 使用同一用户绑定签名形式，默认有效期由
  `play_url_ttl_sec` 决定（默认 300 秒）。
- 播放按绑定用户积分扣费。一次播放由同
  `user + channel + IP/UA 指纹` 的持续活动定义；换频道、换指纹或
  超过 120 秒无活动算新一次。开始播放与请求清单只检查余额；首个
  成功分片送达前原子扣除 `points_cost_per_playback`。余额不足返回
  业务码 `40201` 且不送分片；上游失败不扣费；同一播放实例不重扣。
- `suspended`、`expired` 或账号 `expires_at` 已到期的用户拒绝订阅
  与播放。套餐只作资料/期限展示，不拦截订阅或播放，也不决定分组、
  权限或功能。
- V12 迁移为存量用户自动生成订阅 Token，并把存量门户会话迁移到
  `user_id`。缺 username/password 的存量用户可在已登录 `/me` 补设。
  旧订阅失效；`user_token`、`login_ticket`、`device_binding` 表仅
  保留历史，运行时不用。Redis 与 `iptv-concurrency` 已删除，
  `REDIS_URL` 不再是配置项。

## `iptv-store::Store`（`crates/iptv-store/src/lib.rs`）

```rust
pub enum Dialect { Postgres, MySql, Sqlite }
pub struct Store { /* pool: sqlx::AnyPool, dialect: Dialect */ }
impl Store {
    pub async fn connect(database_url: &str) -> anyhow::Result<Self>;
    pub async fn migrate(&self) -> anyhow::Result<()>; // 按 dialect 跑 migrations/{dialect}/ 内嵌 SQL，现至 V12
    pub fn dialect(&self) -> Dialect;
    pub fn pool(&self) -> &sqlx::AnyPool;
}
```

时间存库：epoch 秒（`i64`）；读出时 `DateTime::from_timestamp(secs, 0)` 转 UTC。
仍在使用的 JSON 字段（如 `http_headers`、系统设置值）存 TEXT；旧
`features` / `allowed_groups` 不再是运行时契约。
占位符一律 `?`，执行前由 `iptv-store::ph()` 按方言改写（PG `$1..$n`；sqlx Any 不替我们改写，2026-11-25 CI 契约测试实测）。
新增行取 id：PG 用 `INSERT ... RETURNING id`，MySQL 用 `SELECT LAST_INSERT_ID()`，
SQLite 用 `SELECT last_insert_rowid()`（§10.2 坑 #5）。

### 方法清单（签名中的类型全部来自 `iptv_dto` / `iptv_m3u` / store 内部视图）

以下为与 v0.1.14 语义直接相关的契约面；其余后台 CRUD 以
`crates/iptv-store/src/` 的公开方法与 Repository trait 为准。

```rust
// 用户账号与订阅 Token
create_user(&CreateUserRequest, password_hash: Option<&str>) -> AppUser
get_user(id) -> Option<AppUser>
get_user_account(id) -> Option<UserAccount> // 内部视图，含密码哈希与订阅 Token 明文
find_user_by_username(username: &str) -> Option<UserAccount>
find_user_account_by_email(email: &str) -> Option<UserAccount>
find_user_by_subscription_token(token: &str) -> Option<UserAccount>
list_users(&PageQuery, Option<UserStatus>) -> Paged<AppUser>
update_user(id, &UpdateUserRequest) -> Option<AppUser>
setup_account(user_id, username: Option<&str>, password_hash: &str)
    -> Option<UserAccount>
set_user_password_hash(user_id, password_hash: &str) -> bool
set_subscription_token(user_id, token: &str) -> Option<UserAccount>
    // 唯一约束冲突由 API 映射为 HTTP 409；格式校验在 API/core 层，非法为 HTTP 422
reset_subscription_token(user_id) -> Option<UserAccount>
// 频道：可见性只看 status=active + visibility=public
create_channel(&CreateChannelRequest) -> Channel
get_channel(id) -> Option<Channel>
list_channels(&PageQuery, Option<group>, Option<ChannelStatus>) -> Paged<Channel>
update_channel(id, &UpdateChannelRequest) -> Option<Channel>
delete_channel(id) -> bool
list_endpoints(channel_id) -> Vec<ChannelEndpoint>
upsert_channels(source_id, Vec<NormalizedChannel>) -> SyncOutcome
list_public_channels(&PageQuery, Option<group>) -> Paged<Channel>
list_all_public_channels() -> Vec<Channel>
get_public_channel(channel_id) -> Option<Channel>
// 订阅源 / 同步（后台导入频道，与用户订阅 Token 无关）
create_source(&CreateSourceRequest) -> PlaylistSource
get_source(id) -> Option<PlaylistSource>
list_sources() -> Vec<PlaylistSource>
update_source_sync(id, next_sync_at: DateTime<Utc>, last_status: &str, last_error: Option<&str>)
create_sync_log(source_id) -> i64
finish_sync_log(id, status: &str, added: i64, updated: i64, removed: i64, error: Option<&str>)
list_sync_logs(source_id, &PageQuery) -> Paged<SyncLog>
get_sync_diff(source_id) -> SyncDiff  // 最近一次同步的差异（由 upsert_channels 的结果重建）
// 播放实例 / 会话 / 积分
acquire_playback_lease(user_id, channel_id, client_fingerprint: &str,
    subscription_token_version, quality: Option<&str>, device_id: &str,
    ip: Option<&str>, user_agent: Option<&str>, now: DateTime<Utc>)
    -> PlaybackLease
get_playback_lease(instance_uid: &str) -> Option<PlaybackLease>
touch_playback_lease(instance_uid: &str, now: DateTime<Utc>) -> bool
    // 超过 120 秒无活动返回 false，调用方须重新请求清单建立新实例
charge_playback_instance(instance_uid: &str, user_id, channel_id,
    subscription_token_version, amount, now: DateTime<Utc>) -> ChargeOutcome
    // 首个成功分片前原子扣费；AlreadyCharged 不重扣，
    // InsufficientPoints 时调用方不得送分片
get_playback_session(session_uid: &str) -> Option<PlaybackSession>
list_active_playback_sessions(&PageQuery) -> Paged<PlaybackSession>
heartbeat_session(user_id, session_uid: &str, now: DateTime<Utc>) -> bool
end_session(user_id, session_uid: &str, now: DateTime<Utc>, status: &str) -> bool
active_sessions_for_user(user_id) -> Vec<PlaybackSession>
expire_stale_sessions(cutoff: DateTime<Utc>) -> u64
playback_history(user_id, &PageQuery) -> Paged<PlaybackEvent>
record_event(&NewPlaybackEvent)
distribute_points(amount) -> u64
// 门户会话（绑定 user_id；设备列表只是会话视图，不是绑定上限）
create_portal_session(user_id, device_id: &str, session_hash: &[u8; 32],
    ip: Option<&str>, ua: Option<&str>, expires_at: DateTime<Utc>) -> PortalSession
find_portal_session_by_hash(hash: &[u8; 32]) -> Option<PortalSession>
revoke_portal_session(id) -> bool
revoke_portal_session_for_user(user_id, id) -> bool
revoke_all_portal_sessions(user_id, except_id: Option<i64>) -> u64
list_portal_sessions(user_id) -> Vec<PortalSession>
touch_portal_session(id, now: DateTime<Utc>, expires_at: DateTime<Utc>)
// 套餐 / 分组（套餐不拦截；分组只用于频道组织与筛选）
create_plan(&CreatePlanRequest) -> Plan
list_plans() -> Vec<Plan>
get_plan(id) -> Option<Plan>
update_plan(id, &UpdatePlanRequest) -> Option<Plan>
delete_plan(id) -> bool
create_group(&CreateGroupRequest) -> ChannelGroup
list_groups() -> Vec<ChannelGroup>
// EPG
create_epg_source(name: &str, url: &str) -> EpgSource
list_epg_sources() -> Vec<EpgSource>
upsert_epg_programs(Vec<EpgProgramInput>) -> u64
programs_for_channel(channel_id, from: DateTime<Utc>, to: DateTime<Utc>) -> Vec<EpgProgram>
current_program(channel_id, now: DateTime<Utc>) -> Option<EpgProgram>
// 管理员 / 审计 / 设置 / 统计
create_admin(username: &str, password_hash: &str, role: AdminRole, totp_required: bool) -> AdminUser
find_admin_by_username(username: &str) -> Option<(AdminUser, String, Option<String>)> // (admin, password_hash, totp_secret)
list_admins() -> Vec<AdminUser>
set_admin_totp(id, secret: &str)
write_audit(&NewAuditLog) -> i64
list_audit(Option<actor>, Option<action>, Option<from>, Option<to>, &PageQuery) -> Paged<AuditLog>
delete_old_audit(before: DateTime<Utc>) -> u64
get_setting(key: &str) -> Option<serde_json::Value>
set_setting(key: &str, value: &serde_json::Value)
list_settings() -> Vec<SystemSetting>
stats_overview() -> StatsOverview
```

```rust
pub struct SyncOutcome { pub added: i64, pub updated: i64, pub removed: i64,
    pub added_channels: Vec<Channel>, pub metadata_changed: Vec<Channel>,
    pub url_changed: Vec<Channel>, pub missing: Vec<Channel> }
pub struct NewAuditLog { pub actor: String, pub actor_role: Option<String>, pub action: String,
    pub object_type: String, pub object_id: String, pub before_json: Option<serde_json::Value>,
    pub after_json: Option<serde_json::Value>, pub ip_address: Option<String> }
pub struct NewPlaybackEvent { pub session_uid: String, pub user_id: i64, pub channel_id: i64,
    pub event_type: String, pub detail: serde_json::Value }
pub struct UserAccount {
    pub user: AppUser,
    pub password_hash: Option<String>,
    pub subscription_token: String, // 内部明文，绝不进列表/审计
}
pub struct PlaybackLease {
    pub instance_uid: String,
    pub user_id: i64,
    pub channel_id: i64,
    pub client_fingerprint: String,
    pub subscription_token_version: i64,
    pub status: String,
    pub started_at: DateTime<Utc>,
    pub last_activity_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub charged_at: Option<DateTime<Utc>>,
    pub charged_amount: i64,
    pub created: bool,
}
pub enum ChargeOutcome {
    Charged,
    AlreadyCharged,
    InsufficientPoints,
    StaleInstance,
    NotFound,
}
pub struct EpgProgramInput { pub channel_id: i64, pub tvg_id: Option<String>, pub title: String,
    pub description: Option<String>, pub category: Option<String>,
    pub start_at: DateTime<Utc>, pub stop_at: DateTime<Utc> }
```

Repository trait 现为 `ChannelRepository` / `UserRepository` /
`SourceRepository` / `PlanRepository` / `GroupRepository` /
`EpgRepository` 六个；旧 Token/Ticket Repository 已删除。

`upsert_channels` 规则（§7.3）：按 `tvg_id`（无则按规范化 URL）匹配；
`content_hash = sha256(tvg_id|url|name|group)`（`iptv_core::content_hash`）比对，
分新增 / 元数据变更 / URL 变更；库里有、订阅源里没有的按源的 `on_missing`
（disable 默认 / delete）处理；`auto_enable_new=false` 时新增频道为 disabled。
分批提交（v0.1.6 WAL 大库修复）：每 1000 台一个短事务，单批次内原子、
跨批次不保证原子——中途失败时已提交批次保留，错误里注明已入库数
（added/updated）；`sync_diff` 只在全部批次成功后由独立短事务写，
写失败只记 error 日志、不回滚已入库频道；导入期间并发 PATCH 的字段
（status/display_name 等 upsert 不写的列）不被后一批覆盖。`sync_diff`
四个列表落库时截断到 1000 条，真实总数记 `*_total`（未截断时 214MB
单行 JSON 一条 UPDATE 持写锁 72 秒，并发写等满 busy_timeout 后 500）。

## `iptv-core` / `iptv-auth` / `iptv-m3u` / `iptv-epg` / `iptv-i18n`

- `iptv_core`：账号与订阅 Token 校验/生成/脱敏、会话值生成与哈希、
  用户播放策略、用户绑定播放/分片签名
  （`sign_user_play_url` / `verify_user_play_url` /
  `sign_segment_url` / `verify_segment_url`）、默认系统设置
  （含 `allow_public_registration`、`default_registration_points`、
  `points_cost_per_playback`）与 SSRF 校验。
- `iptv_auth::{hash_password, verify_password, sha256_hex, mask_ip, Totp,
  generate_totp_secret, RateLimiter, now_unix}`。`RateLimiter` 只用于
  登录等接口限流，不是播放并发 limiter。
- `iptv_m3u::{parse_m3u(&str) -> ParseOutcome, NormalizedChannel}`
- `iptv_epg::{parse_xmltv(&[u8]) -> Result<XmltvData, EpgError>, XmltvChannel, XmltvProgramme}`
- `iptv_i18n::{I18n::new(), negotiate(user, cookie, accept) -> String,
  t(locale, key, Option<&FluentArgs>) -> String, t_simple, error_message(locale, code),
  format_datetime, format_number, SUPPORTED_LOCALES, DEFAULT_LOCALE}`

旧 `iptv-concurrency` crate、Redis Lua 脚本与 `uses_redis()` 契约已删除。

## `iptv-api` 的 `AppState`（`crates/iptv-api/src/lib.rs` 导出）

```rust
pub struct Config {
    pub database_url: String,
    pub play_secret: String,      // 播放签名 HMAC 密钥（PLAY_SECRET，未配或为空则拒绝启动）
    pub admin_secret: String,     // 管理员会话 HMAC 密钥
    pub portal_base_url: String,  // 无可用 Host 头时生成订阅地址的回退 origin
    pub bind_addr: String,
    pub cors_origins: Vec<String>,
}
pub struct AppState {
    pub store: Arc<Store>,
    pub i18n: Arc<I18n>,
    pub config: Arc<Config>,
    pub metrics: Arc<Metrics>,
    pub login_limiter: Arc<iptv_auth::RateLimiter>,
    pub login_ip_limiter: Arc<iptv_auth::RateLimiter>,
    pub upload_tasks: UploadTaskRegistry,
}
impl AppState {
    pub async fn new(config: Config) -> anyhow::Result<Self>;
    pub fn router(state: Arc<Self>) -> axum::Router;
}
```

关键路由契约：

- 账号：`POST /api/v1/auth/login`（用户名/邮箱 + 密码）、
  `POST /api/v1/auth/register`、`GET /api/v1/auth/register/status`、
  `POST /api/v1/auth/logout`、`POST /api/v1/auth/logout-all`。
- 本人资料：`GET /api/v1/me`、`POST /api/v1/me/account/setup`、
  `POST /api/v1/me/password`、
  `PUT /api/v1/me/subscription-token`、
  `POST /api/v1/me/subscription-token/reset`。
- 订阅与播放：`GET /sub/{token}.m3u`、
  `POST /api/v1/playback/start|heartbeat|stop`、
  `GET /p/{channel_id}.m3u8?...`、`GET /p/seg?...`。
- 管理员可查看/重置指定用户的订阅 Token，但普通用户列表只显示脱敏值；
  订阅 Token 明文与密码哈希不得进入审计快照。

管理员会话：登录成功后下发 `iptv_admin_sid` Cookie，值为
`base64(admin_id|exp|hmac(admin_secret, admin_id|exp))`，服务端验签，
不另建表；TOTP 在登录时校验（`totp_required` 或已启用时必填）。
门户会话：`iptv_portal_sid` Cookie，值 256 bit 随机串，DB 只存
SHA-256，并绑定 `user_id`。

诚实边界：PG/MySQL 契约测试靠 CI，本地 SQLite 结果不能替代；
真浏览器 Leptos hydrate 仍未验证，SSR 或静态 `pkg/` 存在不等于
浏览器端交互已通过。
