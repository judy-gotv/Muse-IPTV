//! 请求/响应结构体，前后端共享（开发文档 §1.1、§2、§4.5、§5.2）。
//!
//! 约定：
//! - 所有 API 响应包在 `Envelope<T>` 里：`code == 0` 为成功，`message` 按
//!   `Accept-Language` 本地化（§12.5），`code` 永远不变。
//! - 时间一律 RFC 3339 UTC（`DateTime<Utc>`），存库时转 epoch 秒（§10 方言可移植）。
//! - ID 为数据库自增 `i64`（§6.2 / §9 的 BIGSERIAL / AUTO_INCREMENT / AUTOINCREMENT）。
// 作者: Passwd Word

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// §12.5 / §6.4：统一响应包与错误码
// ---------------------------------------------------------------------------

/// 成功 / 失败统一包。`code == 0` 成功；其余见 [`ErrorCode`]。
/// N1：`message_key` + `args`（均可选）——同一错误码在不同场景下文案
/// 不同时（如 40900 通用“已存在” vs 删套餐“被 N 人引用”），业务层
/// 只抛 key 与参数，序列化层按 locale 渲染（§12.5：业务层只抛错误码
/// 与文案参数）。无 key 时按 `errors.e<code>` 渲染；`message` 仍保留
/// 英文兜底，供无 key 的旧路径与日志用。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Envelope<T> {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub args: Option<serde_json::Map<String, serde_json::Value>>,
}

impl<T> Envelope<T> {
    pub fn ok(data: T) -> Self {
        Self {
            code: 0,
            message: "ok".to_string(),
            data: Some(data),
            message_key: None,
            args: None,
        }
    }
    pub fn err(code: ErrorCode, message: impl Into<String>) -> Envelope<()> {
        Envelope {
            code: code as i32,
            message: message.into(),
            data: None,
            message_key: None,
            args: None,
        }
    }
    /// 带本地化 key 的错误包：`message` 为英文兜底，`message_key` 为 FTL
    /// 点分 key（如 `errors.plan-in-use`），`args` 为文案参数。
    pub fn err_with_key(
        code: ErrorCode,
        message: impl Into<String>,
        message_key: impl Into<String>,
        args: serde_json::Map<String, serde_json::Value>,
    ) -> Envelope<()> {
        Envelope {
            code: code as i32,
            message: message.into(),
            data: None,
            message_key: Some(message_key.into()),
            args: Some(args),
        }
    }
}

/// §6.4 播放判定错误码 + 通用码。数值是稳定契约，前端只按 `code` 分支。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(i32)]
pub enum ErrorCode {
    Ok = 0,
    BadRequest = 40000,
    ValidationFailed = 40001,
    Unauthorized = 40100,
    /// §6.4：会话过期，需重新登录
    SessionExpired = 40101,
    /// 管理员登录失败 / TOTP 失败
    AdminAuthFailed = 40102,
    Forbidden = 40300,
    /// §6.4：无该频道权限
    ChannelForbidden = 40301,
    /// v0.1.14：账号已停用或过期（旧 Token 40302 语义已退役）。
    AccountDisabledOrExpired = 40302,
    NotFound = 40401,
    /// M10：唯一约束冲突（重名/已存在），如建管理员/频道/套餐/分组重名。
    Conflict = 40900,
    /// v0.1.14：字段格式不合法（如自定义订阅 Token 不符合规则）。
    UnprocessableEntity = 42201,
    /// 通用限流
    RateLimited = 42903,
    /// v0.1.11：积分不足，无法开始播放（扣费时机 A：首个分片送达时
    /// 余额 < `points_cost_per_playback` 即断流）。
    InsufficientPoints = 40201,
    /// §6.4：频道源不可用
    SourceUnavailable = 50301,
    Internal = 50000,
}

impl ErrorCode {
    /// i18n key（§12.3）：`errors.e<code>`，如 `errors.e42201`
    /// （Fluent 标识符须以字母开头，数字前加 `e`）。
    pub fn i18n_key(self) -> String {
        format!("errors.e{}", self as i32)
    }
    pub fn http_status(self) -> u16 {
        match self {
            ErrorCode::Ok => 200,
            ErrorCode::BadRequest | ErrorCode::ValidationFailed => 400,
            ErrorCode::Unauthorized | ErrorCode::SessionExpired | ErrorCode::AdminAuthFailed => 401,
            ErrorCode::Forbidden
            | ErrorCode::ChannelForbidden
            | ErrorCode::AccountDisabledOrExpired => 403,
            ErrorCode::NotFound => 404,
            ErrorCode::Conflict => 409,
            ErrorCode::UnprocessableEntity => 422,
            ErrorCode::RateLimited => 429,
            ErrorCode::InsufficientPoints => 402,
            ErrorCode::SourceUnavailable => 503,
            ErrorCode::Internal => 500,
        }
    }
}

/// 分页请求（§4.5 / §5.2 各列表接口通用）。
/// m21：派生 `IntoParams` 供 utoipa 从 `Query<PageQuery>` 生成查询参数。
#[derive(Debug, Clone, Default, Serialize, Deserialize, utoipa::IntoParams)]
pub struct PageQuery {
    #[serde(default = "default_page")]
    pub page: u32,
    #[serde(default = "default_page_size")]
    pub page_size: u32,
    #[serde(default)]
    pub q: Option<String>,
}
fn default_page() -> u32 {
    1
}
fn default_page_size() -> u32 {
    20
}

/// 分页响应。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Paged<T> {
    pub items: Vec<T>,
    pub total: u64,
    pub page: u32,
    pub page_size: u32,
}

// ---------------------------------------------------------------------------
// §9 / §3.2：用户账号、订阅 Token、套餐
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum UserStatus {
    Active,
    Suspended,
    Expired,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AppUser {
    pub id: i64,
    /// v0.1.14 登录用户名（规范化小写）；存量未补设账号时为 None。
    #[serde(default)]
    pub username: Option<String>,
    pub display_name: String,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub plan_id: Option<i64>,
    pub status: UserStatus,
    pub locale: String,
    pub theme: String,
    pub remark: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    /// v0.1.11：积分余额（点数）；存量行 0，新注册按
    /// `default_registration_points` 设置发分。
    #[serde(default)]
    pub points_balance: i64,
    /// 是否已设置登录密码；密码哈希永不进 DTO。
    #[serde(default)]
    pub has_password: bool,
    /// 存量账号是否仍需补设用户名或密码。
    #[serde(default)]
    pub account_setup_required: bool,
    /// 订阅 Token 的脱敏展示；明文只经本人或有权限管理员的专用响应返回。
    #[serde(default)]
    pub subscription_token_masked: String,
    /// 订阅 Token 版本；改 Token 时递增，使已签发播放地址失效。
    #[serde(default)]
    pub subscription_token_version: i64,
    /// v0.1.18（H1）：独立播放凭据版本；改密/管理员重置/logout-all/
    /// 封号时递增，使已签发播放地址失效（订阅 Token 版本不变时也失效）。
    /// 列由 V14 迁移添加（`play_credential_version BIGINT NOT NULL
    /// DEFAULT 1`）；V14 落地前 store 层按 1 读取、递增为 no-op。
    #[serde(default)]
    pub play_credential_version: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CreateUserRequest {
    #[serde(default)]
    pub username: Option<String>,
    /// 管理员建用户时可选设置；服务端只存 Argon2id 哈希。
    #[serde(default)]
    pub password: Option<String>,
    pub display_name: String,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub plan_id: Option<i64>,
    /// v0.1.11：建用户时明确设置的初始积分；不给即 0（管理员后台
    /// 建用户默认 0；自助注册由服务端按 `default_registration_points`
    /// 设置填，不走此字段的缺省语义）。
    #[serde(default)]
    pub points_balance: Option<i64>,
    pub locale: Option<String>,
    pub remark: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
}

/// F42-M1/M2：`deny_unknown_fields`——未知键（如已删除的
/// `points_balance` 绝对值）不再被 serde 静默吞掉假成功，
/// 直接 422 让调用方看见。清空语义用 `clear_*` 标志位
/// 表达（单层 Option 分不清「不改」与「清空」）：字段给
/// 非空值时值优先，标志位只在对应字段为 None 时生效。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateUserRequest {
    #[serde(default)]
    pub username: Option<String>,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub plan_id: Option<i64>,
    pub status: Option<UserStatus>,
    pub locale: Option<String>,
    pub theme: Option<String>,
    pub remark: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    /// v0.1.17：管理员改积分只接受增量（可正可负；`adjust_points`
    /// 原子执行，余额不得小于 0）。绝对值设定已删除——绝对值回写会
    /// 覆盖并发扣费（旧 `points_balance` 字段的竞态）。
    /// v0.1.19（M-G）：`|points_delta| ≤ MAX_POINTS_DELTA`，handler
    /// 与 store 双层限幅，防 i64 溢出把 SQLite 余额静默转 REAL。
    #[serde(default)]
    pub points_delta: Option<i64>,
    /// F42-M2：清空邮箱（写 NULL，含 email_normalized）。
    #[serde(default)]
    pub clear_email: bool,
    /// F42-M2：解绑套餐（plan_id 写 NULL）。
    #[serde(default)]
    pub clear_plan: bool,
    /// F42-M2：清空到期时间（expires_at 写 NULL = 永不过期）。
    #[serde(default)]
    pub clear_expires_at: bool,
}

/// v0.1.19（M-G）：单次积分增量/分发上限。无上界时
/// `points_balance + i64::MAX` 在 SQLite 不报错、静默转 REAL 写回
/// 损坏余额（已实测），PG/MySQL 则溢出报错。handler 与 store
/// 双层校验 `|delta| ≤ MAX_POINTS_DELTA`。
pub const MAX_POINTS_DELTA: i64 = 10_000_000;

/// v0.1.20（批量 ID 上限）：批量频道操作单次 `channel_ids` 上限。
/// 超限 handler 直接 422（改用分组/源/关键词选择器做更大批量，
/// 服务端执行不拼 ID 列表）；上限内 store 按 500 一块分块执行，
/// 单条 SQL 绑定数有界、不超各方言变量上限。
pub const MAX_BATCH_CHANNEL_IDS: usize = 10_000;

/// v0.1.11：批量分发积分请求——给全部用户各加 `amount` 点（不是只
/// 当前页）；`amount` 必须 > 0 且 ≤ `MAX_POINTS_DELTA`（M-G）。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct DistributePointsRequest {
    pub amount: i64,
}

/// 套餐（§3.2 / §5.1 plans）。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Plan {
    pub id: i64,
    pub name: String,
    pub duration_days: i32,
    pub price_cents: i64,
    pub currency: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CreatePlanRequest {
    pub name: String,
    pub duration_days: i32,
    pub price_cents: i64,
    pub currency: Option<String>,
}

/// M19d：套餐 PATCH——只改提供的字段。
#[derive(Debug, Clone, Default, Serialize, Deserialize, utoipa::ToSchema)]
pub struct UpdatePlanRequest {
    pub name: Option<String>,
    pub duration_days: Option<i32>,
    pub price_cents: Option<i64>,
    pub currency: Option<String>,
}

/// v0.1.14：订阅 Token 专用响应。Token 只用于获取订阅，不参与登录、
/// 并发、设备、分组、权限、到期或扣费；明文只返回给本人或有权限管理员。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct SubscriptionTokenResponse {
    pub subscription_token: String,
    pub subscription_url: String,
    pub subscription_token_version: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct UpdateSubscriptionTokenRequest {
    pub token: String,
}

// ---------------------------------------------------------------------------
// §9：频道、分组、订阅源、EPG
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChannelStatus {
    Active,
    Disabled,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Channel {
    pub id: i64,
    pub tvg_id: Option<String>,
    pub name: String,
    pub display_name: Option<String>,
    pub logo_url: Option<String>,
    pub group_title: Option<String>,
    pub language: Option<String>,
    pub country: Option<String>,
    pub source_id: Option<i64>,
    pub content_hash: Option<String>,
    pub status: ChannelStatus,
    pub visibility: String,
    pub sort_weight: i32,
    pub last_checked_at: Option<DateTime<Utc>>,
    pub last_available: Option<bool>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CreateChannelRequest {
    pub tvg_id: Option<String>,
    pub name: String,
    pub display_name: Option<String>,
    pub logo_url: Option<String>,
    pub group_title: Option<String>,
    pub language: Option<String>,
    pub country: Option<String>,
    pub play_url: String,
    pub backup_url: Option<String>,
    pub protocol: Option<String>,
    pub sort_weight: Option<i32>,
    pub visibility: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct UpdateChannelRequest {
    pub tvg_id: Option<String>,
    pub name: Option<String>,
    pub display_name: Option<String>,
    pub logo_url: Option<String>,
    pub group_title: Option<String>,
    pub status: Option<ChannelStatus>,
    pub visibility: Option<String>,
    pub sort_weight: Option<i32>,
    /// v0.1.10（问题 5）：改主播放地址（`None` = 不改；空串 = 422）。
    /// 与 `backup_url` 一起出现时整组端点一起替换（见 API 的
    /// `update_channel` 注释）。
    #[serde(default)]
    pub play_url: Option<String>,
    /// v0.1.10（问题 5）：改备用地址（`None` = 不改；空串 = 清掉备用地址）。
    #[serde(default)]
    pub backup_url: Option<String>,
}

/// v0.1.10（问题 5）：某订阅源里一个 `group-title` 的台数。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct SourceGroupCount {
    pub group_title: String,
    pub count: u64,
}

/// v0.1.10（问题 5）：批量划分组的筛选条件——`channel_ids`（指定某台，
/// 可跨页勾选）与过滤器（`group_title` 指定某个分组，`source_id` 限定
/// 某源，`q` 关键词）二选一；两者都给时以 `channel_ids` 为准。
/// 过滤器在服务端执行（表有 7000+ 台，分页 100/页，只处理当前页不够）。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct BatchMoveChannelsRequest {
    #[serde(default)]
    pub channel_ids: Vec<i64>,
    #[serde(default)]
    pub group_title: Option<String>,
    #[serde(default)]
    pub source_id: Option<i64>,
    #[serde(default)]
    pub q: Option<String>,
    pub target_group: String,
}

/// v0.1.10（问题 5）：批量删除的筛选条件（与批量划分组同款选择器，
/// 无 `target_group`）。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct BatchDeleteChannelsRequest {
    #[serde(default)]
    pub channel_ids: Vec<i64>,
    #[serde(default)]
    pub group_title: Option<String>,
    #[serde(default)]
    pub source_id: Option<i64>,
    #[serde(default)]
    pub q: Option<String>,
}

/// v0.1.10（问题 5）：批量操作结果（实际改动/删除的台数）。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct BatchChannelsResult {
    pub affected: u64,
}

/// v0.1.10（问题 5）：从订阅导入分组时，一个源分组到目标分组的映射
///（`target_group` 为空时后端按同名处理，BFF 侧已默认填同名）。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ImportGroupItem {
    pub source_group: String,
    #[serde(default)]
    pub target_group: String,
}

/// v0.1.10（问题 5）：从订阅导入分组的请求。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ImportGroupsRequest {
    pub source_id: i64,
    pub groups: Vec<ImportGroupItem>,
}

/// v0.1.10（问题 5）：从订阅导入分组的结果——新进分组表的名字、
/// 实际划动的总台数、每组划动的台数（`group_title` 为源分组名）。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ImportGroupsResult {
    pub created_groups: Vec<String>,
    pub moved: u64,
    pub per_group: Vec<SourceGroupCount>,
}

/// 播放地址（主/备/多协议，§9 `channel_endpoint`）。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ChannelEndpoint {
    pub id: i64,
    pub channel_id: i64,
    pub url: String,
    pub protocol: String,
    pub quality: Option<String>,
    pub is_primary: bool,
    pub priority: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ChannelGroup {
    pub id: i64,
    pub name: String,
    pub sort_weight: i32,
    pub icon: Option<String>,
    pub is_default: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CreateGroupRequest {
    pub name: String,
    pub sort_weight: Option<i32>,
    pub icon: Option<String>,
    pub is_default: Option<bool>,
}

/// M19e：分组 PATCH——只改提供的字段。
#[derive(Debug, Clone, Default, Serialize, Deserialize, utoipa::ToSchema)]
pub struct UpdateGroupRequest {
    pub name: Option<String>,
    pub sort_weight: Option<i32>,
    pub icon: Option<String>,
    pub is_default: Option<bool>,
}

/// 订阅源（§7.4 全部配置项）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OnMissing {
    Disable,
    Delete,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct PlaylistSource {
    pub id: i64,
    pub name: String,
    pub url: Option<String>,
    pub sync_interval_sec: i64,
    pub http_headers: serde_json::Value,
    pub epg_url: Option<String>,
    pub on_missing: OnMissing,
    pub auto_enable_new: bool,
    pub enabled: bool,
    pub last_sync_at: Option<DateTime<Utc>>,
    pub last_status: Option<String>,
    pub last_error: Option<String>,
    pub next_sync_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CreateSourceRequest {
    pub name: String,
    pub url: Option<String>,
    pub sync_interval_sec: Option<i64>,
    pub http_headers: Option<serde_json::Value>,
    pub epg_url: Option<String>,
    pub on_missing: Option<OnMissing>,
    pub auto_enable_new: Option<bool>,
    pub enabled: Option<bool>,
}

/// M19c：订阅源 PATCH——只改提供的字段（其余保持原值，先读后写）。
#[derive(Debug, Clone, Default, Serialize, Deserialize, utoipa::ToSchema)]
pub struct UpdateSourceRequest {
    pub name: Option<String>,
    pub url: Option<String>,
    pub sync_interval_sec: Option<i64>,
    pub http_headers: Option<serde_json::Value>,
    pub epg_url: Option<String>,
    pub on_missing: Option<OnMissing>,
    pub auto_enable_new: Option<bool>,
    pub enabled: Option<bool>,
}

/// 同步差异（§7.3：新增 / 元数据变更 / URL 变更 / 消失）。
/// 四个列表持久化时截断到 1000 条（v0.1.6：未截断时 54 万台的 `missing`
/// 写成 214MB 单行 JSON，一条 UPDATE 持写锁 72 秒，并发写等满
/// busy_timeout 后 500）；`*_total` 是截断前的真实总数，旧行 JSON
/// 无此字段时反序列化为 0，读取方（`get_sync_diff`）用列表长度回退补全。
#[derive(Debug, Clone, Default, Serialize, Deserialize, utoipa::ToSchema)]
pub struct SyncDiff {
    pub added: Vec<Channel>,
    pub metadata_changed: Vec<Channel>,
    pub url_changed: Vec<Channel>,
    pub missing: Vec<Channel>,
    #[serde(default)]
    pub added_total: u64,
    #[serde(default)]
    pub metadata_changed_total: u64,
    #[serde(default)]
    pub url_changed_total: u64,
    #[serde(default)]
    pub missing_total: u64,
}

/// 同步日志（§9 `sync_log`）。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct SyncLog {
    pub id: i64,
    pub source_id: i64,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub status: String,
    pub added: i64,
    pub updated: i64,
    pub removed: i64,
    pub error: Option<String>,
}

/// EPG 节目（§9 `epg_program`，XMLTV）。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct EpgProgram {
    pub id: i64,
    pub channel_id: i64,
    pub tvg_id: Option<String>,
    pub title: String,
    pub description: Option<String>,
    pub category: Option<String>,
    pub start_at: DateTime<Utc>,
    pub stop_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct EpgSource {
    pub id: i64,
    pub name: String,
    pub url: String,
    pub last_sync_at: Option<DateTime<Utc>>,
    pub last_status: Option<String>,
}

/// m-openapi：POST `/api/v1/admin/epg/sources` 入参（原先收 `Json<Value>`，
/// 手动取 `name`/`url`；现为 typed DTO，缺字段由 axum 拒 400，空串仍由
/// handler 判 422，与原校验一致）。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CreateEpgSourceRequest {
    pub name: String,
    pub url: String,
}

/// M19f：EPG 源 PATCH——只改提供的字段。
#[derive(Debug, Clone, Default, Serialize, Deserialize, utoipa::ToSchema)]
pub struct UpdateEpgSourceRequest {
    pub name: Option<String>,
    pub url: Option<String>,
}

/// m19：`epg_channel_map` 一行——某 EPG 源的某个 EPG 频道（`tvg_id`，即
/// XMLTV `<channel id>`）固定对应某个本台频道（`channel_id`）。
/// Worker 同步时优先按此映射落节目，不再走 tvg-id/名称猜测。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct EpgChannelMap {
    pub id: i64,
    pub epg_source_id: i64,
    pub tvg_id: Option<String>,
    pub channel_id: Option<i64>,
}

/// m19：PUT `/admin/epg/sources/{id}/maps` 入参——新建或改写一条映射。
/// `tvg_id` 为该 EPG 源内的 EPG 频道 id（XMLTV `<channel id>`）。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct UpsertEpgChannelMapRequest {
    pub tvg_id: String,
    pub channel_id: i64,
}

/// m18：POST `/admin/sources/paste` 入参——直接贴 M3U 文本导入。
/// `source_id` 给了就导入该源，否则按 `name`（缺省 `pasted.m3u`）新建源；
/// 与文件上传走同一解析器（`iptv_m3u::parse_m3u` / `parse_m3u_reader`
/// 共用 `M3uParser` 状态机）。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct PasteM3uRequest {
    pub content: String,
    pub source_id: Option<i64>,
    pub name: Option<String>,
    /// v0.1.17：骤降守卫放行确认（0 台或骤降时 `force=true` 才入库，
    /// 并写审计；缺省/ false 时拒绝）。
    #[serde(default)]
    pub force: Option<bool>,
}

// ---------------------------------------------------------------------------
// §4：门户会话、设备、播放
// ---------------------------------------------------------------------------

/// 门户会话（§9 `portal_session`）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortalSession {
    pub id: i64,
    pub user_id: i64,
    pub device_id: String,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// 在线设备行（§4.1：IP 脱敏后展示）。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct DeviceView {
    pub session_id: i64,
    pub device_id: String,
    /// 已脱敏，如 `192.168.***.**`。
    pub ip_masked: String,
    pub user_agent: Option<String>,
    pub last_heartbeat_at: DateTime<Utc>,
    pub is_current: bool,
}

/// v0.1.14 `GET /api/v1/me`：账号、积分与订阅信息。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct MeResponse {
    pub user: MeUser,
    pub plan: Option<MePlan>,
    /// 全部公开频道实际存在的分组（供频道页筛选，不是授权分组）。
    #[serde(default)]
    pub channel_groups: Vec<String>,
    /// 本人订阅 Token 明文；只在已登录本人的 `/me` 响应中出现。
    pub subscription_token: String,
    pub subscription_url: String,
    pub subscription_token_version: i64,
    pub points_balance: i64,
    pub points_cost_per_playback: i64,
    pub account_setup_required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct MeUser {
    pub id: i64,
    pub username: Option<String>,
    pub display_name: String,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub status: UserStatus,
    pub locale: String,
    pub theme: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub has_password: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct MePlan {
    pub name: String,
    pub expires_at: Option<DateTime<Utc>>,
}

/// v0.1.14：用户名或邮箱 + 密码登录。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct LoginRequest {
    pub identifier: String,
    pub password: String,
    #[serde(default)]
    pub remember_device: bool,
    #[serde(default)]
    pub device_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct LoginResponse {
    pub user_id: i64,
    pub username: Option<String>,
}

/// v0.1.14 自助注册：用户名与密码必填，显示名可选（默认用户名）。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RegisterRequest {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub phone: Option<String>,
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(default)]
    pub device_fingerprint: Option<String>,
}

/// 注册成功后服务端直接下发门户会话 Cookie，客户端进入 `/me`。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RegisterResponse {
    pub user_id: i64,
    pub username: String,
    pub portal_url: String,
    pub subscription_url: String,
    pub points_balance: i64,
}

/// 存量已登录用户补设用户名/密码。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct SetupAccountRequest {
    #[serde(default)]
    pub username: Option<String>,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ChangePasswordRequest {
    #[serde(default)]
    pub current_password: Option<String>,
    pub new_password: String,
}

/// 管理员重置用户密码。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ResetUserPasswordRequest {
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct MeSettingsPatch {
    pub display_name: Option<String>,
    pub locale: Option<String>,
    pub theme: Option<String>,
}

/// 播放会话（§6.2 `playback_session`）。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct PlaybackSession {
    pub id: i64,
    pub session_uid: String,
    pub user_id: i64,
    pub channel_id: i64,
    pub device_id: String,
    pub ip_address: Option<String>,
    pub quality: Option<String>,
    pub started_at: DateTime<Utc>,
    pub last_heartbeat_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub status: String,
    #[serde(default)]
    pub charged_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub charged_amount: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct PlaybackStartRequest {
    pub channel_id: i64,
    #[serde(default)]
    pub quality: Option<String>,
    #[serde(default)]
    pub device_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct PlaybackStartResponse {
    pub session_uid: String,
    /// 短时效 HMAC 播放地址（§6.4 / §8，默认 300s，上游真实地址不下发）。
    pub play_url: String,
    pub expires_in_sec: i64,
    /// 客户端心跳间隔（§6.3，读系统设置 `heartbeat_interval_sec`，默认 30s）。
    pub heartbeat_interval_sec: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct PlaybackHeartbeatRequest {
    pub session_uid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct PlaybackStopRequest {
    pub session_uid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct PlaybackEvent {
    pub id: i64,
    pub session_uid: String,
    pub user_id: i64,
    pub channel_id: i64,
    pub event_type: String,
    pub detail: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

// ---------------------------------------------------------------------------
// §5：管理后台 — 管理员、RBAC、审计、系统设置、仪表盘
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AdminRole {
    SuperAdmin,
    Operator,
    Support,
    Readonly,
}

impl AdminRole {
    /// §5.3 权限矩阵（服务端校验，前端仅做展示差异）。
    pub fn can_write_users(&self) -> bool {
        matches!(self, AdminRole::SuperAdmin | AdminRole::Operator)
    }
    pub fn can_write_channels(&self) -> bool {
        matches!(self, AdminRole::SuperAdmin | AdminRole::Operator)
    }
    pub fn can_write_sources(&self) -> bool {
        matches!(self, AdminRole::SuperAdmin)
    }
    pub fn can_read_sources(&self) -> bool {
        matches!(
            self,
            AdminRole::SuperAdmin | AdminRole::Operator | AdminRole::Readonly
        )
    }
    pub fn can_write_settings(&self) -> bool {
        matches!(self, AdminRole::SuperAdmin)
    }
    pub fn can_read_audit(&self) -> bool {
        matches!(self, AdminRole::SuperAdmin)
    }
    pub fn can_kick_session(&self) -> bool {
        matches!(
            self,
            AdminRole::SuperAdmin | AdminRole::Operator | AdminRole::Support
        )
    }
    /// H-2（v0.1.20）：用户 PII（邮箱/电话/备注/积分）明文读权限。
    /// Support/Readonly 只能看到脱敏后的用户行（handler 侧清字段），
    /// 不得借用户列表/详情批量导出 PII。
    pub fn can_read_user_pii(&self) -> bool {
        matches!(self, AdminRole::SuperAdmin | AdminRole::Operator)
    }
    /// H-2（v0.1.20）：上游地址明文读权限（频道端点 URL、订阅源/
    /// EPG 源 URL 与 http_headers，常含上游 token）。Support/
    /// Readonly 不可读：端点列表直接 403，源列表脱敏 URL/headers。
    pub fn can_read_upstream_urls(&self) -> bool {
        matches!(self, AdminRole::SuperAdmin | AdminRole::Operator)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AdminUser {
    pub id: i64,
    pub username: String,
    pub role: AdminRole,
    pub totp_enabled: bool,
    pub totp_required: bool,
    /// 是否已配给 TOTP 密钥（secret 非空）。未配给 + totp_required 时，
    /// 登录放行密码（视为配置未完成），由超管在后台配给，不得锁死账号。
    pub totp_provisioned: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AdminLoginRequest {
    pub username: String,
    pub password: String,
    pub totp_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CreateAdminRequest {
    pub username: String,
    pub password: String,
    pub role: AdminRole,
    pub totp_required: bool,
}

/// 建管理员的返回：totp_required 时服务端当场生成密钥，密钥/URI/二维码
/// 仅返回一次（调用方必须立即展示并让用户扫码配置，之后不再可取）。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CreateAdminResponse {
    pub admin: AdminUser,
    pub totp_secret: Option<String>,
    pub totp_uri: Option<String>,
    pub qr_png: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct UpdateAdminRequest {
    pub role: Option<AdminRole>,
    pub totp_required: Option<bool>,
}

/// 审计日志（§3.2：操作者、对象、变更前后快照，保留 180 天 §13）。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AuditLog {
    pub id: i64,
    pub actor: String,
    pub actor_role: Option<String>,
    pub action: String,
    pub object_type: String,
    pub object_id: String,
    pub before_json: Option<serde_json::Value>,
    pub after_json: Option<serde_json::Value>,
    pub ip_address: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// 系统设置（§3.2 全部键，见 `system_setting` 表与默认配置）。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct SystemSetting {
    pub key: String,
    pub value: serde_json::Value,
    pub updated_at: DateTime<Utc>,
}

/// m-openapi：PATCH `/api/v1/admin/settings` 入参——§3.2 的全部设置键
/// （见 `iptv_core::default_settings`），只传要改的键。值类型按各键
/// 的默认值类型；`extra` 收未知键，handler 仍按原行为报 422
/// （`unknown setting`），而不是静默丢弃。前端一次只改一个键
/// （`{ key: value }`），与本结构兼容。
#[derive(Debug, Clone, Default, Serialize, Deserialize, utoipa::ToSchema)]
pub struct UpdateSettingsRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat_interval_sec: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_timeout_sec: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub play_url_ttl_sec: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cdn_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_threshold_failed_syncs: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_locale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_locales: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub portal_session_ttl_days: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remember_device_ttl_days: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_retention_days: Option<i64>,
    /// v0.1.18（M1）日志保留天数（默认 90）；v0.1.19（M-N）补进
    /// DTO 并限幅 1–3650——此前只能经 extra 透传、写错无拦截，
    /// 0/负数在 worker 侧静默变成保留 1 天删日志。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_retention_days: Option<i64>,
    /// v0.1.10（问题 7）：是否允许公开自助注册（默认开）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_public_registration: Option<bool>,
    /// v0.1.11：新注册默认发分（默认 500；只有新注册给，存量不补）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_registration_points: Option<i64>,
    /// v0.1.11：每次播放消耗点数（默认 1；扣费时机 A：首个分片送达时扣）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub points_cost_per_playback: Option<i64>,
    /// 未知键（flatten）：只用于在 handler 里报 422，schema 上体现为
    /// additionalProperties。
    #[serde(default, flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// m22：文案覆盖（§12.8 `i18n_override` 表）。`key` 为点分逻辑 key
/// （如 `admin.settings`），`value` 为覆盖文案（可含 `{ $var }` 占位符，
/// 按调用方参数替换）；覆盖只作用于指定 key 与 locale。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct I18nOverride {
    pub id: i64,
    pub locale: String,
    pub key: String,
    pub value: String,
    pub updated_at: DateTime<Utc>,
}

/// m22：文案覆盖写请求（PUT `/api/v1/admin/i18n-overrides`）。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct UpsertI18nOverrideRequest {
    pub locale: String,
    pub key: String,
    pub value: String,
}

/// §5.2 `GET /api/v1/admin/stats/overview`。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct StatsOverview {
    pub online_users: i64,
    pub active_sessions: i64,
    pub total_channels: i64,
    pub available_channels: i64,
    pub total_users: i64,
    pub active_users: i64,
    pub last_sync_at: Option<DateTime<Utc>>,
    pub last_sync_status: Option<String>,
    pub alerts: Vec<String>,
}

/// 健康检查。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct HealthResponse {
    pub status: String,
    pub version: String,
    pub database: String,
}

/// M3U 上传解析报告（§7.2：逐条报错并汇总，异常行不得整批失败）。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct M3uImportReport {
    pub total_lines: usize,
    pub channels_parsed: usize,
    pub channels_imported: usize,
    pub errors: Vec<M3uLineError>,
}

/// M16：异步上传任务状态（§7.1 异步解析）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum UploadTaskStatus {
    Queued,
    Running,
    Done,
    Failed,
}

/// M16：异步上传任务进度（GET /api/v1/admin/upload-tasks/{id} 返回体）。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct UploadTaskProgress {
    pub task_id: String,
    pub status: UploadTaskStatus,
    pub filename: String,
    pub source_id: Option<i64>,
    pub total_lines: usize,
    pub channels_parsed: usize,
    pub channels_imported: usize,
    pub error_count: usize,
    pub error: Option<String>,
}

/// M16：POST /api/v1/admin/sources/upload 的即时返回体（只含任务 id）。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct UploadTaskCreated {
    pub task_id: String,
}

/// m-openapi：POST `/api/v1/admin/sources/upload` 的 multipart 表单描述
/// （仅 OpenAPI 文档用；handler 仍用 axum `Multipart` 提取器流式收文件）。
/// `file` 为 M3U 文件，`source_id` 给了就导入该源，否则按文件名新建源。
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct UploadM3uRequest {
    #[schema(format = Binary)]
    pub file: String,
    pub source_id: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct M3uLineError {
    pub line: usize,
    pub message: String,
}
