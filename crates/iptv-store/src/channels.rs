//! 频道（`channel` / `channel_endpoint`，开发文档 §7 / §9）。
//! `create_channel` 同步写 `channel_endpoint`（主/备地址，补充契约）。
// 作者: Passwd Word

use super::*;
use iptv_core::{content_hash, normalize_play_url};
use iptv_m3u::NormalizedChannel;
use std::collections::{HashMap, HashSet};

/// M-D：sqlx 0.8 不公开 `sqlx::any::AnyConnection`（只在 `pub(crate)
/// reexports` 里），用 `Database::Connection` 关联类型指代同一类型：
/// 事务连接与池连接都解引用到它，`upsert_channels_exec` 与两个 `_tx`
/// 辅助函数以它为执行器类型。
type AnyConn = <sqlx::Any as sqlx::Database>::Connection;

/// A32-L8：端点补丁（与旧端点在同一事务内合并，消除
/// handler 事务外读-改-写 lost-update）。`play_url=None`
/// 保留旧主地址；`backup_url=None` 保留旧备地址，
/// `Some(None)` 清除备地址，`Some(Some(u))` 设为 u。
#[derive(Debug, Clone, Default)]
pub struct EndpointPatch {
    pub play_url: Option<String>,
    pub backup_url: Option<Option<String>>,
}

/// A35-M3：订阅 M3U 生成用轻量频道投影（只含生成所需
/// 列，495k 台时内存远小于全字段 Channel）。
#[derive(Debug, Clone)]
pub struct SubscriptionChannel {
    pub id: i64,
    pub tvg_id: Option<String>,
    pub name: String,
    pub display_name: Option<String>,
    pub group_title: Option<String>,
}

pub(crate) fn row_to_channel(row: &AnyRow) -> anyhow::Result<Channel> {
    Ok(Channel {
        id: r_i64(row, "id")?,
        tvg_id: r_opt_string(row, "tvg_id")?,
        name: r_string(row, "name")?,
        display_name: r_opt_string(row, "display_name")?,
        logo_url: r_opt_string(row, "logo_url")?,
        group_title: r_opt_string(row, "group_title")?,
        language: r_opt_string(row, "language")?,
        country: r_opt_string(row, "country")?,
        source_id: r_opt_i64(row, "source_id")?,
        content_hash: r_opt_string(row, "content_hash")?,
        // 低25：未知 status 按 Disabled（与用户状态同口径，
        // 脏值不默认 Active 绕过公开/播放过滤）。
        status: match r_string(row, "status")?.as_str() {
            "active" => ChannelStatus::Active,
            _ => ChannelStatus::Disabled,
        },
        visibility: r_string(row, "visibility")?,
        sort_weight: clamp_i32(r_i64(row, "sort_weight")?),
        last_checked_at: r_opt_ts(row, "last_checked_at")?,
        last_available: r_opt_bool(row, "last_available")?,
        created_at: r_ts(row, "created_at")?,
        updated_at: r_ts(row, "updated_at")?,
    })
}

pub(crate) fn row_to_endpoint(row: &AnyRow) -> anyhow::Result<ChannelEndpoint> {
    Ok(ChannelEndpoint {
        id: r_i64(row, "id")?,
        channel_id: r_i64(row, "channel_id")?,
        url: r_string(row, "url")?,
        protocol: r_string(row, "protocol")?,
        quality: r_opt_string(row, "quality")?,
        is_primary: r_bool(row, "is_primary")?,
        priority: clamp_i32(r_i64(row, "priority")?),
    })
}

pub(crate) fn channel_status_str(s: &ChannelStatus) -> &'static str {
    match s {
        ChannelStatus::Active => "active",
        ChannelStatus::Disabled => "disabled",
    }
}

const CHANNEL_COLS: &str = "id, tvg_id, name, display_name, logo_url, group_title, language, country, source_id, content_hash, status, visibility, sort_weight, last_checked_at, last_available, created_at, updated_at";
const ENDPOINT_COLS: &str = "id, channel_id, url, protocol, quality, is_primary, priority";

/// v0.1.6 WAL 大库修复：`upsert_channels` 的单批次大小。整批一个事务
/// 在大库下持写锁数十秒，并发写等满 busy_timeout 后 500；改成每批
/// 一个短事务，批次间隙释放写锁（见 `upsert_channels` 文档）。
const UPSERT_BATCH_SIZE: usize = 1000;

/// v0.1.6 WAL 大库修复：`sync_diff` 持久化时每列表最多保留的条数。
/// 未截断时 54 万台的 `missing` 写成 214MB 单行 JSON，一条 UPDATE
/// 持写锁 72 秒，并发写等满 busy_timeout 后 500；截断后整行约 1.6MB，
/// 写锁毫秒级。真实总数记在 `SyncDiff` 的 `*_total` 字段里。
const SYNC_DIFF_LIST_CAP: usize = 1000;

/// 中6（v0.1.27）：快照瘦身行——判定只需 id/tvg/logo/
/// source/content_hash/status，旧版存整 Channel（含全部
/// 字符串字段）495k 台数百 MB 驻留。outcome 样本需要全量
/// Channel 时按 id 回查（样本上限 1000，见 apply 分支）。
#[derive(Clone)]
struct SnapChannel {
    id: i64,
    tvg_id: Option<String>,
    logo_url: Option<String>,
    source_id: Option<i64>,
    content_hash: Option<String>,
    status: ChannelStatus,
}

const SNAP_COLS: &str = "id, tvg_id, logo_url, source_id, content_hash, status";

fn row_to_snap(row: &AnyRow) -> anyhow::Result<SnapChannel> {
    Ok(SnapChannel {
        id: r_i64(row, "id")?,
        tvg_id: r_opt_string(row, "tvg_id")?,
        logo_url: r_opt_string(row, "logo_url")?,
        source_id: r_opt_i64(row, "source_id")?,
        content_hash: r_opt_string(row, "content_hash")?,
        status: match r_string(row, "status")?.as_str() {
            "active" => ChannelStatus::Active,
            _ => ChannelStatus::Disabled,
        },
    })
}

/// 中6：端点快照只留判定所需——主端点 id/url + 首端点 url
/// （旧版每频道全量端点 Vec<ChannelEndpoint>）。
#[derive(Default, Clone)]
struct SnapEndpoint {
    primary_id: Option<i64>,
    primary_url: Option<String>,
    first_url: Option<String>,
}

/// `upsert_channels` 的快照读结果：在事务外一次读出（WAL 下读不阻塞
/// 写），各批次共享；批次写入时随新行补登 `by_key` / `endpoints`。
struct UpsertSnapshot {
    /// 频道 arena：前 `existing_len` 条是本源现有频道，其后是
    /// 全局 tvg 匹配的他源/手工频道，批次新插入行追加在尾部。
    /// 中26：`by_key` 只存 arena 下标；中6：arena 存瘦身行、
    /// existing_keys 与 by_key 共用一份 Rc 键串。
    channels: Vec<SnapChannel>,
    existing_len: usize,
    existing_keys: Vec<std::sync::Arc<str>>,
    by_key: HashMap<std::sync::Arc<str>, usize>,
    endpoints: HashMap<i64, SnapEndpoint>,
    /// B42-L10：本源同键重复行（同 URL 无 tvg 等）的
    /// 后行 id——by_key 只留首行，重复行旧版永不更新
    /// 也不判 missing 僵尸常驻；apply_missing 把它们
    /// 按 on_missing 清理。
    duplicate_existing_ids: std::collections::HashSet<i64>,
}

/// 按 tvg_id（优先）或规范化主地址给频道定去重键（M16：原为闭包、
/// 借住 `endpoints` 导致循环内无法补登新插入行的端点，改成独立函数，
/// 供 `load_upsert_snapshot` 与 `apply_missing` 共用）。
/// B42-M2：tvg_id 去重键规范化。MySQL uq_channel_tvg
/// 是 unicode_ci：大小写/尾随空格/常见重音不敏感，
/// 字节精确键会让 abc->ABC 的同步误判新增、INSERT
/// 撞键走跨源跳过、existing 判 missing 被删/停用。
/// MySQL 下键按 ci 口径折叠（小写 + 去尾随空格 +
/// 拉丁重音剥离）；PG/SQLite 唯一索引字节精确，
/// 键保持原样不误合并。
fn tvg_key(dialect: Dialect, tvg: &str) -> String {
    if dialect != Dialect::MySql {
        return format!("tvg:{tvg}");
    }
    let folded: String = tvg
        .trim_end_matches(' ')
        .chars()
        .flat_map(|c| c.to_lowercase())
        .map(|c| match c {
            'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą' => 'a',
            'ç' | 'ć' | 'č' => 'c',
            'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => 'e',
            'ì' | 'í' | 'î' | 'ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' => 'i',
            'ñ' | 'ń' | 'ň' => 'n',
            'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ŏ' | 'ő' => 'o',
            'ù' | 'ú' | 'û' | 'ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => 'u',
            'ý' | 'ÿ' => 'y',
            other => other,
        })
        .collect();
    format!("tvg:{folded}")
}

fn key_of_existing(
    dialect: Dialect,
    ch: &SnapChannel,
    endpoints: &HashMap<i64, SnapEndpoint>,
) -> std::sync::Arc<str> {
    if let Some(t) = &ch.tvg_id {
        if !t.trim().is_empty() {
            return std::sync::Arc::from(tvg_key(dialect, t).as_str());
        }
    }
    let primary = endpoints
        .get(&ch.id)
        .and_then(|e| e.primary_url.as_deref().or(e.first_url.as_deref()));
    std::sync::Arc::from(
        format!(
            "url:{}",
            primary.map(normalize_play_url).unwrap_or_default()
        )
        .as_str(),
    )
}

/// outcome 样本回查全量 Channel（事务内，样本未满时才调）。
async fn fetch_channel_tx(
    conn: &mut AnyConn,
    dialect: Dialect,
    id: i64,
) -> anyhow::Result<Option<Channel>> {
    let row = sqlx::query(&ph(
        &format!("SELECT {CHANNEL_COLS} FROM channel WHERE id = ?"),
        dialect,
    ))
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?;
    row.map(|r| row_to_channel(&r)).transpose()
}

/// 协议判定（补充契约）：`.m3u8`→hls、`.mpd`→dash、`rtmp://`→rtmp、
/// `rtsp://`→rtsp，其余→hls；`req.protocol` 有值时优先。
pub(crate) fn protocol_for(url: &str, hint: Option<&str>) -> String {
    if let Some(h) = hint {
        let h = h.trim().to_lowercase();
        if !h.is_empty() {
            return h;
        }
    }
    let lower = url.to_lowercase();
    let base = lower.split(['?', '#']).next().unwrap_or(&lower);
    if base.ends_with(".m3u8") {
        "hls".to_string()
    } else if base.ends_with(".mpd") {
        "dash".to_string()
    } else if lower.starts_with("rtmp://") {
        "rtmp".to_string()
    } else if lower.starts_with("rtsp://") {
        "rtsp".to_string()
    } else {
        "hls".to_string()
    }
}

/// M-D（v0.1.6）：事务内取新行 id（`insert_id!` 的事务版）。
/// PG 用 `INSERT ... RETURNING id`；MySQL/SQLite 在同一事务连接上执行
/// INSERT 后取 `LAST_INSERT_ID()` / `last_insert_rowid()`（连接级函数，
/// 换连接会取错 id，因此这里直接在 `tx` 上执行，不经 `pool.acquire()`）。
macro_rules! insert_id_tx {
    ($tx:expr, $dialect:expr, $sql:literal, $($arg:expr),* $(,)?) => {{
        match $dialect {
            Dialect::Postgres => {
                sqlx::query_scalar::<_, i64>(&ph(
                    concat!($sql, " RETURNING id"),
                    $dialect,
                ))
                    $(.bind($arg))*
                    .fetch_one(&mut *$tx)
                    .await
                    .map_err(anyhow::Error::from)
            }
            _ => {
                sqlx::query($sql)
                    $(.bind($arg))*
                    .execute(&mut *$tx)
                    .await?;
                match $dialect {
                    Dialect::MySql => sqlx::query_scalar("SELECT LAST_INSERT_ID()")
                        .fetch_one(&mut *$tx)
                        .await
                        .map_err(anyhow::Error::from),
                    _ => sqlx::query_scalar("SELECT last_insert_rowid()")
                        .fetch_one(&mut *$tx)
                        .await
                        .map_err(anyhow::Error::from),
                }
            }
        }
    }};
}

/// M-D：`insert_endpoint` 的事务版（`upsert_channels` 内用；`create_channel`
/// 仍走池版 `Store::insert_endpoint`）。
async fn insert_endpoint_tx(
    conn: &mut AnyConn,
    dialect: Dialect,
    channel_id: i64,
    url: &str,
    protocol: &str,
    is_primary: bool,
    priority: i32,
) -> anyhow::Result<i64> {
    insert_id_tx!(
        conn,
        dialect,
        "INSERT INTO channel_endpoint (channel_id, url, protocol, quality, is_primary, priority) VALUES (?, ?, ?, ?, ?, ?)",
        channel_id,
        url,
        protocol,
        None::<String>,
        i64::from(is_primary),
        i64::from(priority)
    )
}

/// M-D：把一次同步的差异写进 V9 `sync_diff` 表（整行 JSON）。
/// 调用方须在短事务内调本函数（`save_sync_diff` 开事务）：差异与频道行
/// 不同提交——差异写失败不回滚已入库频道（见 `upsert_channels` ④）。
/// v0.1.20：改原生 upsert（同 M-E 的 settings/epg_channel_map
/// 写法）——旧「UPDATE 后按 rows_affected==0 决定 INSERT」在
/// MySQL 同值更新时 rows_affected=0，会误走 INSERT 撞主键被吞、
/// diff 陈旧；原生 upsert 同值/改值/首写一条语句全对。
async fn save_sync_diff_tx(
    conn: &mut AnyConn,
    dialect: Dialect,
    source_id: i64,
    diff: &SyncDiff,
    now: DateTime<Utc>,
) -> anyhow::Result<()> {
    let json = serde_json::to_string(diff)?;
    let sql = match dialect {
        Dialect::MySql => "INSERT INTO sync_diff (source_id, diff_json, updated_at) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE diff_json = VALUES(diff_json), updated_at = VALUES(updated_at)",
        _ => "INSERT INTO sync_diff (source_id, diff_json, updated_at) VALUES (?, ?, ?) ON CONFLICT(source_id) DO UPDATE SET diff_json = excluded.diff_json, updated_at = excluded.updated_at",
    };
    sqlx::query(&ph(sql, dialect))
        .bind(source_id)
        .bind(&json)
        .bind(epoch(now))
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// v0.1.20（批量 ID 上限）：`channel_ids` 分块大小——单条 SQL
/// 的 IN 绑定数有界（500），不超 SQLite/PG/MySQL 变量上限，
/// 单长写事务拆成多块短写。
const BATCH_ID_CHUNK: usize = 500;

/// v0.1.10（问题 5）：批量选择器的绑定值（`i64` 供 id/source_id 用，
/// `String` 供 group_title/LIKE 模式用；顺序与 SQL 里的 `?` 一致）。
#[derive(Clone)]
enum BatchBind {
    I(i64),
    S(String),
}

type AnyScalarQuery<'q> = sqlx::query::QueryScalar<'q, sqlx::Any, i64, sqlx::any::AnyArguments<'q>>;

fn bind_batch_filter_scalar<'q>(
    mut q: AnyScalarQuery<'q>,
    binds: Vec<BatchBind>,
) -> AnyScalarQuery<'q> {
    for b in binds {
        q = match b {
            BatchBind::I(v) => q.bind(v),
            BatchBind::S(v) => q.bind(v),
        };
    }
    q
}

/// B42-L11：删频道时同事务清引用——channel_group_map/
/// epg_channel_map/epg_program/channel_i18n 删行，
/// active 播放租约/会话结束（历史会话/事件保留）。
/// 调用方已锁 channel 行（锁序 channel→引用表）。
async fn delete_channel_refs_tx(
    conn: &mut AnyConn,
    dialect: Dialect,
    ids: &[i64],
) -> anyhow::Result<()> {
    if ids.is_empty() {
        return Ok(());
    }
    let now = epoch(Utc::now());
    for (table, col) in [
        ("channel_group_map", "channel_id"),
        ("epg_channel_map", "channel_id"),
        ("epg_program", "channel_id"),
        ("channel_i18n", "channel_id"),
    ] {
        let mut sql = format!("DELETE FROM {table} WHERE {col} IN (");
        push_in_list(&mut sql, "", ids.len());
        let sql = ph(&sql, dialect);
        let mut q = sqlx::query(&sql);
        for id in ids {
            q = q.bind(*id);
        }
        q.execute(&mut *conn).await?;
    }
    let mut sql = String::from(
        "UPDATE playback_lease SET status = 'ended', ended_at = ?, updated_at = ? WHERE status = 'active' AND channel_id IN (",
    );
    push_in_list(&mut sql, "", ids.len());
    let sql = ph(&sql, dialect);
    let mut q = sqlx::query(&sql).bind(now).bind(now);
    for id in ids {
        q = q.bind(*id);
    }
    q.execute(&mut *conn).await?;
    let mut sql = String::from(
        "UPDATE playback_session SET status = 'ended', ended_at = ? WHERE status = 'active' AND channel_id IN (",
    );
    push_in_list(&mut sql, "", ids.len());
    let sql = ph(&sql, dialect);
    let mut q = sqlx::query(&sql).bind(now);
    for id in ids {
        q = q.bind(*id);
    }
    q.execute(&mut *conn).await?;
    Ok(())
}

/// v0.1.10（问题 5）：批量选择器的 WHERE 片段——`channel_ids` 非空时
/// 按 id 列表（指定某台，可跨页勾选），否则按过滤器（`group_title` 指定
/// 某个分组、`source_id` 限定某源、`q` 关键词，与 `list_channels` 同款
/// LIKE）。返回片段与绑定值（顺序与 `?` 一致）。
/// 注意：调用方必须保证至少一个选择器非空；全空时返回的 `1 = 1` 会匹配
/// 全表，`batch_move/delete_channels` 会先拦下（见各自的守卫）。
fn batch_filter_sql(
    dialect: Dialect,
    ids: &[i64],
    group: &Option<String>,
    source_id: &Option<i64>,
    q: &Option<String>,
) -> (String, Vec<BatchBind>) {
    let mut sql = String::from("1 = 1");
    let mut binds = Vec::new();
    if !ids.is_empty() {
        push_in_list(&mut sql, " AND id IN (", ids.len());
        for id in ids {
            binds.push(BatchBind::I(*id));
        }
        // B-L6：ids 与过滤器同时给出时两者都生效（更新时
        // 复核选择器，物化后已改组的频道不再被搬）。
    }
    if let Some(g) = group.as_ref().filter(|g| !g.trim().is_empty()) {
        // B42-L9：MySQL ci 下按组批量会连带大小写变体
        // 组，与级联 BINARY 口径不一致——强制字节精确。
        // B44-M2：双条件，ci 等值先走 idx_channel_group
        // 收窄，纯 BINARY 快照扫描全表扫 channel。
        if dialect == Dialect::MySql {
            sql.push_str(" AND group_title = ? AND BINARY group_title = BINARY ?");
            binds.push(BatchBind::S(g.clone()));
        } else {
            sql.push_str(" AND group_title = ?");
        }
        binds.push(BatchBind::S(g.clone()));
    }
    if let Some(sid) = source_id {
        sql.push_str(" AND source_id = ?");
        binds.push(BatchBind::I(*sid));
    }
    if let Some(pat) = like_pattern(q) {
        sql.push_str(&format!(
            " AND ({} OR {})",
            like_condition(dialect, "name"),
            like_condition(dialect, "tvg_id")
        ));
        binds.push(BatchBind::S(pat.clone()));
        binds.push(BatchBind::S(pat));
    }
    (sql, binds)
}

/// v0.1.20：批量 ID 分块——空列表返回一块空切片（走过滤器
/// 选择器单语句），非空按 `BATCH_ID_CHUNK` 切分逐块执行。
impl Store {
    pub async fn create_channel(&self, req: &CreateChannelRequest) -> anyhow::Result<Channel> {
        // B44-M1：锚行锁等待超时/死锁有界重试（旧版无
        // 重试，排队超 lock_timeout 直接 500；事务整批
        // 回滚后重跑不建重复台）。
        // B45-L10：重试 3→8 次——单次锁等待约 15 秒，
        // 持锚行大批 upsert 超 45 秒时旧版排队写者
        // 仍 500；8 次总等待约 120 秒量级。
        let mut last_err = None;
        for attempt in 0..8 {
            match self.create_channel_once(req).await {
                Ok(v) => return Ok(v),
                Err(e) if attempt < 7 && is_deadlock_error(&e) && !is_commit_uncertain(&e) => {
                    last_err = Some(e);
                    tokio::time::sleep(deadlock_backoff(attempt as u64)).await;
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("create_channel retry exhausted")))
    }

    async fn create_channel_once(&self, req: &CreateChannelRequest) -> anyhow::Result<Channel> {
        let now = Utc::now();
        let visibility = req
            .visibility
            .clone()
            .unwrap_or_else(|| "public".to_string());
        // 中22：频道行 + 主/备端点同事务——端点写失败不留
        // 无播放地址的孤儿频道。
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            // B42-M4：锚行首锁 + group_title pending
            // 重定向（改名窗口内新建 old 名频道落 new 名）。
            let effective_group = match &req.group_title {
                Some(title) => Some(
                    self.resolve_group_title_conn(&mut tx, title).await?,
                ),
                None => None,
            };
            let id = insert_id_tx!(
                tx,
                self.dialect,
                "INSERT INTO channel (tvg_id, name, display_name, logo_url, group_title, language, country, source_id, content_hash, status, visibility, sort_weight, last_checked_at, last_available, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                req.tvg_id.clone(),
                &req.name,
                req.display_name.clone(),
                req.logo_url.clone(),
                effective_group,
                req.language.clone(),
                req.country.clone(),
                None::<i64>,
                None::<String>,
                "active",
                visibility,
                i64::from(req.sort_weight.unwrap_or(0)),
                None::<i64>,
                None::<i64>,
                epoch(now),
                epoch(now)
            )?;
            let proto = protocol_for(&req.play_url, req.protocol.as_deref());
            insert_endpoint_tx(&mut tx, self.dialect, id, &req.play_url, &proto, true, 0)
                .await?;
            if let Some(backup) = &req.backup_url {
                if !backup.trim().is_empty() && backup != &req.play_url {
                    let bproto = protocol_for(backup, req.protocol.as_deref());
                    insert_endpoint_tx(&mut tx, self.dialect, id, backup, &bproto, false, 1)
                        .await?;
                }
            }
            // B44-L5：事务内回读随提交返回——旧版提交后
            // 另查，并发删除间隙成功却报回查失败、诱发
            // 重试建重复台。
            let row = sqlx::query(&ph(
                &format!("SELECT {CHANNEL_COLS} FROM channel WHERE id = ?"),
                self.dialect,
            ))
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
            row_to_channel(&row)
        }
        .await;
        match result {
            Ok(ch) => {
                // B45-L3：commit 错误标不确定不重试，
                // 防已落库时重跑建重复台。
                tx.commit()
                    .await
                    .map_err(|e| commit_uncertain("create_channel", e))?;
                Ok(ch)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    pub async fn get_channel(&self, id: i64) -> anyhow::Result<Option<Channel>> {
        let row = sqlx::query(&ph(
            &format!("SELECT {CHANNEL_COLS} FROM channel WHERE id = ?"),
            self.dialect,
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| row_to_channel(&r)).transpose()
    }

    pub async fn list_channels(
        &self,
        q: &PageQuery,
        group: Option<&str>,
        status: Option<ChannelStatus>,
    ) -> anyhow::Result<Paged<Channel>> {
        let (limit, offset) = page_bounds(q);
        let pat = like_pattern(&q.q);
        // 不用 sqlx::QueryBuilder：Any 的 push_bind 在 PG 下仍写 `?`
        // （见 lib.rs `ph`），这里手拼字符串 + `ph()` + 按顺序 `.bind()`。
        let mut count_sql = String::from("SELECT COUNT(*) FROM channel WHERE 1 = 1");
        let mut list_sql = format!("SELECT {CHANNEL_COLS} FROM channel WHERE 1 = 1");
        if group.is_some() {
            count_sql.push_str(" AND group_title = ?");
            list_sql.push_str(" AND group_title = ?");
        }
        if status.is_some() {
            count_sql.push_str(" AND status = ?");
            list_sql.push_str(" AND status = ?");
        }
        if pat.is_some() {
            let cond = format!(
                " AND ({} OR {})",
                like_condition(self.dialect, "name"),
                like_condition(self.dialect, "tvg_id")
            );
            count_sql.push_str(&cond);
            list_sql.push_str(&cond);
        }
        let count_sql = ph(&count_sql, self.dialect);
        let mut cq = sqlx::query_scalar::<_, i64>(&count_sql);
        if let Some(g) = group {
            cq = cq.bind(g);
        }
        if let Some(s) = &status {
            cq = cq.bind(channel_status_str(s));
        }
        if let Some(p) = &pat {
            cq = cq.bind(p).bind(p);
        }
        let total: i64 = cq.fetch_one(&self.pool).await?;
        list_sql.push_str(" ORDER BY sort_weight DESC, id ASC LIMIT ? OFFSET ?");
        let list_sql = ph(&list_sql, self.dialect);
        let mut lq = sqlx::query(&list_sql);
        if let Some(g) = group {
            lq = lq.bind(g);
        }
        if let Some(s) = &status {
            lq = lq.bind(channel_status_str(s));
        }
        if let Some(p) = &pat {
            lq = lq.bind(p).bind(p);
        }
        let rows = lq.bind(limit).bind(offset).fetch_all(&self.pool).await?;
        let mut items = Vec::with_capacity(rows.len());
        for r in &rows {
            items.push(row_to_channel(r)?);
        }
        Ok(Paged {
            items,
            total: clamp_u64(total),
            page: q.page.max(1),
            page_size: q.page_size.clamp(1, 100),
        })
    }

    /// C37-M3 真条件写回：仅当频道当前 `logo_url` 仍等于
    /// 转存源直链（trim 后字节精确）时才换成转存地址，
    /// 单条 UPDATE 原子判定——转存期间管理员改了台标/
    /// 已被其他路径转存者不被盖回（旧版 worker 先查后
    /// 无条件更新，复核与更新之间有竞态窗）。批量分块
    /// 500 id 一条语句，大组写回不再逐 id 往返。返回
    /// 实际更新行数（MySQL 同值更新计 0，调用方只用
    /// 于单 id 场景判是否写回，批量场景不以此判失败）。
    pub async fn update_channel_logo_urls_if_current(
        &self,
        ids: &[i64],
        expected_logo_url: &str,
        new_logo_url: &str,
    ) -> anyhow::Result<u64> {
        if ids.is_empty() {
            return Ok(0);
        }
        // MySQL ci 排序规则下 `=` 大小写不敏感，BINARY
        // 强制字节精确（与 plans 组名比较同口径）。
        let cond = match self.dialect {
            Dialect::MySql => "BINARY TRIM(logo_url) = BINARY ?",
            _ => "TRIM(logo_url) = ?",
        };
        let mut total: u64 = 0;
        for chunk in ids.chunks(500) {
            let marks = vec!["?"; chunk.len()].join(",");
            let sql = format!(
                "UPDATE channel SET logo_url = ?, updated_at = ? WHERE {cond} AND id IN ({marks})"
            );
            let sql = ph(&sql, self.dialect);
            let mut q = sqlx::query(&sql)
                .bind(new_logo_url)
                .bind(epoch(Utc::now()))
                .bind(expected_logo_url);
            for id in chunk {
                q = q.bind(id);
            }
            total += q.execute(&self.pool).await?.rows_affected();
        }
        Ok(total)
    }

    /// 只改提供的字段（M-D，v0.1.6：PATCH 是读-改-写，旧的全行 UPDATE 会把
    /// 并发 upsert 刚写入的其他列用读到的旧值盖回去，造成丢失更新；现只
    /// SET 请求里 `Some` 的列，`sort_weight`/`display_name` 这类 upsert 不碰
    /// 的列在导入期间 PATCH 后仍在。未提供任何字段时不写库，直接回查。
    pub async fn update_channel(
        &self,
        id: i64,
        req: &UpdateChannelRequest,
    ) -> anyhow::Result<Option<Channel>> {
        // B42-M4：事务内锚行首锁（改 group_title 时）+
        // 频道行锁，group_title 按 pending 重定向；
        // 旧版无事务直写，改名窗口内搬入 old 名留孤儿。
        let mut last_err = None;
        for attempt in 0..3 {
            match self.update_channel_once(id, req).await {
                Ok(v) => return Ok(v),
                Err(e) if attempt < 2 && is_deadlock_error(&e) && !is_commit_uncertain(&e) => {
                    last_err = Some(e);
                    tokio::time::sleep(deadlock_backoff(attempt as u64)).await;
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("update_channel retry exhausted")))
    }

    async fn update_channel_once(
        &self,
        id: i64,
        req: &UpdateChannelRequest,
    ) -> anyhow::Result<Option<Channel>> {
        let now = Utc::now();
        let mut sets: Vec<&str> = Vec::new();
        if req.tvg_id.is_some() {
            sets.push("tvg_id = ?");
        }
        if req.name.is_some() {
            sets.push("name = ?");
        }
        if req.display_name.is_some() {
            sets.push("display_name = ?");
        }
        if req.logo_url.is_some() {
            sets.push("logo_url = ?");
        }
        if req.group_title.is_some() {
            sets.push("group_title = ?");
        }
        if req.status.is_some() {
            sets.push("status = ?");
        }
        if req.visibility.is_some() {
            sets.push("visibility = ?");
        }
        if req.sort_weight.is_some() {
            sets.push("sort_weight = ?");
        }
        if sets.is_empty() {
            return self.get_channel(id).await;
        }
        sets.push("updated_at = ?");
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            let effective_group = match &req.group_title {
                Some(title) => Some(self.resolve_group_title_conn(&mut tx, title).await?),
                None => None,
            };
            let exists: Option<i64> = sqlx::query_scalar(&ph(
                &format!(
                    "SELECT id FROM channel WHERE id = ?{}",
                    for_update(self.dialect)
                ),
                self.dialect,
            ))
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
            if exists.is_none() {
                return Ok::<Option<Channel>, anyhow::Error>(None);
            }
            let sql = format!("UPDATE channel SET {} WHERE id = ?", sets.join(", "));
            let sql = ph(&sql, self.dialect);
            let mut q = sqlx::query(&sql);
            if let Some(v) = &req.tvg_id {
                q = q.bind(v.clone());
            }
            if let Some(v) = &req.name {
                q = q.bind(v.clone());
            }
            if let Some(v) = &req.display_name {
                q = q.bind(v.clone());
            }
            if let Some(v) = &req.logo_url {
                q = q.bind(v.clone());
            }
            if let Some(v) = &effective_group {
                q = q.bind(v.clone());
            }
            if let Some(v) = &req.status {
                q = q.bind(channel_status_str(v));
            }
            if let Some(v) = &req.visibility {
                q = q.bind(v.clone());
            }
            if let Some(v) = req.sort_weight {
                q = q.bind(i64::from(v));
            }
            q.bind(epoch(now)).bind(id).execute(&mut *tx).await?;
            // B45-L5：事务内回读随提交返回——旧版
            // 提交后另查，并发删台时成功却误 404。
            let row = sqlx::query(&ph(
                &format!("SELECT {CHANNEL_COLS} FROM channel WHERE id = ?"),
                self.dialect,
            ))
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
            Ok::<Option<Channel>, anyhow::Error>(Some(row_to_channel(&row)?))
        }
        .await;
        match result {
            Ok(Some(ch)) => {
                tx.commit()
                    .await
                    .map_err(|e| commit_uncertain("update_channel", e))?;
                Ok(Some(ch))
            }
            Ok(None) => {
                let _ = tx.rollback().await;
                Ok(None)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    /// A-L8（v0.1.31 审计）：频道字段 + 端点替换同事务——
    /// 旧版 API 先 update_channel 再 replace endpoints，
    /// 第二步失败留半更新。endpoints=None 只改字段。
    pub async fn update_channel_with_endpoints(
        &self,
        id: i64,
        req: &UpdateChannelRequest,
        endpoints: Option<EndpointPatch>,
    ) -> anyhow::Result<Option<Channel>> {
        // B32-M5：死锁有界重试（锁序统一 channel→endpoint，
        // 见 delete_channel；极端交错仍可能死锁）。
        let mut last_err = None;
        for attempt in 0..3 {
            match self
                .update_channel_with_endpoints_once(id, req, endpoints.clone())
                .await
            {
                Ok(v) => return Ok(v),
                Err(e) if attempt < 2 && is_deadlock_error(&e) && !is_commit_uncertain(&e) => {
                    last_err = Some(e);
                    tokio::time::sleep(deadlock_backoff(attempt as u64)).await;
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("update_channel retry exhausted")))
    }

    async fn update_channel_with_endpoints_once(
        &self,
        id: i64,
        req: &UpdateChannelRequest,
        endpoints: Option<EndpointPatch>,
    ) -> anyhow::Result<Option<Channel>> {
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            // B42-M4：锚行首锁 + group_title 重定向
            // （锁序锚行→channel 行，与 batch 一致）。
            let effective_group = match &req.group_title {
                Some(title) => Some(self.resolve_group_title_conn(&mut tx, title).await?),
                None => None,
            };
            let exists: Option<i64> = sqlx::query_scalar(&ph(
                &format!(
                    "SELECT id FROM channel WHERE id = ?{}",
                    for_update(self.dialect)
                ),
                self.dialect,
            ))
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
            if exists.is_none() {
                return Ok::<Option<Channel>, anyhow::Error>(None);
            }
            let now = Utc::now();
            let mut sets: Vec<&str> = Vec::new();
            if req.tvg_id.is_some() {
                sets.push("tvg_id = ?");
            }
            if req.name.is_some() {
                sets.push("name = ?");
            }
            if req.display_name.is_some() {
                sets.push("display_name = ?");
            }
            if req.logo_url.is_some() {
                sets.push("logo_url = ?");
            }
            if req.group_title.is_some() {
                sets.push("group_title = ?");
            }
            if req.status.is_some() {
                sets.push("status = ?");
            }
            if req.visibility.is_some() {
                sets.push("visibility = ?");
            }
            if req.sort_weight.is_some() {
                sets.push("sort_weight = ?");
            }
            if !sets.is_empty() {
                sets.push("updated_at = ?");
                let sql = format!("UPDATE channel SET {} WHERE id = ?", sets.join(", "));
                let sql = ph(&sql, self.dialect);
                let mut q = sqlx::query(&sql);
                if let Some(v) = &req.tvg_id {
                    q = q.bind(v.clone());
                }
                if let Some(v) = &req.name {
                    q = q.bind(v.clone());
                }
                if let Some(v) = &req.display_name {
                    q = q.bind(v.clone());
                }
                if let Some(v) = &req.logo_url {
                    q = q.bind(v.clone());
                }
                if let Some(v) = &effective_group {
                    q = q.bind(v.clone());
                }
                if let Some(v) = &req.status {
                    q = q.bind(channel_status_str(v));
                }
                if let Some(v) = &req.visibility {
                    q = q.bind(v.clone());
                }
                if let Some(v) = req.sort_weight {
                    q = q.bind(i64::from(v));
                }
                q.bind(epoch(now)).bind(id).execute(&mut *tx).await?;
            }
            if let Some(patch) = endpoints {
                // A32-L8：旧端点在事务内（channel 行已锁）读
                // 取合并，并发编辑不再互相覆盖；备地址与主
                // 地址相同/无主地址时显式报错，不再静默不存。
                let old_rows = sqlx::query(&ph(
                    &format!(
                        "SELECT {ENDPOINT_COLS} FROM channel_endpoint WHERE channel_id = ? ORDER BY priority ASC, id ASC LIMIT 100"
                    ),
                    self.dialect,
                ))
                .bind(id)
                .fetch_all(&mut *tx)
                .await?;
                let old_eps: Vec<ChannelEndpoint> = old_rows
                    .iter()
                    .map(row_to_endpoint)
                    .collect::<anyhow::Result<Vec<_>>>()?;
                let old_primary = old_eps
                    .iter()
                    .find(|e| e.is_primary)
                    .or_else(|| old_eps.first())
                    .map(|e| e.url.clone());
                let old_backup = old_eps
                    .iter()
                    .find(|e| !e.is_primary)
                    .map(|e| e.url.clone());
                let play_url = patch
                    .play_url
                    .map(|u| u.trim().to_string())
                    .filter(|u| !u.is_empty())
                    .or(old_primary)
                    .ok_or_else(|| {
                        anyhow::anyhow!("validation: play_url required (channel has no primary endpoint)")
                    })?;
                let backup_url = match patch.backup_url {
                    Some(b) => b.map(|u| u.trim().to_string()).filter(|u| !u.is_empty()),
                    None => old_backup,
                };
                if backup_url.as_deref() == Some(play_url.as_str()) {
                    anyhow::bail!("validation: backup_url must differ from play_url");
                }
                sqlx::query(&ph(
                    "DELETE FROM channel_endpoint WHERE channel_id = ?",
                    self.dialect,
                ))
                .bind(id)
                .execute(&mut *tx)
                .await?;
                let proto = protocol_for(&play_url, None);
                insert_endpoint_tx(&mut tx, self.dialect, id, &play_url, &proto, true, 0).await?;
                if let Some(backup) = &backup_url {
                    let bproto = protocol_for(backup, None);
                    insert_endpoint_tx(&mut tx, self.dialect, id, backup, &bproto, false, 1)
                        .await?;
                }
            }
            // B45-L5：事务内回读随提交返回（同
            // update_channel）。
            let row = sqlx::query(&ph(
                &format!("SELECT {CHANNEL_COLS} FROM channel WHERE id = ?"),
                self.dialect,
            ))
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
            Ok::<Option<Channel>, anyhow::Error>(Some(row_to_channel(&row)?))
        }
        .await;
        match result {
            Ok(Some(ch)) => {
                tx.commit()
                    .await
                    .map_err(|e| commit_uncertain("update_channel", e))?;
                Ok(Some(ch))
            }
            Ok(None) => {
                let _ = tx.rollback().await;
                Ok(None)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    pub async fn delete_channel(&self, id: i64) -> anyhow::Result<bool> {
        // B32-M5：死锁有界重试。
        let mut last_err = None;
        for attempt in 0..3 {
            match self.delete_channel_once(id).await {
                Ok(v) => return Ok(v),
                Err(e) if attempt < 2 && is_deadlock_error(&e) && !is_commit_uncertain(&e) => {
                    last_err = Some(e);
                    tokio::time::sleep(deadlock_backoff(attempt as u64)).await;
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("delete_channel retry exhausted")))
    }

    async fn delete_channel_once(&self, id: i64) -> anyhow::Result<bool> {
        // 中22：端点 + 频道同事务。B32-M5 锁序统一：
        // 先锁 channel 行再删 endpoint（与编辑路径同序，
        // 旧版 endpoint→channel 与编辑反序可死锁）。
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            let exists: Option<i64> = sqlx::query_scalar(&ph(
                &format!(
                    "SELECT id FROM channel WHERE id = ?{}",
                    for_update(self.dialect)
                ),
                self.dialect,
            ))
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
            if exists.is_none() {
                return Ok::<bool, anyhow::Error>(false);
            }
            sqlx::query(&ph(
                "DELETE FROM channel_endpoint WHERE channel_id = ?",
                self.dialect,
            ))
            .bind(id)
            .execute(&mut *tx)
            .await?;
            delete_channel_refs_tx(&mut tx, self.dialect, &[id]).await?;
            let n = sqlx::query(&ph("DELETE FROM channel WHERE id = ?", self.dialect))
                .bind(id)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            Ok::<bool, anyhow::Error>(n > 0)
        }
        .await;
        match result {
            Ok(v) => {
                tx.commit()
                    .await
                    .map_err(|e| commit_uncertain("delete_channel", e))?;
                Ok(v)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    /// v0.1.10（问题 5）：某订阅源里 distinct 的 `group-title` 及每组台数
    ///（从已入库的该源频道统计；未分组（NULL/空串）的不算一组，不出现）。
    /// 按台数降序、同台数按组名升序。
    pub async fn list_source_groups(
        &self,
        source_id: i64,
    ) -> anyhow::Result<Vec<SourceGroupCount>> {
        // B44-M2/L7：单语句 GROUP BY 全量后内存排序——
        // 旧版 BINARY 游标每页 1000 组都全表扫+分组
        // （BINARY 表达式废 idx_channel_group），组多时
        // N 页 N 次全扫；单语句一次扫描（source_id 走
        // idx_channel_source 收窄）且天然单快照、不漏
        // 不重。MAX(group_title) 满足 MySQL
        // ONLY_FULL_GROUP_BY（BINARY 分组内值字节
        // 一致，MAX 不改变结果）。
        let group_by = if self.dialect == Dialect::MySql {
            "BINARY group_title"
        } else {
            "group_title"
        };
        let raw = format!(
            "SELECT MAX(group_title) AS group_title, COUNT(*) AS n FROM channel WHERE source_id = ? AND group_title IS NOT NULL AND group_title <> '' GROUP BY {group_by}"
        );
        let rows = sqlx::query(&ph(&raw, self.dialect))
            .bind(source_id)
            .fetch_all(&self.pool)
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            out.push(SourceGroupCount {
                group_title: r_string(r, "group_title")?,
                count: clamp_u64(r_i64(r, "n")?),
            });
        }
        out.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then_with(|| a.group_title.cmp(&b.group_title))
        });
        Ok(out)
    }

    /// v0.1.10（问题 5）：把一批频道划到目标分组。选择器二选一——
    /// `channel_ids`（指定某台，可跨页勾选）或过滤器（`group_title` 指定
    /// 某个分组、`source_id` 限定某源、`q` 关键词，与列表查询同款 LIKE）；
    /// 过滤器在服务端执行（7000+ 台、100/页，只处理当前页不够）。
    /// 调用方保证至少一个选择器非空且 `target_group` 非空（API 层校验）。
    pub async fn batch_move_channels(&self, req: &BatchMoveChannelsRequest) -> anyhow::Result<u64> {
        // B42-L19：store 层守卫 target_group 非空。
        if req.target_group.trim().is_empty() {
            anyhow::bail!("target_group must not be empty");
        }
        if req.channel_ids.is_empty()
            && req.group_title.as_ref().is_none_or(|g| g.trim().is_empty())
            && req.source_id.is_none()
            && req.q.as_ref().is_none_or(|v| v.trim().is_empty())
        {
            anyhow::bail!("validation: batch selector required");
        }
        // v0.1.20：ID 列表上限（handler 已 422，这里 store 层兜底）
        // + 分块执行；过滤器选择器服务端单语句执行、不拼 ID。
        if req.channel_ids.len() > MAX_BATCH_CHANNEL_IDS {
            anyhow::bail!(
                "validation: channel_ids exceeds limit {MAX_BATCH_CHANNEL_IDS}; use group/source/keyword selector"
            );
        }
        // B-L6（v0.1.31 审计）：过滤器选择器按页流式处理
        // （旧版全量物化 id 集，495k 台一份大 Vec；且选择器
        // 陈旧——物化后频道改组仍被搬、计数虚报）。现在每页
        // 5000 id 立即分块更新，更新 WHERE 带原过滤器复核，
        // 计数以事务内复核命中为准。max_id 封顶防执行期间
        // 新建频道被卷入。
        // B37-M4：显式 id 与 batch_delete 对齐——同时给的
        // 过滤器作交集复核（旧版丢弃过滤器，调用方以为
        // 交集语义时会误搬组外频道）；id 去重排序 +
        // max_id 封顶（执行前不存在的未来 id 不卷入，
        // id 复用的新行若 id 超过启动时 max_id 亦排除）。
        // B37-L9：过滤器选择器在只读快照内分页选 id
        // （执行期间移入选择器的频道不被卷入、移出的由
        // 块内复核排除）；部分应用时错误注明已搬数。
        let max_id: i64 = sqlx::query_scalar("SELECT COALESCE(MAX(id), 0) FROM channel")
            .fetch_one(&self.pool)
            .await?;
        let mut affected: u64 = 0;
        macro_rules! move_chunk {
            ($ids:expr) => {{
                match self
                    .batch_move_chunk(req, $ids, &req.group_title, &req.source_id, &req.q)
                    .await
                {
                    Ok(n) => affected += n,
                    Err(e) => {
                        if affected > 0 {
                            return Err(anyhow::anyhow!(
                                "batch_move partially applied: {affected} channels moved before error: {e:#}"
                            ));
                        }
                        return Err(e);
                    }
                }
            }};
        }
        if !req.channel_ids.is_empty() {
            let mut ids: Vec<i64> = req
                .channel_ids
                .iter()
                .copied()
                .filter(|id| *id <= max_id)
                .collect();
            ids.sort_unstable();
            ids.dedup();
            for chunk in ids.chunks(BATCH_ID_CHUNK) {
                move_chunk!(chunk);
            }
            return Ok(affected);
        }
        let (where_sql, binds) =
            batch_filter_sql(self.dialect, &[], &req.group_title, &req.source_id, &req.q);
        // B42-M3：快照+块事务双连接，限 2 路防 5 路
        // 并发自死锁（见 Store::batch_filter_semaphore）。
        // B44-L1：排队有界——第 3 路起旧版无限等持
        // HTTP 请求；60 秒拿不到许可明确报错重试，
        // 不再靠网关/客户端超时断开。
        let _batch_permit = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            self.batch_filter_semaphore.acquire(),
        )
        .await
        .map_err(|_| {
            anyhow::anyhow!("{BATCH_BUSY_MARKER}too many concurrent batch operations, retry later")
        })?
        .map_err(|_| anyhow::anyhow!("batch semaphore closed"))?;
        let mut snapshot = self.begin_read_snapshot().await?;
        let mut after: i64 = i64::MIN; // B42-L20：id<=0 行不漏
        let scan_result: anyhow::Result<()> = async {
            loop {
                let raw = format!(
                    "SELECT id FROM channel WHERE {where_sql} AND id > ? AND id <= ? ORDER BY id ASC LIMIT 5000"
                );
                let sql = ph(&raw, self.dialect);
                let mut q = sqlx::query_scalar::<_, i64>(&sql);
                q = bind_batch_filter_scalar(q, binds.clone());
                let page: Vec<i64> = q
                    .bind(after)
                    .bind(max_id)
                    .fetch_all(&mut **snapshot)
                    .await?;
                if page.is_empty() {
                    break;
                }
                after = *page.last().unwrap();
                let page_len = page.len();
                for ids in page.chunks(BATCH_ID_CHUNK) {
                    move_chunk!(ids);
                }
                if page_len < 5000 {
                    break;
                }
            }
            Ok(())
        }
        .await;
        self.end_read_snapshot(snapshot).await;
        scan_result?;
        Ok(affected)
    }

    /// batch_move 单块：事务内 COUNT 复核命中（带过滤器）
    /// 后 UPDATE，计数以命中为准（MySQL 同值更新计 0 的
    /// 少报由此避免，中25）。
    async fn batch_move_chunk(
        &self,
        req: &BatchMoveChannelsRequest,
        ids: &[i64],
        group_title: &Option<String>,
        source_id: &Option<i64>,
        q: &Option<String>,
    ) -> anyhow::Result<u64> {
        // B32-L3：事务内 SELECT ... FOR UPDATE 锁住命中行
        // 后按 id 更新，计数精确（旧版 COUNT 后 UPDATE，
        // 间隙并发改组使计数与实际搬移不一致）。死锁重试。
        let mut last_err = None;
        for attempt in 0..3 {
            match self
                .batch_move_chunk_once(req, ids, group_title, source_id, q)
                .await
            {
                Ok(n) => return Ok(n),
                Err(e) if attempt < 2 && is_deadlock_error(&e) && !is_commit_uncertain(&e) => {
                    last_err = Some(e);
                    tokio::time::sleep(deadlock_backoff(attempt as u64)).await;
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("batch_move retry exhausted")))
    }

    async fn batch_move_chunk_once(
        &self,
        req: &BatchMoveChannelsRequest,
        ids: &[i64],
        group_title: &Option<String>,
        source_id: &Option<i64>,
        q: &Option<String>,
    ) -> anyhow::Result<u64> {
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            // B42-M4：锚行首锁 + pending 重定向——目标组
            // /选择器组是改名 old 名时落到 new 名，不留
            // 孤儿 old 名（锁序锚行→channel 行）。
            self.lock_group_rename_anchor_conn(&mut tx).await?;
            let redirects = self.pending_rename_redirects_conn(&mut tx).await?;
            let resolve = |title: &Option<String>| -> Option<String> {
                title
                    .as_ref()
                    .map(|t| redirects.get(t).cloned().unwrap_or_else(|| t.clone()))
            };
            let effective_group = resolve(group_title);
            let effective_target = redirects
                .get(&req.target_group)
                .cloned()
                .unwrap_or_else(|| req.target_group.clone());
            let (where_sql, binds) =
                batch_filter_sql(self.dialect, ids, &effective_group, source_id, q);
            let select_raw = format!(
                "SELECT id FROM channel WHERE {where_sql} ORDER BY id ASC{}",
                for_update(self.dialect)
            );
            let select_sql = ph(&select_raw, self.dialect);
            let mut sq = sqlx::query_scalar::<_, i64>(&select_sql);
            sq = bind_batch_filter_scalar(sq, binds);
            let matched: Vec<i64> = sq.fetch_all(&mut *tx).await?;
            if matched.is_empty() {
                return Ok::<u64, anyhow::Error>(0);
            }
            let marks = vec!["?"; matched.len()].join(",");
            let raw =
                format!("UPDATE channel SET group_title = ?, updated_at = ? WHERE id IN ({marks})");
            let sql = ph(&raw, self.dialect);
            let mut uq = sqlx::query(&sql)
                .bind(effective_target)
                .bind(epoch(Utc::now()));
            for cid in &matched {
                uq = uq.bind(cid);
            }
            uq.execute(&mut *tx).await?;
            Ok::<u64, anyhow::Error>(matched.len() as u64)
        }
        .await;
        match result {
            Ok(n) => {
                tx.commit()
                    .await
                    .map_err(|e| commit_uncertain("batch_move_channels", e))?;
                Ok(n)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    /// v0.1.10（问题 5）：批量删除频道（与批量划分组同款选择器）。
    /// 先删这些频道的端点行，再删频道行（与单条 `delete_channel` 同顺序）。
    pub async fn batch_delete_channels(
        &self,
        req: &BatchDeleteChannelsRequest,
    ) -> anyhow::Result<u64> {
        if req.channel_ids.is_empty()
            && req.group_title.as_ref().is_none_or(|g| g.trim().is_empty())
            && req.source_id.is_none()
            && req.q.as_ref().is_none_or(|v| v.trim().is_empty())
        {
            anyhow::bail!("validation: batch selector required");
        }
        if req.channel_ids.len() > MAX_BATCH_CHANNEL_IDS {
            anyhow::bail!(
                "validation: channel_ids exceeds limit {MAX_BATCH_CHANNEL_IDS}; use group/source/keyword selector"
            );
        }
        // B35-M4：照 batch_move 已修款——过滤器选择器按页
        // 流式处理（旧版全量物化 id 集，长窗口内移出组的
        // 频道仍被删、SQLite id 复用可误删新频道），每块
        // 事务内带原选择器复核后只删命中行；max_id 封顶
        // 防执行期间新建频道被卷入。显式 id 列表同样带
        // 过滤器复核（若同时给出）。
        let max_id: i64 = sqlx::query_scalar("SELECT COALESCE(MAX(id), 0) FROM channel")
            .fetch_one(&self.pool)
            .await?;
        let mut affected: u64 = 0;
        // 单块执行 + 死锁重试 + 部分应用报错（B32-M5）。
        macro_rules! delete_chunk {
            ($ids:expr) => {{
                let ids: &[i64] = $ids;
                let mut attempt = 0;
                let chunk_result = loop {
                    match self
                        .batch_delete_chunk(ids, &req.group_title, &req.source_id, &req.q)
                        .await
                    {
                        Ok(n) => break Ok(n),
                        Err(e)
                            if attempt < 2
                                && is_deadlock_error(&e)
                                && !is_commit_uncertain(&e) =>
                        {
                            attempt += 1;
                            tokio::time::sleep(deadlock_backoff(attempt as u64)).await;
                        }
                        Err(e) => break Err(e),
                    }
                };
                match chunk_result {
                    Ok(n) => affected += n,
                    Err(e) => {
                        if affected > 0 {
                            return Err(anyhow::anyhow!(
                                "batch_delete partially applied: {affected} channels deleted before error: {e:#}"
                            ));
                        }
                        return Err(e);
                    }
                }
            }};
        }
        if !req.channel_ids.is_empty() {
            // B37-L9：显式 id 去重排序（锁序一致、重复 id
            // 不重复计数）。
            let mut ids: Vec<i64> = req
                .channel_ids
                .iter()
                .copied()
                .filter(|id| *id <= max_id)
                .collect();
            ids.sort_unstable();
            ids.dedup();
            for chunk in ids.chunks(BATCH_ID_CHUNK) {
                delete_chunk!(chunk);
            }
            return Ok(affected);
        }
        let (where_sql, binds) =
            batch_filter_sql(self.dialect, &[], &req.group_title, &req.source_id, &req.q);
        // B42-M3：同 batch_move，双连接限 2 路。
        // B44-L1：排队有界——第 3 路起旧版无限等持
        // HTTP 请求；60 秒拿不到许可明确报错重试，
        // 不再靠网关/客户端超时断开。
        let _batch_permit = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            self.batch_filter_semaphore.acquire(),
        )
        .await
        .map_err(|_| {
            anyhow::anyhow!("{BATCH_BUSY_MARKER}too many concurrent batch operations, retry later")
        })?
        .map_err(|_| anyhow::anyhow!("batch semaphore closed"))?;
        // B37-L9：选择器扫描走只读快照，执行期间移入
        // 选择器的频道不被卷入删除。
        let mut snapshot = self.begin_read_snapshot().await?;
        let mut after: i64 = i64::MIN; // B42-L20：id<=0 行不漏
        let scan_result: anyhow::Result<()> = async {
            loop {
                let raw = format!(
                    "SELECT id FROM channel WHERE {where_sql} AND id > ? AND id <= ? ORDER BY id ASC LIMIT 5000"
                );
                let sql = ph(&raw, self.dialect);
                let mut q = sqlx::query_scalar::<_, i64>(&sql);
                q = bind_batch_filter_scalar(q, binds.clone());
                let page: Vec<i64> = q
                    .bind(after)
                    .bind(max_id)
                    .fetch_all(&mut **snapshot)
                    .await?;
                if page.is_empty() {
                    break;
                }
                after = *page.last().unwrap();
                let page_len = page.len();
                for chunk in page.chunks(BATCH_ID_CHUNK) {
                    delete_chunk!(chunk);
                }
                if page_len < 5000 {
                    break;
                }
            }
            Ok(())
        }
        .await;
        self.end_read_snapshot(snapshot).await;
        scan_result?;
        Ok(affected)
    }

    async fn batch_delete_chunk(
        &self,
        ids: &[i64],
        group_title: &Option<String>,
        source_id: &Option<i64>,
        q: &Option<String>,
    ) -> anyhow::Result<u64> {
        // B35-M4：事务内按 id 序锁行并复核选择器，只删
        // 复核命中的频道（物化后移出组/改名的不再误删）。
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            // B42-M4：锚行首锁 + 选择器组名 pending
            // 重定向（改名中按 old 名删组落到 new 名
            // 频道，与 batch_move 同口径）。
            self.lock_group_rename_anchor_conn(&mut tx).await?;
            let redirects = self.pending_rename_redirects_conn(&mut tx).await?;
            let effective_group = group_title
                .as_ref()
                .map(|t| redirects.get(t).cloned().unwrap_or_else(|| t.clone()));
            let (where_sql, binds) =
                batch_filter_sql(self.dialect, ids, &effective_group, source_id, q);
            let select_raw = format!(
                "SELECT id FROM channel WHERE {where_sql} ORDER BY id ASC{}",
                for_update(self.dialect)
            );
            let select_sql = ph(&select_raw, self.dialect);
            let mut sq = sqlx::query_scalar::<_, i64>(&select_sql);
            sq = bind_batch_filter_scalar(sq, binds);
            let matched: Vec<i64> = sq.fetch_all(&mut *tx).await?;
            if matched.is_empty() {
                return Ok::<u64, anyhow::Error>(0);
            }
            // B32-M5 锁序：channel 行已按 id 序锁定，再删
            // endpoint、channel（与编辑路径同序）。
            let mut sql = String::from("DELETE FROM channel_endpoint WHERE channel_id IN (");
            push_in_list(&mut sql, "", matched.len());
            let sql = ph(&sql, self.dialect);
            let mut dq = sqlx::query(&sql);
            for id in &matched {
                dq = dq.bind(*id);
            }
            dq.execute(&mut *tx).await?;
            delete_channel_refs_tx(&mut tx, self.dialect, &matched).await?;
            let mut sql = String::from("DELETE FROM channel WHERE id IN (");
            push_in_list(&mut sql, "", matched.len());
            let sql = ph(&sql, self.dialect);
            let mut dq = sqlx::query(&sql);
            for id in &matched {
                dq = dq.bind(*id);
            }
            let n = dq.execute(&mut *tx).await?.rows_affected();
            Ok::<u64, anyhow::Error>(n)
        }
        .await;
        match result {
            Ok(n) => {
                // B45-L3：commit 不确定不重试——重跑
                // matched 为空会误报未删/少报计数。
                tx.commit()
                    .await
                    .map_err(|e| commit_uncertain("batch_delete_channels", e))?;
                Ok(n)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    /// v0.1.10（问题 5）：整组替换某频道的播放端点（行内编辑改主/备地址用）。
    /// 先删该频道全部端点，再插主地址（`is_primary`、priority 0），备用地址
    /// 非空且与主地址不同时再插一条（priority 1）。调用方已校验主地址非空。
    pub async fn replace_channel_endpoints(
        &self,
        channel_id: i64,
        play_url: &str,
        backup_url: Option<&str>,
    ) -> anyhow::Result<()> {
        // 中22：删旧 + 插主/备同事务，且事务内复核频道存在
        // （并发删除后不再插孤儿端点；双主端点窗口消除）。
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            let exists: Option<i64> = sqlx::query_scalar(&ph(
                &format!(
                    "SELECT id FROM channel WHERE id = ?{}",
                    for_update(self.dialect)
                ),
                self.dialect,
            ))
            .bind(channel_id)
            .fetch_optional(&mut *tx)
            .await?;
            if exists.is_none() {
                anyhow::bail!("channel not found: {channel_id}");
            }
            sqlx::query(&ph(
                "DELETE FROM channel_endpoint WHERE channel_id = ?",
                self.dialect,
            ))
            .bind(channel_id)
            .execute(&mut *tx)
            .await?;
            let proto = protocol_for(play_url, None);
            insert_endpoint_tx(&mut tx, self.dialect, channel_id, play_url, &proto, true, 0)
                .await?;
            if let Some(backup) = backup_url.filter(|b| !b.trim().is_empty()) {
                // A32-L8：备=主显式报错，不再静默不存。
                if backup == play_url {
                    anyhow::bail!("validation: backup_url must differ from play_url");
                }
                {
                    let bproto = protocol_for(backup, None);
                    insert_endpoint_tx(
                        &mut tx,
                        self.dialect,
                        channel_id,
                        backup,
                        &bproto,
                        false,
                        1,
                    )
                    .await?;
                }
            }
            Ok::<(), anyhow::Error>(())
        }
        .await;
        match result {
            Ok(()) => tx.commit().await,
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    /// 健康探测写回（§7.3 第 7 步）：记录探测时间与是否可用。
    /// 后台频道列表与仪表盘据此展示可用性（`last_available IS NULL` 为未探测）。
    pub async fn record_channel_probe(
        &self,
        channel_id: i64,
        available: bool,
    ) -> anyhow::Result<()> {
        sqlx::query(&ph(
            "UPDATE channel SET last_checked_at = ?, last_available = ?, updated_at = ? WHERE id = ?",
            self.dialect,
        ))
        .bind(epoch(Utc::now()))
        .bind(i64::from(available))
        .bind(epoch(Utc::now()))
        .bind(channel_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// EPG 匹配用键（M7）：一次取回全部频道的 (id, tvg_id, name, sort_weight)，
    /// 按 sort_weight DESC、id ASC 排（与 `list_channels` 的默认排序一致），
    /// 调用方在内存里匹配，避免每个节目一次查库的 N+1。
    pub async fn list_channel_match_keys(
        &self,
    ) -> anyhow::Result<Vec<(i64, Option<String>, String, i64)>> {
        // 中26：游标分页（sort_weight DESC, id ASC，每页
        // 5000）——单查询有界；EPG 匹配索引需要全量，总数
        // 不截断。首版子串回退已取消（H-3），排序只影响
        // 同 tvg_id 重复时的首选。
        let mut out = Vec::new();
        // B37-L12：游标分页在只读快照内读——sort_weight
        // 并发变更不再漏台/重复。
        let mut snapshot = self.begin_read_snapshot().await?;
        let mut cursor: Option<(i64, i64)> = None;
        loop {
            let rows = match cursor {
                None => {
                    sqlx::query(
                        "SELECT id, tvg_id, name, sort_weight FROM channel ORDER BY sort_weight DESC, id ASC LIMIT 5000",
                    )
                    .fetch_all(&mut **snapshot)
                    .await?
                }
                Some((w, id)) => {
                    sqlx::query(&ph(
                        "SELECT id, tvg_id, name, sort_weight FROM channel WHERE sort_weight < ? OR (sort_weight = ? AND id > ?) ORDER BY sort_weight DESC, id ASC LIMIT 5000",
                        self.dialect,
                    ))
                    .bind(w)
                    .bind(w)
                    .bind(id)
                    .fetch_all(&mut **snapshot)
                    .await?
                }
            };
            if rows.is_empty() {
                break;
            }
            for r in &rows {
                let item = (
                    r_i64(r, "id")?,
                    r_opt_string(r, "tvg_id")?,
                    r_string(r, "name")?,
                    r_i64(r, "sort_weight")?,
                );
                cursor = Some((item.3, item.0));
                out.push(item);
            }
            if rows.len() < 5000 {
                break;
            }
        }
        self.end_read_snapshot(snapshot).await;
        Ok(out)
    }

    pub async fn list_endpoints(&self, channel_id: i64) -> anyhow::Result<Vec<ChannelEndpoint>> {
        let rows = sqlx::query(&ph(&format!(
            "SELECT {ENDPOINT_COLS} FROM channel_endpoint WHERE channel_id = ? ORDER BY priority ASC, id ASC LIMIT 100"
        ), self.dialect))
        .bind(channel_id)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            out.push(row_to_endpoint(r)?);
        }
        Ok(out)
    }

    /// 门户频道列表：全部 `active` 且 `public` 频道；分组只按实际
    /// `group_title` 筛选，不做套餐/分组授权。
    pub async fn list_public_channels(
        &self,
        q: &PageQuery,
        group: Option<&str>,
    ) -> anyhow::Result<Paged<Channel>> {
        let (limit, offset) = page_bounds(q);
        let pat = like_pattern(&q.q);
        let mut count_sql = String::from(
            "SELECT COUNT(*) FROM channel WHERE status = 'active' AND visibility = 'public'",
        );
        let mut list_sql = format!(
            "SELECT {CHANNEL_COLS} FROM channel WHERE status = 'active' AND visibility = 'public'"
        );
        if group.is_some() {
            count_sql.push_str(" AND group_title = ?");
            list_sql.push_str(" AND group_title = ?");
        }
        if pat.is_some() {
            let cond = format!(
                " AND ({} OR {} OR id IN (SELECT channel_id FROM channel_i18n WHERE {}))",
                like_condition(self.dialect, "name"),
                like_condition(self.dialect, "tvg_id"),
                like_condition(self.dialect, "name")
            );
            count_sql.push_str(&cond);
            list_sql.push_str(&cond);
        }
        let count_sql = ph(&count_sql, self.dialect);
        let mut cq = sqlx::query_scalar::<_, i64>(&count_sql);
        if let Some(g) = group {
            cq = cq.bind(g);
        }
        if let Some(p) = &pat {
            cq = cq.bind(p).bind(p).bind(p);
        }
        let total: i64 = cq.fetch_one(&self.pool).await?;
        list_sql.push_str(" ORDER BY sort_weight DESC, id ASC LIMIT ? OFFSET ?");
        let list_sql = ph(&list_sql, self.dialect);
        let mut lq = sqlx::query(&list_sql);
        if let Some(g) = group {
            lq = lq.bind(g);
        }
        if let Some(p) = &pat {
            lq = lq.bind(p).bind(p).bind(p);
        }
        let rows = lq.bind(limit).bind(offset).fetch_all(&self.pool).await?;
        let mut items = Vec::with_capacity(rows.len());
        for r in &rows {
            items.push(row_to_channel(r)?);
        }
        Ok(Paged {
            items,
            total: clamp_u64(total),
            page: q.page.max(1),
            page_size: q.page_size.clamp(1, 100),
        })
    }

    /// 订阅全量频道：全部 active/public，一次取回（7000+ 台不分页循环）。
    pub async fn list_all_public_channels(&self) -> anyhow::Result<Vec<Channel>> {
        // 中26：游标分页（sort_weight DESC, id ASC，每页
        // 5000）——订阅生成需要全量，总数不截断，但单查询
        // 结果有界、不再一条 fetch_all 拉 495k 行。
        let mut out = Vec::new();
        // B37-L12：游标分页在只读快照内读——sort_weight
        // 并发变更不再漏台/重复。
        let mut snapshot = self.begin_read_snapshot().await?;
        let mut cursor: Option<(i64, i64)> = None;
        loop {
            let rows = match cursor {
                None => {
                    sqlx::query(&format!(
                        "SELECT {CHANNEL_COLS} FROM channel WHERE status = 'active' AND visibility = 'public' ORDER BY sort_weight DESC, id ASC LIMIT 5000"
                    ))
                    .fetch_all(&mut **snapshot)
                    .await?
                }
                Some((w, id)) => {
                    sqlx::query(&ph(
                        &format!(
                            "SELECT {CHANNEL_COLS} FROM channel WHERE status = 'active' AND visibility = 'public' AND (sort_weight < ? OR (sort_weight = ? AND id > ?)) ORDER BY sort_weight DESC, id ASC LIMIT 5000"
                        ),
                        self.dialect,
                    ))
                    .bind(w)
                    .bind(w)
                    .bind(id)
                    .fetch_all(&mut **snapshot)
                    .await?
                }
            };
            if rows.is_empty() {
                break;
            }
            for r in &rows {
                // 游标用行原始 i64 sort_weight（DTO 钳到 i32，
                // DB 值超 i32 时用钳后值会漏行/死循环）。
                let raw_weight = r_i64(r, "sort_weight")?;
                let ch = row_to_channel(r)?;
                cursor = Some((raw_weight, ch.id));
                out.push(ch);
            }
            if rows.len() < 5000 {
                break;
            }
        }
        self.end_read_snapshot(snapshot).await;
        Ok(out)
    }

    /// A35-M3：订阅生成轻量版（同排序/游标分页，只取
    /// id/tvg_id/name/display_name/group_title）。
    pub async fn list_subscription_channels(&self) -> anyhow::Result<Vec<SubscriptionChannel>> {
        const COLS: &str = "id, tvg_id, name, display_name, group_title, sort_weight";
        let mut out = Vec::new();
        // B37-L12：游标分页在只读快照内读——sort_weight
        // 并发变更不再漏台/重复。
        let mut snapshot = self.begin_read_snapshot().await?;
        let mut cursor: Option<(i64, i64)> = None;
        loop {
            let rows = match cursor {
                None => {
                    sqlx::query(&format!(
                        "SELECT {COLS} FROM channel WHERE status = 'active' AND visibility = 'public' ORDER BY sort_weight DESC, id ASC LIMIT 5000"
                    ))
                    .fetch_all(&mut **snapshot)
                    .await?
                }
                Some((w, id)) => {
                    sqlx::query(&ph(
                        &format!(
                            "SELECT {COLS} FROM channel WHERE status = 'active' AND visibility = 'public' AND (sort_weight < ? OR (sort_weight = ? AND id > ?)) ORDER BY sort_weight DESC, id ASC LIMIT 5000"
                        ),
                        self.dialect,
                    ))
                    .bind(w)
                    .bind(w)
                    .bind(id)
                    .fetch_all(&mut **snapshot)
                    .await?
                }
            };
            if rows.is_empty() {
                break;
            }
            for r in &rows {
                let ch = SubscriptionChannel {
                    id: r_i64(r, "id")?,
                    tvg_id: r_opt_string(r, "tvg_id")?,
                    name: r_string(r, "name")?,
                    display_name: r_opt_string(r, "display_name")?,
                    group_title: r_opt_string(r, "group_title")?,
                };
                cursor = Some((r_i64(r, "sort_weight")?, ch.id));
                out.push(ch);
            }
            if rows.len() < 5000 {
                break;
            }
        }
        self.end_read_snapshot(snapshot).await;
        Ok(out)
    }

    /// 公开频道实际存在的分组（频道页筛选，不是授权分组）。
    pub async fn list_public_channel_groups(&self) -> anyhow::Result<Vec<String>> {
        // B44-M2/L7：同 list_source_groups——单语句
        // GROUP BY 一次扫描后内存字节序排序，旧版
        // BINARY 游标每页全表扫+分组。MAX 同理满足
        // ONLY_FULL_GROUP_BY。
        let group_by = if self.dialect == Dialect::MySql {
            "BINARY group_title"
        } else {
            "group_title"
        };
        let raw = format!(
            "SELECT MAX(group_title) AS group_title FROM channel WHERE status = 'active' AND visibility = 'public' AND group_title IS NOT NULL AND group_title <> '' GROUP BY {group_by}"
        );
        let rows = sqlx::query(&ph(&raw, self.dialect))
            .fetch_all(&self.pool)
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            if let Some(title) = r_opt_string(r, "group_title")? {
                out.push(title);
            }
        }
        out.sort();
        Ok(out)
    }

    /// 单个公开频道；非 active/public 返回 None，不泄露是否存在。
    pub async fn get_public_channel(&self, channel_id: i64) -> anyhow::Result<Option<Channel>> {
        let row = sqlx::query(&ph(
            &format!(
                "SELECT {CHANNEL_COLS} FROM channel WHERE id = ? AND status = 'active' AND visibility = 'public'"
            ),
            self.dialect,
        ))
        .bind(channel_id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| row_to_channel(&r)).transpose()
    }

    /// 低4（v0.1.27）：批量公开频道 id 集合（epg_now 用）。
    pub async fn public_channel_ids(
        &self,
        channel_ids: &[i64],
    ) -> anyhow::Result<std::collections::HashSet<i64>> {
        // B-L7：IN 列表分块 500，store 层自带上限不靠调用方。
        let mut out = std::collections::HashSet::new();
        for chunk in channel_ids.chunks(500) {
            let marks = vec!["?"; chunk.len()].join(",");
            let raw = format!(
                "SELECT id FROM channel WHERE id IN ({marks}) AND status = 'active' AND visibility = 'public'"
            );
            let sql = ph(&raw, self.dialect);
            let mut q = sqlx::query_scalar::<_, i64>(&sql);
            for id in chunk {
                q = q.bind(id);
            }
            out.extend(q.fetch_all(&self.pool).await?);
        }
        Ok(out)
    }

    /// 同步 upsert（§7.3）：tvg_id 优先匹配，无则按规范化 URL 匹配；
    /// `content_hash` 比对分新增 / 元数据变更 / URL 变更；订阅里消失的
    /// 按源的 `on_missing`（disable 默认 / delete）处理；
    /// `auto_enable_new=false` 时新增频道为 disabled。
    ///
    /// v0.1.6 WAL 大库修复（M-B/M-D）：分批提交，不再整批一个事务。
    /// 流程：① 快照读在事务外（`load_upsert_snapshot`，WAL 下读不阻塞
    /// 写）；② 每 1000 台一个短事务（SQLite `BEGIN IMMEDIATE`，见
    /// `apply_upsert_batch` 内联注释：deferred 事务先读后写，在 WAL 下会取读快照，并发
    /// 写在快照后提交时首次写入即报 `SQLITE_BUSY_SNAPSHOT`（code 517），
    /// 而 busy_timeout 对快照错误无效），批次间隙释放写锁，让并发 PATCH
    /// 进库；③ 缺失处理按 500 id 一块、每块一个短事务；④ 差异最后用
    /// 独立短事务写 V9 `sync_diff` 表。
    /// 语义变化（断点续跑，不再整批原子）：中途失败时已提交批次保留，
    /// 错误里注明已入库数（added/updated），`sync_diff` 不写、保持上次
    /// 成功值；重跑即续跑（已入库行走更新分支，结果幂等）。单批次内仍
    /// 是原子的：同批失败整批回滚。
    /// 调用方须先持认领（`claim_source_sync`，上传走 `run_upload_task`、
    /// 同步走 Worker `sync_source`），本函数本身不认领。
    pub async fn count_channels_for_source(&self, source_id: i64) -> anyhow::Result<i64> {
        let row = sqlx::query(&ph(
            "SELECT COUNT(*) AS n FROM channel WHERE source_id = ?",
            self.dialect,
        ))
        .bind(source_id)
        .fetch_one(&self.pool)
        .await?;
        r_i64(&row, "n")
    }

    pub async fn upsert_channels(
        &self,
        source_id: i64,
        items: Vec<NormalizedChannel>,
    ) -> anyhow::Result<SyncOutcome> {
        self.upsert_channels_with_options(source_id, items, false)
            .await
    }

    /// C-M5（v0.1.31 审计）：`skip_missing=true` 时只 upsert
    /// 不做缺失判定——解析截断（频道数超上限被丢弃）时尾部
    /// 频道不在 items 里，照常 missing 会把它们停用/删除。
    pub async fn upsert_channels_with_options(
        &self,
        source_id: i64,
        items: Vec<NormalizedChannel>,
        skip_missing: bool,
    ) -> anyhow::Result<SyncOutcome> {
        let source = self
            .get_source(source_id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("订阅源不存在 id={source_id}"))?;
        let now = Utc::now();
        // ① 快照读在事务外：`get_source` 与快照读都不占写锁（只做存在性
        // 校验与读 `auto_enable_new` / `on_missing`，读到旧值不影响
        // 正确性；并发 PATCH 的字段保护见 `apply_upsert_batch`）。
        let mut conn = self.pool.acquire().await?;
        let mut snap = self
            .load_upsert_snapshot(&source, &items, &mut conn)
            .await?;
        drop(conn);
        let mut outcome = SyncOutcome::default();
        let mut seen_keys: HashSet<String> = HashSet::with_capacity(items.len());
        let mut committed_items = 0usize;
        // ② 每 1000 台一个短事务；中途失败即停，已提交批次保留，错误里
        // 注明已入库数（调用方任务终态如实报错，可断点续跑）。
        for (bi, chunk) in items.chunks(UPSERT_BATCH_SIZE).enumerate() {
            let n = chunk.len();
            let r = self
                .apply_upsert_batch(&source, chunk, now, &mut snap, &mut seen_keys, &mut outcome)
                .await;
            match r {
                Ok(()) => committed_items += n,
                Err(e) => {
                    return Err(anyhow::anyhow!(
                        "upsert failed at batch {bi} ({} items committed in earlier batches: added={} updated={}): {e}",
                        committed_items, outcome.added, outcome.updated
                    ));
                }
            }
        }
        // ③ 缺失处理（每 500 id 一块、每块一个短事务）；失败同样保留已
        // 提交内容，错误里注明已入库数。截断解析跳过缺失判定。
        if skip_missing {
            tracing::warn!(
                "upsert source={source_id}: parse truncated, skipping missing-channel handling"
            );
        } else if let Err(e) = self
            .apply_missing(&source, &snap, &seen_keys, now, &mut outcome)
            .await
        {
            return Err(anyhow::anyhow!(
                "upsert failed while applying missing-channel handling (items committed: added={} updated={}): {e}",
                outcome.added, outcome.updated
            ));
        }
        // ④ 差异用独立短事务写；写失败只记 error 日志，不回滚已入库频道，
        // `sync_diff` 保持上次成功值（与失败导入不覆盖差异的旧保证一致）。
        if let Err(e) = self.save_sync_diff(&source, &outcome, now).await {
            tracing::error!(
                "save sync_diff failed source={source_id} (channels already committed, diff stays at last success): {e:#}"
            );
        }
        Ok(outcome)
    }

    /// 差异写 V9 `sync_diff` 表（独立短事务，见 `upsert_channels` ④）。
    /// 四个列表截断到 `SYNC_DIFF_LIST_CAP` 条再写（见常量注释），真实
    /// 总数记在 `*_total` 里；内存里的 `outcome` 向量保持全量（Worker
    /// 台标转存等用它），只截断落库的 JSON。
    async fn save_sync_diff(
        &self,
        source: &PlaylistSource,
        outcome: &SyncOutcome,
        now: DateTime<Utc>,
    ) -> anyhow::Result<()> {
        fn capped(v: &[Channel]) -> Vec<Channel> {
            v.iter().take(SYNC_DIFF_LIST_CAP).cloned().collect()
        }
        // 中26：outcome 列表已是样本（≤1000），总数以计数为准。
        let added = capped(&outcome.added_channels);
        let added_total = clamp_u64(outcome.added);
        let metadata_changed = capped(&outcome.metadata_changed);
        let metadata_changed_total = clamp_u64(outcome.metadata_changed_count);
        let url_changed = capped(&outcome.url_changed);
        let url_changed_total = clamp_u64(outcome.url_changed_count);
        let missing = capped(&outcome.missing);
        let missing_total = clamp_u64(outcome.removed);
        let diff = SyncDiff {
            added,
            metadata_changed,
            url_changed,
            missing,
            added_total,
            metadata_changed_total,
            url_changed_total,
            missing_total,
        };
        let source_id = source.id;
        let dialect = self.dialect;
        if dialect == Dialect::Sqlite {
            let mut conn = WriteTx::begin(&self.pool, dialect).await?;
            let r = save_sync_diff_tx(&mut conn, dialect, source_id, &diff, now).await;
            match r {
                Ok(()) => {
                    conn.commit().await?;
                    Ok(())
                }
                Err(e) => {
                    let _ = conn.rollback().await;
                    Err(e)
                }
            }
        } else {
            let mut tx = self.pool.begin().await?;
            let conn: &mut AnyConn = &mut tx;
            save_sync_diff_tx(conn, dialect, source_id, &diff, now).await?;
            tx.commit().await?;
            Ok(())
        }
    }
    /// `upsert_channels` 的快照读阶段：在事务外读（WAL 下读不阻塞
    /// 写），加载本源现有频道 + 全局 tvg 匹配 + 相关端点，建成 `by_key`
    /// 去重表。快照在批次开始前取定；并发 PATCH 在批次间隙进库，见
    /// `apply_upsert_batch` 的 status 处理（不写陈旧快照的 status）。
    async fn load_upsert_snapshot(
        &self,
        source: &PlaylistSource,
        items: &[NormalizedChannel],
        conn: &mut AnyConn,
    ) -> anyhow::Result<UpsertSnapshot> {
        let source_id = source.id;

        // 现有频道（中26：id 游标分页，每页 5000，单查询有界）。
        let mut existing = Vec::new();
        let mut after: i64 = i64::MIN; // B42-L20：id<=0 行不漏
        loop {
            let rows = sqlx::query(&ph(
                &format!(
                    "SELECT {SNAP_COLS} FROM channel WHERE source_id = ? AND id > ? ORDER BY id ASC LIMIT 5000"
                ),
                self.dialect,
            ))
            .bind(source_id)
            .bind(after)
            .fetch_all(&mut *conn)
            .await?;
            if rows.is_empty() {
                break;
            }
            for r in &rows {
                let ch = row_to_snap(r)?;
                after = ch.id;
                existing.push(ch);
            }
            if rows.len() < 5000 {
                break;
            }
        }
        // 全局 tvg_id 匹配：唯一索引 uq_channel_tvg 是全局的（不限 source_id），
        // 手动建的频道（source_id 为 NULL）或别源的同名频道也在此列。只按本源
        // 加载去重会误判新增、走纯 INSERT 撞唯一约束（PG contract.rs:124）。
        // 大文件导入：tvg_id 去重用 HashSet（Vec::contains 是 O(n^2)，82 万条
        // 会烧掉 10 分钟以上）；全局匹配的 IN 列表按 500 一批查，单条 SQL 的
        // 绑定变量数必须低于 SQLite 32766 / PG 65535 的上限（6 万条单批会直接
        // 报 too many SQL variables）。
        let mut tvg_ids: HashSet<&str> = HashSet::new();
        for item in items {
            if let Some(t) = item.tvg_id.as_deref().filter(|s| !s.trim().is_empty()) {
                tvg_ids.insert(t);
            }
        }
        let tvg_ids: Vec<&str> = tvg_ids.into_iter().collect();
        let mut global_matches: Vec<SnapChannel> = Vec::new();
        for chunk in tvg_ids.chunks(500) {
            let mut sql = format!("SELECT {SNAP_COLS} FROM channel WHERE tvg_id IN (");
            push_in_list(&mut sql, "", chunk.len());
            let sql = ph(&sql, self.dialect);
            let mut q = sqlx::query(&sql);
            for t in chunk {
                q = q.bind(*t);
            }
            for r in q.fetch_all(&mut *conn).await? {
                global_matches.push(row_to_snap(&r)?);
            }
        }
        // 端点按本源频道 + 全局匹配频道的并集加载（UPDATE 分支要靠它判断
        // URL 是否变更；全局匹配的频道不在本源集合里，不补会误判 URL 变更
        // 并重复插入主地址）。
        // 端点只给真正需要的频道加载：无 tvg_id 的本源频道（URL 键需要主
        // 地址）+ 全局 tvg 匹配的频道（UPDATE 分支要判断 URL 是否变更）。
        // tvg 匹配的本源频道一定在 global_matches 里（tvg IN 查询覆盖全
        // 库），URL 匹配的只能是没有 tvg 的频道；其余本源频道的端点在本次
        // 导入里用不到。此前是全量加载：源里有 88 万台时光端点 IN 列表就
        // 要 1760 批查询，一个 4 行的小文件上传也会被拖到 120 秒以上超时。
        let mut ep_ids: HashSet<i64> = existing
            .iter()
            .filter(|c| c.tvg_id.as_deref().is_none_or(|t| t.trim().is_empty()))
            .map(|c| c.id)
            .collect();
        for ch in &global_matches {
            ep_ids.insert(ch.id);
        }
        let ep_ids: Vec<i64> = ep_ids.into_iter().collect();
        let mut endpoints: HashMap<i64, SnapEndpoint> = HashMap::new();
        // 同上：端点 IN 列表按 500 一批（重导入 82 万条时 ep_ids 同样超限）。
        for chunk in ep_ids.chunks(500) {
            // 不用 sqlx::QueryBuilder（见 lib.rs `ph`）：手拼 IN 列表。
            let mut sql = String::from(
                "SELECT id, channel_id, url, is_primary FROM channel_endpoint WHERE channel_id IN (",
            );
            push_in_list(&mut sql, "", chunk.len());
            sql.push_str(" ORDER BY priority ASC");
            let sql = ph(&sql, self.dialect);
            let mut q = sqlx::query(&sql);
            for id in chunk {
                q = q.bind(*id);
            }
            for r in q.fetch_all(&mut *conn).await? {
                let channel_id = r_i64(&r, "channel_id")?;
                let url = r_string(&r, "url")?;
                let entry = endpoints.entry(channel_id).or_default();
                if entry.first_url.is_none() {
                    entry.first_url = Some(url.clone());
                }
                if r_bool(&r, "is_primary")? && entry.primary_id.is_none() {
                    entry.primary_id = Some(r_i64(&r, "id")?);
                    entry.primary_url = Some(url);
                }
            }
        }
        // 中26 arena：by_key 存下标，频道只存一份。
        let existing_len = existing.len();
        let existing_keys: Vec<std::sync::Arc<str>> = existing
            .iter()
            .map(|ch| key_of_existing(self.dialect, ch, &endpoints))
            .collect();
        let mut channels = existing;
        let mut by_key: HashMap<std::sync::Arc<str>, usize> = HashMap::new();
        let mut duplicate_existing_ids = std::collections::HashSet::new();
        for (idx, key) in existing_keys.iter().enumerate() {
            if by_key.contains_key(key) {
                duplicate_existing_ids.insert(channels[idx].id);
            } else {
                by_key.insert(key.clone(), idx);
            }
        }
        // 全局匹配补进 arena 尾部（本源已有行不重复存）；
        // “订阅里消失”只看 arena 前 existing_len 段，他源/
        // 手工频道不会被误停用/误删；批次内命中他源行时按
        // 中21 跨源跳过（见 apply_upsert_batch_tx）。
        let known_ids: HashSet<i64> = channels.iter().map(|c| c.id).collect();
        for ch in global_matches {
            if known_ids.contains(&ch.id) {
                continue;
            }
            let key = key_of_existing(self.dialect, &ch, &endpoints);
            let idx = channels.len();
            channels.push(ch);
            by_key.entry(key).or_insert(idx);
        }
        Ok(UpsertSnapshot {
            channels,
            existing_len,
            existing_keys,
            by_key,
            endpoints,
            duplicate_existing_ids,
        })
    }

    /// `upsert_channels` 的单批次写入：对 `chunk`（≤1000 台）逐行
    /// insert/update，本函数自己开一个短事务（SQLite `BEGIN IMMEDIATE`，
    /// PG/MySQL `pool.begin()`；见内联注释），提交后返回。`snap.by_key` /
    /// `snap.endpoints` 随写入同步更新（新行补登，见 M16），供后一批复用；
    /// `seen_keys` / `outcome` 跨批次累积。
    ///
    /// 并发 PATCH 保护：元数据 UPDATE 只写 M3U 来源列（name / logo_url /
    /// group_title / content_hash / updated_at），不写 `status`——快照里
    /// 的 status 可能已被并发 PATCH 改掉，用旧值回写会把 PATCH 盖回去。
    /// 唯一例外是重启用：快照为 disabled 且源 `auto_enable_new` 时，
    /// 用 `WHERE status = 'disabled'` 按行现值有条件重启用（PATCH 已改
    /// active 的行不受影响；PATCH 在快照后禁用的行因快照为 active 而不
    /// 触发重启用）。`display_name` / `sort_weight` / `visibility` 等
    /// PATCH 列 upsert 从不写。`updated` 里的 status 取快照值 + 重启用
    /// 结果（并发 PATCH 改过的 status 以库里为准，不以此处的快照值为准）。
    async fn apply_upsert_batch(
        &self,
        source: &PlaylistSource,
        chunk: &[NormalizedChannel],
        now: DateTime<Utc>,
        snap: &mut UpsertSnapshot,
        seen_keys: &mut HashSet<String>,
        outcome: &mut SyncOutcome,
    ) -> anyhow::Result<()> {
        // B44-M1：批事务死锁/锁等待超时有界重试（旧版
        // 无重试，锚行排队超 lock_timeout 整轮同步
        // 失败）。重试前必须回滚内存状态：seen/outcome
        // 走增量、成功才合并；snap 受影响行/端点存
        // 前像、失败恢复，新补登行截断——否则重试把
        // 已回滚的新行当存量走更新分支永不落库、
        // 计数双计。commit 阶段错误不重试（落库
        // 不确定，重跑 URL 键行可能重复插入）。
        // B45-L10：同 create_channel，重试 3→8 次
        // （总锁等待约 120 秒量级，worker 路径）。
        let mut last_err = None;
        for attempt in 0..8 {
            let channels_len = snap.channels.len();
            let mut saved_channels: Vec<(usize, SnapChannel)> = Vec::new();
            let mut saved_endpoints: Vec<(i64, Option<SnapEndpoint>)> = Vec::new();
            let mut new_keys: Vec<String> = Vec::new();
            {
                let mut saved_idx: HashSet<usize> = HashSet::new();
                for item in chunk {
                    let tvg = item.tvg_id.as_deref().filter(|t| !t.trim().is_empty());
                    let key = match tvg {
                        Some(t) => tvg_key(self.dialect, t),
                        None => format!("url:{}", normalize_play_url(&item.url)),
                    };
                    match snap.by_key.get(key.as_str()).copied() {
                        Some(idx) => {
                            if saved_idx.insert(idx) {
                                saved_channels.push((idx, snap.channels[idx].clone()));
                                let cid = snap.channels[idx].id;
                                saved_endpoints.push((cid, snap.endpoints.get(&cid).cloned()));
                            }
                        }
                        None => new_keys.push(key),
                    }
                }
            }
            let mut seen_delta: HashSet<String> = HashSet::new();
            let mut outcome_delta = SyncOutcome::default();
            let sample_caps = (
                OUTCOME_SAMPLE_CAP.saturating_sub(outcome.metadata_changed.len()),
                OUTCOME_SAMPLE_CAP.saturating_sub(outcome.url_changed.len()),
            );
            let result = self
                .apply_upsert_batch_once(
                    source,
                    chunk,
                    now,
                    snap,
                    &mut seen_delta,
                    &mut outcome_delta,
                    sample_caps,
                )
                .await;
            match result {
                Ok(()) => {
                    seen_keys.extend(seen_delta);
                    outcome.added += outcome_delta.added;
                    outcome.updated += outcome_delta.updated;
                    outcome.metadata_changed_count += outcome_delta.metadata_changed_count;
                    outcome.url_changed_count += outcome_delta.url_changed_count;
                    for ch in outcome_delta.added_channels {
                        push_outcome_sample(&mut outcome.added_channels, ch);
                    }
                    for ch in outcome_delta.metadata_changed {
                        push_outcome_sample(&mut outcome.metadata_changed, ch);
                    }
                    for ch in outcome_delta.url_changed {
                        push_outcome_sample(&mut outcome.url_changed, ch);
                    }
                    return Ok(());
                }
                Err(e) => {
                    // 恢复 snap 前像（seen/outcome 增量
                    // 直接丢弃）。
                    for ch in snap.channels.drain(channels_len..) {
                        snap.endpoints.remove(&ch.id);
                    }
                    for key in &new_keys {
                        if snap
                            .by_key
                            .get(key.as_str())
                            .is_some_and(|idx| *idx >= channels_len)
                        {
                            snap.by_key.remove(key.as_str());
                        }
                    }
                    for (idx, saved) in saved_channels {
                        snap.channels[idx] = saved;
                    }
                    for (cid, saved) in saved_endpoints {
                        match saved {
                            Some(ep) => {
                                snap.endpoints.insert(cid, ep);
                            }
                            None => {
                                snap.endpoints.remove(&cid);
                            }
                        }
                    }
                    if attempt < 7
                        && is_deadlock_error(&e)
                        && !e.to_string().starts_with("upsert commit uncertain")
                    {
                        last_err = Some(e);
                        tokio::time::sleep(deadlock_backoff(attempt as u64)).await;
                        continue;
                    }
                    return Err(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("apply_upsert_batch retry exhausted")))
    }

    #[allow(clippy::too_many_arguments)]
    async fn apply_upsert_batch_once(
        &self,
        source: &PlaylistSource,
        chunk: &[NormalizedChannel],
        now: DateTime<Utc>,
        snap: &mut UpsertSnapshot,
        seen_keys: &mut HashSet<String>,
        outcome: &mut SyncOutcome,
        sample_caps: (usize, usize),
    ) -> anyhow::Result<()> {
        if self.dialect == Dialect::Sqlite {
            let mut conn = WriteTx::begin(&self.pool, self.dialect).await?;
            let r = self
                .apply_upsert_batch_tx(
                    source,
                    chunk,
                    now,
                    snap,
                    seen_keys,
                    outcome,
                    sample_caps,
                    &mut conn,
                )
                .await;
            match r {
                Ok(()) => conn
                    .commit()
                    .await
                    .map_err(|e| anyhow::anyhow!("upsert commit uncertain: {e}")),
                Err(e) => {
                    let _ = conn.rollback().await;
                    Err(e)
                }
            }
        } else {
            let mut tx = self.pool.begin().await?;
            let conn: &mut AnyConn = &mut tx;
            let r = self
                .apply_upsert_batch_tx(
                    source,
                    chunk,
                    now,
                    snap,
                    seen_keys,
                    outcome,
                    sample_caps,
                    conn,
                )
                .await;
            match r {
                Ok(()) => tx
                    .commit()
                    .await
                    .map_err(|e| anyhow::anyhow!("upsert commit uncertain: {e}")),
                Err(e) => {
                    let _ = tx.rollback().await;
                    Err(e)
                }
            }
        }
    }

    /// `apply_upsert_batch` 的事务内本体：全部读写走 `conn`（已在短事务
    /// 内），任何 `?` 返回即由调用方回滚本批。
    /// 8 参数是分批 worker 的固有输入（源/批次/快照/去重视集/结果/连接），
    /// 包成结构体反而让三处调用点更难读，故放行。
    #[allow(clippy::too_many_arguments)]
    async fn apply_upsert_batch_tx(
        &self,
        source: &PlaylistSource,
        chunk: &[NormalizedChannel],
        now: DateTime<Utc>,
        snap: &mut UpsertSnapshot,
        seen_keys: &mut HashSet<String>,
        outcome: &mut SyncOutcome,
        sample_caps: (usize, usize),
        conn: &mut AnyConn,
    ) -> anyhow::Result<()> {
        let source_id = source.id;
        // B42-M4：批事务首步锁改名锚行 + 取 pending
        // 重定向表——本批 group_title 写与改名创建/
        // 级联完成串行化，old 名条目落 new 名，不再
        // 在 sweep 后提交留孤儿。锁序锚行→channel 行
        // （预锁在后），与 batch_move 一致。代价：
        // PG/MySQL 下并发源同步的批事务在锚行上串行
        // （批为 1000 台短事务；SQLite 本就单写者）。
        self.lock_group_rename_anchor_conn(conn).await?;
        let group_redirects = self.pending_rename_redirects_conn(conn).await?;
        let effective_group = |item: &NormalizedChannel| -> Option<String> {
            item.group
                .as_ref()
                .map(|g| group_redirects.get(g).cloned().unwrap_or_else(|| g.clone()))
        };
        // B35-M3：批前按 id 升序预锁本批将更新的已有频道
        // 行——旧版按清单顺序逐行 UPDATE 取锁，与管理员
        // batch_move/delete（id 序）及另一同步重叠时锁序
        // 交叉死锁、整批回滚。预锁后清单序处理不再新取
        // channel 行锁（端点写在 channel 锁之后，与编辑
        // 路径同序）。SQLite BEGIN IMMEDIATE 已串行写者，
        // FOR UPDATE 为空操作。
        {
            let mut lock_ids: Vec<i64> = Vec::new();
            for item in chunk {
                let tvg = item.tvg_id.as_deref().filter(|s| !s.trim().is_empty());
                let key = match tvg {
                    Some(t) => tvg_key(self.dialect, t),
                    None => format!("url:{}", normalize_play_url(&item.url)),
                };
                if let Some(idx) = snap.by_key.get(key.as_str()).copied() {
                    let cur = &snap.channels[idx];
                    if cur.source_id != Some(source_id) {
                        continue;
                    }
                    // B37-L11：只预锁本批真正会写的行——
                    // hash/logo 未变且不重启用的行旧版也全
                    // 锁，整批 1000 行锁持有到事务结束、放大
                    // 与管理员编辑的冲突面。
                    let group = effective_group(item).unwrap_or_default();
                    let hash = content_hash(tvg.unwrap_or(""), &item.url, &item.name, &group);
                    let will_write = cur.content_hash.as_deref() != Some(hash.as_str())
                        || cur.logo_url != item.logo
                        || (cur.status == ChannelStatus::Disabled && source.auto_enable_new);
                    if will_write {
                        lock_ids.push(cur.id);
                    }
                }
            }
            lock_ids.sort_unstable();
            lock_ids.dedup();
            for ids in lock_ids.chunks(500) {
                let mut sql = String::from("SELECT id FROM channel WHERE id IN (");
                push_in_list(&mut sql, "", ids.len());
                sql.push_str(&format!(" ORDER BY id ASC{}", for_update(self.dialect)));
                let sql = ph(&sql, self.dialect);
                let mut q = sqlx::query_scalar::<_, i64>(&sql);
                for id in ids {
                    q = q.bind(*id);
                }
                let _locked: Vec<i64> = q.fetch_all(&mut *conn).await?;
            }
        }
        // 中21：跨源/手工频道命中计数（批末一条 warn，不逐条刷日志）。
        let mut skipped_cross_source: u64 = 0;
        let mut skipped_sample: Option<String> = None;
        for item in chunk {
            let tvg = item.tvg_id.clone().filter(|s| !s.trim().is_empty());
            let item_group = effective_group(item);
            let group = item_group.clone().unwrap_or_default();
            let key = match &tvg {
                Some(t) => tvg_key(self.dialect, t),
                None => format!("url:{}", normalize_play_url(&item.url)),
            };
            seen_keys.insert(key.clone());
            let hash = content_hash(tvg.as_deref().unwrap_or(""), &item.url, &item.name, &group);
            match snap.by_key.get(key.as_str()).copied() {
                Some(idx) => {
                    let cur = snap.channels[idx].clone();
                    // 中21：全局 tvg_id 唯一索引下，另一源同步
                    // 此前会改写手工/他源频道的 name/logo/主 URL
                    // 而 source_id 不变，两源反复横跳。最小真修：
                    // 跨源命中整条跳过并记警告（不改写、不新增
                    // 撞唯一键）；源作用域唯一索引需改 schema 与
                    // 既有数据语义，留待产品决策。
                    if cur.source_id != Some(source_id) {
                        skipped_cross_source += 1;
                        if skipped_sample.is_none() {
                            skipped_sample = Some(key.clone());
                        }
                        continue;
                    }
                    if cur.content_hash.as_deref() == Some(hash.as_str()) {
                        // m9：content_hash 不含 logo，仅台标变化时
                        // 单独比对 logo；中23：hash 未变但 disabled
                        // 且源允许自动启用时条件重启用（旧版
                        // continue 跳过，原样回归永不启用）。
                        let mut logo_changed = cur.logo_url != item.logo;
                        let mut reenabled = false;
                        if logo_changed {
                            // B37-L10：快照后频道被删/改源时
                            // UPDATE 命中 0 行，不再虚报 updated。
                            let n = sqlx::query(&ph(
                                "UPDATE channel SET logo_url = ?, updated_at = ? WHERE id = ? AND source_id = ?",
                                self.dialect,
                            ))
                            .bind(item.logo.clone())
                            .bind(epoch(now))
                            .bind(cur.id)
                            .bind(source_id)
                            .execute(&mut *conn)
                            .await?
                            .rows_affected();
                            logo_changed = n > 0;
                        }
                        if cur.status == ChannelStatus::Disabled && source.auto_enable_new {
                            let n = sqlx::query(&ph(
                                "UPDATE channel SET status = 'active', updated_at = ? WHERE id = ? AND source_id = ? AND status = 'disabled'",
                                self.dialect,
                            ))
                            .bind(epoch(now))
                            .bind(cur.id)
                            .bind(source_id)
                            .execute(&mut *conn)
                            .await?
                            .rows_affected();
                            reenabled = n > 0;
                        }
                        if logo_changed || reenabled {
                            // 中23：回写快照，同批后续同键条目以
                            // 最新值为准（A→B→A 后者胜出）。
                            snap.channels[idx].logo_url = item.logo.clone();
                            if reenabled {
                                snap.channels[idx].status = ChannelStatus::Active;
                            }
                            if outcome.metadata_changed.len() < sample_caps.0 {
                                if let Some(full) =
                                    fetch_channel_tx(conn, self.dialect, cur.id).await?
                                {
                                    push_outcome_sample(&mut outcome.metadata_changed, full);
                                }
                            }
                            outcome.metadata_changed_count += 1;
                            outcome.updated += 1;
                        }
                        continue;
                    }
                    let old_url = snap
                        .endpoints
                        .get(&cur.id)
                        .and_then(|e| e.primary_url.as_deref().or(e.first_url.as_deref()))
                        .map(normalize_play_url);
                    let url_changed =
                        old_url.as_deref() != Some(normalize_play_url(&item.url).as_str());
                    // B37-L10：快照陈旧写复核——频道已删/
                    // 改源时命中 0 行，跳过计数与端点写，
                    // 不再虚报 updated、不插孤儿端点。
                    // B42-M2：同写 tvg_id——MySQL ci 匹配下
                    // abc->ABC 的新写法落库，不留旧大小写。
                    let updated_rows = sqlx::query(
                        &ph("UPDATE channel SET tvg_id = ?, name = ?, logo_url = ?, group_title = ?, content_hash = ?, updated_at = ? WHERE id = ? AND source_id = ?", self.dialect),
                    )
                    .bind(tvg.clone())
                    .bind(&item.name)
                    .bind(item.logo.clone())
                    .bind(item_group.clone())
                    .bind(&hash)
                    .bind(epoch(now))
                    .bind(cur.id)
                    .bind(source_id)
                    .execute(&mut *conn)
                    .await?
                    .rows_affected();
                    if updated_rows == 0 {
                        // MySQL 同值更新计 0：行仍在且 hash
                        // 已是目标值时按已更新继续端点判定；
                        // 行已删/改源才跳过。
                        let current_hash: Option<Option<String>> = sqlx::query_scalar(&ph(
                            "SELECT content_hash FROM channel WHERE id = ? AND source_id = ?",
                            self.dialect,
                        ))
                        .bind(cur.id)
                        .bind(source_id)
                        .fetch_optional(&mut *conn)
                        .await?;
                        if current_hash.flatten().as_deref() != Some(hash.as_str()) {
                            continue;
                        }
                    }
                    let mut reenabled = false;
                    if cur.status == ChannelStatus::Disabled && source.auto_enable_new {
                        let n = sqlx::query(&ph(
                            "UPDATE channel SET status = 'active', updated_at = ? WHERE id = ? AND source_id = ? AND status = 'disabled'",
                            self.dialect,
                        ))
                        .bind(epoch(now))
                        .bind(cur.id)
                        .bind(source_id)
                        .execute(&mut *conn)
                        .await?
                        .rows_affected();
                        reenabled = n > 0;
                    }
                    if url_changed {
                        let proto = protocol_for(&item.url, None);
                        let primary_ep_id = snap.endpoints.get(&cur.id).and_then(|e| e.primary_id);
                        // B37-L10：快照主端点已被删/换时更新
                        // 命中 0 行——查现主端点改写，无主
                        // 端点才插入，不留旧 URL 冒充已更新。
                        let mut ep_done = false;
                        if let Some(ep_id) = primary_ep_id {
                            let n = sqlx::query(&ph(
                                "UPDATE channel_endpoint SET url = ?, protocol = ? WHERE id = ? AND channel_id = ?",
                                self.dialect,
                            ))
                            .bind(&item.url)
                            .bind(&proto)
                            .bind(ep_id)
                            .bind(cur.id)
                            .execute(&mut *conn)
                            .await?
                            .rows_affected();
                            ep_done = n > 0;
                            if ep_done {
                                if let Some(ep) = snap.endpoints.get_mut(&cur.id) {
                                    ep.primary_url = Some(item.url.clone());
                                }
                            }
                        }
                        if !ep_done {
                            let current_primary: Option<i64> = sqlx::query_scalar(&ph(
                                "SELECT id FROM channel_endpoint WHERE channel_id = ? AND is_primary <> 0 ORDER BY priority ASC, id ASC LIMIT 1",
                                self.dialect,
                            ))
                            .bind(cur.id)
                            .fetch_optional(&mut *conn)
                            .await?;
                            if let Some(ep_id) = current_primary {
                                sqlx::query(&ph(
                                    "UPDATE channel_endpoint SET url = ?, protocol = ? WHERE id = ? AND channel_id = ?",
                                    self.dialect,
                                ))
                                .bind(&item.url)
                                .bind(&proto)
                                .bind(ep_id)
                                .bind(cur.id)
                                .execute(&mut *conn)
                                .await?;
                                let ep = snap.endpoints.entry(cur.id).or_default();
                                ep.primary_id = Some(ep_id);
                                ep.primary_url = Some(item.url.clone());
                            } else {
                                let ep_id = insert_endpoint_tx(
                                    &mut *conn,
                                    self.dialect,
                                    cur.id,
                                    &item.url,
                                    &proto,
                                    true,
                                    0,
                                )
                                .await?;
                                let ep = snap.endpoints.entry(cur.id).or_default();
                                ep.primary_id = Some(ep_id);
                                ep.primary_url = Some(item.url.clone());
                                if ep.first_url.is_none() {
                                    ep.first_url = Some(item.url.clone());
                                }
                            }
                        }
                    }
                    // 中23：回写快照（旧版不回写，同批 A→B→A
                    // 第三条被陈旧快照判无变化、留 B）。
                    snap.channels[idx].logo_url = item.logo.clone();
                    snap.channels[idx].content_hash = Some(hash.clone());
                    if reenabled {
                        snap.channels[idx].status = ChannelStatus::Active;
                    }
                    let sample_cap = if url_changed {
                        sample_caps.1
                    } else {
                        sample_caps.0
                    };
                    let sample_list = if url_changed {
                        &mut outcome.url_changed
                    } else {
                        &mut outcome.metadata_changed
                    };
                    if sample_list.len() < sample_cap {
                        if let Some(full) = fetch_channel_tx(conn, self.dialect, cur.id).await? {
                            push_outcome_sample(sample_list, full);
                        }
                    }
                    if url_changed {
                        outcome.url_changed_count += 1;
                    } else {
                        outcome.metadata_changed_count += 1;
                    }
                    outcome.updated += 1;
                }
                None => {
                    let status = if source.auto_enable_new {
                        "active"
                    } else {
                        "disabled"
                    };
                    // 中2（v0.1.27）：快照后他源并发插入同
                    // tvg_id 时 INSERT 撞全局唯一键——旧版整批
                    // 1000 台回滚。PG 事务内错误会 abort 整
                    // 事务，先 SAVEPOINT；撞键后回滚到保存点、
                    // 回查该行补登快照并按跨源跳过续跑。
                    // SQLite/MySQL 单语句失败不 abort 事务，
                    // 直接回查跳过。事务语句走 Executor 文本
                    // 协议（同 BEGIN/COMMIT 口径）。
                    use sqlx::Executor as _;
                    let use_savepoint = self.dialect == Dialect::Postgres && tvg.is_some();
                    if use_savepoint {
                        (&mut *conn).execute("SAVEPOINT upsert_insert").await?;
                    }
                    let insert_result = insert_id_tx!(
                        conn,
                        self.dialect,
                        "INSERT INTO channel (tvg_id, name, display_name, logo_url, group_title, language, country, source_id, content_hash, status, visibility, sort_weight, last_checked_at, last_available, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        tvg.clone(),
                        &item.name,
                        None::<String>,
                        item.logo.clone(),
                        item_group.clone(),
                        None::<String>,
                        None::<String>,
                        source_id,
                        &hash,
                        status,
                        "public",
                        0i64,
                        None::<i64>,
                        None::<i64>,
                        epoch(now),
                        epoch(now)
                    );
                    let id = match insert_result {
                        Ok(id) => {
                            if use_savepoint {
                                (&mut *conn)
                                    .execute("RELEASE SAVEPOINT upsert_insert")
                                    .await?;
                            }
                            id
                        }
                        Err(e) => {
                            if use_savepoint {
                                (&mut *conn)
                                    .execute("ROLLBACK TO SAVEPOINT upsert_insert")
                                    .await?;
                                (&mut *conn)
                                    .execute("RELEASE SAVEPOINT upsert_insert")
                                    .await?;
                            }
                            if is_unique_violation_error(&e) {
                                if let Some(t) = &tvg {
                                    let row = sqlx::query(&ph(
                                        &format!(
                                            "SELECT {SNAP_COLS} FROM channel WHERE tvg_id = ?"
                                        ),
                                        self.dialect,
                                    ))
                                    .bind(t.clone())
                                    .fetch_optional(&mut *conn)
                                    .await?;
                                    if let Some(row) = row {
                                        let existing = row_to_snap(&row)?;
                                        let idx = snap.channels.len();
                                        snap.channels.push(existing);
                                        snap.by_key.insert(std::sync::Arc::from(key.as_str()), idx);
                                        skipped_cross_source += 1;
                                        if skipped_sample.is_none() {
                                            skipped_sample = Some(key.clone());
                                        }
                                        continue;
                                    }
                                }
                            }
                            return Err(e);
                        }
                    };
                    let proto = protocol_for(&item.url, None);
                    let ep_id = insert_endpoint_tx(
                        &mut *conn,
                        self.dialect,
                        id,
                        &item.url,
                        &proto,
                        true,
                        0,
                    )
                    .await?;
                    let ch = Channel {
                        id,
                        tvg_id: tvg.clone(),
                        name: item.name.clone(),
                        display_name: None,
                        logo_url: item.logo.clone(),
                        group_title: item_group.clone(),
                        language: None,
                        country: None,
                        source_id: Some(source_id),
                        content_hash: Some(hash.clone()),
                        status: if status == "active" {
                            ChannelStatus::Active
                        } else {
                            ChannelStatus::Disabled
                        },
                        visibility: "public".to_string(),
                        sort_weight: 0,
                        last_checked_at: None,
                        last_available: None,
                        created_at: now,
                        updated_at: now,
                    };
                    // M16：新行补登 by_key/endpoints，同批同键
                    // 后续条目走更新分支（后者胜出）。
                    let idx = snap.channels.len();
                    snap.channels.push(SnapChannel {
                        id,
                        tvg_id: tvg,
                        logo_url: item.logo.clone(),
                        source_id: Some(source_id),
                        content_hash: Some(hash),
                        status: ch.status.clone(),
                    });
                    snap.by_key.insert(std::sync::Arc::from(key.as_str()), idx);
                    snap.endpoints.insert(
                        id,
                        SnapEndpoint {
                            primary_id: Some(ep_id),
                            primary_url: Some(item.url.clone()),
                            first_url: Some(item.url.clone()),
                        },
                    );
                    let _ = proto;
                    push_outcome_sample(&mut outcome.added_channels, ch);
                    outcome.added += 1;
                }
            }
        }
        if skipped_cross_source > 0 {
            tracing::warn!(
                "upsert source={source_id}: skipped {skipped_cross_source} channel(s) owned by another source/manual (sample key={})",
                skipped_sample.as_deref().unwrap_or("")
            );
        }
        Ok(())
    }

    /// `upsert_channels` 的缺失处理：订阅里消失的频道按源 `on_missing`
    ///（disable 默认 / delete）处理。先收齐 id 再分批 bulk 写，每 500
    /// id 一块、每块一个短事务，块间释放写锁；逐行写在
    /// 源里有几十万台时会把小文件上传也拖垮（实测 88 万台消失时每行
    /// 约 4 秒）。`missing` / `removed` 记入 `outcome`，供 `sync_diff`
    /// 与调用方计数；某块失败时已提交的块保留，错误向上传播（见
    /// `upsert_channels` ③）。
    async fn apply_missing(
        &self,
        source: &PlaylistSource,
        snap: &UpsertSnapshot,
        seen_keys: &HashSet<String>,
        now: DateTime<Utc>,
        outcome: &mut SyncOutcome,
    ) -> anyhow::Result<()> {
        let mut missing_ids: Vec<i64> = Vec::new();
        for idx in 0..snap.existing_len {
            // B42-L10：同键重复后行即使键被 seen 也清理。
            if seen_keys.contains(&*snap.existing_keys[idx])
                && !snap.duplicate_existing_ids.contains(&snap.channels[idx].id)
            {
                continue;
            }
            missing_ids.push(snap.channels[idx].id);
        }
        // B37-L10：removed 只计实际删除/禁用数——旧版按
        // 快照 missing 候选计数，已禁用频道每轮同步重复
        // 计 removed、快照后已删/改源的也虚报。样本先按
        // 候选预取（delete 后行不存在），块处理后按实际
        // 处理 id 过滤。
        // 中6：missing 样本按 id 批量回查全量行（≤1000）。
        let mut missing_sample: Vec<Channel> = Vec::new();
        if outcome.missing.len() < OUTCOME_SAMPLE_CAP && !missing_ids.is_empty() {
            let want: Vec<i64> = missing_ids
                .iter()
                .take(OUTCOME_SAMPLE_CAP - outcome.missing.len())
                .copied()
                .collect();
            let mut by_id: HashMap<i64, Channel> = HashMap::new();
            for chunk in want.chunks(500) {
                let mut sql = format!("SELECT {CHANNEL_COLS} FROM channel WHERE id IN (");
                push_in_list(&mut sql, "", chunk.len());
                let sql = ph(&sql, self.dialect);
                let mut q = sqlx::query(&sql);
                for id in chunk {
                    q = q.bind(*id);
                }
                for r in q.fetch_all(&self.pool).await? {
                    let ch = row_to_channel(&r)?;
                    by_id.insert(ch.id, ch);
                }
            }
            for id in want {
                if let Some(ch) = by_id.remove(&id) {
                    missing_sample.push(ch);
                }
            }
        }
        if missing_ids.is_empty() {
            return Ok(());
        }
        // 注意：OnMissing 未派生 Copy，用 == 比较，不移出字段。
        let delete = source.on_missing == iptv_dto::OnMissing::Delete;
        // B35-M3：missing id 按升序处理（快照序即 id 序，
        // 仍显式排序保证锁序），每块死锁有界重试（块事务
        // 回滚后重跑不重复删/禁）。
        missing_ids.sort_unstable();
        let mut actually_removed: HashSet<i64> = HashSet::new();
        for chunk in missing_ids.chunks(500) {
            let ids: Vec<i64> = chunk.to_vec();
            let mut attempt = 0;
            loop {
                match self.apply_missing_chunk(source.id, &ids, delete, now).await {
                    Ok(done_ids) => {
                        actually_removed.extend(done_ids);
                        break;
                    }
                    Err(e) if is_deadlock_error(&e) && attempt < 3 => {
                        attempt += 1;
                        tokio::time::sleep(std::time::Duration::from_millis(50 * attempt as u64))
                            .await;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        outcome.removed += actually_removed.len() as i64;
        for ch in missing_sample {
            if actually_removed.contains(&ch.id) {
                push_outcome_sample(&mut outcome.missing, ch);
            }
        }
        Ok(())
    }

    /// `apply_missing` 单块：开短事务（SQLite BEGIN
    /// IMMEDIATE / 其余 pool.begin）执行 chunk_tx。
    async fn apply_missing_chunk(
        &self,
        source_id: i64,
        ids: &[i64],
        delete: bool,
        now: DateTime<Utc>,
    ) -> anyhow::Result<Vec<i64>> {
        if self.dialect == Dialect::Sqlite {
            let mut conn = WriteTx::begin(&self.pool, self.dialect).await?;
            let r = self
                .apply_missing_chunk_tx(source_id, ids, delete, now, &mut conn)
                .await;
            match r {
                Ok(done) => {
                    conn.commit().await?;
                    Ok(done)
                }
                Err(e) => {
                    let _ = conn.rollback().await;
                    Err(e)
                }
            }
        } else {
            let mut tx = self.pool.begin().await?;
            let conn: &mut AnyConn = &mut tx;
            let done = self
                .apply_missing_chunk_tx(source_id, ids, delete, now, conn)
                .await?;
            tx.commit().await?;
            Ok(done)
        }
    }

    /// `apply_missing` 的单块写入（事务内本体）：先按 id
    /// 序锁 channel 行并复核 source_id（B35-M3：旧版先删
    /// endpoint 与统一锁序反序、且快照后频道被改源仍删），
    /// 再端点删 + 频道删/禁，任何 `?` 返回即回滚本块。
    async fn apply_missing_chunk_tx(
        &self,
        source_id: i64,
        ids: &[i64],
        delete: bool,
        now: DateTime<Utc>,
        conn: &mut AnyConn,
    ) -> anyhow::Result<Vec<i64>> {
        let mut lock_sql =
            String::from("SELECT id, status FROM channel WHERE source_id = ? AND id IN (");
        push_in_list(&mut lock_sql, "", ids.len());
        lock_sql.push_str(&format!(" ORDER BY id ASC{}", for_update(self.dialect)));
        let lock_sql = ph(&lock_sql, self.dialect);
        let mut lq = sqlx::query(&lock_sql).bind(source_id);
        for id in ids {
            lq = lq.bind(*id);
        }
        let matched_rows = lq.fetch_all(&mut *conn).await?;
        let matched: Vec<i64> = matched_rows
            .iter()
            .map(|r| r_i64(r, "id"))
            .collect::<anyhow::Result<Vec<_>>>()?;
        if matched.is_empty() {
            return Ok(Vec::new());
        }
        // B37-L10：disable 模式只有 active→disabled 算
        // removed（已禁用不重复计）；delete 模式删掉的
        // 都算。
        let active_ids: Vec<i64> = matched_rows
            .iter()
            .filter(|r| r_string(r, "status").ok().as_deref() == Some("active"))
            .map(|r| r_i64(r, "id"))
            .collect::<anyhow::Result<Vec<_>>>()?;
        if delete {
            let mut sql = String::from("DELETE FROM channel_endpoint WHERE channel_id IN (");
            push_in_list(&mut sql, "", matched.len());
            let sql = ph(&sql, self.dialect);
            let mut q = sqlx::query(&sql);
            for id in &matched {
                q = q.bind(*id);
            }
            q.execute(&mut *conn).await?;
            delete_channel_refs_tx(conn, self.dialect, &matched).await?;
            let mut sql = String::from("DELETE FROM channel WHERE id IN (");
            push_in_list(&mut sql, "", matched.len());
            let sql = ph(&sql, self.dialect);
            let mut q = sqlx::query(&sql);
            for id in &matched {
                q = q.bind(*id);
            }
            q.execute(&mut *conn).await?;
        } else {
            let mut sql = String::from(
                "UPDATE channel SET status = 'disabled', updated_at = ? WHERE id IN (",
            );
            push_in_list(&mut sql, "", matched.len());
            sql.push_str(" AND status = 'active'");
            let sql = ph(&sql, self.dialect);
            let mut q = sqlx::query(&sql).bind(epoch(now));
            for id in &matched {
                q = q.bind(*id);
            }
            q.execute(&mut *conn).await?;
        }
        Ok(if delete { matched } else { active_ids })
    }
    /// M-D：差异读 V9 `sync_diff` 表（不再读进程内缓存，重启/多实例下仍
    /// 可查）；从未同步过的源返回空差异。
    pub async fn get_sync_diff(&self, source_id: i64) -> anyhow::Result<SyncDiff> {
        let row = sqlx::query(&ph(
            "SELECT diff_json FROM sync_diff WHERE source_id = ?",
            self.dialect,
        ))
        .bind(source_id)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(SyncDiff {
                added: vec![],
                metadata_changed: vec![],
                url_changed: vec![],
                missing: vec![],
                ..Default::default()
            });
        };
        let json = r_string(&row, "diff_json")?;
        let mut diff: SyncDiff = serde_json::from_str(&json)?;
        // 旧行 JSON 无 `*_total` 字段（反序列化为 0）时用列表长度回退；
        // 新行被截断时 total 已是真实总数，不动它。
        if diff.added_total == 0 {
            diff.added_total = diff.added.len() as u64;
        }
        if diff.metadata_changed_total == 0 {
            diff.metadata_changed_total = diff.metadata_changed.len() as u64;
        }
        if diff.url_changed_total == 0 {
            diff.url_changed_total = diff.url_changed.len() as u64;
        }
        if diff.missing_total == 0 {
            diff.missing_total = diff.missing.len() as u64;
        }
        Ok(diff)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct Fixture {
        store: Store,
        path: std::path::PathBuf,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
            let _ = std::fs::remove_file(format!("{}-wal", self.path.display()));
            let _ = std::fs::remove_file(format!("{}-shm", self.path.display()));
        }
    }

    async fn setup() -> Fixture {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("iptv-store-md-{}-{}.db", std::process::id(), n));
        let url = format!("sqlite://{}?mode=rwc", path.display());
        let store = Store::connect(&url).await.expect("connect sqlite");
        store.migrate().await.expect("migrate");
        Fixture { store, path }
    }

    async fn make_source(s: &Store) -> PlaylistSource {
        s.create_source(&CreateSourceRequest {
            name: "m-d 源".to_string(),
            url: Some("https://example.com/list.m3u".to_string()),
            sync_interval_sec: None,
            http_headers: None,
            epg_url: None,
            on_missing: None,
            auto_enable_new: Some(true),
            enabled: None,
        })
        .await
        .unwrap()
    }

    fn ch(tvg: &str, name: &str, url: &str) -> NormalizedChannel {
        NormalizedChannel {
            tvg_id: Some(tvg.to_string()),
            name: name.to_string(),
            logo: None,
            group: Some("央视".to_string()),
            url: url.to_string(),
            catchup: None,
            catchup_source: None,
            vlc_opts: Vec::new(),
            kodi_props: Vec::new(),
        }
    }

    fn patch_req(sort_weight: i32, display_name: &str) -> UpdateChannelRequest {
        UpdateChannelRequest {
            tvg_id: None,
            name: None,
            display_name: Some(display_name.to_string()),
            logo_url: None,
            group_title: None,
            status: None,
            visibility: None,
            sort_weight: Some(sort_weight),
            play_url: None,
            backup_url: None,
        }
    }

    #[tokio::test]
    async fn upsert_is_atomic_on_failure() {
        // M-D / v0.1.6 分批提交：单批次内仍是原子的——中途注入失败（触发器
        // 让名为 `__boom__` 的行 INSERT 报错），同批先插入的好行不在库里，
        // 原有行不受影响，`sync_diff` 仍是上一次成功的差异（不被失败的导入
        // 覆盖）。跨批次的已提交保留见 `upsert_batches_commit_before_failure`。
        let fx = setup().await;
        let s = &fx.store;
        let src = make_source(s).await;
        let out = s
            .upsert_channels(
                src.id,
                vec![ch("cctv1.cn", "CCTV-1", "https://x.example/cctv1.m3u8")],
            )
            .await
            .unwrap();
        assert_eq!(out.added, 1);
        let orig_id = out.added_channels[0].id;

        sqlx::query(
            "CREATE TRIGGER upsert_atomic_fail BEFORE INSERT ON channel \
             WHEN NEW.name = '__boom__' \
             BEGIN SELECT RAISE(ABORT, 'injected failure'); END",
        )
        .execute(s.pool())
        .await
        .unwrap();
        let err = s
            .upsert_channels(
                src.id,
                vec![
                    ch("cctv9.cn", "CCTV-9", "https://x.example/cctv9.m3u8"),
                    ch("boom.cn", "__boom__", "https://x.example/boom.m3u8"),
                ],
            )
            .await
            .expect_err("boom 行必须让整批失败");
        assert!(err.to_string().contains("injected failure"));

        // 半导入检查：同批的好行未入库，原有行完好。
        assert!(s.get_channel(orig_id).await.unwrap().is_some());
        assert_eq!(
            s.get_channel(orig_id).await.unwrap().unwrap().name,
            "CCTV-1"
        );
        let page = s
            .list_channels(&PageQuery::default(), None, None)
            .await
            .unwrap();
        assert_eq!(page.total, 1, "失败的导入不得留半导入频道");
        // 差异仍是上一次成功的（added 1 条），不是失败导入的。
        let diff = s.get_sync_diff(src.id).await.unwrap();
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].tvg_id.as_deref(), Some("cctv1.cn"));
    }

    #[tokio::test]
    async fn upsert_batches_commit_before_failure() {
        // v0.1.6 WAL 大库修复：分批提交——第 2 批失败时第 1 批（1000 台）已
        // 提交保留，错误里注明已入库数；`sync_diff` 仍是上一次成功的差异。
        let fx = setup().await;
        let s = &fx.store;
        let src = make_source(s).await;
        sqlx::query(
            "CREATE TRIGGER upsert_batch_fail BEFORE INSERT ON channel \
             WHEN NEW.name = '__boom__' \
             BEGIN SELECT RAISE(ABORT, 'injected failure'); END",
        )
        .execute(s.pool())
        .await
        .unwrap();
        let mut items: Vec<NormalizedChannel> = (0..1000)
            .map(|i| {
                ch(
                    &format!("t{i}.cn"),
                    &format!("CH{i}"),
                    &format!("https://x.example/t{i}.m3u8"),
                )
            })
            .collect();
        items.push(ch("boom.cn", "__boom__", "https://x.example/boom.m3u8"));
        let err = s
            .upsert_channels(src.id, items)
            .await
            .expect_err("第 2 批必须失败");
        let msg = err.to_string();
        assert!(msg.contains("injected failure"), "{msg}");
        assert!(msg.contains("1000 items committed"), "{msg}");
        assert!(msg.contains("added=1000"), "{msg}");
        let page = s
            .list_channels(&PageQuery::default(), None, None)
            .await
            .unwrap();
        assert_eq!(page.total, 1000, "第 1 批已提交保留");
        let diff = s.get_sync_diff(src.id).await.unwrap();
        assert_eq!(diff.added.len(), 0, "失败的导入不写差异");
    }

    #[tokio::test]
    async fn sync_diff_lists_are_capped_but_totals_kept() {
        // v0.1.6 WAL 大库修复：差异列表落库时截断到 1000 条（否则 54 万台
        // 的 missing 写成 214MB 单行 JSON，一条 UPDATE 持写锁 72 秒），
        // 真实总数记在 `*_total` 里，读回仍是全量计数。
        let fx = setup().await;
        let s = &fx.store;
        let src = make_source(s).await;
        let items: Vec<NormalizedChannel> = (0..1005)
            .map(|i| {
                ch(
                    &format!("t{i}.cn"),
                    &format!("CH{i}"),
                    &format!("https://x.example/t{i}.m3u8"),
                )
            })
            .collect();
        let out = s.upsert_channels(src.id, items).await.unwrap();
        assert_eq!(out.added, 1005);
        let diff = s.get_sync_diff(src.id).await.unwrap();
        assert_eq!(diff.added.len(), 1000, "落库列表截断到 1000 条");
        assert_eq!(diff.added_total, 1005, "真实总数保留");
        assert!(diff.missing.is_empty());
        assert_eq!(diff.missing_total, 0);
    }

    #[tokio::test]
    async fn sync_diff_totals_fall_back_to_len_for_legacy_rows() {
        // 旧行 JSON 无 `*_total` 字段：读回时用列表长度回退，计数不丢。
        let fx = setup().await;
        let s = &fx.store;
        let src = make_source(s).await;
        s.upsert_channels(
            src.id,
            vec![
                ch("cctv1.cn", "CCTV-1", "https://x.example/cctv1.m3u8"),
                ch("cctv2.cn", "CCTV-2", "https://x.example/cctv2.m3u8"),
            ],
        )
        .await
        .unwrap();
        let mut v = serde_json::to_value(s.get_sync_diff(src.id).await.unwrap()).unwrap();
        let o = v.as_object_mut().unwrap();
        for k in [
            "added_total",
            "metadata_changed_total",
            "url_changed_total",
            "missing_total",
        ] {
            o.remove(k);
        }
        let legacy = serde_json::to_string(&v).unwrap();
        assert!(!legacy.contains("total"));
        sqlx::query("UPDATE sync_diff SET diff_json = ? WHERE source_id = ?")
            .bind(legacy)
            .bind(src.id)
            .execute(s.pool())
            .await
            .unwrap();
        let diff = s.get_sync_diff(src.id).await.unwrap();
        assert_eq!(diff.added.len(), 2);
        assert_eq!(diff.added_total, 2, "旧行读回时 total 用 len() 回退");
        assert_eq!(diff.missing_total, 0);
    }

    #[tokio::test]
    async fn upsert_reenables_disabled_channel_when_auto_enable_new() {
        // 快照为 disabled 且 auto_enable_new 时，改名导入应按行现值重启用。
        let fx = setup().await;
        let s = &fx.store;
        let src = make_source(s).await;
        let out = s
            .upsert_channels(
                src.id,
                vec![ch("cctv1.cn", "CCTV-1", "https://x.example/cctv1.m3u8")],
            )
            .await
            .unwrap();
        let id = out.added_channels[0].id;
        let req = UpdateChannelRequest {
            tvg_id: None,
            name: None,
            display_name: None,
            logo_url: None,
            group_title: None,
            status: Some(ChannelStatus::Disabled),
            visibility: None,
            sort_weight: None,
            play_url: None,
            backup_url: None,
        };
        s.update_channel(id, &req).await.unwrap();
        assert_eq!(
            s.get_channel(id).await.unwrap().unwrap().status,
            ChannelStatus::Disabled
        );
        let out = s
            .upsert_channels(
                src.id,
                vec![ch("cctv1.cn", "CCTV-1-HD", "https://x.example/cctv1.m3u8")],
            )
            .await
            .unwrap();
        assert_eq!(out.updated, 1);
        assert_eq!(
            s.get_channel(id).await.unwrap().unwrap().status,
            ChannelStatus::Active
        );
    }

    #[tokio::test]
    async fn upsert_does_not_clobber_concurrent_channel_patch() {
        // v0.1.6 WAL 大库修复：导入期间并发 PATCH 的字段在导入完成后仍在。
        // 目标行在最后一批（改名触发 UPDATE 分支）；观察者等第一批提交后
        // 才 PATCH 一次（此时快照已取、目标批尚未写）；旧写法会用快照的
        // active 把 PATCH 的 disabled 盖回。
        let fx = setup().await;
        let s = &fx.store;
        let src = make_source(s).await;
        let prefill: Vec<NormalizedChannel> = (0..2500)
            .map(|i| {
                ch(
                    &format!("tvg{i}.cn"),
                    &format!("CH{i}"),
                    &format!("https://x.example/t{i}.m3u8"),
                )
            })
            .collect();
        let out = s.upsert_channels(src.id, prefill).await.unwrap();
        assert_eq!(out.added, 2500);
        let first_id = out.added_channels[0].id;
        // 中26：added_channels 只留 1000 样本，目标行 id 按样本首行
        // +2499 推（全新库顺序插入 id 连续，目标在最后一批）。
        let target_id = first_id + 2499;
        let items: Vec<NormalizedChannel> = (0..2500)
            .map(|i| {
                ch(
                    &format!("tvg{i}.cn"),
                    &format!("CH{i}-v2"),
                    &format!("https://x.example/t{i}.m3u8"),
                )
            })
            .collect();
        let (upsert_r, _) = tokio::join!(s.upsert_channels(src.id, items), async {
            loop {
                if let Ok(Some(first)) = s.get_channel(first_id).await {
                    if first.name == "CH0-v2" {
                        break;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            let req = UpdateChannelRequest {
                tvg_id: None,
                name: None,
                display_name: Some("PATCHED".to_string()),
                logo_url: None,
                group_title: None,
                status: Some(ChannelStatus::Disabled),
                visibility: None,
                sort_weight: None,
                play_url: None,
                backup_url: None,
            };
            let _ = s.update_channel(target_id, &req).await;
        });
        let out = upsert_r.unwrap();
        assert_eq!(out.updated, 2500);
        let target = s.get_channel(target_id).await.unwrap().unwrap();
        assert_eq!(target.name, "CH2499-v2", "M3U 改名应落库");
        assert_eq!(
            target.status,
            ChannelStatus::Disabled,
            "并发 PATCH 的 status 不得被快照值盖回"
        );
        assert_eq!(
            target.display_name.as_deref(),
            Some("PATCHED"),
            "并发 PATCH 的 display_name 不得丢失"
        );
    }

    #[tokio::test]
    async fn concurrent_claim_second_is_rejected() {
        // M-D：上传与 Worker 同步共用 `claim_source_sync`——同一源并发认领
        // 恰好一方成功；`is_source_syncing` 在认领期间为真，释放（写回 ok）
        // 后为假，之后可再次认领。`trigger_sync` 与 `run_upload_task` 都以
        // 这两个原语为准，故本测试覆盖“第二次应被拒或串行化”。
        let fx = setup().await;
        let s = &fx.store;
        let src = make_source(s).await;
        let next = Utc::now() + chrono::Duration::seconds(src.sync_interval_sec);
        let (first, second) = tokio::join!(
            s.claim_source_sync_token(src.id, next),
            s.claim_source_sync_token(src.id, next),
        );
        let (first, first_token) = first.unwrap();
        let (second, second_token) = second.unwrap();
        let token = first_token.or(second_token).expect("winner token");
        assert!(
            first ^ second,
            "并发认领恰好一方成功 first={first} second={second}"
        );
        assert!(s.is_source_syncing(src.id).await.unwrap());
        // 串行再认领同样被拒。
        assert!(!s.claim_source_sync(src.id, next).await.unwrap());
        // 释放后恢复：可再次认领，且 `is_source_syncing` 为假。
        // B42-L14：释放走带 token 回写（无 token 路径
        // 不再绕鲜活认领）。
        assert!(s
            .update_source_sync_claimed(src.id, &token, next, "ok", None)
            .await
            .unwrap());
        assert!(!s.is_source_syncing(src.id).await.unwrap());
        assert!(s.claim_source_sync(src.id, next).await.unwrap());
        assert!(s.is_source_syncing(src.id).await.unwrap());
        // 不存在的源不在同步中（trigger_sync 先做存在性校验，这里只保
        // 证读端不报错）。
        assert!(!s.is_source_syncing(src.id + 9999).await.unwrap());
    }

    #[tokio::test]
    async fn patch_fields_survive_concurrent_upsert() {
        // M-D：upsert 期间 PATCH 的字段在导入完成后仍在。PATCH 只改
        // `sort_weight` / `display_name`（upsert 不写这两列），upsert 只改
        // `name` 等导入列；三轮并发跑下来两边的值都在——旧的全行 UPDATE
        // 写法会在 PATCH 读-改-写跨过 upsert 提交时把对方改动盖掉。
        let fx = setup().await;
        let s = &fx.store;
        let src = make_source(s).await;
        let out = s
            .upsert_channels(
                src.id,
                vec![ch("cctv1.cn", "CCTV-1", "https://x.example/cctv1.m3u8")],
            )
            .await
            .unwrap();
        let chan_id = out.added_channels[0].id;
        for round in 0..3i32 {
            let mut items: Vec<NormalizedChannel> = (0..3000)
                .map(|i| {
                    ch(
                        &format!("r{round}-ch{i}.cn"),
                        &format!("CH-{round}-{i}"),
                        &format!("https://x.example/r{round}-{i}.m3u8"),
                    )
                })
                .collect();
            items.push(ch(
                "cctv1.cn",
                &format!("CCTV-1 v{round}"),
                "https://x.example/cctv1.m3u8",
            ));
            let req = patch_req(100 + round, &format!("display-{round}"));
            let (up, patched) = tokio::join!(
                s.upsert_channels(src.id, items),
                s.update_channel(chan_id, &req),
            );
            let up = up.unwrap();
            assert_eq!(up.added, 3000);
            let patched = patched.unwrap().expect("PATCH 目标频道存在");
            assert_eq!(patched.sort_weight, 100 + round);
            let after = s.get_channel(chan_id).await.unwrap().unwrap();
            assert_eq!(
                after.sort_weight,
                100 + round,
                "第 {round} 轮 sort_weight 被盖掉"
            );
            assert_eq!(
                after.display_name.as_deref(),
                Some(format!("display-{round}").as_str()),
                "第 {round} 轮 display_name 被盖掉"
            );
            assert_eq!(
                after.name,
                format!("CCTV-1 v{round}"),
                "第 {round} 轮导入改名未生效"
            );
        }
    }

    #[tokio::test]
    async fn sync_diff_survives_reconnect() {
        // M-D：`last_diffs` 不再是进程内缓存——同一库文件上新开 Store
        //（模拟重启），`get_sync_diff` 仍能读到上次同步的差异。
        let fx = setup().await;
        let s = &fx.store;
        let src = make_source(s).await;
        s.upsert_channels(
            src.id,
            vec![
                ch("cctv1.cn", "CCTV-1", "https://x.example/cctv1.m3u8"),
                ch("cctv5.cn", "CCTV-5", "https://x.example/cctv5.m3u8"),
            ],
        )
        .await
        .unwrap();
        let url = format!("sqlite://{}?mode=rwc", fx.path.display());
        let store2 = Store::connect(&url).await.expect("reconnect sqlite");
        store2.migrate().await.expect("migrate again");
        let diff = store2.get_sync_diff(src.id).await.unwrap();
        assert_eq!(diff.added.len(), 2);
        assert!(diff.missing.is_empty());
        // 从未同步过的源返回空差异。
        let diff2 = store2.get_sync_diff(src.id + 9999).await.unwrap();
        assert!(diff2.added.is_empty() && diff2.missing.is_empty());
    }
}
