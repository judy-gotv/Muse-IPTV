//! 存储层（开发文档 §1.1、§9、§10）。
//!
//! 实现方式：`sqlx::AnyPool`，同一套 SQL 跑 PostgreSQL / MySQL / SQLite，
//! 只改 `DATABASE_URL`，业务代码不改（§10.4）。
//!
//! 聚合的 trait 层见 `repositories`（m20）：`ChannelRepository` /
//! `UserRepository` / `SourceRepository` / `PlanRepository` /
//! `GroupRepository` / `EpgRepository`，`Store` 为其实现；
//! 方言不走 `db-*` feature 门控
//! （理由见 `repositories` 模块头注释与 `docs/ACCEPTANCE.md`）。
//!
//! # 可移植性约定（§10.2 的坑位，写代码前先读）
//! - 时间一律存 epoch 秒 `BIGINT`（docs/CONTRACTS.md）：`sqlx::Any` 只支持
//!   `bool/i16/i32/i64/f32/f64/String/Vec<u8>`，没有 `DateTime`/`Json` 类型，
//!   因此文档 §9 的 `TIMESTAMPTZ` / `DATETIME(6)` 在迁移文件里映射为 `BIGINT`
//!   epoch 秒，`JSONB` / `JSON` 映射为 `TEXT`（JSON 字符串），`INET` 映射为
//!   `TEXT`。主键与索引仍按方言区分（PG `BIGSERIAL` 与部分索引、MySQL
//!   `BIGINT AUTO_INCREMENT`、SQLite `INTEGER PRIMARY KEY AUTOINCREMENT`）。
//! - 占位符：SQL 文本里一律写 `?`，执行前由 `ph()` 按方言改写
//!   （PostgreSQL 只认 `$1..$n`；sqlx::Any **不会**替我们改写，原样发
//!   过去 PG 报 `syntax error at or near ","`，2026-11-25 CI 契约测试
//!   实测）。`sqlx::query` / `query_scalar` 调用点一律包 `ph()`；
//!   `QueryBuilder::push_bind` 同样写 `?`，故列表查询不用它，见 `DynSql`
//!   模式（手拼字符串 + `ph()` + 按顺序 `.bind()`）。
//! - 布尔存 `INTEGER` 0/1，避免三驱动的 bool 编解码差异。
//! - 新增行取 id：PG 用 `INSERT ... RETURNING id`，MySQL 用
//!   `SELECT LAST_INSERT_ID()`，SQLite 用 `SELECT last_insert_rowid()`
//!   （§10.2 坑 #5），见 `insert_id!` 宏。
//! - `system_setting` 表的列名用 `setting_key` / `setting_value`（`key` 在
//!   MySQL 是保留字，同一套 SQL 不能在三方言下都裸写 `key`）。
// 作者: Passwd Word

use chrono::{DateTime, Utc};
use iptv_dto::*;
use sqlx::any::AnyRow;
pub(crate) use sqlx::Executor;
use sqlx::{AnyPool, Row};
use std::collections::HashMap;

mod admin;
mod channels;
mod epg;
mod i18n;
mod plans;
mod playback;
mod points;
mod portal;
mod repositories;
mod settings;
mod sources;
mod upload_tasks;
mod users;

pub use channels::{EndpointPatch, SubscriptionChannel};
pub use playback::{MAX_ACTIVE_PLAYBACK_INSTANCES, PLAYBACK_INSTANCE_LIMIT_MARKER};
pub use repositories::{
    ChannelRepository, EpgRepository, GroupRepository, PlanRepository, SourceRepository,
    UserRepository,
};
pub use sources::SOURCE_SYNC_IN_PROGRESS_MARKER;
pub use upload_tasks::{UPLOAD_TASK_MAX_ROWS, UPLOAD_TASK_RETENTION_SECS, UPLOAD_TASK_STALE_SECS};

/// 数据库方言（由 `DATABASE_URL` 的 scheme 判定）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    Postgres,
    MySql,
    Sqlite,
}

impl std::fmt::Display for Dialect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Dialect::Postgres => "postgres",
            Dialect::MySql => "mysql",
            Dialect::Sqlite => "sqlite",
        })
    }
}

/// 系统设置缓存内容：(代次, 读出时刻, 整表键值)。读出时刻
/// 为 None 表示已失效占位（只带代次）——旧版用
/// `Instant::now() - 3600s` 造过期时刻，进程启动不足 1 小时
/// 时下溢 panic（B-L1）。
type SettingsCache = Option<(
    u64,
    Option<std::time::Instant>,
    HashMap<String, serde_json::Value>,
)>;

/// 存储入口。`Arc<Store>` 由 `iptv-api::AppState` 持有。
pub struct Store {
    pool: AnyPool,
    dialect: Dialect,
    // M-D（v0.1.6）：`last_diffs` 进程内缓存已删——`upsert_channels` 的差异
    // 现随事务一起写 V9 `sync_diff` 表（见 channels.rs `save_sync_diff_tx`），
    // `get_sync_diff` 直接读库；重启/多实例下仍可查，失败的导入不留差异。
    /// 系统设置缓存（M1）：整表一次读出，60 秒 TTL；`set_setting` 清空。
    /// 跨进程（API 与 Worker 各自）最多 stale 60 秒，设置类读操作可接受。
    settings_cache: std::sync::RwLock<SettingsCache>,
    /// B-M4/B-L2：分组改名级联 + 设默认串行化（进程内）。
    /// 改名级联跨多批短事务，无串行化时并发 A→B、B→C 会
    /// 留下 B 组频道；设默认并发会撞唯一索引。跨进程只有
    /// API 写分组，进程内锁足够；崩溃续跑靠 pending 记录。
    group_rename_lock: tokio::sync::Mutex<()>,
    /// B-L8：play_credential_version 列存在性缓存——acquire
    /// 热路径每请求查 information_schema/PRAGMA 是浪费；
    /// 列只会随迁移出现不会消失，查到 true 后永久缓存，
    /// false 时每次重查（迁移落地后自动转 true）。
    has_play_credential_col: std::sync::atomic::AtomicBool,
    /// B42-M3：过滤器 batch_move/delete 并发上限——每路
    /// 持快照连接 + 块事务连接共 2 条，池只有 5 条；
    /// 5 路并发各持快照等第二连接自死锁到 acquire 超时。
    /// 限 2 路（最多占 4 条）留 1 条给其他请求。
    batch_filter_semaphore: tokio::sync::Semaphore,
    /// B45-L6：只读快照并发上限——快照列表分页全程
    /// 各占 1 池连接（池上限 5），并发列表叠加
    /// batch 双连接可把池占满、热路径 acquire 超时；
    /// 快照限 2 路、排队有界，余 3 连接给热路径。
    snapshot_semaphore: std::sync::Arc<tokio::sync::Semaphore>,
}

impl Store {
    /// 按 URL scheme 判定方言并建池。
    /// 支持 `postgres://` / `postgresql://`、`mysql://` / `mariadb://`、`sqlite://`。
    pub async fn connect(database_url: &str) -> anyhow::Result<Self> {
        // sqlx::Any 的驱动必须先注册（否则 "No drivers installed"），
        // 该函数内部用 Once 保证只注册一次，多次调用安全。
        sqlx::any::install_default_drivers();
        let lower = database_url.trim().to_ascii_lowercase();
        let dialect = if lower.starts_with("postgres") {
            Dialect::Postgres
        } else if lower.starts_with("mysql") || lower.starts_with("mariadb") {
            Dialect::MySql
        } else if lower.starts_with("sqlite") {
            Dialect::Sqlite
        } else {
            // 低25：URL 可能含密码，错误信息只报支持的 scheme，
            // 绝不回显 DATABASE_URL 原文。
            anyhow::bail!("不支持的 DATABASE_URL（仅支持 postgres://、mysql://、sqlite://）");
        };
        // SQLite 首次启动要建库文件：sqlx 默认 create_if_missing=false，
        // 不带 mode 参数的 sqlite URL 一律补 ?mode=rwc（显式带 mode 的不动）。
        let url_owned;
        let url = if lower.starts_with("sqlite") && !database_url.contains("mode=") {
            url_owned = if database_url.contains('?') {
                format!("{database_url}&mode=rwc")
            } else {
                format!("{database_url}?mode=rwc")
            };
            url_owned.as_str()
        } else {
            database_url
        };
        // M-B（v0.1.6）：SQLite 写锁竞争。`Store::connect` 此前只设
        // `max_connections(5)`，无任何 SQLite 连接选项：默认回滚日志模式 +
        // busy_timeout 仅 5 秒（sqlx-sqlite 0.8.6 `options/mod.rs:201`），
        // 5000 台 upsert 的写风暴期间并发 PATCH 大量报 500。修法只动
        // SQLite 分支，PG/MySQL 不受影响：
        // - `journal_mode=WAL`：文件级持久，设一次即 sticky；WAL 下写提交
        //   不再阻塞读。每个新连接都重申一次是无害的（已是 WAL 时返回 wal）。
        // - `synchronous=NORMAL`：WAL 下的常规搭配。取舍：FULL 更安全
        //   （每次提交都 fsync），但更慢；NORMAL 在 WAL 下只在操作系统崩溃/
        //   掉电时可能丢最近已提交事务，应用崩溃不丢——本服务取 NORMAL。
        // - `busy_timeout` 是连接级设置：必须对池内每个连接生效，故用
        //   `after_connect` 钩子（已核实 sqlx 0.8.6：`AnyPoolOptions` 即
        //   `PoolOptions<Any>`，`PoolOptions::after_connect` 可用），而不是
        //   只在 `migrate()` 里对一条连接执行一次。15 秒。
        // 中19：显式 acquire_timeout（此前靠 sqlx 默认 30 秒，
        // 长事务占满 5 连接时热路径排队半分钟才报错）；方言级
        // lock/statement timeout 在 after_connect 里对每条连接
        // 设置——锁等待 15 秒、单语句 120 秒，长同步的分批短
        // 事务单语句远在此内，真正卡死的语句不再无限占连接。
        // 迁移连接在 migrate() 里临时放宽（见该函数）。
        let mut options = sqlx::any::AnyPoolOptions::new()
            .max_connections(5)
            .acquire_timeout(std::time::Duration::from_secs(10));
        options = options.after_connect(move |conn, _meta| {
            Box::pin(async move {
                match dialect {
                    Dialect::Sqlite => {
                        sqlx::query("PRAGMA journal_mode=WAL")
                            .execute(&mut *conn)
                            .await?;
                        sqlx::query("PRAGMA synchronous=NORMAL")
                            .execute(&mut *conn)
                            .await?;
                        sqlx::query("PRAGMA busy_timeout = 15000")
                            .execute(&mut *conn)
                            .await?;
                    }
                    Dialect::Postgres => {
                        sqlx::query("SET lock_timeout = '15s'")
                            .execute(&mut *conn)
                            .await?;
                        sqlx::query("SET statement_timeout = '120s'")
                            .execute(&mut *conn)
                            .await?;
                    }
                    Dialect::MySql => {
                        sqlx::query("SET SESSION innodb_lock_wait_timeout = 15")
                            .execute(&mut *conn)
                            .await?;
                        // B-L9：普通连接同样钳元数据锁等待
                        // （lock_wait_timeout 默认近乎无限，
                        // DDL/长事务可让普通语句无限挂）。
                        // MariaDB 亦有此变量；失败不断连接。
                        let _ = sqlx::query("SET SESSION lock_wait_timeout = 15")
                            .execute(&mut *conn)
                            .await;
                        // max_execution_time 只作用于 SELECT（毫秒）；
                        // MariaDB 变量名是 max_statement_time（秒），
                        // 两者都设不上也不断连接（best-effort）。
                        if sqlx::query("SET SESSION max_execution_time = 120000")
                            .execute(&mut *conn)
                            .await
                            .is_err()
                        {
                            let _ = sqlx::query("SET SESSION max_statement_time = 120")
                                .execute(&mut *conn)
                                .await;
                        }
                    }
                }
                Ok(())
            })
        });
        // SQLite 连接级 schema 缓存不会被 DDL prepare /
        // BEGIN IMMEDIATE 刷新：池内连接在别的连接 DROP
        // 索引后仍以为同名索引存在，随后 CREATE INDEX
        // 报 already exists（v0133 nonunique_index_repaired
        // 全量并行下间歇红，根因在此而非 migrate 修复段；
        // migrate 自身先查 sqlite_master 故不受影响）。
        // 每次 acquire 前读一次 sqlite_master 触发 schema
        // cookie 检查重载，池连接永不带 stale schema 出池；
        // 迁移改 schema 后其余池连接同理自动跟上。仅
        // SQLite 需要，PG/MySQL 无此缓存语义。
        if dialect == Dialect::Sqlite {
            options = options.before_acquire(|conn, _meta| {
                Box::pin(async move {
                    sqlx::query("SELECT 1 FROM sqlite_master LIMIT 1")
                        .execute(&mut *conn)
                        .await?;
                    Ok(true)
                })
            });
        }
        let pool = options.connect(url).await?;
        Ok(Self {
            pool,
            dialect,
            settings_cache: std::sync::RwLock::new(None),
            group_rename_lock: tokio::sync::Mutex::new(()),
            has_play_credential_col: std::sync::atomic::AtomicBool::new(false),
            batch_filter_semaphore: tokio::sync::Semaphore::new(2),
            snapshot_semaphore: std::sync::Arc::new(tokio::sync::Semaphore::new(2)),
        })
    }

    /// 版本化迁移（v0.1.17）：按 `schema_migrations` 记录逐版执行
    /// V1–V16（`migrations/{dialect}/`），每版成功后记一行；已记录的
    /// 版本跳过，不再全量重跑。
    ///
    /// - 老库引导：`schema_migrations` 不存在且 `app_user` 已存在时，
    ///   只写入 1–12，不重跑脚本、不跑 `finish_v12_migration`，随后
    ///   只执行 V13 与 V14 并记 13、14。例外：`app_user.subscription_token` 列
    ///   缺失说明是 V11 半迁移库，此时补跑 V12 脚本 + 收尾再记版本
    ///   （见 `migrate_locked`），否则列与数据会对不上。
    /// - 全新库：顺序执行 V1–V16，V12 后跑 `finish_v12_migration()`。
    /// - H2（v0.1.18）：MySQL 的 DDL 隐式提交，V13 中途被杀会留半迁移
    ///   库；V13 本身用 `apply_v13` 重跑（先幂等补齐 4 列 + 3 索引，
    ///   再容忍重复列/重复键错误重跑脚本），V14 用 `repair_v14`
    ///   补齐 H1 列与 V1 的 MySQL 索引；两者都可重跑，第二遍是空操作。
    /// - 跨进程锁：同一连接上 PG 用 `pg_advisory_xact_lock(20261210)`
    ///   （事务内，COMMIT/ROLLBACK 后释放）、MySQL 用
    ///   `GET_LOCK('muse_iptv_migrate_<库名哈希>', 600)`、SQLite 用
    ///   `BEGIN IMMEDIATE`；API 与 Worker 先后启动必须都成功。
    /// - 同一版本重复记录（唯一冲突）直接返回 Err，不静默跳过。
    pub async fn migrate(&self) -> anyhow::Result<()> {
        let files: &[(i64, &str)] = match self.dialect {
            Dialect::Postgres => &[
                (1, include_str!("../../../migrations/postgres/V1__init.sql")),
                (2, include_str!("../../../migrations/postgres/V2__seed.sql")),
                (
                    3,
                    include_str!("../../../migrations/postgres/V3__i18n_tables.sql"),
                ),
                (
                    4,
                    include_str!("../../../migrations/postgres/V4__drop_max_upload_mb.sql"),
                ),
                (
                    5,
                    include_str!("../../../migrations/postgres/V5__default_locale_zh_hans.sql"),
                ),
                (
                    6,
                    include_str!(
                        "../../../migrations/postgres/V6__settings_updated_at_and_user_theme.sql"
                    ),
                ),
                (
                    7,
                    include_str!("../../../migrations/postgres/V7__login_tickets.sql"),
                ),
                (
                    8,
                    include_str!("../../../migrations/postgres/V8__upload_tasks.sql"),
                ),
                (
                    9,
                    include_str!("../../../migrations/postgres/V9__sync_diff.sql"),
                ),
                (
                    10,
                    include_str!("../../../migrations/postgres/V10__points.sql"),
                ),
                (
                    11,
                    include_str!("../../../migrations/postgres/V11__points_settings.sql"),
                ),
                (
                    12,
                    include_str!(
                        "../../../migrations/postgres/V12__accounts_subscription_token.sql"
                    ),
                ),
                (
                    13,
                    include_str!(
                        "../../../migrations/postgres/V13__schema_migrations_and_claims.sql"
                    ),
                ),
                (
                    14,
                    include_str!("../../../migrations/postgres/V14__idempotent_v13_repair.sql"),
                ),
                (
                    15,
                    include_str!("../../../migrations/postgres/V15__points_bigint.sql"),
                ),
                (
                    16,
                    include_str!("../../../migrations/postgres/V16__cleanup_indexes.sql"),
                ),
            ],
            Dialect::MySql => &[
                (1, include_str!("../../../migrations/mysql/V1__init.sql")),
                (2, include_str!("../../../migrations/mysql/V2__seed.sql")),
                (
                    3,
                    include_str!("../../../migrations/mysql/V3__i18n_tables.sql"),
                ),
                (
                    4,
                    include_str!("../../../migrations/mysql/V4__drop_max_upload_mb.sql"),
                ),
                (
                    5,
                    include_str!("../../../migrations/mysql/V5__default_locale_zh_hans.sql"),
                ),
                (
                    6,
                    include_str!(
                        "../../../migrations/mysql/V6__settings_updated_at_and_user_theme.sql"
                    ),
                ),
                (
                    7,
                    include_str!("../../../migrations/mysql/V7__login_tickets.sql"),
                ),
                (
                    8,
                    include_str!("../../../migrations/mysql/V8__upload_tasks.sql"),
                ),
                (
                    9,
                    include_str!("../../../migrations/mysql/V9__sync_diff.sql"),
                ),
                (
                    10,
                    include_str!("../../../migrations/mysql/V10__points.sql"),
                ),
                (
                    11,
                    include_str!("../../../migrations/mysql/V11__points_settings.sql"),
                ),
                (
                    12,
                    include_str!("../../../migrations/mysql/V12__accounts_subscription_token.sql"),
                ),
                (
                    13,
                    include_str!("../../../migrations/mysql/V13__schema_migrations_and_claims.sql"),
                ),
                (
                    14,
                    include_str!("../../../migrations/mysql/V14__idempotent_v13_repair.sql"),
                ),
                (
                    15,
                    include_str!("../../../migrations/mysql/V15__points_bigint.sql"),
                ),
                (
                    16,
                    include_str!("../../../migrations/mysql/V16__cleanup_indexes.sql"),
                ),
            ],
            Dialect::Sqlite => &[
                (1, include_str!("../../../migrations/sqlite/V1__init.sql")),
                (2, include_str!("../../../migrations/sqlite/V2__seed.sql")),
                (
                    3,
                    include_str!("../../../migrations/sqlite/V3__i18n_tables.sql"),
                ),
                (
                    4,
                    include_str!("../../../migrations/sqlite/V4__drop_max_upload_mb.sql"),
                ),
                (
                    5,
                    include_str!("../../../migrations/sqlite/V5__default_locale_zh_hans.sql"),
                ),
                (
                    6,
                    include_str!(
                        "../../../migrations/sqlite/V6__settings_updated_at_and_user_theme.sql"
                    ),
                ),
                (
                    7,
                    include_str!("../../../migrations/sqlite/V7__login_tickets.sql"),
                ),
                (
                    8,
                    include_str!("../../../migrations/sqlite/V8__upload_tasks.sql"),
                ),
                (
                    9,
                    include_str!("../../../migrations/sqlite/V9__sync_diff.sql"),
                ),
                (
                    10,
                    include_str!("../../../migrations/sqlite/V10__points.sql"),
                ),
                (
                    11,
                    include_str!("../../../migrations/sqlite/V11__points_settings.sql"),
                ),
                (
                    12,
                    include_str!("../../../migrations/sqlite/V12__accounts_subscription_token.sql"),
                ),
                (
                    13,
                    include_str!(
                        "../../../migrations/sqlite/V13__schema_migrations_and_claims.sql"
                    ),
                ),
                (
                    14,
                    include_str!("../../../migrations/sqlite/V14__idempotent_v13_repair.sql"),
                ),
                (
                    15,
                    include_str!("../../../migrations/sqlite/V15__points_bigint.sql"),
                ),
                (
                    16,
                    include_str!("../../../migrations/sqlite/V16__cleanup_indexes.sql"),
                ),
            ],
        };
        // H-A（v0.1.19）：迁移连接全程由 guard 持有——任何失败/取消/
        // panic 时 guard Drop 都 close_on_drop，绝不把带未结束事务、
        // FK OFF 或未释放 GET_LOCK 的连接还回池污染后续借用者。只有
        // COMMIT/ROLLBACK（或 RELEASE_LOCK）与 FK 恢复全部成功后才
        // disarm、正常回池。
        let mut guard = ConnGuard::new(self.pool.acquire().await?);
        let conn = &mut *guard;
        // 跨进程锁（同一连接持有到迁移结束；见 migrate() 文档）。
        // MySQL 的 DDL 会隐式提交，故不走事务，只靠连接级 GET_LOCK；
        // PG/SQLite 走单事务，锁随 COMMIT/ROLLBACK 释放。
        // 中13/19：GET_LOCK 拉长到 600 秒且锁名带库名哈希
        // （同实例多库不再互挡）；PG advisory lock 用事务级
        // lock_timeout=600s 给等待封顶；迁移期间语句超时放宽
        // （大表 DDL 可超日常 120 秒），收尾时恢复/随事务失效。
        let mut mysql_lock_name: Option<String> = None;
        // B-L9：迁移放宽 lock_wait_timeout 前记原值，收尾
        // 恢复原值而非写死 31536000 回池污染后续借用者。
        let mut mysql_orig_lock_wait: Option<i64> = None;
        let lock_result: anyhow::Result<()> = async {
            match self.dialect {
                Dialect::Postgres => {
                    (&mut **conn).execute("BEGIN").await?;
                    sqlx::query("SET LOCAL lock_timeout = '600s'")
                        .execute(&mut **conn)
                        .await?;
                    sqlx::query("SET LOCAL statement_timeout = '0'")
                        .execute(&mut **conn)
                        .await?;
                    (&mut **conn)
                        .execute("SELECT pg_advisory_xact_lock(20261210)")
                        .await?;
                }
                Dialect::MySql => {
                    sqlx::query("SET SESSION innodb_lock_wait_timeout = 600")
                        .execute(&mut **conn)
                        .await?;
                    // 低13（v0.1.27）：ALTER 等元数据锁由
                    // lock_wait_timeout 管（默认近乎无限），
                    // 旧进程长事务可让启动无限挂在迁移。
                    mysql_orig_lock_wait =
                        sqlx::query_scalar("SELECT CAST(@@SESSION.lock_wait_timeout AS SIGNED)")
                            .fetch_one(&mut **conn)
                            .await
                            .ok();
                    let _ = sqlx::query("SET SESSION lock_wait_timeout = 600")
                        .execute(&mut **conn)
                        .await;
                    // MariaDB 无此变量，失败忽略（其默认
                    // max_statement_time=0 即不限）。
                    let _ = sqlx::query("SET SESSION max_execution_time = 0")
                        .execute(&mut **conn)
                        .await;
                    // DATABASE() 在 sqlx Any 下按 TEXT 上报、
                    // Vec<u8> 解码不兼容（v0.1.29 CI 实测），
                    // 而 information_schema 列按 BLOB 上报、
                    // String 解码不兼容；两处统一走 r_opt_string
                    // 双路兜底（先 String、后 Vec<u8>），不再
                    // 猜单一类型。
                    let db_row = sqlx::query("SELECT DATABASE() AS db_name")
                        .fetch_one(&mut **conn)
                        .await?;
                    let db_name: Option<String> = r_opt_string(&db_row, "db_name")?;
                    let hash = iptv_core::logo_store::sha256_hex(
                        db_name.as_deref().unwrap_or("").as_bytes(),
                    );
                    let lock_name = format!("muse_iptv_migrate_{}", &hash[..16]);
                    let locked: Option<i64> = sqlx::query_scalar(&ph(
                        "SELECT CAST(GET_LOCK(?, 600) AS SIGNED)",
                        self.dialect,
                    ))
                    .bind(&lock_name)
                    .fetch_one(&mut **conn)
                    .await?;
                    if locked != Some(1) {
                        anyhow::bail!("迁移锁获取失败（GET_LOCK 600 秒超时或被占用）");
                    }
                    mysql_lock_name = Some(lock_name);
                }
                Dialect::Sqlite => {
                    // B42-M7：迁移锁等待与 PG/MySQL 对齐 600 秒
                    // （日常 busy_timeout 15 秒时，API+Worker 同启
                    // 且首迁移超 15 秒的第二个进程直接启动失败）。
                    // 收尾恢复 15 秒再回池。
                    sqlx::query("PRAGMA busy_timeout = 600000")
                        .execute(&mut **conn)
                        .await?;
                    // PRAGMA foreign_keys 在事务内是 no-op，故先关再 BEGIN；
                    // finish_v12 的 SQLite 表重建需 FK 关闭，结束后恢复 ON。
                    sqlx::query("PRAGMA foreign_keys = OFF")
                        .execute(&mut **conn)
                        .await?;
                    (&mut **conn).execute("BEGIN IMMEDIATE").await?;
                }
            }
            Ok(())
        }
        .await;
        let result = match lock_result {
            Ok(()) => {
                let r = self.migrate_locked(conn, files).await;
                // 低18：迁移后校验版本记录连续 1..=16——记录残缺
                // （缺版/跳版）当场报错回滚，不带病启动；未来版本
                // 在 migrate_locked 入口已拒绝（旧二进制跑未来 schema）。
                if r.is_ok() {
                    let recorded: anyhow::Result<Vec<i64>> = sqlx::query_scalar(
                        "SELECT version FROM schema_migrations ORDER BY version ASC",
                    )
                    .fetch_all(&mut **conn)
                    .await
                    .map_err(anyhow::Error::from);
                    match recorded {
                        Ok(v) if v == (1..=16).collect::<Vec<i64>>() => {
                            // B-M2/B-M3：verify 前先自愈可修复
                            // 标记（V12 索引/列、V16 索引/默认
                            // 唯一半迁移缺失）——旧版 verify
                            // 直接 bail 且 DDL 已提交，永久起
                            // 不来；或 V16 跳过即记版永久缺失。
                            match self.repair_schema_markers(conn, files).await {
                                Ok((finish_recheck, v16_recheck)) => match self
                                    .verify_schema_markers(conn, finish_recheck, v16_recheck)
                                    .await
                                {
                                    Ok(()) => r,
                                    Err(e) => Err(e),
                                },
                                Err(e) => Err(e),
                            }
                        }
                        Ok(v) => Err(anyhow::anyhow!(
                            "迁移后版本记录不连续（期望 1..=16，实际 {v:?}）"
                        )),
                        Err(e) => Err(e),
                    }
                } else {
                    r
                }
            }
            Err(e) => Err(e),
        };
        // finally 等价：无论迁移成败都先收尾事务/锁、再恢复 FK；
        // 收尾任一步失败都保持 guard armed（Drop 时关连接），错误
        // 优先报迁移本身的错误，其次报收尾错误。
        let mut finish_err: Option<anyhow::Error> = None;
        match self.dialect {
            Dialect::Postgres | Dialect::Sqlite => {
                // 锁获取阶段失败时事务可能未开启：COMMIT/ROLLBACK
                // 失败只在迁移本身成功时才算收尾错误（guard armed
                // 关连接兜底），迁移已失败时不掩盖原错误。
                let stmt = if result.is_ok() { "COMMIT" } else { "ROLLBACK" };
                if let Err(e) = (&mut **conn).execute(stmt).await {
                    if result.is_ok() {
                        finish_err = Some(e.into());
                    }
                }
            }
            Dialect::MySql => {
                if let Some(lock_name) = &mysql_lock_name {
                    // 低26：RELEASE_LOCK 必须查返回值——返回 0/NULL
                    // 说明锁已不在本连接持有（被杀/超时释放），
                    // 连接状态不可信，关连接不回池。
                    match sqlx::query_scalar::<_, Option<i64>>(&ph(
                        "SELECT CAST(RELEASE_LOCK(?) AS SIGNED)",
                        self.dialect,
                    ))
                    .bind(lock_name)
                    .fetch_one(&mut **conn)
                    .await
                    {
                        Ok(Some(1)) => {}
                        Ok(other) => {
                            finish_err = Some(anyhow::anyhow!(
                                "RELEASE_LOCK 返回 {other:?}，迁移锁状态异常"
                            ));
                        }
                        Err(e) => finish_err = Some(e.into()),
                    }
                }
                // 恢复日常会话超时再回池（迁移期放宽过）：
                // lock_wait_timeout 恢复迁移前原值（B-L9，
                // 查不到原值时回退日常钳制 15 秒）。
                let restore = mysql_orig_lock_wait.unwrap_or(15);
                let _ = sqlx::query(&format!("SET SESSION lock_wait_timeout = {restore}"))
                    .execute(&mut **conn)
                    .await;
                if let Err(e) = sqlx::query("SET SESSION innodb_lock_wait_timeout = 15")
                    .execute(&mut **conn)
                    .await
                {
                    finish_err.get_or_insert_with(|| e.into());
                }
                // MariaDB 无 max_execution_time，best-effort。
                if sqlx::query("SET SESSION max_execution_time = 120000")
                    .execute(&mut **conn)
                    .await
                    .is_err()
                {
                    let _ = sqlx::query("SET SESSION max_statement_time = 120")
                        .execute(&mut **conn)
                        .await;
                }
            }
        }
        if self.dialect == Dialect::Sqlite {
            if let Err(e) = sqlx::query("PRAGMA foreign_keys = ON")
                .execute(&mut **conn)
                .await
            {
                finish_err.get_or_insert_with(|| e.into());
            }
            // B42-M7：恢复日常 busy_timeout 再回池；恢复
            // 失败连接状态不可信，guard 保持 armed 关连接。
            if let Err(e) = sqlx::query("PRAGMA busy_timeout = 15000")
                .execute(&mut **conn)
                .await
            {
                finish_err.get_or_insert_with(|| e.into());
            }
        }
        if finish_err.is_none() {
            guard.disarm();
        }
        drop(guard);
        match (result, finish_err) {
            (Err(e), _) => Err(e),
            (Ok(()), Some(e)) => Err(e),
            (Ok(()), None) => {
                // B-M4：迁移成功后（锁已释放、连接已回池）
                // 续跑崩溃中断的分组改名级联；失败只记
                // error 留 pending，下次启动/update_group
                // 再续，不挡服务启动。
                if let Err(e) = self.resume_pending_group_renames().await {
                    tracing::error!("resume group rename cascade failed: {e:#}");
                }
                Ok(())
            }
        }
    }

    /// B-M2/B-M3：verify 前自愈半迁移缺失标记（幂等）。
    /// - V12：lease 表/两唯一索引缺失，或 V12 列不齐且相关
    ///   表都在时，容忍补跑 apply_v12 + finish（引导路径
    ///   只补记版本不补索引的半迁移库由此自愈，不再被
    ///   verify 永久挡在启动外）。
    /// - V16：任一 V16 索引/默认唯一缺失（且其表列在位）
    ///   时重跑幂等 apply_v16（跳过即记版的缺失由此补齐）。
    ///
    /// 返回 (finish 需 verify 复核, V16 需 verify 复核)：
    /// B35-L7 repair 已确认完整的段 verify 不再重复全量
    /// 扫描（finish 的 COUNT/JOIN、V16 索引逐项查）。
    async fn repair_schema_markers(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
        files: &[(i64, &str)],
    ) -> anyhow::Result<(bool, bool)> {
        let v12_tables_present = self.table_exists(conn, "app_user").await?
            && self.table_exists(conn, "portal_session").await?
            && self.table_exists(conn, "playback_session").await?
            && self.table_exists(conn, "playback_event").await?;
        // B32-M1：finish 段完整性纳入判定——列齐但
        // finish 未跑（MySQL 列加完被杀）时旧版跳过
        // apply+finish，token 回填/email 唯一/token_id
        // 可空化/user_id 回填永久缺失。
        let v12_missing = !self.table_exists(conn, "playback_lease").await?
            || !self
                .index_exists(conn, "uq_app_user_username", Some("app_user"))
                .await?
            || !self
                .index_exists(conn, "uq_app_user_subscription_token", Some("app_user"))
                .await?
            || (v12_tables_present
                && (!self.v12_columns_complete(conn).await?
                    || self.v12_finish_incomplete(conn).await?));
        // B37-L1：任一修复实际执行后，verify 复核标志按
        // 修复后的现状重算——旧版 finish_recheck 取修复前
        // 的 v12_missing，repair_unique_indexes drop email
        // 索引/finish 半途等修复副作用造成的 finish 不完整
        // 在 verify 被跳过（盲区）。无修复时保持 B35-L7
        // 不重复扫描的快路径。
        let mut repaired_any = false;
        if v12_missing && v12_tables_present {
            if let Some((_, v12)) = files.iter().find(|(v, _)| *v == 12) {
                tracing::warn!("repairing half-applied V12 schema markers");
                self.apply_v12(conn, v12).await?;
                self.finish_v12_migration(conn).await?;
                repaired_any = true;
            }
        }
        // B32-M2：同名非唯一/错列唯一索引 drop 重建
        // （旧版 verify 硬 bail 不自愈）。
        if self.repair_unique_indexes(conn).await? {
            repaired_any = true;
        }
        // B45-L7：groups 两路复合索引幂等补建——
        // list_public_channel_groups 旧版无索引全表
        // 分组、list_source_groups 只靠 source_id
        // 收窄后分组；复合索引让分组走索引序。
        // 全量物化上限仍不截断（反静默截断口径，
        // 组数与频道同量级时内存峰值残余披露）。
        for (name, def) in [
            (
                "idx_channel_status_vis_group",
                "channel(status, visibility, group_title)",
            ),
            (
                "idx_channel_source_group",
                "channel(source_id, group_title)",
            ),
        ] {
            self.create_index_if_missing(conn, name, def).await?;
        }
        // B32-M2：V13/V14 列缺失补齐（verify 查
        // sync_claim_token/play_credential_version）。
        let v13_missing = (self.table_exists(conn, "playlist_source").await?
            && !self
                .column_exists(conn, "playlist_source", "sync_claim_token")
                .await?)
            || (self.table_exists(conn, "epg_source").await?
                && !self
                    .column_exists(conn, "epg_source", "sync_claim_token")
                    .await?);
        if v13_missing {
            tracing::warn!("repairing missing V13 columns");
            self.repair_v13_items(conn).await?;
            repaired_any = true;
        }
        if self.table_exists(conn, "app_user").await?
            && !self
                .column_exists(conn, "app_user", "play_credential_version")
                .await?
        {
            tracing::warn!("repairing missing play_credential_version column");
            sqlx::query(
                "ALTER TABLE app_user ADD COLUMN play_credential_version BIGINT NOT NULL DEFAULT 1",
            )
            .execute(&mut **conn)
            .await?;
            repaired_any = true;
        }
        // B32-M2：积分列非 BIGINT 跑 apply_v15（旧版
        // verify 硬 bail）。B35-L1：积分列整列缺失此前
        // repair 跳过、verify 硬 bail 永久起不来——表在
        // 位时直接补 BIGINT 列（默认 0）。
        {
            let mut need_v15 = false;
            for (table, column) in [("app_user", "points_balance"), ("point_charge", "amount")] {
                if !self.table_exists(conn, table).await? {
                    continue;
                }
                if !self.column_exists(conn, table, column).await? {
                    tracing::warn!("repairing missing points column {table}.{column}");
                    sqlx::query(&format!(
                        "ALTER TABLE {table} ADD COLUMN {column} BIGINT NOT NULL DEFAULT 0"
                    ))
                    .execute(&mut **conn)
                    .await?;
                    repaired_any = true;
                } else if self.dialect != Dialect::Sqlite
                    && self.column_data_type(conn, table, column).await?.as_deref()
                        != Some("bigint")
                {
                    need_v15 = true;
                }
            }
            if need_v15 {
                tracing::warn!("repairing points columns to BIGINT");
                self.apply_v15(conn, "").await?;
                repaired_any = true;
            }
        }
        let v16_repaired = if self.v16_markers_missing(conn).await? {
            tracing::warn!("repairing missing V16 schema markers");
            self.repair_v16_indexes(conn).await?;
            true
        } else {
            false
        };
        if repaired_any || v16_repaired {
            // 修复后重算：finish/V16 任一仍不完整都让
            // verify 复核报错，不带病启动。
            let finish_recheck = v12_tables_present
                && self
                    .column_exists(conn, "app_user", "email_normalized")
                    .await?;
            return Ok((finish_recheck, true));
        }
        Ok((v12_missing && v12_tables_present, v16_repaired))
    }

    /// B32-M1：V12 finish 段是否不完整（任一命中即需
    /// 重跑 apply_v12+finish，二者均幂等）：email 唯一
    /// 索引缺失、存量 subscription_token 为空、旧
    /// token_id 仍 NOT NULL、user_id 回填未完成。
    async fn v12_finish_incomplete(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
    ) -> anyhow::Result<bool> {
        if !self
            .index_exists(conn, "uq_app_user_email_normalized", Some("app_user"))
            .await?
        {
            return Ok(true);
        }
        if self
            .column_exists(conn, "app_user", "subscription_token")
            .await?
        {
            let n: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM app_user WHERE subscription_token IS NULL OR subscription_token = ''",
            )
            .fetch_one(&mut **conn)
            .await?;
            if n > 0 {
                return Ok(true);
            }
        }
        for table in ["portal_session", "playback_session", "playback_event"] {
            if self.table_exists(conn, table).await?
                && self.column_exists(conn, table, "token_id").await?
                && !self.column_is_nullable(conn, table, "token_id").await?
            {
                return Ok(true);
            }
            // user_id 回填：token_id 有对应 user_token 行
            // 但 user_id 仍空。
            if self.table_exists(conn, table).await?
                && self.table_exists(conn, "user_token").await?
                && self.column_exists(conn, table, "user_id").await?
                && self.column_exists(conn, table, "token_id").await?
            {
                let n: i64 = sqlx::query_scalar(&format!(
                    "SELECT COUNT(*) FROM {table} t JOIN user_token ut ON ut.id = t.token_id WHERE t.user_id IS NULL AND t.token_id IS NOT NULL"
                ))
                .fetch_one(&mut **conn)
                .await?;
                if n > 0 {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    async fn column_is_nullable(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
        table: &str,
        column: &str,
    ) -> anyhow::Result<bool> {
        match self.dialect {
            Dialect::Sqlite => {
                let cols = sqlx::query(&format!("PRAGMA table_info({table})"))
                    .fetch_all(&mut **conn)
                    .await?;
                Ok(cols.iter().any(|row| {
                    r_string(row, "name").ok().as_deref() == Some(column)
                        && r_i64(row, "notnull").unwrap_or(0) == 0
                }))
            }
            Dialect::Postgres | Dialect::MySql => {
                // is_nullable 文本列走 r_opt_string 双路
                // 兜底（MySQL information_schema BLOB 上报）。
                let schema_cond = if self.dialect == Dialect::Postgres {
                    "table_schema = current_schema()"
                } else {
                    "table_schema = DATABASE()"
                };
                let row = sqlx::query(&ph(
                    &format!(
                        "SELECT is_nullable AS is_nullable FROM information_schema.columns WHERE {schema_cond} AND table_name = ? AND column_name = ?"
                    ),
                    self.dialect,
                ))
                .bind(table)
                .bind(column)
                .fetch_optional(&mut **conn)
                .await?;
                match row {
                    Some(r) => Ok(r_opt_string(&r, "is_nullable")?
                        .map(|v| v.eq_ignore_ascii_case("yes"))
                        .unwrap_or(false)),
                    None => Ok(false),
                }
            }
        }
    }

    /// B32-M2：关键唯一索引同名但非唯一/列集合不对时
    /// drop 重建（重复数据致重建失败则错误浮现，不
    /// 静默带病）。表/列不在位时跳过（半装 fixture）。
    async fn repair_unique_indexes(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
    ) -> anyhow::Result<bool> {
        let mut repaired = false;
        let default_cols: &[&str] = if self.dialect == Dialect::MySql {
            &["is_default_key"]
        } else {
            &["is_default"]
        };
        let specs: &[(&str, &str, &[&str])] = &[
            ("uq_app_user_username", "app_user", &["username"]),
            (
                "uq_app_user_subscription_token",
                "app_user",
                &["subscription_token"],
            ),
            (
                "uq_app_user_email_normalized",
                "app_user",
                &["email_normalized"],
            ),
            ("uq_channel_group_default", "channel_group", default_cols),
        ];
        for (name, table, cols) in specs {
            if !self.table_exists(conn, table).await? {
                continue;
            }
            let mut cols_present = true;
            for col in *cols {
                if !self.column_exists(conn, table, col).await? {
                    cols_present = false;
                    break;
                }
            }
            if !cols_present {
                continue;
            }
            let main_exists = self.index_exists(conn, name, Some(table)).await?;
            let expected: Vec<String> = cols.iter().map(|c| c.to_string()).collect();
            // B37-L3：形状（谓词/前缀/DESC/排序规则）不对
            // 同样 drop 重建。
            let expect_partial =
                *name == "uq_channel_group_default" && self.dialect != Dialect::MySql;
            if main_exists {
                let unique = self.index_is_unique(conn, name, table).await?;
                let actual = self.index_columns(conn, name, table).await?;
                let shape_ok = self
                    .index_shape_ok(conn, name, table, expect_partial)
                    .await?;
                if unique && actual == expected && shape_ok {
                    // B44-M3：主索引已正确时清掉上次修复
                    // 残留的临时索引（冗余唯一约束无害但
                    // 长期拖慢写入）。
                    // B45-L1：tmp 与备用名 tmp2..5 一并
                    // 清——旧版只清 tmp，备用名残留可
                    // 累积耗尽临时名致修复永久 bail。
                    if self.dialect == Dialect::MySql {
                        for suffix in ["", "2", "3", "4", "5"] {
                            let tmp = format!("{name}__repair_tmp{suffix}");
                            if self.index_exists(conn, &tmp, Some(table)).await? {
                                let _ = sqlx::query(&format!("DROP INDEX {tmp} ON {table}"))
                                    .execute(&mut **conn)
                                    .await;
                            }
                        }
                    }
                    continue;
                }
            } else if self.dialect != Dialect::MySql {
                // 主索引缺失由各版本 repair/apply 路径
                // 补建；MySQL 缺失可能是上次修复在
                // drop 旧、RENAME 前被杀，见下 tmp 恢复。
                continue;
            }
            // B44-M3：MySQL 临时索引恢复——上次修复中途
            // 被杀时可能只剩 {name}__repair_tmp 一份
            // 唯一约束。旧版入口无条件先 DROP tmp 再
            // 重建，窗口内唯一约束全失、滚动升级旧进程
            // 插入重复后 CREATE 失败且每轮启动重复
            // 失败。tmp 形状正确直接 RENAME 顶上
            // （其唯一约束在位即证明无重复值，无需
            // 再跑去重预检）；主索引缺失也由此恢复，
            // 不再 continue 跳过致唯一永久缺失。
            // B45-L1：入口统一扫描 tmp/tmp2..5——任一
            // 形状正确者优先 RENAME 顶上（旧版只看
            // tmp，tmp2 已是正确索引时仍改建 tmp3，
            // 多次中途被杀可把备用名全部占满后 bail
            // 永久起不来）；其余残留在主索引正确后
            // 一并 drop（见下方 build 段与主正确段）。
            let mut leftover_tmps: Vec<String> = Vec::new();
            if self.dialect == Dialect::MySql {
                let mut recoverable: Option<String> = None;
                for suffix in ["", "2", "3", "4", "5"] {
                    let candidate = format!("{name}__repair_tmp{suffix}");
                    if !self.index_exists(conn, &candidate, Some(table)).await? {
                        continue;
                    }
                    let candidate_ok = recoverable.is_none()
                        && self.index_is_unique(conn, &candidate, table).await?
                        && self.index_columns(conn, &candidate, table).await? == expected
                        && self.index_shape_ok(conn, &candidate, table, false).await?;
                    if candidate_ok {
                        recoverable = Some(candidate);
                    } else {
                        leftover_tmps.push(candidate);
                    }
                }
                if let Some(tmp) = recoverable {
                    repaired = true;
                    tracing::warn!("recovering unique index {name} on {table} from leftover {tmp}");
                    if main_exists {
                        sqlx::query(&format!("DROP INDEX {name} ON {table}"))
                            .execute(&mut **conn)
                            .await?;
                    }
                    sqlx::query(&format!("ALTER TABLE {table} RENAME INDEX {tmp} TO {name}"))
                        .execute(&mut **conn)
                        .await?;
                    for leftover in &leftover_tmps {
                        let _ = sqlx::query(&format!("DROP INDEX {leftover} ON {table}"))
                            .execute(&mut **conn)
                            .await;
                    }
                    continue;
                }
            }
            repaired = true;
            // B35-L2：drop 前先查重复值——MySQL 先 drop 后
            // 建非原子，重复值时建失败、索引已丢且每轮启动
            // 重复失败。默认组重复可自动清（保留最小 id）；
            // email 走 finish 去重；用户名/Token 重复须人工
            // 处理，drop 前明确报错且保留原索引不 worsen。
            if *name == "uq_channel_group_default" {
                sqlx::query(
                    "UPDATE channel_group SET is_default = 0 WHERE is_default <> 0 AND id NOT IN (SELECT MIN(id) FROM (SELECT id FROM channel_group WHERE is_default <> 0) AS d)",
                )
                .execute(&mut **conn)
                .await?;
                // B44-M3：收敛后仍重复（生成列异常等）
                // 明确报错指明人工处理，不裸抛建索引错。
                let col = cols[0];
                let dup: i64 = sqlx::query_scalar(&format!(
                    "SELECT COUNT(*) FROM (SELECT {col} FROM {table} WHERE {col} IS NOT NULL AND {col} <> 0 GROUP BY {col} HAVING COUNT(*) > 1) AS dup_groups"
                ))
                .fetch_one(&mut **conn)
                .await?;
                if dup > 0 {
                    anyhow::bail!(
                        "唯一索引 {name} 无法重建：{table}.{col} 仍有 {dup} 组重复默认标记，请人工去重后重启（原索引未动）"
                    );
                }
            } else if *name == "uq_app_user_email_normalized" {
                // B37-L4：先去重后 drop——旧版先 drop 再跑
                // finish 去重，finish 失败时索引已丢、每轮
                // 启动重复失败且无唯一约束兜底。finish 内的
                // 建索引因同名已存在被容忍跳过，随后 drop
                // 旧索引再建正确唯一索引。
                self.finish_v12_migration(conn).await?;
                // B44-M3：finish 后仍有 ci 等值重复
                // （生僻 unicode_ci 等值 fold 未覆盖）
                // 时明确报错指明人工去重，不裸抛建
                // 索引错、也不先 drop 旧索引。
                let dup: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM (SELECT email_normalized FROM app_user WHERE email_normalized IS NOT NULL GROUP BY email_normalized HAVING COUNT(*) > 1) AS dup_groups",
                )
                .fetch_one(&mut **conn)
                .await?;
                if dup > 0 {
                    anyhow::bail!(
                        "唯一索引 {name} 无法重建：app_user.email_normalized 仍有 {dup} 组重复值，请人工去重后重启（原索引未动）"
                    );
                }
            } else {
                let col = cols[0];
                let dup: i64 = sqlx::query_scalar(&format!(
                    "SELECT COUNT(*) FROM (SELECT {col} FROM {table} WHERE {col} IS NOT NULL GROUP BY {col} HAVING COUNT(*) > 1) AS dup_groups"
                ))
                .fetch_one(&mut **conn)
                .await?;
                if dup > 0 {
                    anyhow::bail!(
                        "唯一索引 {name} 无法重建：{table}.{col} 有 {dup} 组重复值，请人工去重后重启（原索引未动）"
                    );
                }
            }
            tracing::warn!("repairing unique index {name} on {table}");
            if self.dialect == Dialect::MySql {
                // B42-L7：MySQL DDL 隐式提交、无迁移事务
                // 兜底——旧版先 drop 后建，窗口内滚动升级
                // 的旧进程可插入重复值致重建失败、索引
                // 永久丢失。改先建临时名唯一索引（建失败
                // 原索引还在、错误浮现），再 drop 旧索引
                // 并 RENAME 临时索引顶上：任一时刻至少
                // 一份唯一约束在位。B44-M3：形状不对的
                // 残留 tmp 不先 drop，改用备用临时名。
                // B45-L1：build 名取 tmp..tmp5 中第一个
                // 空闲名；全被形状不对的残留占满时，
                // 去重预检已在上方通过，drop 最后一个
                // 残留腾名重建，不再 bail 永久起不来
                // （主索引若在仍未动，建失败原索引还在）。
                let mut build_tmp: Option<String> = None;
                for suffix in ["", "2", "3", "4", "5"] {
                    let candidate = format!("{name}__repair_tmp{suffix}");
                    if !leftover_tmps.contains(&candidate) {
                        build_tmp = Some(candidate);
                        break;
                    }
                }
                let build_tmp = match build_tmp {
                    Some(v) => v,
                    None => {
                        let reuse = leftover_tmps
                            .last()
                            .cloned()
                            .unwrap_or_else(|| format!("{name}__repair_tmp"));
                        sqlx::query(&format!("DROP INDEX {reuse} ON {table}"))
                            .execute(&mut **conn)
                            .await?;
                        reuse
                    }
                };
                sqlx::query(&format!(
                    "CREATE UNIQUE INDEX {build_tmp} ON {table}({})",
                    cols.join(", ")
                ))
                .execute(&mut **conn)
                .await
                .map_err(|e| {
                    anyhow::anyhow!(
                        "唯一索引 {name} 无法重建：{table}({}) 可能有重复值，请人工去重后重启（原索引未动）：{e}",
                        cols.join(", ")
                    )
                })?;
                if main_exists {
                    sqlx::query(&format!("DROP INDEX {name} ON {table}"))
                        .execute(&mut **conn)
                        .await?;
                }
                sqlx::query(&format!(
                    "ALTER TABLE {table} RENAME INDEX {build_tmp} TO {name}"
                ))
                .execute(&mut **conn)
                .await?;
                // B45-L1：主索引已顶上，形状不对的残留
                // 临时索引一并清（build_tmp 已 RENAME
                // 成主名，跳过同名项）。
                for leftover in &leftover_tmps {
                    if leftover != &build_tmp {
                        let _ = sqlx::query(&format!("DROP INDEX {leftover} ON {table}"))
                            .execute(&mut **conn)
                            .await;
                    }
                }
                continue;
            }
            sqlx::query(&format!("DROP INDEX IF EXISTS {name}"))
                .execute(&mut **conn)
                .await?;
            if *name == "uq_channel_group_default" && self.dialect != Dialect::MySql {
                sqlx::query(
                    "CREATE UNIQUE INDEX uq_channel_group_default ON channel_group(is_default) WHERE is_default <> 0",
                )
                .execute(&mut **conn)
                .await?;
            } else {
                sqlx::query(&format!(
                    "CREATE UNIQUE INDEX {name} ON {table}({})",
                    cols.join(", ")
                ))
                .execute(&mut **conn)
                .await?;
            }
        }
        Ok(repaired)
    }

    /// 索引列集合（按序）。MySQL 列名走 r_opt_string
    /// 双路兜底，不猜单一解码。
    async fn index_columns(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
        name: &str,
        table: &str,
    ) -> anyhow::Result<Vec<String>> {
        match self.dialect {
            Dialect::Sqlite => {
                let rows = sqlx::query(&format!("PRAGMA index_info({name})"))
                    .fetch_all(&mut **conn)
                    .await?;
                let mut out = Vec::new();
                for row in &rows {
                    // B42-L6：表达式列 name 为 NULL——用哨兵
                    // 占位，unique(username, lower(x)) 不再
                    // 被误判为只有 username 一列而过校验。
                    out.push(r_opt_string(row, "name")?.unwrap_or_else(|| "<expr>".to_string()));
                }
                Ok(out)
            }
            Dialect::Postgres => {
                let rows = sqlx::query(&ph(
                    "SELECT COALESCE(a.attname::text, '<expr>') AS col_name FROM pg_catalog.pg_index ix JOIN pg_catalog.pg_class i ON i.oid = ix.indexrelid JOIN pg_catalog.pg_class t ON t.oid = ix.indrelid JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace JOIN LATERAL unnest(ix.indkey) WITH ORDINALITY AS k(attnum, ord) ON true LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid = t.oid AND a.attnum = k.attnum WHERE i.relname = ? AND t.relname = ? AND n.nspname = current_schema() ORDER BY k.ord",
                    self.dialect,
                ))
                .bind(name)
                .bind(table)
                .fetch_all(&mut **conn)
                .await?;
                let mut out = Vec::new();
                for row in &rows {
                    if let Some(c) = r_opt_string(row, "col_name")? {
                        out.push(c);
                    }
                }
                Ok(out)
            }
            Dialect::MySql => {
                let rows = sqlx::query(&ph(
                    "SELECT column_name AS col_name FROM information_schema.statistics WHERE table_schema = DATABASE() AND index_name = ? AND table_name = ? ORDER BY seq_in_index",
                    self.dialect,
                ))
                .bind(name)
                .bind(table)
                .fetch_all(&mut **conn)
                .await?;
                let mut out = Vec::new();
                for row in &rows {
                    // B42-L6：函数索引 column_name 为 NULL，
                    // 哨兵占位（同 SQLite/PG 口径）。
                    out.push(
                        r_opt_string(row, "col_name")?.unwrap_or_else(|| "<expr>".to_string()),
                    );
                }
                Ok(out)
            }
        }
    }

    /// V16 标记是否缺失（只查表列在位的项：半装最小表
    /// fixture 缺表缺列时不算缺失，与 apply_v16 跳过口径
    /// 一致；真实库表列齐全则五索引+默认唯一全查）。
    async fn v16_markers_missing(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
    ) -> anyhow::Result<bool> {
        const INDEXES: &[(&str, &str, &[&str])] = &[
            ("idx_epg_program_stop", "epg_program", &["stop_at"]),
            (
                "idx_portal_session_expires",
                "portal_session",
                &["expires_at"],
            ),
            (
                "idx_portal_session_revoked",
                "portal_session",
                &["revoked_at"],
            ),
            (
                "idx_playback_event_created",
                "playback_event",
                &["created_at"],
            ),
            (
                "idx_playback_session_status_ended",
                "playback_session",
                &["status", "ended_at"],
            ),
            // B32-L4：expire 尾段 status+heartbeat 索引。
            (
                "idx_playback_session_status_heartbeat",
                "playback_session",
                &["status", "last_heartbeat_at"],
            ),
        ];
        for (name, table, cols) in INDEXES {
            if !self.table_exists(conn, table).await? {
                continue;
            }
            let mut cols_present = true;
            for col in *cols {
                if !self.column_exists(conn, table, col).await? {
                    cols_present = false;
                    break;
                }
            }
            if !cols_present {
                continue;
            }
            if !self.index_exists(conn, name, Some(table)).await? {
                return Ok(true);
            }
            // B35-L1：索引列集也验（同名错列索引旧版
            // 只查存在即通过，查询计划/过期清理走不到）。
            let actual = self.index_columns(conn, name, table).await?;
            let expected: Vec<String> = cols.iter().map(|c| c.to_string()).collect();
            if actual != expected || !self.index_shape_ok(conn, name, table, false).await? {
                return Ok(true);
            }
        }
        if self.table_exists(conn, "channel_group").await?
            && self
                .column_exists(conn, "channel_group", "is_default")
                .await?
        {
            if self.dialect == Dialect::MySql
                && !self
                    .column_exists(conn, "channel_group", "is_default_key")
                    .await?
            {
                return Ok(true);
            }
            if !self
                .index_exists(conn, "uq_channel_group_default", Some("channel_group"))
                .await?
                || !self
                    .index_shape_ok(
                        conn,
                        "uq_channel_group_default",
                        "channel_group",
                        self.dialect != Dialect::MySql,
                    )
                    .await?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// B35-L1：V16 修复——同名错列索引先 drop 再
    /// apply_v16 重建（apply 的 IF NOT EXISTS 对错列
    /// 索引无能为力）。
    async fn repair_v16_indexes(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
    ) -> anyhow::Result<()> {
        const INDEXES: &[(&str, &str, &[&str])] = &[
            ("idx_epg_program_stop", "epg_program", &["stop_at"]),
            (
                "idx_portal_session_expires",
                "portal_session",
                &["expires_at"],
            ),
            (
                "idx_portal_session_revoked",
                "portal_session",
                &["revoked_at"],
            ),
            (
                "idx_playback_event_created",
                "playback_event",
                &["created_at"],
            ),
            (
                "idx_playback_session_status_ended",
                "playback_session",
                &["status", "ended_at"],
            ),
            (
                "idx_playback_session_status_heartbeat",
                "playback_session",
                &["status", "last_heartbeat_at"],
            ),
        ];
        for (name, table, cols) in INDEXES {
            if !self.table_exists(conn, table).await?
                || !self.index_exists(conn, name, Some(table)).await?
            {
                continue;
            }
            let actual = self.index_columns(conn, name, table).await?;
            let expected: Vec<String> = cols.iter().map(|c| c.to_string()).collect();
            if actual != expected || !self.index_shape_ok(conn, name, table, false).await? {
                tracing::warn!(
                    "repairing V16 index {name} on {table} (cols={actual:?}, expected={expected:?})"
                );
                let drop_sql = match self.dialect {
                    Dialect::MySql => format!("DROP INDEX {name} ON {table}"),
                    _ => format!("DROP INDEX IF EXISTS {name}"),
                };
                sqlx::query(&drop_sql).execute(&mut **conn).await?;
            }
        }
        // B37-L3：默认唯一形状不对（缺谓词等）先 drop，
        // apply_v16 的 IF NOT EXISTS 才建得回正确形状；
        // 多默认行先收敛在 apply_v16 内做，drop 不受影响。
        if self.table_exists(conn, "channel_group").await?
            && self
                .index_exists(conn, "uq_channel_group_default", Some("channel_group"))
                .await?
            && !self
                .index_shape_ok(
                    conn,
                    "uq_channel_group_default",
                    "channel_group",
                    self.dialect != Dialect::MySql,
                )
                .await?
        {
            let drop_sql = match self.dialect {
                Dialect::MySql => "DROP INDEX uq_channel_group_default ON channel_group",
                _ => "DROP INDEX IF EXISTS uq_channel_group_default",
            };
            sqlx::query(drop_sql).execute(&mut **conn).await?;
        }
        self.apply_v16(conn).await
    }

    /// B-L3：索引是否唯一（verify 查定义不只查存在）。
    async fn index_is_unique(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
        name: &str,
        table: &str,
    ) -> anyhow::Result<bool> {
        let n: i64 = match self.dialect {
            Dialect::Sqlite => {
                let rows = sqlx::query(&format!("PRAGMA index_list({table})"))
                    .fetch_all(&mut **conn)
                    .await?;
                let mut unique = false;
                for row in &rows {
                    if r_string(row, "name").ok().as_deref() == Some(name) {
                        unique = r_i64(row, "unique").unwrap_or(0) != 0;
                    }
                }
                return Ok(unique);
            }
            Dialect::Postgres => {
                sqlx::query_scalar(&ph(
                    "SELECT COUNT(*) FROM pg_catalog.pg_index ix JOIN pg_catalog.pg_class i ON i.oid = ix.indexrelid JOIN pg_catalog.pg_class t ON t.oid = ix.indrelid JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace WHERE i.relname = ? AND t.relname = ? AND n.nspname = current_schema() AND ix.indisunique AND ix.indisvalid AND ix.indisready",
                    self.dialect,
                ))
                .bind(name)
                .bind(table)
                .fetch_one(&mut **conn)
                .await?
            }
            Dialect::MySql => {
                sqlx::query_scalar(&ph(
                    "SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND index_name = ? AND table_name = ? AND non_unique = 0",
                    self.dialect,
                ))
                .bind(name)
                .bind(table)
                .fetch_one(&mut **conn)
                .await?
            }
        };
        Ok(n > 0)
    }

    /// B37-L3：索引形状校验——旧版只查存在/唯一/列集，
    /// 同名索引带错谓词（默认唯一缺 `WHERE is_default <> 0`
    /// 时多非默认行直接撞唯一）、MySQL 前缀长度唯一
    /// （`username(10)`）、DESC 排序或 NOCASE 排序规则都
    /// 能蒙混过关。`expect_partial` 仅 PG/SQLite 的默认
    /// 唯一为 true（MySQL 走生成列、无谓词）。
    async fn index_shape_ok(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
        name: &str,
        table: &str,
        expect_partial: bool,
    ) -> anyhow::Result<bool> {
        match self.dialect {
            Dialect::Sqlite => {
                let rows = sqlx::query(&format!("PRAGMA index_list({table})"))
                    .fetch_all(&mut **conn)
                    .await?;
                let mut partial = None;
                for row in &rows {
                    if r_string(row, "name").ok().as_deref() == Some(name) {
                        // partial 列 SQLite 3.8+ 有；读不到按非部分。
                        partial = Some(r_i64(row, "partial").unwrap_or(0) != 0);
                    }
                }
                let Some(partial) = partial else {
                    return Ok(false);
                };
                if partial != expect_partial {
                    return Ok(false);
                }
                let cols = sqlx::query(&format!("PRAGMA index_xinfo({name})"))
                    .fetch_all(&mut **conn)
                    .await?;
                for row in &cols {
                    if r_i64(row, "key").unwrap_or(1) == 0 {
                        continue;
                    }
                    if r_i64(row, "desc").unwrap_or(0) != 0 {
                        return Ok(false);
                    }
                    if let Some(coll) = r_opt_string(row, "coll")? {
                        if !coll.eq_ignore_ascii_case("binary") {
                            return Ok(false);
                        }
                    }
                }
                Ok(true)
            }
            Dialect::Postgres => {
                let row = sqlx::query(&ph(
                    "SELECT pg_get_indexdef(i.oid) AS def, (ix.indpred IS NOT NULL) AS has_pred, ix.indoption::text AS indoption, ix.indisvalid AS indisvalid, ix.indisready AS indisready FROM pg_catalog.pg_index ix JOIN pg_catalog.pg_class i ON i.oid = ix.indexrelid JOIN pg_catalog.pg_class t ON t.oid = ix.indrelid JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace WHERE i.relname = ? AND t.relname = ? AND n.nspname = current_schema()",
                    self.dialect,
                ))
                .bind(name)
                .bind(table)
                .fetch_optional(&mut **conn)
                .await?;
                let Some(row) = row else {
                    return Ok(false);
                };
                // B42-L6：INVALID 索引（并发建失败残留）
                // 不提供唯一性/查询加速，形状判不通过走重建。
                if !row.try_get::<bool, _>("indisvalid").unwrap_or(true)
                    || !row.try_get::<bool, _>("indisready").unwrap_or(true)
                {
                    return Ok(false);
                }
                let def = r_string(&row, "def")?;
                let has_pred = row
                    .try_get::<bool, _>("has_pred")
                    .unwrap_or_else(|_| def.to_ascii_uppercase().contains(" WHERE "));
                if has_pred != expect_partial {
                    return Ok(false);
                }
                // indoption 每列一个 int2：bit0=DESC。
                let indoption = r_opt_string(&row, "indoption")?.unwrap_or_default();
                let desc = indoption
                    .split_whitespace()
                    .filter_map(|v| v.parse::<i64>().ok())
                    .any(|v| v & 1 != 0);
                Ok(!(desc || def.to_ascii_uppercase().contains(" COLLATE ")))
            }
            Dialect::MySql => {
                // statistics.collation 是排序方向（A/D），
                // sub_part 非空即前缀索引；谓词 MySQL 不支持，
                // expect_partial 在 MySQL 恒 false。
                let rows = sqlx::query(&ph(
                    "SELECT sub_part AS sub_part, collation AS collation FROM information_schema.statistics WHERE table_schema = DATABASE() AND index_name = ? AND table_name = ?",
                    self.dialect,
                ))
                .bind(name)
                .bind(table)
                .fetch_all(&mut **conn)
                .await?;
                if rows.is_empty() || expect_partial {
                    return Ok(false);
                }
                for row in &rows {
                    if r_opt_i64(row, "sub_part")?.is_some() {
                        return Ok(false);
                    }
                    if let Some(c) = r_opt_string(row, "collation")? {
                        if c.eq_ignore_ascii_case("d") {
                            return Ok(false);
                        }
                    }
                }
                // B42-L6：invisible 索引优化器不用（唯一性
                // 仍在，但 V16 类查询索引形同虚设）。is_visible
                // 是 MySQL 8 列，MariaDB 无此列时查询报错——
                // 忽略错误按可见处理，不误判重建。
                let invisible: Result<i64, _> = sqlx::query_scalar(&ph(
                    "SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND index_name = ? AND table_name = ? AND is_visible = 'NO'",
                    self.dialect,
                ))
                .bind(name)
                .bind(table)
                .fetch_one(&mut **conn)
                .await;
                Ok(!matches!(invisible, Ok(n) if n > 0))
            }
        }
    }

    /// 低1（v0.1.27）：迁移后廉价断言关键表/列/唯一索引/
    /// 积分列类型——记录齐全但 schema 被手工改坏/半恢复时
    /// 此前永不复查、带病运行（如积分列仍 INT 静默溢出）。
    /// 缺失当场报错不启动，错误信息点名缺项供人工修复。
    async fn verify_schema_markers(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
        finish_recheck: bool,
        v16_recheck: bool,
    ) -> anyhow::Result<()> {
        let mut missing: Vec<String> = Vec::new();
        // B37-L2：整表缺失全覆盖——旧版只查 playback_lease
        // 一张表，记录齐全但 channel/system_setting 等整表
        // 被删/半恢复时 verify 照样通过、带病运行到首个
        // 请求才爆。清单与三方言迁移建表一致（V1–V16）。
        for table in [
            "admin_permission",
            "admin_role",
            "admin_user",
            "app_user",
            "audit_log",
            "channel",
            "channel_endpoint",
            "channel_group",
            "channel_group_map",
            "channel_i18n",
            "device_binding",
            "epg_channel_map",
            "epg_program",
            "epg_program_i18n",
            "epg_source",
            "i18n_override",
            "login_ticket",
            "plan",
            "playback_event",
            "playback_lease",
            "playback_session",
            "playlist_source",
            "point_charge",
            "portal_session",
            "schema_migrations",
            "subscription",
            "sync_diff",
            "sync_job",
            "sync_log",
            "system_setting",
            "upload_task",
            "user_token",
        ] {
            if !self.table_exists(conn, table).await? {
                missing.push(format!("table {table}"));
            }
        }
        for (table, column) in [
            ("app_user", "subscription_token"),
            ("app_user", "play_credential_version"),
            ("playlist_source", "sync_claim_token"),
            ("epg_source", "sync_claim_token"),
        ] {
            if !self.column_exists(conn, table, column).await? {
                missing.push(format!("column {table}.{column}"));
            }
        }
        for index in ["uq_app_user_username", "uq_app_user_subscription_token"] {
            if !self.index_exists(conn, index, Some("app_user")).await? {
                missing.push(format!("index {index}"));
            } else if !self.index_is_unique(conn, index, "app_user").await?
                || !self.index_shape_ok(conn, index, "app_user", false).await?
            {
                // B-L3/B37-L3：同名非唯一/错形状索引不算通过。
                missing.push(format!("unique index {index}"));
            }
        }
        // B32-M1：email 唯一索引纳入 verify（列在位才查，
        // 半装最小 fixture 无此列不误报）。
        if self
            .column_exists(conn, "app_user", "email_normalized")
            .await?
        {
            if !self
                .index_exists(conn, "uq_app_user_email_normalized", Some("app_user"))
                .await?
            {
                missing.push("index uq_app_user_email_normalized".to_string());
            } else if !self
                .index_is_unique(conn, "uq_app_user_email_normalized", "app_user")
                .await?
                || !self
                    .index_shape_ok(conn, "uq_app_user_email_normalized", "app_user", false)
                    .await?
            {
                missing.push("unique index uq_app_user_email_normalized".to_string());
            }
        }
        // B-M2：V16 标记纳入 verify（repair 后仍缺失才报错；
        // 表列不在位的项不查，见 v16_markers_missing）。
        // B35-L7：repair 已确认完整时不重复扫描。
        if v16_recheck && self.v16_markers_missing(conn).await? {
            missing.push("V16 indexes/default-unique".to_string());
        }
        if self
            .index_exists(conn, "uq_channel_group_default", Some("channel_group"))
            .await?
            && (!self
                .index_is_unique(conn, "uq_channel_group_default", "channel_group")
                .await?
                || !self
                    .index_shape_ok(
                        conn,
                        "uq_channel_group_default",
                        "channel_group",
                        self.dialect != Dialect::MySql,
                    )
                    .await?)
        {
            missing.push("unique index uq_channel_group_default".to_string());
        }
        if self.dialect != Dialect::Sqlite {
            for (table, column) in [("app_user", "points_balance"), ("point_charge", "amount")] {
                if self.column_data_type(conn, table, column).await?.as_deref() != Some("bigint") {
                    missing.push(format!("bigint column {table}.{column}"));
                }
            }
        }
        // B32-M1：finish 段完整性纳入 verify（repair 后
        // 仍不完整才报错）。B35-L7：repair 已确认完整时
        // 不重复 COUNT/JOIN 扫描。
        if finish_recheck
            && self.table_exists(conn, "app_user").await?
            && self.table_exists(conn, "portal_session").await?
            && self.table_exists(conn, "playback_session").await?
            && self.table_exists(conn, "playback_event").await?
            && self
                .column_exists(conn, "app_user", "email_normalized")
                .await?
            && self.v12_finish_incomplete(conn).await?
        {
            missing.push("V12 finish (token/email/token_id/user_id backfill)".to_string());
        }
        if missing.is_empty() {
            Ok(())
        } else {
            anyhow::bail!(
                "schema 标记缺失（迁移记录与实际 schema 不一致，请人工修复后重启）: {}",
                missing.join(", ")
            )
        }
    }

    /// 持锁后在同一连接上执行版本化迁移（见 `migrate()`）。
    async fn migrate_locked(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
        files: &[(i64, &str)],
    ) -> anyhow::Result<()> {
        let has_migrations_table = self.table_exists(conn, "schema_migrations").await?;
        if !has_migrations_table {
            sqlx::query(&self.schema_migrations_ddl())
                .execute(&mut **conn)
                .await?;
        }
        let recorded: Vec<i64> = if has_migrations_table {
            sqlx::query_scalar("SELECT version FROM schema_migrations ORDER BY version ASC")
                .fetch_all(&mut **conn)
                .await?
        } else {
            Vec::new()
        };
        // 低18：记录里出现本二进制不认识的未来版本（>16）说明
        // 库已被新版迁移过，旧二进制继续跑会踩未知 schema——
        // 直接拒绝启动；重复版本同理（主键本应挡住，防手工改表）。
        if let Some(v) = recorded.iter().max() {
            if *v > 16 {
                anyhow::bail!("数据库迁移版本 {v} 高于本程序支持的 16，请升级程序后再启动");
            }
        }
        {
            let mut sorted = recorded.clone();
            sorted.sort_unstable();
            sorted.dedup();
            if sorted.len() != recorded.len() {
                anyhow::bail!("schema_migrations 存在重复版本记录：{recorded:?}");
            }
        }
        if !self.table_exists(conn, "app_user").await? {
            // 全新库：顺序执行未记录版本（正常即 V1–V16），V12 后跑收尾。
            for (version, sql) in files {
                if recorded.contains(version) {
                    continue;
                }
                self.apply_version(conn, *version, sql).await?;
                if *version == 12 {
                    self.finish_v12_migration(conn).await?;
                }
                self.record_version(conn, *version).await?;
            }
            return Ok(());
        }
        // H-6（v0.1.20）：app_user 存在不再直接认定老库。MySQL
        // 全新安装每步隐式提交，V1 后被杀会留下 {1}+app_user，
        // 旧逻辑误判老库补记 2–12 不执行，V3/V6/V8/V9/V10 的表列
        // 永久缺失。改按 schema 标记判别：标记齐全（已跑到 V10/V11
        // 的老库）才走引导补记；标记不全（半装/极老库）逐版容忍
        // 重复补跑全部版本、补记缺失记录，缺什么补什么。
        // 记录 1–12 齐全时信任记录走正常升级（只跑 13–16），
        // 不因标记缺失重跑全部版本；标记判别只用于记录残缺时
        // 区分老库引导与半装补跑。
        if (1..=12).all(|v| recorded.contains(&v)) || self.legacy_schema_complete(conn).await? {
            // H-B（v0.1.19）：老库引导——记录残缺时补记缺失 ≤12
            // 版本不重跑脚本；记录齐全时只跑未记录的 13–16。
            if (1..=12).any(|v| !recorded.contains(&v)) {
                return self.bootstrap_legacy_versions(conn, files, &recorded).await;
            }
            for (version, sql) in files {
                if recorded.contains(version) {
                    continue;
                }
                self.apply_version(conn, *version, sql).await?;
                if *version == 12 {
                    self.finish_v12_migration(conn).await?;
                }
                self.record_version(conn, *version).await?;
            }
            return Ok(());
        }
        // 标记不全：容忍重复逐版补跑（已记录版本也补跑——记录可能
        // 领先于实际 schema，如半装时先记后杀；脚本均幂等/容忍
        // 重复，种子 INSERT IGNORE 不覆盖现有数据）。
        for (version, sql) in files {
            self.apply_version_tolerant(conn, *version, sql).await?;
            if *version == 12 {
                self.finish_v12_migration(conn).await?;
            }
            if !recorded.contains(version) {
                self.record_version(conn, *version).await?;
            }
        }
        Ok(())
    }

    /// H-6：老库 schema 标记——V3/V6/V7/V8/V9/V10 的代表性表列
    /// 齐全才认定「1–12 已由旧版跑过」（V11 只有设置种子、无
    /// schema 标记；V12 列缺失的 V11 老库由引导内逐列补齐）。
    async fn legacy_schema_complete(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
    ) -> anyhow::Result<bool> {
        for table in [
            "channel_i18n",
            "epg_program_i18n",
            "login_ticket",
            "upload_task",
            "sync_diff",
            "point_charge",
        ] {
            if !self.table_exists(conn, table).await? {
                return Ok(false);
            }
        }
        for column in ["theme", "points_balance"] {
            if !self.column_exists(conn, "app_user", column).await? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// H-6：容忍重复的逐版补跑（半装库）。V6/V10 的 ADD COLUMN
    /// 先查列存在性、已存在则滤掉该语句（PG 事务内重复列错误会
    /// abort 整事务，不能靠事后容忍）；V12 走逐列补齐；V13/V14
    /// 本就幂等修复；其余版本容忍重复列/键/已存在。
    async fn apply_version_tolerant(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
        version: i64,
        sql: &str,
    ) -> anyhow::Result<()> {
        match version {
            6 if self.column_exists(conn, "app_user", "theme").await? => {
                self.exec_script_tolerant_filtered(conn, sql, true).await
            }
            10 if self
                .column_exists(conn, "app_user", "points_balance")
                .await? =>
            {
                self.exec_script_tolerant_filtered(conn, sql, true).await
            }
            12 => self.apply_v12(conn, sql).await,
            13 => self.apply_v13(conn, sql).await,
            14 => self.apply_v14(conn, sql).await,
            15 => self.apply_v15(conn, sql).await,
            16 => self.apply_v16(conn).await,
            _ => self.exec_script_tolerant_filtered(conn, sql, false).await,
        }
    }

    /// H-6：V12 逐列补齐——11 条 ADD COLUMN 逐列查存在性、只补
    /// 缺失列（半迁移 username 已加/token 未加时不再第一条
    /// duplicate column 卡死），其余语句（playback_lease 建表、
    /// 索引、回填 UPDATE、token_id 可空化）容忍重复执行。
    /// 三方言 V12 的 ADD COLUMN 定义一致（脚本核对），类型表
    /// 与脚本保持同步。
    async fn apply_v12(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
        sql: &str,
    ) -> anyhow::Result<()> {
        const COLUMNS: &[(&str, &str, &str)] = &[
            ("app_user", "username", "VARCHAR(32)"),
            ("app_user", "password_hash", "TEXT"),
            ("app_user", "subscription_token", "VARCHAR(64)"),
            (
                "app_user",
                "subscription_token_version",
                "BIGINT NOT NULL DEFAULT 1",
            ),
            ("app_user", "email_normalized", "VARCHAR(320)"),
            ("portal_session", "user_id", "BIGINT"),
            ("playback_session", "user_id", "BIGINT"),
            ("playback_session", "client_fingerprint", "VARCHAR(64)"),
            ("playback_session", "charged_at", "BIGINT"),
            (
                "playback_session",
                "charged_amount",
                "BIGINT NOT NULL DEFAULT 0",
            ),
            ("playback_event", "user_id", "BIGINT"),
        ];
        for (table, column, col_type) in COLUMNS {
            if !self.column_exists(conn, table, column).await? {
                sqlx::query(&format!(
                    "ALTER TABLE {table} ADD COLUMN {column} {col_type}"
                ))
                .execute(&mut **conn)
                .await?;
            }
        }
        self.exec_script_tolerant_filtered(conn, sql, true).await
    }

    /// V12 的列是否齐全（引导判别用）。
    async fn v12_columns_complete(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
    ) -> anyhow::Result<bool> {
        for (table, column) in [
            ("app_user", "username"),
            ("app_user", "password_hash"),
            ("app_user", "subscription_token"),
            ("app_user", "subscription_token_version"),
            ("app_user", "email_normalized"),
            ("portal_session", "user_id"),
            ("playback_session", "user_id"),
            ("playback_session", "client_fingerprint"),
            ("playback_session", "charged_at"),
            ("playback_session", "charged_amount"),
            ("playback_event", "user_id"),
        ] {
            if !self.column_exists(conn, table, column).await? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// 老库引导（H-B）：`app_user` 已存在 ⇒ 1–12 已由旧版全量迁移
    /// 跑过，只补记 `recorded` 里缺失的 ≤12 版本、不重跑脚本；
    /// 13–16 未记录时幂等应用并记版本。`recorded` 为空即首次引导。
    /// 例外：V12 是否已应用以 `app_user.subscription_token` 列为准
    /// ——只有 V11 半迁移库缺该列，此时补跑 V12 脚本 + 收尾再记
    /// 版本，否则数据会丢列（12 已记录但列缺失的极端残缺同样补跑，
    /// 只是不再重复记 12）。
    async fn bootstrap_legacy_versions(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
        files: &[(i64, &str)],
        recorded: &[i64],
    ) -> anyhow::Result<()> {
        if !self.v12_columns_complete(conn).await? {
            let (_, v12) = files
                .iter()
                .find(|(v, _)| *v == 12)
                .ok_or_else(|| anyhow::anyhow!("V12 迁移脚本缺失"))?;
            // H-6：逐列补齐，不再 strict 重跑整脚本卡 duplicate。
            self.apply_v12(conn, v12).await?;
            self.finish_v12_migration(conn).await?;
        }
        for version in 1..=12 {
            if !recorded.contains(&version) {
                self.record_version(conn, version).await?;
            }
        }
        for version in [13, 14, 15, 16] {
            if recorded.contains(&version) {
                continue;
            }
            let (_, sql) = files
                .iter()
                .find(|(v, _)| *v == version)
                .ok_or_else(|| anyhow::anyhow!("V{version} 迁移脚本缺失"))?;
            self.apply_version(conn, version, sql).await?;
            self.record_version(conn, version).await?;
        }
        Ok(())
    }

    /// 按版本号执行单版迁移脚本（V13/V14 有特殊处理，见各自函数）。
    async fn apply_version(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
        version: i64,
        sql: &str,
    ) -> anyhow::Result<()> {
        match version {
            12 => self.apply_v12(conn, sql).await,
            13 => self.apply_v13(conn, sql).await,
            14 => self.apply_v14(conn, sql).await,
            15 => self.apply_v15(conn, sql).await,
            16 => self.apply_v16(conn).await,
            _ => self.exec_script_strict(conn, sql).await,
        }
    }

    /// H2：V13 的幂等重跑。MySQL 上 V13 的 4 条 `ADD COLUMN` + 3 条
    /// `CREATE INDEX` 是裸 DDL、无事务保护，中途被杀会留半迁移库；
    /// 下次启动若直接重跑脚本，第一条已加过的列即报 `Duplicate column
    /// name`，迁移永久失败、5 服务起不来。修法两步：先 `repair_v13_items`
    /// 按存在性检测补齐缺失的列/索引，再容忍重复列/重复键错误重跑
    /// 整个 V13 脚本（其余语句如 MySQL 的 `MODIFY TEXT` 重跑无害）。
    /// SQLite/PG 的脚本本身已带 `IF NOT EXISTS`（SQLite 的列除外，
    /// 但 SQLite 在同一事务内执行，中途被杀会整体回滚），走同一路径
    /// 同样安全；第二遍是空操作。
    async fn apply_v13(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
        sql: &str,
    ) -> anyhow::Result<()> {
        self.repair_v13_items(conn).await?;
        self.exec_script_tolerant_duplicates(conn, sql).await
    }

    /// H2：V14 的幂等应用。先跑 V14 脚本（PG 版是全套 `IF NOT EXISTS`
    /// DDL；SQLite 版只有 `IF NOT EXISTS` 的索引；MySQL 版只有注释），
    /// 再跑 Rust 修复 `repair_v14`（H1 列 + V13 残项 + V1 的 MySQL
    /// 索引），成功后调用方才记版本 14；第二遍 `migrate()` 时 14 已
    /// 记录，直接跳过，修复本身也可重跑。
    async fn apply_v14(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
        sql: &str,
    ) -> anyhow::Result<()> {
        self.exec_script_strict(conn, sql).await?;
        self.repair_v14(conn).await
    }

    /// 中15：V15 积分列扩宽 BIGINT。先查列类型、已是 BIGINT
    /// 的列跳过（MySQL 半迁移重跑 MODIFY 会整表重建 2 张表；
    /// PG ALTER TYPE 同理重写）；SQLite INTEGER 本就是 64 位，
    /// 直接跳过。脚本文件与此处语句同语义。
    async fn apply_v15(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
        _sql: &str,
    ) -> anyhow::Result<()> {
        // B37-M5：积分列整列缺失时先补 BIGINT 列再扩宽——
        // 旧版自愈只在 repair 段，记录 ≤14 且整列缺失时
        // apply_v15 对不存在的列 ALTER 直接卡死、到不了
        // repair，永久起不来。表本身缺失跳过（半装补跑的
        // 其余版本会建表，verify 兜底报错）。
        for (table, column) in [("app_user", "points_balance"), ("point_charge", "amount")] {
            if self.table_exists(conn, table).await?
                && !self.column_exists(conn, table, column).await?
            {
                tracing::warn!("apply_v15 adding missing points column {table}.{column}");
                sqlx::query(&format!(
                    "ALTER TABLE {table} ADD COLUMN {column} BIGINT NOT NULL DEFAULT 0"
                ))
                .execute(&mut **conn)
                .await?;
            }
        }
        if self.dialect == Dialect::Sqlite {
            return Ok(());
        }
        for (table, column, stmt) in [
            (
                "app_user",
                "points_balance",
                match self.dialect {
                    Dialect::MySql => {
                        "ALTER TABLE app_user MODIFY points_balance BIGINT NOT NULL DEFAULT 0"
                    }
                    _ => "ALTER TABLE app_user ALTER COLUMN points_balance TYPE BIGINT",
                },
            ),
            (
                "point_charge",
                "amount",
                match self.dialect {
                    Dialect::MySql => "ALTER TABLE point_charge MODIFY amount BIGINT NOT NULL",
                    _ => "ALTER TABLE point_charge ALTER COLUMN amount TYPE BIGINT",
                },
            ),
        ] {
            if !self.table_exists(conn, table).await? {
                continue;
            }
            let data_type = self.column_data_type(conn, table, column).await?;
            if data_type.as_deref() == Some("bigint") {
                continue;
            }
            sqlx::query(stmt).execute(&mut **conn).await?;
        }
        Ok(())
    }

    /// 中4/低6（v0.1.27）：V16 清理批删索引 + 默认分组唯一。
    /// 逐索引存在性检测后建（MySQL 无 IF NOT EXISTS、半迁移
    /// 重跑不重复建）；默认唯一建索引前先把存量多默认收敛
    /// 为最小 id 一行（否则建索引直接失败、服务起不来）。
    /// MySQL 无部分索引：生成列 is_default_key（非默认行
    /// NULL、默认行 1）+ 唯一索引等价实现。
    async fn apply_v16(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
    ) -> anyhow::Result<()> {
        // 半装库可能尚无 channel_group：整段默认唯一跳过，
        // 下轮迁移（表已建）再补。
        let has_group = self.table_exists(conn, "channel_group").await?
            && self
                .column_exists(conn, "channel_group", "is_default")
                .await?;
        if has_group {
            sqlx::query(
                "UPDATE channel_group SET is_default = 0 WHERE is_default <> 0 AND id NOT IN (SELECT MIN(id) FROM (SELECT id FROM channel_group WHERE is_default <> 0) AS d)",
            )
            .execute(&mut **conn)
            .await?;
        }
        const INDEXES: &[(&str, &str)] = &[
            ("idx_epg_program_stop", "epg_program(stop_at)"),
            ("idx_portal_session_expires", "portal_session(expires_at)"),
            ("idx_portal_session_revoked", "portal_session(revoked_at)"),
            ("idx_playback_event_created", "playback_event(created_at)"),
            (
                "idx_playback_session_status_ended",
                "playback_session(status, ended_at)",
            ),
            (
                "idx_playback_session_status_heartbeat",
                "playback_session(status, last_heartbeat_at)",
            ),
        ];
        for (name, def) in INDEXES {
            self.create_index_if_missing(conn, name, def).await?;
        }
        if !has_group {
            return Ok(());
        }
        match self.dialect {
            Dialect::MySql => {
                if !self
                    .column_exists(conn, "channel_group", "is_default_key")
                    .await?
                {
                    sqlx::query(
                        "ALTER TABLE channel_group ADD COLUMN is_default_key BIGINT GENERATED ALWAYS AS (CASE WHEN is_default <> 0 THEN 1 ELSE NULL END) STORED",
                    )
                    .execute(&mut **conn)
                    .await?;
                }
                if !self
                    .index_exists(conn, "uq_channel_group_default", Some("channel_group"))
                    .await?
                {
                    sqlx::query(
                        "CREATE UNIQUE INDEX uq_channel_group_default ON channel_group(is_default_key)",
                    )
                    .execute(&mut **conn)
                    .await?;
                }
            }
            _ => {
                sqlx::query(
                    "CREATE UNIQUE INDEX IF NOT EXISTS uq_channel_group_default ON channel_group(is_default) WHERE is_default <> 0",
                )
                .execute(&mut **conn)
                .await?;
            }
        }
        Ok(())
    }

    /// 列的 information_schema data_type（小写，如 `bigint` /
    /// `text` / `varchar`）；SQLite 无此视图，返回 None。
    /// MySQL information_schema 列带 binary 排序规则，sqlx Any
    /// 按 BLOB 上报、String 解码直接失败，CAST AS CHAR 仍是
    /// binary 字符集（v0.1.27/v0.1.28 CI 两轮实测）；而
    /// DATABASE() 按 TEXT 上报、Vec<u8> 解码不兼容
    /// （v0.1.29 CI 实测）。故 MySQL 走 r_opt_string 双路
    /// 兜底；PG 的 data_type 是普通文本列。
    /// `table`/`column` 是内部常量，非用户输入。
    async fn column_data_type(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
        table: &str,
        column: &str,
    ) -> anyhow::Result<Option<String>> {
        let v: Option<String> = match self.dialect {
            Dialect::Postgres => {
                sqlx::query_scalar(&ph(
                    "SELECT CAST(data_type AS TEXT) FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ? AND column_name = ?",
                    self.dialect,
                ))
                .bind(table)
                .bind(column)
                .fetch_optional(&mut **conn)
                .await?
            }
            Dialect::MySql => {
                let row = sqlx::query(&ph(
                    "SELECT data_type AS data_type FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?",
                    self.dialect,
                ))
                .bind(table)
                .bind(column)
                .fetch_optional(&mut **conn)
                .await?;
                match row {
                    Some(r) => r_opt_string(&r, "data_type")?,
                    None => None,
                }
            }
            Dialect::Sqlite => return Ok(None),
        };
        Ok(v.map(|t| t.to_ascii_lowercase()))
    }

    /// H2：V13 的 4 列 + 3 索引逐项存在性检测，缺失才补（幂等）。
    /// （表，列，类型）与（索引名，`表（列…）`）的定义与 V13 脚本一致。
    async fn repair_v13_items(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
    ) -> anyhow::Result<()> {
        const COLUMNS: &[(&str, &str, &str)] = &[
            ("playlist_source", "sync_claim_token", "VARCHAR(64)"),
            ("playlist_source", "sync_claimed_at", "BIGINT"),
            ("epg_source", "sync_claim_token", "VARCHAR(64)"),
            ("epg_source", "sync_claimed_at", "BIGINT"),
        ];
        const INDEXES: &[(&str, &str)] = &[
            ("idx_audit_log_created_at", "audit_log(created_at)"),
            (
                "idx_channel_status_vis_weight",
                "channel(status, visibility, sort_weight DESC, id ASC)",
            ),
            (
                "idx_playback_session_status_started",
                "playback_session(status, started_at)",
            ),
        ];
        for (table, column, col_type) in COLUMNS {
            if !self.column_exists(conn, table, column).await? {
                sqlx::query(&format!(
                    "ALTER TABLE {table} ADD COLUMN {column} {col_type}"
                ))
                .execute(&mut **conn)
                .await?;
            }
        }
        for (name, def) in INDEXES {
            self.create_index_if_missing(conn, name, def).await?;
        }
        Ok(())
    }

    /// H2：V14 的 Rust 修复步（幂等，可重跑）：
    /// - 先补 V13 残项（13 已记但半迁移的极端情况也兜底）；
    /// - H1 列 `app_user.play_credential_version BIGINT NOT NULL DEFAULT 1`
    ///   （另一 agent 并行实现 H1 的签名版本校验，共用本列）；
    /// - L3：仅 MySQL 补 V1 的 14 个裸 `CREATE INDEX`（MySQL 不支持
    ///   `IF NOT EXISTS`，`schema_migrations` 已建但无记录时重跑 V1 必败；
    ///   SQLite/PG 的 V1 索引自带 `IF NOT EXISTS`，不在此列）。
    async fn repair_v14(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
    ) -> anyhow::Result<()> {
        self.repair_v13_items(conn).await?;
        if !self
            .column_exists(conn, "app_user", "play_credential_version")
            .await?
        {
            sqlx::query(
                "ALTER TABLE app_user ADD COLUMN play_credential_version BIGINT NOT NULL DEFAULT 1",
            )
            .execute(&mut **conn)
            .await?;
        }
        if self.dialect == Dialect::MySql {
            const V1_INDEXES: &[(&str, &str)] = &[
                ("idx_user_token_user", "user_token(user_id)"),
                ("idx_portal_session_token", "portal_session(token_id)"),
                ("idx_channel_source", "channel(source_id)"),
                ("idx_channel_group", "channel(group_title)"),
                ("idx_endpoint_channel", "channel_endpoint(channel_id)"),
                (
                    "idx_epg_program_channel",
                    "epg_program(channel_id, start_at)",
                ),
                ("idx_ps_active", "playback_session(token_id, status)"),
                (
                    "idx_playback_event_token",
                    "playback_event(token_id, created_at)",
                ),
                ("idx_playback_event_session", "playback_event(session_uid)"),
                ("idx_sync_job_source", "sync_job(source_id, status)"),
                ("idx_sync_log_source", "sync_log(source_id, started_at)"),
                ("idx_subscription_user", "subscription(user_id)"),
                ("idx_audit_actor", "audit_log(actor, created_at)"),
                ("idx_audit_action", "audit_log(action, created_at)"),
            ];
            for (name, def) in V1_INDEXES {
                self.create_index_if_missing(conn, name, def).await?;
            }
        }
        Ok(())
    }

    /// 索引不存在才建（`CREATE INDEX {name} ON {table(col…)}`）。
    async fn create_index_if_missing(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
        name: &str,
        def: &str,
    ) -> anyhow::Result<()> {
        let table = def
            .split('(')
            .next()
            .map(|t| t.trim().trim_matches('"').trim_matches('`'));
        // 半装/半迁移库可能缺表（V16 首跑实测）：缺表跳过，
        // 表由其所属版本脚本建好后下轮迁移再补索引。
        if let Some(t) = table {
            if !self.table_exists(conn, t).await? {
                return Ok(());
            }
            // 半装库表在但列未齐（fixture 最小表实测）：索引列
            // 任一缺失同样跳过，列补齐后下轮迁移再建。
            if let Some(cols) = def.split('(').nth(1) {
                for col in cols.trim_end_matches(')').split(',') {
                    let col = col
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .trim_matches('"')
                        .trim_matches('`');
                    if !col.is_empty() && !self.column_exists(conn, t, col).await? {
                        return Ok(());
                    }
                }
            }
        }
        if !self.index_exists(conn, name, table).await? {
            sqlx::query(&format!("CREATE INDEX {name} ON {def}"))
                .execute(&mut **conn)
                .await?;
        }
        Ok(())
    }

    /// 索引是否存在（方言相关系统表查询；`name` 是内部常量，非用户输入）。
    async fn index_exists(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
        name: &str,
        table: Option<&str>,
    ) -> anyhow::Result<bool> {
        let n: i64 = match self.dialect {
            Dialect::Sqlite => {
                // 低16：索引名只在表内唯一，带表名查防误判。
                sqlx::query_scalar(&ph(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ? AND (? IS NULL OR tbl_name = ?)",
                    self.dialect,
                ))
                .bind(name)
                .bind(table)
                .bind(table)
                .fetch_one(&mut **conn)
                .await?
            }
            Dialect::Postgres => {
                // 低13（v0.1.27）：带表名校验（join pg_index
                // 的 indrelid）——旧版忽略 table 参数，别表
                // 同名索引误判存在跳过建索引。
                sqlx::query_scalar(&ph(
                    "SELECT COUNT(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace LEFT JOIN pg_catalog.pg_index ix ON ix.indexrelid = c.oid LEFT JOIN pg_catalog.pg_class t ON t.oid = ix.indrelid WHERE c.relkind = 'i' AND c.relname = ? AND n.nspname = current_schema() AND (? IS NULL OR t.relname = ?)",
                    self.dialect,
                ))
                .bind(name)
                .bind(table)
                .bind(table)
                .fetch_one(&mut **conn)
                .await?
            }
            Dialect::MySql => {
                // 低16：带表名查，别表同名索引不误判已存在。
                sqlx::query_scalar(&ph(
                    "SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND index_name = ? AND (? IS NULL OR table_name = ?)",
                    self.dialect,
                ))
                .bind(name)
                .bind(table)
                .bind(table)
                .fetch_one(&mut **conn)
                .await?
            }
        };
        Ok(n > 0)
    }

    /// `schema_migrations` 建表 DDL（引导期建表用；V13 脚本里也有
    /// `IF NOT EXISTS` 的同一建表，两处保持一致）。
    fn schema_migrations_ddl(&self) -> String {
        match self.dialect {
            Dialect::MySql => "CREATE TABLE IF NOT EXISTS schema_migrations (version BIGINT PRIMARY KEY, applied_at BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci".to_string(),
            _ => "CREATE TABLE IF NOT EXISTS schema_migrations (version BIGINT PRIMARY KEY, applied_at BIGINT NOT NULL)".to_string(),
        }
    }

    /// 记一版已应用。唯一冲突（重复执行同一版本）直接返回 Err，
    /// 不静默跳过——调用方须当作迁移失败处理。
    async fn record_version(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
        version: i64,
    ) -> anyhow::Result<()> {
        sqlx::query(&ph(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
            self.dialect,
        ))
        .bind(version)
        .bind(epoch(Utc::now()))
        .execute(&mut **conn)
        .await?;
        Ok(())
    }

    /// 列是否存在（V12 应用检测用：`app_user.subscription_token`）。
    async fn column_exists(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
        table: &str,
        column: &str,
    ) -> anyhow::Result<bool> {
        match self.dialect {
            Dialect::Sqlite => {
                let cols = sqlx::query(&format!("PRAGMA table_info({table})"))
                    .fetch_all(&mut **conn)
                    .await?;
                Ok(cols
                    .iter()
                    .any(|row| r_string(row, "name").ok().as_deref() == Some(column)))
            }
            Dialect::Postgres => {
                let n: i64 = sqlx::query_scalar(&ph(
                    "SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ? AND column_name = ?",
                    self.dialect,
                ))
                .bind(table)
                .bind(column)
                .fetch_one(&mut **conn)
                .await?;
                Ok(n > 0)
            }
            Dialect::MySql => {
                let n: i64 = sqlx::query_scalar(&ph(
                    "SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?",
                    self.dialect,
                ))
                .bind(table)
                .bind(column)
                .fetch_one(&mut **conn)
                .await?;
                Ok(n > 0)
            }
        }
    }

    /// B-L8：带缓存的 play_credential_version 列判定。
    pub(crate) async fn has_play_credential_column(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
    ) -> anyhow::Result<bool> {
        use std::sync::atomic::Ordering;
        if self.has_play_credential_col.load(Ordering::Relaxed) {
            return Ok(true);
        }
        let has = self
            .column_exists(conn, "app_user", "play_credential_version")
            .await?;
        if has {
            self.has_play_credential_col.store(true, Ordering::Relaxed);
        }
        Ok(has)
    }

    /// 表是否存在（方言相关系统表查询）。
    async fn table_exists(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
        table: &str,
    ) -> anyhow::Result<bool> {
        let n: i64 = match self.dialect {
            Dialect::Sqlite => {
                sqlx::query_scalar(&ph(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?",
                    self.dialect,
                ))
                .bind(table)
                .fetch_one(&mut **conn)
                .await?
            }
            Dialect::Postgres => {
                sqlx::query_scalar(&ph(
                    "SELECT COUNT(*) FROM pg_catalog.pg_tables WHERE schemaname = current_schema() AND tablename = ?",
                    self.dialect,
                ))
                .bind(table)
                .fetch_one(&mut **conn)
                .await?
            }
            Dialect::MySql => {
                sqlx::query_scalar(&ph(
                    "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = ?",
                    self.dialect,
                ))
                .bind(table)
                .fetch_one(&mut **conn)
                .await?
            }
        };
        Ok(n > 0)
    }

    /// V12 的 Rust 收尾：静态 SQL 无法可靠完成的部分。只在 V12 脚本
    /// 执行后、记 12 之前跑一次；调用方（`migrate_locked`）已持跨进程
    /// 锁与写事务，全部语句走同一连接，不得另取连接或开关事务。
    ///
    /// - 存量用户逐个生成随机订阅 Token（唯一冲突重试；并发启动的另一
    ///   进程已填时条件更新命中 0 行，不覆盖）。
    /// - email 规范化查重：存量重复邮箱只保留最早一行的
    ///   `email_normalized`，其余置空，避免唯一索引让整次迁移失败；
    ///   随后建唯一索引（MySQL 无 `IF NOT EXISTS`，重复名容忍）。
    /// - SQLite 把旧 `token_id` 改为可空需重建表；PG/MySQL 已在 V12
    ///   脚本里 ALTER。历史值保留，新行只写 `user_id`。
    ///
    /// B44-L3：MySQL utf8mb4_unicode_ci 等值近似
    /// fold——finish email 去重的 seen 键。旧版 seen
    /// 按字节判重，`é@x` 与 `e@x`、`Ä@x` 与 `ä@x`
    /// desired 字节不同不合并，MySQL ci 唯一索引视
    /// 为等值，建索引/写 desired 撞键后每轮启动
    /// 重跑死循环。fold 做 Unicode 小写 + 去组合
    /// 记号 + 常见带音符拉丁字母归基字母（ß=ss、
    /// æ=ae 等 unicode_ci 展开一并覆盖）；生僻
    /// 等值未覆盖时 repair 的重复预检明确报错
    /// 指明人工去重，不再裸抛。desired 值本身
    /// 不变，只影响谁保留、谁清 NULL。
    fn ci_fold_key(value: &str) -> String {
        let mut out = String::with_capacity(value.len());
        for ch in value.chars() {
            for lower in ch.to_lowercase() {
                match lower {
                    '\u{0300}'..='\u{036f}' => {}
                    'à'..='å'
                    | 'ā'
                    | 'ă'
                    | 'ą'
                    | 'ǎ'
                    | 'ȁ'
                    | 'ȃ'
                    | 'ạ'
                    | 'ả'
                    | 'ấ'
                    | 'ầ'
                    | 'ẩ'
                    | 'ẫ'
                    | 'ậ'
                    | 'ắ'
                    | 'ằ'
                    | 'ẳ'
                    | 'ẵ'
                    | 'ặ' => out.push('a'),
                    'æ' | 'ǽ' => out.push_str("ae"),
                    'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => out.push('c'),
                    'ď' | 'đ' | 'ð' => out.push('d'),
                    'è'..='ë'
                    | 'ē'
                    | 'ĕ'
                    | 'ė'
                    | 'ę'
                    | 'ě'
                    | 'ȅ'
                    | 'ȇ'
                    | 'ẹ'
                    | 'ẻ'
                    | 'ẽ'
                    | 'ế'
                    | 'ề'
                    | 'ể'
                    | 'ễ'
                    | 'ệ' => out.push('e'),
                    'ĝ' | 'ğ' | 'ġ' | 'ģ' => out.push('g'),
                    'ĥ' | 'ħ' => out.push('h'),
                    'ì'..='ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' | 'ǐ' | 'ȉ' | 'ȋ' | 'ị' | 'ỉ' => {
                        out.push('i')
                    }
                    'ĵ' => out.push('j'),
                    'ķ' => out.push('k'),
                    'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' => out.push('l'),
                    'ñ' | 'ń' | 'ņ' | 'ň' | 'ŋ' => out.push('n'),
                    'ò'..='ö'
                    | 'ø'
                    | 'ō'
                    | 'ŏ'
                    | 'ő'
                    | 'ǒ'
                    | 'ȍ'
                    | 'ȏ'
                    | 'ọ'
                    | 'ỏ'
                    | 'ố'
                    | 'ồ'
                    | 'ổ'
                    | 'ỗ'
                    | 'ộ'
                    | 'ớ'
                    | 'ờ'
                    | 'ở'
                    | 'ỡ'
                    | 'ợ' => out.push('o'),
                    'œ' => out.push_str("oe"),
                    'ŕ' | 'ŗ' | 'ř' | 'ȑ' | 'ȓ' => out.push('r'),
                    'ś' | 'ŝ' | 'ş' | 'š' | 'ș' => out.push('s'),
                    'ß' => out.push_str("ss"),
                    'ţ' | 'ť' | 'ŧ' | 'ț' => out.push('t'),
                    'þ' => out.push_str("th"),
                    'ù'..='ü'
                    | 'ũ'
                    | 'ū'
                    | 'ŭ'
                    | 'ů'
                    | 'ű'
                    | 'ų'
                    | 'ǔ'
                    | 'ȕ'
                    | 'ȗ'
                    | 'ụ'
                    | 'ủ'
                    | 'ứ'
                    | 'ừ'
                    | 'ử'
                    | 'ữ'
                    | 'ự' => out.push('u'),
                    'ý' | 'ÿ' | 'ŷ' | 'ỳ' | 'ỵ' | 'ỷ' | 'ỹ' => out.push('y'),
                    'ź' | 'ż' | 'ž' => out.push('z'),
                    other => out.push(other),
                }
            }
        }
        out
    }

    async fn finish_v12_migration(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
    ) -> anyhow::Result<()> {
        // B44-L3：缺 Token id 游标分页，不全量物化。
        // B45-L8：逐页即回填——旧版每页 extend 进
        // missing 全量保留，半迁移库 token 全空时
        // 内存随用户数线性涨；游标按 id 推进，
        // 回填不影响后续页选取。
        let mut last_missing_id: i64 = i64::MIN;
        loop {
            let page: Vec<i64> = sqlx::query_scalar(&ph(
                "SELECT id FROM app_user WHERE (subscription_token IS NULL OR subscription_token = '') AND id > ? ORDER BY id LIMIT 1000",
                self.dialect,
            ))
            .bind(last_missing_id)
            .fetch_all(&mut **conn)
            .await?;
            if page.is_empty() {
                break;
            }
            last_missing_id = *page.last().unwrap();
            let page_len = page.len();
            for user_id in page {
                let mut filled = false;
                for _ in 0..16 {
                    let token = iptv_core::generate_subscription_token();
                    let result = sqlx::query(&ph(
                        "UPDATE app_user SET subscription_token = ? WHERE id = ? AND (subscription_token IS NULL OR subscription_token = '')",
                        self.dialect,
                    ))
                    .bind(&token)
                    .bind(user_id)
                    .execute(&mut **conn)
                    .await;
                    match result {
                        Ok(_) => {
                            filled = true;
                            break;
                        }
                        Err(e) => {
                            let err = anyhow::Error::from(e);
                            if is_unique_violation_error(&err) {
                                continue;
                            }
                            return Err(err);
                        }
                    }
                }
                // 低20：16 次全碰撞不再静默留空 Token。
                if !filled {
                    anyhow::bail!(
                        "subscription token generation collided 16 times for user {user_id}"
                    );
                }
            }
            if page_len < 1000 {
                break;
            }
        }

        // 低20：email 规范化查重 id 游标分页，不全表载入。
        // B42-M5：两趟写——唯一索引已存在时，单趟按 id
        // 升序写 desired 会撞上「desired 值现被后行占着」
        // （后行本应被清 NULL 但还没轮到），报错后每轮
        // 启动重跑永久失败。第一趟只把「现值 != desired」
        // 的行清 NULL（释放所有将被改写的占用），第二趟
        // 重算 desired 再写入：此时任一 desired 值的现
        // 持有者要么本就是其属主（现值==desired 未清），
        // 要么已清 NULL，不再撞键。两趟判定口径一致
        // （同序扫描、seen 同步重建），结果确定。
        for pass in 0..2 {
            let mut seen = std::collections::HashSet::new();
            let mut last_id: i64 = i64::MIN;
            loop {
                let rows = sqlx::query(&ph(
                    "SELECT id, email, email_normalized FROM app_user WHERE id > ? ORDER BY id LIMIT 5000",
                    self.dialect,
                ))
                .bind(last_id)
                .fetch_all(&mut **conn)
                .await?;
                if rows.is_empty() {
                    break;
                }
                last_id = r_i64(rows.last().unwrap(), "id")?;
                for row in &rows {
                    let id = r_i64(row, "id")?;
                    let email = r_opt_string(row, "email")?;
                    let normalized = email
                        .as_deref()
                        .map(|e| e.trim().to_ascii_lowercase())
                        .filter(|e| !e.is_empty());
                    let current = r_opt_string(row, "email_normalized")?;
                    // B44-L3：seen 按 ci fold 键判重
                    // （见 ci_fold_key），desired 值
                    // 本身保持原规范化结果。
                    // B45-M2：fold 只在 MySQL 用——
                    // PG/SQLite 唯一索引字节精确，
                    // é@x 与 e@x、ß@x 与 ss@x 本可
                    // 合法共存，套 fold 会把后行
                    // email_normalized 清 NULL 且
                    // 邮箱未变时永不恢复；非 MySQL
                    // 按 desired 字节判重（旧口径）。
                    let desired = match normalized {
                        Some(value) => {
                            let seen_key = if self.dialect == Dialect::MySql {
                                Self::ci_fold_key(&value)
                            } else {
                                value.clone()
                            };
                            if seen.insert(seen_key) {
                                Some(value)
                            } else {
                                None
                            }
                        }
                        None => None,
                    };
                    let write = if pass == 0 {
                        // 第一趟只清不写。
                        if current.is_some() && current != desired {
                            Some(None)
                        } else {
                            None
                        }
                    } else if current != desired {
                        Some(desired)
                    } else {
                        None
                    };
                    if let Some(value) = write {
                        sqlx::query(&ph(
                            "UPDATE app_user SET email_normalized = ? WHERE id = ?",
                            self.dialect,
                        ))
                        .bind(value)
                        .bind(id)
                        .execute(&mut **conn)
                        .await?;
                    }
                }
                if rows.len() < 5000 {
                    break;
                }
            }
        }
        let index_sql = match self.dialect {
            Dialect::MySql => {
                "CREATE UNIQUE INDEX uq_app_user_email_normalized ON app_user(email_normalized)"
            }
            _ => {
                "CREATE UNIQUE INDEX IF NOT EXISTS uq_app_user_email_normalized ON app_user(email_normalized)"
            }
        };
        if let Err(e) = sqlx::query(index_sql).execute(&mut **conn).await {
            let msg = e.to_string().to_ascii_lowercase();
            if !(msg.contains("already exists") || msg.contains("duplicate key")) {
                return Err(e.into());
            }
        }

        if self.dialect == Dialect::Sqlite {
            self.sqlite_make_legacy_token_id_nullable(conn).await?;
        }
        Ok(())
    }

    /// SQLite 重建三张带旧 `token_id NOT NULL` 的表为可空列。
    /// 只在检测到 NOT NULL 时执行；已重建的库每次启动直接跳过。
    /// 调用方已持写事务并关掉 FK 约束（`PRAGMA foreign_keys` 在事务内
    /// 是 no-op），本函数不开关事务、不碰 PRAGMA。
    async fn sqlite_make_legacy_token_id_nullable(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
    ) -> anyhow::Result<()> {
        let mut tables = Vec::new();
        for table in ["portal_session", "playback_session", "playback_event"] {
            let cols = sqlx::query(&format!("PRAGMA table_info({table})"))
                .fetch_all(&mut **conn)
                .await?;
            let needs = cols.iter().any(|row| {
                r_string(row, "name").ok().as_deref() == Some("token_id")
                    && r_i64(row, "notnull").unwrap_or(0) != 0
            });
            if needs {
                tables.push(table);
            }
        }
        if tables.is_empty() {
            return Ok(());
        }
        for table in tables {
            let create_sql: String = sqlx::query_scalar(&ph(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?",
                self.dialect,
            ))
            .bind(table)
            .fetch_one(&mut **conn)
            .await?;
            let cols = sqlx::query(&format!("PRAGMA table_info({table})"))
                .fetch_all(&mut **conn)
                .await?;
            let col_names: Vec<String> = cols
                .iter()
                .map(|row| r_string(row, "name"))
                .collect::<anyhow::Result<Vec<_>>>()?;
            let index_sqls: Vec<String> = sqlx::query_scalar(&ph(
                "SELECT sql FROM sqlite_master WHERE type = 'index' AND tbl_name = ? AND sql IS NOT NULL",
                self.dialect,
            ))
            .bind(table)
            .fetch_all(&mut **conn)
            .await?;
            let new_table = format!("{table}__v12_new");
            let new_create = create_sql
                .replacen(
                    &format!("CREATE TABLE IF NOT EXISTS {table}"),
                    &format!("CREATE TABLE {new_table}"),
                    1,
                )
                .replacen(
                    &format!("CREATE TABLE {table}"),
                    &format!("CREATE TABLE {new_table}"),
                    1,
                )
                .replace("token_id BIGINT NOT NULL", "token_id BIGINT")
                .replace("token_id INTEGER NOT NULL", "token_id INTEGER");
            sqlx::query(&new_create).execute(&mut **conn).await?;
            let cols_sql = col_names.join(", ");
            sqlx::query(&format!(
                "INSERT INTO {new_table} ({cols_sql}) SELECT {cols_sql} FROM {table}"
            ))
            .execute(&mut **conn)
            .await?;
            sqlx::query(&format!("DROP TABLE {table}"))
                .execute(&mut **conn)
                .await?;
            sqlx::query(&format!("ALTER TABLE {new_table} RENAME TO {table}"))
                .execute(&mut **conn)
                .await?;
            for index_sql in index_sqls {
                sqlx::query(&index_sql).execute(&mut **conn).await?;
            }
        }
        Ok(())
    }

    /// 逐条执行迁移脚本（按 `;` 切分；脚本内不得在字符串字面量里写 `;`）。
    ///
    /// 严格模式：任何错误都原样返回，不做字符串容忍。版本化迁移保证
    /// 每版只跑一次，重复执行同一版本是调用方错误（`record_version`
    /// 的唯一冲突会先报错），不再需要旧 `exec_script` 对重复
    /// `CREATE INDEX` / `ADD COLUMN` 的字符串匹配跳过。
    async fn exec_script_strict(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
        sql: &str,
    ) -> anyhow::Result<()> {
        for chunk in sql.split(';') {
            let cleaned: String = chunk
                .lines()
                .filter(|l| !l.trim_start().starts_with("--"))
                .collect::<Vec<_>>()
                .join("\n");
            let stmt = cleaned.trim();
            if stmt.is_empty() {
                continue;
            }
            sqlx::query(stmt).execute(&mut **conn).await?;
        }
        Ok(())
    }

    /// H2：V13 专用——与 `exec_script_strict` 同款切分，但容忍且仅容忍
    /// “重复列 / 重复键 / 已存在”三类错误（半迁移库重跑 V13 时，
    /// `repair_v13_items` 已补齐的 `ADD COLUMN` / `CREATE INDEX` 会
    /// 再次命中：MySQL `Duplicate column name` / `Duplicate key name`，
    /// SQLite `duplicate column name`）。其他错误原样返回，不掩盖
    /// 真正的迁移失败。仅 V13 用，V14 及以后不走这里。
    async fn exec_script_tolerant_duplicates(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
        sql: &str,
    ) -> anyhow::Result<()> {
        self.exec_script_tolerant_filtered(conn, sql, false).await
    }

    /// 同上，另可滤掉全部 `ADD COLUMN` 语句（H-6：调用方已逐列
    /// 补齐/确认列存在时用，避免 PG 事务内重复列 abort）。
    async fn exec_script_tolerant_filtered(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
        sql: &str,
        skip_add_column: bool,
    ) -> anyhow::Result<()> {
        for chunk in sql.split(';') {
            let cleaned: String = chunk
                .lines()
                .filter(|l| !l.trim_start().starts_with("--"))
                .collect::<Vec<_>>()
                .join("\n");
            let stmt = cleaned.trim();
            if stmt.is_empty() {
                continue;
            }
            if skip_add_column && stmt.to_ascii_uppercase().contains("ADD COLUMN") {
                continue;
            }
            // 中13：MySQL `ALTER TABLE x MODIFY y TEXT ...` 在列
            // 已是 TEXT 时跳过——半迁移重跑 V13 此前无条件 MODIFY
            // 重建 6 张表（大表小时级）。解析失败/查不到类型时
            // 照常执行（不掩盖真问题）。
            if self.dialect == Dialect::MySql {
                if let Some((table, column)) = parse_mysql_modify_text(stmt) {
                    if let Ok(Some(t)) = self.column_data_type(conn, &table, &column).await {
                        if matches!(t.as_str(), "text" | "mediumtext" | "longtext") {
                            continue;
                        }
                    }
                }
            }
            // 低19：PG 事务内一条语句报错会把整个事务打成
            // aborted，后续语句全报 "current transaction is
            // aborted"——容忍错误前先 SAVEPOINT，失败回滚到
            // savepoint 再继续（MySQL/SQLite 无此问题）。
            let use_savepoint = self.dialect == Dialect::Postgres;
            if use_savepoint {
                (&mut **conn).execute("SAVEPOINT mig_stmt").await?;
            }
            match sqlx::query(stmt).execute(&mut **conn).await {
                Ok(_) => {
                    if use_savepoint {
                        (&mut **conn).execute("RELEASE SAVEPOINT mig_stmt").await?;
                    }
                }
                Err(e) => {
                    let msg = e.to_string().to_ascii_lowercase();
                    if msg.contains("duplicate column")
                        || msg.contains("duplicate key")
                        || msg.contains("already exists")
                    {
                        if use_savepoint {
                            (&mut **conn)
                                .execute("ROLLBACK TO SAVEPOINT mig_stmt")
                                .await?;
                            (&mut **conn).execute("RELEASE SAVEPOINT mig_stmt").await?;
                        }
                        continue;
                    }
                    return Err(e.into());
                }
            }
        }
        Ok(())
    }

    pub fn dialect(&self) -> Dialect {
        self.dialect
    }

    pub fn pool(&self) -> &AnyPool {
        &self.pool
    }

    /// 非 PG 方言取 id：必须在**同一连接**上执行 INSERT 与取 id
    /// （`last_insert_rowid()` / `LAST_INSERT_ID()` 均为连接级函数，
    /// 换连接会取错 id）。`insert_id!` 宏内用 `pool.acquire()` 保证同连接。
    async fn last_insert_id_on(
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
        dialect: Dialect,
    ) -> anyhow::Result<i64> {
        match dialect {
            Dialect::Postgres => anyhow::bail!("Postgres 插入必须走 RETURNING id"),
            Dialect::MySql => Ok(sqlx::query_scalar("SELECT LAST_INSERT_ID()")
                .fetch_one(&mut **conn)
                .await?),
            Dialect::Sqlite => Ok(sqlx::query_scalar("SELECT last_insert_rowid()")
                .fetch_one(&mut **conn)
                .await?),
        }
    }
}

/// 连接守卫（H-A，v0.1.19）：持有池连接，Drop 时若未 `disarm`
/// 就 `close_on_drop()` 关闭连接而不是还回池。sqlx 池连接归还只做
/// ping、不回滚手工事务、不重置 session 状态——带未结束事务/FK OFF/
/// 未释放锁的连接回池会污染后续借用者（BEGIN 报 already-in-
/// transaction、普通写进旧事务迟迟不提交、行锁/SQLite 写锁被占）。
/// 迁移与手工事务共用本守卫：只有收尾全部成功才 disarm。
pub(crate) struct ConnGuard {
    conn: sqlx::pool::PoolConnection<sqlx::Any>,
    armed: bool,
    /// B45-L6：快照并发许可随 guard 持有、Drop 释放
    /// （非快照用途为 None）。
    _snapshot_permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl ConnGuard {
    pub(crate) fn new(conn: sqlx::pool::PoolConnection<sqlx::Any>) -> Self {
        Self {
            conn,
            armed: true,
            _snapshot_permit: None,
        }
    }

    pub(crate) fn with_snapshot_permit(
        conn: sqlx::pool::PoolConnection<sqlx::Any>,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> Self {
        Self {
            conn,
            armed: true,
            _snapshot_permit: Some(permit),
        }
    }

    /// 收尾成功、连接状态干净：允许正常回池。
    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl std::ops::Deref for ConnGuard {
    type Target = sqlx::pool::PoolConnection<sqlx::Any>;
    fn deref(&self) -> &Self::Target {
        &self.conn
    }
}

impl std::ops::DerefMut for ConnGuard {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.conn
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        if self.armed {
            self.conn.close_on_drop();
        }
    }
}

/// 手工事务 RAII guard（H-A，v0.1.19）：SQLite 用 `BEGIN IMMEDIATE`
/// 串行化写者，PG/MySQL 用普通 `BEGIN` 并在关键行上 `FOR UPDATE`
/// （绕过 sqlx `Transaction` 是为 SQLite 的 IMMEDIATE 语义）。
///
/// - `commit()` / `rollback()` 成功才 disarm 回池；失败时连接
///   close_on_drop 关闭（事务状态未知，绝不回池）。
/// - 未调用 commit/rollback 就 Drop（handler future 被取消、panic、
///   提前 `?` 返回）同样 close_on_drop——服务端随连接关闭回滚，
///   不留半开事务污染池。
///
/// 事务控制语句必须用 `Executor::execute(&str)` 走文本协议：
/// MySQL 预处理协议不支持 BEGIN/COMMIT/ROLLBACK（1295 HY000），
/// 而 sqlx::query(...) 即使无绑定参数也走预处理。不得改回
/// sqlx::query。
pub struct WriteTx {
    guard: ConnGuard,
}

impl WriteTx {
    pub async fn begin(pool: &AnyPool, dialect: Dialect) -> anyhow::Result<Self> {
        let sql = if dialect == Dialect::Sqlite {
            "BEGIN IMMEDIATE"
        } else {
            "BEGIN"
        };
        // 中24：BEGIN 阶段的 SQLite BUSY/死锁有界重试（大同步
        // 持写锁超 busy_timeout 时所有多步写都受益，不只扣费/
        // 租约两条已重试路径）。每次尝试换新连接，失败连接
        // guard armed 关掉不回池。
        // 中5（v0.1.27）：重试设总预算——旧版 4 次 × busy_timeout
        // 15 秒，单个写请求最长约 60 秒占池连接等锁，5 个并发
        // 写者占满全池、读请求 acquire 超时。SQLite 尝试前把
        // 本连接 busy_timeout 临时调到 2 秒、退避递增，总等待
        // ≤20 秒；BEGIN 成功后恢复 15 秒再回池语义不变
        // （事务内语句仍享 15 秒）。PG/MySQL BEGIN 不等锁，
        // 保持原 4 次口径。
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
        let mut last_err = None;
        let mut attempt: u32 = 0;
        // B-L9：SQLite BEGIN BUSY 时复用同一连接重试（事务
        // 未开启、连接状态干净），不再每轮关连接换新连接
        // churn 池；PG/MySQL BEGIN 失败仍关连接换新。
        let mut reuse_guard: Option<ConnGuard> = None;
        loop {
            let mut guard = if let Some(g) = reuse_guard.take() {
                g
            } else if dialect == Dialect::Sqlite {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }
                match tokio::time::timeout(remaining, pool.acquire()).await {
                    Ok(Ok(conn)) => ConnGuard::new(conn),
                    Ok(Err(e)) => return Err(anyhow::Error::from(e)),
                    Err(_) => break,
                }
            } else {
                ConnGuard::new(pool.acquire().await?)
            };
            if dialect == Dialect::Sqlite {
                // 临时调小 busy_timeout 且不超过剩余总预算
                // （B-L9：旧版固定 2 秒可超支总预算）；设置
                // 失败按 BEGIN 失败处理。
                let remaining_ms = deadline
                    .saturating_duration_since(tokio::time::Instant::now())
                    .as_millis()
                    .min(2000) as u64;
                if let Err(e) = sqlx::query(&format!("PRAGMA busy_timeout = {remaining_ms}"))
                    .execute(&mut **guard)
                    .await
                {
                    drop(guard);
                    return Err(anyhow::Error::from(e));
                }
            }
            match (&mut **guard).execute(sql).await {
                Ok(_) => {
                    if dialect == Dialect::Sqlite {
                        // 恢复连接级 busy_timeout（事务内可设）；
                        // 恢复失败连接状态不可信，关掉报错。
                        if let Err(e) = sqlx::query("PRAGMA busy_timeout = 15000")
                            .execute(&mut **guard)
                            .await
                        {
                            drop(guard);
                            return Err(anyhow::Error::from(e));
                        }
                    }
                    return Ok(Self { guard });
                }
                Err(e) => {
                    let e = anyhow::Error::from(e);
                    let budget_left = dialect != Dialect::Sqlite && attempt < 3
                        || dialect == Dialect::Sqlite && tokio::time::Instant::now() < deadline;
                    if is_deadlock_error(&e) && budget_left {
                        if dialect == Dialect::Sqlite {
                            reuse_guard = Some(guard);
                        } else {
                            drop(guard);
                        }
                        last_err = Some(e);
                        attempt += 1;
                        let backoff =
                            std::time::Duration::from_millis((100u64 << attempt.min(4)).min(1000));
                        let backoff = if dialect == Dialect::Sqlite {
                            backoff.min(
                                deadline.saturating_duration_since(tokio::time::Instant::now()),
                            )
                        } else {
                            backoff
                        };
                        tokio::time::sleep(backoff).await;
                        continue;
                    }
                    drop(guard);
                    return Err(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("BEGIN retry exhausted")))
    }

    pub async fn commit(mut self) -> anyhow::Result<()> {
        (&mut **self.guard).execute("COMMIT").await?;
        self.guard.disarm();
        Ok(())
    }

    pub async fn rollback(mut self) -> anyhow::Result<()> {
        (&mut **self.guard).execute("ROLLBACK").await?;
        self.guard.disarm();
        Ok(())
    }
}

/// sqlx 0.8 不公开 `AnyConnection` 名字，用关联类型别名（与
/// channels.rs 的同名别名是同一类型）。
pub(crate) type AnyConn = <sqlx::Any as sqlx::Database>::Connection;

impl WriteTx {
    /// 需要 `&mut PoolConnection` 的场合（如 `column_exists`）用。
    pub(crate) fn conn_mut(&mut self) -> &mut sqlx::pool::PoolConnection<sqlx::Any> {
        &mut self.guard
    }
}

// Deref 到底层 AnyConnection：调用点 `&mut *tx` 与原池连接写法
// 一致（Executor），`&mut tx` 可 coercion 到 `&mut AnyConn`。
impl std::ops::Deref for WriteTx {
    type Target = AnyConn;
    fn deref(&self) -> &Self::Target {
        &self.guard.conn
    }
}

impl std::ops::DerefMut for WriteTx {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard.conn
    }
}

/// 解析 `ALTER TABLE <t> MODIFY <c> TEXT ...`（中13 跳过已是
/// TEXT 列的 MODIFY 用）；非此形态返回 None。标识符只认
/// `[A-Za-z0-9_]`（内部迁移脚本常量形态）。
fn parse_mysql_modify_text(stmt: &str) -> Option<(String, String)> {
    let upper = stmt.to_ascii_uppercase();
    let rest = upper.strip_prefix("ALTER TABLE ")?.trim_start();
    let (table, rest) = rest.split_once(char::is_whitespace)?;
    let rest = rest.trim_start().strip_prefix("MODIFY ")?.trim_start();
    let (column, rest) = rest.split_once(char::is_whitespace)?;
    if !rest.trim_start().starts_with("TEXT") {
        return None;
    }
    let ident =
        |v: &str| !v.is_empty() && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if ident(table) && ident(column) {
        Some((table.to_ascii_lowercase(), column.to_ascii_lowercase()))
    } else {
        None
    }
}

pub(crate) fn for_update(dialect: Dialect) -> &'static str {
    if dialect == Dialect::Sqlite {
        ""
    } else {
        " FOR UPDATE"
    }
}

/// 把 SQL 文本里的 `?` 占位符按方言改写：PostgreSQL 要 `$1..$n`，
/// MySQL/SQLite 保持 `?`。
///
/// sqlx 0.8 的 `Any` 驱动不改写占位符（源码核实：`AnyConnection` 把 SQL
/// 原样交给后端驱动，`AnyArguments` 也没有改写 `format_placeholder` 的
/// 实现），所以带 `?` 的 SQL 发到 PG 会报 `syntax error at or near ","`。
/// 改写时跳过单引号字符串字面量里的 `?`（如 `'[]'`、`'active'`）；
/// SQL 文本里不得在字符串字面量外写裸 `?`（JSON `?` 运算符等三方言
/// 也不通用，应用层不要用）。
pub(crate) fn ph(sql: &str, dialect: Dialect) -> std::borrow::Cow<'_, str> {
    use std::borrow::Cow;
    if dialect != Dialect::Postgres || !sql.contains('?') {
        return Cow::Borrowed(sql);
    }
    let mut out = String::with_capacity(sql.len() + 8);
    let mut n = 0usize;
    let mut chars = sql.chars();
    while let Some(c) = chars.next() {
        if c == '\'' {
            // 单引号字符串：原样抄到闭合引号，'' 是转义的单引号。
            out.push(c);
            while let Some(c2) = chars.next() {
                out.push(c2);
                if c2 == '\'' {
                    if chars.clone().next() == Some('\'') {
                        out.push(chars.next().unwrap());
                    } else {
                        break;
                    }
                }
            }
        } else if c == '?' {
            n += 1;
            out.push('$');
            out.push_str(&n.to_string());
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

/// 往动态 SQL 里追加 `... IN (?, ?, ...)` 片段（n 个占位符）。
pub(crate) fn push_in_list(sql: &mut String, prefix: &str, n: usize) {
    sql.push_str(prefix);
    for i in 0..n {
        if i > 0 {
            sql.push_str(", ");
        }
        sql.push('?');
    }
    sql.push(')');
}

/// 新增行取 id（§10.2 坑 #5）。
/// PG 用 `INSERT ... RETURNING id`；MySQL/SQLite 在同一连接上执行
/// INSERT 后取 `LAST_INSERT_ID()` / `last_insert_rowid()`（连接级函数，
/// 换连接会取错 id，因此这里用 `pool.acquire()` 显式拿同一连接）。
macro_rules! insert_id {
    ($store:expr, $sql:literal, $($arg:expr),* $(,)?) => {{
        match $store.dialect {
            Dialect::Postgres => {
                sqlx::query_scalar::<_, i64>(&ph(
                    concat!($sql, " RETURNING id"),
                    $store.dialect,
                ))
                    $(.bind($arg))*
                    .fetch_one(&$store.pool)
                    .await
                    .map_err(anyhow::Error::from)
            }
            _ => {
                let mut conn = $store.pool.acquire().await?;
                sqlx::query($sql)
                    $(.bind($arg))*
                    .execute(&mut *conn)
                    .await?;
                Self::last_insert_id_on(&mut conn, $store.dialect).await
            }
        }
    }};
}
pub(crate) use insert_id;

/// M10：识别唯一约束冲突（建管理员/频道/套餐/分组重名时 DB 报错）。
/// 三方言同义：PG `23505`、MySQL `1062`、SQLite 文案
/// `UNIQUE constraint failed`。sqlx 错误经 `?` /
/// `map_err(anyhow::Error::from)` 进 anyhow 时原错误仍留在链里，
/// 这里沿链找 `sqlx::Error::Database` 再判；API 层据此把 500 映射为
/// `ErrorCode::Conflict`（40900）。PG/MySQL 未在沙箱实测，靠 code
/// 匹配（与驱动文档一致）；SQLite 已由回归测试覆盖。
pub fn is_unique_violation_error(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        let Some(db_err) = cause.downcast_ref::<sqlx::Error>() else {
            return false;
        };
        match db_err {
            sqlx::Error::Database(db) => {
                let code = db.code().map(|c| c.into_owned()).unwrap_or_default();
                code == "23505"
                    || code == "1062"
                    || db.message().contains("UNIQUE constraint failed")
                    || db.message().contains("Duplicate entry")
            }
            _ => false,
        }
    })
}

/// H-5（v0.1.20）+ 中24（v0.1.26）：识别死锁/锁等待超时/
/// SQLite BUSY——PG `40P01`（deadlock_detected）、MySQL `1213`
/// （ER_LOCK_DEADLOCK）与 `1205`（ER_LOCK_WAIT_TIMEOUT）、
/// SQLite `5`（SQLITE_BUSY）/`6`（SQLITE_LOCKED）/`517`
/// （SQLITE_BUSY_SNAPSHOT）。锁序已统一为「用户行 → 租约行」，
/// 死锁只剩极端交错；SQLite 大同步/清理持写锁超 busy_timeout
/// 15 秒时 BEGIN/写语句直接 BUSY（默认部署形态），此前不在
/// 重试集、扣费/租约直接 500。调用方有界重试即可，不向用户
/// 报 500。
pub fn is_deadlock_error(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        let Some(db_err) = cause.downcast_ref::<sqlx::Error>() else {
            return false;
        };
        match db_err {
            sqlx::Error::Database(db) => {
                let code = db.code().map(|c| c.into_owned()).unwrap_or_default();
                let msg = db.message();
                code == "40P01"
                    || code == "1213"
                    || code == "1205"
                    || code == "5"
                    || code == "6"
                    || code == "517"
                    || msg.contains("Deadlock found")
                    || msg.contains("deadlock detected")
                    || msg.contains("database is locked")
                    || msg.contains("database table is locked")
                    || msg.contains("database is busy")
            }
            _ => false,
        }
    })
}

/// 中24：SQLite BUSY/LOCKED 的别名（语义同 `is_deadlock_error`
/// 的可重试集，供新调用点表意）。
pub fn is_busy_error(e: &anyhow::Error) -> bool {
    is_deadlock_error(e)
}

/// B45-L2：死锁重试退避加抖动——互降/双删两边同拍
/// 50/100ms 可连撞耗尽重试；抖动源用系统时间纳秒
/// 低位（不引 rand 依赖进 store），50~150ms 量级。
pub(crate) fn deadlock_backoff(attempt: u64) -> std::time::Duration {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    // 乘大奇数打散同毫秒启动的两路抖动相位。
    let jitter = nanos.wrapping_mul(2_654_435_761) % 100;
    std::time::Duration::from_millis(50 * (attempt + 1) + jitter)
}

/// B45-L3：commit 阶段错误包装为不确定标记——语句
/// 阶段死锁事务确定回滚可重试，commit 阶段错误
/// 可能已落库，整事务重跑会重复建台/误报未删。
/// 重试判据须排除本标记（同 upsert/distribute 口径）。
pub(crate) const COMMIT_UNCERTAIN_MARKER: &str = "commit uncertain: ";

pub(crate) fn commit_uncertain(what: &str, e: impl std::fmt::Display) -> anyhow::Error {
    anyhow::anyhow!(
        "{COMMIT_UNCERTAIN_MARKER}{what} may have been applied, verify before retrying: {e}"
    )
}

pub(crate) fn is_commit_uncertain(e: &anyhow::Error) -> bool {
    e.chain()
        .any(|c| c.to_string().starts_with(COMMIT_UNCERTAIN_MARKER))
}

/// B45-L4：batch 过滤器排队超时 marker，API 层映射
/// 429（旧版落 500，客户端分不清可重试忙碌与真故障）。
pub const BATCH_BUSY_MARKER: &str = "batch busy: ";

/// B45-L6：只读快照排队超时 marker，API 层映射 429。
pub const SNAPSHOT_BUSY_MARKER: &str = "snapshot busy: ";

/// 低25：i64 → i32 钳制（DB 里脏的超范围值不再 `as i32`
/// 静默截断成负数/小值）。
pub(crate) fn clamp_i32(v: i64) -> i32 {
    i32::try_from(v).unwrap_or(if v < 0 { i32::MIN } else { i32::MAX })
}

/// 低25：i64 计数 → u64 钳制（负数脏值按 0）。
pub(crate) fn clamp_u64(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

/// 中26：`SyncOutcome` 样本列表上限——计数（added/updated/
/// removed）保持全量，列表只留前 1000 条样本（与 sync_diff
/// 落库截断同值；worker 台标转存单轮上限 200、探测取前 5，
/// 样本足够）。495k 台同步不再把全量 Channel clone 进 outcome。
pub(crate) const OUTCOME_SAMPLE_CAP: usize = 1000;

pub(crate) fn push_outcome_sample(list: &mut Vec<Channel>, ch: Channel) {
    if list.len() < OUTCOME_SAMPLE_CAP {
        list.push(ch);
    }
}

// ---------------------------------------------------------------------------
// 行读取 / 时间 / JSON 辅助
// ---------------------------------------------------------------------------

pub(crate) fn epoch(dt: DateTime<Utc>) -> i64 {
    dt.timestamp()
}

pub(crate) fn from_epoch(secs: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(secs, 0).unwrap_or(DateTime::UNIX_EPOCH)
}

pub(crate) fn opt_epoch(v: Option<i64>) -> Option<DateTime<Utc>> {
    v.map(from_epoch)
}

pub(crate) fn r_i64(row: &AnyRow, col: &str) -> anyhow::Result<i64> {
    Ok(row.try_get(col)?)
}

pub(crate) fn r_opt_i64(row: &AnyRow, col: &str) -> anyhow::Result<Option<i64>> {
    Ok(row.try_get(col)?)
}

pub(crate) fn r_string(row: &AnyRow, col: &str) -> anyhow::Result<String> {
    if let Ok(v) = row.try_get::<String, _>(col) {
        return Ok(v);
    }
    // MySQL 的 TEXT 列在 sqlx 下按 BLOB 上报，String 解码报
    // "Rust type String is not compatible with SQL type BLOB"；
    // 兜底按字节读再转 UTF-8（非法字节有损替换）。
    let bytes = row.try_get::<Vec<u8>, _>(col)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

pub(crate) fn r_opt_string(row: &AnyRow, col: &str) -> anyhow::Result<Option<String>> {
    if let Ok(v) = row.try_get::<Option<String>, _>(col) {
        return Ok(v);
    }
    let bytes = row.try_get::<Option<Vec<u8>>, _>(col)?;
    Ok(bytes.map(|b| String::from_utf8_lossy(&b).into_owned()))
}

pub(crate) fn r_bool(row: &AnyRow, col: &str) -> anyhow::Result<bool> {
    Ok(row.try_get::<i64, _>(col)? != 0)
}

pub(crate) fn r_opt_bool(row: &AnyRow, col: &str) -> anyhow::Result<Option<bool>> {
    Ok(row.try_get::<Option<i64>, _>(col)?.map(|v| v != 0))
}

pub(crate) fn r_ts(row: &AnyRow, col: &str) -> anyhow::Result<DateTime<Utc>> {
    Ok(from_epoch(row.try_get::<i64, _>(col)?))
}

pub(crate) fn r_opt_ts(row: &AnyRow, col: &str) -> anyhow::Result<Option<DateTime<Utc>>> {
    Ok(opt_epoch(row.try_get::<Option<i64>, _>(col)?))
}

pub(crate) fn r_json(row: &AnyRow, col: &str) -> serde_json::Value {
    // 与 r_string 同理：MySQL TEXT 列按 BLOB 上报，String 解码失败时
    // 兜底按字节读（否则这里会静默返回 Null，把设置/审计 JSON 读丢）。
    let text: Option<String> = match row.try_get::<String, _>(col) {
        Ok(s) => Some(s),
        Err(_) => row
            .try_get::<Vec<u8>, _>(col)
            .ok()
            .and_then(|b| String::from_utf8(b).ok()),
    };
    text.and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or(serde_json::Value::Null)
}

pub(crate) fn r_opt_json(row: &AnyRow, col: &str) -> Option<serde_json::Value> {
    let text: Option<String> = match row.try_get::<Option<String>, _>(col) {
        Ok(v) => v,
        Err(_) => row
            .try_get::<Option<Vec<u8>>, _>(col)
            .ok()
            .flatten()
            .and_then(|b| String::from_utf8(b).ok()),
    };
    text.and_then(|s| serde_json::from_str(&s).ok())
}

pub(crate) fn json_text(v: &serde_json::Value) -> String {
    serde_json::to_string(v).unwrap_or_else(|_| "null".to_string())
}

pub(crate) fn page_bounds(q: &PageQuery) -> (i64, i64) {
    let size = i64::from(q.page_size.clamp(1, 100));
    let page = i64::from(q.page.max(1));
    (size, (page - 1) * size)
}

pub(crate) fn like_pattern(q: &Option<String>) -> Option<String> {
    // B32-L5：转义符改 `!`——旧版 `\` 在 MySQL
    // NO_BACKSLASH_ESCAPES sql_mode 下 ESCAPE 字面量
    // 语义变化/报错；`!` 三方言一致、无 sql_mode 依赖。
    q.as_ref().map(|s| {
        format!(
            "%{}%",
            s.replace('!', "!!").replace('%', "!%").replace('_', "!_")
        )
    })
}

/// B37-L18：单列 LIKE 条件（占位符 `?` 由调用方绑定模式）。
/// SQLite 的 LIKE 只对 ASCII 不敏感、且受
/// `case_sensitive_like` PRAGMA 影响，显式 `LOWER()` 两侧
/// 至少把 ASCII 口径钉死（SQLite `lower()` 同样只折 ASCII，
/// 非 ASCII 大小写对在 SQLite 仍不匹配——无 ICU 时的已知
/// 残余；PG ILIKE/MySQL ci 折 Unicode）。MySQL 依赖列的
/// ci 排序规则（建表即 utf8mb4_unicode_ci）。
pub(crate) fn like_condition(dialect: Dialect, column: &str) -> String {
    match dialect {
        Dialect::Postgres => format!("{column} ILIKE ? ESCAPE '!'"),
        Dialect::MySql => format!("{column} LIKE ? ESCAPE '!'"),
        Dialect::Sqlite => format!("LOWER({column}) LIKE LOWER(?) ESCAPE '!'"),
    }
}

impl Store {
    /// B37-L14：DB 服务器时钟 epoch——认领/租约等跨进程
    /// 时刻判定统一时基，不再各进程本地时钟（偏差可让鲜活
    /// 认领被提前接管或长期跳过）。显式注入 `now` 的 API
    /// （acquire/charge/heartbeat）保持注入语义供测试与
    /// 请求时刻判定，只在 store 自取「现在」处用本函数。
    pub(crate) async fn db_now_epoch(&self) -> anyhow::Result<i64> {
        let sql = match self.dialect {
            Dialect::Postgres => "SELECT CAST(extract(epoch from now()) AS BIGINT)",
            Dialect::MySql => "SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)",
            Dialect::Sqlite => "SELECT CAST(strftime('%s', 'now') AS INTEGER)",
        };
        let now: i64 = sqlx::query_scalar(sql).fetch_one(&self.pool).await?;
        Ok(now)
    }

    /// B37-L9/L12：只读快照事务——游标分页/选择器扫描在
    /// 同一快照内读，扫描期间并发改 sort_weight/组名不再
    /// 漏行/重复/卷入新匹配行。PG 显式 REPEATABLE READ
    /// READ ONLY；MySQL 默认 REPEATABLE READ 一致性快照；
    /// SQLite deferred BEGIN 在 WAL 下取读快照、不挡写者。
    /// 调用方须在快照连接上完成全部读后调
    /// `end_read_snapshot`；中途 `?` 返回时 guard Drop 关
    /// 连接回滚，不回池污染。
    pub(crate) async fn begin_read_snapshot(&self) -> anyhow::Result<ConnGuard> {
        // B45-L6：先取快照许可再取池连接（顺序反了
        // 排队者也占连接）；60 秒拿不到明确报错重试。
        let permit = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            self.snapshot_semaphore.clone().acquire_owned(),
        )
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "{SNAPSHOT_BUSY_MARKER}too many concurrent snapshot listings, retry later"
            )
        })?
        .map_err(|_| anyhow::anyhow!("snapshot semaphore closed"))?;
        let mut guard = ConnGuard::with_snapshot_permit(self.pool.acquire().await?, permit);
        (&mut **guard).execute("BEGIN").await?;
        if self.dialect == Dialect::Postgres {
            (&mut **guard)
                .execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                .await?;
        }
        Ok(guard)
    }

    pub(crate) async fn end_read_snapshot(&self, mut guard: ConnGuard) {
        match (&mut **guard).execute("COMMIT").await {
            Ok(_) => guard.disarm(),
            Err(e) => {
                // 只读快照提交失败不影响已读结果；guard 保持
                // armed，Drop 关连接不回池。
                tracing::warn!("read snapshot commit failed, closing connection: {e}");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// CONTRACTS.md 定义的跨方法结构
// ---------------------------------------------------------------------------

/// `upsert_channels` 的同步结果（§7.3 四态）。
#[derive(Debug, Clone, Default)]
pub struct SyncOutcome {
    pub added: i64,
    pub updated: i64,
    pub removed: i64,
    /// 中26：三类变更的全量计数（列表只留前 1000 条样本，
    /// 见 `push_outcome_sample`；sync_diff 的 *_total 以此为准）。
    pub metadata_changed_count: i64,
    pub url_changed_count: i64,
    pub added_channels: Vec<Channel>,
    pub metadata_changed: Vec<Channel>,
    pub url_changed: Vec<Channel>,
    pub missing: Vec<Channel>,
}

#[derive(Debug, Clone)]
pub struct NewAuditLog {
    pub actor: String,
    pub actor_role: Option<String>,
    pub action: String,
    pub object_type: String,
    pub object_id: String,
    pub before_json: Option<serde_json::Value>,
    pub after_json: Option<serde_json::Value>,
    pub ip_address: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NewPlaybackEvent {
    pub session_uid: String,
    pub user_id: i64,
    pub channel_id: i64,
    pub event_type: String,
    pub detail: serde_json::Value,
}

/// 内部账号视图：含密码哈希与订阅 Token 明文，只供 API 鉴权与本人/
/// 有权限管理员的专用响应使用，绝不序列化进列表或审计。
#[derive(Debug, Clone)]
pub struct UserAccount {
    pub user: AppUser,
    pub password_hash: Option<String>,
    pub subscription_token: String,
}

/// v0.1.14 播放实例租约：同 user + channel + 客户端指纹在 120 秒
/// 活动窗口内续接同一实例；首个成功分片按实例只扣一次积分。
#[derive(Debug, Clone)]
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

/// 中15：`update_user_with_points` 的结果——字段更新与积分
/// 增量同事务，余额不足整批回滚（字段也不生效），与用户不
/// 存在明确区分（旧 handler 两步走时三者混在 None 里）。
#[derive(Debug, Clone)]
pub enum UpdateUserOutcome {
    Updated(Box<AppUser>),
    NotFound,
    InsufficientPoints,
}

/// 首个分片扣费结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChargeOutcome {
    /// 本次完成扣费。
    Charged,
    /// 同一实例此前已扣费，本次不重复扣。
    AlreadyCharged,
    /// 余额不足，未扣费，调用方不得送分片。
    InsufficientPoints,
    /// 实例已结束或超过 120 秒无活动，须重新请求清单建立新实例。
    StaleInstance,
    /// 实例不存在或与 user/channel/version 不匹配。
    NotFound,
}

/// worker 过期清理结果。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CleanupOutcome {
    pub point_charges: u64,
    pub playback_leases: u64,
    pub playback_sessions: u64,
    pub portal_sessions: u64,
    /// M1（v0.1.18）：保留期外的播放事件行数。
    pub playback_events: u64,
    /// M1（v0.1.18）：保留期外且不在每源最近 5 行保留集里的同步日志行数。
    pub sync_logs: u64,
    /// v0.1.26（低21）：已结束（stop_at 过保留期）的 EPG 节目行数。
    pub epg_programs: u64,
}

#[derive(Debug, Clone)]
pub struct EpgProgramInput {
    pub channel_id: i64,
    pub tvg_id: Option<String>,
    pub title: String,
    pub description: Option<String>,
    pub category: Option<String>,
    pub start_at: DateTime<Utc>,
    pub stop_at: DateTime<Utc>,
}

#[cfg(test)]
mod ph_tests {
    use super::*;

    #[test]
    fn ph_rewrites_postgres_placeholders() {
        assert_eq!(
            ph("SELECT * FROM t WHERE a = ? AND b = ?", Dialect::Postgres).as_ref(),
            "SELECT * FROM t WHERE a = $1 AND b = $2"
        );
        // 字符串字面量里的 ? 不动。
        assert_eq!(
            ph("SELECT * FROM t WHERE a = '?' AND b = ?", Dialect::Postgres).as_ref(),
            "SELECT * FROM t WHERE a = '?' AND b = $1"
        );
        // '' 转义的单引号不提前闭合字符串。
        assert_eq!(
            ph(
                "SELECT * FROM t WHERE a = 'it''s ?' AND b = ?",
                Dialect::Postgres
            )
            .as_ref(),
            "SELECT * FROM t WHERE a = 'it''s ?' AND b = $1"
        );
        // MySQL / SQLite 保持原样。
        assert_eq!(
            ph("SELECT * FROM t WHERE a = ?", Dialect::MySql).as_ref(),
            "SELECT * FROM t WHERE a = ?"
        );
        assert_eq!(
            ph("SELECT * FROM t WHERE a = ?", Dialect::Sqlite).as_ref(),
            "SELECT * FROM t WHERE a = ?"
        );
        // 无占位符时原样返回。
        assert_eq!(ph("SELECT 1", Dialect::Postgres).as_ref(), "SELECT 1");
    }
}

#[cfg(test)]
mod tx_guard_tests {
    use super::*;

    async fn temp_store(tag: &str) -> (Store, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!(
            "iptv-store-txguard-{tag}-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let url = format!("sqlite://{}?mode=rwc", path.display());
        let store = Store::connect(&url).await.expect("connect");
        store.migrate().await.expect("migrate");
        (store, path)
    }

    /// H-A：未 commit 就 Drop（取消/panic 等价）时连接被关闭而非
    /// 带事务回池——未提交行不可见，且池后续可正常 BEGIN 写。
    #[tokio::test]
    async fn write_tx_drop_without_commit_closes_connection() {
        let (store, path) = temp_store("drop").await;
        {
            let mut tx = WriteTx::begin(&store.pool, store.dialect).await.unwrap();
            sqlx::query(
                "INSERT INTO system_setting (setting_key, setting_value, updated_at) VALUES ('tx_guard_probe', '1', 0)",
            )
            .execute(&mut *tx)
            .await
            .unwrap();
            // 不 commit 直接 drop（模拟 future 取消）。
        }
        // 给 close_on_drop 的后台关闭一点时间，再验证池可用且行未提交。
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM system_setting WHERE setting_key = 'tx_guard_probe'",
        )
        .fetch_one(&store.pool)
        .await
        .unwrap();
        assert_eq!(n, 0, "uncommitted row must not survive guard drop");
        let mut tx = WriteTx::begin(&store.pool, store.dialect).await.unwrap();
        sqlx::query(
            "INSERT INTO system_setting (setting_key, setting_value, updated_at) VALUES ('tx_guard_probe', '1', 0)",
        )
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM system_setting WHERE setting_key = 'tx_guard_probe'",
        )
        .fetch_one(&store.pool)
        .await
        .unwrap();
        assert_eq!(n, 1);
        let _ = std::fs::remove_file(&path);
    }

    /// H-A：COMMIT 失败（事务已被手工结束）时 guard 关连接、
    /// 错误上报，池后续仍可用。
    #[tokio::test]
    async fn write_tx_commit_failure_closes_connection() {
        let (store, path) = temp_store("commitfail").await;
        let mut tx = WriteTx::begin(&store.pool, store.dialect).await.unwrap();
        // 手工先 COMMIT，guard 再 commit 必失败（无活动事务）。
        (&mut *tx).execute("COMMIT").await.unwrap();
        assert!(tx.commit().await.is_err());
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let mut tx = WriteTx::begin(&store.pool, store.dialect).await.unwrap();
        sqlx::query("SELECT 1").execute(&mut *tx).await.unwrap();
        tx.rollback().await.unwrap();
        let _ = std::fs::remove_file(&path);
    }
}
