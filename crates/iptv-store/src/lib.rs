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

pub use repositories::{
    ChannelRepository, EpgRepository, GroupRepository, PlanRepository, SourceRepository,
    UserRepository,
};
pub use upload_tasks::{UPLOAD_TASK_MAX_ROWS, UPLOAD_TASK_RETENTION_SECS};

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

/// 存储入口。`Arc<Store>` 由 `iptv-api::AppState` 持有。
pub struct Store {
    pool: AnyPool,
    dialect: Dialect,
    // M-D（v0.1.6）：`last_diffs` 进程内缓存已删——`upsert_channels` 的差异
    // 现随事务一起写 V9 `sync_diff` 表（见 channels.rs `save_sync_diff_tx`），
    // `get_sync_diff` 直接读库；重启/多实例下仍可查，失败的导入不留差异。
    /// 系统设置缓存（M1）：整表一次读出，60 秒 TTL；`set_setting` 清空。
    /// 跨进程（API 与 Worker 各自）最多 stale 60 秒，设置类读操作可接受。
    settings_cache:
        std::sync::RwLock<Option<(std::time::Instant, HashMap<String, serde_json::Value>)>>,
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
            anyhow::bail!(
                "不支持的 DATABASE_URL（仅支持 postgres://、mysql://、sqlite://）：{database_url}"
            );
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
        let mut options = sqlx::any::AnyPoolOptions::new().max_connections(5);
        if dialect == Dialect::Sqlite {
            options = options.after_connect(|conn, _meta| {
                Box::pin(async move {
                    sqlx::query("PRAGMA journal_mode=WAL")
                        .execute(&mut *conn)
                        .await?;
                    sqlx::query("PRAGMA synchronous=NORMAL")
                        .execute(&mut *conn)
                        .await?;
                    sqlx::query("PRAGMA busy_timeout = 15000")
                        .execute(&mut *conn)
                        .await?;
                    Ok(())
                })
            });
        }
        let pool = options.connect(url).await?;
        Ok(Self {
            pool,
            dialect,
            settings_cache: std::sync::RwLock::new(None),
        })
    }

    /// 版本化迁移（v0.1.17）：按 `schema_migrations` 记录逐版执行
    /// V1–V14（`migrations/{dialect}/`），每版成功后记一行；已记录的
    /// 版本跳过，不再全量重跑。
    ///
    /// - 老库引导：`schema_migrations` 不存在且 `app_user` 已存在时，
    ///   只写入 1–12，不重跑脚本、不跑 `finish_v12_migration`，随后
    ///   只执行 V13 与 V14 并记 13、14。例外：`app_user.subscription_token` 列
    ///   缺失说明是 V11 半迁移库，此时补跑 V12 脚本 + 收尾再记版本
    ///   （见 `migrate_locked`），否则列与数据会对不上。
    /// - 全新库：顺序执行 V1–V14，V12 后跑 `finish_v12_migration()`。
    /// - H2（v0.1.18）：MySQL 的 DDL 隐式提交，V13 中途被杀会留半迁移
    ///   库；V13 本身用 `apply_v13` 重跑（先幂等补齐 4 列 + 3 索引，
    ///   再容忍重复列/重复键错误重跑脚本），V14 用 `repair_v14`
    ///   补齐 H1 列与 V1 的 MySQL 索引；两者都可重跑，第二遍是空操作。
    /// - 跨进程锁：同一连接上 PG 用 `pg_advisory_xact_lock(20261210)`
    ///   （事务内，COMMIT/ROLLBACK 后释放）、MySQL 用
    ///   `GET_LOCK('muse_iptv_migrate', 10)`、SQLite 用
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
        match self.dialect {
            Dialect::Postgres => {
                (&mut **conn).execute("BEGIN").await?;
                (&mut **conn)
                    .execute("SELECT pg_advisory_xact_lock(20261210)")
                    .await?;
            }
            Dialect::MySql => {
                let locked: Option<i64> =
                    sqlx::query_scalar("SELECT GET_LOCK('muse_iptv_migrate', 10)")
                        .fetch_one(&mut **conn)
                        .await?;
                if locked != Some(1) {
                    anyhow::bail!("迁移锁获取失败（GET_LOCK 10 秒超时或被占用）");
                }
            }
            Dialect::Sqlite => {
                // PRAGMA foreign_keys 在事务内是 no-op，故先关再 BEGIN；
                // finish_v12 的 SQLite 表重建需 FK 关闭，结束后恢复 ON。
                sqlx::query("PRAGMA foreign_keys = OFF")
                    .execute(&mut **conn)
                    .await?;
                (&mut **conn).execute("BEGIN IMMEDIATE").await?;
            }
        }
        let result = self.migrate_locked(conn, files).await;
        // finally 等价：无论迁移成败都先收尾事务/锁、再恢复 FK；
        // 收尾任一步失败都保持 guard armed（Drop 时关连接），错误
        // 优先报迁移本身的错误，其次报收尾错误。
        let mut finish_err: Option<anyhow::Error> = None;
        match self.dialect {
            Dialect::Postgres | Dialect::Sqlite => {
                let stmt = if result.is_ok() { "COMMIT" } else { "ROLLBACK" };
                if let Err(e) = (&mut **conn).execute(stmt).await {
                    finish_err = Some(e.into());
                }
            }
            Dialect::MySql => {
                if let Err(e) = sqlx::query("SELECT RELEASE_LOCK('muse_iptv_migrate')")
                    .execute(&mut **conn)
                    .await
                {
                    finish_err = Some(e.into());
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
        }
        if finish_err.is_none() {
            guard.disarm();
        }
        match (result, finish_err) {
            (Err(e), _) => Err(e),
            (Ok(()), Some(e)) => Err(e),
            (Ok(()), None) => Ok(()),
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
        if !self.table_exists(conn, "app_user").await? {
            // 全新库：顺序执行未记录版本（正常即 V1–V14），V12 后跑收尾。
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
        // 记录 1–12 齐全时信任记录走正常升级（只跑 13/14），
        // 不因标记缺失重跑全部版本；标记判别只用于记录残缺时
        // 区分老库引导与半装补跑。
        if (1..=12).all(|v| recorded.contains(&v)) || self.legacy_schema_complete(conn).await? {
            // H-B（v0.1.19）：老库引导——记录残缺时补记缺失 ≤12
            // 版本不重跑脚本；记录齐全时只跑未记录的 13/14。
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
    /// 13/14 未记录时幂等应用并记版本。`recorded` 为空即首次引导。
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
        for version in [13, 14] {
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
        if !self.index_exists(conn, name).await? {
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
    ) -> anyhow::Result<bool> {
        let n: i64 = match self.dialect {
            Dialect::Sqlite => {
                sqlx::query_scalar(&ph(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?",
                    self.dialect,
                ))
                .bind(name)
                .fetch_one(&mut **conn)
                .await?
            }
            Dialect::Postgres => {
                sqlx::query_scalar(&ph(
                    "SELECT COUNT(*) FROM pg_catalog.pg_class WHERE relkind = 'i' AND relname = ?",
                    self.dialect,
                ))
                .bind(name)
                .fetch_one(&mut **conn)
                .await?
            }
            Dialect::MySql => {
                // `statistics` 按（表，索引）各列一行；只判索引名需
                // 要表名——此处只传了索引名，故按索引名全局判重
                // （本项目索引名全局唯一，见 V1/V13 脚本）。
                sqlx::query_scalar(&ph(
                    "SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND index_name = ?",
                    self.dialect,
                ))
                .bind(name)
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
                    "SELECT COUNT(*) FROM information_schema.columns WHERE table_name = ? AND column_name = ?",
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
                    "SELECT COUNT(*) FROM pg_catalog.pg_tables WHERE tablename = ?",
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
    async fn finish_v12_migration(
        &self,
        conn: &mut sqlx::pool::PoolConnection<sqlx::Any>,
    ) -> anyhow::Result<()> {
        let missing: Vec<i64> = sqlx::query_scalar(
            "SELECT id FROM app_user WHERE subscription_token IS NULL OR subscription_token = '' ORDER BY id",
        )
        .fetch_all(&mut **conn)
        .await?;
        for user_id in missing {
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
                    Ok(_) => break,
                    Err(e) => {
                        let err = anyhow::Error::from(e);
                        if is_unique_violation_error(&err) {
                            continue;
                        }
                        return Err(err);
                    }
                }
            }
        }

        let rows = sqlx::query("SELECT id, email, email_normalized FROM app_user ORDER BY id")
            .fetch_all(&mut **conn)
            .await?;
        let mut seen = std::collections::HashSet::new();
        for row in &rows {
            let id = r_i64(row, "id")?;
            let email = r_opt_string(row, "email")?;
            let normalized = email
                .as_deref()
                .map(|e| e.trim().to_ascii_lowercase())
                .filter(|e| !e.is_empty());
            let current = r_opt_string(row, "email_normalized")?;
            let desired = match normalized {
                Some(value) if seen.insert(value.clone()) => Some(value),
                _ => None,
            };
            if current != desired {
                sqlx::query(&ph(
                    "UPDATE app_user SET email_normalized = ? WHERE id = ?",
                    self.dialect,
                ))
                .bind(desired)
                .bind(id)
                .execute(&mut **conn)
                .await?;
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
            if let Err(e) = sqlx::query(stmt).execute(&mut **conn).await {
                let msg = e.to_string().to_ascii_lowercase();
                if msg.contains("duplicate column")
                    || msg.contains("duplicate key")
                    || msg.contains("already exists")
                {
                    continue;
                }
                return Err(e.into());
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
}

impl ConnGuard {
    pub(crate) fn new(conn: sqlx::pool::PoolConnection<sqlx::Any>) -> Self {
        Self { conn, armed: true }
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
pub(crate) struct WriteTx {
    guard: ConnGuard,
}

impl WriteTx {
    pub(crate) async fn begin(pool: &AnyPool, dialect: Dialect) -> anyhow::Result<Self> {
        let mut guard = ConnGuard::new(pool.acquire().await?);
        let sql = if dialect == Dialect::Sqlite {
            "BEGIN IMMEDIATE"
        } else {
            "BEGIN"
        };
        // BEGIN 失败时 guard 仍 armed，Drop 关连接（状态未知不回池）。
        (&mut **guard).execute(sql).await?;
        Ok(Self { guard })
    }

    pub(crate) async fn commit(mut self) -> anyhow::Result<()> {
        (&mut **self.guard).execute("COMMIT").await?;
        self.guard.disarm();
        Ok(())
    }

    pub(crate) async fn rollback(mut self) -> anyhow::Result<()> {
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

/// H-5（v0.1.20）：识别死锁/锁等待超时——PG `40P01`
/// （deadlock_detected）、MySQL `1213`（ER_LOCK_DEADLOCK）与
/// `1205`（ER_LOCK_WAIT_TIMEOUT）。锁序已统一为「用户行 → 租约
/// 行」，死锁只剩极端交错（如多租约批量结束与单租约扣费），
/// 调用方有界重试即可，不向用户报 500。SQLite BEGIN IMMEDIATE
/// 串行化写者，无此错误。
pub fn is_deadlock_error(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        let Some(db_err) = cause.downcast_ref::<sqlx::Error>() else {
            return false;
        };
        match db_err {
            sqlx::Error::Database(db) => {
                let code = db.code().map(|c| c.into_owned()).unwrap_or_default();
                code == "40P01"
                    || code == "1213"
                    || code == "1205"
                    || db.message().contains("Deadlock found")
                    || db.message().contains("deadlock detected")
            }
            _ => false,
        }
    })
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
    q.as_ref().map(|s| {
        format!(
            "%{}%",
            s.replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_")
        )
    })
}

/// LIKE 的 ESCAPE 子句（`like_pattern` 用 `\` 转义，须配套声明）。
/// MySQL 字符串字面量里 `\` 本身是转义符，SQL 文本须写 `'\\'` 才表示
/// 一个反斜杠；PG/SQLite 的 `'\'` 已是一个反斜杠（PG 默认
/// `standard_conforming_strings=on`，`'\\'` 会是两个字符而报错）。
pub(crate) fn like_escape(dialect: Dialect) -> &'static str {
    if dialect == Dialect::MySql {
        " ESCAPE '\\\\'"
    } else {
        " ESCAPE '\\'"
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
