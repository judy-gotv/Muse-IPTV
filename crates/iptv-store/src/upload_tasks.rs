//! 异步上传任务落库（m-uptask + N5，v0.1.6；开发文档 §7.1 异步解析）。
//!
//! 取代 `iptv-api::upload_tasks` 旧的进程内 `HashMap` 注册表（M15 修前的
//! 票据内存实现同款取舍）：`upload_task` 表（V8 迁移，三方言）是事实来源。
//! - 进度更新走行级 UPDATE（解析回调只写三个计数，不读行）；状态流转
//!   queued → running → done/failed 与旧内存版一致。
//! - 重启后任务可恢复查询：`get_upload_task` 直接读库；多实例下网关无需
//!   粘性路由。
//! - N5 淘汰（二选一取“两者都要”，原因写在下面）：
//!   1. 完成（done/failed）24 小时后过期：`updated_at` 是最后一次进度
//!      时间，`get` 对已过期终态行直接返回 None（过期任务查 404，不必等
//!      后台清理跑完）；`purge_expired_upload_tasks` 物理删行。
//!   2. 1000 行封顶：只靠 24 小时 TTL 仍可能在一天内被大量上传撑爆表
//!      （一次大上传潮可建上万任务），故 purge 时总量超 1000 行先删最旧
//!      的已完成任务；若仍超（全是 queued/running），再删最旧的 queued
//!      任务——running 任务永不因封顶被删，正在跑的上传不受影响。
// 作者: Passwd Word

use super::*;

/// 任务完成后保留多久（秒）：24 小时。
pub const UPLOAD_TASK_RETENTION_SECS: i64 = 24 * 3600;

/// `upload_task` 表最多保留多少行（封顶 LRU，见模块头注释）。
pub const UPLOAD_TASK_MAX_ROWS: i64 = 1000;

/// 中20：非终态任务心跳过期阈值（秒）。queued/running 任务
/// 的 `updated_at` 由进度回调刷新；超过 2 小时无更新视为
/// 执行者已崩溃（僵尸任务），回收为 failed 并记原因——旧版
/// running 永不回收，重启后任务永久卡 running。2 小时远超
/// 大文件解析+入库的单步无进度窗口（进度每 2000 行刷新，
/// upsert 分批提交；极端大库单批也远在此内）。
pub const UPLOAD_TASK_STALE_SECS: i64 = 2 * 3600;

fn status_str(status: UploadTaskStatus) -> &'static str {
    match status {
        UploadTaskStatus::Queued => "queued",
        UploadTaskStatus::Running => "running",
        UploadTaskStatus::Done => "done",
        UploadTaskStatus::Failed => "failed",
    }
}

/// 中20：目标状态的合法前置状态集（含自身，幂等重写合法；
/// queued→done/failed 保留——小文件可跳过 running 直接终局，
/// 既有调用与测试依赖此流转）。
fn allowed_predecessors(status: UploadTaskStatus) -> &'static [&'static str] {
    match status {
        UploadTaskStatus::Queued => &["queued"],
        UploadTaskStatus::Running => &["queued", "running"],
        UploadTaskStatus::Done => &["queued", "running", "done"],
        UploadTaskStatus::Failed => &["queued", "running", "failed"],
    }
}

/// B37-L18：计数/心跳单调表达式——迟到回调的小计数
/// 不再把进度写回退（PG/MySQL GREATEST、SQLite 双参 MAX）。
fn monotonic_max(dialect: Dialect, column: &str) -> String {
    match dialect {
        Dialect::Sqlite => format!("{column} = MAX({column}, ?)"),
        _ => format!("{column} = GREATEST({column}, ?)"),
    }
}

fn parse_status(s: &str) -> anyhow::Result<UploadTaskStatus> {
    match s {
        "queued" => Ok(UploadTaskStatus::Queued),
        "running" => Ok(UploadTaskStatus::Running),
        "done" => Ok(UploadTaskStatus::Done),
        "failed" => Ok(UploadTaskStatus::Failed),
        other => anyhow::bail!("未知的 upload_task 状态：{other}"),
    }
}

fn row_to_progress(row: &AnyRow) -> anyhow::Result<(UploadTaskProgress, i64)> {
    let progress = UploadTaskProgress {
        task_id: r_string(row, "task_id")?,
        status: parse_status(&r_string(row, "status")?)?,
        filename: r_string(row, "filename")?,
        source_id: r_opt_i64(row, "source_id")?,
        total_lines: usize::try_from(r_i64(row, "total_lines")?).unwrap_or(0),
        channels_parsed: usize::try_from(r_i64(row, "channels_parsed")?).unwrap_or(0),
        channels_imported: usize::try_from(r_i64(row, "channels_imported")?).unwrap_or(0),
        error_count: usize::try_from(r_i64(row, "error_count")?).unwrap_or(0),
        error: r_opt_string(row, "error")?,
    };
    let updated_at = r_i64(row, "updated_at")?;
    Ok((progress, updated_at))
}

const TASK_COLUMNS: &str = "task_id, status, filename, source_id, total_lines, \
    channels_parsed, channels_imported, error_count, error, updated_at";

impl Store {
    /// 新建一个 queued 任务行（POST /upload 立返 task_id 时调用）。
    pub async fn create_upload_task(
        &self,
        progress: &UploadTaskProgress,
        now: DateTime<Utc>,
    ) -> anyhow::Result<()> {
        sqlx::query(&ph(
            "INSERT INTO upload_task (task_id, status, filename, source_id, total_lines, channels_parsed, channels_imported, error_count, error, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            self.dialect,
        ))
        .bind(&progress.task_id)
        .bind(status_str(progress.status))
        .bind(&progress.filename)
        .bind(progress.source_id)
        .bind(i64::try_from(progress.total_lines).unwrap_or(i64::MAX))
        .bind(i64::try_from(progress.channels_parsed).unwrap_or(i64::MAX))
        .bind(i64::try_from(progress.channels_imported).unwrap_or(i64::MAX))
        .bind(i64::try_from(progress.error_count).unwrap_or(i64::MAX))
        .bind(progress.error.as_deref())
        .bind(epoch(now))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// 读任务进度。终态（done/failed）且 `updated_at` 超过保留期时返回
    /// `None`（过期任务查 404，即使后台清理还没跑到它）。
    pub async fn get_upload_task(
        &self,
        task_id: &str,
        now: DateTime<Utc>,
    ) -> anyhow::Result<Option<UploadTaskProgress>> {
        let sql = format!("SELECT {TASK_COLUMNS} FROM upload_task WHERE task_id = ?");
        let row = sqlx::query(&ph(&sql, self.dialect))
            .bind(task_id)
            .fetch_optional(&self.pool)
            .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let (mut progress, updated_at) = row_to_progress(&row)?;
        if matches!(
            progress.status,
            UploadTaskStatus::Done | UploadTaskStatus::Failed
        ) && updated_at <= epoch(now) - UPLOAD_TASK_RETENTION_SECS
        {
            return Ok(None);
        }
        // 中20：非终态心跳过期懒回收——读到僵尸任务即条件置
        // failed（updated_at 仍是旧值才命中，执行者刚刷新过
        // 则不抢），返回 failed 态让调用方看到终局而非永久
        // running。
        if matches!(
            progress.status,
            UploadTaskStatus::Queued | UploadTaskStatus::Running
        ) && updated_at <= epoch(now) - UPLOAD_TASK_STALE_SECS
        {
            let msg = "task stale: no heartbeat for over 2 hours, marked failed";
            let n = sqlx::query(&ph(
                "UPDATE upload_task SET status = 'failed', error = ?, updated_at = ? WHERE task_id = ? AND status IN ('queued', 'running') AND updated_at <= ?",
                self.dialect,
            ))
            .bind(msg)
            .bind(epoch(now))
            .bind(task_id)
            .bind(epoch(now) - UPLOAD_TASK_STALE_SECS)
            .execute(&self.pool)
            .await?
            .rows_affected();
            if n > 0 {
                progress.status = UploadTaskStatus::Failed;
                progress.error = Some(msg.to_string());
            }
        }
        Ok(Some(progress))
    }

    /// 全行 UPDATE（读-改-写：调用方先 `get` 再改字段）；任务不存在
    /// 或状态流转非法返回 false。
    /// 中20 状态守卫：终态（done/failed）不可被写回非终态、
    /// done/failed 互转禁止、running 不可退回 queued——旧版
    /// 无守卫，迟到的进度/状态写能把 done 写回 running。
    /// MySQL 同值更新 rows_affected=0 时回查判定（中25）。
    pub async fn update_upload_task(
        &self,
        progress: &UploadTaskProgress,
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        let allowed = allowed_predecessors(progress.status);
        let mut sql = format!(
            "UPDATE upload_task SET status = ?, filename = ?, source_id = ?, {}, {}, {}, {}, error = ?, {} WHERE task_id = ? AND status IN (",
            monotonic_max(self.dialect, "total_lines"),
            monotonic_max(self.dialect, "channels_parsed"),
            monotonic_max(self.dialect, "channels_imported"),
            monotonic_max(self.dialect, "error_count"),
            monotonic_max(self.dialect, "updated_at"),
        );
        for (i, st) in allowed.iter().enumerate() {
            if i > 0 {
                sql.push_str(", ");
            }
            sql.push_str(&format!("'{st}'"));
        }
        sql.push(')');
        let sql = ph(&sql, self.dialect);
        let n = sqlx::query(&sql)
            .bind(status_str(progress.status))
            .bind(&progress.filename)
            .bind(progress.source_id)
            .bind(i64::try_from(progress.total_lines).unwrap_or(i64::MAX))
            .bind(i64::try_from(progress.channels_parsed).unwrap_or(i64::MAX))
            .bind(i64::try_from(progress.channels_imported).unwrap_or(i64::MAX))
            .bind(i64::try_from(progress.error_count).unwrap_or(i64::MAX))
            .bind(progress.error.as_deref())
            .bind(epoch(now))
            .bind(&progress.task_id)
            .execute(&self.pool)
            .await?
            .rows_affected();
        if n > 0 {
            return Ok(true);
        }
        // 同值写（MySQL 0 行）或流转非法/不存在：回查现状态，
        // 已是目标态视为成功，其余 false。
        Ok(self.current_status(&progress.task_id).await? == Some(progress.status))
    }

    async fn current_status(&self, task_id: &str) -> anyhow::Result<Option<UploadTaskStatus>> {
        let row: Option<String> = sqlx::query_scalar(&ph(
            "SELECT status FROM upload_task WHERE task_id = ?",
            self.dialect,
        ))
        .bind(task_id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|st| parse_status(&st)).transpose()
    }

    /// 解析进度回调用的行级 UPDATE：只写三个计数 + `updated_at`，不读行。
    /// 解析回调每 2000 行触发一次，单条 UPDATE 足够便宜；任务不存在返回 false。
    pub async fn update_upload_task_progress(
        &self,
        task_id: &str,
        total_lines: i64,
        channels_parsed: i64,
        error_count: i64,
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        let sql = format!(
            // 中20：终态任务不再接受进度写（迟到回调不复活）。
            // B37-L18：计数与心跳单调，迟到小计数不回退。
            "UPDATE upload_task SET {}, {}, {}, {} WHERE task_id = ? AND status IN ('queued', 'running')",
            monotonic_max(self.dialect, "total_lines"),
            monotonic_max(self.dialect, "channels_parsed"),
            monotonic_max(self.dialect, "error_count"),
            monotonic_max(self.dialect, "updated_at"),
        );
        let n = sqlx::query(&ph(&sql, self.dialect))
            .bind(total_lines.max(0))
            .bind(channels_parsed.max(0))
            .bind(error_count.max(0))
            .bind(epoch(now))
            .bind(task_id)
            .execute(&self.pool)
            .await?
            .rows_affected();
        if n > 0 {
            return Ok(true);
        }
        // 中25：MySQL 同值同秒写 0 行——回查仍是非终态即成功。
        Ok(matches!(
            self.current_status(task_id).await?,
            Some(UploadTaskStatus::Queued | UploadTaskStatus::Running)
        ))
    }

    /// 置任务状态（+ 可选错误串），行级 UPDATE；任务不存在或
    /// 状态流转非法返回 false（中20 守卫，同 `update_upload_task`；
    /// MySQL 同值 0 行回查判定，中25）。
    pub async fn update_upload_task_status(
        &self,
        task_id: &str,
        status: UploadTaskStatus,
        error: Option<&str>,
        now: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        let allowed = allowed_predecessors(status);
        let mut sql = format!(
            "UPDATE upload_task SET status = ?, error = ?, {} WHERE task_id = ? AND status IN (",
            monotonic_max(self.dialect, "updated_at")
        );
        for (i, st) in allowed.iter().enumerate() {
            if i > 0 {
                sql.push_str(", ");
            }
            sql.push_str(&format!("'{st}'"));
        }
        sql.push(')');
        let sql = ph(&sql, self.dialect);
        let n = sqlx::query(&sql)
            .bind(status_str(status))
            .bind(error)
            .bind(epoch(now))
            .bind(task_id)
            .execute(&self.pool)
            .await?
            .rows_affected();
        if n > 0 {
            return Ok(true);
        }
        Ok(self.current_status(task_id).await? == Some(status))
    }

    /// 表里现有任务行数（测试与封顶逻辑用）。
    pub async fn count_upload_tasks(&self) -> anyhow::Result<i64> {
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM upload_task")
            .fetch_one(&self.pool)
            .await?;
        Ok(n)
    }

    /// N5 清理：先回收心跳过期的非终态僵尸任务（中20，置
    /// failed 不删行，用户仍能看到终局），再分块删已过期终态
    /// 行（完成 24 小时以上），最后把总量压到
    /// `UPLOAD_TASK_MAX_ROWS` 行以内（先删最旧的已完成任务，
    /// 不够再删最旧的 queued 任务；running 任务永不因封顶被
    /// 删）。返回删除的总行数。删除一律 500 一块（中20，
    /// IN 绑定有界）。
    pub async fn purge_expired_upload_tasks(&self, now: DateTime<Utc>) -> anyhow::Result<u64> {
        // 僵尸回收：queued/running 超 2 小时无心跳 → failed。
        sqlx::query(&ph(
            "UPDATE upload_task SET status = 'failed', error = 'task stale: no heartbeat for over 2 hours, marked failed', updated_at = ? WHERE status IN ('queued', 'running') AND updated_at <= ?",
            self.dialect,
        ))
        .bind(epoch(now))
        .bind(epoch(now) - UPLOAD_TASK_STALE_SECS)
        .execute(&self.pool)
        .await?;
        let cutoff = epoch(now) - UPLOAD_TASK_RETENTION_SECS;
        let mut deleted: u64 = 0;
        loop {
            let ids: Vec<String> = sqlx::query_scalar(&ph(
                "SELECT task_id FROM upload_task WHERE status IN ('done', 'failed') AND updated_at <= ? ORDER BY updated_at ASC, task_id ASC LIMIT ?",
                self.dialect,
            ))
            .bind(cutoff)
            .bind(500i64)
            .fetch_all(&self.pool)
            .await?;
            if ids.is_empty() {
                break;
            }
            let n = self
                .delete_upload_tasks_by_ids_status(&ids, "status IN ('done', 'failed')")
                .await?;
            deleted += n;
            if n == 0 {
                break;
            }
        }
        // 封顶：总量超了先删最旧的已完成任务（500 一块循环）。
        for terminal in [true, false] {
            loop {
                let total = self.count_upload_tasks().await?;
                if total <= UPLOAD_TASK_MAX_ROWS {
                    break;
                }
                let excess = (total - UPLOAD_TASK_MAX_ROWS).min(500);
                let ids = if terminal {
                    self.oldest_terminal_task_ids(excess).await?
                } else {
                    self.oldest_queued_task_ids(excess).await?
                };
                if ids.is_empty() {
                    break;
                }
                // 低9（v0.1.27）：DELETE 带状态复核——选中后
                // 刚转 running 的任务不再被封顶误删。
                let cond = if terminal {
                    "status IN ('done', 'failed')"
                } else {
                    "status = 'queued'"
                };
                let n = self.delete_upload_tasks_by_ids_status(&ids, cond).await?;
                deleted += n;
                if n == 0 {
                    break;
                }
            }
        }
        Ok(deleted)
    }

    async fn oldest_terminal_task_ids(&self, limit: i64) -> anyhow::Result<Vec<String>> {
        let rows = sqlx::query(&ph(
            "SELECT task_id FROM upload_task WHERE status IN ('done', 'failed') ORDER BY updated_at ASC, task_id ASC LIMIT ?",
            self.dialect,
        ))
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(|r| r_string(r, "task_id")).collect()
    }

    async fn oldest_queued_task_ids(&self, limit: i64) -> anyhow::Result<Vec<String>> {
        let rows = sqlx::query(&ph(
            "SELECT task_id FROM upload_task WHERE status = 'queued' ORDER BY updated_at ASC, task_id ASC LIMIT ?",
            self.dialect,
        ))
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(|r| r_string(r, "task_id")).collect()
    }

    async fn delete_upload_tasks_by_ids_status(
        &self,
        ids: &[String],
        status_cond: &str,
    ) -> anyhow::Result<u64> {
        let mut total: u64 = 0;
        for chunk in ids.chunks(500) {
            let mut sql = format!("DELETE FROM upload_task WHERE {status_cond} AND task_id IN ");
            push_in_list(&mut sql, "(", chunk.len());
            let query_sql = ph(&sql, self.dialect);
            let mut q = sqlx::query(&query_sql);
            for id in chunk {
                q = q.bind(id);
            }
            total += q.execute(&self.pool).await?.rows_affected();
        }
        Ok(total)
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
        }
    }

    async fn setup() -> Fixture {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("iptv-store-upload-{}-{}.db", std::process::id(), n));
        let url = format!("sqlite://{}?mode=rwc", path.display());
        let store = Store::connect(&url).await.expect("connect sqlite");
        store.migrate().await.expect("migrate");
        Fixture { store, path }
    }

    fn queued(id: &str) -> UploadTaskProgress {
        UploadTaskProgress {
            task_id: id.to_string(),
            status: UploadTaskStatus::Queued,
            filename: "a.m3u".to_string(),
            source_id: None,
            total_lines: 0,
            channels_parsed: 0,
            channels_imported: 0,
            error_count: 0,
            error: None,
        }
    }

    #[tokio::test]
    async fn task_survives_reconnect() {
        // 模拟重启：同一库文件上新开 Store，任务进度仍可查。
        let fx = setup().await;
        let now = Utc::now();
        fx.store
            .create_upload_task(&queued("task-1"), now)
            .await
            .unwrap();
        fx.store
            .update_upload_task_status("task-1", UploadTaskStatus::Running, None, now)
            .await
            .unwrap();
        fx.store
            .update_upload_task_progress("task-1", 2000, 900, 1, now)
            .await
            .unwrap();
        // “重启”：同一库文件上新开连接、新跑迁移、新 Store 实例。
        // （旧 Store 实例留在世不影响结论：新实例直接读库里已落地的行。）
        let url = format!("sqlite://{}?mode=rwc", fx.path.display());
        let store2 = Store::connect(&url).await.expect("reconnect sqlite");
        store2.migrate().await.expect("migrate again");
        let p = store2
            .get_upload_task("task-1", Utc::now())
            .await
            .unwrap()
            .expect("task survives restart");
        assert_eq!(p.status, UploadTaskStatus::Running);
        assert_eq!(
            (p.total_lines, p.channels_parsed, p.error_count),
            (2000, 900, 1)
        );
        assert!(store2
            .get_upload_task("nope", Utc::now())
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn expired_terminal_task_reads_as_missing() {
        let fx = setup().await;
        let now = Utc::now();
        fx.store
            .create_upload_task(&queued("old-1"), now)
            .await
            .unwrap();
        fx.store
            .update_upload_task_status("old-1", UploadTaskStatus::Done, None, now)
            .await
            .unwrap();
        // 25 小时后查：终态已过期，返回 None（404）。
        let later = now + chrono::Duration::hours(25);
        assert!(fx
            .store
            .get_upload_task("old-1", later)
            .await
            .unwrap()
            .is_none());
        // 未过期时仍可查；running 任务即使旧也不过期。
        assert!(fx
            .store
            .get_upload_task("old-1", now)
            .await
            .unwrap()
            .is_some());
        fx.store
            .create_upload_task(&queued("run-1"), now)
            .await
            .unwrap();
        fx.store
            .update_upload_task_status("run-1", UploadTaskStatus::Running, None, now)
            .await
            .unwrap();
        assert!(fx
            .store
            .get_upload_task("run-1", later)
            .await
            .unwrap()
            .is_some());
        // purge 物理删掉过期行。
        assert_eq!(fx.store.purge_expired_upload_tasks(later).await.unwrap(), 1);
        assert_eq!(fx.store.count_upload_tasks().await.unwrap(), 1);
    }

    #[tokio::test]
    async fn purge_enforces_row_cap() {
        let fx = setup().await;
        let now = Utc::now();
        for i in 0..(UPLOAD_TASK_MAX_ROWS + 5) {
            let id = format!("cap-{i:04}");
            fx.store
                .create_upload_task(&queued(&id), now)
                .await
                .unwrap();
            fx.store
                .update_upload_task_status(&id, UploadTaskStatus::Done, None, now)
                .await
                .unwrap();
        }
        assert_eq!(
            fx.store.count_upload_tasks().await.unwrap(),
            UPLOAD_TASK_MAX_ROWS + 5
        );
        assert_eq!(fx.store.purge_expired_upload_tasks(now).await.unwrap(), 5);
        assert_eq!(
            fx.store.count_upload_tasks().await.unwrap(),
            UPLOAD_TASK_MAX_ROWS
        );
    }
}
