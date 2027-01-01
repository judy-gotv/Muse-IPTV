//! 订阅源与同步日志（`playlist_source` / `sync_log`，开发文档 §7.3/§7.4/§9）。
// 作者: Passwd Word

use super::*;
use chrono::Duration;

/// B37-L17 删同步中源的拒绝标记（API 层映射 409，
/// 与播放实例上限 marker 同口径：只认错误链条目开头）。
pub const SOURCE_SYNC_IN_PROGRESS_MARKER: &str = "source sync in progress";

pub(crate) fn row_to_source(row: &AnyRow) -> anyhow::Result<PlaylistSource> {
    Ok(PlaylistSource {
        id: r_i64(row, "id")?,
        name: r_string(row, "name")?,
        url: r_opt_string(row, "url")?,
        sync_interval_sec: r_i64(row, "sync_interval_sec")?,
        http_headers: r_json(row, "http_headers"),
        epg_url: r_opt_string(row, "epg_url")?,
        on_missing: match r_string(row, "on_missing")?.as_str() {
            "delete" => OnMissing::Delete,
            _ => OnMissing::Disable,
        },
        auto_enable_new: r_bool(row, "auto_enable_new")?,
        enabled: r_bool(row, "enabled")?,
        last_sync_at: r_opt_ts(row, "last_sync_at")?,
        last_status: r_opt_string(row, "last_status")?,
        last_error: r_opt_string(row, "last_error")?,
        next_sync_at: r_opt_ts(row, "next_sync_at")?,
        created_at: r_ts(row, "created_at")?,
    })
}

pub(crate) fn row_to_sync_log(row: &AnyRow) -> anyhow::Result<SyncLog> {
    Ok(SyncLog {
        id: r_i64(row, "id")?,
        source_id: r_i64(row, "source_id")?,
        started_at: r_ts(row, "started_at")?,
        finished_at: r_opt_ts(row, "finished_at")?,
        status: r_string(row, "status")?,
        added: r_i64(row, "added")?,
        updated: r_i64(row, "updated")?,
        removed: r_i64(row, "removed")?,
        error: r_opt_string(row, "error")?,
    })
}

/// 事务内取新行 id（与 plans.rs insert_id_tx_group 同款：
/// PG RETURNING，其余同连接 last_insert_id）。
macro_rules! insert_id_tx_source {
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

const SOURCE_COLS: &str = "id, name, url, sync_interval_sec, http_headers, epg_url, on_missing, auto_enable_new, enabled, last_sync_at, last_status, last_error, next_sync_at, created_at";
const SYNC_LOG_COLS: &str =
    "id, source_id, started_at, finished_at, status, added, updated, removed, error";

impl Store {
    pub async fn create_source(&self, req: &CreateSourceRequest) -> anyhow::Result<PlaylistSource> {
        let now = Utc::now();
        // §7.4：同步周期最小 300 秒。
        let interval = req.sync_interval_sec.unwrap_or(3600).max(300);
        // B44-L5：插入+回读同事务（同 create_plan）。
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            let id = insert_id_tx_source!(
                tx,
                self.dialect,
                "INSERT INTO playlist_source (name, url, sync_interval_sec, http_headers, epg_url, on_missing, auto_enable_new, enabled, last_sync_at, last_status, last_error, next_sync_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                &req.name,
                req.url.clone(),
                interval,
                json_text(&req.http_headers.clone().unwrap_or(serde_json::json!({}))),
                req.epg_url.clone(),
                match req.on_missing.clone().unwrap_or(OnMissing::Disable) {
                    OnMissing::Disable => "disable",
                    OnMissing::Delete => "delete",
                },
                i64::from(req.auto_enable_new.unwrap_or(true)),
                i64::from(req.enabled.unwrap_or(true)),
                None::<i64>,
                None::<String>,
                None::<String>,
                None::<i64>,
                epoch(now),
                epoch(now)
            )?;
            let row = sqlx::query(&ph(
                &format!("SELECT {SOURCE_COLS} FROM playlist_source WHERE id = ?"),
                self.dialect,
            ))
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
            row_to_source(&row)
        }
        .await;
        match result {
            Ok(source) => {
                tx.commit().await?;
                Ok(source)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    pub async fn get_source(&self, id: i64) -> anyhow::Result<Option<PlaylistSource>> {
        let row = sqlx::query(&ph(
            &format!("SELECT {SOURCE_COLS} FROM playlist_source WHERE id = ?"),
            self.dialect,
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| row_to_source(&r)).transpose()
    }

    pub async fn list_sources(&self) -> anyhow::Result<Vec<PlaylistSource>> {
        // 中26：游标分页读（每页 1000）——单查询结果有界，
        // 源总数不受限（worker 每轮要全量判到期）。
        // B44-L7：分页走只读快照，不漏源/重复源。
        let mut snapshot = self.begin_read_snapshot().await?;
        let result = self.list_sources_snapshot(&mut snapshot).await;
        self.end_read_snapshot(snapshot).await;
        result
    }

    async fn list_sources_snapshot(
        &self,
        snapshot: &mut ConnGuard,
    ) -> anyhow::Result<Vec<PlaylistSource>> {
        let mut out = Vec::new();
        let mut after: i64 = i64::MIN; // B42-L20
        loop {
            let rows = sqlx::query(&ph(
                &format!(
                    "SELECT {SOURCE_COLS} FROM playlist_source WHERE id > ? ORDER BY id ASC LIMIT 1000"
                ),
                self.dialect,
            ))
            .bind(after)
            .fetch_all(&mut ***snapshot)
            .await?;
            if rows.is_empty() {
                break;
            }
            for r in &rows {
                let src = row_to_source(r)?;
                after = src.id;
                out.push(src);
            }
            if rows.len() < 1000 {
                break;
            }
        }
        Ok(out)
    }

    /// M19c：只更新请求里提供的字段（动态 SET，未提供列不回写，
    /// 避免覆盖并发同步状态）；同步周期最小 300 秒。
    pub async fn update_source(
        &self,
        id: i64,
        req: &UpdateSourceRequest,
    ) -> anyhow::Result<Option<PlaylistSource>> {
        let mut sets: Vec<&str> = Vec::new();
        if req.name.is_some() {
            sets.push("name = ?");
        }
        if req.url.is_some() {
            sets.push("url = ?");
        }
        if req.sync_interval_sec.is_some() {
            sets.push("sync_interval_sec = ?");
        }
        if req.http_headers.is_some() {
            sets.push("http_headers = ?");
        }
        if req.epg_url.is_some() {
            sets.push("epg_url = ?");
        }
        if req.on_missing.is_some() {
            sets.push("on_missing = ?");
        }
        if req.auto_enable_new.is_some() {
            sets.push("auto_enable_new = ?");
        }
        if req.enabled.is_some() {
            sets.push("enabled = ?");
        }
        sets.push("updated_at = ?");
        // B44-L5：锁行判定+更新+回读同事务（同
        // update_plan），并发删除不再成功却误 404。
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            let exists: Option<i64> = sqlx::query_scalar(&ph(
                &format!(
                    "SELECT id FROM playlist_source WHERE id = ?{}",
                    for_update(self.dialect)
                ),
                self.dialect,
            ))
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
            if exists.is_none() {
                return Ok::<Option<PlaylistSource>, anyhow::Error>(None);
            }
            let sql = format!(
                "UPDATE playlist_source SET {} WHERE id = ?",
                sets.join(", ")
            );
            let sql = ph(&sql, self.dialect);
            let mut q = sqlx::query(&sql);
            if let Some(v) = &req.name {
                q = q.bind(v.clone());
            }
            if let Some(v) = &req.url {
                q = q.bind(v.clone());
            }
            if let Some(v) = req.sync_interval_sec {
                q = q.bind(v.max(300));
            }
            if let Some(v) = &req.http_headers {
                q = q.bind(json_text(v));
            }
            if let Some(v) = &req.epg_url {
                q = q.bind(v.clone());
            }
            if let Some(v) = &req.on_missing {
                q = q.bind(match v {
                    OnMissing::Disable => "disable",
                    OnMissing::Delete => "delete",
                });
            }
            if let Some(v) = req.auto_enable_new {
                q = q.bind(i64::from(v));
            }
            if let Some(v) = req.enabled {
                q = q.bind(i64::from(v));
            }
            q.bind(epoch(Utc::now())).bind(id).execute(&mut *tx).await?;
            let row = sqlx::query(&ph(
                &format!("SELECT {SOURCE_COLS} FROM playlist_source WHERE id = ?"),
                self.dialect,
            ))
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
            Ok::<Option<PlaylistSource>, anyhow::Error>(Some(row_to_source(&row)?))
        }
        .await;
        match result {
            Ok(source) => {
                tx.commit().await?;
                Ok(source)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    /// M19c：删订阅源——先清其同步日志（已删源的日志无处展示），再删源行；
    /// 该源同步出的频道保留（内容独立存在，删源不等同删台）。
    /// 中22：两步同事务。
    pub async fn delete_source(&self, id: i64) -> anyhow::Result<bool> {
        let db_now = self.db_now_epoch().await?;
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            // B37-L17：删源前锁行查同步认领——鲜活认领
            // （syncing 且 15 分钟内心跳）时拒绝删除，
            // 不再让在飞同步 upsert 进已删源留孤儿频道。
            let claim = sqlx::query(&ph(
                &format!(
                    "SELECT last_status, sync_claimed_at FROM playlist_source WHERE id = ?{}",
                    for_update(self.dialect)
                ),
                self.dialect,
            ))
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
            if let Some(row) = claim {
                let syncing = r_opt_string(&row, "last_status")?.as_deref() == Some("syncing");
                let claimed_at = r_opt_i64(&row, "sync_claimed_at")?;
                let fresh =
                    claimed_at.is_some_and(|at| at >= db_now - 15 * 60 && at <= db_now + 60); // B42-M8：未来时间戳不算鲜活
                if syncing && fresh {
                    anyhow::bail!("{SOURCE_SYNC_IN_PROGRESS_MARKER}, delete refused: source {id}");
                }
            }
            sqlx::query(&ph(
                "DELETE FROM sync_log WHERE source_id = ?",
                self.dialect,
            ))
            .bind(id)
            .execute(&mut *tx)
            .await?;
            // B42-L11：sync_diff/sync_job 同清，upload_task
            // 历史保留但解绑源（频道保留是既定语义不动）。
            for sql in [
                "DELETE FROM sync_diff WHERE source_id = ?",
                "DELETE FROM sync_job WHERE source_id = ?",
                "UPDATE upload_task SET source_id = NULL WHERE source_id = ?",
            ] {
                sqlx::query(&ph(sql, self.dialect))
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
            }
            let n = sqlx::query(&ph(
                "DELETE FROM playlist_source WHERE id = ?",
                self.dialect,
            ))
            .bind(id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            Ok::<bool, anyhow::Error>(n > 0)
        }
        .await;
        match result {
            Ok(v) => {
                tx.commit().await?;
                Ok(v)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    pub async fn update_source_sync(
        &self,
        id: i64,
        next_sync_at: DateTime<Utc>,
        last_status: &str,
        last_error: Option<&str>,
    ) -> anyhow::Result<()> {
        // B42-L14：无 token 回写不得绕过鲜活认领——
        // 认领在飞时改 last_status 会让第二方认领双跑。
        // 仅无认领/认领过期/未来残留时生效，否则 no-op。
        let now_e = self
            .db_now_epoch()
            .await
            .unwrap_or_else(|_| epoch(Utc::now()));
        let now = from_epoch(now_e);
        sqlx::query(
            &ph("UPDATE playlist_source SET last_sync_at = ?, next_sync_at = ?, last_status = ?, last_error = ?, updated_at = ? WHERE id = ? AND (sync_claim_token IS NULL OR sync_claimed_at IS NULL OR sync_claimed_at < ? OR sync_claimed_at > ?)", self.dialect),
        )
        .bind(epoch(now))
        .bind(epoch(next_sync_at))
        .bind(last_status)
        .bind(last_error)
        .bind(epoch(now))
        .bind(id)
        .bind(now_e - 15 * 60)
        .bind(now_e + 60)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// 带 token 的条件同步完成：只有持有当前认领 token 的一方能回写，
    /// token 不匹配返回 false、不回写（防过期持有者覆盖新认领者的状态）。
    /// 成功时清掉认领 token（同步已结束，不再有持有者）。
    pub async fn update_source_sync_claimed(
        &self,
        id: i64,
        token: &str,
        next_sync_at: DateTime<Utc>,
        last_status: &str,
        last_error: Option<&str>,
    ) -> anyhow::Result<bool> {
        // B37-L14：心跳/完成时刻与认领/陈旧判定同 DB 时基。
        let now = from_epoch(
            self.db_now_epoch()
                .await
                .unwrap_or_else(|_| epoch(Utc::now())),
        );
        // 心跳（status="syncing"）保留 token 并刷新 sync_claimed_at，
        // 否则一次心跳就消耗认领；完成回写才清 token。
        let (clear_sql, claimed_bind): (&str, Option<i64>) = if last_status == "syncing" {
            (
                "sync_claim_token = sync_claim_token, sync_claimed_at = ?",
                Some(epoch(now)),
            )
        } else {
            ("sync_claim_token = NULL, sync_claimed_at = NULL", None)
        };
        let sql = format!(
            "UPDATE playlist_source SET last_sync_at = ?, next_sync_at = ?, last_status = ?, last_error = ?, {clear_sql}, updated_at = ? WHERE id = ? AND sync_claim_token = ?"
        );
        let ph_sql = ph(&sql, self.dialect);
        let mut q = sqlx::query(&ph_sql);
        q = q
            .bind(epoch(now))
            .bind(epoch(next_sync_at))
            .bind(last_status)
            .bind(last_error);
        if let Some(v) = claimed_bind {
            q = q.bind(v);
        }
        let n = q
            .bind(epoch(now))
            .bind(id)
            .bind(token)
            .execute(&self.pool)
            .await?
            .rows_affected();
        if n > 0 {
            return Ok(true);
        }
        // 中25：MySQL 心跳同秒同值写 rows_affected=0——回查
        // token 归属，仍是本持有者即成功（完成回写清 token，
        // 同值场景只可能出现在心跳）。
        let owner: Option<Option<String>> = sqlx::query_scalar(&ph(
            "SELECT sync_claim_token FROM playlist_source WHERE id = ?",
            self.dialect,
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(matches!(owner, Some(Some(t)) if t == token))
    }

    /// 原子认领同步任务（M6）：只有未认领、或认领超过 15 分钟未更新
    /// （持有者已崩溃）的源才能被认领；返回 true 表示本次认领成功。
    /// 先查后置的旧写法会让多实例重复跑、崩溃后永久卡 syncing。
    /// M-D（v0.1.6）：上传/同步/手动触发三路共用同一认领——Worker
    /// `sync_source` 与 API `run_upload_task`（upsert 前）都调本函数，
    /// 未认领到的一方直接失败/跳过，不再各跑各的 `upsert_channels`；
    /// `trigger_sync` 用 `is_source_syncing` 读同一状态，认领被占住时回 409。
    /// v0.1.17：内部转调 `claim_source_sync_token`，只返回是否认领成功。
    pub async fn claim_source_sync(
        &self,
        id: i64,
        next_sync_at: DateTime<Utc>,
    ) -> anyhow::Result<bool> {
        Ok(self.claim_source_sync_token(id, next_sync_at).await?.0)
    }

    /// 带 token 的原子认领（v0.1.17）：认领成功时生成 32 位 URL 安全随机
    /// token 写入 `sync_claim_token`/`sync_claimed_at` 并返回
    /// `(true, Some(token))`；未认领到返回 `(false, None)`。
    /// 认领期间的心跳与完成回写须用 `update_source_sync_claimed` 带
    /// token 条件执行，token 对不上说明已被他人接管，不得回写。
    pub async fn claim_source_sync_token(
        &self,
        id: i64,
        next_sync_at: DateTime<Utc>,
    ) -> anyhow::Result<(bool, Option<String>)> {
        // B37-L14：认领时刻/陈旧判定用 DB 时钟。
        let now = from_epoch(self.db_now_epoch().await?);
        let token = iptv_core::generate_subscription_token();
        let stale_before = epoch(now - Duration::seconds(15 * 60));
        // v0.1.18 M11：陈旧判定用 `sync_claimed_at`（心跳刷新）而非
        // `updated_at`——管理员编辑源会刷新 `updated_at`，曾使已崩溃
        // 持有者的认领被“续命”最多 15 分钟；从未认领过的行
        // `sync_claimed_at` 为 NULL，同样可认领。
        let n = sqlx::query(
            // B42-M8：sync_claimed_at 远在未来（时钟回拨
            // 残留）视为过期可接管，不再永久卡死。
            &ph("UPDATE playlist_source SET last_sync_at = ?, next_sync_at = ?, last_status = 'syncing', last_error = NULL, sync_claim_token = ?, sync_claimed_at = ?, updated_at = ? WHERE id = ? AND (last_status IS NULL OR last_status <> 'syncing' OR sync_claimed_at IS NULL OR sync_claimed_at < ? OR sync_claimed_at > ?)", self.dialect),
        )
        .bind(epoch(now))
        .bind(epoch(next_sync_at))
        .bind(&token)
        .bind(epoch(now))
        .bind(epoch(now))
        .bind(id)
        .bind(stale_before)
        .bind(epoch(now) + 60)
        .execute(&self.pool)
        .await?
        .rows_affected();
        if n > 0 {
            Ok((true, Some(token)))
        } else {
            Ok((false, None))
        }
    }

    /// M-D（v0.1.6）：源是否正被认领同步中（上传/同步/手动触发三路共用的
    /// 认领状态读端）。与 `claim_source_sync` 同一条陈旧规则：`last_status`
    /// 为 `syncing` 且 `sync_claimed_at` 在 15 分钟内才算在同步中；超 15 分钟
    /// 未更新视为持有者已崩溃，认领可被他人接管，本函数也返回 false。
    /// v0.1.18 M11：陈旧判定用 `sync_claimed_at` 而非 `updated_at`
    ///（管理员编辑源刷新 `updated_at` 会误判为仍在同步）。
    /// `trigger_sync` 靠它在认领已被上传/Worker 占住时回 409；源不存在
    /// 返回 false（调用方先做存在性校验）。
    pub async fn is_source_syncing(&self, id: i64) -> anyhow::Result<bool> {
        let row = sqlx::query(&ph(
            "SELECT last_status, sync_claimed_at FROM playlist_source WHERE id = ?",
            self.dialect,
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(false);
        };
        let status = r_opt_string(&row, "last_status")?;
        if status.as_deref() != Some("syncing") {
            return Ok(false);
        }
        let claimed_at = r_opt_i64(&row, "sync_claimed_at")?;
        let Some(claimed_at) = claimed_at else {
            return Ok(false);
        };
        let db_now = self.db_now_epoch().await?;
        // B42-M8：未来认领时间戳视为过期，不恒真。
        Ok(claimed_at >= db_now - 15 * 60 && claimed_at <= db_now + 60)
    }

    pub async fn create_sync_log(&self, source_id: i64) -> anyhow::Result<i64> {
        let now = Utc::now();
        insert_id!(
            self,
            "INSERT INTO sync_log (source_id, started_at, finished_at, status, added, updated, removed, error) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            source_id,
            epoch(now),
            None::<i64>,
            "running",
            0i64,
            0i64,
            0i64,
            None::<String>
        )
    }

    pub async fn finish_sync_log(
        &self,
        id: i64,
        status: &str,
        added: i64,
        updated: i64,
        removed: i64,
        error: Option<&str>,
    ) -> anyhow::Result<()> {
        let now = Utc::now();
        sqlx::query(
            &ph("UPDATE sync_log SET finished_at = ?, status = ?, added = ?, updated = ?, removed = ?, error = ? WHERE id = ?", self.dialect),
        )
        .bind(epoch(now))
        .bind(status)
        .bind(added)
        .bind(updated)
        .bind(removed)
        .bind(error)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// 最近连续失败次数（M18）：按 `sync_log` 从新到旧数 `failed` 行，
    /// 遇到 `ok` 即中断；`running` 行跳过不中断——崩溃中途的 `running`
    /// 行不应把已计失败清零（v0.1.18 起认领失败不再建 log 行，见
    /// `sync_source`，孤儿 `running` 行只剩崩溃中途一种来源）。
    /// 成功后 `sync_log` 里最新行是 `ok`，故重启后恢复为 0，与
    /// `record_success` 清内存计数的语义一致。最多回溯 128 行。
    pub async fn consecutive_sync_failures(&self, source_id: i64) -> anyhow::Result<u32> {
        let rows = sqlx::query(&ph(
            "SELECT status FROM sync_log WHERE source_id = ? ORDER BY started_at DESC, id DESC LIMIT ?",
            self.dialect,
        ))
        .bind(source_id)
        .bind(128i64)
        .fetch_all(&self.pool)
        .await?;
        let mut n = 0u32;
        for r in &rows {
            match r_string(r, "status")?.as_str() {
                "failed" => n += 1,
                "ok" => break,
                _ => continue,
            }
        }
        Ok(n)
    }

    pub async fn list_sync_logs(
        &self,
        source_id: i64,
        q: &PageQuery,
    ) -> anyhow::Result<Paged<SyncLog>> {
        let (limit, offset) = page_bounds(q);
        let total: i64 = sqlx::query_scalar(&ph(
            "SELECT COUNT(*) FROM sync_log WHERE source_id = ?",
            self.dialect,
        ))
        .bind(source_id)
        .fetch_one(&self.pool)
        .await?;
        let rows = sqlx::query(&ph(&format!(
            "SELECT {SYNC_LOG_COLS} FROM sync_log WHERE source_id = ? ORDER BY started_at DESC, id DESC LIMIT ? OFFSET ?"
        ), self.dialect))
        .bind(source_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;
        let mut items = Vec::with_capacity(rows.len());
        for r in &rows {
            items.push(row_to_sync_log(r)?);
        }
        Ok(Paged {
            items,
            total: clamp_u64(total),
            page: q.page.max(1),
            page_size: q.page_size.clamp(1, 100),
        })
    }
}
