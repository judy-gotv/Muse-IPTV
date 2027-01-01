//! EPG（`epg_source` / `epg_program`，开发文档 §9 / §14.1，XMLTV）。
// 作者: Passwd Word

use super::*;
use chrono::Duration;

pub(crate) fn row_to_epg_source(row: &AnyRow) -> anyhow::Result<EpgSource> {
    Ok(EpgSource {
        id: r_i64(row, "id")?,
        name: r_string(row, "name")?,
        url: r_string(row, "url")?,
        last_sync_at: r_opt_ts(row, "last_sync_at")?,
        last_status: r_opt_string(row, "last_status")?,
    })
}

pub(crate) fn row_to_program(row: &AnyRow) -> anyhow::Result<EpgProgram> {
    Ok(EpgProgram {
        id: r_i64(row, "id")?,
        channel_id: r_i64(row, "channel_id")?,
        tvg_id: r_opt_string(row, "tvg_id")?,
        title: r_string(row, "title")?,
        description: r_opt_string(row, "description")?,
        category: r_opt_string(row, "category")?,
        start_at: r_ts(row, "start_at")?,
        stop_at: r_ts(row, "stop_at")?,
    })
}

pub(crate) fn row_to_epg_channel_map(row: &AnyRow) -> anyhow::Result<EpgChannelMap> {
    Ok(EpgChannelMap {
        id: r_i64(row, "id")?,
        epg_source_id: r_i64(row, "epg_source_id")?,
        tvg_id: r_opt_string(row, "tvg_id")?,
        channel_id: r_opt_i64(row, "channel_id")?,
    })
}

const EPG_SOURCE_COLS: &str = "id, name, url, last_sync_at, last_status";
const EPG_CHANNEL_MAP_COLS: &str = "id, epg_source_id, tvg_id, channel_id";
const PROGRAM_COLS: &str =
    "id, channel_id, tvg_id, title, description, category, start_at, stop_at";

impl Store {
    pub async fn create_epg_source(&self, name: &str, url: &str) -> anyhow::Result<EpgSource> {
        let now = Utc::now();
        let id = insert_id!(
            self,
            "INSERT INTO epg_source (name, url, last_sync_at, last_status, created_at) VALUES (?, ?, ?, ?, ?)",
            name,
            url,
            None::<i64>,
            None::<String>,
            epoch(now)
        )?;
        let row = sqlx::query(&ph(
            &format!("SELECT {EPG_SOURCE_COLS} FROM epg_source WHERE id = ?"),
            self.dialect,
        ))
        .bind(id)
        .fetch_one(&self.pool)
        .await?;
        row_to_epg_source(&row)
    }

    pub async fn list_epg_sources(&self) -> anyhow::Result<Vec<EpgSource>> {
        // 中26：游标分页（每页 1000），单查询有界、总数不限。
        let mut out = Vec::new();
        let mut after: i64 = i64::MIN; // B42-L20
        loop {
            let rows = sqlx::query(&ph(
                &format!(
                    "SELECT {EPG_SOURCE_COLS} FROM epg_source WHERE id > ? ORDER BY id ASC LIMIT 1000"
                ),
                self.dialect,
            ))
            .bind(after)
            .fetch_all(&self.pool)
            .await?;
            if rows.is_empty() {
                break;
            }
            for r in &rows {
                let src = row_to_epg_source(r)?;
                after = src.id;
                out.push(src);
            }
            if rows.len() < 1000 {
                break;
            }
        }
        Ok(out)
    }

    pub async fn get_epg_source(&self, id: i64) -> anyhow::Result<Option<EpgSource>> {
        let row = sqlx::query(&ph(
            &format!("SELECT {EPG_SOURCE_COLS} FROM epg_source WHERE id = ?"),
            self.dialect,
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| row_to_epg_source(&r)).transpose()
    }

    /// M19f：只更新请求里提供的字段（动态 SET，未提供列不回写，
    /// 避免覆盖 last_sync_at/last_status 等同步状态）。
    pub async fn update_epg_source(
        &self,
        id: i64,
        req: &UpdateEpgSourceRequest,
    ) -> anyhow::Result<Option<EpgSource>> {
        if self.get_epg_source(id).await?.is_none() {
            return Ok(None);
        }
        let mut sets: Vec<&str> = Vec::new();
        if req.name.is_some() {
            sets.push("name = ?");
        }
        if req.url.is_some() {
            sets.push("url = ?");
        }
        if sets.is_empty() {
            return self.get_epg_source(id).await;
        }
        let sql = format!("UPDATE epg_source SET {} WHERE id = ?", sets.join(", "));
        let sql = ph(&sql, self.dialect);
        let mut q = sqlx::query(&sql);
        if let Some(v) = &req.name {
            q = q.bind(v.clone());
        }
        if let Some(v) = &req.url {
            q = q.bind(v.clone());
        }
        q.bind(id).execute(&self.pool).await?;
        self.get_epg_source(id).await
    }

    /// M19f：删 EPG 源——先清 `epg_channel_map` 里的节目映射（已生成的
    /// `epg_program` 节目行保留），再删源行。中22：两步同事务。
    pub async fn delete_epg_source(&self, id: i64) -> anyhow::Result<bool> {
        let db_now = self.db_now_epoch().await?;
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            // B37-L17：删源前锁行查同步认领——鲜活认领
            // （syncing 且 15 分钟内心跳）时拒绝删除，不再
            // 让在飞同步写进已删源留孤儿映射/节目。
            let claim = sqlx::query(&ph(
                &format!(
                    "SELECT last_status, sync_claimed_at FROM epg_source WHERE id = ?{}",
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
                    claimed_at.is_some_and(|at| at >= db_now - 15 * 60 && at <= db_now + 60); // B42-M8
                if syncing && fresh {
                    anyhow::bail!(
                        "{}, delete refused: epg source {id}",
                        super::sources::SOURCE_SYNC_IN_PROGRESS_MARKER
                    );
                }
            }
            sqlx::query(&ph(
                "DELETE FROM epg_channel_map WHERE epg_source_id = ?",
                self.dialect,
            ))
            .bind(id)
            .execute(&mut *tx)
            .await?;
            let n = sqlx::query(&ph("DELETE FROM epg_source WHERE id = ?", self.dialect))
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

    /// m19：列出 EPG 频道映射；两个过滤条件都可空（都不给 = 全表）。
    pub async fn list_epg_channel_maps(
        &self,
        epg_source_id: Option<i64>,
        channel_id: Option<i64>,
    ) -> anyhow::Result<Vec<EpgChannelMap>> {
        let mut sql = format!("SELECT {EPG_CHANNEL_MAP_COLS} FROM epg_channel_map");
        let mut conds: Vec<&str> = Vec::new();
        if epg_source_id.is_some() {
            conds.push("epg_source_id = ?");
        }
        if channel_id.is_some() {
            conds.push("channel_id = ?");
        }
        if !conds.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&conds.join(" AND "));
        }
        // 中26：游标分页（id 递增、每页 5000），单查询有界；
        // worker 匹配需要本源全部映射，总数不截断。
        let base_sql = sql;
        let mut out = Vec::new();
        let mut after: i64 = i64::MIN; // B42-L20
        loop {
            let mut page_sql = base_sql.clone();
            if conds.is_empty() {
                page_sql.push_str(" WHERE id > ?");
            } else {
                page_sql.push_str(" AND id > ?");
            }
            page_sql.push_str(" ORDER BY id ASC LIMIT 5000");
            let page_sql = ph(&page_sql, self.dialect);
            let mut q = sqlx::query(&page_sql);
            if let Some(id) = epg_source_id {
                q = q.bind(id);
            }
            if let Some(id) = channel_id {
                q = q.bind(id);
            }
            let rows = q.bind(after).fetch_all(&self.pool).await?;
            if rows.is_empty() {
                break;
            }
            for r in &rows {
                let m = row_to_epg_channel_map(r)?;
                after = m.id;
                out.push(m);
            }
            if rows.len() < 5000 {
                break;
            }
        }
        Ok(out)
    }

    /// m19：按 (epg_source_id, tvg_id) 查一条映射（Worker 匹配与
    /// upsert 后回读共用）。
    /// 低9（v0.1.27）：映射列表限量版（handler 用）——
    /// 无过滤时不再全表物化，单查询 LIMIT 封顶。
    pub async fn list_epg_channel_maps_limited(
        &self,
        epg_source_id: Option<i64>,
        channel_id: Option<i64>,
        limit: i64,
    ) -> anyhow::Result<Vec<EpgChannelMap>> {
        let mut sql = format!("SELECT {EPG_CHANNEL_MAP_COLS} FROM epg_channel_map");
        let mut conds: Vec<&str> = Vec::new();
        if epg_source_id.is_some() {
            conds.push("epg_source_id = ?");
        }
        if channel_id.is_some() {
            conds.push("channel_id = ?");
        }
        if !conds.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&conds.join(" AND "));
        }
        sql.push_str(" ORDER BY id ASC LIMIT ?");
        let sql = ph(&sql, self.dialect);
        let mut q = sqlx::query(&sql);
        if let Some(v) = epg_source_id {
            q = q.bind(v);
        }
        if let Some(v) = channel_id {
            q = q.bind(v);
        }
        // B42-L12：limit 钳制（负数 PG/MySQL 报错、SQLite 不限量）。
        let rows = q.bind(limit.clamp(1, 5000)).fetch_all(&self.pool).await?;
        rows.iter().map(row_to_epg_channel_map).collect()
    }

    /// 低9：按 id 查单条映射（删除前审计快照，不再全表扫）。
    pub async fn get_epg_channel_map_by_id(
        &self,
        id: i64,
    ) -> anyhow::Result<Option<EpgChannelMap>> {
        let row = sqlx::query(&ph(
            &format!("SELECT {EPG_CHANNEL_MAP_COLS} FROM epg_channel_map WHERE id = ?"),
            self.dialect,
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| row_to_epg_channel_map(&r)).transpose()
    }

    pub async fn get_epg_channel_map(
        &self,
        epg_source_id: i64,
        tvg_id: &str,
    ) -> anyhow::Result<Option<EpgChannelMap>> {
        let row = sqlx::query(&ph(
            &format!(
                "SELECT {EPG_CHANNEL_MAP_COLS} FROM epg_channel_map WHERE epg_source_id = ? AND tvg_id = ?"
            ),
            self.dialect,
        ))
        .bind(epg_source_id)
        .bind(tvg_id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| row_to_epg_channel_map(&r)).transpose()
    }

    /// m19：新建或改写一条映射（`UNIQUE (epg_source_id, tvg_id)`）；
    /// 返回写完的映射行。
    /// M-E（v0.1.19）：方言原生 upsert（同 `set_setting`）——旧
    /// UPDATE-then-INSERT 靠 rows_affected 判命中，MySQL 同值更新
    /// 返回 0（未开 CLIENT_FOUND_ROWS）会误走 INSERT 撞唯一键 500，
    /// 并发同键亦竞态。
    pub async fn upsert_epg_channel_map(
        &self,
        epg_source_id: i64,
        tvg_id: &str,
        channel_id: i64,
    ) -> anyhow::Result<EpgChannelMap> {
        match self.dialect {
            Dialect::MySql => {
                sqlx::query(&ph(
                    "INSERT INTO epg_channel_map (epg_source_id, tvg_id, channel_id) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE channel_id = VALUES(channel_id)",
                    self.dialect,
                ))
                .bind(epg_source_id)
                .bind(tvg_id)
                .bind(channel_id)
                .execute(&self.pool)
                .await?;
            }
            _ => {
                sqlx::query(&ph(
                    "INSERT INTO epg_channel_map (epg_source_id, tvg_id, channel_id) VALUES (?, ?, ?) ON CONFLICT(epg_source_id, tvg_id) DO UPDATE SET channel_id = excluded.channel_id",
                    self.dialect,
                ))
                .bind(epg_source_id)
                .bind(tvg_id)
                .bind(channel_id)
                .execute(&self.pool)
                .await?;
            }
        }
        self.get_epg_channel_map(epg_source_id, tvg_id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("epg_channel_map upsert did not persist"))
    }

    /// m19：按映射行 id 删除一条映射。
    pub async fn delete_epg_channel_map(&self, id: i64) -> anyhow::Result<bool> {
        let n = sqlx::query(&ph(
            "DELETE FROM epg_channel_map WHERE id = ?",
            self.dialect,
        ))
        .bind(id)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(n > 0)
    }

    pub async fn update_epg_source_sync(&self, id: i64, status: &str) -> anyhow::Result<()> {
        // B42-L14：无 token 回写不绕鲜活认领（同源侧）。
        let now_e = self
            .db_now_epoch()
            .await
            .unwrap_or_else(|_| epoch(Utc::now()));
        sqlx::query(&ph(
            "UPDATE epg_source SET last_sync_at = ?, last_status = ? WHERE id = ? AND (sync_claim_token IS NULL OR sync_claimed_at IS NULL OR sync_claimed_at < ? OR sync_claimed_at > ?)",
            self.dialect,
        ))
        .bind(now_e)
        .bind(status)
        .bind(id)
        .bind(now_e - 15 * 60)
        .bind(now_e + 60)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// 带 token 的原子认领（v0.1.17，与订阅源 `claim_source_sync_token`
    /// 同款）：认领成功写入 32 位 URL 安全随机 token 并返回
    /// `(true, Some(token))`，未认领到返回 `(false, None)`。
    /// `epg_source` 没有 `updated_at`，陈旧判定用 `sync_claimed_at`
    ///（v0.1.18 M11：此前用 `last_sync_at`，`update_epg_source_sync`
    /// 的外部调用会刷新它、使崩溃持有者的认领被续命；心跳刷新的是
    /// `sync_claimed_at`，认领判定与之对齐）。
    /// 未认领、或认领超过 15 分钟未更新（持有者已崩溃）才能被认领。
    pub async fn claim_epg_source_sync(&self, id: i64) -> anyhow::Result<(bool, Option<String>)> {
        // B37-L14：认领时刻/陈旧判定用 DB 时钟。
        let now = from_epoch(self.db_now_epoch().await?);
        let token = iptv_core::generate_subscription_token();
        let stale_before = epoch(now - Duration::seconds(15 * 60));
        let n = sqlx::query(
            // B42-M8：未来认领时间戳视为过期可接管。
            &ph("UPDATE epg_source SET last_sync_at = ?, last_status = 'syncing', sync_claim_token = ?, sync_claimed_at = ? WHERE id = ? AND (last_status IS NULL OR last_status <> 'syncing' OR sync_claimed_at IS NULL OR sync_claimed_at < ? OR sync_claimed_at > ?)", self.dialect),
        )
        .bind(epoch(now))
        .bind(&token)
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

    /// 带 token 的条件同步完成（v0.1.17）：只有持有当前认领 token 的
    /// 一方能回写，token 不匹配返回 false、不回写；成功时清掉认领 token。
    pub async fn update_epg_source_sync_claimed(
        &self,
        id: i64,
        token: &str,
        status: &str,
    ) -> anyhow::Result<bool> {
        // B37-L14：心跳时刻与认领/陈旧判定同 DB 时基。
        let now_epoch = self
            .db_now_epoch()
            .await
            .unwrap_or_else(|_| epoch(Utc::now()));
        // 心跳（status="syncing"）保留 token 并刷新 sync_claimed_at。
        let (clear_sql, claimed_bind): (&str, Option<i64>) = if status == "syncing" {
            (
                "sync_claim_token = sync_claim_token, sync_claimed_at = ?",
                Some(now_epoch),
            )
        } else {
            ("sync_claim_token = NULL, sync_claimed_at = NULL", None)
        };
        let sql = format!(
            "UPDATE epg_source SET last_sync_at = ?, last_status = ?, {clear_sql} WHERE id = ? AND sync_claim_token = ?"
        );
        let ph_sql = ph(&sql, self.dialect);
        let mut q = sqlx::query(&ph_sql);
        q = q.bind(now_epoch).bind(status);
        if let Some(v) = claimed_bind {
            q = q.bind(v);
        }
        let n = q
            .bind(id)
            .bind(token)
            .execute(&self.pool)
            .await?
            .rows_affected();
        if n > 0 {
            return Ok(true);
        }
        // 中25：MySQL 心跳同秒同值 0 行——回查 token 归属判定。
        let owner: Option<Option<String>> = sqlx::query_scalar(&ph(
            "SELECT sync_claim_token FROM epg_source WHERE id = ?",
            self.dialect,
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(matches!(owner, Some(Some(t)) if t == token))
    }

    /// 按 (channel_id, start_at) 去重后写入（低12，v0.1.27）：
    /// 块内先去重（后者胜），再原生 upsert 单语句——旧版每
    /// 节目删+插 2 条语句、双源并发写同唯一键整块 500 回滚。
    /// 每 500 条一个短事务分批提交。返回实际写入条数。
    pub async fn upsert_epg_programs(&self, items: Vec<EpgProgramInput>) -> anyhow::Result<u64> {
        let now = Utc::now();
        let mut n: u64 = 0;
        let sql = match self.dialect {
            Dialect::MySql => "INSERT INTO epg_program (channel_id, tvg_id, title, description, category, start_at, stop_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE tvg_id = VALUES(tvg_id), title = VALUES(title), description = VALUES(description), category = VALUES(category), stop_at = VALUES(stop_at)",
            _ => "INSERT INTO epg_program (channel_id, tvg_id, title, description, category, start_at, stop_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(channel_id, start_at) DO UPDATE SET tvg_id = excluded.tvg_id, title = excluded.title, description = excluded.description, category = excluded.category, stop_at = excluded.stop_at",
        };
        // B-L7：按 5000 一块去重+入库（旧版全量 deduped 与
        // items 双份驻留）；跨块重复由 DB upsert 后者胜。
        let mut iter = items.into_iter();
        loop {
            let chunk_items: Vec<EpgProgramInput> = iter.by_ref().take(5000).collect();
            if chunk_items.is_empty() {
                break;
            }
            let mut seen: std::collections::HashMap<(i64, i64), usize> =
                std::collections::HashMap::new();
            let mut deduped: Vec<EpgProgramInput> = Vec::with_capacity(chunk_items.len());
            for item in chunk_items {
                let key = (item.channel_id, epoch(item.start_at));
                if let Some(&idx) = seen.get(&key) {
                    deduped[idx] = item;
                } else {
                    seen.insert(key, deduped.len());
                    deduped.push(item);
                }
            }
            // B37-L15：按唯一键 (channel_id, start_at) 排序
            // 后分块——并发两源 upsert 重叠节目时锁序一致，
            // 不再随输入序交叉死锁；块事务死锁有界重试。
            deduped.sort_by_key(|item| (item.channel_id, epoch(item.start_at)));
            for chunk in deduped.chunks(500) {
                let mut attempt = 0;
                loop {
                    let mut conn = WriteTx::begin(&self.pool, self.dialect).await?;
                    let result: anyhow::Result<()> = async {
                        for item in chunk {
                            sqlx::query(&ph(sql, self.dialect))
                                .bind(item.channel_id)
                                .bind(item.tvg_id.clone())
                                .bind(&item.title)
                                .bind(item.description.clone())
                                .bind(item.category.clone())
                                .bind(epoch(item.start_at))
                                .bind(epoch(item.stop_at))
                                .bind(epoch(now))
                                .execute(&mut *conn)
                                .await?;
                        }
                        Ok(())
                    }
                    .await;
                    match result {
                        Ok(()) => {
                            conn.commit().await?;
                            n += chunk.len() as u64;
                            break;
                        }
                        Err(e) => {
                            let _ = conn.rollback().await;
                            if is_deadlock_error(&e) && attempt < 3 {
                                attempt += 1;
                                tokio::time::sleep(std::time::Duration::from_millis(
                                    50 * attempt as u64,
                                ))
                                .await;
                                continue;
                            }
                            return Err(e);
                        }
                    }
                }
            }
        }
        Ok(n)
    }

    pub async fn programs_for_channel(
        &self,
        channel_id: i64,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> anyhow::Result<Vec<EpgProgram>> {
        // 中26/中2：范围钳制 ≤14 天 + LIMIT 2000——任意
        // from/to 不再无界 fetch_all（节目单窗口本就数天）。
        let to = to.min(from + Duration::days(14));
        let rows = sqlx::query(&ph(&format!(
            "SELECT {PROGRAM_COLS} FROM epg_program WHERE channel_id = ? AND start_at >= ? AND start_at < ? ORDER BY start_at ASC LIMIT 2000"
        ), self.dialect))
        .bind(channel_id)
        .bind(epoch(from))
        .bind(epoch(to))
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            out.push(row_to_program(r)?);
        }
        Ok(out)
    }

    /// 低4（v0.1.27）：批量当前节目——epg_now 100 频道
    /// 此前 200 次单查。返回 channel_id → 当前节目（同频道
    /// 多条命中取 start_at 最大，与 current_program 一致）。
    pub async fn current_programs(
        &self,
        channel_ids: &[i64],
        now: DateTime<Utc>,
    ) -> anyhow::Result<std::collections::HashMap<i64, EpgProgram>> {
        // B-L7：IN 分块 500，store 层自带上限。
        let mut out = std::collections::HashMap::new();
        for chunk in channel_ids.chunks(500) {
            let marks = vec!["?"; chunk.len()].join(",");
            // B42-L12：窗口函数每频道只取最新一条——
            // 旧版无 LIMIT，重叠节目海量行全量物化。
            // ROW_NUMBER 三方言均支持（MySQL 8/MariaDB
            // 10.2+/PG/SQLite 3.25+）。
            let raw = format!(
                "SELECT {PROGRAM_COLS} FROM (SELECT {PROGRAM_COLS}, ROW_NUMBER() OVER (PARTITION BY channel_id ORDER BY start_at DESC, id DESC) AS rn FROM epg_program WHERE channel_id IN ({marks}) AND start_at <= ? AND stop_at > ?) AS ranked WHERE rn = 1"
            );
            let sql = ph(&raw, self.dialect);
            let mut q = sqlx::query(&sql);
            for id in chunk {
                q = q.bind(id);
            }
            let rows = q
                .bind(epoch(now))
                .bind(epoch(now))
                .fetch_all(&self.pool)
                .await?;
            for r in &rows {
                let program = row_to_program(r)?;
                out.entry(program.channel_id).or_insert(program);
            }
        }
        Ok(out)
    }

    pub async fn current_program(
        &self,
        channel_id: i64,
        now: DateTime<Utc>,
    ) -> anyhow::Result<Option<EpgProgram>> {
        let row = sqlx::query(&ph(&format!(
            "SELECT {PROGRAM_COLS} FROM epg_program WHERE channel_id = ? AND start_at <= ? AND stop_at > ? ORDER BY start_at DESC LIMIT 1"
        ), self.dialect))
        .bind(channel_id)
        .bind(epoch(now))
        .bind(epoch(now))
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| row_to_program(&r)).transpose()
    }
}
