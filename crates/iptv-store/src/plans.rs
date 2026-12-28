//! 套餐与频道分组（`plan` / `channel_group`）。v0.1.14 套餐只作
//! 展示/计费信息，不拦截播放；旧额度列保留在历史表结构中但运行时不读写。
// 作者: Passwd Word

use super::*;

pub(crate) fn row_to_plan(row: &AnyRow) -> anyhow::Result<Plan> {
    Ok(Plan {
        id: r_i64(row, "id")?,
        name: r_string(row, "name")?,
        duration_days: clamp_i32(r_i64(row, "duration_days")?),
        price_cents: r_i64(row, "price_cents")?,
        currency: r_string(row, "currency")?,
        created_at: r_ts(row, "created_at")?,
    })
}

pub(crate) fn row_to_group(row: &AnyRow) -> anyhow::Result<ChannelGroup> {
    Ok(ChannelGroup {
        id: r_i64(row, "id")?,
        name: r_string(row, "name")?,
        sort_weight: clamp_i32(r_i64(row, "sort_weight")?),
        icon: r_opt_string(row, "icon")?,
        is_default: r_bool(row, "is_default")?,
    })
}

/// 事务内取新行 id（与 channels.rs 的 insert_id_tx 同款：
/// PG RETURNING，MySQL/SQLite 同连接 LAST_INSERT_ID）。
macro_rules! insert_id_tx_group {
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

const PLAN_COLS: &str = "id, name, duration_days, price_cents, currency, created_at";
const GROUP_COLS: &str = "id, name, sort_weight, icon, is_default";

impl Store {
    pub async fn create_plan(&self, req: &CreatePlanRequest) -> anyhow::Result<Plan> {
        let now = Utc::now();
        let id = insert_id!(
            self,
            "INSERT INTO plan (name, duration_days, price_cents, currency, created_at) VALUES (?, ?, ?, ?, ?)",
            &req.name,
            i64::from(req.duration_days),
            req.price_cents,
            req.currency.clone().unwrap_or_else(|| "CNY".to_string()),
            epoch(now)
        )?;
        self.get_plan(id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("新建套餐后回查失败 id={id}"))
    }

    pub async fn list_plans(&self) -> anyhow::Result<Vec<Plan>> {
        let rows = sqlx::query(&ph(
            &format!("SELECT {PLAN_COLS} FROM plan ORDER BY id ASC LIMIT 1001"),
            self.dialect,
        ))
        .fetch_all(&self.pool)
        .await?;
        if rows.len() > 1000 {
            tracing::warn!("list_plans truncated at 1000 rows");
        }
        let mut out = Vec::with_capacity(rows.len());
        for r in rows.iter().take(1000) {
            out.push(row_to_plan(r)?);
        }
        Ok(out)
    }

    pub async fn get_plan(&self, id: i64) -> anyhow::Result<Option<Plan>> {
        let row = sqlx::query(&ph(
            &format!("SELECT {PLAN_COLS} FROM plan WHERE id = ?"),
            self.dialect,
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| row_to_plan(&r)).transpose()
    }

    pub async fn create_group(&self, req: &CreateGroupRequest) -> anyhow::Result<ChannelGroup> {
        // B-L2：设默认与改名共用串行锁；跨进程/锁外竞态撞
        // 默认唯一索引时整事务有界重试，不再 500。
        let _guard = if req.is_default.unwrap_or(false) {
            Some(self.group_rename_lock.lock().await)
        } else {
            None
        };
        let mut last_err = None;
        for attempt in 0..3 {
            match self.create_group_once(req).await {
                Ok(g) => return Ok(g),
                Err(e)
                    if attempt < 2 && (is_unique_violation_error(&e) || is_deadlock_error(&e)) =>
                {
                    last_err = Some(e);
                    tokio::time::sleep(std::time::Duration::from_millis(50 * (attempt as u64 + 1)))
                        .await;
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("create_group retry exhausted")))
    }

    async fn create_group_once(&self, req: &CreateGroupRequest) -> anyhow::Result<ChannelGroup> {
        // 低24/中22：is_default 全局唯一——新建默认分组时同
        // 事务清掉其他分组的 is_default，不再多默认并存。
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            if req.is_default.unwrap_or(false) {
                sqlx::query("UPDATE channel_group SET is_default = 0 WHERE is_default <> 0")
                    .execute(&mut *tx)
                    .await?;
            }
            let id = insert_id_tx_group!(
                tx,
                self.dialect,
                "INSERT INTO channel_group (name, sort_weight, icon, is_default) VALUES (?, ?, ?, ?)",
                &req.name,
                i64::from(req.sort_weight.unwrap_or(0)),
                req.icon.clone(),
                i64::from(req.is_default.unwrap_or(false))
            )?;
            Ok::<i64, anyhow::Error>(id)
        }
        .await;
        let id = match result {
            Ok(id) => {
                tx.commit().await?;
                id
            }
            Err(e) => {
                let _ = tx.rollback().await;
                return Err(e);
            }
        };
        let row = sqlx::query(&ph(
            &format!("SELECT {GROUP_COLS} FROM channel_group WHERE id = ?"),
            self.dialect,
        ))
        .bind(id)
        .fetch_one(&self.pool)
        .await?;
        row_to_group(&row)
    }

    /// v0.1.10（问题 5）：按名取分组，不存在才新建（新建时排序排到最后：
    /// `sort_weight = MAX(sort_weight) + 1`）。`name` 有唯一约束，并发
    /// 重建时插入失败即回查一次（第二方已建好就直接返回它）。
    pub async fn ensure_group(&self, name: &str) -> anyhow::Result<ChannelGroup> {
        let existing = sqlx::query(&ph(
            &format!("SELECT {GROUP_COLS} FROM channel_group WHERE name = ?"),
            self.dialect,
        ))
        .bind(name)
        .fetch_optional(&self.pool)
        .await?;
        if let Some(row) = existing {
            return row_to_group(&row);
        }
        let weight: i64 = sqlx::query_scalar::<_, Option<i64>>(&ph(
            "SELECT MAX(sort_weight) FROM channel_group",
            self.dialect,
        ))
        .fetch_one(&self.pool)
        .await?
        .unwrap_or(-1)
            + 1;
        let inserted = self
            .create_group(&CreateGroupRequest {
                name: name.to_string(),
                sort_weight: Some(clamp_i32(weight)),
                icon: None,
                is_default: None,
            })
            .await;
        match inserted {
            Ok(g) => Ok(g),
            // 低24：只吞唯一冲突（并发下对方已建好）；其他错误
            // 原样返回，不再用回查失败掩盖真故障。
            Err(e) if is_unique_violation_error(&e) => {
                let row = sqlx::query(&ph(
                    &format!("SELECT {GROUP_COLS} FROM channel_group WHERE name = ?"),
                    self.dialect,
                ))
                .bind(name)
                .fetch_one(&self.pool)
                .await?;
                row_to_group(&row)
            }
            Err(e) => Err(e),
        }
    }

    pub async fn list_groups(&self) -> anyhow::Result<Vec<ChannelGroup>> {
        let rows = sqlx::query(&ph(
            &format!("SELECT {GROUP_COLS} FROM channel_group ORDER BY sort_weight ASC, id ASC LIMIT 1001"),
            self.dialect,
        ))
        .fetch_all(&self.pool)
        .await?;
        if rows.len() > 1000 {
            tracing::warn!("list_groups truncated at 1000 rows");
        }
        let mut out = Vec::with_capacity(rows.len());
        for r in rows.iter().take(1000) {
            out.push(row_to_group(r)?);
        }
        Ok(out)
    }

    pub async fn get_group(&self, id: i64) -> anyhow::Result<Option<ChannelGroup>> {
        let row = sqlx::query(&ph(
            &format!("SELECT {GROUP_COLS} FROM channel_group WHERE id = ?"),
            self.dialect,
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| row_to_group(&r)).transpose()
    }

    /// M19d：只更新请求里提供的字段（动态 SET）。
    pub async fn update_plan(
        &self,
        id: i64,
        req: &UpdatePlanRequest,
    ) -> anyhow::Result<Option<Plan>> {
        if self.get_plan(id).await?.is_none() {
            return Ok(None);
        }
        let mut sets: Vec<&str> = Vec::new();
        if req.name.is_some() {
            sets.push("name = ?");
        }
        if req.duration_days.is_some() {
            sets.push("duration_days = ?");
        }
        if req.price_cents.is_some() {
            sets.push("price_cents = ?");
        }
        if req.currency.is_some() {
            sets.push("currency = ?");
        }
        if sets.is_empty() {
            return self.get_plan(id).await;
        }
        let sql = format!("UPDATE plan SET {} WHERE id = ?", sets.join(", "));
        let sql = ph(&sql, self.dialect);
        let mut q = sqlx::query(&sql);
        if let Some(v) = &req.name {
            q = q.bind(v.clone());
        }
        if let Some(v) = req.duration_days {
            q = q.bind(i64::from(v));
        }
        if let Some(v) = req.price_cents {
            q = q.bind(v);
        }
        if let Some(v) = &req.currency {
            q = q.bind(v.clone());
        }
        q.bind(id).execute(&self.pool).await?;
        self.get_plan(id).await
    }

    /// M19d：删套餐前由 handler 查引用；此处只删行。
    pub async fn delete_plan(&self, id: i64) -> anyhow::Result<bool> {
        let n = sqlx::query(&ph("DELETE FROM plan WHERE id = ?", self.dialect))
            .bind(id)
            .execute(&self.pool)
            .await?
            .rows_affected();
        Ok(n > 0)
    }

    /// M19d：有多少用户正用该套餐（删前拒绝的依据）。
    pub async fn count_users_with_plan(&self, plan_id: i64) -> anyhow::Result<i64> {
        let n: i64 = sqlx::query_scalar(&ph(
            "SELECT COUNT(*) FROM app_user WHERE plan_id = ?",
            self.dialect,
        ))
        .bind(plan_id)
        .fetch_one(&self.pool)
        .await?;
        Ok(n)
    }

    /// M19e：只更新请求里提供的字段（动态 SET）。
    /// B-M4（v0.1.31 审计）：改名级联可续跑——组名更新与
    /// pending 记录（system_setting 内部键）同事务落库，
    /// 级联中途失败/进程被杀后，下次 update_group 或启动
    /// migrate 后自动续跑；同名重试（rename=None）也会先
    /// 续跑 pending，不再永久脱钩。改名全程持串行锁，
    /// 并发 A→B、B→C 不再留 B 频道。级联进度以选出的 id
    /// 批为准 + BINARY 比较（MySQL ci 下仅大小写改名
    /// rows_affected 只计真变化、旧版首批 n<1000 即 break
    /// 剩余不搬）。
    pub async fn update_group(
        &self,
        id: i64,
        req: &UpdateGroupRequest,
    ) -> anyhow::Result<Option<ChannelGroup>> {
        let _guard = self.group_rename_lock.lock().await;
        // 先续跑历史 pending（本组或他组），再处理本次更新。
        self.resume_pending_group_renames_locked().await?;
        if self.get_group(id).await?.is_none() {
            return Ok(None);
        }
        let mut sets: Vec<&str> = Vec::new();
        if req.name.is_some() {
            sets.push("name = ?");
        }
        if req.sort_weight.is_some() {
            sets.push("sort_weight = ?");
        }
        if req.icon.is_some() {
            sets.push("icon = ?");
        }
        if req.is_default.is_some() {
            sets.push("is_default = ?");
        }
        if sets.is_empty() {
            return self.get_group(id).await;
        }
        let want_rename = req.name.is_some();
        if req.is_default != Some(true) && !want_rename {
            let sql = format!("UPDATE channel_group SET {} WHERE id = ?", sets.join(", "));
            let sql = ph(&sql, self.dialect);
            let mut q = sqlx::query(&sql);
            if let Some(v) = &req.name {
                q = q.bind(v.clone());
            }
            if let Some(v) = req.sort_weight {
                q = q.bind(i64::from(v));
            }
            if let Some(v) = &req.icon {
                q = q.bind(v.clone());
            }
            if let Some(v) = req.is_default {
                q = q.bind(i64::from(v));
            }
            q.bind(id).execute(&self.pool).await?;
            return self.get_group(id).await;
        }
        // 改名/设默认：事务内重读旧名 + 更新组行 + 写 pending，
        // 提交后分批级联。B-L2：撞默认唯一/死锁整事务重试。
        let mut last_err = None;
        for attempt in 0..3 {
            match self.update_group_tx(id, req, &sets).await {
                Ok(rename) => {
                    if let Some((old_name, new_name)) = rename {
                        self.run_group_rename_cascade(id, &old_name, &new_name)
                            .await?;
                        self.clear_group_rename_pending(id).await?;
                    }
                    return self.get_group(id).await;
                }
                Err(e)
                    if attempt < 2 && (is_unique_violation_error(&e) || is_deadlock_error(&e)) =>
                {
                    last_err = Some(e);
                    tokio::time::sleep(std::time::Duration::from_millis(50 * (attempt as u64 + 1)))
                        .await;
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("update_group retry exhausted")))
    }

    async fn update_group_tx(
        &self,
        id: i64,
        req: &UpdateGroupRequest,
        sets: &[&str],
    ) -> anyhow::Result<Option<(String, String)>> {
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            let current_name: Option<String> = sqlx::query_scalar(&ph(
                &format!(
                    "SELECT name FROM channel_group WHERE id = ?{}",
                    for_update(self.dialect)
                ),
                self.dialect,
            ))
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
            let Some(current_name) = current_name else {
                return Ok::<Option<(String, String)>, anyhow::Error>(None);
            };
            if req.is_default == Some(true) {
                sqlx::query(&ph(
                    "UPDATE channel_group SET is_default = 0 WHERE is_default <> 0 AND id <> ?",
                    self.dialect,
                ))
                .bind(id)
                .execute(&mut *tx)
                .await?;
            }
            let sql = format!("UPDATE channel_group SET {} WHERE id = ?", sets.join(", "));
            let sql = ph(&sql, self.dialect);
            let mut q = sqlx::query(&sql);
            if let Some(v) = &req.name {
                q = q.bind(v.clone());
            }
            if let Some(v) = req.sort_weight {
                q = q.bind(i64::from(v));
            }
            if let Some(v) = &req.icon {
                q = q.bind(v.clone());
            }
            if let Some(v) = req.is_default {
                q = q.bind(i64::from(v));
            }
            q.bind(id).execute(&mut *tx).await?;
            let rename = req
                .name
                .as_ref()
                .filter(|n| *n != &current_name)
                .map(|n| (current_name, n.clone()));
            if let Some((old_name, new_name)) = &rename {
                // pending 与组名同事务：提交后崩溃也能续跑。
                self.write_group_rename_pending_tx(&mut tx, id, old_name, new_name)
                    .await?;
            }
            Ok(rename)
        }
        .await;
        match result {
            Ok(r) => {
                tx.commit().await?;
                Ok(r)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    fn group_rename_pending_key(group_id: i64) -> String {
        format!("__group_rename_pending__:{group_id}")
    }

    async fn write_group_rename_pending_tx(
        &self,
        tx: &mut WriteTx,
        group_id: i64,
        old_name: &str,
        new_name: &str,
    ) -> anyhow::Result<()> {
        let key = Self::group_rename_pending_key(group_id);
        let value = serde_json::json!({ "old": old_name, "new": new_name }).to_string();
        let now = epoch(Utc::now());
        match self.dialect {
            Dialect::MySql => {
                sqlx::query(&ph(
                    "INSERT INTO system_setting (setting_key, setting_value, updated_at) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value), updated_at = VALUES(updated_at)",
                    self.dialect,
                ))
                .bind(&key)
                .bind(&value)
                .bind(now)
                .execute(&mut **tx)
                .await?;
            }
            _ => {
                sqlx::query(&ph(
                    "INSERT INTO system_setting (setting_key, setting_value, updated_at) VALUES (?, ?, ?) ON CONFLICT(setting_key) DO UPDATE SET setting_value = excluded.setting_value, updated_at = excluded.updated_at",
                    self.dialect,
                ))
                .bind(&key)
                .bind(&value)
                .bind(now)
                .execute(&mut **tx)
                .await?;
            }
        }
        Ok(())
    }

    async fn clear_group_rename_pending(&self, group_id: i64) -> anyhow::Result<()> {
        sqlx::query(&ph(
            "DELETE FROM system_setting WHERE setting_key = ?",
            self.dialect,
        ))
        .bind(Self::group_rename_pending_key(group_id))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// 分批级联频道 group_title：每批先选 id（BINARY 精确
    /// 匹配旧名、排除已等于新名），再按 id 更新；进度以
    /// 选出 id 为准，不看 rows_affected（MySQL ci 大小写
    /// 改名同值更新计 0）。批间放锁，死锁整批重试。
    async fn run_group_rename_cascade(
        &self,
        group_id: i64,
        old_name: &str,
        new_name: &str,
    ) -> anyhow::Result<()> {
        let _ = group_id;
        if old_name == new_name {
            return Ok(());
        }
        // MySQL ci 排序下 = 不分大小写，须 BINARY 比较；
        // PG/SQLite 默认即大小写敏感。
        let (old_cmp, new_cmp) = if self.dialect == Dialect::MySql {
            (
                "BINARY group_title = BINARY ?",
                "BINARY group_title <> BINARY ?",
            )
        } else {
            ("group_title = ?", "group_title <> ?")
        };
        loop {
            let ids: Vec<i64> = sqlx::query_scalar(&ph(
                &format!(
                    "SELECT id FROM channel WHERE {old_cmp} AND {new_cmp} ORDER BY id ASC LIMIT 1000"
                ),
                self.dialect,
            ))
            .bind(old_name)
            .bind(new_name)
            .fetch_all(&self.pool)
            .await?;
            if ids.is_empty() {
                return Ok(());
            }
            let marks = vec!["?"; ids.len()].join(",");
            let mut attempt = 0;
            loop {
                let raw = format!(
                    "UPDATE channel SET group_title = ? WHERE id IN ({marks}) AND {old_cmp}"
                );
                let sql = ph(&raw, self.dialect);
                let mut q = sqlx::query(&sql).bind(new_name);
                for cid in &ids {
                    q = q.bind(cid);
                }
                match q.bind(old_name).execute(&self.pool).await {
                    Ok(_) => break,
                    Err(e) => {
                        let e = anyhow::Error::from(e);
                        if is_deadlock_error(&e) && attempt < 3 {
                            attempt += 1;
                            tokio::time::sleep(std::time::Duration::from_millis(
                                50 * attempt as u64,
                            ))
                            .await;
                        } else {
                            return Err(e);
                        }
                    }
                }
            }
        }
    }

    /// 续跑全部 pending 改名级联（调用方须已持串行锁，或
    /// 启动期单线程调用）。目标名以组当前名为准（崩溃后
    /// 又被改名时链式搬到现名）；组已删则按 pending 新名
    /// 搬完后清记录。
    async fn resume_pending_group_renames_locked(&self) -> anyhow::Result<()> {
        // system_setting 可能尚不存在（极早期半装库）：无表
        // 即无 pending，跳过不报错。
        let rows = sqlx::query(
            "SELECT setting_key, setting_value FROM system_setting WHERE substr(setting_key, 1, 25) = '__group_rename_pending__:' LIMIT 100",
        )
        .fetch_all(&self.pool)
        .await;
        let rows = match rows {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("read group rename pending failed: {e}");
                return Ok(());
            }
        };
        for row in &rows {
            let key = r_string(row, "setting_key")?;
            let Some(group_id) = key
                .strip_prefix("__group_rename_pending__:")
                .and_then(|v| v.parse::<i64>().ok())
            else {
                continue;
            };
            let value = r_string(row, "setting_value")?;
            let parsed: serde_json::Value =
                serde_json::from_str(&value).unwrap_or(serde_json::Value::Null);
            let (Some(old_name), Some(new_name)) = (
                parsed.get("old").and_then(|v| v.as_str()),
                parsed.get("new").and_then(|v| v.as_str()),
            ) else {
                tracing::warn!("group rename pending {key} malformed, clearing");
                self.clear_group_rename_pending(group_id).await?;
                continue;
            };
            let target = match self.get_group(group_id).await? {
                Some(g) => g.name,
                None => new_name.to_string(),
            };
            tracing::info!(
                "resuming group rename cascade group={group_id} {old_name:?} -> {target:?}"
            );
            self.run_group_rename_cascade(group_id, old_name, &target)
                .await?;
            self.clear_group_rename_pending(group_id).await?;
        }
        Ok(())
    }

    /// 启动期续跑 pending 改名（migrate 完成后调用）。
    pub async fn resume_pending_group_renames(&self) -> anyhow::Result<()> {
        let _guard = self.group_rename_lock.lock().await;
        self.resume_pending_group_renames_locked().await
    }

    /// M19e：删分组——先清 `channel_group_map` 里的映射（频道本身保留，
    /// 只是不再属于该分组），再删分组行。中22：两步同事务。
    pub async fn delete_group(&self, id: i64) -> anyhow::Result<bool> {
        // B-M4：与改名串行；先续跑 pending 再删，pending
        // 记录随删组同事务清除，不留孤儿续跑。
        let _guard = self.group_rename_lock.lock().await;
        self.resume_pending_group_renames_locked().await?;
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            sqlx::query(&ph(
                "DELETE FROM channel_group_map WHERE group_id = ?",
                self.dialect,
            ))
            .bind(id)
            .execute(&mut *tx)
            .await?;
            sqlx::query(&ph(
                "DELETE FROM system_setting WHERE setting_key = ?",
                self.dialect,
            ))
            .bind(Self::group_rename_pending_key(id))
            .execute(&mut *tx)
            .await?;
            let n = sqlx::query(&ph("DELETE FROM channel_group WHERE id = ?", self.dialect))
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
}
