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

/// B35-M1/M2：未完成的分组改名 pending（级联失败或他
/// 进程认领在飞）。相关组操作（同组改名/删组、按 old/
/// new 名建组）须 fail-closed 报错重试，不再吞错后覆盖
/// pending 或与在飞级联竞态致频道永久脱钩。
#[derive(Debug, Clone)]
struct PendingRenameBlock {
    group_id: i64,
    old_name: String,
    new_name: String,
}

impl PendingRenameBlock {
    fn error(&self) -> anyhow::Error {
        anyhow::anyhow!(
            "分组改名级联未完成（组 {}：{} → {}），请稍后重试",
            self.group_id,
            self.old_name,
            self.new_name
        )
    }
    fn blocks(&self, group_id: Option<i64>, name: Option<&str>) -> bool {
        group_id == Some(self.group_id)
            || name.is_some_and(|n| n == self.old_name || n == self.new_name)
    }
}

fn check_pending_blocks(
    blocks: &[PendingRenameBlock],
    group_id: Option<i64>,
    name: Option<&str>,
) -> anyhow::Result<()> {
    if let Some(b) = blocks.iter().find(|b| b.blocks(group_id, name)) {
        return Err(b.error());
    }
    Ok(())
}

fn parse_pending_block(key: &str, value: &str) -> Option<PendingRenameBlock> {
    let group_id = key
        .strip_prefix("__group_rename_pending__:")
        .and_then(|v| v.parse::<i64>().ok())?;
    let parsed: serde_json::Value = serde_json::from_str(value).ok()?;
    Some(PendingRenameBlock {
        group_id,
        old_name: parsed.get("old")?.as_str()?.to_string(),
        new_name: parsed.get("new")?.as_str()?.to_string(),
    })
}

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
        // B32-M6：建组前持锁续跑 pending——pending 窗口
        // 内新建 old 名组会让级联把新组频道误搬走。
        let _guard = self.group_rename_lock.lock().await;
        let blocks = self.resume_pending_group_renames_locked().await?;
        // B35-M2：同名 pending 在飞/失败时 fail-closed。
        check_pending_blocks(&blocks, None, Some(&req.name))?;
        self.create_group_locked(req).await
    }

    /// 调用方已持 group_rename_lock 并续跑 pending。
    async fn create_group_locked(&self, req: &CreateGroupRequest) -> anyhow::Result<ChannelGroup> {
        let mut last_err = None;
        // B32-L2：commit 不确定（非唯一/死锁错误后实际
        // 已提交）才回查认成功；首试唯一冲突且同名组已
        // 存在是真重复，必须报冲突不吞。
        let mut saw_uncertain = false;
        for attempt in 0..3 {
            match self.create_group_once(req).await {
                Ok(g) => return Ok(g),
                Err(e) => {
                    let unique = is_unique_violation_error(&e);
                    if saw_uncertain || !unique {
                        if let Some(g) = self.find_group_by_name(&req.name).await? {
                            if g.sort_weight == req.sort_weight.unwrap_or(0)
                                && g.icon == req.icon
                                && g.is_default == req.is_default.unwrap_or(false)
                            {
                                return Ok(g);
                            }
                        }
                    }
                    if unique && self.find_group_by_name(&req.name).await?.is_some() {
                        return Err(e);
                    }
                    if !unique && !is_deadlock_error(&e) {
                        saw_uncertain = true;
                    }
                    if attempt < 2 && (unique || is_deadlock_error(&e) || saw_uncertain) {
                        last_err = Some(e);
                        tokio::time::sleep(std::time::Duration::from_millis(
                            50 * (attempt as u64 + 1),
                        ))
                        .await;
                    } else {
                        return Err(e);
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("create_group retry exhausted")))
    }

    async fn find_group_by_name(&self, name: &str) -> anyhow::Result<Option<ChannelGroup>> {
        let row = sqlx::query(&ph(
            &format!("SELECT {GROUP_COLS} FROM channel_group WHERE name = ?"),
            self.dialect,
        ))
        .bind(name)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| row_to_group(&r)).transpose()
    }

    async fn create_group_once(&self, req: &CreateGroupRequest) -> anyhow::Result<ChannelGroup> {
        // 低24/中22：is_default 全局唯一——新建默认分组时同
        // 事务清掉其他分组的 is_default，不再多默认并存。
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            // B35-M2：事务内复核 pending（他进程刚开始的
            // 改名 old/new 名建组拦截，竞态窗口关闭）。
            self.check_pending_in_tx(&mut tx, None, Some(&req.name))
                .await?;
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
        // B32-M6：查/建前先续跑 pending，避免 pending
        // 窗口内按 old 名建组被级联误搬。B35-M2：锁持
        // 全程（旧版查/建间隙放锁，本进程另一改名可插入）。
        let _guard = self.group_rename_lock.lock().await;
        let blocks = self.resume_pending_group_renames_locked().await?;
        check_pending_blocks(&blocks, None, Some(name))?;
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
            .create_group_locked(&CreateGroupRequest {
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
        let blocks = self.resume_pending_group_renames_locked().await?;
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
        // B35-M1/M2：改名与未完成 pending 相关（同组或
        // 目标名撞 old/new）时 fail-closed，不覆盖 pending；
        // 非改名更新（排序/图标）不受影响。
        if want_rename {
            check_pending_blocks(&blocks, Some(id), req.name.as_deref())?;
        }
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
                    if rename.is_some() {
                        // B32-M6：经 CAS 认领续跑本组 pending
                        // （多进程互斥），不再直跑+无条件清。
                        // B35-M1：级联未排空时 pending 保留并
                        // 报错（组名已改，重试同名改名可续跑）。
                        let blocks = self.resume_pending_group_renames_locked().await?;
                        check_pending_blocks(&blocks, Some(id), None)?;
                    }
                    return self.get_group(id).await;
                }
                Err(e) => {
                    // B32-L2：commit 不确定时组名可能已改、
                    // pending 已落库——回查确认后续跑
                    // pending 并报成功，不再误报失败留脱钩。
                    if req.is_default != Some(true) {
                        if let Some(want) = &req.name {
                            if let Some(g) = self.get_group(id).await? {
                                if &g.name == want {
                                    let blocks = self.resume_pending_group_renames_locked().await?;
                                    check_pending_blocks(&blocks, Some(id), None)?;
                                    return Ok(Some(g));
                                }
                            }
                        }
                    }
                    if attempt < 2 && (is_unique_violation_error(&e) || is_deadlock_error(&e)) {
                        last_err = Some(e);
                        tokio::time::sleep(std::time::Duration::from_millis(
                            50 * (attempt as u64 + 1),
                        ))
                        .await;
                    } else {
                        return Err(e);
                    }
                }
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
            if rename.is_some() {
                // B35-M1/M2：事务内复核——已有 pending
                // （未级联完）时不覆盖，报错重试。
                self.check_pending_in_tx(&mut tx, Some(id), req.name.as_deref())
                    .await?;
            }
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

    /// B35-M2：DB 服务器时钟 epoch——认领时刻/鲜活判定
    /// 不再用各进程本地时钟（时钟偏差可让鲜活认领被长期
    /// 跳过或被提前接管）。
    async fn db_now_epoch(&self) -> anyhow::Result<i64> {
        let sql = match self.dialect {
            Dialect::Postgres => "SELECT CAST(extract(epoch from now()) AS BIGINT)",
            Dialect::MySql => "SELECT CAST(UNIX_TIMESTAMP() AS SIGNED)",
            Dialect::Sqlite => "SELECT CAST(strftime('%s', 'now') AS INTEGER)",
        };
        let now: i64 = sqlx::query_scalar(sql).fetch_one(&self.pool).await?;
        Ok(now)
    }

    fn pending_value_cmp(&self) -> &'static str {
        if self.dialect == Dialect::MySql {
            "BINARY setting_value = BINARY ?"
        } else {
            "setting_value = ?"
        }
    }

    /// B35-M2：事务内复核 pending（锁 pending 行）——
    /// resume 检查与写事务之间的竞态窗口由此关闭：他
    /// 进程刚写入/认领的 pending 在事务内可见并拦截。
    async fn check_pending_in_tx(
        &self,
        tx: &mut WriteTx,
        group_id: Option<i64>,
        name: Option<&str>,
    ) -> anyhow::Result<()> {
        let raw = format!(
            "SELECT setting_key, setting_value FROM system_setting WHERE substr(setting_key, 1, 25) = '__group_rename_pending__:'{}",
            for_update(self.dialect)
        );
        let rows = sqlx::query(&raw).fetch_all(&mut **tx).await?;
        for row in &rows {
            let key = r_string(row, "setting_key")?;
            let value = r_string(row, "setting_value")?;
            if let Some(block) = parse_pending_block(&key, &value) {
                if block.blocks(group_id, name) {
                    return Err(block.error());
                }
            }
        }
        Ok(())
    }

    /// 分批级联频道 group_title。B32-M3：MySQL 条件
    /// `group_title = ? AND BINARY group_title = BINARY ?`
    /// 让 ci 索引先缩小候选（旧版纯 BINARY 使索引不可用，
    /// 495k 台每批全表扫描）；id 游标单趟分页 5000，
    /// 结束后校验 sweep（级联期间新建 old 名频道再趟）。
    /// 进度以选出 id 为准不看 rows_affected（ci 大小写
    /// 改名同值更新计 0）。
    /// B35-M1：sweep 上限 3→10 趟，仍有剩余行返回 Err
    /// （旧版照样 Ok，调用方删 pending 静默丢弃改名）；
    /// B35-M2：级联期间每 60 秒续期认领（claim_ctx），
    /// 续期 CAS 失败即认领丢失、立即报错停手。
    async fn run_group_rename_cascade(
        &self,
        old_name: &str,
        new_name: &str,
        claim_ctx: &mut Option<(String, String, String)>,
    ) -> anyhow::Result<()> {
        if old_name == new_name {
            return Ok(());
        }
        let old_cond = if self.dialect == Dialect::MySql {
            "group_title = ? AND BINARY group_title = BINARY ?"
        } else {
            "group_title = ?"
        };
        let old_binds = if self.dialect == Dialect::MySql { 2 } else { 1 };
        let mut last_renew = std::time::Instant::now();
        for _pass in 0..10 {
            let mut last_id: i64 = 0;
            loop {
                // 认领续期（长级联不被他人过期接管）。
                if last_renew.elapsed() >= std::time::Duration::from_secs(60) {
                    if let Some((key, claimed_value, claim)) = claim_ctx.as_mut() {
                        let now = self.db_now_epoch().await?;
                        let parsed: serde_json::Value =
                            serde_json::from_str(claimed_value).unwrap_or_default();
                        let renewed = serde_json::json!({
                            "old": parsed.get("old"),
                            "new": parsed.get("new"),
                            "claim": claim,
                            "claimed_at": now,
                        })
                        .to_string();
                        let raw = format!(
                            "UPDATE system_setting SET setting_value = ?, updated_at = ? WHERE setting_key = ? AND {}",
                            self.pending_value_cmp()
                        );
                        let sql = ph(&raw, self.dialect);
                        let n = sqlx::query(&sql)
                            .bind(&renewed)
                            .bind(now)
                            .bind(key.as_str())
                            .bind(claimed_value.as_str())
                            .execute(&self.pool)
                            .await?
                            .rows_affected();
                        if n == 0 {
                            anyhow::bail!("group rename claim lost during cascade");
                        }
                        *claimed_value = renewed;
                    }
                    last_renew = std::time::Instant::now();
                }
                let select_raw = format!(
                    "SELECT id FROM channel WHERE {old_cond} AND id > ? ORDER BY id ASC LIMIT 5000"
                );
                let select_sql = ph(&select_raw, self.dialect);
                let mut q = sqlx::query_scalar::<_, i64>(&select_sql);
                for _ in 0..old_binds {
                    q = q.bind(old_name);
                }
                let ids: Vec<i64> = q.bind(last_id).fetch_all(&self.pool).await?;
                if ids.is_empty() {
                    break;
                }
                last_id = *ids.last().unwrap();
                let marks = vec!["?"; ids.len()].join(",");
                let mut attempt = 0;
                loop {
                    let raw = format!(
                        "UPDATE channel SET group_title = ? WHERE id IN ({marks}) AND {old_cond}"
                    );
                    let sql = ph(&raw, self.dialect);
                    let mut q = sqlx::query(&sql).bind(new_name);
                    for cid in &ids {
                        q = q.bind(cid);
                    }
                    for _ in 0..old_binds {
                        q = q.bind(old_name);
                    }
                    match q.execute(&self.pool).await {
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
                if ids.len() < 5000 {
                    break;
                }
            }
            // 校验 sweep：仍有 old 名行（级联期间新建）再趟。
            let count_raw = format!("SELECT COUNT(*) FROM channel WHERE {old_cond}");
            let count_sql = ph(&count_raw, self.dialect);
            let mut q = sqlx::query_scalar::<_, i64>(&count_sql);
            for _ in 0..old_binds {
                q = q.bind(old_name);
            }
            let remaining: i64 = q.fetch_one(&self.pool).await?;
            if remaining == 0 {
                return Ok(());
            }
            if _pass == 9 {
                anyhow::bail!(
                    "group rename cascade incomplete: {remaining} channel(s) still in {old_name:?}"
                );
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        Ok(())
    }

    /// 续跑全部 pending 改名级联（调用方须已持进程内
    /// 串行锁，或启动期调用）。B32-M6：多进程互斥走
    /// pending 行 CAS 认领（鲜活认领 <600 秒他人跳过、
    /// 过期可接管，清记录 CAS delete）；B32-L1：逐项
    /// 隔离，单项毒丸不中断其余。
    /// B35-M1/M2：返回未完成清单（级联失败/他进程认领
    /// 在飞），调用方对相关操作 fail-closed；读 pending
    /// 失败不再吞错当无 pending（返回 Err）。
    /// B35-L6：setting_key 游标分页（旧版 LIMIT 100 无序，
    /// 毒丸/在飞认领占满首批时其余永远轮不到）。
    async fn resume_pending_group_renames_locked(&self) -> anyhow::Result<Vec<PendingRenameBlock>> {
        let mut blocks = Vec::new();
        let mut cursor = String::new();
        for _ in 0..100 {
            let rows = sqlx::query(&ph(
                "SELECT setting_key, setting_value FROM system_setting WHERE substr(setting_key, 1, 25) = '__group_rename_pending__:' AND setting_key > ? ORDER BY setting_key ASC LIMIT 100",
                self.dialect,
            ))
            .bind(&cursor)
            .fetch_all(&self.pool)
            .await?;
            if rows.is_empty() {
                break;
            }
            for row in &rows {
                cursor = r_string(row, "setting_key")?;
                match self.resume_one_pending(row).await {
                    Ok(Some(block)) => blocks.push(block),
                    Ok(None) => {}
                    Err(e) => {
                        tracing::error!("resume group rename pending item failed: {e:#}");
                        // 解析得出 old/new 时记为阻塞，相关
                        // 操作 fail-closed；解析不出（毒丸）
                        // 已在 resume_one 内清除路径处理。
                        if let (Ok(key), Ok(value)) =
                            (r_string(row, "setting_key"), r_string(row, "setting_value"))
                        {
                            if let Some(block) = parse_pending_block(&key, &value) {
                                blocks.push(block);
                            }
                        }
                    }
                }
            }
            if rows.len() < 100 {
                break;
            }
        }
        Ok(blocks)
    }

    /// 续跑一项 pending：完成/清除返回 None，未完成
    /// （他进程认领在飞/级联失败）返回阻塞项。
    async fn resume_one_pending(&self, row: &AnyRow) -> anyhow::Result<Option<PendingRenameBlock>> {
        let key = r_string(row, "setting_key")?;
        let Some(group_id) = key
            .strip_prefix("__group_rename_pending__:")
            .and_then(|v| v.parse::<i64>().ok())
        else {
            return Ok(None);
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
            return Ok(None);
        };
        // B32-L1：毒丸记录（超长/同名）清除不续跑。
        if old_name.chars().count() > 512 || new_name.chars().count() > 512 || old_name == new_name
        {
            tracing::warn!("group rename pending {key} invalid names, clearing");
            self.clear_group_rename_pending(group_id).await?;
            return Ok(None);
        }
        let (old_name, new_name) = (old_name.to_string(), new_name.to_string());
        let block = PendingRenameBlock {
            group_id,
            old_name: old_name.clone(),
            new_name: new_name.clone(),
        };
        // CAS 认领：鲜活认领跳过并报阻塞（B35-M2：旧版
        // 跳过后调用方照常改名/建组/删组与在飞级联竞态）。
        // 时刻用 DB 时钟；claimed_at 远在未来（旧进程时钟
        // 偏差残留）视为过期可接管，不长期跳过。
        let now = self.db_now_epoch().await?;
        if let Some(claimed_at) = parsed.get("claimed_at").and_then(|v| v.as_i64()) {
            if (now - claimed_at).abs() < 600 && claimed_at <= now + 60 {
                return Ok(Some(block));
            }
        }
        let claim = format!(
            "{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(now)
        );
        let claimed_value = serde_json::json!({
            "old": old_name, "new": new_name,
            "claim": claim, "claimed_at": now,
        })
        .to_string();
        let claim_raw = format!(
            "UPDATE system_setting SET setting_value = ?, updated_at = ? WHERE setting_key = ? AND {}",
            self.pending_value_cmp()
        );
        let claim_sql = ph(&claim_raw, self.dialect);
        let n = sqlx::query(&claim_sql)
            .bind(&claimed_value)
            .bind(now)
            .bind(&key)
            .bind(&value)
            .execute(&self.pool)
            .await?
            .rows_affected();
        if n == 0 {
            // 他进程已认领/已清：报阻塞让相关操作重试，
            // 不与在飞级联竞态。
            return Ok(Some(block));
        }
        let target = match self.get_group(group_id).await? {
            Some(g) => g.name,
            None => new_name.clone(),
        };
        tracing::info!("resuming group rename cascade group={group_id} {old_name:?} -> {target:?}");
        let mut claim_ctx = Some((key.clone(), claimed_value, claim));
        // 组名已被再次改动时 old 与中间名都级联到现名，
        // 不留中间名频道脱钩。
        let mut cascade_result = self
            .run_group_rename_cascade(&old_name, &target, &mut claim_ctx)
            .await;
        if cascade_result.is_ok() && new_name != old_name && new_name != target {
            cascade_result = self
                .run_group_rename_cascade(&new_name, &target, &mut claim_ctx)
                .await;
        }
        let claimed_value = claim_ctx
            .as_ref()
            .map(|(_, v, _)| v.clone())
            .unwrap_or_default();
        match cascade_result {
            Ok(()) => {
                // CAS delete：只清自己认领的记录；清不掉
                // 说明 pending 已被改写，报阻塞。
                let clear_raw = format!(
                    "DELETE FROM system_setting WHERE setting_key = ? AND {}",
                    self.pending_value_cmp()
                );
                let clear_sql = ph(&clear_raw, self.dialect);
                let n = sqlx::query(&clear_sql)
                    .bind(&key)
                    .bind(&claimed_value)
                    .execute(&self.pool)
                    .await?
                    .rows_affected();
                if n == 0 {
                    return Ok(Some(block));
                }
                Ok(None)
            }
            Err(e) => {
                tracing::error!(
                    "group rename cascade group={group_id} {old_name:?} -> {target:?} failed, pending retained: {e:#}"
                );
                // 释放认领（CAS 回未认领值）让下次触发立
                // 即重试，不等 600 秒过期；pending 保留。
                let unclaimed = serde_json::json!({
                    "old": old_name, "new": new_name,
                })
                .to_string();
                let release_raw = format!(
                    "UPDATE system_setting SET setting_value = ?, updated_at = ? WHERE setting_key = ? AND {}",
                    self.pending_value_cmp()
                );
                let release_sql = ph(&release_raw, self.dialect);
                let _ = sqlx::query(&release_sql)
                    .bind(&unclaimed)
                    .bind(now)
                    .bind(&key)
                    .bind(&claimed_value)
                    .execute(&self.pool)
                    .await;
                Ok(Some(block))
            }
        }
    }

    /// 启动期续跑 pending 改名（migrate 完成后调用）。
    /// 未完成项只记日志留 pending，不挡服务启动。
    pub async fn resume_pending_group_renames(&self) -> anyhow::Result<()> {
        let _guard = self.group_rename_lock.lock().await;
        let blocks = self.resume_pending_group_renames_locked().await?;
        for block in &blocks {
            tracing::warn!(
                "group rename cascade pending group={} {:?} -> {:?}",
                block.group_id,
                block.old_name,
                block.new_name
            );
        }
        Ok(())
    }

    /// M19e：删分组——先清 `channel_group_map` 里的映射（频道本身保留，
    /// 只是不再属于该分组），再删分组行。中22：两步同事务。
    /// B35-L9：死锁有界重试整事务。
    pub async fn delete_group(&self, id: i64) -> anyhow::Result<bool> {
        // B-M4：与改名串行；先续跑 pending 再删。
        // B35-M1/M2：本组 pending 未完成时 fail-closed，
        // 不再随删组同事务清 pending 静默丢弃级联。
        let _guard = self.group_rename_lock.lock().await;
        let blocks = self.resume_pending_group_renames_locked().await?;
        check_pending_blocks(&blocks, Some(id), None)?;
        let mut attempt = 0;
        loop {
            match self.delete_group_once(id).await {
                Ok(v) => return Ok(v),
                Err(e) if is_deadlock_error(&e) && attempt < 3 => {
                    attempt += 1;
                    tokio::time::sleep(std::time::Duration::from_millis(50 * attempt as u64)).await;
                }
                Err(e) => return Err(e),
            }
        }
    }

    async fn delete_group_once(&self, id: i64) -> anyhow::Result<bool> {
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            // B35-M2：事务内复核 pending（竞态窗口关闭）。
            self.check_pending_in_tx(&mut tx, Some(id), None).await?;
            let exists: Option<i64> = sqlx::query_scalar(&ph(
                &format!(
                    "SELECT id FROM channel_group WHERE id = ?{}",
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
                "DELETE FROM channel_group_map WHERE group_id = ?",
                self.dialect,
            ))
            .bind(id)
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
            Ok(v) => match tx.commit().await {
                Ok(()) => Ok(v),
                Err(e) => {
                    // B35-L8：commit 不确定时回查——组已
                    // 不存在即删除已落库，认成功不误报。
                    if v && self.get_group(id).await?.is_none() {
                        Ok(true)
                    } else {
                        Err(e)
                    }
                }
            },
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }
}
