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
    pub async fn update_group(
        &self,
        id: i64,
        req: &UpdateGroupRequest,
    ) -> anyhow::Result<Option<ChannelGroup>> {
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
        // N3-F6（v0.1.26）：改名级联频道 group_title（频道靠
        // 字符串挂组）。中3/低5（v0.1.27）：旧名在事务内
        // FOR UPDATE 重读（事务外读的 old_group 并发改名时
        // 级联命中 0、频道与组名脱钩）；组行更新先行提交，
        // 级联按 id 分批 1000 逐批短事务（旧版无界单 UPDATE
        // 长持写锁：SQLite 阻塞全部写、PG 撞 statement_timeout
        // 永远改不了名）。语义为最终一致：级联期间频道新旧
        // 组名短暂并存，批次间隙放锁。
        let want_rename = req.name.is_some();
        if req.is_default == Some(true) || want_rename {
            let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
            let result = async {
                // 事务内重读当前组名（行锁串行化并发改名）。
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
                q.bind(id).execute(&mut *tx).await?;
                let rename = req
                    .name
                    .as_ref()
                    .filter(|n| *n != &current_name)
                    .map(|n| (current_name, n.clone()));
                Ok(rename)
            }
            .await;
            let rename = match result {
                Ok(r) => {
                    tx.commit().await?;
                    r
                }
                Err(e) => {
                    let _ = tx.rollback().await;
                    return Err(e);
                }
            };
            if let Some((old_name, new_name)) = rename {
                // 分批级联：每批 id IN (派生表 LIMIT 1000)，
                // 与批删同款三方言通用形态；批间释放写锁。
                loop {
                    let n = sqlx::query(&ph(
                        "UPDATE channel SET group_title = ? WHERE id IN (SELECT id FROM (SELECT id FROM channel WHERE group_title = ? LIMIT 1000) AS batch_ids)",
                        self.dialect,
                    ))
                    .bind(&new_name)
                    .bind(&old_name)
                    .execute(&self.pool)
                    .await?
                    .rows_affected();
                    if n < 1000 {
                        break;
                    }
                }
            }
        } else {
            q.bind(id).execute(&self.pool).await?;
        }
        self.get_group(id).await
    }

    /// M19e：删分组——先清 `channel_group_map` 里的映射（频道本身保留，
    /// 只是不再属于该分组），再删分组行。中22：两步同事务。
    pub async fn delete_group(&self, id: i64) -> anyhow::Result<bool> {
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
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
