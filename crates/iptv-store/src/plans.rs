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

/// B37-L8：pending 阻塞错误标记——create_group 的
/// commit-不确定认成功/重试逻辑据此识别，阻塞错误绝不
/// 当成「可能已提交」回查认成功、也不无谓重试。
const PENDING_BLOCK_MARKER: &str = "[group-rename-pending]";

fn is_pending_block_error(e: &anyhow::Error) -> bool {
    e.to_string().contains(PENDING_BLOCK_MARKER)
}

/// B37-M1：分组改名全局互斥锚行键（system_setting 内
/// 部键，list_settings 过滤不展示）。改名/建组/删组事务
/// 首步锁此行——pending 行不存在时 FOR UPDATE 锁不住
/// 「不存在」，删组留孤儿 pending、建 old 名组被级联
/// 误搬的竞态由此关闭（PG/MySQL 均可锁已存在的锚行；
/// SQLite BEGIN IMMEDIATE 本就串行写者，锚行无害）。
const GROUP_RENAME_MUTEX_KEY: &str = "__group_rename_mutex__";

/// B37-M3：单次级联尝试的时长/批数上限——毒 pending
/// 不再让每次组操作先付无上限的 10 趟 sweep；超限报错
/// 保留 pending 并退避，下次尝试续跑剩余行（已搬行
/// 不重搬）。
const CASCADE_TIME_BUDGET_SECS: u64 = 180;
const CASCADE_BATCH_BUDGET: usize = 200;
/// B37-M3：级联失败退避（秒）：30 起指数翻倍、封顶
/// 900。退避期内相关操作仍 fail-closed，但不重跑级联。
const CASCADE_BACKOFF_BASE_SECS: i64 = 30;
const CASCADE_BACKOFF_MAX_SECS: i64 = 900;

impl PendingRenameBlock {
    fn error(&self) -> anyhow::Error {
        anyhow::anyhow!(
            "{PENDING_BLOCK_MARKER} 分组改名级联未完成（组 {}：{} → {}），请稍后重试",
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
        // B44-L5：插入+回读同事务——旧版 autocommit
        // 插入后另查，并发删除间隙成功却报回查失败、
        // 诱发重试建重复套餐。
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            let id = insert_id_tx_group!(
                tx,
                self.dialect,
                "INSERT INTO plan (name, duration_days, price_cents, currency, created_at) VALUES (?, ?, ?, ?, ?)",
                &req.name,
                i64::from(req.duration_days),
                req.price_cents,
                req.currency.clone().unwrap_or_else(|| "CNY".to_string()),
                epoch(now)
            )?;
            let row = sqlx::query(&ph(
                &format!("SELECT {PLAN_COLS} FROM plan WHERE id = ?"),
                self.dialect,
            ))
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
            row_to_plan(&row)
        }
        .await;
        match result {
            Ok(plan) => {
                tx.commit().await?;
                Ok(plan)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    pub async fn list_plans(&self) -> anyhow::Result<Vec<Plan>> {
        // B42-L20：游标分页全量，不再 1000 截断；游标
        // i64::MIN 起 id<=0 行不漏。B44-L7：分页走
        // 只读快照，扫描期间并发改动不漏行/重复。
        let mut snapshot = self.begin_read_snapshot().await?;
        let result = self.list_plans_snapshot(&mut snapshot).await;
        self.end_read_snapshot(snapshot).await;
        result
    }

    async fn list_plans_snapshot(&self, snapshot: &mut ConnGuard) -> anyhow::Result<Vec<Plan>> {
        let mut out = Vec::new();
        let mut after: i64 = i64::MIN;
        loop {
            let rows = sqlx::query(&ph(
                &format!("SELECT {PLAN_COLS} FROM plan WHERE id > ? ORDER BY id ASC LIMIT 1000"),
                self.dialect,
            ))
            .bind(after)
            .fetch_all(&mut ***snapshot)
            .await?;
            if rows.is_empty() {
                break;
            }
            for r in &rows {
                let plan = row_to_plan(r)?;
                after = plan.id;
                out.push(plan);
            }
            if rows.len() < 1000 {
                break;
            }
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
                    // B37-L8：pending 阻塞是确定未提交——
                    // 不回查认成功（同名组可能是预先存在的，
                    // 旧版会把阻塞误报成建组成功），不重试。
                    if is_pending_block_error(&e) {
                        return Err(e);
                    }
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
                        tokio::time::sleep(deadlock_backoff(attempt as u64)).await;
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
            // B44-L5：事务内回读随提交返回（同
            // create_plan）。
            let row = sqlx::query(&ph(
                &format!("SELECT {GROUP_COLS} FROM channel_group WHERE id = ?"),
                self.dialect,
            ))
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
            row_to_group(&row)
        }
        .await;
        match result {
            Ok(group) => {
                tx.commit().await?;
                Ok(group)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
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
        let existing = sqlx::query(&ph(
            &format!("SELECT {GROUP_COLS} FROM channel_group WHERE name = ?"),
            self.dialect,
        ))
        .bind(name)
        .fetch_optional(&self.pool)
        .await?;
        if let Some(row) = existing {
            let group = row_to_group(&row)?;
            // B37-L7：fail-closed 不过宽——pending 的
            // new 名正是本组现名时返回现组安全（级联正把
            // 频道往这个名字搬）；撞 old 名/他组 pending
            // 仍阻塞（往 old 名加频道会被级联误搬）。
            let blocked = blocks.iter().any(|b| {
                b.blocks(None, Some(name)) && !(b.group_id == group.id && b.new_name == name)
            });
            if blocked {
                check_pending_blocks(&blocks, None, Some(name))?;
            }
            return Ok(group);
        }
        check_pending_blocks(&blocks, None, Some(name))?;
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
        // B42-L20：(sort_weight, id) 复合游标分页全量，
        // 不再 1000 截断静默缺组。B44-L7：分页走只读
        // 快照——sort_weight 并发改动不再漏组/重复组。
        let mut snapshot = self.begin_read_snapshot().await?;
        let result = self.list_groups_snapshot(&mut snapshot).await;
        self.end_read_snapshot(snapshot).await;
        result
    }

    async fn list_groups_snapshot(
        &self,
        snapshot: &mut ConnGuard,
    ) -> anyhow::Result<Vec<ChannelGroup>> {
        let mut out = Vec::new();
        let mut after: Option<(i64, i64)> = None;
        loop {
            let rows = match after {
                None => {
                    sqlx::query(&ph(
                        &format!(
                            "SELECT {GROUP_COLS} FROM channel_group ORDER BY sort_weight ASC, id ASC LIMIT 1000"
                        ),
                        self.dialect,
                    ))
                    .fetch_all(&mut ***snapshot)
                    .await?
                }
                Some((weight, id)) => {
                    sqlx::query(&ph(
                        &format!(
                            "SELECT {GROUP_COLS} FROM channel_group WHERE sort_weight > ? OR (sort_weight = ? AND id > ?) ORDER BY sort_weight ASC, id ASC LIMIT 1000"
                        ),
                        self.dialect,
                    ))
                    .bind(weight)
                    .bind(weight)
                    .bind(id)
                    .fetch_all(&mut ***snapshot)
                    .await?
                }
            };
            if rows.is_empty() {
                break;
            }
            for r in &rows {
                let group = row_to_group(r)?;
                after = Some((r_i64(r, "sort_weight")?, group.id));
                out.push(group);
            }
            if rows.len() < 1000 {
                break;
            }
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
        // B44-L5：锁行判定存在+更新+回读同事务——旧版
        // 事务外预查、autocommit 更新、提交后另查，
        // 并发删除间隙成功却返回 None 误 404。
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            let exists: Option<i64> = sqlx::query_scalar(&ph(
                &format!(
                    "SELECT id FROM plan WHERE id = ?{}",
                    for_update(self.dialect)
                ),
                self.dialect,
            ))
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
            if exists.is_none() {
                return Ok::<Option<Plan>, anyhow::Error>(None);
            }
            if !sets.is_empty() {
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
                q.bind(id).execute(&mut *tx).await?;
            }
            let row = sqlx::query(&ph(
                &format!("SELECT {PLAN_COLS} FROM plan WHERE id = ?"),
                self.dialect,
            ))
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
            Ok::<Option<Plan>, anyhow::Error>(Some(row_to_plan(&row)?))
        }
        .await;
        match result {
            Ok(plan) => {
                tx.commit().await?;
                Ok(plan)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    /// M19d：删套餐。B42-L11：引用守卫下沉 store 且
    /// 与删除同事务（锁套餐行后计数）——旧版只靠
    /// handler 先查 count，并发给用户挂上该套餐时删后
    /// 留悬空 plan_id。被引用时 bail（handler 先查的
    /// 409 仍是主路径，这里是竞态兜底）。
    pub async fn delete_plan(&self, id: i64) -> anyhow::Result<bool> {
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            let exists: Option<i64> = sqlx::query_scalar(&ph(
                &format!(
                    "SELECT id FROM plan WHERE id = ?{}",
                    for_update(self.dialect)
                ),
                self.dialect,
            ))
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
            if exists.is_none() {
                return Ok(false);
            }
            let refs: i64 = sqlx::query_scalar(&ph(
                "SELECT COUNT(*) FROM app_user WHERE plan_id = ?",
                self.dialect,
            ))
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
            if refs > 0 {
                anyhow::bail!("plan is in use by {refs} user(s); reassign them first");
            }
            let n = sqlx::query(&ph("DELETE FROM plan WHERE id = ?", self.dialect))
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
        let Some(current) = self.get_group(id).await? else {
            return Ok(None);
        };
        // B44-L6：是否改名以事务内锁行重读的现名为准，
        // 不再按事务外 current 判定——多实例下另一进程
        // 刚 A→B、本请求带 name=A（改回）时旧版
        // want_rename=false 走直写不带 name，改回被
        // 静默忽略只改排序。带 name 的请求一律走事务
        // 路径在锁内判定；不带 name 的排序/图标/取消
        // 默认走直写（SET 不带 name，B42-M6 不回滚
        // 并发改名）。
        let want_rename_hint = req.name.as_ref().is_some_and(|n| n != &current.name);
        if want_rename_hint {
            // B35-M1/M2：改名与未完成 pending 相关时
            // fail-closed（事务内还会以现名复核）。
            check_pending_blocks(&blocks, Some(id), req.name.as_deref())?;
        }
        if req.name.is_none() && req.is_default != Some(true) {
            let mut sets: Vec<&str> = Vec::new();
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
            // B45-L5：直写改事务内锁行更新+回读随
            // 提交返回——旧版直写后另查，并发删组
            // 时成功却误 404。
            let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
            let result = async {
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
                    return Ok::<Option<ChannelGroup>, anyhow::Error>(None);
                }
                let sql = format!("UPDATE channel_group SET {} WHERE id = ?", sets.join(", "));
                let sql = ph(&sql, self.dialect);
                let mut q = sqlx::query(&sql);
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
                let row = sqlx::query(&ph(
                    &format!("SELECT {GROUP_COLS} FROM channel_group WHERE id = ?"),
                    self.dialect,
                ))
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
                Ok::<Option<ChannelGroup>, anyhow::Error>(Some(row_to_group(&row)?))
            }
            .await;
            return match result {
                Ok(group) => {
                    tx.commit()
                        .await
                        .map_err(|e| commit_uncertain("update_group", e))?;
                    Ok(group)
                }
                Err(e) => {
                    let _ = tx.rollback().await;
                    Err(e)
                }
            };
        }
        // 改名/设默认：事务内重读旧名 + 更新组行 + 写 pending，
        // 提交后分批级联。B-L2：撞默认唯一/死锁整事务重试。
        let mut last_err = None;
        for attempt in 0..3 {
            match self.update_group_tx(id, req).await {
                Ok((rename, group)) => {
                    if rename.is_some() {
                        // B32-M6：经 CAS 认领续跑本组 pending
                        // （多进程互斥），不再直跑+无条件清。
                        // B35-M1：级联未排空时 pending 保留并
                        // 报错（组名已改，重试同名改名可续跑）。
                        let blocks = self.resume_pending_group_renames_locked().await?;
                        check_pending_blocks(&blocks, Some(id), None)?;
                    }
                    // B45-L5：组行事务内回读随提交返回，
                    // 级联期间并发删组不再成功误 404。
                    return Ok(group);
                }
                Err(e) => {
                    // B37-L8：pending 阻塞确定未提交，不走
                    // commit-不确定回查认成功。
                    if is_pending_block_error(&e) {
                        return Err(e);
                    }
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
                        tokio::time::sleep(deadlock_backoff(attempt as u64)).await;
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
    ) -> anyhow::Result<(Option<(String, String)>, Option<ChannelGroup>)> {
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            // B37-M1/M2：统一锁序锚行 → 组行 → pending
            // （只读扫描不加锁）——改名/删组/建组不再反序
            // 死锁，pending 不存在时也有可锁的锚行串行化。
            self.lock_group_rename_anchor_tx(&mut tx).await?;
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
                return Ok::<(Option<(String, String)>, Option<ChannelGroup>), anyhow::Error>((
                    None, None,
                ));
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
            // B44-L6：锁内现名判定改名并组 SET——name 与
            // 现名相同不写 name 列（不回滚并发改名），
            // 不同才写并写 pending。
            let rename = req
                .name
                .as_ref()
                .filter(|n| *n != &current_name)
                .map(|n| (current_name.clone(), n.clone()));
            let mut sets: Vec<&str> = Vec::new();
            if rename.is_some() {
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
            if !sets.is_empty() {
                let sql = format!("UPDATE channel_group SET {} WHERE id = ?", sets.join(", "));
                let sql = ph(&sql, self.dialect);
                let mut q = sqlx::query(&sql);
                if rename.is_some() {
                    if let Some(v) = &req.name {
                        q = q.bind(v.clone());
                    }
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
            }
            // B44-L6：纯同名请求（无其他字段）视为改名
            // 重试——pending 未完成时明确报错，不再
            // rename 塌缩为 None 后报成功；附带排序/
            // 图标的同名更新保持 B37-L7 不误挡。
            if rename.is_some() || (req.name.is_some() && sets.is_empty()) {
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
            // B45-L5：事务内回读组行随提交返回。
            let row = sqlx::query(&ph(
                &format!("SELECT {GROUP_COLS} FROM channel_group WHERE id = ?"),
                self.dialect,
            ))
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
            Ok((rename, Some(row_to_group(&row)?)))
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

    /// B37-L5：毒丸 pending 清除走 CAS（key+value）——
    /// 旧版按 key 无条件删，并发进程刚写入的合法 pending
    /// 可能被误删、级联永久丢失。返回是否删掉。
    async fn clear_group_rename_pending_cas(&self, key: &str, value: &str) -> anyhow::Result<bool> {
        let raw = format!(
            "DELETE FROM system_setting WHERE setting_key = ? AND {}",
            self.pending_value_cmp()
        );
        let n = sqlx::query(&ph(&raw, self.dialect))
            .bind(key)
            .bind(value)
            .execute(&self.pool)
            .await?
            .rows_affected();
        Ok(n > 0)
    }

    fn pending_value_cmp(&self) -> &'static str {
        if self.dialect == Dialect::MySql {
            "BINARY setting_value = BINARY ?"
        } else {
            "setting_value = ?"
        }
    }

    /// B37-M1：锁分组改名锚行（调用方事务首步）。锚行
    /// 不存在先幂等插入再 `FOR UPDATE` 锁——pending 行
    /// 不存在时也能串行化改名/建组/删组，竞态窗口关闭。
    /// SQLite BEGIN IMMEDIATE 已串行写者，SELECT 无
    /// FOR UPDATE 亦可（for_update 返回空串）。
    async fn lock_group_rename_anchor_tx(&self, tx: &mut WriteTx) -> anyhow::Result<()> {
        self.lock_group_rename_anchor_conn(&mut *tx).await
    }

    /// B42-M4：锚行锁（裸连接版）——频道 group_title
    /// 写路径（create/update/batch_move/upsert）在各自
    /// 事务首步锁锚行再查 pending 重定向，与改名事务
    /// （锚行→组行→pending）、级联完成事务（锚行→
    /// 复查→删 pending）统一锁序首步。写者持锚行期间
    /// pending 不会被创建/删除：要么写在改名前落 old
    /// 名被级联搬走，要么 pending 已在、写时重定向到
    /// new 名，不再留孤儿 old 名频道。
    pub(crate) async fn lock_group_rename_anchor_conn(
        &self,
        conn: &mut AnyConn,
    ) -> anyhow::Result<()> {
        // B44-M1：MySQL 不用 INSERT IGNORE——锚行已存在
        // 时它对重复键行取共享锁，紧接着 SELECT FOR
        // UPDATE 升级排他锁，两写者交错/排队后同时升级
        // 必死锁 1213（频道写全量锁锚行后并发同步必
        // 撞）。ON DUPLICATE KEY UPDATE 同值更新一步取
        // 排他锁排队，无 S→X 升级。PG/SQLite 的
        // ON CONFLICT DO NOTHING 不留共享锁，保持原样。
        let insert_sql = match self.dialect {
            Dialect::MySql => {
                "INSERT INTO system_setting (setting_key, setting_value, updated_at) VALUES (?, '1', 0) ON DUPLICATE KEY UPDATE setting_value = setting_value"
            }
            _ => {
                "INSERT INTO system_setting (setting_key, setting_value, updated_at) VALUES (?, '1', 0) ON CONFLICT(setting_key) DO NOTHING"
            }
        };
        sqlx::query(&ph(insert_sql, self.dialect))
            .bind(GROUP_RENAME_MUTEX_KEY)
            .execute(&mut *conn)
            .await?;
        let raw = format!(
            "SELECT setting_key FROM system_setting WHERE setting_key = ?{}",
            for_update(self.dialect)
        );
        sqlx::query_scalar::<_, String>(&ph(&raw, self.dialect))
            .bind(GROUP_RENAME_MUTEX_KEY)
            .fetch_one(&mut *conn)
            .await?;
        Ok(())
    }

    /// B42-M4：当前 pending 改名重定向表 old -> new
    /// （调用方须已在同一事务锁锚行，表才不会在写
    /// 落库前变化）。畸形 pending 跳过（resume 清理）。
    pub(crate) async fn pending_rename_redirects_conn(
        &self,
        conn: &mut AnyConn,
    ) -> anyhow::Result<std::collections::HashMap<String, String>> {
        let rows = sqlx::query(&ph(
            "SELECT setting_key, setting_value FROM system_setting WHERE setting_key >= '__group_rename_pending__:' AND setting_key < '__group_rename_pending__;' AND substr(setting_key, 1, 25) = '__group_rename_pending__:'",
            self.dialect,
        ))
        .fetch_all(&mut *conn)
        .await?;
        let mut map = std::collections::HashMap::new();
        for row in &rows {
            let key = r_string(row, "setting_key")?;
            let value = r_string(row, "setting_value")?;
            if let Some(block) = parse_pending_block(&key, &value) {
                map.insert(block.old_name, block.new_name);
            }
        }
        Ok(map)
    }

    /// B42-M4：锁锚行 + 把组名按 pending 重定向
    /// （old -> new，其余原样）。频道写事务首步调用。
    pub(crate) async fn resolve_group_title_conn(
        &self,
        conn: &mut AnyConn,
        title: &str,
    ) -> anyhow::Result<String> {
        self.lock_group_rename_anchor_conn(conn).await?;
        let redirects = self.pending_rename_redirects_conn(conn).await?;
        Ok(redirects
            .get(title)
            .cloned()
            .unwrap_or_else(|| title.to_string()))
    }

    /// B35-M2/B37-M1/M2：事务内复核 pending——先锁锚行
    /// （统一锁序首步，调用方不得在此前锁其他行；改名
    /// 路径已先锁锚行时重复锁同行无害），再以主键范围
    /// 精确扫描 pending 行（只读不加锁：旧版 substr 全表
    /// 扫描 + FOR UPDATE 在 MySQL 锁 system_setting 全表，
    /// 且与删组锁序反转死锁）。锚行串行化保证扫描期间
    /// 无新 pending 写入。
    async fn check_pending_in_tx(
        &self,
        tx: &mut WriteTx,
        group_id: Option<i64>,
        name: Option<&str>,
    ) -> anyhow::Result<()> {
        self.lock_group_rename_anchor_tx(tx).await?;
        let rows = sqlx::query(&ph(
            "SELECT setting_key, setting_value FROM system_setting WHERE setting_key >= '__group_rename_pending__:' AND setting_key < '__group_rename_pending__;' AND substr(setting_key, 1, 25) = '__group_rename_pending__:'",
            self.dialect,
        ))
        .fetch_all(&mut **tx)
        .await?;
        for row in &rows {
            let key = r_string(row, "setting_key")?;
            let value = r_string(row, "setting_value")?;
            match parse_pending_block(&key, &value) {
                Some(block) => {
                    if block.blocks(group_id, name) {
                        return Err(block.error());
                    }
                }
                None => {
                    // B37-L5：畸形 pending 若属本组 fail-closed
                    // （resume 本应已 CAS 清除；事务内新出现
                    // 说明数据损坏，不放行覆盖）。他组畸形行
                    // 名字未知、不误挡本操作，下轮 resume 清。
                    let malformed_id = key
                        .strip_prefix("__group_rename_pending__:")
                        .and_then(|v| v.parse::<i64>().ok());
                    if malformed_id.is_some() && malformed_id == group_id {
                        anyhow::bail!(
                            "{PENDING_BLOCK_MARKER} 分组改名 pending 记录损坏（组 {}），请稍后重试",
                            group_id.unwrap_or_default()
                        );
                    }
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
        // B37-M3：单次尝试时长/批数封顶，超限报错保留
        // pending 并退避续跑，不无限延长组操作。
        let cascade_started = std::time::Instant::now();
        let mut batches: usize = 0;
        for _pass in 0..10 {
            let mut last_id: i64 = i64::MIN; // B42-L20：id<=0 行也级联
            loop {
                if cascade_started.elapsed()
                    >= std::time::Duration::from_secs(CASCADE_TIME_BUDGET_SECS)
                    || batches >= CASCADE_BATCH_BUDGET
                {
                    anyhow::bail!(
                        "group rename cascade budget exceeded ({batches} batches), pending retained for retry"
                    );
                }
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
                            "fail_count": parsed.get("fail_count"),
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
                batches += 1;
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
        // B37-L5/M3：分页不再 100 页封顶漏检（>10000 项
        // 旧版静默跳过尾部）；主键范围精确扫描。级联总
        // 时长封顶：预算耗尽后剩余项只登记阻塞不跑级联，
        // 组操作不被毒 pending 无限拖住。扫描期间新写入
        // 且键在游标之后的 pending 本轮会扫到，键在游标
        // 之前的由事务内锚行复核兜底拦截相关操作。
        let resume_started = std::time::Instant::now();
        loop {
            let rows = sqlx::query(&ph(
                "SELECT setting_key, setting_value FROM system_setting WHERE setting_key >= '__group_rename_pending__:' AND setting_key < '__group_rename_pending__;' AND substr(setting_key, 1, 25) = '__group_rename_pending__:' AND setting_key > ? ORDER BY setting_key ASC LIMIT 100",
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
                if resume_started.elapsed()
                    >= std::time::Duration::from_secs(CASCADE_TIME_BUDGET_SECS)
                {
                    if let (Ok(key), Ok(value)) =
                        (r_string(row, "setting_key"), r_string(row, "setting_value"))
                    {
                        if let Some(block) = parse_pending_block(&key, &value) {
                            blocks.push(block);
                        }
                    }
                    continue;
                }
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

    /// B42-M4：级联完成收尾——锁锚行事务内复查 old
    /// 名剩余行数，确认为 0 才在同一事务 CAS 删
    /// pending。旧版 sweep count=0 后无锁删 pending，
    /// 间隙新建/搬入/upsert 的 old 名频道永久脱钩；
    /// 现在频道写路径持锚行重定向（见
    /// resolve_group_title_conn），收尾持锚行复查，
    /// 两边串行化。返回 Ok(true)=已清 pending，
    /// Ok(false)=仍有剩余行（调用方再级联），
    /// Err=pending 已被改写（认领丢失）。
    async fn finalize_pending_rename(
        &self,
        key: &str,
        claimed_value: &str,
        stale_names: &[&str],
    ) -> anyhow::Result<bool> {
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            self.lock_group_rename_anchor_tx(&mut tx).await?;
            for name in stale_names {
                let cond = if self.dialect == Dialect::MySql {
                    "group_title = ? AND BINARY group_title = BINARY ?"
                } else {
                    "group_title = ?"
                };
                let raw = format!("SELECT COUNT(*) FROM channel WHERE {cond}");
                let sql = ph(&raw, self.dialect);
                let mut q = sqlx::query_scalar::<_, i64>(&sql).bind(*name);
                if self.dialect == Dialect::MySql {
                    q = q.bind(*name);
                }
                let remaining: i64 = q.fetch_one(&mut *tx).await?;
                if remaining > 0 {
                    return Ok(false);
                }
            }
            let clear_raw = format!(
                "DELETE FROM system_setting WHERE setting_key = ? AND {}",
                self.pending_value_cmp()
            );
            let n = sqlx::query(&ph(&clear_raw, self.dialect))
                .bind(key)
                .bind(claimed_value)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            if n == 0 {
                anyhow::bail!("group rename pending rewritten during finalize");
            }
            Ok::<bool, anyhow::Error>(true)
        }
        .await;
        match result {
            Ok(true) => {
                tx.commit().await?;
                Ok(true)
            }
            Ok(false) => {
                let _ = tx.rollback().await;
                Ok(false)
            }
            Err(e) => {
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    /// 续跑一项 pending：完成/清除返回 None，未完成
    /// （他进程认领在飞/级联失败）返回阻塞项。
    async fn resume_one_pending(&self, row: &AnyRow) -> anyhow::Result<Option<PendingRenameBlock>> {
        let key = r_string(row, "setting_key")?;
        let value = r_string(row, "setting_value")?;
        let Some(group_id) = key
            .strip_prefix("__group_rename_pending__:")
            .and_then(|v| v.parse::<i64>().ok())
        else {
            // B37-L5：键后缀非数字的毒丸行 CAS 清除，不再
            // 永久残留占分页；CAS 防误删并发写入的合法行。
            tracing::warn!("group rename pending {key} malformed key, clearing");
            self.clear_group_rename_pending_cas(&key, &value).await?;
            return Ok(None);
        };
        let parsed: serde_json::Value =
            serde_json::from_str(&value).unwrap_or(serde_json::Value::Null);
        let (Some(old_name), Some(new_name)) = (
            parsed.get("old").and_then(|v| v.as_str()),
            parsed.get("new").and_then(|v| v.as_str()),
        ) else {
            tracing::warn!("group rename pending {key} malformed, clearing");
            self.clear_group_rename_pending_cas(&key, &value).await?;
            return Ok(None);
        };
        // B32-L1：毒丸记录（超长/同名）清除不续跑。
        if old_name.chars().count() > 512 || new_name.chars().count() > 512 || old_name == new_name
        {
            tracing::warn!("group rename pending {key} invalid names, clearing");
            self.clear_group_rename_pending_cas(&key, &value).await?;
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
        // B37-M3：失败退避期内不重跑级联（相关操作仍
        // fail-closed 报错重试），毒 pending 不再让每次
        // 组操作先付全量 sweep。next_retry_at 远在未来
        // （时钟残留）时钳到封顶退避内，不永久跳过。
        let fail_count = parsed
            .get("fail_count")
            .and_then(|v| v.as_i64())
            .unwrap_or(0)
            .clamp(0, 32);
        if let Some(next_retry_at) = parsed.get("next_retry_at").and_then(|v| v.as_i64()) {
            if next_retry_at > now && next_retry_at <= now + CASCADE_BACKOFF_MAX_SECS {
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
            "fail_count": fail_count,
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
        // 不留中间名频道脱钩。B42-M4：级联后走
        // finalize 同事务复查+删 pending；复查仍有
        // 剩余（间隙写入）再级联，最多 3 轮。
        // target 已回到 old 名时 old 频道即正确归属，
        // 不算剩余（否则 finalize 永假）。
        let mut stale_names: Vec<&str> = if old_name != target {
            vec![old_name.as_str()]
        } else {
            Vec::new()
        };
        if new_name != old_name && new_name != target {
            stale_names.push(new_name.as_str());
        }
        let mut cascade_result: anyhow::Result<()> = Ok(());
        for _round in 0..3 {
            cascade_result = self
                .run_group_rename_cascade(&old_name, &target, &mut claim_ctx)
                .await;
            if cascade_result.is_ok() && new_name != old_name && new_name != target {
                cascade_result = self
                    .run_group_rename_cascade(&new_name, &target, &mut claim_ctx)
                    .await;
            }
            if cascade_result.is_err() {
                break;
            }
            let claimed_now = claim_ctx
                .as_ref()
                .map(|(_, v, _)| v.clone())
                .unwrap_or_default();
            match self
                .finalize_pending_rename(&key, &claimed_now, &stale_names)
                .await
            {
                Ok(true) => return Ok(None),
                Ok(false) => continue,
                Err(e) => {
                    // pending 被改写/认领丢失：报阻塞，
                    // 不走失败退避释放（记录已非本方）。
                    tracing::warn!("finalize group rename {key} blocked: {e:#}");
                    return Ok(Some(block));
                }
            }
        }
        let claimed_value = claim_ctx
            .as_ref()
            .map(|(_, v, _)| v.clone())
            .unwrap_or_default();
        match cascade_result {
            Ok(()) => {
                // 3 轮复查仍有剩余 old 名行：pending 与
                // 认领保留，报阻塞，认领过期后下轮续跑。
                tracing::warn!(
                    "group rename cascade group={group_id} still has stale-name channels after finalize rounds, pending retained"
                );
                Ok(Some(block))
            }
            Err(e) => {
                tracing::error!(
                    "group rename cascade group={group_id} {old_name:?} -> {target:?} failed, pending retained: {e:#}"
                );
                // B37-M3/L6：释放认领并写失败退避（fail_count
                // +1、next_retry_at 指数退避封顶 900 秒），
                // pending 保留。释放 CAS 有界重试——旧版
                // `let _ =` 吞失败，认领鲜活残留挡满 600 秒；
                // CAS 命中 0 行说明认领已被他人接管/改写，
                // 不再强写。认领丢失（cascade 内续期失败）
                // 时 claimed_value 已非本方，CAS 自然不命中。
                let next_fail = fail_count + 1;
                let backoff = (CASCADE_BACKOFF_BASE_SECS << (next_fail - 1).min(5) as u32) // B42-L21：首档 30 秒（旧版 <<1 首档即 60，与注释不符）
                    .min(CASCADE_BACKOFF_MAX_SECS);
                let release_now = self.db_now_epoch().await.unwrap_or(now);
                let unclaimed = serde_json::json!({
                    "old": old_name, "new": new_name,
                    "fail_count": next_fail,
                    "next_retry_at": release_now + backoff,
                })
                .to_string();
                let release_raw = format!(
                    "UPDATE system_setting SET setting_value = ?, updated_at = ? WHERE setting_key = ? AND {}",
                    self.pending_value_cmp()
                );
                let release_sql = ph(&release_raw, self.dialect);
                let mut released = false;
                for attempt in 0..3 {
                    match sqlx::query(&release_sql)
                        .bind(&unclaimed)
                        .bind(release_now)
                        .bind(&key)
                        .bind(&claimed_value)
                        .execute(&self.pool)
                        .await
                    {
                        Ok(r) => {
                            released = r.rows_affected() > 0;
                            break;
                        }
                        Err(e) => {
                            tracing::warn!(
                                "release group rename claim {key} attempt {attempt} failed: {e}"
                            );
                            tokio::time::sleep(std::time::Duration::from_millis(
                                50 * (attempt as u64 + 1),
                            ))
                            .await;
                        }
                    }
                }
                if !released {
                    tracing::warn!(
                        "group rename claim {key} not released (taken over or release failed); fresh claim may block up to 600s"
                    );
                }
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
