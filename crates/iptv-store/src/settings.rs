//! 系统设置（`system_setting`，开发文档 §3.2）。
//! 缺失的键由调用方用 `iptv_core::default_settings()` 兜底；
//! 这里只做存取，不在这里硬编码默认值（避免两处默认值漂移）。
// 作者: Passwd Word

use super::*;

impl Store {
    /// 单键读取（M1：60 秒整表缓存；缓存失效或过期时一次读出整表填缓存）。
    /// 缺失的键返回 None，由调用方用 `iptv_core::default_setting()` 兜底。
    pub async fn get_setting(&self, key: &str) -> anyhow::Result<Option<serde_json::Value>> {
        // 低1（v0.1.26）：负缓存——缓存新鲜时缺失键直接回 None，
        // 不再每请求整表重读。
        if let Some(v) = self.get_setting_cached(key) {
            return Ok(v);
        }
        let started = std::time::Instant::now();
        // 低3（v0.1.27）：读表前记缓存代次——期间 set_setting
        // 清空缓存（代次递增）时，本次旧表读结果不得回填
        // （旧版把 None 当可覆盖，刚写的设置 60 秒读不到）。
        let gen_before = self
            .settings_cache
            .read()
            .map(|c| c.as_ref().map(|(g, _, _)| *g).unwrap_or(0))
            .unwrap_or(0);
        // 缓存未命中/过期：整表读出并填缓存（一次查询供后续 60 秒内所有键用）。
        // B37-L16：缓存装载走游标分页全量，不再借
        // list_settings 的 LIMIT 1000 截断（>1000 键时尾部
        // 设置在缓存里永久缺失、读成默认值）。
        let all = self.load_all_settings().await?;
        let mut map = HashMap::with_capacity(all.len());
        for s in all {
            map.insert(s.key, s.value);
        }
        let value = map.get(key).cloned();
        if let Ok(mut cache) = self.settings_cache.write() {
            // 回填竞态：代次未变（期间无 set_setting）且无更新
            // 的回填时才写入，避免旧值续命。
            let cur_gen = cache.as_ref().map(|(g, _, _)| *g).unwrap_or(0);
            let stale = cache
                .as_ref()
                .is_none_or(|(_, at, _)| at.is_none_or(|at| at <= started));
            if cur_gen == gen_before && stale {
                *cache = Some((gen_before, Some(std::time::Instant::now()), map));
            }
        }
        Ok(value)
    }

    /// 缓存新鲜时返回 Some(值或 None=负缓存)；无缓存/过期返回 None。
    fn get_setting_cached(&self, key: &str) -> Option<Option<serde_json::Value>> {
        let cache = self.settings_cache.read().ok()?;
        let (_, at, map) = cache.as_ref()?;
        let at = (*at)?;
        if at.elapsed() > std::time::Duration::from_secs(60) {
            return None;
        }
        Some(map.get(key).cloned())
    }

    /// 整型设置：读不到或类型不对时用 `iptv_core::default_setting()` 兜底，
    /// 再没有则用 0（调用方应保证键在默认表里）。
    pub async fn get_setting_i64(&self, key: &str) -> i64 {
        if let Ok(Some(v)) = self.get_setting(key).await {
            if let Some(n) = v.as_i64() {
                return n;
            }
        }
        iptv_core::default_setting(key)
            .and_then(|v| v.as_i64())
            .unwrap_or(0)
    }

    /// 布尔设置：读不到或类型不对时用 `iptv_core::default_setting()` 兜底，
    /// 再没有则用 false（调用方应保证键在默认表里）。
    pub async fn get_setting_bool(&self, key: &str) -> bool {
        if let Ok(Some(v)) = self.get_setting(key).await {
            if let Some(b) = v.as_bool() {
                return b;
            }
        }
        iptv_core::default_setting(key)
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    }

    /// 字符串设置：读不到时用默认值兜底。
    pub async fn get_setting_string(&self, key: &str) -> String {
        if let Ok(Some(v)) = self.get_setting(key).await {
            if let Some(s) = v.as_str() {
                return s.to_string();
            }
        }
        iptv_core::default_setting(key)
            .and_then(|v| v.as_str().map(|s| s.to_string()))
            .unwrap_or_default()
    }

    /// 字符串数组设置（如 `available_locales`）：读不到时用默认值兜底。
    pub async fn get_setting_string_list(&self, key: &str) -> Vec<String> {
        if let Ok(Some(v)) = self.get_setting(key).await {
            if let Some(arr) = v.as_array() {
                return arr
                    .iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect();
            }
        }
        iptv_core::default_setting(key)
            .and_then(|v| v.as_array().cloned())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// 方言原生 upsert（v0.1.17）：`setting_key` 是三方言主键。
    /// SQLite/Postgres 用 `ON CONFLICT … DO UPDATE`，MySQL 用
    /// `ON DUPLICATE KEY UPDATE`；不再用 UPDATE 行数判 INSERT，
    /// 并发写同一键不再因竞态报唯一冲突 500。
    pub async fn set_setting(&self, key: &str, value: &serde_json::Value) -> anyhow::Result<()> {
        // B42-L19：内部键（__ 前缀，如改名 pending/
        // 锚行）不许经设置接口写入。
        if key.is_empty() || key.starts_with("__") {
            anyhow::bail!("setting key is reserved: {key}");
        }
        let now = Utc::now();
        let value_text = json_text(value);
        match self.dialect {
            Dialect::MySql => {
                sqlx::query(&ph(
                    "INSERT INTO system_setting (setting_key, setting_value, updated_at) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value), updated_at = VALUES(updated_at)",
                    self.dialect,
                ))
                .bind(key)
                .bind(&value_text)
                .bind(epoch(now))
                .execute(&self.pool)
                .await?;
            }
            _ => {
                sqlx::query(&ph(
                    "INSERT INTO system_setting (setting_key, setting_value, updated_at) VALUES (?, ?, ?) ON CONFLICT(setting_key) DO UPDATE SET setting_value = excluded.setting_value, updated_at = excluded.updated_at",
                    self.dialect,
                ))
                .bind(key)
                .bind(&value_text)
                .bind(epoch(now))
                .execute(&self.pool)
                .await?;
            }
        }
        // 写后清空本进程缓存并递增代次（低3：回填方凭代次
        // 识别期间发生过写入），下次读重新加载（跨进程最多
        // stale 60 秒）。代次借缓存槽位传递：清空时留一个
        // 过期空表占位带新代次。
        if let Ok(mut cache) = self.settings_cache.write() {
            let gen = cache.as_ref().map(|(g, _, _)| *g).unwrap_or(0) + 1;
            // B-L1：失效占位用 None 时刻，不再 Instant 减法。
            *cache = Some((gen, None, HashMap::new()));
        }
        Ok(())
    }

    /// A-L8（v0.1.31 审计）：多键设置同事务写入——旧版逐键
    /// set_setting，中途失败留半更新配置。缓存失效一次。
    pub async fn set_settings_batch(
        &self,
        items: &[(String, serde_json::Value)],
    ) -> anyhow::Result<()> {
        // B42-L19：同 set_setting，内部键拒绝整批。
        if items
            .iter()
            .any(|(key, _)| key.is_empty() || key.starts_with("__"))
        {
            anyhow::bail!("setting key is reserved");
        }
        let sql = match self.dialect {
            Dialect::MySql => "INSERT INTO system_setting (setting_key, setting_value, updated_at) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value), updated_at = VALUES(updated_at)",
            _ => "INSERT INTO system_setting (setting_key, setting_value, updated_at) VALUES (?, ?, ?) ON CONFLICT(setting_key) DO UPDATE SET setting_value = excluded.setting_value, updated_at = excluded.updated_at",
        };
        let sql = ph(sql, self.dialect);
        let now = epoch(Utc::now());
        // B37-L16：批量写按 key 排序去重（后者胜）——
        // 并发两批以不同键序 upsert 同一组键时锁序一致，
        // 不再交叉死锁。
        let mut sorted: Vec<(String, serde_json::Value)> = items.to_vec();
        sorted.sort_by(|a, b| a.0.cmp(&b.0));
        sorted.dedup_by(|next, keep| {
            if next.0 == keep.0 {
                keep.1 = next.1.clone();
                true
            } else {
                false
            }
        });
        let mut tx = WriteTx::begin(&self.pool, self.dialect).await?;
        let result = async {
            for (key, value) in &sorted {
                sqlx::query(&sql)
                    .bind(key)
                    .bind(json_text(value))
                    .bind(now)
                    .execute(&mut *tx)
                    .await?;
            }
            Ok::<(), anyhow::Error>(())
        }
        .await;
        match result {
            Ok(()) => tx.commit().await?,
            Err(e) => {
                let _ = tx.rollback().await;
                return Err(e);
            }
        }
        if let Ok(mut cache) = self.settings_cache.write() {
            let gen = cache.as_ref().map(|(g, _, _)| *g).unwrap_or(0) + 1;
            *cache = Some((gen, None, HashMap::new()));
        }
        Ok(())
    }

    /// B37-L16：设置全量游标分页装载（缓存用），内部键
    /// SQL 层过滤；单页 1000、总数不限。
    async fn load_all_settings(&self) -> anyhow::Result<Vec<SystemSetting>> {
        // B44-L7：只读快照分页 + 游标从无界起——旧版
        // 游标从 '' 起，存量空键行永不出现；分页间
        // 并发改键可漏行/重复。
        let mut snapshot = self.begin_read_snapshot().await?;
        let result = async {
            let mut out = Vec::new();
            let mut cursor: Option<String> = None;
            loop {
                // B45-L6：游标首页面/后续页两形态 SQL
                // ——旧版 (? IS NULL OR setting_key > ?)
                // 在 MySQL 预处理计划下可能废主键范围
                // 扫、每页全表扫 system_setting。
                let rows = match &cursor {
                    None => {
                        sqlx::query(&ph(
                            "SELECT setting_key, setting_value, updated_at FROM system_setting WHERE substr(setting_key, 1, 25) <> '__group_rename_pending__:' AND setting_key <> '__group_rename_mutex__' AND setting_key NOT IN ('default_max_concurrent_sessions', 'default_max_bound_devices', 'single_ip_token_limit', 'ticket_ttl_sec') ORDER BY setting_key ASC LIMIT 1000",
                            self.dialect,
                        ))
                        .fetch_all(&mut **snapshot)
                        .await?
                    }
                    Some(after) => {
                        sqlx::query(&ph(
                            "SELECT setting_key, setting_value, updated_at FROM system_setting WHERE substr(setting_key, 1, 25) <> '__group_rename_pending__:' AND setting_key <> '__group_rename_mutex__' AND setting_key NOT IN ('default_max_concurrent_sessions', 'default_max_bound_devices', 'single_ip_token_limit', 'ticket_ttl_sec') AND setting_key > ? ORDER BY setting_key ASC LIMIT 1000",
                            self.dialect,
                        ))
                        .bind(after.clone())
                        .fetch_all(&mut **snapshot)
                        .await?
                    }
                };
                if rows.is_empty() {
                    break;
                }
                for r in &rows {
                    let key: String = r.try_get("setting_key")?;
                    cursor = Some(key.clone());
                    let value = r_string(r, "setting_value")?;
                    out.push(SystemSetting {
                        key,
                        value: serde_json::from_str(&value)
                            .unwrap_or(serde_json::Value::Null),
                        updated_at: r_ts(r, "updated_at")?,
                    });
                }
                if rows.len() < 1000 {
                    break;
                }
            }
            Ok::<Vec<SystemSetting>, anyhow::Error>(out)
        }
        .await;
        self.end_read_snapshot(snapshot).await;
        result
    }

    pub async fn list_settings(&self) -> anyhow::Result<Vec<SystemSetting>> {
        // B42-L20：游标分页全量（load_all_settings 已
        // SQL 层过滤内部/退役键），不再 1000 截断。
        self.load_all_settings().await
    }
}
