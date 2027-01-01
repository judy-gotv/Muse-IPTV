//! 文案覆盖（`i18n_override`，开发文档 §12.8 / m22）。
//!
//! 后台改个别文案不必发版：覆盖只作用于指定 key 与 locale，
//! `I18n::t` 先查覆盖再查 FTL。`key` 列在 MySQL 是保留字，
//! SQL 里按方言引用（MySQL 反引号，其余双引号）。
// 作者: Passwd Word

use super::*;

/// `key` 列的方言引用形式。
fn key_col(dialect: Dialect) -> &'static str {
    match dialect {
        Dialect::MySql => "`key`",
        _ => "\"key\"",
    }
}

fn row_to_override(r: &AnyRow) -> anyhow::Result<iptv_dto::I18nOverride> {
    Ok(iptv_dto::I18nOverride {
        id: r_i64(r, "id")?,
        locale: r_string(r, "locale")?,
        // 列名本身就是 `key`（引用形式只出现在 SQL 文本里，见 key_col）。
        key: r_string(r, "key")?,
        value: r_string(r, "value")?,
        updated_at: r_ts(r, "updated_at")?,
    })
}

impl Store {
    /// 全表读出（API 启动装入进程内覆盖表、后台列表页用）。
    pub async fn list_i18n_overrides(&self) -> anyhow::Result<Vec<iptv_dto::I18nOverride>> {
        // B42-L20：(locale, key, id) 游标分页全量，
        // 不再 10000 截断（覆盖表装载缺项静默失效）。
        // B44-L7：分页走只读快照不漏行/重复。
        let mut snapshot = self.begin_read_snapshot().await?;
        let result = self.list_i18n_overrides_snapshot(&mut snapshot).await;
        self.end_read_snapshot(snapshot).await;
        result
    }

    async fn list_i18n_overrides_snapshot(
        &self,
        snapshot: &mut ConnGuard,
    ) -> anyhow::Result<Vec<iptv_dto::I18nOverride>> {
        let kc = key_col(self.dialect);
        let mut out = Vec::new();
        let mut after: Option<(String, String, i64)> = None;
        loop {
            let rows = match &after {
                None => {
                    sqlx::query(&format!(
                        "SELECT id, locale, {kc}, value, updated_at FROM i18n_override ORDER BY locale ASC, {kc} ASC, id ASC LIMIT 1000"
                    ))
                    .fetch_all(&mut ***snapshot)
                    .await?
                }
                Some((locale, key, id)) => {
                    sqlx::query(&ph(
                        &format!(
                            "SELECT id, locale, {kc}, value, updated_at FROM i18n_override WHERE locale > ? OR (locale = ? AND {kc} > ?) OR (locale = ? AND {kc} = ? AND id > ?) ORDER BY locale ASC, {kc} ASC, id ASC LIMIT 1000"
                        ),
                        self.dialect,
                    ))
                    .bind(locale)
                    .bind(locale)
                    .bind(key)
                    .bind(locale)
                    .bind(key)
                    .bind(id)
                    .fetch_all(&mut ***snapshot)
                    .await?
                }
            };
            if rows.is_empty() {
                break;
            }
            for r in &rows {
                let item = row_to_override(r)?;
                after = Some((item.locale.clone(), item.key.clone(), item.id));
                out.push(item);
            }
            if rows.len() < 1000 {
                break;
            }
        }
        Ok(out)
    }

    /// 读库装入 `I18n` 进程内覆盖表用的 Map（key 为 `(locale, key)`）。
    pub async fn i18n_overrides_map(&self) -> anyhow::Result<HashMap<(String, String), String>> {
        let mut map = HashMap::new();
        for o in self.list_i18n_overrides().await? {
            map.insert((o.locale, o.key), o.value);
        }
        Ok(map)
    }

    /// 单条读取（不存在返回 None）。
    pub async fn get_i18n_override(
        &self,
        locale: &str,
        key: &str,
    ) -> anyhow::Result<Option<iptv_dto::I18nOverride>> {
        let kc = key_col(self.dialect);
        let row = sqlx::query(&ph(
            &format!(
                "SELECT id, locale, {kc}, value, updated_at FROM i18n_override WHERE locale = ? AND {kc} = ?"
            ),
            self.dialect,
        ))
        .bind(locale)
        .bind(key)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| row_to_override(&r)).transpose()
    }

    /// 方言原生 upsert（M-E，v0.1.19；与 `set_setting` 同款）。
    /// 旧 UPDATE-then-INSERT 靠 rows_affected 判命中：MySQL 同值
    /// 同秒更新返回 0 会误走 INSERT 撞唯一键 500。
    /// `value` 为空串时调用方应先调 `delete_i18n_override`。
    pub async fn upsert_i18n_override(
        &self,
        locale: &str,
        key: &str,
        value: &str,
    ) -> anyhow::Result<()> {
        let kc = key_col(self.dialect);
        let now = epoch(Utc::now());
        match self.dialect {
            Dialect::MySql => {
                sqlx::query(&ph(
                    &format!(
                        "INSERT INTO i18n_override (locale, {kc}, value, updated_at) VALUES (?, ?, ?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value), updated_at = VALUES(updated_at)"
                    ),
                    self.dialect,
                ))
                .bind(locale)
                .bind(key)
                .bind(value)
                .bind(now)
                .execute(&self.pool)
                .await?;
            }
            _ => {
                sqlx::query(&ph(
                    &format!(
                        "INSERT INTO i18n_override (locale, {kc}, value, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(locale, {kc}) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at"
                    ),
                    self.dialect,
                ))
                .bind(locale)
                .bind(key)
                .bind(value)
                .bind(now)
                .execute(&self.pool)
                .await?;
            }
        }
        Ok(())
    }

    /// 删除单条覆盖（不存在返回 Ok(false)）。
    pub async fn delete_i18n_override(&self, locale: &str, key: &str) -> anyhow::Result<bool> {
        let kc = key_col(self.dialect);
        let n = sqlx::query(&ph(
            &format!("DELETE FROM i18n_override WHERE locale = ? AND {kc} = ?"),
            self.dialect,
        ))
        .bind(locale)
        .bind(key)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(n > 0)
    }
}
