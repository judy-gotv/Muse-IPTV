//! 积分（v0.1.11，扣费时机 A：首个分片扣费）。
//!
//! 扣费流程（`charge_first_segment` 的三步，全部单条语句、凭
//! `rows_affected` 判定，不依赖事务与方言专属 UPSERT）：
//! 1. 占位：`INSERT ... SELECT ... WHERE NOT EXISTS` 往 `point_charge`
//!    写一行（`scope_key` 唯一）；命中 0 行 = 该路已扣过，直接放行。
//! 2. 扣减：`UPDATE app_user SET points_balance = points_balance - ?
//!    WHERE id = ? AND points_balance >= ?`；命中 0 行 = 余额不足。
//! 3. 扣减失败时删占位行（本路尚未真正扣费，下次重试仍可扣），
//!    调用方断流并报 `InsufficientPoints`。
//!    顺序是先占位后扣减（反过来先扣减再占位，崩溃窗口里会丢点而不留
//!    凭据；先占位的崩溃窗口最多只会多放行一路，不丢用户点数）。
// 作者: Passwd Word

use super::*;

impl Store {
    /// 占位：该 `scope_key` 未扣过时写一行并返回 true；已存在返回 false。
    /// `scope_key`：会话模式 `session:<session_uid>`；Token 模式
    /// `tk:<token_id>:ch:<channel_id>:exp:<exp>`（同一组签名地址算一路）。
    pub async fn claim_point_charge(
        &self,
        scope_key: &str,
        user_id: i64,
        amount: i64,
    ) -> anyhow::Result<bool> {
        let now = Utc::now();
        let n = sqlx::query(&ph(
            "INSERT INTO point_charge (scope_key, user_id, amount, created_at) SELECT ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM point_charge WHERE scope_key = ?)",
            self.dialect,
        ))
        .bind(scope_key)
        .bind(user_id)
        .bind(amount)
        .bind(epoch(now))
        .bind(scope_key)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(n > 0)
    }

    /// 删占位行（扣减失败时调用：本路尚未扣费，下次重试仍可扣）。
    pub async fn release_point_charge(&self, scope_key: &str) -> anyhow::Result<()> {
        sqlx::query(&ph(
            "DELETE FROM point_charge WHERE scope_key = ?",
            self.dialect,
        ))
        .bind(scope_key)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// 原子扣减：余额够时减 `amount` 并返回 true；余额不足返回 false
    ///（不扣、不透支）。`amount <= 0` 时不写库，直接返回 true。
    pub async fn deduct_points(&self, user_id: i64, amount: i64) -> anyhow::Result<bool> {
        if amount <= 0 {
            return Ok(true);
        }
        let n = sqlx::query(&ph(
            "UPDATE app_user SET points_balance = points_balance - ? WHERE id = ? AND points_balance >= ?",
            self.dialect,
        ))
        .bind(amount)
        .bind(user_id)
        .bind(amount)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(n > 0)
    }

    /// 批量分发：给全部用户各加 `amount` 点，返回受影响用户数。
    /// 调用方保证 `amount > 0`（见 admin handler 的校验）。
    pub async fn distribute_points(&self, amount: i64) -> anyhow::Result<u64> {
        let n = sqlx::query(&ph(
            "UPDATE app_user SET points_balance = points_balance + ?",
            self.dialect,
        ))
        .bind(amount)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(n)
    }
}
