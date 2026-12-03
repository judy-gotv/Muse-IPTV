-- V10: 积分系统（v0.1.11）。
-- `app_user.points_balance`：用户积分余额（INTEGER 点数）；存量行
-- 保持 0，不做回填（只有新注册按 `default_registration_points`
-- 设置发分；管理员后台建用户默认 0，除非明确设置）。
-- `point_charge`：首个分片扣费的去重凭据——每路播放只扣一次：
-- `scope_key` 为 `session:<session_uid>`（会话模式）或
-- `tk:<token_id>:ch:<channel_id>:exp:<exp>`（Token 模式，订阅
-- M3U 经第三方播放器）；先占位再扣减，占位成功才扣，扣减失败
-- （余额不足）时删占位行并断流；占位用
-- `INSERT ... SELECT ... WHERE NOT EXISTS`（三方言通用写法，
-- 命中 0 行即已扣过，不重复扣）。
ALTER TABLE app_user ADD COLUMN points_balance INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS point_charge (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scope_key TEXT NOT NULL UNIQUE,
    user_id BIGINT NOT NULL,
    amount INTEGER NOT NULL,
    created_at BIGINT NOT NULL
);
