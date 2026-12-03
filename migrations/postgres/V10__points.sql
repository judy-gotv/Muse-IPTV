-- V10: 积分系统（v0.1.11）。与 sqlite 版同语义，见该文件注释。
ALTER TABLE app_user ADD COLUMN points_balance INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS point_charge (
    id BIGSERIAL PRIMARY KEY,
    scope_key TEXT NOT NULL UNIQUE,
    user_id BIGINT NOT NULL,
    amount INTEGER NOT NULL,
    created_at BIGINT NOT NULL
);
