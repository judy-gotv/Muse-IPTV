-- V10: 积分系统（v0.1.11）。与 sqlite 版同语义，见该文件注释。
-- MySQL 的 TEXT 列不能直接 UNIQUE，scope_key 用 VARCHAR(255)
--（session:<uid> 约 40 字符，tk:<id>:ch:<id>:exp:<ts> 约 35 字符）。
ALTER TABLE app_user ADD COLUMN points_balance INT NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS point_charge (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    scope_key VARCHAR(255) NOT NULL UNIQUE,
    user_id BIGINT NOT NULL,
    amount INT NOT NULL,
    created_at BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
