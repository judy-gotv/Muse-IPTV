-- V13: v0.1.17 存储层：迁移版本表、同步认领字段、缺失索引。
-- 版本化迁移（Store::migrate）：本文件只由版本化流程执行一次；
-- MySQL 没有 CREATE INDEX IF NOT EXISTS，重复执行会报 Duplicate key name，
-- 由 schema_migrations 保证不重跑。

CREATE TABLE IF NOT EXISTS schema_migrations (
    version BIGINT PRIMARY KEY,
    applied_at BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

ALTER TABLE playlist_source ADD COLUMN sync_claim_token VARCHAR(64);
ALTER TABLE playlist_source ADD COLUMN sync_claimed_at BIGINT;
ALTER TABLE epg_source ADD COLUMN sync_claim_token VARCHAR(64);
ALTER TABLE epg_source ADD COLUMN sync_claimed_at BIGINT;

CREATE INDEX idx_audit_log_created_at ON audit_log(created_at);
CREATE INDEX idx_channel_status_vis_weight ON channel(status, visibility, sort_weight DESC, id ASC);
CREATE INDEX idx_playback_session_status_started ON playback_session(status, started_at);

-- V9/V1 的 VARCHAR(4096) JSON 列改 TEXT（超 4096 字节的 JSON 会被截断）。
-- TEXT 列不能带字面量 DEFAULT；下述列的 INSERT 均显式绑定值，故去掉 DEFAULT。
-- sync_diff.diff_json 在 V9 已是 TEXT，此处 MODIFY 为空操作，仅作显式确认。
ALTER TABLE sync_diff MODIFY diff_json TEXT NOT NULL;
ALTER TABLE playlist_source MODIFY http_headers TEXT NOT NULL;
ALTER TABLE playback_event MODIFY detail TEXT NOT NULL;
ALTER TABLE user_token MODIFY allowed_groups TEXT NOT NULL;
ALTER TABLE user_token MODIFY denied_channels TEXT NOT NULL;
ALTER TABLE user_token MODIFY features TEXT NOT NULL;
-- plan.channel_groups 刻意不动：plan INSERT 省略该列、依赖 DEFAULT '[]'，
-- TEXT 列在旧版 MySQL 上不能带字面量 DEFAULT，改了会断 plan 创建。
