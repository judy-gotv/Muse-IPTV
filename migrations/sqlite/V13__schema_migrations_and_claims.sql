-- V13: v0.1.17 存储层：迁移版本表、同步认领字段、缺失索引。
-- 版本化迁移（Store::migrate）：本文件只由版本化流程执行一次；
-- SQLite 没有 ADD COLUMN IF NOT EXISTS，重复执行会报 duplicate column，
-- 由 schema_migrations 保证不重跑。

CREATE TABLE IF NOT EXISTS schema_migrations (
    version BIGINT PRIMARY KEY,
    applied_at BIGINT NOT NULL
);

ALTER TABLE playlist_source ADD COLUMN sync_claim_token VARCHAR(64);
ALTER TABLE playlist_source ADD COLUMN sync_claimed_at BIGINT;
ALTER TABLE epg_source ADD COLUMN sync_claim_token VARCHAR(64);
ALTER TABLE epg_source ADD COLUMN sync_claimed_at BIGINT;

CREATE INDEX IF NOT EXISTS idx_audit_log_created_at ON audit_log(created_at);
CREATE INDEX IF NOT EXISTS idx_channel_status_vis_weight ON channel(status, visibility, sort_weight DESC, id ASC);
CREATE INDEX IF NOT EXISTS idx_playback_session_status_started ON playback_session(status, started_at);
