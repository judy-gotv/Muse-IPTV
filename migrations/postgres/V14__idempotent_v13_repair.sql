-- V14: v0.1.18 存储层：H1 播放凭据版本列 + 幂等修复半迁移的 V13。
-- PostgreSQL 支持 ADD COLUMN IF NOT EXISTS 与 CREATE INDEX IF NOT
-- EXISTS，本文件可直接重跑；MySQL/SQLite 的列级修复在 Rust 里做
-- （Store::repair_v14，按列存在性检测后补加，与本文件互为补充，
-- 两边都跑过即无操作）。
-- H1 列 play_credential_version：改密/重置/logout-all 时递增，
-- 旧播放签名随即失效（与并行实现的 H1 共用本列）。

ALTER TABLE app_user ADD COLUMN IF NOT EXISTS play_credential_version BIGINT NOT NULL DEFAULT 1;

ALTER TABLE playlist_source ADD COLUMN IF NOT EXISTS sync_claim_token VARCHAR(64);
ALTER TABLE playlist_source ADD COLUMN IF NOT EXISTS sync_claimed_at BIGINT;
ALTER TABLE epg_source ADD COLUMN IF NOT EXISTS sync_claim_token VARCHAR(64);
ALTER TABLE epg_source ADD COLUMN IF NOT EXISTS sync_claimed_at BIGINT;

CREATE INDEX IF NOT EXISTS idx_audit_log_created_at ON audit_log(created_at);
CREATE INDEX IF NOT EXISTS idx_channel_status_vis_weight ON channel(status, visibility, sort_weight DESC, id ASC);
CREATE INDEX IF NOT EXISTS idx_playback_session_status_started ON playback_session(status, started_at);
