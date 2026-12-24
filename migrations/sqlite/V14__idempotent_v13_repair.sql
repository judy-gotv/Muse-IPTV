-- V14: v0.1.18 存储层：H1 播放凭据版本列 + 幂等修复半迁移的 V13。
-- SQLite 没有 ADD COLUMN IF NOT EXISTS：列级修复在 Rust 里做
-- （Store::repair_v14，按列存在性检测后补加）；本文件只放 SQLite
-- 支持的 IF NOT EXISTS 索引（V13 的 3 个索引，缺失才建）。
-- H1 列 play_credential_version 由 repair_v14 加（与并行实现的 H1
-- 共用本列，改密/重置/logout-all 时递增，旧播放签名随即失效）。

CREATE INDEX IF NOT EXISTS idx_audit_log_created_at ON audit_log(created_at);
CREATE INDEX IF NOT EXISTS idx_channel_status_vis_weight ON channel(status, visibility, sort_weight DESC, id ASC);
CREATE INDEX IF NOT EXISTS idx_playback_session_status_started ON playback_session(status, started_at);
