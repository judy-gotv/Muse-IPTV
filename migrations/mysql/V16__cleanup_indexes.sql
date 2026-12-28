-- V16: v0.1.27 清理批删索引 + 默认分组唯一（审计 B 中4/低6）。
-- 批删条件此前无可用索引，每批 LIMIT 1000 子查询全表扫描、
-- SQLite 扫描期持写锁。Store::apply_v16 用存在性检测逐个
-- 建索引（MySQL CREATE INDEX 无 IF NOT EXISTS，半迁移重跑
-- 靠检测跳过）；本文件为同语义静态版。
-- 默认分组唯一：SQLite/PG 部分唯一索引；MySQL 无部分索引，
-- apply_v16 改用生成列 is_default_key + 唯一索引。建索引前
-- apply_v16 先把多默认数据收敛为最小 id 一行。

CREATE INDEX idx_epg_program_stop ON epg_program(stop_at);
CREATE INDEX idx_portal_session_expires ON portal_session(expires_at);
CREATE INDEX idx_portal_session_revoked ON portal_session(revoked_at);
CREATE INDEX idx_playback_event_created ON playback_event(created_at);
CREATE INDEX idx_playback_session_status_ended ON playback_session(status, ended_at);
-- 默认分组唯一（生成列版，apply_v16 按存在性执行）：
-- ALTER TABLE channel_group ADD COLUMN is_default_key BIGINT
--   GENERATED ALWAYS AS (CASE WHEN is_default <> 0 THEN 1 ELSE NULL END) STORED;
-- CREATE UNIQUE INDEX uq_channel_group_default ON channel_group(is_default_key);
