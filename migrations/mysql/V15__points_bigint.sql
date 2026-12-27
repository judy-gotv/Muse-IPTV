-- V15: v0.1.26 积分列扩宽 BIGINT（审计中 15）。
-- points_balance / point_charge.amount 原为 INT(32 位)，
-- 约 215 次满额(1000 万)分发即溢出；扩到 BIGINT 与 store 的
-- i64 运算口径一致。Store::apply_v15 先查列类型、已是 BIGINT
-- 则跳过（半迁移重跑不重复 MODIFY 重建表），本文件为同语义
-- 的静态版。

ALTER TABLE app_user MODIFY points_balance BIGINT NOT NULL DEFAULT 0;
ALTER TABLE point_charge MODIFY amount BIGINT NOT NULL;
