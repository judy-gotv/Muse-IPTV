-- V15: v0.1.26 积分列扩宽 BIGINT（审计中 15）。
-- points_balance / point_charge.amount 原为 INTEGER(32 位)，
-- 约 215 次满额(1000 万)分发即溢出；扩到 BIGINT 与 store 的
-- i64 运算口径一致。Store::apply_v15 先查列类型、已是 BIGINT
-- 则跳过（半迁移重跑不重复重建表），本文件为同语义的静态版。

ALTER TABLE app_user ALTER COLUMN points_balance TYPE BIGINT;
ALTER TABLE point_charge ALTER COLUMN amount TYPE BIGINT;
