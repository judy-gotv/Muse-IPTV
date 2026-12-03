-- V11: 积分设置种子补发（v0.1.12）。
-- V10 只加了 points_balance 列与 point_charge 表，漏了把
-- default_registration_points / points_cost_per_playback 写进 V2 种子，
-- 导致 audit_and_settings 测试失败（V2 种子须与 default_settings()
-- 逐项一致）。已跑过 V2 的存量库由本迁移补发（INSERT OR IGNORE，
-- 幂等，不覆盖已改过的值）；新库由 V2 直接种下，V11 为空操作。
INSERT OR IGNORE INTO system_setting (setting_key, setting_value, updated_at) VALUES ('default_registration_points', '500', 0);
INSERT OR IGNORE INTO system_setting (setting_key, setting_value, updated_at) VALUES ('points_cost_per_playback', '1', 0);
