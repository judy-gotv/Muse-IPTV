-- V11: 积分设置种子补发（v0.1.12）。与 sqlite 版同语义，见该文件注释。
INSERT IGNORE INTO system_setting (setting_key, setting_value, updated_at) VALUES ('default_registration_points', '500', 0);
INSERT IGNORE INTO system_setting (setting_key, setting_value, updated_at) VALUES ('points_cost_per_playback', '1', 0);
