-- V12: v0.1.14 账号与订阅 Token 改版。
-- 登录身份改为用户名或邮箱加密码，订阅 Token 只用于获取订阅。
-- 旧 user_token、login_ticket、device_binding 表保留作历史，运行时不再使用。
-- 存量随机订阅 Token 与 SQLite 旧 token_id 可空化由 Store::migrate 的 Rust 步骤完成。

ALTER TABLE app_user ADD COLUMN username VARCHAR(32);
ALTER TABLE app_user ADD COLUMN password_hash TEXT;
ALTER TABLE app_user ADD COLUMN subscription_token VARCHAR(64);
ALTER TABLE app_user ADD COLUMN subscription_token_version BIGINT NOT NULL DEFAULT 1;
ALTER TABLE app_user ADD COLUMN email_normalized VARCHAR(320);

ALTER TABLE portal_session ADD COLUMN user_id BIGINT;
ALTER TABLE playback_session ADD COLUMN user_id BIGINT;
ALTER TABLE playback_session ADD COLUMN client_fingerprint VARCHAR(64);
ALTER TABLE playback_session ADD COLUMN charged_at BIGINT;
ALTER TABLE playback_session ADD COLUMN charged_amount BIGINT NOT NULL DEFAULT 0;
ALTER TABLE playback_event ADD COLUMN user_id BIGINT;
ALTER TABLE portal_session ALTER COLUMN token_id DROP NOT NULL;
ALTER TABLE playback_session ALTER COLUMN token_id DROP NOT NULL;
ALTER TABLE playback_event ALTER COLUMN token_id DROP NOT NULL;

UPDATE app_user SET username = LOWER(TRIM(username)) WHERE username IS NOT NULL;

UPDATE portal_session SET user_id = (SELECT user_id FROM user_token WHERE user_token.id = portal_session.token_id) WHERE user_id IS NULL AND token_id IS NOT NULL;
UPDATE playback_session SET user_id = (SELECT user_id FROM user_token WHERE user_token.id = playback_session.token_id) WHERE user_id IS NULL AND token_id IS NOT NULL;
UPDATE playback_event SET user_id = (SELECT user_id FROM user_token WHERE user_token.id = playback_event.token_id) WHERE user_id IS NULL AND token_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS playback_lease (
    id BIGSERIAL PRIMARY KEY,
    lease_key VARCHAR(128) NOT NULL UNIQUE,
    user_id BIGINT NOT NULL,
    channel_id BIGINT NOT NULL,
    client_fingerprint VARCHAR(64) NOT NULL,
    instance_uid VARCHAR(40) NOT NULL UNIQUE,
    subscription_token_version BIGINT NOT NULL DEFAULT 1,
    status VARCHAR(16) NOT NULL DEFAULT 'active',
    quality VARCHAR(16),
    device_id VARCHAR(64),
    ip_address TEXT,
    user_agent TEXT,
    started_at BIGINT NOT NULL,
    last_activity_at BIGINT NOT NULL,
    ended_at BIGINT,
    charged_at BIGINT,
    charged_amount BIGINT NOT NULL DEFAULT 0,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_app_user_username ON app_user(username);
CREATE UNIQUE INDEX IF NOT EXISTS uq_app_user_subscription_token ON app_user(subscription_token);
CREATE INDEX IF NOT EXISTS idx_portal_session_user ON portal_session(user_id, revoked_at, expires_at);
CREATE INDEX IF NOT EXISTS idx_playback_session_user_status ON playback_session(user_id, status, started_at);
CREATE INDEX IF NOT EXISTS idx_playback_event_user_created ON playback_event(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_playback_lease_user_channel ON playback_lease(user_id, channel_id, status);
CREATE INDEX IF NOT EXISTS idx_playback_lease_activity ON playback_lease(status, last_activity_at);
CREATE INDEX IF NOT EXISTS idx_point_charge_created ON point_charge(created_at);
CREATE INDEX IF NOT EXISTS idx_point_charge_user_created ON point_charge(user_id, created_at);

DELETE FROM system_setting WHERE setting_key IN ('default_max_concurrent_sessions', 'default_max_bound_devices', 'single_ip_token_limit', 'ticket_ttl_sec');
DELETE FROM admin_permission WHERE resource = 'tokens';
