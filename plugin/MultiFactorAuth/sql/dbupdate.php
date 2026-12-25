<#1>
CREATE TABLE IF NOT EXISTS auth_authhk_mfa10_totp (
    usr_id INT UNSIGNED NOT NULL,
    ciphertext VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    last_counter BIGINT UNSIGNED NOT NULL,
    enrolled_at BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (usr_id)
) ENGINE=InnoDB;

<#2>
CREATE TABLE IF NOT EXISTS auth_authhk_mfa10_login_attempt (
    usr_id INT UNSIGNED NOT NULL,
    window_start BIGINT UNSIGNED NOT NULL,
    attempts INT UNSIGNED NOT NULL,
    PRIMARY KEY (usr_id)
) ENGINE=InnoDB;
<#3>
CREATE TABLE IF NOT EXISTS auth_authhk_mfa10_login_chal (
    usr_id INT UNSIGNED NOT NULL,
    session_binding CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    lease CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    state_blob VARCHAR(2048) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    PRIMARY KEY (usr_id)
) ENGINE=InnoDB;

<#4>
CREATE TABLE IF NOT EXISTS auth_authhk_mfa10_policy (
    usr_id INT UNSIGNED NOT NULL,
    mfa_required TINYINT UNSIGNED NOT NULL,
    revision CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    changed_at BIGINT UNSIGNED NOT NULL,
    changed_by INT UNSIGNED NOT NULL,
    PRIMARY KEY (usr_id)
) ENGINE=InnoDB;

<#5>
ALTER TABLE auth_authhk_mfa10_policy ADD COLUMN IF NOT EXISTS setup_allowed TINYINT UNSIGNED NOT NULL DEFAULT 0;

<#6>
ALTER TABLE auth_authhk_mfa10_totp ADD COLUMN IF NOT EXISTS recovery_hashes VARCHAR(1024) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '';

<#7>
CREATE TABLE IF NOT EXISTS auth_authhk_mfa10_audit (
    audit_id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    occurred_at BIGINT UNSIGNED NOT NULL,
    `event` VARCHAR(40) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    usr_id INT UNSIGNED NOT NULL,
    actor_id INT UNSIGNED NOT NULL,
    PRIMARY KEY (audit_id),
    KEY mfa_audit_time (occurred_at, audit_id),
    KEY mfa_audit_user (usr_id, occurred_at, audit_id),
    KEY mfa_audit_event (`event`, occurred_at, audit_id)
) ENGINE=InnoDB;
