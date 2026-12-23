<#1>
CREATE TABLE IF NOT EXISTS auth_authhk_mfa10_totp (
    usr_id INT UNSIGNED NOT NULL,
    ciphertext VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    last_counter BIGINT UNSIGNED NOT NULL,
    enrolled_at BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (usr_id)
) ENGINE=InnoDB;
