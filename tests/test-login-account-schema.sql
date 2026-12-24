-- ILIAS 10.2, read-only. Validate the real account query without reading
-- or displaying any stored password, hash, salt, factor or user record.
-- Run in the ILIAS client database.
SELECT IF(COUNT(DISTINCT COLUMN_NAME) = 7, 'OK', 'ECHEC') AS mfa10_account_columns
FROM information_schema.COLUMNS
WHERE TABLE_SCHEMA = DATABASE()
  AND TABLE_NAME = 'usr_data'
  AND COLUMN_NAME IN ('usr_id','login','passwd','passwd_enc_type','passwd_salt','active','auth_mode');

SELECT COLUMN_NAME
FROM information_schema.COLUMNS
WHERE TABLE_SCHEMA = DATABASE()
  AND TABLE_NAME = 'usr_data'
  AND COLUMN_NAME IN ('passwd_type','passwd_enc_type','passwd_salt')
ORDER BY COLUMN_NAME;

-- PREPARE validates the actual projection; do NOT execute the statement.
PREPARE mfa10_account_schema_check FROM
    'SELECT login, passwd, passwd_enc_type, passwd_salt, active, auth_mode FROM usr_data WHERE usr_id = ?';
DEALLOCATE PREPARE mfa10_account_schema_check;
