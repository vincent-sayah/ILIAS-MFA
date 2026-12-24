-- Disposable temporary fixtures ONLY. Safe against existing ILIAS tables.
CREATE TEMPORARY TABLE mfa61_fixture_policy (
 usr_id INT UNSIGNED PRIMARY KEY, mfa_required TINYINT UNSIGNED NOT NULL,
 revision CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 changed_at BIGINT UNSIGNED NOT NULL, changed_by INT UNSIGNED NOT NULL
) ENGINE=InnoDB;
CREATE TEMPORARY TABLE mfa61_fixture_factor (
 usr_id INT UNSIGNED PRIMARY KEY, ciphertext VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 last_counter BIGINT UNSIGNED NOT NULL, enrolled_at BIGINT UNSIGNED NOT NULL
) ENGINE=InnoDB;
CREATE TEMPORARY TABLE mfa61_fixture_challenge (
 usr_id INT UNSIGNED PRIMARY KEY, session_binding CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 lease CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL, state_blob VARCHAR(2048) NOT NULL
) ENGINE=InnoDB;
INSERT INTO mfa61_fixture_policy VALUES (101,1,REPEAT('a',64),1,99);
INSERT INTO mfa61_fixture_factor VALUES (101,'old-fixture',30,1);
ALTER TABLE mfa61_fixture_policy ADD COLUMN IF NOT EXISTS setup_allowed TINYINT UNSIGNED NOT NULL DEFAULT 0;
ALTER TABLE mfa61_fixture_factor ADD COLUMN IF NOT EXISTS recovery_hashes VARCHAR(1024) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '';
SELECT IF((SELECT setup_allowed FROM mfa61_fixture_policy WHERE usr_id=101)=0 AND
 (SELECT recovery_hashes FROM mfa61_fixture_factor WHERE usr_id=101)='','OK','ECHEC') AS migration_conserve_facteur;
SELECT IF(@@session.autocommit=1 AND @@session.in_transaction=0,'OK','ECHEC') AS session_initiale;
START TRANSACTION READ WRITE;
SELECT IF(@@session.autocommit=1 AND @@session.in_transaction=1,'OK','ECHEC') AS transaction_active;
UPDATE mfa61_fixture_policy SET setup_allowed=1,revision=REPEAT('b',64) WHERE usr_id=101 AND revision=REPEAT('a',64);
DELETE FROM mfa61_fixture_factor WHERE usr_id=101 AND ciphertext='old-fixture';
ROLLBACK AND NO CHAIN NO RELEASE;
SELECT IF(@@session.autocommit=1 AND @@session.in_transaction=0,'OK','ECHEC') AS session_apres_rollback;
SELECT IF((SELECT setup_allowed FROM mfa61_fixture_policy WHERE usr_id=101)=0 AND
 (SELECT COUNT(*) FROM mfa61_fixture_factor WHERE usr_id=101)=1,'OK','ECHEC') AS rollback_reset;
START TRANSACTION READ WRITE;
UPDATE mfa61_fixture_policy SET setup_allowed=1,revision=REPEAT('b',64) WHERE usr_id=101 AND revision=REPEAT('a',64);
DELETE FROM mfa61_fixture_factor WHERE usr_id=101 AND ciphertext='old-fixture';
COMMIT AND NO CHAIN NO RELEASE;
SELECT IF(@@session.autocommit=1 AND @@session.in_transaction=0,'OK','ECHEC') AS session_apres_commit;
SELECT IF((SELECT mfa_required=1 AND setup_allowed=1 FROM mfa61_fixture_policy WHERE usr_id=101)=1 AND
 (SELECT COUNT(*) FROM mfa61_fixture_factor WHERE usr_id=101)=0,'OK','ECHEC') AS reset_mfa_conserve;
INSERT INTO mfa61_fixture_challenge VALUES(101,REPEAT('c',64),REPEAT('d',64),'');
START TRANSACTION READ WRITE;
SELECT mfa_required,revision,setup_allowed FROM mfa61_fixture_policy WHERE usr_id=101 FOR UPDATE;
DELETE FROM mfa61_fixture_challenge WHERE usr_id=101 AND session_binding=REPEAT('c',64) AND lease=REPEAT('d',64) AND state_blob='';
INSERT INTO mfa61_fixture_factor (usr_id,ciphertext,last_counter,enrolled_at,recovery_hashes)
 VALUES (101,'new-fixture',33,2,CONCAT('["',REPEAT('e',64),'"]'));
UPDATE mfa61_fixture_policy SET setup_allowed=0,revision=REPEAT('f',64),changed_at=2,changed_by=101
 WHERE usr_id=101 AND revision=REPEAT('b',64) AND mfa_required=1 AND setup_allowed=1;
COMMIT AND NO CHAIN NO RELEASE;
SELECT IF((SELECT mfa_required=1 AND setup_allowed=0 FROM mfa61_fixture_policy WHERE usr_id=101)=1 AND
 (SELECT COUNT(*) FROM mfa61_fixture_challenge WHERE usr_id=101)=0,'OK','ECHEC') AS confirmation_consomme_autorisation;
UPDATE mfa61_fixture_factor SET recovery_hashes='[]' WHERE usr_id=101 AND ciphertext='new-fixture'
 AND recovery_hashes=CONCAT('["',REPEAT('e',64),'"]');
SELECT IF(ROW_COUNT()=1,'OK','ECHEC') AS code_consomme;
UPDATE mfa61_fixture_factor SET recovery_hashes='[]' WHERE usr_id=101 AND ciphertext='new-fixture'
 AND recovery_hashes=CONCAT('["',REPEAT('e',64),'"]');
SELECT IF(ROW_COUNT()=0,'OK','ECHEC') AS rejeu_refuse;
DROP TEMPORARY TABLE mfa61_fixture_challenge,mfa61_fixture_factor,mfa61_fixture_policy;
