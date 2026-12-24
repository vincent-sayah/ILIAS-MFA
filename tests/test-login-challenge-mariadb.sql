-- Disposable fixture for the atomic challenge lease. Only temporary tables.
DROP TEMPORARY TABLE IF EXISTS mfa_login_chal_fixture;
CREATE TEMPORARY TABLE mfa_login_chal_fixture (
    usr_id INT UNSIGNED PRIMARY KEY,
    session_binding CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    lease CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    state_blob VARCHAR(2048) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
) ENGINE=InnoDB;
SET @sid = REPEAT('a',64), @other_sid = REPEAT('b',64);
SET @lease = REPEAT('c',64), @claimed = REPEAT('d',64), @new_lease = REPEAT('e',64);
INSERT INTO mfa_login_chal_fixture VALUES (991,@sid,@lease,'{"attempts":0}');
UPDATE mfa_login_chal_fixture SET lease=@claimed,state_blob=''
 WHERE usr_id=991 AND session_binding=@other_sid AND lease=@lease;
SET @other_refused = ROW_COUNT()=0;
UPDATE mfa_login_chal_fixture SET lease=@claimed,state_blob=''
 WHERE usr_id=991 AND session_binding=@sid AND lease=@lease;
SET @first = ROW_COUNT()=1;
UPDATE mfa_login_chal_fixture SET lease=@new_lease,state_blob=''
 WHERE usr_id=991 AND session_binding=@sid AND lease=@lease;
SELECT IF(@other_refused AND @first AND ROW_COUNT()=0,'OK','ECHEC') AS claim_unique_et_session;
UPDATE mfa_login_chal_fixture SET state_blob='{"attempts":1}',lease=@new_lease
 WHERE usr_id=991 AND session_binding=@sid AND lease=@claimed;
SET @retry = ROW_COUNT()=1;
DELETE FROM mfa_login_chal_fixture WHERE usr_id=991 AND session_binding=@sid AND lease=@claimed;
SELECT IF(@retry AND ROW_COUNT()=0,'OK','ECHEC') AS ancien_claim_inutilisable;
INSERT INTO mfa_login_chal_fixture VALUES (991,@other_sid,@lease,'{"attempts":0}')
 ON DUPLICATE KEY UPDATE session_binding=VALUES(session_binding),lease=VALUES(lease),state_blob=VALUES(state_blob);
UPDATE mfa_login_chal_fixture SET state_blob='old',lease=@claimed
 WHERE usr_id=991 AND session_binding=@sid AND lease=@new_lease;
SELECT IF(ROW_COUNT()=0,'OK','ECHEC') AS nouvelle_connexion_remplace_ancienne;
UPDATE mfa_login_chal_fixture SET lease=@claimed,state_blob=''
 WHERE usr_id=991 AND session_binding=@other_sid AND lease=@lease;
SET @reserved = ROW_COUNT()=1;
DELETE FROM mfa_login_chal_fixture WHERE usr_id=991 AND session_binding=@other_sid AND lease=@claimed;
SET @consumed = ROW_COUNT()=1;
DELETE FROM mfa_login_chal_fixture WHERE usr_id=991 AND session_binding=@other_sid AND lease=@claimed;
SELECT IF(@reserved AND @consumed AND ROW_COUNT()=0,'OK','ECHEC') AS consommation_unique;
DROP TEMPORARY TABLE mfa_login_chal_fixture;
