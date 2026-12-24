-- Isolated qualification of SqlLoginAttemptLimiter on MariaDB.
-- No permanent table, user or existing factor is modified.
CREATE TEMPORARY TABLE mfa_login_attempt_fixture (
    usr_id INT UNSIGNED NOT NULL,
    window_start BIGINT UNSIGNED NOT NULL,
    attempts INT UNSIGNED NOT NULL,
    PRIMARY KEY (usr_id)
) ENGINE=InnoDB;

SET @uid = 100, @now = 1234567890, @cutoff = 1234567890 - 300, @limit = 5;
PREPARE ensure_row FROM
    'INSERT INTO mfa_login_attempt_fixture (usr_id, window_start, attempts)
     VALUES (?, ?, 0) ON DUPLICATE KEY UPDATE usr_id = usr_id';
PREPARE reserve_attempt FROM
    'UPDATE mfa_login_attempt_fixture
     SET attempts = CASE WHEN window_start <= ? THEN 1 ELSE attempts + 1 END,
         window_start = CASE WHEN window_start <= ? THEN ? ELSE window_start END
     WHERE usr_id = ? AND window_start <= ?
       AND (window_start <= ? OR attempts < ?)';
EXECUTE ensure_row USING @uid, @now;
EXECUTE reserve_attempt USING @cutoff, @cutoff, @now, @uid, @now, @cutoff, @limit;
SET @r1 = ROW_COUNT();
EXECUTE ensure_row USING @uid, @now;
EXECUTE reserve_attempt USING @cutoff, @cutoff, @now, @uid, @now, @cutoff, @limit;
SET @r2 = ROW_COUNT();
EXECUTE ensure_row USING @uid, @now;
EXECUTE reserve_attempt USING @cutoff, @cutoff, @now, @uid, @now, @cutoff, @limit;
SET @r3 = ROW_COUNT();
EXECUTE ensure_row USING @uid, @now;
EXECUTE reserve_attempt USING @cutoff, @cutoff, @now, @uid, @now, @cutoff, @limit;
SET @r4 = ROW_COUNT();
EXECUTE ensure_row USING @uid, @now;
EXECUTE reserve_attempt USING @cutoff, @cutoff, @now, @uid, @now, @cutoff, @limit;
SET @r5 = ROW_COUNT();
EXECUTE ensure_row USING @uid, @now;
EXECUTE reserve_attempt USING @cutoff, @cutoff, @now, @uid, @now, @cutoff, @limit;
SET @r6 = ROW_COUNT();
SELECT IF(@r1=1 AND @r2=1 AND @r3=1 AND @r4=1 AND @r5=1 AND @r6=0,
    'OK', 'ECHEC') AS cinq_essais_puis_blocage;
SELECT IF(attempts=5, 'OK', 'ECHEC') AS compteur_non_reinitialise
FROM mfa_login_attempt_fixture WHERE usr_id=@uid;

SET @uid = 101;
EXECUTE ensure_row USING @uid, @now;
EXECUTE reserve_attempt USING @cutoff, @cutoff, @now, @uid, @now, @cutoff, @limit;
SET @r = ROW_COUNT();
SELECT IF(@r=1, 'OK', 'ECHEC') AS autre_compte_independant;

SET @uid = 100, @now = 1234567890 + 300, @cutoff = 1234567890;
EXECUTE ensure_row USING @uid, @now;
EXECUTE reserve_attempt USING @cutoff, @cutoff, @now, @uid, @now, @cutoff, @limit;
SET @r = ROW_COUNT();
SELECT IF(@r=1 AND attempts=1 AND window_start=@now, 'OK', 'ECHEC') AS nouvelle_fenetre
FROM mfa_login_attempt_fixture WHERE usr_id=@uid;

SET @now = 1234567890, @cutoff = 1234567890 - 300;
EXECUTE ensure_row USING @uid, @now;
EXECUTE reserve_attempt USING @cutoff, @cutoff, @now, @uid, @now, @cutoff, @limit;
SET @r = ROW_COUNT();
SELECT IF(@r=0, 'OK', 'ECHEC') AS horloge_en_arriere_refusee;

DEALLOCATE PREPARE reserve_attempt;
DEALLOCATE PREPARE ensure_row;
DROP TEMPORARY TABLE mfa_login_attempt_fixture;
