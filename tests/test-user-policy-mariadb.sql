-- SQL fixture: ONLY temporary tables with distinct names, no user data.
-- MariaDB/MySQL. The write statements mirror SqlUserPolicyStore and the
-- factor adapter, with test table names and literal synthetic values.
DROP TEMPORARY TABLE IF EXISTS mfa060_policy_test, mfa060_factor_test;
CREATE TEMPORARY TABLE mfa060_factor_test (usr_id INT UNSIGNED PRIMARY KEY) ENGINE=InnoDB;
CREATE TEMPORARY TABLE mfa060_policy_test (
 usr_id INT UNSIGNED PRIMARY KEY, mfa_required TINYINT UNSIGNED NOT NULL,
 revision CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 changed_at BIGINT UNSIGNED NOT NULL, changed_by INT UNSIGNED NOT NULL
) ENGINE=InnoDB;

SET @first = REPEAT('a',64), @second = REPEAT('b',64), @third = REPEAT('c',64);
INSERT INTO mfa060_factor_test VALUES (101);

INSERT INTO mfa060_policy_test (usr_id,mfa_required,revision,changed_at,changed_by)
 SELECT f.usr_id,1,@first,1000,6 FROM mfa060_factor_test f WHERE f.usr_id=102
 ON DUPLICATE KEY UPDATE usr_id=mfa060_policy_test.usr_id;
SELECT IF(COUNT(*)=0,'OK','ECHEC') AS refuse_sans_facteur FROM mfa060_policy_test;

INSERT INTO mfa060_policy_test (usr_id,mfa_required,revision,changed_at,changed_by)
 SELECT f.usr_id,1,@first,1000,6 FROM mfa060_factor_test f WHERE f.usr_id=101
 ON DUPLICATE KEY UPDATE usr_id=mfa060_policy_test.usr_id;
SELECT IF(COUNT(*)=1,'OK','ECHEC') AS activation
 FROM mfa060_policy_test WHERE usr_id=101 AND mfa_required=1 AND revision=@first;

INSERT INTO mfa060_policy_test (usr_id,mfa_required,revision,changed_at,changed_by)
 SELECT f.usr_id,1,@second,1001,6 FROM mfa060_factor_test f WHERE f.usr_id=101
 ON DUPLICATE KEY UPDATE usr_id=mfa060_policy_test.usr_id;
SELECT IF(COUNT(*)=1,'OK','ECHEC') AS insertion_concurrente_non_ecrasante
 FROM mfa060_policy_test WHERE usr_id=101 AND revision=@first;

DELETE f FROM mfa060_factor_test f LEFT JOIN mfa060_policy_test p
 ON p.usr_id=f.usr_id WHERE f.usr_id=101 AND (p.usr_id IS NULL OR p.mfa_required=0);
SELECT IF(COUNT(*)=1,'OK','ECHEC') AS facteur_requis_non_supprimable
 FROM mfa060_factor_test WHERE usr_id=101;

UPDATE mfa060_policy_test p SET p.mfa_required=0,p.revision=@second,p.changed_at=1002,p.changed_by=6
 WHERE p.usr_id=101 AND p.revision=@first AND p.mfa_required=1;
SELECT IF(COUNT(*)=1,'OK','ECHEC') AS desactivation_et_revision
 FROM mfa060_policy_test WHERE usr_id=101 AND mfa_required=0 AND revision=@second;

UPDATE mfa060_policy_test p INNER JOIN mfa060_factor_test f ON f.usr_id=p.usr_id
 SET p.mfa_required=1,p.revision=@third,p.changed_at=1003,p.changed_by=6
 WHERE p.usr_id=101 AND p.revision=@first AND p.mfa_required=0;
SELECT IF(COUNT(*)=1,'OK','ECHEC') AS formulaire_obsolete_refuse
 FROM mfa060_policy_test WHERE usr_id=101 AND mfa_required=0 AND revision=@second;

DELETE f FROM mfa060_factor_test f LEFT JOIN mfa060_policy_test p
 ON p.usr_id=f.usr_id WHERE f.usr_id=101 AND (p.usr_id IS NULL OR p.mfa_required=0);
SELECT IF(COUNT(*)=0,'OK','ECHEC') AS suppression_apres_desactivation FROM mfa060_factor_test;

UPDATE mfa060_policy_test p INNER JOIN mfa060_factor_test f ON f.usr_id=p.usr_id
 SET p.mfa_required=1,p.revision=@third,p.changed_at=1004,p.changed_by=6
 WHERE p.usr_id=101 AND p.revision=@second AND p.mfa_required=0;
SELECT IF(COUNT(*)=1,'OK','ECHEC') AS reactivation_sans_facteur_refusee
 FROM mfa060_policy_test WHERE usr_id=101 AND mfa_required=0 AND revision=@second;

INSERT INTO mfa060_factor_test VALUES (101),(102);
UPDATE mfa060_policy_test p INNER JOIN mfa060_factor_test f ON f.usr_id=p.usr_id
 SET p.mfa_required=1,p.revision=@third,p.changed_at=1005,p.changed_by=6
 WHERE p.usr_id=101 AND p.revision=@second AND p.mfa_required=0;
SELECT IF(COUNT(*)=1,'OK','ECHEC') AS reactivation_nouvelle_revision
 FROM mfa060_policy_test WHERE usr_id=101 AND mfa_required=1 AND revision=@third;
SELECT IF(COUNT(*)=0,'OK','ECHEC') AS autre_compte_independant
 FROM mfa060_policy_test WHERE usr_id=102;

DROP TEMPORARY TABLE mfa060_policy_test, mfa060_factor_test;
