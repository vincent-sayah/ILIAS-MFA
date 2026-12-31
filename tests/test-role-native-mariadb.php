<?php
declare(strict_types=1);

// Native ILIAS PDO, exclusively a random disposable schema on the local VM.
if (PHP_SAPI!=='cli' || $argc!==3 || $argv[2]!=='--confirm-isolated-vm'
    || !function_exists('posix_geteuid') || posix_geteuid()!==0) exit(2);
$root = realpath($argv[1]);
if ($root===false || !is_file($root.'/vendor/composer/vendor/autoload.php')) exit(2);
require $root.'/vendor/composer/vendor/autoload.php';
require __DIR__.'/../src/EnrollmentStore.php';
require __DIR__.'/../src/AuditStore.php';
require __DIR__.'/../src/RolePolicyStore.php';

use IliasMfa\RolePolicyStore;
use IliasMfa\EnrollmentStore;
use IliasMfa\AuditStore;

function check090(bool $ok,string $label): void {
    if (!$ok) throw new RuntimeException($label);
    echo 'OK rôle 0.9.0 : '.$label.PHP_EOL;
}
function rejects090(callable $fn): bool {
    try { $fn(); return false; } catch (Throwable $e) { return true; }
}
$DIC = [];
$name = 'mfa090_fixture_'.bin2hex(random_bytes(12));
$created=false; $result=1; $admin=null; $db=null; $stage='connexion';
try {
    $admin = new PDO('mysql:host=localhost;charset=utf8mb4','root','',[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]);
    $admin->exec('CREATE DATABASE `'.$name.'` CHARACTER SET utf8mb4');
    $created=true;
    $db = new ilDBPdoMySQLInnoDB();
    $db->setHost('localhost'); $db->setUsername('root'); $db->setPassword('');
    $db->setDbname($name); $db->setCharset('utf8mb4');
    check090($db->connect()===true,'connexion native');
    $row = $db->fetchAssoc($db->query('SELECT DATABASE() AS db_name'));
    check090(($row['db_name']??null)===$name,'base fictive confirmée');
    $stage='schema fictif';
    $db->manipulate("CREATE TABLE usr_data (usr_id INT UNSIGNED PRIMARY KEY, login VARCHAR(255) NOT NULL, active TINYINT NOT NULL DEFAULT 1, auth_mode VARCHAR(20) NOT NULL DEFAULT 'local') ENGINE=InnoDB");
    $db->manipulate("CREATE TABLE object_data (obj_id INT UNSIGNED PRIMARY KEY,type VARCHAR(8),title VARCHAR(255)) ENGINE=InnoDB");
    $db->manipulate("CREATE TABLE rbac_ua (rol_id INT UNSIGNED,usr_id INT UNSIGNED, PRIMARY KEY (rol_id,usr_id)) ENGINE=InnoDB");
    $db->manipulate("CREATE TABLE settings (module VARCHAR(32),keyword VARCHAR(64),value VARCHAR(255),PRIMARY KEY (module,keyword)) ENGINE=InnoDB");
    $migration=file_get_contents(__DIR__.'/../plugin/MultiFactorAuth/sql/dbupdate.php');
    foreach (preg_split('/<#\d+>/', $migration) as $sql) if (trim($sql)!=='') $db->manipulate(trim($sql));
    $db->manipulate("INSERT INTO settings VALUES ('common','auth_mode','1'),('common','system_role_id','2'),('common','anonymous_user_id','13')");
    $db->manipulate("INSERT INTO object_data VALUES (2,'role','Admin'),(100,'role','Qualification'),(101,'role','Autre'),(102,'role','Grand rôle')");
    $db->manipulate("INSERT INTO usr_data VALUES (6,'rescue',1,'local'),(9,'actor',1,'local'),(13,'anonymous',1,'local'),
        (20,'enrolled',1,'default'),(21,'new',1,'local'),(22,'inactive',0,'local'),(23,'external',1,'ldap'),
        (24,'administrator',1,'local'),(25,'already',1,'local'),(26,'outside',1,'local'),
        (27,'new2',1,'local'),(28,'inconsistent',1,'local'),(29,'disabled',1,'local')");
    $db->manipulate("INSERT INTO rbac_ua VALUES (2,9),(2,24),(100,6),(100,9),(100,13),(100,20),(100,21),
        (100,22),(100,23),(100,24),(100,25),(100,27),(100,28),(100,29),(101,26)");
    $db->manipulate("INSERT INTO ".EnrollmentStore::FACTOR." VALUES (20,'fixture-cipher',123,1000,'fixture-hashes'),(25,'fixture-cipher2',456,1000,'fixture-hashes2'),(29,'fixture-cipher3',789,1000,'fixture-hashes3')");
    $db->manipulate("INSERT INTO ".EnrollmentStore::POLICY." VALUES (25,1,'".str_repeat('a',64)."',1000,9,0),(28,1,'".str_repeat('b',64)."',1000,9,0),(29,0,'".str_repeat('c',64)."',1000,9,0)");
    $store = new RolePolicyStore($db,9,6,2,13);
    $stage='aperçu';
    check090(count($store->roles('Qualification'))===1 && count($store->roles(''))===3,'recherche native du rôle');
    $normal=$store->preview(100,false);
    $m=$normal['members'];
    check090($m[20]['action']==='enable' && $m[29]['action']==='enable' && $m[21]['action']==='no_factor','facteur existant seul par défaut');
    check090($m[6]['action']==='excluded' && $m[9]['action']==='excluded' && $m[13]['action']==='excluded'
        && $m[24]['action']==='excluded','secours, acteur, anonyme et administrateur exclus');
    check090($m[22]['action']==='inactive' && $m[23]['action']==='external' && !isset($m[26]),'inactif, externe et non-membre exclus');
    check090($m[25]['action']==='protected' && $m[28]['action']==='inconsistent','politique existante et incohérence préservées');
    check090(rejects090(fn()=>$store->preview(2,true)),'rôle système refusé');
    $plan=$store->preview(100,true);
    check090($plan['members'][21]['action']==='authorize' && $plan['members'][27]['action']==='authorize','enrôlement explicite');
    $policy = static fn(int $id) => $db->fetchAssoc($db->queryF('SELECT * FROM '.EnrollmentStore::POLICY.' WHERE usr_id=%s',['integer'],[$id]));
    $auditCount = static fn() => (int)$db->fetchAssoc($db->query('SELECT COUNT(*) AS n FROM '.AuditStore::TABLE))['n'];
    $stage='prévisualisation obsolète';
    $db->manipulate('DELETE FROM rbac_ua WHERE rol_id=100 AND usr_id=21');
    check090(rejects090(fn()=>$store->apply($plan,2000)) && $policy(20)===null && $auditCount()===0,'membre retiré : refus global');
    $db->manipulate('INSERT INTO rbac_ua VALUES (100,21)');
    $db->manipulate("UPDATE settings SET value='2' WHERE keyword='auth_mode'");
    check090(rejects090(fn()=>$store->apply($plan,2000)) && $policy(20)===null,'authentification locale modifiée : refus');
    $db->manipulate("UPDATE settings SET value='1' WHERE keyword='auth_mode'");
    $db->manipulate('DELETE FROM rbac_ua WHERE rol_id=2 AND usr_id=9');
    check090(rejects090(fn()=>$store->apply($plan,2000)),'privilège acteur révoqué : refus');
    $db->manipulate('INSERT INTO rbac_ua VALUES (2,9)');
    $stage='rollback';
    // MariaDB trigger rejects a later audit insert: the preceding policy and
    // audit row must also roll back. Trigger exists only in this test schema.
    $db->manipulate('CREATE TRIGGER reject_fixture BEFORE INSERT ON '.AuditStore::TABLE
        ." FOR EACH ROW BEGIN IF NEW.usr_id=21 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='fixture'; END IF; END");
    check090(rejects090(fn()=>$store->apply($plan,2000)) && $policy(20)===null && $policy(21)===null && $auditCount()===0,'panne audit : rollback du lot entier');
    $db->manipulate('DROP TRIGGER reject_fixture');
    $stage='révision obsolète';
    $db->manipulate("UPDATE ".EnrollmentStore::POLICY." SET revision='".str_repeat('d',64)."' WHERE usr_id=29");
    check090(rejects090(fn()=>$store->apply($plan,2000)) && $policy(20)===null,'révision modifiée : refus global');
    $plan=$store->preview(100,true);
    $stage='commit';
    check090($store->apply($plan,2000)===4,'quatre changements en une transaction');
    check090((int)$policy(20)['mfa_required']===1 && (int)$policy(20)['setup_allowed']===0
        && (int)$policy(21)['setup_allowed']===1 && (int)$policy(27)['setup_allowed']===1 && (int)$policy(29)['mfa_required']===1,'politiques individuelles correctes');
    check090($policy(6)===null && $policy(9)===null && $policy(24)===null && $policy(26)===null
        && $policy(25)['revision']===str_repeat('a',64) && $policy(28)['revision']===str_repeat('b',64),'autres comptes et anciennes révisions inchangés');
    $factor=$db->fetchAssoc($db->query('SELECT * FROM '.EnrollmentStore::FACTOR.' WHERE usr_id=20'));
    check090($factor['ciphertext']==='fixture-cipher' && (int)$factor['last_counter']===123
        && $factor['recovery_hashes']==='fixture-hashes','facteur, compteur et récupération conservés');
    check090($auditCount()===4 && rejects090(fn()=>$store->apply($plan,2001)) && $auditCount()===4,'audit exact et ancien aperçu refusé');
    $summary=$store->summary();
    check090($summary['protected']===3 && $summary['pending']===2 && $summary['inconsistent']===1,'tableau de bord');
    $stage='retrait par rôle 1.1.3';
    // Multiple role membership is intentionally not a persistent policy source:
    // the preview states which individual policies will be changed.
    $db->manipulate('INSERT INTO rbac_ua VALUES (101,20),(101,25)');
    $gate = $db->fetchAssoc($db->query('SELECT * FROM '.EnrollmentStore::FACTOR.' WHERE usr_id=20'));
    $db->manipulate("INSERT INTO auth_authhk_mfa10_login_attempt VALUES (20,1900,3)");
    $quota = $db->fetchAssoc($db->query('SELECT * FROM auth_authhk_mfa10_login_attempt WHERE usr_id=20'));
    $db->manipulate("INSERT INTO ".EnrollmentStore::POLICY." VALUES (26,1,'".str_repeat('e',64)."',1000,9,1)");
    $outside=$policy(26);

    $snapshot = [];
    foreach ([20,21,25,27,29] as $id) $snapshot[$id]=$policy($id);
    $disable=$store->preview(100,false,false,'disable');
    $m=$disable['members'];
    check090($m[20]['action']==='disable' && $m[21]['action']==='disable_pending'
        && $m[25]['action']==='disable' && $m[27]['action']==='disable_pending'
        && $m[29]['action']==='disable','aperçu des facteurs et autorisations à désactiver');
    check090($m[6]['action']==='excluded' && $m[9]['action']==='excluded'
        && $m[13]['action']==='excluded' && $m[24]['action']==='excluded'
        && $m[22]['action']==='inactive' && $m[23]['action']==='external'
        && $m[28]['action']==='inconsistent' && !isset($m[26]),'exclusions conservées au retrait');
    check090(rejects090(fn()=>$store->preview(100,true,false,'disable')) &&
        rejects090(fn()=>$store->preview(100,false,false,'reset')),'opérations ambiguës refusées');
    $db->manipulate('DELETE FROM rbac_ua WHERE rol_id=100 AND usr_id=21');
    check090(rejects090(fn()=>$store->apply($disable,2100)) && $policy(20)===$snapshot[20] && $auditCount()===4,
        'retrait : affectation modifiée, refus global');
    $db->manipulate('INSERT INTO rbac_ua VALUES (100,21)');
    $db->manipulate('CREATE TRIGGER reject_fixture BEFORE INSERT ON '.AuditStore::TABLE
        ." FOR EACH ROW BEGIN IF NEW.usr_id=21 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='fixture'; END IF; END");
    check090(rejects090(fn()=>$store->apply($disable,2100)) && $policy(20)===$snapshot[20]
        && $policy(21)===$snapshot[21] && $auditCount()===4,'retrait : panne audit, rollback du lot');
    $db->manipulate('DROP TRIGGER reject_fixture');
    check090($store->apply($disable,2100)===5,'retrait des cinq politiques');
    foreach ($snapshot as $id=>$old) {
        $current=$policy($id);
        check090((int)$current['mfa_required']===0 && (int)$current['setup_allowed']===0
            && $current['revision']!==$old['revision'] && (int)$current['changed_by']===9
            && (int)$current['changed_at']===2100,'obligation retirée et révision renouvelée : '.$id);
    }
    check090($policy(28)['revision']===str_repeat('b',64) && $policy(26)===$outside,'incohérence et non-membre protégé inchangés');
    check090($db->fetchAssoc($db->query('SELECT * FROM '.EnrollmentStore::FACTOR.' WHERE usr_id=20'))===$gate,
        'facteur, compteur et récupération strictement intacts');
    check090($db->fetchAssoc($db->query('SELECT * FROM auth_authhk_mfa10_login_attempt WHERE usr_id=20'))===$quota,
        'budget de tentatives inchangé');
    $events=$db->fetchAssoc($db->query("SELECT COUNT(*) AS n FROM ".AuditStore::TABLE." WHERE `event`='disable' AND actor_id=9"));
    check090((int)$events['n']===5 && $auditCount()===9,'audit de chaque retrait');
    check090(rejects090(fn()=>$store->apply($disable,2101)) && $auditCount()===9,'aperçu consommé/obsolète refusé');
    $after=$store->preview(100,false,false,'disable');
    check090($after['members'][20]['action']==='optional' && $store->apply($after,2101)===0
        && $auditCount()===9,'second retrait sans changement');
    check090($store->apply($store->preview(100,false),2200)===3
        && (int)$policy(20)['mfa_required']===1 && (int)$policy(21)['setup_allowed']===0,
        'réimposition sans réenrôlement des facteurs existants');
    $stage='limites';
    for ($i=1000;$i<=1100;++$i) $db->manipulateF('INSERT INTO rbac_ua VALUES (102,%s)',['integer'],[$i]);
    check090(rejects090(fn()=>$store->preview(102,true)),'plus de 100 membres : refus sans troncature');
    $db->manipulate('START TRANSACTION READ WRITE');
    check090(rejects090(fn()=>$store->apply($store->preview(100,false),2000)),'transaction externe refusée');
    $tx=$db->fetchAssoc($db->query('SELECT @@session.in_transaction AS tx'));
    check090((int)$tx['tx']===1,'transaction externe préservée');
    $db->manipulate('ROLLBACK AND NO CHAIN NO RELEASE');
    $stage='administrateurs 1.2.0';
    $db->manipulate('INSERT INTO rbac_ua VALUES (2,6)');
    $all = new RolePolicyStore($db,9,0,2,13);
    check090(count($all->roles(''))===4,'1.2.0 : rôle système visible');
    $sys=$all->preview(2,true);
    check090($sys['members'][6]['action']==='authorize' && $sys['members'][9]['action']==='authorize'
        && $sys['members'][24]['action']==='authorize','1.2.0 : root, acteur et autre administrateur éligibles');
    check090($all->apply($sys,2300)===3 && (int)$policy(6)['mfa_required']===1
        && (int)$policy(9)['mfa_required']===1 && (int)$policy(24)['mfa_required']===1,'1.2.0 : obligation du rôle administrateur enregistrée');
    $sysOff=$all->preview(2,false,false,'disable');
    check090($sysOff['members'][9]['action']==='excluded_self' && $sysOff['members'][6]['action']==='disable_pending'
        && $sysOff['members'][24]['action']==='disable_pending','1.2.0 : retrait par rôle, protection contre son propre retrait');
    check090($all->apply($sysOff,2301)===2 && (int)$policy(9)['mfa_required']===1
        && (int)$policy(6)['mfa_required']===0 && (int)$policy(24)['mfa_required']===0,'1.2.0 : retrait audité sans auto-désactivation');
    $selfStore = new EnrollmentStore($db);
    check090($selfStore->change(6,6,'authorize',$policy(6)['revision'],2302),'1.2.0 : mandat root sur son propre enrôlement');
    check090(!$selfStore->change(6,6,'disable',$policy(6)['revision'],2303)
        && !$selfStore->change(6,6,'reset',$policy(6)['revision'],2303),'1.2.0 : auto-retrait et auto-reset bloqués');
    $result=0;
} catch (Throwable $e) {
    // No exception dump or SQL values.
    fwrite(STDERR,"ÉCHEC rôle 0.9.0 : ".$stage.PHP_EOL);
} finally {
    $db=null;
    if ($created && $admin!==null) {
        try { $admin->exec('DROP DATABASE `'.$name.'`'); echo "Base fictive supprimée. Aucun compte ILIAS modifié.\n"; }
        catch (Throwable $e) { $result=1; fwrite(STDERR,"Nettoyage base fictive non confirmé.\n"); }
    }
}
exit($result);
