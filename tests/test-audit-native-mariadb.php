<?php

declare(strict_types=1);

// Explicit VM-only test. Creates a fresh, random database on the local
// MariaDB socket and drops ONLY that database. No live ILIAS data or key.
// Run with the local root socket account; never pass a DB password.
if (PHP_SAPI !== 'cli' || $argc !== 3 || $argv[2] !== '--confirm-isolated-vm'
    || !function_exists('posix_geteuid') || posix_geteuid() !== 0) {
    exit(2);
}
$root = realpath($argv[1]);
if ($root === false || !is_file($root . '/vendor/composer/vendor/autoload.php')) exit(2);
require $root . '/vendor/composer/vendor/autoload.php';
require __DIR__ . '/../src/LoginContext.php';
require __DIR__ . '/../src/RecoveryCodes.php';
require __DIR__ . '/../src/EnrollmentStore.php';
require __DIR__ . '/../src/AuditStore.php';
require __DIR__ . '/../vendor/autoload.php';

use IliasMfa\EnrollmentStore;
use IliasMfa\AuditStore;
use IliasMfa\LoginContext;
use IliasMfa\RecoveryCodes;
use IliasMfa\SecretCipher;
use IliasMfa\TotpService;

function nativeCheck(bool $ok, string $label): void {
    if (!$ok) throw new RuntimeException($label);
    echo "OK PDO natif : " . $label . "\n";
}

$DIC = []; // Native DB benchmarking is optional; no ILIAS initialization.
$name = 'mfa063_fixture_' . bin2hex(random_bytes(12));
$created = false;
$result = 1;
$stage = 'connexion locale root par socket';
$admin = null;
$db = null;
$store = null;
try {
    $admin = new PDO('mysql:host=localhost;charset=utf8mb4', 'root', '', [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    ]);
    $stage = 'création de la base fictive';
    // No IF NOT EXISTS: never enter or drop a pre-existing schema.
    $admin->exec('CREATE DATABASE `' . $name . '` CHARACTER SET utf8mb4');
    $created = true;
    $db = new ilDBPdoMySQLInnoDB();
    $db->setHost('localhost');
    $db->setUsername('root');
    $db->setPassword('');
    $db->setDbname($name);
    $db->setCharset('utf8mb4');
    $stage = 'connexion du véritable adaptateur ILIAS';
    nativeCheck($db->connect() === true, 'connexion au schéma fictif');
    $row = $db->fetchAssoc($db->query('SELECT DATABASE() AS db_name'));
    nativeCheck(($row['db_name'] ?? null) === $name, 'schéma isolé confirmé');
    nativeCheck(!$db->supportsTransactions(), 'API native annonce false');
    $stage = 'tables de test';
    $db->manipulate("CREATE TABLE usr_data (usr_id INT UNSIGNED PRIMARY KEY, login VARCHAR(255) NOT NULL DEFAULT 'fixture', passwd VARCHAR(255) NOT NULL DEFAULT 'fixture', passwd_enc_type VARCHAR(30) NOT NULL DEFAULT 'fixture', passwd_salt VARCHAR(255) NOT NULL DEFAULT '', active TINYINT NOT NULL DEFAULT 1, auth_mode VARCHAR(20) NOT NULL DEFAULT 'local') ENGINE=InnoDB");
    $db->manipulate('CREATE TABLE ' . EnrollmentStore::POLICY . ' (
        usr_id INT UNSIGNED PRIMARY KEY, mfa_required TINYINT UNSIGNED NOT NULL,
        revision CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        changed_at BIGINT UNSIGNED NOT NULL, changed_by INT UNSIGNED NOT NULL,
        setup_allowed TINYINT UNSIGNED NOT NULL) ENGINE=InnoDB');
    $db->manipulate('CREATE TABLE ' . EnrollmentStore::FACTOR . ' (
        usr_id INT UNSIGNED PRIMARY KEY, ciphertext VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        last_counter BIGINT UNSIGNED NOT NULL CHECK (last_counter < 1000),
        enrolled_at BIGINT UNSIGNED NOT NULL, recovery_hashes VARCHAR(1024) CHARACTER SET ascii COLLATE ascii_bin NOT NULL) ENGINE=InnoDB');
    $db->manipulate('CREATE TABLE ' . EnrollmentStore::CHALLENGE . ' (
        usr_id INT UNSIGNED PRIMARY KEY, session_binding CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
        lease CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL, state_blob VARCHAR(2048) NOT NULL) ENGINE=InnoDB');
    $db->manipulate('INSERT INTO usr_data (usr_id) VALUES (101)');
    $stage = 'migration 7 journal fictif';
    $migration = file_get_contents(__DIR__.'/../plugin/MultiFactorAuth/sql/dbupdate.php');
    $parts = explode('<#7>',$migration);
    if (count($parts) !== 2) throw new RuntimeException('Migration missing.');
    $db->manipulate(trim($parts[1]));
    $audit = new AuditStore($db);
    $store = new EnrollmentStore($db,$audit);
    $stage = 'autorisation réelle via EnrollmentStore';
    nativeCheck($store->change(101,99,'authorize',null,1000), 'autorisation transactionnelle');
    $policy = $store->policy(101);
    nativeCheck($policy !== null && $policy['setup'] && $policy['required'], 'politique obligatoire enregistrée');
    $stage = 'refus transaction externe';
    $db->manipulate('START TRANSACTION READ WRITE');
    $db->manipulate('INSERT INTO usr_data (usr_id) VALUES (102)');
    $rejected = false;
    try { $store->change(102,99,'authorize',null,1001); }
    catch (RuntimeException $e) { $rejected = $e->getMessage() === 'MFA transaction state invalid.'; }
    nativeCheck($rejected, 'transaction externe refusée');
    $db->manipulate('ROLLBACK AND NO CHAIN NO RELEASE');
    nativeCheck($db->fetchAssoc($db->query('SELECT usr_id FROM usr_data WHERE usr_id=102')) === null
        && $store->policy(102) === null, 'transaction externe non validée');
    $ctx = new LoginContext('fixture',101,'native-fixture',str_repeat('a',64),str_repeat('b',64));
    $lease = str_repeat('c',64);
    $db->manipulateF('INSERT INTO ' . EnrollmentStore::CHALLENGE . ' VALUES (%s,%s,%s,%s)',
        ['integer','text','text','text'],[101,$ctx->sessionBinding,$lease,'']);
    $codes = new RecoveryCodes(random_bytes(32));
    $generated = $codes->generate('fixture',101,'fixture-ciphertext');
    $stage = 'échec insertion et rollback réel';
    $failed = false;
    try {
        // The CHECK constraint rejects this synthetic counter AFTER challenge deletion.
        $store->complete($ctx,$lease,'fixture-ciphertext',1000,$generated['hashes'],1001,fn()=>true);
    } catch (Throwable $e) { $failed = true; }
    nativeCheck($failed && $store->policy(101) === $policy
        && $db->fetchAssoc($db->query('SELECT usr_id FROM ' . EnrollmentStore::CHALLENGE . ' WHERE usr_id=101')) !== null
        && $db->fetchAssoc($db->query('SELECT usr_id FROM ' . EnrollmentStore::FACTOR . ' WHERE usr_id=101')) === null,
        'rollback restaure le défi et préserve la politique');
    $stage = 'confirmation et récupération';
    nativeCheck($store->complete($ctx,$lease,'fixture-ciphertext',33,$generated['hashes'],1001,fn()=>true), 'confirmation atomique');
    $next = $store->policy(101);
    nativeCheck($next !== null && $next['required'] && !$next['setup'] && $next['revision'] !== $policy['revision'],
        'autorisation consommée et révision renouvelée');
    nativeCheck(!$store->complete($ctx,$lease,'fixture-ciphertext',33,$generated['hashes'],1001,fn()=>true),
        'confirmation non rejouable');
    nativeCheck($store->recover('fixture',101,$generated['codes'][0],$codes)
        && !$store->recover('fixture',101,$generated['codes'][0],$codes), 'récupération à usage unique');
    nativeCheck($store->change(101,99,'reset',$next['revision'],1002)
        && ($store->policy(101)['setup'] ?? false), 'réinitialisation atomique');
    $stage = 'autorisation personnelle sur compte fictif';
    $db->manipulate('INSERT INTO usr_data (usr_id) VALUES (103),(104)');
    $verify = static fn(array $row): bool => ($row['login'] ?? '') === 'fixture' && (int)($row['active'] ?? 0) === 1;
    nativeCheck(!$store->personalAuthorize(103,1000,fn(array $row)=>false)
        && $store->policy(103) === null, 'mot de passe refusé : aucun changement');
    nativeCheck($store->personalAuthorize(103,1000,$verify), 'opt-in transactionnel');
    $opt = $store->policy(103);
    nativeCheck($opt !== null && $opt['required'] && $opt['setup']
        && !$store->personalAuthorize(103,1001,$verify), 'obligation immédiate, pas de réautorisation');
    $stage = 'enrôlement fictif et renouvellement';
    $ctx = new LoginContext('fixture',103,'native-fixture',str_repeat('a',64),str_repeat('b',64));
    $claim = str_repeat('d',64);
    $db->manipulateF('INSERT INTO ' . EnrollmentStore::CHALLENGE . ' VALUES (%s,%s,%s,%s)',
        ['integer','text','text','text'],[103,$ctx->sessionBinding,$claim,'']);
    $cipher = new SecretCipher(random_bytes(32));
    $totp = new TotpService();
    // Public RFC 6238 test vector, never a real factor.
    $ciphertext = $cipher->encrypt('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ','fixture',103);
    $old = $codes->generate('fixture',103,$ciphertext);
    nativeCheck($store->complete($ctx,$claim,$ciphertext,0,$old['hashes'],1,fn()=>true),
        'enrôlement fictif confirmé');
    $p = $store->policy(103);
    nativeCheck($store->personalStatus(103)['remaining'] === 8,'huit codes initiaux');
    nativeCheck($store->recover('fixture',103,$old['codes'][0],$codes)
        && $store->personalStatus(103)['remaining'] === 7,'compteur des codes restants');
    $renew = static fn(string $revision,string $code,callable $account) =>
        $store->personalRenew(103,'fixture',$revision,$code,59,$cipher,$totp,$codes,$account);
    nativeCheck($renew($p['revision'],'287082',fn(array $row)=>false) === null
        && $store->personalStatus(103)['remaining'] === 7,'mot de passe incorrect : codes préservés');
    nativeCheck($renew($p['revision'],'000000',$verify) === null
        && $renew(str_repeat('f',64),'287082',$verify) === null,'TOTP incorrect et révision obsolète refusés');
    $fresh = $renew($p['revision'],'287082',$verify);
    nativeCheck(is_array($fresh) && count(array_unique($fresh)) === 8
        && $store->personalStatus(103)['remaining'] === 8
        && $store->policy(103) === $p, 'renouvellement atomique sans changement de politique');
    nativeCheck($renew($p['revision'],'287082',$verify) === null,'rejeu TOTP refusé');
    nativeCheck(!$store->recover('fixture',103,$old['codes'][1],$codes)
        && $store->recover('fixture',103,$fresh[0],$codes)
        && !$store->recover('fixture',103,$fresh[0],$codes),'anciens codes révoqués, nouveau à usage unique');
    nativeCheck($store->policy(104) === null, 'autre compte inchangé');
    $stage = 'politique administrateur prioritaire';
    nativeCheck($store->change(103,99,'disable',$p['revision'],1002)
        && !$store->personalAuthorize(103,1003,$verify)
        && $renew($store->policy(103)['revision'],'287082',$verify) === null,
        'désactivation administrative non contournable');
    $stage = 'journal des opérations réellement validées';
    $all = $audit->query(['uid'=>'103'],time())['rows'];
    $events = array_column($all,'event');
    foreach (['personal_authorize','enrolled','personal_recovery_renewed','disable'] as $event)
        nativeCheck(count(array_keys($events,$event,true)) === 1,'événement unique '.$event);
    nativeCheck(count(array_keys($events,'recovery_used',true))===2,'deux consommations réelles de codes');
    nativeCheck(count($events)===6,'aucune trace de succès pour les opérations refusées');
    $filtered = $audit->query(['uid'=>'103','event'=>'disable'],time())['rows'];
    nativeCheck(count($filtered)===1 && $filtered[0]['actor_id']===99,'acteur administratif distinct');
    nativeCheck(str_contains(AuditStore::csv($filtered),',disable,103,99'),'export CSV natif filtré');
    $stage = 'pagination MariaDB native';
    for ($i=0;$i<101;$i++) {
        if (!$audit->record('login_failed',104,104,time())) throw new RuntimeException('Fixture insert failed.');
    }
    $page = $audit->query(['uid'=>'104'],time());
    nativeCheck(count($page['rows'])===100 && $page['more'],'pagination 100 événements');
    $last = $page['rows'][99]['audit_id'];
    $next = $audit->query(['uid'=>'104','before'=>$last],time());
    nativeCheck(count($next['rows'])===1 && $next['rows'][0]['audit_id']<$last,'page suivante sans doublon');
    $stage = 'journal indisponible ne modifie pas résultat MFA';
    $db->manipulate('DROP TABLE '.AuditStore::TABLE);
    nativeCheck(!$audit->record('login_failed',104,104,time()),'panne du journal signalée');
    nativeCheck($store->personalAuthorize(104,1005,$verify)
        && ($store->policy(104)['required'] ?? false),'politique reste cohérente en cas de panne du journal');
    $result = 0;
} catch (Throwable $e) {
    // Native exceptions can include SQL. Only report the fixed test stage.
    fwrite(STDERR,"ECHEC PDO natif : " . $stage . "\n");
} finally {
    unset($store, $db);
    if ($created) {
        try {
            $admin->exec('DROP DATABASE `' . $name . '`');
            echo "OK : base fictive supprimée. Aucun compte ILIAS modifié.\n";
        } catch (Throwable $e) {
            fwrite(STDERR,"Échec nettoyage de la base fictive " . $name . "\n");
            $result = 1;
        }
    }
}
exit($result);
