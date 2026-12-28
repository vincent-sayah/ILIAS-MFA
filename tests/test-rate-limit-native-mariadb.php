<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli' || $argc !== 3 || $argv[2] !== '--confirm-isolated-vm'
    || !function_exists('posix_geteuid') || posix_geteuid() !== 0) exit(2);
$root = realpath($argv[1]);
if ($root === false || !is_file($root.'/vendor/composer/vendor/autoload.php')) exit(2);
require $root.'/vendor/composer/vendor/autoload.php';
foreach (['LoginAttemptLimiter','SqlLoginAttemptLimiter','SqlAttemptGate071'] as $name)
    require __DIR__.'/../src/'.$name.'.php';
use IliasMfa\SqlAttemptGate071;
$DIC = [];
function checkNative071(bool $value,string $label): void {
    if (!$value) throw new RuntimeException($label);
    echo "OK PDO 0.7.1 : $label\n";
}
function connect071(string $name): ilDBPdoMySQLInnoDB {
    $db = new ilDBPdoMySQLInnoDB();
    $db->setHost('localhost'); $db->setUsername('root'); $db->setPassword('');
    $db->setDbname($name); $db->setCharset('utf8mb4');
    if ($db->connect() !== true) throw new RuntimeException('Connexion fictive refusée.');
    $row = $db->fetchAssoc($db->query('SELECT DATABASE() AS db_name'));
    if (($row['db_name'] ?? null) !== $name) throw new RuntimeException('Schéma fictif incorrect.');
    return $db;
}
$name = 'mfa071_fixture_'.bin2hex(random_bytes(12));
$admin = null; $created = false; $result = 1; $stage = 'création du schéma fictif';
$db = $db2 = $a = $b = null;
try {
    $admin = new PDO('mysql:host=localhost;charset=utf8mb4','root','',[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]);
    $admin->exec('CREATE DATABASE `'.$name.'` CHARACTER SET utf8mb4'); $created = true;
    $db = connect071($name); $db2 = connect071($name);
    $one = $db->fetchAssoc($db->query('SELECT CONNECTION_ID() AS id'));
    $two = $db2->fetchAssoc($db2->query('SELECT CONNECTION_ID() AS id'));
    checkNative071(isset($one['id'],$two['id']) && (string)$one['id'] !== (string)$two['id'],'deux connexions natives distinctes');
    $db->manipulate('CREATE TABLE auth_authhk_mfa10_login_attempt (usr_id INT UNSIGNED PRIMARY KEY,
        window_start BIGINT UNSIGNED NOT NULL, attempts INT UNSIGNED NOT NULL) ENGINE=InnoDB');
    $a = new SqlAttemptGate071($db,'fixture'); $b = new SqlAttemptGate071($db2,'fixture');
    $attempt = static function(SqlAttemptGate071 $gate,int $now,bool $ok,int $uid=101):bool {
        return $gate->run($uid,static function()use($gate,$now,$ok,$uid):bool{
            if (!$gate->reserve('fixture',$uid,$now)) return false;
            if ($ok) $gate->accept($uid);
            return $ok;
        });
    };
    $stage = 'succès, quota et verrouillage natifs';
    for ($i=0;$i<8;$i++) checkNative071($attempt($i%2?$a:$b,1000+$i,true),'succès libère le quota');
    for ($i=0;$i<4;$i++) checkNative071(!$attempt($a,1010+$i,false),'échec compté');
    checkNative071($attempt($b,1014,true),'cinquième essai réussi');
    for ($i=0;$i<5;$i++) checkNative071(!$attempt($a,1020+10*$i,false),'échec consécutif');
    checkNative071($b->remaining(101,1060)===300,'blocage de cinq minutes à compter du cinquième échec');
    checkNative071(!$attempt($b,1061,true) && $a->remaining(101,1061)===299,'pas de prolongation par un essai bloqué');
    checkNative071($attempt($b,1061,true,102),'autre compte indépendant');
    $stage = 'exclusion entre deux vrais handles PDO';
    $a->run(103,static function()use($a,$b):void{
        checkNative071($a->reserve('fixture',103,1100),'réservation sous verrou');
        $entered=false;
        try {$b->run(103,static function()use(&$entered){$entered=true;});} catch(RuntimeException $e){}
        checkNative071(!$entered,'deuxième connexion exclue');
        $a->accept(103);
    });
    checkNative071($attempt($b,1101,true,103),'libération du verrou vérifiée');
    $db->manipulate('START TRANSACTION READ WRITE');
    $entered=false;
    try {
        try {$a->run(105,static function()use(&$entered){$entered=true;});} catch(RuntimeException $e){}
        checkNative071(!$entered,'transaction externe refusée avant réservation');
        $row=$db->fetchAssoc($db->query('SELECT @@in_transaction AS active'));
        checkNative071((int)($row['active'] ?? 0)===1,'transaction externe non modifiée');
    } finally {$db->manipulate('ROLLBACK AND NO CHAIN NO RELEASE');}
    checkNative071($attempt($b,1101,true,105),'verrou libéré après transaction refusée');
    try {$a->run(104,static function()use($a):void{
        $a->reserve('fixture',104,1100); throw new RuntimeException('fixture');
    });} catch(RuntimeException $e){}
    checkNative071($attempt($b,1101,true,104),'exception : verrou libéré');
    checkNative071($b->remaining(101,1359)===1 && !$attempt($a,1359,true),'frontière du délai');
    checkNative071($b->remaining(101,1360)===0 && $attempt($b,1360,true),'fin du blocage et succès');
    $result=0;
} catch(Throwable $e) {
    fwrite(STDERR,"ÉCHEC PDO 0.7.1 : ".$stage." ; ".get_class($e)."\n");
} finally {
    unset($attempt); $a=$b=$db=$db2=null;
    if ($created && $admin !== null) {
        try {$admin->exec('DROP DATABASE `'.$name.'`'); echo "Base fictive supprimée. Aucun compte ILIAS modifié.\n";}
        catch(Throwable $e){fwrite(STDERR,"Nettoyage du schéma fictif impossible : ".$name."\n");$result=1;}
    }
}
exit($result);
