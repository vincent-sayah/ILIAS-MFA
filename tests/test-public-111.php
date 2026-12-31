<?php
declare(strict_types=1);
// Run against a *clean* ILIAS root and the candidate package. Creates an
// isolated fixture in a pre-existing, maintenance-owned private test parent.
// Usage: php test-public-111.php ORIGINAL_ROOT PACKAGE OWNED_TEST_PARENT
if (PHP_SAPI!=='cli' || $argc!==4) exit(2);
[, $reference,$plugin,$parent]=$argv;
require $plugin.'/maintenance/core.php';
require $plugin.'/classes/class.ilMfa10SecurityDiagnostic.php';
$versionSource=file_get_contents($reference.'/ilias_version.php');
need(preg_match('/^\s*const\s+ILIAS_VERSION_NUMERIC\s*=\s*"(10\.2|10\.12)"\s*;/m',$versionSource,$m)===1,'Version officielle absente.');
$specs=jsonFile($plugin.'/maintenance/recipes.json')[$m[1]]; $specs['version']=$m[1];
need(count($specs['files'])===6,'Six références requises.');
trusted($parent,true);
$base=$parent.'/fixture-'.bin2hex(random_bytes(12)); mkdirSafe($base,0700);
$root=$base.'/mfa-enrollment-check-public'; mkdirSafe($root);
function testDir111(string $p): void { if (!is_dir($p)) {testDir111(dirname($p));mkdirSafe($p);} }
try {
    $state=$root.'/.mfa/transaction'; testDir111(dirname($state)); mkdirSafe($state,0700);
    $uid=getenv('MFA_TEST_ALL_ACCOUNTS')==='1'?0:6; $epoch=str_repeat('a',64);
    $manifest=['format'=>$uid===0?'mfa-php-120':'mfa-php-111','version'=>$specs['version'],'rescue'=>$uid,'epoch'=>$epoch,'files'=>[]];
    $i=0;
    foreach ($specs['files'] as $relative=>$spec) {
        $original=file_get_contents($reference.'/'.$relative); need(is_string($original),'Original absent.'); matchOriginal($original,$spec,$relative);
        $path=$root.'/'.$relative; testDir111(dirname($path)); writeNew($path,$original);
        $backup=$state.'/'.$i++.'.bak'; exactCopy($path,$backup);
        $patched=patchBytes($original,$spec,$uid,$epoch);
        $hash=hash('sha256',$patched); $manifest['files'][$relative]=['original'=>$spec['sha256'],'patched'=>$hash,'metadata'=>metadata($path)];
        substitute($backup,$path,$hash,$patched);
    }
    writeNew($state.'/manifest.json',json_encode($manifest,JSON_THROW_ON_ERROR),0600);
    foreach (checkManifest($root,$specs,$manifest) as $r) need($r['state']==='patched','Correctif incomplet.');
    echo "OK : application des six raccords sur copie, syntaxe PHP.\n";
    if ($uid===0) echo run([PHP_BINARY,__DIR__.'/test-enrollment-native-session.php',$root,'0']);
    $last=array_key_last($specs['files']); $path=$root.'/'.$last;
    // A real content change must still block the entire operation.
    $patched=file_get_contents($path); $mtime=filemtime($path);
    file_put_contents($path,$patched."\n// conflict\n"); touch($path,$mtime);
    $refused=false;
    try {restoreCore($root,$specs);} catch (RuntimeException $e) {$refused=true;}
    need($refused,'Conflit de contenu non détecté.');
    file_put_contents($path,$patched); touch($path,$mtime);
    foreach (checkManifest($root,$specs,$manifest) as $r) need($r['state']==='patched','Restauration partielle après conflit.');
    echo "OK 1.1.1 : contenu altéré bloque toute restauration.\n";
    // Deliberate permission changes must not block or be silently reverted.
    chmod($path,0640);
    $metadata=metadata($path);
    restoreCore($root,$specs);
    foreach ($specs['files'] as $relative=>$spec) matchOriginal(readTrusted($root.'/'.$relative),$spec,$relative);
    need(metadata($path)===$metadata,'Droits volontairement modifiés non préservés.');
    need(!exists($state)&&is_dir($root.'/.mfa/archives'),'Archive ou journal incorrect.');
    restoreCore($root,$specs);
    echo "OK 1.1.1 : restauration, droits actuels conservés, archives centralisées, idempotence.\n";
    $report=ilMfa10SecurityDiagnostic::inspect($root,$base.'/plugin',array_keys($specs['files']));
    if (posix_geteuid()!==0) {
        need(count(array_filter($report['issues'],static fn($r)=>$r['reason']==='writable'&&$r['path']===$root))===1,'Arbre web non signalé.');
        need(count($report['commands'])>0,'Proposition de commandes absente.');
        echo "OK 1.1.1 : propriétaire web accepté en maintenance non privilégiée et signalé par le diagnostic.\n";
    }
    echo "Aucun original de la VM modifié.\n";
} finally {
    run(['/usr/bin/rm','-rf','--',$base]);
}
