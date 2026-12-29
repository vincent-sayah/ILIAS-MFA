<?php
declare(strict_types=1);
// Developer/VM qualification only. No operation on the supplied ILIAS root.
// Run as root against the original official files, before Composer prepare.
if (PHP_SAPI !== 'cli' || !function_exists('posix_geteuid') || posix_geteuid() !== 0 || $argc !== 3) exit(2);
[$self,$reference,$plugin]=$argv;
require $plugin.'/maintenance/core.php';
$versionSource=file_get_contents($reference.'/ilias_version.php');
need(preg_match('/^\s*const\s+ILIAS_VERSION_NUMERIC\s*=\s*"(10\.2|10\.12)"\s*;/m',$versionSource,$m)===1,'Version officielle absente.');
$specs=jsonFile($plugin.'/maintenance/recipes.json')[$m[1]]; $specs['version']=$m[1];
$base='/root/.mfa-public-test-'.bin2hex(random_bytes(8)); mkdirSafe($base,0700);
$root=$base.'/fixture'; mkdirSafe($root);
function testDir(string $p): void { if (!is_dir($p)) {testDir(dirname($p));mkdirSafe($p);} }
try {
    $state=$root.'/.mfa-core-patch'; mkdirSafe($state,0700);
    $uid=6; $epoch=str_repeat('a',64); $manifest=['format'=>'mfa-php-110','version'=>$specs['version'],'rescue'=>$uid,'epoch'=>$epoch,'files'=>[]];
    $i=0;
    foreach ($specs['files'] as $relative=>$spec) {
        $original=file_get_contents($reference.'/'.$relative); need(is_string($original),'Original absent.'); matchOriginal($original,$spec,$relative);
        $path=$root.'/'.$relative; testDir(dirname($path)); writeNew($path,$original);
        $backup=$state.'/'.$i++.'.bak'; exactCopy($path,$backup);
        $patched=patchBytes($original,$spec,$uid,$epoch);
        $hash=hash('sha256',$patched); $manifest['files'][$relative]=['original'=>$spec['sha256'],'patched'=>$hash,'metadata'=>metadata($path)];
        substitute($backup,$path,$hash,$patched);
    }
    writeNew($state.'/manifest.json',json_encode($manifest,JSON_THROW_ON_ERROR),0600);
    foreach (checkManifest($root,$specs,$manifest) as $r) need($r['state']==='patched','Correctif incomplet.');
    echo "OK : application PHP et syntaxe des cinq fichiers sur copie.\n";
    $last=array_key_last($specs['files']); $path=$root.'/'.$last; chmod($path,0600);
    $rejected=false;
    try {restoreCore($root,$specs);} catch (RuntimeException $e) {$rejected=true;}
    need($rejected,'Conflit de métadonnées non détecté.');
    chmod($path,0644);
    foreach (checkManifest($root,$specs,$manifest) as $r) need($r['state']==='patched','Restauration partielle après conflit.');
    echo "OK : conflit tardif refuse toutes les restaurations.\n";
    restoreCore($root,$specs);
    foreach ($specs['files'] as $relative=>$spec) matchOriginal(readTrusted($root.'/'.$relative),$spec,$relative);
    need(!exists($state),'Journal actif après restauration.'); restoreCore($root,$specs);
    echo "OK : restauration PHP, idempotence, empreintes et métadonnées. Aucune modification ILIAS.\n";
} finally {
    // Only the fresh isolated fixture created by this test.
    run(['/usr/bin/rm','-rf','--',$base]);
}
