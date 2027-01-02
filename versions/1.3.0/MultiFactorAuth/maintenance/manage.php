<?php
declare(strict_types=1);
require_once __DIR__ . "/core.php";
try {
    $plugin=dirname(__DIR__); $root=dirname($plugin,8);
    need($plugin===$root.'/public/Customizing/global/plugins/Services/Authentication/AuthenticationHook/MultiFactorAuth','Emplacement du plugin invalide.');
    trusted($plugin,true);
    if (posix_geteuid()!==0) {
        $web=envRequired('MFA_WEB_USER','/\A[a-z_][a-z0-9_-]{0,31}\z/');
        asWeb(['/usr/bin/true'],$web);
    }
    $action=$argv[1]??''; need($argc===2 && in_array($action,['prepare','restore','status'],true),'Usage : prepare, restore, status.');
    $versionSource=readTrusted($root.'/ilias_version.php');
    need(preg_match_all('/^\s*const\s+ILIAS_VERSION_NUMERIC\s*=\s*"(10\.2|10\.12)"\s*;/m',$versionSource,$match)===1,'Version exacte 10.2 ou 10.12 requise.');
    $version=$match[1][0]; $specs=jsonFile(__DIR__.'/recipes.json')[$version]; $specs['version']=$version;
    foreach ($specs['boundary'] as $p=>$s) matchOriginal(readTrusted($root.'/'.$p),$s,$p);
    // Never mix a former PHP/Python transaction with this layout.
    foreach (['.mfa-core-patch','.mfa-login-runtime'] as $legacy) {
        need(!exists($root.'/'.$legacy),'Ancienne transaction : utiliser le gestionnaire de sa version.');
    }
    $base=$root.'/.mfa';
    // Composer may have created the dependency parent already.
    if (!exists($base)) mkdirSafe($base);
    trusted($base,true);
    $state=$base.'/transaction'; $runtime=$base.'/runtime';
    // Lock under trusted root; reject links and non-root files before fopen.
    $lock=$root.'/.mfa/maintenance.lock'; if (!exists($lock)) { $tmp=@fopen($lock,'xb'); if (is_resource($tmp)) { chmod($lock,0600); fclose($tmp); } }
    trusted($lock,false); $handle=fopen($lock,'rb'); need(is_resource($handle)&&flock($handle,LOCK_EX|LOCK_NB),'Maintenance concurrente.');
    if (posix_geteuid()!==0) echo "ATTENTION : code détenu par le compte web ; diagnostic de sécurité recommandé.\n";
    if ($action==='status') {
        if (exists($state)) {
            $m=jsonFile($state.'/manifest.json'); $r=checkManifest($root,$specs,$m);
            foreach ($r as $p=>$v) echo $v['state'].' '.$p."\n";
            if (exists($runtime)) { verifyRuntime($runtime,$m); echo "Runtime présent, inventaire vérifié.\n"; echo $m['rescue']===0 ? "Aucune exemption de compte.\n" : "Exemption présente (ancienne version ou installation initiale) : finalisation obligatoire.\n"; }
            else echo "Runtime absent : restaurer avant tout démarrage.\n";
        } else {
            need(!exists($runtime),'Runtime orphelin.'); foreach ($specs['files'] as $p=>$s) matchOriginal(readTrusted($root.'/'.$p),$s,$p);
            echo "ILIAS $version : cœur original.\n";
        }
        exit(0);
    }
    servicesStopped();
    need(getenv('MFA_CONFIRM_TEST')==='1','Candidat : confirmer la VM isolée avec MFA_CONFIRM_TEST=1.');
    if ($action==='restore') { restoreCore($root,$specs); exit(0); }
    need(!exists($state)&&!exists($runtime),'Transaction existante : restaurer avant préparation.');
    $db=envRequired('MFA_DATABASE','/\A[A-Za-z0-9_]{1,64}\z/'); $client=envRequired('MFA_CLIENT_ID','/\A[A-Za-z0-9_-]{1,64}\z/');
    $web=envRequired('MFA_WEB_USER','/\A[a-z_][a-z0-9_-]{0,31}\z/'); $id=envRequired('MFA_RESCUE_USER_ID','/\A[1-9][0-9]{0,9}\z/'); $uid=(int)$id;
    need($uid<=2147483647 && $web!=='root','Compte de secours ou PHP-FPM invalide.');
    // Before any new journal or key, validate native registration and DB.
    // The setup account is used only while a brand-new plugin is being installed.
    // An installed, active plugin always receives the non-account sentinel 0.
    putenv('COMPOSER_VENDOR_DIR'); putenv('COMPOSER'); putenv('COMPOSER_ALLOW_SUPERUSER=1');
    $composer=is_executable('/usr/local/bin/composer')?'/usr/local/bin/composer':'/usr/bin/composer';
    rebuildNative($root,$composer,$web);
    trusted($plugin,true);
    $info=dbPreflight($root,$plugin,$db,$client,$web,$uid);
    $identity=$info['database_identity'];
    prepareKey($web,$info['fresh']);
    $uid=$info['fresh']?$uid:0;
    $epoch=bin2hex(random_bytes(32)); $m=['format'=>'mfa-php-130','version'=>$version,'rescue'=>$uid,'epoch'=>$epoch,'files'=>[]]; $patches=[];
    foreach ($specs['files'] as $p=>$spec) {
        $path=$root.'/'.$p; $b=readTrusted($path); matchOriginal($b,$spec,$p); $patches[$p]=patchBytes($b,$spec,$uid,$epoch);
        $m['files'][$p]=['original'=>$spec['sha256'],'patched'=>hash('sha256',$patches[$p]),'metadata'=>metadata($path)];
    }
    $stage=$root.'/.mfa/stage-'.bin2hex(random_bytes(16)); mkdirSafe($stage,0700); mkdirSafe($stage.'/journal',0700);
    $mode=['schema'=>11,'rescue_user_id'=>$uid,'epoch'=>$epoch,'client'=>$client,'database'=>$db,'database_identity'=>$identity,'patched'=>[]]; $i=0;
    foreach ($m['files'] as $p=>$item) {
        exactCopy($root.'/'.$p,$stage.'/journal/'.$i.'.bak');
        $candidate=$stage.'/'.$i.'.php'; writeNew($candidate,$patches[$p]); lint($candidate); $mode['patched'][$p]=$item['patched']; $i++;
    }
    stageRuntime($root,$plugin,$stage.'/runtime',$mode);
    writeNew($stage.'/journal/manifest.json',json_encode($m,JSON_THROW_ON_ERROR),0600);
    syncPath($stage.'/journal'); syncPath($stage);
    need(rename($stage.'/journal',$state),'Publication du journal échouée.'); syncPath($base);
    try {
        need(rename($stage.'/runtime',$runtime),'Publication du runtime échouée.'); syncPath($base);
        echo run(asWeb([PHP_BINARY,'-r','require $argv[1]."/vendor/composer/vendor/autoload.php"; require $argv[2]."/personal.php"; if (!class_exists("ilMfa61Bridge",false)||!class_exists("ilMfa62Personal",false)) exit(2); echo "OK : runtime et autoloader natif.\n";','--',$root,$runtime],$web),$root);
        $r=checkManifest($root,$specs,$m);
        foreach ($r as $p=>$v) substitute($v['backup'],$root.'/'.$p,$m['files'][$p]['patched'],$patches[$p]);
        foreach (checkManifest($root,$specs,$m) as $v) need($v['state']==='patched','Correctif incomplet.');
        verifyRuntime($runtime,$m);
        if (!$info['fresh'] && $info['current']==='1.2.0') {
            // Upgrade while the web is stopped. Never open a DB 7 browser session
            // on a runtime requiring DB 11. Native update runs as the web user.
            $out=run(asWeb([PHP_BINARY,$plugin.'/maintenance/native.php','upgrade',$root,$client,$db,$identity],$web),$root);
            need(str_contains($out,'MFA_LIFECYCLE_UPGRADED'),'Migration native non confirmée.');
            $after=dbPreflight($root,$plugin,$db,$client,$web,(int)$id);
            need($after['current']==='1.3.0' && (int)$after['db_version']===11,'Migration DB 11 non confirmée.');
        }
        for ($i=0;$i<count($patches);$i++) unlink($stage.'/'.$i.'.php'); rmdir($stage);
        echo $uid===0 ? "ILIAS $version : raccord vérifié, aucune exemption de compte.\n" : "ILIAS $version : raccord initial vérifié. Installez et activez sous accès isolé, puis restaurez et préparez de nouveau avant toute configuration MFA.\n";
    } catch (Throwable $e) {
        fwrite(STDERR,"Application interrompue ; restauration tentée.\n"); restoreCore($root,$specs); throw $e;
    }
} catch (Throwable $e) {
    fwrite(STDERR,'REFUS : '.$e->getMessage()."\nNe pas redémarrer à l’aveugle ; conserver journal et archives.\n"); exit(1);
}
