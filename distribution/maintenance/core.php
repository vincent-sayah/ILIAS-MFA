<?php
/** Root-only Composer maintenance for the public 1.1.0 qualification candidate. */
declare(strict_types=1);
if (PHP_SAPI !== 'cli' || !function_exists('posix_geteuid') || posix_geteuid() !== 0) {
    if (PHP_SAPI !== 'cli') http_response_code(403);
    exit(2);
}
umask(0022);
function need(bool $ok, string $message): void {
    if (!$ok) throw new RuntimeException($message);
}
function exists(string $path): bool { return file_exists($path) || is_link($path); }
function trusted(string $path, bool $dir): array {
    clearstatcache(true,$path);
    $s = @lstat($path);
    need(realpath($path) === $path && is_array($s) && ($s['mode'] & 0170000) === ($dir ? 0040000 : 0100000)
        && $s['uid'] === 0 && ($s['mode'] & 0022) === 0 && ($dir || $s['nlink'] === 1), 'Chemin non fiable : '.$path);
    if ($path !== '/') trusted(dirname($path),true);
    return $s;
}
function run(array $cmd, ?string $cwd = null): string {
    // Fixed executable/argument arrays; no shell expansion or web input.
    $p = proc_open($cmd,[0=>['file','/dev/null','r'],1=>['pipe','w'],2=>STDERR],$pipes,$cwd);
    need(is_resource($p),'Impossible de lancer : '.$cmd[0]);
    $out = stream_get_contents($pipes[1]); fclose($pipes[1]);
    $status = proc_close($p);
    need($status===0 && is_string($out),'Échec de la commande : '.$cmd[0].' ('.$status.')');
    return $out;
}
function syncPath(string $p): void { run(['/usr/bin/sync','-f','--',$p]); }
function mkdirSafe(string $p, int $mode = 0755): void {
    trusted(dirname($p),true);
    need(!exists($p) && mkdir($p,$mode),'Création refusée : '.$p);
    need(chmod($p,$mode),'Droits : '.$p);
    trusted($p,true);
}
function writeNew(string $p,string $bytes,int $mode=0644): void {
    trusted(dirname($p),true);
    need(!exists($p),'Fichier déjà présent : '.$p);
    $f=fopen($p,'xb'); need(is_resource($f),'Création refusée : '.$p);
    try { need(fwrite($f,$bytes)===strlen($bytes) && fflush($f) && fsync($f),'Écriture incomplète : '.$p); }
    finally { fclose($f); }
    need(chmod($p,$mode),'Droits : '.$p); trusted($p,false);
}
function readTrusted(string $p): string {
    $s=trusted($p,false); need($s['size']<=16*1024*1024,'Fichier trop grand : '.$p);
    $b=file_get_contents($p); need(is_string($b),'Lecture : '.$p); return $b;
}
function jsonFile(string $p): array { $d=json_decode(readTrusted($p),true,64,JSON_THROW_ON_ERROR); need(is_array($d),'JSON invalide : '.$p); return $d; }
function gitHash(string $b): string {return sha1('blob '.strlen($b)."\0".$b);}
function matchOriginal(string $b,array $spec,string $p): void {
    need(hash_equals($spec['sha256'],hash('sha256',$b)) && hash_equals($spec['git'],gitHash($b)), 'Original officiel différent : '.$p);
}
function patchBytes(string $b,array $spec,int $uid,string $epoch): string {
    $end=strlen($b);
    foreach (array_reverse($spec['hunks']) as $h) {
        $pos=$h['offset']; $len=$h['length'];
        need(is_int($pos)&&is_int($len)&&$pos>=0&&$len>=0&&$pos+$len<=$end,'Recette incohérente.');
        $replacement=strtr($h['text'],['@RESCUE@'=>(string)$uid,'@EPOCH@'=>$epoch]);
        $b=substr_replace($b,$replacement,$pos,$len); $end=$pos;
    }
    return $b;
}
function metadata(string $p): array {
    $s=trusted($p,false);
    return ['uid'=>$s['uid'],'gid'=>$s['gid'],'mode'=>$s['mode']&07777,'mtime'=>$s['mtime']];
}
function exactCopy(string $from,string $to): void {
    $meta=metadata($from); trusted(dirname($to),true); need(!exists($to),'Copie déjà présente : '.$to);
    run(['/usr/bin/cp','--preserve=all','--',$from,$to]);
    need(metadata($to)===$meta && hash_file('sha256',$to)===hash_file('sha256',$from),'Copie non conforme : '.$to);
    syncPath($to);
}
function lint(string $p): void { run([PHP_BINARY,'-l',$p]); }
function substitute(string $source,string $target,string $expected,?string $new=null): void {
    // Temporary file on the same filesystem as the target; never modify the
    // original in place. cp retains Linux metadata including ACL/xattrs.
    $tmp=dirname($target).'/.mfa-replace-'.bin2hex(random_bytes(12));
    try {
        exactCopy($source,$tmp);
        if ($new!==null) {
            need(file_put_contents($tmp,$new)===strlen($new),'Écriture du correctif incomplète.');
            run(['/usr/bin/touch','-r',$source,'--',$tmp]);
            need(metadata($tmp)===metadata($source),'Métadonnées modifiées.');
        }
        need(hash_file('sha256',$tmp)===$expected,'Empreinte de remplacement incorrecte.');
        lint($tmp); syncPath($tmp);
        need(rename($tmp,$target),'Remplacement atomique refusé.'); syncPath(dirname($target));
        need(hash_file('sha256',$target)===$expected && metadata($target)===metadata($source),'Vérification après remplacement échouée.');
    } finally { if (exists($tmp)) unlink($tmp); }
}
function cloneTree(string $from,string $to): void {
    trusted($from,true); mkdirSafe($to);
    foreach (new FilesystemIterator($from,FilesystemIterator::SKIP_DOTS) as $entry) {
        $s=$entry->getPathname(); $d=$to.'/'.$entry->getFilename();
        if ($entry->isDir()&&!$entry->isLink()) cloneTree($s,$d);
        else writeNew($d,readTrusted($s));
    }
}
function digestTree(string $root): string {
    trusted($root,true); $records=[]; $size=0;
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::SELF_FIRST) as $entry) {
        $p=$entry->getPathname(); $d=$entry->isDir()&&!$entry->isLink(); $s=trusted($p,$d);
        if ($d) continue;
        $name=substr($p,strlen($root)+1); if ($name==='policy-mode.json') continue;
        need(preg_match('/\A[!-~]+\z/',$name)===1 && count($records)<2048 && ($size+=$s['size'])<=67108864,'Runtime hors limites.');
        $records[$name]=hash_file('sha256',$p); if (str_ends_with($name,'.php')) lint($p);
    }
    need(count($records)>0,'Runtime vide.'); ksort($records,SORT_STRING); $h=hash_init('sha256');
    foreach ($records as $name=>$sha) hash_update($h,$name."\0".$sha."\n"); return hash_final($h);
}
function envRequired(string $name,string $pattern): string {
    $v=getenv($name); need(is_string($v)&&preg_match($pattern,$v)===1,'Variable invalide ou absente : '.$name); return $v;
}
function servicesStopped(): void {
    foreach (['httpd','php-fpm'] as $s) {
        need(trim(run(['/usr/bin/systemctl','show','-p','LoadState','--value',$s]))==='loaded','Service inconnu : '.$s);
        need(in_array(trim(run(['/usr/bin/systemctl','show','-p','ActiveState','--value',$s])),['inactive','failed'],true),'Arrêter le service '.$s.' avant la maintenance.');
    }
}
function sql(string $database,string $query): string {
    $bin=is_executable('/usr/bin/mysql')?'/usr/bin/mysql':'/usr/bin/mariadb';
    return trim(run([$bin,'--protocol=socket','--batch','--skip-column-names','--raw','--database',$database,'--execute',$query]));
}
function prepareKey(string $web): void {
    $g=posix_getgrnam($web); need(is_array($g),'Groupe PHP-FPM introuvable.');
    $dir='/etc/ilias-mfa'; $key=$dir.'/master.key';
    if (!exists($dir)) { mkdirSafe($dir,0750); need(chgrp($dir,$g['gid']),'Groupe de la clé.'); }
    $d=trusted($dir,true); need(($d['mode']&0007)===0,'Répertoire de clé trop ouvert.');
    if (!exists($key)) { writeNew($key,random_bytes(32),0640); need(chgrp($key,$g['gid']),'Groupe de la clé.'); syncPath($key); }
    $s=trusted($key,false); need($s['size']===32 && ($s['mode']&0037)===0,'Clé invalide ou permissions incorrectes.');
    $runuser=is_executable('/usr/sbin/runuser')?'/usr/sbin/runuser':'/sbin/runuser';
    run([$runuser,'-u',$web,'--','/usr/bin/test','-r',$key]);
    echo "OK : clé présente, lisible par PHP-FPM, contenu non affiché.\n";
}
function dbPreflight(string $root,string $plugin,string $db,string $client,string $web,int $uid): string {
    $identity=sql($db,"SELECT SHA2(CONCAT_WS('|',DATABASE(),@@hostname,@@port,@@server_id,@@socket),256);");
    need(preg_match('/\A[0-9a-f]{64}\z/',$identity)===1,'Identité SQL non vérifiable.');
    $local="(BINARY u.auth_mode='local' OR (BINARY u.auth_mode='default' AND EXISTS (SELECT 1 FROM settings s WHERE s.module='common' AND s.keyword='auth_mode' AND s.value='1')))";
    $nonanon="NOT EXISTS (SELECT 1 FROM settings s WHERE s.module='common' AND s.keyword='anonymous_user_id' AND u.usr_id=CAST(s.value AS UNSIGNED))";
    $admin="EXISTS (SELECT 1 FROM rbac_ua ua INNER JOIN settings s ON s.module='common' AND s.keyword='system_role_id' AND ua.rol_id=CAST(s.value AS UNSIGNED) WHERE ua.usr_id=u.usr_id)";
    $names="'auth_authhk_mfa10_totp','auth_authhk_mfa10_policy','auth_authhk_mfa10_login_chal','auth_authhk_mfa10_login_attempt','auth_authhk_mfa10_audit'";
    need(sql($db,"SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ($names);")==='0','Installation vierge uniquement : anciennes tables MFA présentes.');
    need(sql($db,"SELECT COUNT(*) FROM settings WHERE module='common' AND keyword IN ('system_role_id','anonymous_user_id'); SELECT COUNT(*) FROM usr_data u WHERE usr_id=$uid AND active=1 AND $local AND $nonanon AND $admin; SELECT COUNT(*) FROM usr_data u WHERE u.active=1 AND $nonanon AND NOT COALESCE($local,0);")==="2\n1\n0",'Secours et authentification locale uniquement non vérifiés.');
    $runuser=is_executable('/usr/sbin/runuser')?'/usr/sbin/runuser':'/sbin/runuser';
    $out=run([$runuser,'-u',$web,'--',PHP_BINARY,$plugin.'/maintenance/native.php','status',$root,$client,$db,$identity],$root);
    need(preg_match('/^MFA_LIFECYCLE_JSON (.+)$/m',$out,$match)===1,'ILIAS : état natif non lu.');
    $info=json_decode($match[1],true,16,JSON_THROW_ON_ERROR);
    need($info['known']===true && $info['installed']===false && $info['activated']===false && $info['available']==='1.1.0','Le plugin doit être découvert mais jamais installé.');
    echo "OK : ILIAS mono-client, base locale, compte de secours et installation vierge.\n";
    return $identity;
}
function stageRuntime(string $root,string $plugin,string $runtime,array $mode): void {
    mkdirSafe($runtime);
    mkdirSafe($runtime.'/classes'); mkdirSafe($runtime.'/vendor');
    mkdirSafe($runtime.'/src');
    foreach (['FactorStore','TotpService','SecretCipher','PilotEnrollment','LoginContext', 'LoginAttemptLimiter','LoginChallenge','LoginSessionProof','SqlLoginAttemptLimiter','SqlChallengeStore','SqlUserPolicyStore','RecoveryCodes','EnrollmentStore','LoginChallenge061','ProvisioningQr','PersonalAction','AuditStore','SqlAttemptGate071'] as $name) {
        writeNew($runtime.'/src/'.$name.'.php',readTrusted($plugin.'/src/'.$name.'.php'));
    }
    writeNew($runtime.'/classes/class.ilMfa10FactorStore.php',readTrusted($plugin.'/classes/class.ilMfa10FactorStore.php'));
    writeNew($runtime.'/vendor/mfa-otp-bootstrap.php',readTrusted($plugin.'/vendor/mfa-otp-bootstrap.php'));
    foreach (['bridge','personal'] as $name) writeNew($runtime.'/'.$name.'.php',readTrusted($plugin.'/maintenance/runtime/'.$name.'.php.txt'));
    $deps=$root.'/.mfa-dependencies'; $data=jsonFile($deps.'/composer/installed.json'); $installed=[];
    foreach (($data['packages']??$data) as $p) $installed[$p['name']]=ltrim($p['version'],'v');
    foreach (['spomky-labs/otphp'=>'11.6.0','bacon/bacon-qr-code'=>'3.1.1','dasprid/enum'=>'1.0.7'] as $p=>$v) {
        need(($installed[$p]??null)===$v,'Dépendance absente ou version différente : '.$p);
        $pdir=$runtime.'/vendor/'.$p; if (!exists(dirname($pdir))) mkdirSafe(dirname($pdir)); mkdirSafe($pdir);
        cloneTree($deps.'/'.$p.'/src',$pdir.'/src');
        writeNew($pdir.'/LICENSE',readTrusted($deps.'/'.$p.'/LICENSE'));
    }
    foreach (['bridge_sha256'=>'/bridge.php','personal_sha256'=>'/personal.php','personal_action_sha256'=>'/src/PersonalAction.php',
        'enrollment_store_sha256'=>'/src/EnrollmentStore.php','audit_store_sha256'=>'/src/AuditStore.php','SqlAttemptGate071_sha256'=>'/src/SqlAttemptGate071.php',
        'SqlLoginAttemptLimiter_sha256'=>'/src/SqlLoginAttemptLimiter.php','LoginChallenge061_sha256'=>'/src/LoginChallenge061.php'] as $field=>$relative) {
        $mode[$field]=hash_file('sha256',$runtime.$relative);
    }
    $mode['runtime_tree_sha256']=digestTree($runtime);
    writeNew($runtime.'/policy-mode.json',json_encode($mode,JSON_THROW_ON_ERROR)); syncPath($runtime);
    // Load with native ILIAS dependencies before any core write. Separate
    // process so the candidate cannot pollute the manager's class state.
    echo run([PHP_BINARY,'-r','require $argv[1]."/vendor/composer/vendor/autoload.php"; require $argv[2]."/personal.php"; if (!class_exists("ilMfa61Bridge",false)||!class_exists("ilMfa62Personal",false)) exit(2); echo "OK : runtime et autoloader natif.\\n";','--',$root,$runtime],$root);
}
function checkManifest(string $root,array $specs,array $m): array {
    need(($m['format']??null)==='mfa-php-110' && ($m['version']??null)===$specs['version'] && isset($m['files'],$m['rescue'],$m['epoch'])
        && is_int($m['rescue']) && $m['rescue']>0 && $m['rescue']<=2147483647 && is_string($m['epoch']) && preg_match('/\A[0-9a-f]{64}\z/',$m['epoch'])===1
        && array_keys($m['files'])===array_keys($specs['files']),'Transaction inconnue : utiliser le gestionnaire d’origine.');
    $results=[]; $i=0;
    foreach ($specs['files'] as $relative=>$spec) {
        $b=$root.'/.mfa-core-patch/'.$i++.'.bak'; $original=readTrusted($b); matchOriginal($original,$spec,$relative);
        $item=$m['files'][$relative]; $patched=hash('sha256',patchBytes($original,$spec,$m['rescue'],$m['epoch']));
        need($item['patched']===$patched && $item['original']===$spec['sha256'] && metadata($b)===$item['metadata'],'Sauvegarde incohérente : '.$relative);
        $target=$root.'/'.$relative; $hash=hash('sha256',readTrusted($target));
        need(metadata($target)===$item['metadata'] && in_array($hash,[$patched,$spec['sha256']],true),'Conflit de restauration : '.$relative);
        $results[$relative]=['backup'=>$b,'state'=>$hash===$patched?'patched':'original','sha'=>$spec['sha256']];
    }
    return $results;
}
function verifyRuntime(string $runtime,array $m): void {
    $mode=jsonFile($runtime.'/policy-mode.json');
    $hashes=[]; foreach ($m['files'] as $p=>$v) $hashes[$p]=$v['patched'];
    need(($mode['schema']??null)===5 && ($mode['rescue_user_id']??null)===$m['rescue']
        && ($mode['epoch']??null)===$m['epoch'] && ($mode['patched']??null)===$hashes
        && ($mode['runtime_tree_sha256']??null)===digestTree($runtime),'Descripteur ou runtime incohérent.');
}
function restoreCore(string $root,array $specs): void {
    $state=$root.'/.mfa-core-patch'; $runtime=$root.'/.mfa-login-runtime';
    if (!exists($state)) {
        need(!exists($runtime),'Runtime orphelin : diagnostic manuel.');
        foreach ($specs['files'] as $p=>$s) matchOriginal(readTrusted($root.'/'.$p),$s,$p);
        echo "Cœur déjà original.\n"; return;
    }
    $m=jsonFile($state.'/manifest.json'); $results=checkManifest($root,$specs,$m);
    // All originals and installed files must pass before ANY restore write.
    foreach ($results as $r) lint($r['backup']);
    foreach ($results as $p=>$r) if ($r['state']==='patched') substitute($r['backup'],$root.'/'.$p,$r['sha']);
    foreach ($specs['files'] as $p=>$s) matchOriginal(readTrusted($root.'/'.$p),$s,$p);
    // Archive rather than delete. Move runtime first; if interrupted, the
    // journal still allows an idempotent restoration.
    if (exists($runtime)) { trusted($runtime,true); need(rename($runtime,$state.'/runtime-restored'),'Archivage runtime impossible.'); }
    syncPath($state);
    $archive=$root.'/.mfa-core-restored-'.bin2hex(random_bytes(16));
    need(rename($state,$archive),'Archivage sauvegarde impossible.'); syncPath($root);
    echo "Cœur officiel restauré et vérifié. Archive : $archive\n";
}
