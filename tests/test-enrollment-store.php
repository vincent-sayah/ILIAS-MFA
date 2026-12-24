<?php

declare(strict_types=1);

if (PHP_SAPI !== 'cli') exit(2);
require __DIR__.'/../src/LoginContext.php';
require __DIR__.'/../src/RecoveryCodes.php';
require __DIR__.'/../src/EnrollmentStore.php';
require __DIR__.'/../src/LoginAttemptLimiter.php';
require __DIR__.'/../src/LoginChallenge061.php';
use IliasMfa\LoginContext;
use IliasMfa\RecoveryCodes;
use IliasMfa\EnrollmentStore;

interface ilDBInterface {
    public function queryF(string $sql,array $types,array $values);
    public function fetchAssoc($statement): ?array;
    public function manipulateF(string $sql,array $types,array $values): int;
    public function supportsTransactions(): bool;
    public function beginTransaction(): bool;
    public function rollback(): bool;
    public function commit(): bool;
}

/** Synthetic transaction adapter; SQL execution on real MariaDB is separate. */
final class EnrollmentFixture implements ilDBInterface {
    public array $policy = [];
    public array $factor = [];
    public array $challenge = [];
    public bool $failWrite = false;
    public bool $transaction = true;
    private ?array $before = null;
    public function supportsTransactions(): bool { return $this->transaction; }
    public function beginTransaction(): bool {
        if ($this->before !== null) return false;
        $this->before = [$this->policy,$this->factor,$this->challenge];
        return true;
    }
    public function rollback(): bool {
        if ($this->before === null) return false;
        [$this->policy,$this->factor,$this->challenge] = $this->before;
        $this->before = null;
        return true;
    }
    public function commit(): bool { $this->before = null; return true; }
    public function queryF(string $sql,array $types,array $values) {
        if ($types !== ['integer'] || count($values)!==1) throw new RuntimeException('Unexpected fixture query.');
        $uid = $values[0];
        if (str_starts_with($sql,'SELECT mfa_required, revision, setup_allowed FROM ')) return $this->policy[$uid] ?? null;
        if (str_starts_with($sql,'SELECT ciphertext, recovery_hashes FROM ')) return $this->factor[$uid] ?? null;
        if ($sql === 'SELECT usr_id FROM usr_data WHERE usr_id=%s FOR UPDATE') return ['usr_id'=>$uid];
        throw new RuntimeException('Unexpected fixture SQL.');
    }
    public function fetchAssoc($statement): ?array { return $statement; }
    public function manipulateF(string $sql,array $types,array $values): int {
        if (substr_count($sql,'%s') !== count($values) || count($values) !== count($types)) throw new RuntimeException('Invalid fixture placeholders.');
        if (str_starts_with($sql,'INSERT INTO '.EnrollmentStore::POLICY)) {
            [$uid,$required,$revision,$at,$actor,$setup]=$values;
            if (isset($this->policy[$uid])) return 0;
            $this->policy[$uid]=['mfa_required'=>$required,'revision'=>$revision,'setup_allowed'=>$setup];
            return 1;
        }
        if (str_starts_with($sql,'UPDATE '.EnrollmentStore::POLICY.' SET mfa_required=')) {
            [$required,$revision,$at,$actor,$setup,$uid,$expected]=$values;
            if (($this->policy[$uid]['revision'] ?? null) !== $expected) return 0;
            $this->policy[$uid]=['mfa_required'=>$required,'revision'=>$revision,'setup_allowed'=>$setup];
            return 1;
        }
        if (str_starts_with($sql,'DELETE FROM '.EnrollmentStore::FACTOR)) {
            [$uid,$ciphertext]=$values;
            if (($this->factor[$uid]['ciphertext'] ?? null)!==$ciphertext || $this->failWrite) return 0;
            unset($this->factor[$uid]); return 1;
        }
        if (str_starts_with($sql,'DELETE FROM '.EnrollmentStore::CHALLENGE)) {
            [$uid,$binding,$lease,$blob]=$values;
            if (($this->challenge[$uid] ?? null)!==[$binding,$lease,$blob]) return 0;
            unset($this->challenge[$uid]); return 1;
        }
        if (str_starts_with($sql,'INSERT INTO '.EnrollmentStore::FACTOR)) {
            [$uid,$ciphertext,$counter,$now,$hashes]=$values;
            if (isset($this->factor[$uid]) || $this->failWrite) return 0;
            $this->factor[$uid]=['ciphertext'=>$ciphertext,'recovery_hashes'=>$hashes,'last_counter'=>$counter];
            return 1;
        }
        if (str_starts_with($sql,'UPDATE '.EnrollmentStore::POLICY.' SET setup_allowed=0')) {
            [$revision,$now,$actor,$uid,$expected]=$values;
            if (($this->policy[$uid]['revision'] ?? null)!==$expected || $this->policy[$uid]['setup_allowed']!==1) return 0;
            $this->policy[$uid]=['mfa_required'=>1,'revision'=>$revision,'setup_allowed'=>0];
            return 1;
        }
        if (str_starts_with($sql,'UPDATE '.EnrollmentStore::FACTOR.' SET recovery_hashes=')) {
            [$hashes,$uid,$ciphertext,$expected]=$values;
            if (($this->factor[$uid]['ciphertext'] ?? null)!==$ciphertext || $this->factor[$uid]['recovery_hashes']!==$expected) return 0;
            $this->factor[$uid]['recovery_hashes']=$hashes;
            return 1;
        }
        throw new RuntimeException('Unexpected fixture write.');
    }
}
function checkEnrollment(bool $ok,string $label): void {
    if (!$ok) throw new RuntimeException('FAIL: '.$label);
    echo "OK 0.6.1 : ".$label."\n";
}
$db=new EnrollmentFixture();
$m=new EnrollmentStore($db);
$codes=new RecoveryCodes(random_bytes(32));
$created=$codes->generate('fixture',101,'ciphertext-fixture');
checkEnrollment(count($created['codes'])===8 && RecoveryCodes::validHashes($created['hashes']),'huit codes distincts');
foreach ($created['codes'] as $code) {
    checkEnrollment(preg_match('/\A[0-9a-f]{32}\z/',$code)===1 && !in_array($code,$created['hashes'],true),'code 128 bits absent du stockage des empreintes');
}
$code=$created['codes'][0];
checkEnrollment($codes->consume('other',101,'ciphertext-fixture',$created['hashes'],$code)===null,'autre client rejeté');
checkEnrollment($codes->consume('fixture',102,'ciphertext-fixture',$created['hashes'],$code)===null,'autre compte rejeté');
checkEnrollment($codes->consume('fixture',101,'other-factor',$created['hashes'],$code)===null,'ancien facteur rejeté');
checkEnrollment(!$m->change(101,99,'enable',null,1000),'activation ordinaire sans facteur refusée');
checkEnrollment(!$m->change(101,101,'authorize',null,1000),'auto-autorisation refusée');
checkEnrollment($m->change(101,99,'authorize',null,1000),'autorisation explicite');
$p=$m->policy(101);
checkEnrollment($p['required'] && $p['setup'],'MFA obligatoire pendant enrôlement');
checkEnrollment(!$m->change(101,99,'disable',null,1000),'révision obsolète refusée');
$ctx=new LoginContext('fixture',101,'session-test',str_repeat('a',64),str_repeat('b',64));
$lease=str_repeat('c',64);
$db->challenge[101]=[$ctx->sessionBinding,$lease,''];
$db->failWrite=true;
checkEnrollment(!$m->complete($ctx,$lease,'ciphertext-fixture',33,$created['hashes'],1001,fn()=>true),'échec insertion');
checkEnrollment($m->policy(101)===$p && !isset($db->factor[101]) && isset($db->challenge[101]),'rollback atomique');
$db->failWrite=false;
checkEnrollment(!$m->complete($ctx,$lease,'ciphertext-fixture',33,$created['hashes'],1001,fn()=>false),'contexte modifié refusé');
checkEnrollment(!$m->complete($ctx,str_repeat('d',64),'ciphertext-fixture',33,$created['hashes'],1001,fn()=>true),'claim obsolète refusé');
checkEnrollment($m->complete($ctx,$lease,'ciphertext-fixture',33,$created['hashes'],1001,fn()=>true),'enrôlement transactionnel');
$p2=$m->policy(101);
checkEnrollment($p2['required'] && !$p2['setup'] && $p2['revision']!==$p['revision'] && !isset($db->challenge[101]),'autorisation et défi consommés');
checkEnrollment(!$m->complete($ctx,$lease,'ciphertext-fixture',33,$created['hashes'],1002,fn()=>true),'enrôlement non rejouable');
checkEnrollment($m->recover('fixture',101,$code,$codes),'récupération valide');
checkEnrollment(!$m->recover('fixture',101,$code,$codes),'réutilisation code récupération refusée');
$db->failWrite=true;
checkEnrollment(!$m->change(101,99,'reset',$p2['revision'],1003) && $m->policy(101)===$p2 && isset($db->factor[101]),'reset en échec rollback');
$db->failWrite=false;
checkEnrollment($m->change(101,99,'reset',$p2['revision'],1004),'reset explicite');
$p3=$m->policy(101);
checkEnrollment($p3['required'] && $p3['setup'] && !isset($db->factor[101]),'reset conserve MFA obligatoire et révoque codes');
checkEnrollment(!$m->recover('fixture',101,$created['codes'][1],$codes),'ancien code après reset refusé');
checkEnrollment($m->change(101,99,'disable',$p3['revision'],1005) && !$m->policy(101)['setup'],'désactivation révoque autorisation');
$db->transaction=false;
try { $m->change(102,99,'authorize',null,1006); throw new LogicException('transaction unavailable accepted'); }
catch (RuntimeException $e) { checkEnrollment($e->getMessage()==='MFA transaction unavailable.','absence transaction refusée'); }
$limiter = new class implements \IliasMfa\LoginAttemptLimiter {
    public int $calls=0;
    public function reserve(string $client,int $userId,int $now): bool { return ++$this->calls <= 5; }
};
$engine=new \IliasMfa\LoginChallenge061($limiter,static fn(string $client,int $uid,string $otp,int $now): bool =>
    $client==='fixture' && $uid===101 && $otp===$code);
$state=$engine->begin($ctx,2000);
checkEnrollment(!$engine->submit($state,$ctx,'bad',$code,2001) && $limiter->calls===0,'CSRF invalide sans consommation');
$token=$state['csrf'];
checkEnrollment(!$engine->submit($state,$ctx,$token,'malformed',2001) && $limiter->calls===1,'format incorrect limité');
checkEnrollment(!$engine->submit($state,$ctx,$token,$code,2001) && $limiter->calls===1,'ancien formulaire refusé');
checkEnrollment($engine->submit($state,$ctx,$state['csrf'],$code,2001) && $state===[] && $limiter->calls===2,'récupération utilise le défi natif limité');
checkEnrollment(!$engine->submit($state,$ctx,$token,$code,2001),'défi à usage unique');
echo "Tests isolés 0.6.1 terminés, aucune donnée ILIAS touchée.\n";
