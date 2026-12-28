<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') exit(2);
interface ilDBInterface {
    public function queryF(string $sql,array $types,array $values);
    public function fetchAssoc($statement): ?array;
    public function manipulateF(string $sql,array $types,array $values): int;
}
foreach (['LoginAttemptLimiter','SqlLoginAttemptLimiter','SqlAttemptGate071','LoginContext','LoginChallenge061','RecoveryCodes'] as $name)
    require __DIR__.'/../src/'.$name.'.php';

use IliasMfa\SqlAttemptGate071;
use IliasMfa\LoginChallenge061;
use IliasMfa\LoginContext;
use IliasMfa\RecoveryCodes;

final class GateState {
    public array $rows = [];
    public array $locks = [];
}
final class GateDb implements ilDBInterface {
    public bool $failRelease = false;
    public bool $failReset = false;
    public function __construct(private GateState $state, private int $id) {}
    public function queryF(string $sql,array $types,array $values) {
        [$uid] = $values;
        $owner = $this->state->locks[$uid] ?? null;
        if (str_starts_with($sql,'SELECT GET_LOCK(')) {
            if ($owner !== null) return ['value'=>0];
            $this->state->locks[$uid] = $this->id;
            return ['value'=>'1'];
        }
        if (str_starts_with($sql,'SELECT RELEASE_LOCK(')) {
            if ($owner !== $this->id) return ['value'=>0];
            unset($this->state->locks[$uid]);
            return ['value'=>$this->failRelease ? 0 : 1];
        }
        if (str_starts_with($sql,'SELECT IS_USED_LOCK(')) return ['value'=>$owner === null ? null : (int)($owner === $this->id)];
        if (str_starts_with($sql,'SELECT window_start, attempts')) return $this->state->rows[$uid] ?? null;
        throw new LogicException('Unexpected fixture query.');
    }
    public function fetchAssoc($statement): ?array { return $statement; }
    public function manipulateF(string $sql,array $types,array $values): int {
        if (str_starts_with($sql,'INSERT INTO ')) {
            [$uid,$now] = $values;
            if (isset($this->state->rows[$uid])) return 0;
            $this->state->rows[$uid] = ['window_start'=>$now,'attempts'=>0];
            return 1;
        }
        if (str_contains($sql,'SET attempts = CASE')) {
            if (count($values) !== 7 || $types !== array_fill(0,7,'integer')) throw new LogicException('Unexpected reservation parameters.');
            [$cutoff,$cutoffAgain,$now,$uid,$nowAgain,$cutoffLast,$limit] = $values;
            if ($cutoff !== $cutoffAgain || $cutoff !== $cutoffLast || $now !== $nowAgain || $limit !== 5) {
                throw new LogicException('Unexpected reservation values.');
            }
            $row = $this->state->rows[$uid];
            if ($row['window_start'] > $now || ($row['window_start'] > $cutoff && $row['attempts'] >= $limit)) return 0;
            $this->state->rows[$uid] = $row['window_start'] <= $cutoff
                ? ['window_start'=>$now,'attempts'=>1]
                : ['window_start'=>$row['window_start'],'attempts'=>$row['attempts']+1];
            return 1;
        }
        if (str_contains($sql,'SET window_start=%s')) {
            if (count($values) !== 5 || $types !== array_fill(0,5,'integer')) throw new LogicException('Unexpected block parameters.');
            [$now,$uid,$limit,$cutoff,$lockUid] = $values;
            if ($now !== $cutoff || $uid !== $lockUid || $limit !== 5) throw new LogicException('Unexpected block values.');
            $row = $this->state->rows[$uid];
            if (($this->state->locks[$uid] ?? null) !== $this->id || $row['attempts'] !== $limit || $row['window_start'] > $now) return 0;
            $this->state->rows[$uid]['window_start'] = $now;
            return (int)($row['window_start'] !== $now);
        }
        if (str_starts_with($sql,'DELETE FROM ')) {
            if (count($values) !== 2 || $types !== ['integer','integer'] || $values[0] !== $values[1]) {
                throw new LogicException('Unexpected reset parameters.');
            }
            [$uid] = $values;
            if ($this->failReset || ($this->state->locks[$uid] ?? null) !== $this->id || !isset($this->state->rows[$uid])) return 0;
            unset($this->state->rows[$uid]); return 1;
        }
        throw new LogicException('Unexpected fixture write.');
    }
}
function check071(bool $value,string $label): void {
    if (!$value) throw new RuntimeException($label);
    echo "OK 0.7.1 : $label\n";
}
function refused(callable $fn): bool {
    try { $fn(); } catch (RuntimeException $e) { return true; }
    return false;
}
$state = new GateState();
$db = new GateDb($state,1); $db2 = new GateDb($state,2);
$a = new SqlAttemptGate071($db,'fixture'); $b = new SqlAttemptGate071($db2,'fixture');
$ctx = new LoginContext('fixture',101,'fixture-session',str_repeat('a',64),str_repeat('b',64));
$seen = [];
$recovery = new RecoveryCodes(str_repeat('k',32));
$issued = $recovery->generate('fixture',101,'fixture-factor');
$hashes = $issued['hashes'];
$verify = static function (string $client,int $uid,string $code,int $now) use (&$seen,$recovery,&$hashes): bool {
    if (strlen($code) === 32) {
        $next = $recovery->consume($client,$uid,'fixture-factor',$hashes,$code);
        if ($next === null) return false;
        $hashes = $next;
        return true;
    }
    if ($code !== '123456' || isset($seen[$now])) return false;
    $seen[$now] = true; return true;
};
$attempt = static function (SqlAttemptGate071 $gate, int $now, string $code, bool $csrf = true) use ($ctx,$verify): bool {
    return $gate->run(101,static function () use ($gate,$ctx,$verify,$now,$code,$csrf): bool {
        $engine = new LoginChallenge061($gate,$verify);
        $challenge = $engine->begin($ctx,$now);
        $ok = $engine->submit($challenge,$ctx,$csrf ? $challenge['csrf'] : str_repeat('0',64),$code,$now);
        if ($ok) $gate->accept(101);
        return $ok;
    });
};
for ($i=0;$i<8;$i++) {
    check071($attempt($i%2 ? $a : $b,1000+$i,$i%2 ? '123456' : $issued['codes'][$i])
        && !isset($state->rows[101]), 'validation réussie sans épuisement du quota');
}
check071(!$attempt($a,1008,'123456',false) && !isset($state->rows[101]),'CSRF invalide sans consommation');
check071(!$attempt($a,1008,$issued['codes'][0]) && $state->rows[101]['attempts']===1,'rejeu récupération refusé après succès');
check071($attempt($b,1009,$issued['codes'][7]) && !isset($state->rows[101]),'autre code de récupération valide réinitialise');
check071($attempt($a,1010,'123456') && !$attempt($b,1010,'123456')
    && $state->rows[101]['attempts']===1,'rejeu TOTP refusé et compté');
for ($i=0;$i<3;$i++) check071(!$attempt($a,1011+$i,'000000'),'échec réservé');
check071($attempt($b,1014,'123456') && !isset($state->rows[101]),'succès au cinquième essai réinitialise');
for ($i=0;$i<5;$i++) check071(!$attempt($a,1020+10*$i,'000000'),'échec consécutif');
check071($b->remaining(101,1060)===300,'cinquième échec : 300 secondes');
check071(!$attempt($b,1061,'123456') && $a->remaining(101,1061)===299,'code valide bloqué sans prolongation');
check071($a->run(102,static function()use($a):bool {
    $ok=$a->reserve('fixture',102,1061); if($ok)$a->accept(102); return $ok;
}),'autre compte indépendant');
check071($b->remaining(101,1359)===1 && !$attempt($a,1359,'123456'),'frontière du blocage');
check071($b->remaining(101,1360)===0 && $attempt($b,1360,'123456'),'expiration et nouveau succès');
$a->run(101,static function()use($a,$b):void {
    check071($a->reserve('fixture',101,1400),'réservation sous verrou');
    check071(refused(static fn()=> $b->run(101,static fn()=>true)),'autre connexion exclue');
    check071(refused(static fn()=> $b->accept(101)),'remise à zéro concurrente refusée');
    check071(!$a->reserve('fixture',101,1400),'pas de seconde réservation dans la même opération');
    $a->accept(101);
});
check071(!$state->locks && !isset($state->rows[101]),'verrou libéré après succès');
check071(refused(static fn()=> $a->run(101,static function()use($a):void{
    $a->reserve('fixture',101,1401); throw new RuntimeException('fixture');
})) && !$state->locks && $state->rows[101]['attempts']===1,'panne : réservation conservée et verrou libéré');
$db->failReset = true;
check071(refused(static fn()=> $attempt($a,1402,'123456')) && !$state->locks && $state->rows[101]['attempts']===2,'échec reset interdit le succès');
$db->failReset = false;
$db->failRelease = true;
check071(refused(static fn()=> $attempt($a,1403,'123456')) && !$state->locks,'échec libération interdit le succès');
$db->failRelease = false;
check071(refused(static fn()=> $a->accept(101)),'aucune remise à zéro hors verrou');
$state->rows[101]=['window_start'=>1500,'attempts'=>5];
check071(refused(static fn()=> $b->remaining(101,1499)) && !$attempt($a,1499,'123456'),'recul horaire : refus, pas de faux délai');
echo "Tous les contrôles du quota 0.7.1 sont passés. Aucune base réelle touchée.\n";
