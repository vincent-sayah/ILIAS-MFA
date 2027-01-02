<?php
declare(strict_types=1);
// Isolated database double, no ILIAS installation and no database writes.
// Reproduces the conditions of the actual SQL; does not qualify MariaDB concurrency.
interface ilDBInterface {}
final class ilDBPdoMySQLInnoDB implements ilDBInterface
{
    public array $policy = [];
    public array $factor = [];
    public array $account = [];
    private bool $active=false;
    private array $snapshot=[];
    public bool $rejectWrite=false;

    public function query(string $sql): array
    {
        if (str_contains($sql,'@@session.autocommit')) {
            return ['mfa_autocommit'=>1,'mfa_in_transaction'=>(int)$this->active];
        }
        if (str_contains($sql,'information_schema.TABLES')) return ['mfa_innodb'=>6];
        throw new RuntimeException('Unexpected query');
    }
    public function queryF(string $sql,array $types,array $args): ?array
    {
        $uid=$args[0];
        if (str_contains($sql,'auth_authhk_mfa10_policy')) return $this->policy[$uid]??null;
        if (str_contains($sql,'auth_authhk_mfa10_totp')) return $this->factor[$uid]??null;
        if (str_contains($sql,'FROM usr_data')) return $this->account[$uid]??null;
        throw new RuntimeException('Unexpected queryF');
    }
    public function fetchAssoc(?array $result): ?array { return $result; }
    public function manipulate(string $sql): void
    {
        if ($sql==='START TRANSACTION READ WRITE' && !$this->active) {
            $this->active=true; $this->snapshot=[$this->policy,$this->factor]; return;
        }
        if ($this->active && $sql==='ROLLBACK AND NO CHAIN NO RELEASE') {
            [$this->policy,$this->factor]=$this->snapshot;
            $this->active=false; return;
        }
        if ($this->active && $sql==='COMMIT AND NO CHAIN NO RELEASE') {
            $this->active=false; return;
        }
        throw new RuntimeException('Unexpected transaction');
    }
    public function manipulateF(string $sql,array $types,array $args): int
    {
        if (!$this->active) throw new RuntimeException('Mutation outside transaction');
        if ($this->rejectWrite) return 0;
        if (str_starts_with($sql,'INSERT INTO auth_authhk_mfa10_policy')) {
            [$uid,$required,$revision,$time,$actor,$setup]=$args;
            if (isset($this->policy[$uid])) return 0;
        } elseif (str_starts_with($sql,'UPDATE auth_authhk_mfa10_policy')) {
            [$revision,$time,$actor,$setup,$uid,$expected]=$args;
            $p=$this->policy[$uid]??null;
            if ($p===null || $p['revision']!==$expected || $p['mfa_required']!==0
                || $p['setup_allowed']!==0 || $p['totp_only']!==0) return 0;
            if (!str_contains($sql,'AND mfa_required=0 AND setup_allowed=0 AND totp_only=0')) {
                throw new RuntimeException('Missing conditional update');
            }
            $required=1;
        } else {
            throw new RuntimeException('Opt-in must never modify factors');
        }
        $this->policy[$uid]=['mfa_required'=>$required,'revision'=>$revision,'setup_allowed'=>$setup,
            'totp_only'=>0,'changed_by'=>$actor,'changed_at'=>$time];
        return 1;
    }
}
// Load the concrete table constants used by EnrollmentStore::transaction(),
// in the same dependency order as the native bridge.
foreach (['EmailOtp','EmailOtpStore','AuditStore','PersonalAction','EnrollmentStore'] as $name) {
    require __DIR__.'/../MultiFactorAuth/src/'.$name.'.php';
}
use IliasMfa\PersonalAction;
use IliasMfa\EnrollmentStore;
function check(bool $ok,string $label): void
{
    if (!$ok) throw new RuntimeException('FAIL: '.$label);
    echo 'OK: '.$label.PHP_EOL;
}
$rev=str_repeat('a',64);
$stale=str_repeat('b',64);
$disabled=['required'=>false,'setup'=>false,'totp_only'=>false,'revision'=>$rev];
check(PersonalAction::canEnable(null,false),'no policy: enable permitted');
check(!PersonalAction::canEnable(null,true),'orphan factor fails closed');
check(PersonalAction::canEnable($disabled,false),'disabled without factor: enable permitted');
check(PersonalAction::canEnable($disabled,true),'disabled with retained factor: enable permitted');
check(!PersonalAction::canEnable(array_replace($disabled,['required'=>true]),false),'required policy cannot be overridden');
check(!PersonalAction::canEnable(array_replace($disabled,['totp_only'=>true]),true),'TOTP restriction cannot be overridden');
check(!PersonalAction::canEnable(array_replace($disabled,['setup'=>true]),false),'pending setup cannot be overwritten');

$attributes=PersonalAction::codeFieldAttributes();
check(!str_contains($attributes,'{')&&!str_contains($attributes,'}'),'HTML OTP attribute contains no ILIAS template placeholder');
check(preg_match('/pattern="([^"]+)"/',$attributes,$m)===1,'HTML OTP pattern present');
$pattern='/\A'.$m[1].'\z/';
foreach (['000000','012345','999999'] as $value) check(preg_match($pattern,$value)===1,'HTML six-digit code accepted');
foreach (['12345','1234567','12a456','１２３４５６','12345 ',' 123456',''] as $value) {
    check(preg_match($pattern,$value)===0,'HTML invalid code rejected');
}

$db=new ilDBPdoMySQLInnoDB();
$store=new EnrollmentStore($db);
$yes=static fn(array $a):bool=>true;
$no=static fn(array $a):bool=>false;
$retain=static fn(array $account,array $factor):bool=>true;
$denyRetain=static fn(array $account,array $factor):bool=>false;
$inactive=['mfa_required'=>0,'setup_allowed'=>0,'totp_only'=>0,'revision'=>$rev];
$totp=['factor_method'=>'totp','email_binding'=>'','ciphertext'=>'test-ciphertext','last_counter'=>10,'recovery_hashes'=>'test-hashes'];
$email=array_replace($totp,['factor_method'=>'email','email_binding'=>str_repeat('c',64),'last_counter'=>0]);
for ($uid=1;$uid<=8;$uid++) $db->account[$uid]=['active'=>1,'auth_mode'=>'local','email'=>'test@example.org'];
check(!$store->personalAuthorize(1,100,$no)&&!isset($db->policy[1]),'bad password leaves fresh account unchanged');
check($store->personalAuthorize(1,100,$yes)&&$db->policy[1]['mfa_required']===1&&$db->policy[1]['setup_allowed']===1,'fresh opt-in requires enrollment');
check(!$store->personalAuthorize(1,101,$yes,$db->policy[1]['revision']),'required policy refused');
$db->policy[2]=$inactive;
check(!$store->personalAuthorize(2,100,$yes,$stale)&&$db->policy[2]===$inactive,'stale revision refused');
check(!$store->personalAuthorize(2,100,$no,$rev)&&$db->policy[2]===$inactive,'bad password retains disabled policy');
check($store->personalAuthorize(2,100,$yes,$rev)&&$db->policy[2]['setup_allowed']===1
    &&$db->policy[2]['mfa_required']===1&&$db->policy[2]['revision']!==$rev,'disabled empty account: new enrollment authorized');
$db->policy[3]=$inactive; $db->factor[3]=$totp;
check($store->personalAuthorize(3,100,$yes,$rev,$retain)&&$db->factor[3]===$totp
    &&$db->policy[3]['mfa_required']===1&&$db->policy[3]['setup_allowed']===0,'disabled TOTP: retain factor and require existing proof');
$db->policy[4]=$inactive; $db->factor[4]=$email;
check(!$store->personalAuthorize(4,100,$yes,$rev)&&$db->policy[4]===$inactive,'retained factor requires verifier');
check(!$store->personalAuthorize(4,100,$yes,$rev,$denyRetain)&&$db->policy[4]===$inactive
    &&$db->factor[4]===$email,'changed or unavailable mailbox refused');
check($store->personalAuthorize(4,100,$yes,$rev,$retain)&&$db->factor[4]===$email
    &&$db->policy[4]['setup_allowed']===0,'valid retained email factor re-enabled without replacement');
$db->policy[5]=array_replace($inactive,['mfa_required'=>1,'totp_only'=>1]);
check(!$store->personalAuthorize(5,100,$yes,$rev,$retain),'administrator TOTP restriction refused');
$db->factor[6]=$totp;
check(!$store->personalAuthorize(6,100,$yes,null,$retain)&&!isset($db->policy[6]),'orphan factor not repaired silently');
$db->policy[7]=$inactive;
$db->rejectWrite=true;
check(!$store->personalAuthorize(7,100,$yes,$rev)&&$db->policy[7]===$inactive,'failed SQL update does not enable MFA');
$db->rejectWrite=false;
check(!$store->personalAuthorize(8,100,$yes,'bad-revision'),'invalid revision rejected');

echo "Personal opt-in and form regression tests completed (database double only).\n";
