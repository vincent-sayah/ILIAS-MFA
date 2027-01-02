<?php
declare(strict_types=1);
// Isolated interface double: no native ILIAS or database connection.
interface ilDBInterface {
    public function manipulateF($sql,$types,$args);
    public function queryF($sql,$types,$args);
    public function fetchAssoc($result);
}
final class TestDB implements ilDBInterface {
    public array $rows=[];
    public function manipulateF($sql,$types,$a) {
        if (str_starts_with($sql,'INSERT IGNORE')) {
            if (isset($this->rows[$a[0]])) return 0;
            $this->rows[$a[0]]=['sent_at'=>0,'delivered'=>0]; return 1;
        }
        if (str_contains($sql,'SET sent_at=')) {
            [$sent,$exp,$bind,$nonce,$digest,$id,$now,$threshold]=$a;
            $old=$this->rows[$id]['sent_at'];
            if ($old>$now || ($old!==0 && $old>$threshold)) return 0;
            $this->rows[$id]=['sent_at'=>$sent,'expires_at'=>$exp,'binding'=>$bind,'nonce'=>$nonce,'digest'=>$digest,'delivered'=>0];
            return 1;
        }
        [$id,$bind,$nonce,$digest]=$a;
        $r=&$this->rows[$id];
        if ($r['binding']!==$bind || $r['nonce']!==$nonce || $r['digest']!==$digest) return 0;
        if (str_contains($sql,'SET delivered=1')) {
            if ($r['delivered']!==0) return 0;
            $r['delivered']=1; return 1;
        }
        if (str_contains($sql,"SET digest=''")) {
            if ($r['delivered']!==1 || $r['expires_at']<=$a[4]) return 0;
            $r['delivered']=0; $r['digest']=''; return 1;
        }
        throw new RuntimeException('Unexpected SQL');
    }
    public function queryF($sql,$types,$args) {return $this->rows[$args[0]]??null;}
    public function fetchAssoc($result) {return $result;}
}
require __DIR__.'/../MultiFactorAuth/src/LoginContext.php';
require __DIR__.'/../MultiFactorAuth/src/EmailOtp.php';
require __DIR__.'/../MultiFactorAuth/src/EmailOtpStore.php';
use IliasMfa\{LoginContext,EmailOtp,EmailOtpStore};
function check(bool $ok,string $label): void {
    if (!$ok) throw new RuntimeException('FAIL: '.$label);
    echo 'OK: '.$label.PHP_EOL;
}
$rev=str_repeat('a',64); $epoch=str_repeat('b',64); $ch=str_repeat('c',64);
$ctx=new LoginContext('test',7,'session-a',$rev,$epoch);
$other=new LoginContext('test',7,'session-b',$rev,$epoch);
$changed=new LoginContext('test',7,'session-a',str_repeat('d',64),$epoch);
$otp=new EmailOtp(str_repeat('x',32)); $email='test@example.org';
$binding=$otp->binding($ctx,'login',$ch,$email);
check(EmailOtp::validAddress($email)&&!EmailOtp::validAddress("bad@example.org\r\nBcc:x@example.org"),'strict recipient');
$i=$otp->issue($binding,1000,1100);
check(preg_match('/^[0-9]{6}$/D',$i['code'])===1,'six digits');
check($i['record']['expires_at']===1100,'deadline clipped');
check($otp->matches($i['record'],$binding,$i['code'],1099),'valid code');
check(!$otp->matches($i['record'],$binding,$i['code'],1100),'expiry');
check(!$otp->matches($i['record'],$binding,$i['code'],999),'future issuance refused');
foreach ([
    $otp->binding($other,'login',$ch,$email),
    $otp->binding($ctx,'enroll',$ch,$email),
    $otp->binding($changed,'login',$ch,$email),
    $otp->binding($ctx,'login',$ch,'other@example.org'),
    $otp->binding(new LoginContext('other',7,'session-a',$rev,$epoch),'login',$ch,$email),
    $otp->binding(new LoginContext('test',8,'session-a',$rev,$epoch),'login',$ch,$email)
] as $b) check(!$otp->matches($i['record'],$b,$i['code'],1001),'context isolation');
$wrong=$i['code']==='000000'?'000001':'000000';
check(!$otp->matches($i['record'],$binding,$wrong,1001),'wrong code');
check(!$otp->matches($i['record'],$binding,'12345',1001),'wrong length');
$db=new TestDB(); $store=new EmailOtpStore($db,$otp); $code='';
$send=function($to,$value) use (&$code,$email) { if($to!==$email)return false; $code=$value; return true; };
check($store->issue($ctx,'login',$ch,$email,2000,2300,$send),'send successful');
check(!isset($db->rows[7]['code'])&&strlen($db->rows[7]['digest'])===64,'no plaintext code field');
check(!$store->issue($other,'enroll',$ch,$email,2059,2300,$send),'cross-session cooldown');
check(!$store->consume($other,'login',$ch,$email,$code,2010),'cross-session consume rejected');
check($store->consume($ctx,'login',$ch,$email,$code,2010),'consume');
check(!$store->consume($ctx,'login',$ch,$email,$code,2011),'replay refused');
check(!$store->issue($ctx,'login',$ch,$email,2020,2300,$send),'cooldown after use');
check(!$store->issue($ctx,'login',$ch,$email,2060,2300,static fn()=>false),'SMTP failure');
check($db->rows[7]['delivered']===0,'failed delivery not valid');
check(!$store->issue($ctx,'login',$ch,$email,2061,2300,$send),'cooldown after SMTP failure');
check($store->issue($other,'login',$ch,$email,2120,2300,$send),'resend after delay');
check(!$store->consume($ctx,'login',$ch,$email,$code,2121),'replacement bound to new session');
check($store->consume($other,'login',$ch,$email,$code,2121),'replacement accepted once');
echo "Email OTP unit tests completed (database double only).\n";
