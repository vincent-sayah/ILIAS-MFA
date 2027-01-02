<?php
declare(strict_types=1);

namespace IliasMfa;

use ilDBInterface;
use RuntimeException;
use Throwable;

/** One outstanding code per account across all purposes and sessions.
 * Call issue/consume only from an authenticated or password-bound challenge,
 * and under SqlAttemptGate071; verify attempts must be reserved by its caller.
 * The row survives cancellation and successful use to retain the send cooldown.
 */
final class EmailOtpStore
{
    public const TABLE = 'auth_authhk_mfa10_email_otp';
    public function __construct(private readonly ilDBInterface $db,private readonly EmailOtp $otp) {}

    /** Reserve delivery before invoking SMTP. A failed delivery retains cooldown. */
    public function issue(LoginContext $ctx,string $purpose,string $challenge,string $email,int $now,int $deadline,callable $send): bool
    {
        $binding=$this->otp->binding($ctx,$purpose,$challenge,$email);
        $issued=$this->otp->issue($binding,$now,$deadline);
        $record=$issued['record'];
        $this->db->manipulateF('INSERT IGNORE INTO '.self::TABLE.' (usr_id) VALUES (%s)', ['integer'],[$ctx->userId]);
        // CAS: all sessions/purposes share the same persistent send budget.
        // The extra clock condition refuses a timestamp created in the future.
        $n=$this->db->manipulateF('UPDATE '.self::TABLE
            .' SET sent_at=%s,expires_at=%s,binding=%s,nonce=%s,digest=%s,delivered=0'
            .' WHERE usr_id=%s AND sent_at<=%s AND (sent_at=0 OR sent_at<=%s)',
            ['integer','integer','text','text','text','integer','integer','integer'],
            [$record['sent_at'],$record['expires_at'],$record['binding'],$record['nonce'],$record['digest'],
                $ctx->userId,$now,$now-EmailOtp::COOLDOWN]);
        if ($n !== 1) return false;
        try {
            $ok=$send($email,$issued['code']) === true;
            if (!$ok) return false;
            // Delayed SMTP responses cannot mark a replacement record delivered.
            return $this->db->manipulateF('UPDATE '.self::TABLE
                .' SET delivered=1 WHERE usr_id=%s AND binding=%s AND nonce=%s AND digest=%s AND delivered=0',
                ['integer','text','text','text'],[$ctx->userId,$binding,$record['nonce'],$record['digest']])===1;
        } catch (Throwable $e) {
            // Exception messages may contain SMTP data; do not log them.
            return false;
        } finally {
            unset($issued['code']);
        }
    }

    /** Validated matching code is consumed via a single CAS; no successful replay. */
    public function consume(LoginContext $ctx,string $purpose,string $challenge,string $email,string $code,int $now): bool
    {
        $binding=$this->otp->binding($ctx,$purpose,$challenge,$email);
        $row=$this->db->fetchAssoc($this->db->queryF('SELECT sent_at,expires_at,binding,nonce,digest,delivered FROM '.self::TABLE
            .' WHERE usr_id=%s',['integer'],[$ctx->userId]));
        if ($row===null) return false;
        if (!is_array($row) || !in_array($row['delivered']??null,[0,1,'0','1'],true)) throw new RuntimeException('Invalid email OTP state.');
        if ((int)$row['delivered']!==1) return false;
        foreach (['sent_at','expires_at'] as $name) {
            $v=$row[$name]??null;
            if (!is_int($v) && (!is_string($v) || !preg_match('/\A[0-9]{1,18}\z/',$v) || (string)(int)$v!==$v)) {
                throw new RuntimeException('Invalid email OTP time.');
            }
            $row[$name]=(int)$v;
        }
        if (!$this->otp->matches($row,$binding,$code,$now)) return false;
        return $this->db->manipulateF('UPDATE '.self::TABLE
            ." SET digest='',delivered=0 WHERE usr_id=%s AND binding=%s AND nonce=%s AND digest=%s AND delivered=1 AND expires_at>%s",
            ['integer','text','text','text','integer'],[$ctx->userId,$binding,$row['nonce'],$row['digest'],$now])===1;
    }
}
