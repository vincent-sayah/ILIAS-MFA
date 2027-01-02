<?php
declare(strict_types=1);

namespace IliasMfa;

use InvalidArgumentException;

/** Email OTP is independent of TOTP. Secret codes never enter storage. */
final class EmailOtp
{
    public const TTL = 300;
    public const COOLDOWN = 60;
    public const PURPOSES = ['login','enroll','switch_old','switch_new','renew'];
    private readonly string $key;

    public function __construct(string $masterKey)
    {
        if (strlen($masterKey) !== 32) throw new InvalidArgumentException('Invalid master key.');
        $this->key = hash_hkdf('sha256',$masterKey,32,'ILIAS-MFA/email-otp/v1');
    }

    /** Strict single ASCII mailbox; never accept recipients from the browser. */
    public static function validAddress(mixed $email): bool
    {
        return is_string($email) && strlen($email) <= 254 && strlen($email) > 0
            && preg_match('/\A[\x21-\x7e]+\z/', $email) === 1
            && filter_var($email,FILTER_VALIDATE_EMAIL) === $email;
    }

    /** Address binding is case-sensitive by design: any change requires re-verification. */
    public function addressBinding(string $client,int $uid,string $email): string
    {
        if ($client === '' || $uid <= 0 || !self::validAddress($email)) {
            throw new InvalidArgumentException('Invalid email identity.');
        }
        return hash_hmac('sha256',json_encode(['address/v1',$client,$uid,$email],JSON_THROW_ON_ERROR),$this->key);
    }

    public function binding(LoginContext $ctx, string $purpose,string $challenge,string $email): string
    {
        if (!in_array($purpose,self::PURPOSES,true) || !self::isDigest($challenge)) {
            throw new InvalidArgumentException('Invalid email challenge.');
        }
        return hash_hmac('sha256',json_encode(['challenge/v1',$ctx->bindings(),$purpose,$challenge,
            $this->addressBinding($ctx->client,$ctx->userId,$email)],JSON_THROW_ON_ERROR),$this->key);
    }

    public static function isDigest(mixed $value): bool
    {
        return is_string($value) && preg_match('/\A[0-9a-f]{64}\z/',$value) === 1;
    }

    private function digest(string $binding,string $nonce,string $code,int $sent,int $expires): string
    {
        return hash_hmac('sha256',json_encode(['code/v1',$binding,$nonce,$sent,$expires,$code],JSON_THROW_ON_ERROR),$this->key);
    }

    /** Returned plaintext is strictly transient and must only be sent to SMTP. */
    public function issue(string $binding,int $now,int $deadline): array
    {
        if (!self::isDigest($binding) || $now < 1 || $now > PHP_INT_MAX-self::TTL || $deadline <= $now) {
            throw new InvalidArgumentException('Invalid email deadline.');
        }
        $code = sprintf('%06d',random_int(0,999999));
        $nonce = bin2hex(random_bytes(32));
        $expires = min($now+self::TTL,$deadline);
        return ['code'=>$code,'record'=>['binding'=>$binding,'nonce'=>$nonce,'sent_at'=>$now,'expires_at'=>$expires,
            'digest'=>$this->digest($binding,$nonce,$code,$now,$expires)]];
    }

    /** A match is evidence only; caller MUST consume the stored record atomically. */
    public function matches(array $record,string $binding,string $code,int $now): bool
    {
        $sent = $record['sent_at'] ?? null;
        $expires = $record['expires_at'] ?? null;
        return self::isDigest($binding) && self::isDigest($record['binding']??null)
            && self::isDigest($record['nonce']??null) && self::isDigest($record['digest']??null)
            && hash_equals($binding,$record['binding']) && is_int($sent) && is_int($expires)
            && $sent > 0 && $sent <= $now && $now < $expires && $expires-$sent <= self::TTL
            && preg_match('/\A[0-9]{6}\z/',$code) === 1
            && hash_equals($record['digest'],$this->digest($binding,$record['nonce'],$code,$sent,$expires));
    }
}
