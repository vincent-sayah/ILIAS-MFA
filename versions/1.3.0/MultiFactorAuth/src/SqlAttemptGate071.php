<?php
declare(strict_types=1);

namespace IliasMfa;

use ilDBInterface;
use RuntimeException;

/**
 * Serializes all login and personal MFA reservations for one account on the
 * same MariaDB connection, including verification and successful reset.
 * No schema change and no reset from challenge creation/cancellation.
 */
final class SqlAttemptGate071 implements LoginAttemptLimiter
{
    private const NAME = "SHA2(CONCAT(DATABASE(), ':ilias-mfa-attempt:', %s),256)";
    private ?int $uid = null;
    private bool $reserved = false;
    private bool $tried = false;
    private int $reservedAt = 0;

    public function __construct(private readonly ilDBInterface $db, private readonly string $client) {}

    private function scalar(string $sql, int $uid): mixed
    {
        $row = $this->db->fetchAssoc($this->db->queryF($sql,['integer'],[$uid]));
        if (!is_array($row) || !array_key_exists('value',$row)) throw new RuntimeException('MFA gate unavailable.');
        return $row['value'];
    }

    private static function one(mixed $value): bool
    {
        return $value === 1 || $value === '1';
    }

    private function owned(int $uid): void
    {
        if ($this->uid !== $uid || !self::one($this->scalar(
            'SELECT IS_USED_LOCK(' . self::NAME . ') = CONNECTION_ID() AND @@autocommit=1 AND @@in_transaction=0 AS value',$uid))) {
            throw new RuntimeException('MFA gate ownership lost.');
        }
    }

    /** The callback may reserve once; busy, SQL and release failures fail closed. */
    public function run(int $uid, callable $operation): mixed
    {
        if ($this->client === '' || $uid <= 0 || $this->uid !== null) throw new RuntimeException('Invalid MFA gate.');
        if (self::one($this->scalar('SELECT IS_USED_LOCK(' . self::NAME . ') = CONNECTION_ID() AS value',$uid))
            || !self::one($this->scalar('SELECT GET_LOCK(' . self::NAME . ',0) AS value',$uid))) {
            throw new RuntimeException('MFA gate busy.');
        }
        $this->uid = $uid;
        $this->reserved = false;
        $this->tried = false;
        try {
            $this->owned($uid);
            return $operation();
        } finally {
            try {
                // A fifth failed reservation starts a full five-minute block.
                // A denied reservation never extends the existing block.
                if ($this->reserved) {
                    $this->owned($uid);
                    $changed = $this->db->manipulateF('UPDATE ' . SqlLoginAttemptLimiter::TABLE
                        . ' SET window_start=%s WHERE usr_id=%s AND attempts=%s AND window_start<=%s'
                        . ' AND IS_USED_LOCK(' . self::NAME . ') = CONNECTION_ID()',
                        ['integer','integer','integer','integer','integer'],
                        [$this->reservedAt,$uid,SqlLoginAttemptLimiter::LIMIT,$this->reservedAt,$uid]);
                    if ($changed < 0 || $changed > 1) throw new RuntimeException('MFA block update unavailable.');
                }
            } finally {
                $this->uid = null;
                $this->reserved = false;
                $this->tried = false;
                $this->reservedAt = 0;
                if (!self::one($this->scalar('SELECT RELEASE_LOCK(' . self::NAME . ') AS value',$uid))) {
                    throw new RuntimeException('MFA gate release failed.');
                }
            }
        }
    }

    public function reserve(string $client, int $userId, int $now): bool
    {
        if ($client !== $this->client || $this->tried) return false;
        $this->owned($userId);
        $this->tried = true;
        $limiter = new SqlLoginAttemptLimiter($this->client,
            fn(string $sql,array $types,array $values): int => $this->db->manipulateF($sql,$types,$values));
        $this->reserved = $limiter->reserve($client,$userId,$now);
        if ($this->reserved) $this->reservedAt = $now;
        return $this->reserved;
    }

    /** Only after successful, committed factor verification. No stale reset. */
    public function accept(int $uid): void
    {
        $this->owned($uid);
        if (!$this->reserved || $this->db->manipulateF(
            'DELETE FROM ' . SqlLoginAttemptLimiter::TABLE . ' WHERE usr_id=%s AND IS_USED_LOCK('
            . self::NAME . ') = CONNECTION_ID()', ['integer','integer'],[$uid,$uid]) !== 1) {
            throw new RuntimeException('MFA attempt reset unavailable.');
        }
        $this->reserved = false;
    }

    /** Read only. A future/corrupt clock or storage error is NOT a known lockout. */
    public function remaining(int $uid, int $now): int
    {
        if ($uid <= 0 || $now < SqlLoginAttemptLimiter::WINDOW) throw new RuntimeException('Invalid MFA time.');
        if ($this->uid === null) return $this->run($uid,fn(): int => $this->remaining($uid,$now));
        $this->owned($uid);
        $row = $this->db->fetchAssoc($this->db->queryF('SELECT window_start, attempts FROM '
            . SqlLoginAttemptLimiter::TABLE . ' WHERE usr_id=%s',['integer'],[$uid]));
        if ($row === null) return 0;
        $start = self::number($row['window_start'] ?? null);
        $attempts = self::number($row['attempts'] ?? null);
        if ($start > $now || $attempts > SqlLoginAttemptLimiter::LIMIT) throw new RuntimeException('Invalid MFA attempt state.');
        return $attempts === SqlLoginAttemptLimiter::LIMIT
            ? max(0,SqlLoginAttemptLimiter::WINDOW - ($now - $start)) : 0;
    }

    private static function number(mixed $value): int
    {
        if (is_int($value) && $value >= 0) return $value;
        if (is_string($value) && preg_match('/\A(?:0|[1-9][0-9]{0,18})\z/',$value) === 1
            && (string)(int)$value === $value) return (int)$value;
        throw new RuntimeException('Invalid MFA attempt state.');
    }
}
