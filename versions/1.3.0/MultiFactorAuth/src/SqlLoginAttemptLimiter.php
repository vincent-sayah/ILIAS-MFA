<?php

declare(strict_types=1);

namespace IliasMfa;

use Closure;
use RuntimeException;

/**
 * MariaDB/MySQL per-account fixed window, scoped to the current single-client
 * database. Not used by the 0.4.1 pilot. Schema must be installed as part of
 * the future 0.5.0 plugin update. Never grant a reservation before UPDATE
 * reports exactly one affected row.
 */
final class SqlLoginAttemptLimiter implements LoginAttemptLimiter
{
    public const TABLE = 'auth_authhk_mfa10_login_attempt';
    public const WINDOW = 300;
    public const LIMIT = 5;

    /** @param Closure(string,array,array):int $manipulate ILIAS ilDB::manipulateF */
    public function __construct(
        private readonly string $client,
        private readonly Closure $manipulate
    ) {
    }

    public function reserve(string $client, int $userId, int $now): bool
    {
        if ($client === '' || $client !== $this->client || $userId <= 0 || $now < self::WINDOW) {
            return false;
        }
        // Insert-if-absent, without ignoring other SQL errors. An existing row
        // is not reset when a different session creates a new challenge.
        ($this->manipulate)(
            'INSERT INTO ' . self::TABLE . ' (usr_id, window_start, attempts)'
                . ' VALUES (%s, %s, 0) ON DUPLICATE KEY UPDATE usr_id = usr_id',
            ['integer', 'integer'],
            [$userId, $now]
        );
        $cutoff = $now - self::WINDOW;
        // A single atomic UPDATE reserves an attempt, including the first
        // in a new window. MariaDB/MySQL evaluate these single-table
        // assignments in order: attempts uses the previous window_start.
        $affected = ($this->manipulate)(
            'UPDATE ' . self::TABLE
                . ' SET attempts = CASE WHEN window_start <= %s THEN 1 ELSE attempts + 1 END,'
                . ' window_start = CASE WHEN window_start <= %s THEN %s ELSE window_start END'
                . ' WHERE usr_id = %s AND window_start <= %s'
                . ' AND (window_start <= %s OR attempts < %s)',
            ['integer', 'integer', 'integer', 'integer', 'integer', 'integer', 'integer'],
            [$cutoff, $cutoff, $now, $userId, $now, $cutoff, self::LIMIT]
        );
        if (!is_int($affected) || $affected < 0 || $affected > 1) {
            throw new RuntimeException('Unexpected login-attempt update result.');
        }
        return $affected === 1;
    }
}
