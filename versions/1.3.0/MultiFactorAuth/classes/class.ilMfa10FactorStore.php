<?php

declare(strict_types=1);

use IliasMfa\FactorStore;

/**
 * ILIAS database adapter for the development pilot, scoped by the current
 * client's database. No user authentication fields are modified.
 */
final class ilMfa10FactorStore implements FactorStore
{
    public const TABLE = 'auth_authhk_mfa10_totp';

    public function __construct(private readonly ilDBInterface $db)
    {
    }

    public function find(int $userId): ?array
    {
        $res = $this->db->queryF(
            'SELECT ciphertext, last_counter, enrolled_at, factor_method, email_binding FROM ' . self::TABLE . ' WHERE usr_id = %s',
            ['integer'], [$userId]
        );
        $row = $this->db->fetchAssoc($res);
        if ($row === null) {
            return null;
        }
        if (!\IliasMfa\EnrollmentStore::validMethod($row['factor_method']??null,$row['email_binding']??null)) throw new RuntimeException('Invalid factor method.');
        return [
            'method' => $row['factor_method'], 'email_binding'=>$row['email_binding'],
            'ciphertext' => (string) $row['ciphertext'],
            'last_counter' => (int) $row['last_counter'],
            'enrolled_at' => (int) $row['enrolled_at'],
        ];
    }

    public function create(int $userId, string $ciphertext, int $counter, int $now): bool
    {
        // The primary key prevents overwriting an existing enrollment even on
        // concurrent confirmation. Database errors are propagated and handled
        // as a failure by the GUI, without displaying the query or secret.
        return $this->db->manipulateF(
            'INSERT INTO ' . self::TABLE . ' (usr_id, ciphertext, last_counter, enrolled_at) VALUES (%s, %s, %s, %s)',
            ['integer', 'text', 'integer', 'integer'], [$userId, $ciphertext, $counter, $now]
        ) === 1;
    }

    public function consume(int $userId, string $ciphertext, int $previous, int $next): bool
    {
        if ($next <= $previous) {
            return false;
        }
        // Compare and set in one SQL statement; a second concurrent request
        // with the same code cannot update the record.
        return $this->db->manipulateF(
            'UPDATE ' . self::TABLE . ' SET last_counter = %s WHERE usr_id = %s'
            . " AND factor_method='totp' AND ciphertext = %s AND last_counter = %s AND last_counter < %s",
            ['integer', 'integer', 'text', 'integer', 'integer'],
            [$next, $userId, $ciphertext, $previous, $next]
        ) === 1;
    }

    public function remove(int $userId): void
    {
        // The separate policy row must not disappear as a side effect of
        // removal. Refuse a stale reset when an administrator elected MFA.
        if ($this->db->manipulateF(
            'DELETE f FROM ' . self::TABLE . ' f LEFT JOIN auth_authhk_mfa10_policy p'
            . ' ON p.usr_id = f.usr_id WHERE f.usr_id = %s'
            . ' AND (p.usr_id IS NULL OR p.mfa_required = 0)',
            ['integer'], [$userId]
        ) !== 1) {
            throw new RuntimeException('Factor removal rejected.');
        }
    }
}
