<?php

declare(strict_types=1);

namespace IliasMfa;

use Closure;
use RuntimeException;

/**
 * Individual MFA policy, distinct from enrollment. Absence of a row means
 * no selected policy; an explicit disabled row retains its revision.
 * All writes are compare-and-set. The current ILIAS client owns the DB.
 *
 * In 0.6.0-alpha2 a verified policy deployment reads these records at login and resume.
 */
final class SqlUserPolicyStore
{
    public const TABLE = 'auth_authhk_mfa10_policy';
    public const FACTORS = 'auth_authhk_mfa10_totp';

    /**
     * @param Closure(string,array,array):?array $fetch
     * @param Closure(string,array,array):int $manipulate
     */
    public function __construct(
        private readonly Closure $fetch,
        private readonly Closure $manipulate
    ) {
    }

    /** @return array{required:bool,revision:string}|null */
    public function find(int $uid): ?array
    {
        if ($uid <= 0) {
            throw new RuntimeException('Invalid policy account.');
        }
        $row = ($this->fetch)(
            'SELECT mfa_required, revision FROM ' . self::TABLE . ' WHERE usr_id = %s',
            ['integer'], [$uid]
        );
        if ($row === null) {
            return null;
        }
        if (!is_array($row) || !in_array($row['mfa_required'] ?? null, [0, 1, '0', '1'], true)
            || !is_string($row['revision'] ?? null)
            || preg_match('/\A[0-9a-f]{64}\z/', $row['revision']) !== 1) {
            throw new RuntimeException('Invalid policy record.');
        }
        return ['required' => (int) $row['mfa_required'] === 1, 'revision' => $row['revision']];
    }

    /**
     * The revision from the rendered form must match current state.
     * Enabling is conditional on a persisted, confirmed factor.
     * Disabling never destroys the factor or deletes the policy row.
     */
    public function change(int $uid, int $actor, bool $required, ?string $expected, int $now): bool
    {
        if ($uid <= 0 || $actor <= 0 || $uid === $actor || $now <= 0
            || ($expected !== null && preg_match('/\A[0-9a-f]{64}\z/', $expected) !== 1)) {
            return false;
        }
        $old = $this->find($uid);
        if (($old['revision'] ?? null) !== $expected || ($old['required'] ?? false) === $required) {
            return false;
        }
        $revision = bin2hex(random_bytes(32));
        if ($old === null) {
            // Only enabling creates a row. A concurrent insert cannot overwrite
            // another change. Verify the exact revision even with FOUND_ROWS.
            $count = ($this->manipulate)(
                'INSERT INTO ' . self::TABLE . ' (usr_id, mfa_required, revision, changed_at, changed_by)'
                . ' SELECT f.usr_id, 1, %s, %s, %s FROM ' . self::FACTORS . ' f WHERE f.usr_id = %s'
                . ' ON DUPLICATE KEY UPDATE usr_id = ' . self::TABLE . '.usr_id',
                ['text', 'integer', 'integer', 'integer'], [$revision, $now, $actor, $uid]
            );
        } else {
            // For a new enable there must still be a factor at write time.
            // A disable is permitted also for a damaged/missing factor.
            $count = ($this->manipulate)(
                'UPDATE ' . self::TABLE . ' p'
                . ($required ? ' INNER JOIN ' . self::FACTORS . ' f ON f.usr_id = p.usr_id' : '')
                . ' SET p.mfa_required = %s, p.revision = %s, p.changed_at = %s, p.changed_by = %s'
                . ' WHERE p.usr_id = %s AND p.revision = %s AND p.mfa_required = %s',
                ['integer', 'text', 'integer', 'integer', 'integer', 'text', 'integer'],
                [$required ? 1 : 0, $revision, $now, $actor, $uid, $expected, $required ? 0 : 1]
            );
        }
        if (!is_int($count) || $count < 0 || $count > 1) {
            throw new RuntimeException('Unexpected policy write result.');
        }
        // A no-op caused by a competing write is not reported as success.
        $updated = $this->find($uid);
        return $count === 1 && $updated !== null && $updated['required'] === $required
            && hash_equals($revision, $updated['revision']);
    }
}
