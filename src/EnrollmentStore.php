<?php

declare(strict_types=1);

namespace IliasMfa;

use ilDBInterface;
use RuntimeException;
use Throwable;

/**
 * 0.6.1, mono-client. The explicit setup flag is a one-use administrator
 * authorization, NOT a fallback for a missing/damaged factor.
 * Transactions require InnoDB and the native ILIAS database connection.
 */
final class EnrollmentStore
{
    public const POLICY = 'auth_authhk_mfa10_policy';
    public const FACTOR = 'auth_authhk_mfa10_totp';
    public const CHALLENGE = 'auth_authhk_mfa10_login_chal';

    public function __construct(private readonly ilDBInterface $db) {}

    public function policy(int $uid, bool $lock = false): ?array
    {
        if ($uid <= 0) throw new RuntimeException('Invalid account.');
        $row = $this->db->fetchAssoc($this->db->queryF(
            'SELECT mfa_required, revision, setup_allowed FROM ' . self::POLICY . ' WHERE usr_id = %s'
            . ($lock ? ' FOR UPDATE' : ''), ['integer'], [$uid]));
        if ($row === null) return null;
        if (!is_array($row) || !in_array($row['mfa_required'] ?? null, [0,1,'0','1'], true)
            || !in_array($row['setup_allowed'] ?? null, [0,1,'0','1'], true)
            || !is_string($row['revision'] ?? null) || preg_match('/\A[0-9a-f]{64}\z/', $row['revision']) !== 1
            || ((int) $row['setup_allowed'] === 1 && (int) $row['mfa_required'] !== 1)) {
            throw new RuntimeException('Invalid policy.');
        }
        return ['required' => (int) $row['mfa_required'] === 1,
            'setup' => (int) $row['setup_allowed'] === 1, 'revision' => $row['revision']];
    }

    private function factor(int $uid, bool $lock = false): ?array
    {
        return $this->db->fetchAssoc($this->db->queryF('SELECT ciphertext, recovery_hashes FROM '
            . self::FACTOR . ' WHERE usr_id = %s' . ($lock ? ' FOR UPDATE' : ''), ['integer'], [$uid]));
    }

    /** Do not continue without a real transaction. No nested callers. */
    private function transaction(callable $work): bool
    {
        if (!$this->db->supportsTransactions() || !$this->db->beginTransaction()) {
            throw new RuntimeException('MFA transaction unavailable.');
        }
        try {
            if (!$work()) {
                if (!$this->db->rollback()) throw new RuntimeException('MFA rollback failed.');
                return false;
            }
            if (!$this->db->commit()) throw new RuntimeException('MFA commit failed.');
            return true;
        } catch (Throwable $e) {
            $this->db->rollback();
            throw $e;
        }
    }

    public static function audit(string $event, int $uid, int $actor = 0): void
    {
        if (!in_array($event, ['enable','disable','authorize','reset','enrolled','recovery_used','login_verified'], true)) return;
        // Best effort, fixed event names and numeric IDs only.
        try { error_log('[ILIAS MFA 0.6.1] ' . $event . ' uid=' . $uid . ' actor=' . $actor); }
        catch (Throwable $e) {}
    }

    /** GUI has already checked native admin, local target and rescue exclusion.
     * Authorize/reset requires out-of-band identity verification by operator.
     * Reset preserves an obligatory policy and removes every old recovery code.
     */
    public function change(int $uid, int $actor, string $action, ?string $expected, int $now): bool
    {
        if ($uid <= 0 || $actor <= 0 || $uid === $actor || $now <= 0
            || !in_array($action, ['enable','disable','authorize','reset'], true)
            || ($expected !== null && preg_match('/\A[0-9a-f]{64}\z/', $expected) !== 1)) return false;
        $ok = $this->transaction(function () use ($uid,$actor,$action,$expected,$now): bool {
            $old = $this->policy($uid, true);
            if (($old['revision'] ?? null) !== $expected) return false;
            $factor = $this->factor($uid, true);
            $required = $action !== 'disable';
            $setup = in_array($action, ['authorize','reset'], true);
            if (($action === 'enable' && ($factor === null || ($old['required'] ?? false)))
                || ($action === 'disable' && !($old['required'] ?? false))
                || ($action === 'authorize' && ($factor !== null || ($old['setup'] ?? false)))
                || ($action === 'reset' && $factor === null)) return false;
            $revision = bin2hex(random_bytes(32));
            if ($old === null) {
                $count = $this->db->manipulateF('INSERT INTO ' . self::POLICY
                    . ' (usr_id,mfa_required,revision,changed_at,changed_by,setup_allowed) VALUES (%s,%s,%s,%s,%s,%s)',
                    ['integer','integer','text','integer','integer','integer'],
                    [$uid,(int)$required,$revision,$now,$actor,(int)$setup]);
            } else {
                $count = $this->db->manipulateF('UPDATE ' . self::POLICY
                    . ' SET mfa_required=%s, revision=%s, changed_at=%s, changed_by=%s, setup_allowed=%s'
                    . ' WHERE usr_id=%s AND revision=%s',
                    ['integer','text','integer','integer','integer','integer','text'],
                    [(int)$required,$revision,$now,$actor,(int)$setup,$uid,$expected]);
            }
            if ($count !== 1) return false;
            if ($action === 'reset' && $this->db->manipulateF('DELETE FROM ' . self::FACTOR . ' WHERE usr_id=%s AND ciphertext=%s',
                ['integer','text'], [$uid,$factor['ciphertext']]) !== 1) return false;
            // Do not touch the persistent account attempt budget. Previous
            // challenges and proofs are invalidated by the new revision.
            return true;
        });
        if ($ok) self::audit($action,$uid,$actor);
        return $ok;
    }

    /** Confirmation executes after native password, a leased challenge, and
     * account-level attempt reservation. No native session grant is produced.
     * Policy authorization, factor, recovery hashes and challenge consumption
     * commit together, or none do.
     */
    public function complete(LoginContext $ctx, string $claim, string $ciphertext, int $counter,
        array $hashes, int $now, callable $stillCurrent): bool
    {
        if ($counter < 0 || $now <= 0 || $ciphertext === ''
            || preg_match('/\A[0-9a-f]{64}\z/', $claim) !== 1
            || !RecoveryCodes::validHashes($hashes) || count($hashes) !== RecoveryCodes::COUNT) return false;
        $ok = $this->transaction(function () use ($ctx,$claim,$ciphertext,$counter,$hashes,$now,$stillCurrent): bool {
            $policy = $this->policy($ctx->userId, true);
            if (!($policy['required'] ?? false) || !($policy['setup'] ?? false)
                || $this->factor($ctx->userId,true) !== null) return false;
            // Lock current native account against credential/state changes
            // while confirming enrollment, then rederive the entire context.
            $account = $this->db->fetchAssoc($this->db->queryF(
                'SELECT usr_id FROM usr_data WHERE usr_id=%s FOR UPDATE', ['integer'], [$ctx->userId]));
            if (!is_array($account) || (int)($account['usr_id'] ?? 0) !== $ctx->userId || !$stillCurrent()) return false;
            // Claim was atomically blanked before verification. Consuming it
            // inside this transaction blocks a concurrent challenge replacement.
            if ($this->db->manipulateF('DELETE FROM ' . self::CHALLENGE
                . ' WHERE usr_id=%s AND session_binding=%s AND lease=%s AND state_blob=%s',
                ['integer','text','text','text'], [$ctx->userId,$ctx->sessionBinding,$claim,'']) !== 1) return false;
            if ($this->db->manipulateF('INSERT INTO ' . self::FACTOR
                . ' (usr_id,ciphertext,last_counter,enrolled_at,recovery_hashes) VALUES (%s,%s,%s,%s,%s)',
                ['integer','text','integer','integer','text'],
                [$ctx->userId,$ciphertext,$counter,$now,json_encode($hashes, JSON_THROW_ON_ERROR)]) !== 1) return false;
            return $this->db->manipulateF('UPDATE ' . self::POLICY
                . ' SET setup_allowed=0, revision=%s, changed_at=%s, changed_by=%s'
                . ' WHERE usr_id=%s AND revision=%s AND mfa_required=1 AND setup_allowed=1',
                ['text','integer','integer','integer','text'],
                [bin2hex(random_bytes(32)),$now,$ctx->userId,$ctx->userId,$policy['revision']]) === 1;
        });
        if ($ok) self::audit('enrolled',$ctx->userId,$ctx->userId);
        return $ok;
    }

    public function recover(string $instance, int $uid, string $code, RecoveryCodes $service): bool
    {
        $row = $this->factor($uid);
        if ($row === null || !is_string($row['recovery_hashes'] ?? null) || $row['recovery_hashes'] === '') return false;
        $hashes = json_decode($row['recovery_hashes'], true, 16, JSON_THROW_ON_ERROR);
        if (!is_array($hashes)) throw new RuntimeException('Invalid recovery record.');
        $next = $service->consume($instance,$uid,$row['ciphertext'],$hashes,$code);
        if ($next === null) return false;
        $ok = $this->db->manipulateF('UPDATE ' . self::FACTOR . ' SET recovery_hashes=%s'
            . ' WHERE usr_id=%s AND ciphertext=%s AND recovery_hashes=%s',
            ['text','integer','text','text'],
            [json_encode($next, JSON_THROW_ON_ERROR),$uid,$row['ciphertext'],$row['recovery_hashes']]) === 1;
        if ($ok) self::audit('recovery_used',$uid,$uid);
        return $ok;
    }
}
