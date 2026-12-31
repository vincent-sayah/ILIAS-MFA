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

    public function __construct(private readonly ilDBInterface $db, private readonly ?AuditStore $journal = null) {}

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

    private function assertTransactionState(bool $active): void
    {
        $row = $this->db->fetchAssoc($this->db->query(
            'SELECT @@session.autocommit AS mfa_autocommit, @@session.in_transaction AS mfa_in_transaction'));
        if (!is_array($row) || !in_array($row['mfa_autocommit'] ?? null, [1,'1'], true)
            || !in_array($row['mfa_in_transaction'] ?? null, [$active ? 1 : 0,$active ? '1' : '0'], true)) {
            throw new RuntimeException('MFA transaction state invalid.');
        }
    }

    /**
     * ILIAS 10.2 ilDBPdoMySQL(InnoDB) deliberately reports
     * supportsTransactions() = false, even on MariaDB InnoDB tables.
     * Its public query/manipulate methods use the SAME PDO connection.
     * Qualify only those exact adapters and MariaDB's session status;
     * never start inside a caller's transaction (START would commit it).
     * No DDL, connection changes, or arbitrary SQL in the work callback.
     */
    private function transaction(callable $work): bool
    {
        if (get_class($this->db) !== 'ilDBPdoMySQLInnoDB') {
            throw new RuntimeException('MFA database adapter not qualified.');
        }
        $this->assertTransactionState(false);
        $engines = $this->db->fetchAssoc($this->db->query(
            "SELECT COUNT(*) AS mfa_innodb FROM information_schema.TABLES"
            . " WHERE TABLE_SCHEMA=DATABASE() AND TABLE_TYPE='BASE TABLE' AND ENGINE='InnoDB'"
            . " AND TABLE_NAME IN ('usr_data','" . self::POLICY . "','" . self::FACTOR . "','" . self::CHALLENGE . "')"));
        if (!is_array($engines) || !in_array($engines['mfa_innodb'] ?? null, [4,'4'], true)) {
            throw new RuntimeException('MFA InnoDB tables required.');
        }
        $this->assertTransactionState(false);
        try {
            $this->db->manipulate('START TRANSACTION READ WRITE');
            $this->assertTransactionState(true);
            $ok = $work();
            $this->assertTransactionState(true);
            $this->db->manipulate($ok ? 'COMMIT AND NO CHAIN NO RELEASE' : 'ROLLBACK AND NO CHAIN NO RELEASE');
            $this->assertTransactionState(false);
            return $ok;
        } catch (Throwable $e) {
            // This connection was idle before START. Never roll back an
            // outer transaction, and never treat an uncertain commit as OK.
            try {
                $this->db->manipulate('ROLLBACK AND NO CHAIN NO RELEASE');
                $this->assertTransactionState(false);
            } catch (Throwable $rollback) {
                // Fixed diagnostic only; SQL errors can contain credentials.
                error_log('[ILIAS MFA 0.6.1] transaction_rollback_unverified');
                throw new RuntimeException('MFA rollback unverified.');
            }
            throw $e;
        }
    }

    public static function audit(string $event, int $uid, int $actor = 0): void
    {
        if (!in_array($event, ['enable','disable','authorize','reset','enrolled','recovery_used','login_verified',
            'personal_authorize','personal_recovery_renewed'], true)) return;
        // Best effort, fixed event names and numeric IDs only.
        try { error_log('[ILIAS MFA 0.6.1] ' . $event . ' uid=' . $uid . ' actor=' . $actor); }
        catch (Throwable $e) {}
    }

    private function record(string $event, int $uid, int $actor): void
    {
        self::audit($event,$uid,$actor);
        if ($this->journal !== null) $this->journal->record($event,$uid,$actor,time());
    }

    /** GUI has already checked native admin, local target and rescue exclusion.
     * Authorize/reset requires out-of-band identity verification by operator.
     * Reset preserves an obligatory policy and removes every old recovery code.
     */
    public function change(int $uid, int $actor, string $action, ?string $expected, int $now): bool
    {
        if ($uid <= 0 || $actor <= 0 || ($uid === $actor && in_array($action,['disable','reset'],true)) || $now <= 0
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
        if ($ok) $this->record($action,$uid,$actor);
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
        if ($ok) $this->record('enrolled',$ctx->userId,$ctx->userId);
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
        if ($ok) $this->record('recovery_used',$uid,$uid);
        return $ok;
    }

    /** Personal display contains no secret, ciphertext, or recovery digest. */
    public function personalStatus(int $uid): array
    {
        $policy = $this->policy($uid);
        $factor = $this->factor($uid);
        $hashes = [];
        if ($factor !== null && ($factor['recovery_hashes'] ?? null) !== '') {
            $hashes = json_decode($factor['recovery_hashes'], true, 16, JSON_THROW_ON_ERROR);
            if (!is_array($hashes) || !RecoveryCodes::validHashes($hashes)) {
                throw new RuntimeException('Invalid recovery record.');
            }
        }
        return ['policy' => $policy, 'enrolled' => $factor !== null, 'remaining' => count($hashes)];
    }

    private function personalAccount(int $uid): ?array
    {
        return $this->db->fetchAssoc($this->db->queryF(
            'SELECT login, passwd, passwd_enc_type, passwd_salt, active, auth_mode FROM usr_data WHERE usr_id=%s FOR UPDATE',
            ['integer'], [$uid]));
    }

    /**
     * Explicit opt-in only for an account without any policy or factor.
     * An admin's disabled policy is not overridden. The caller must reserve
     * an attempt and prove the current native password on the locked row.
     * The existing login enrollment is then mandatory; no session grant.
     */
    public function personalAuthorize(int $uid, int $now, callable $verifyAccount): bool
    {
        if ($uid <= 0 || $now <= 0) return false;
        $ok = $this->transaction(function () use ($uid,$now,$verifyAccount): bool {
            if ($this->policy($uid,true) !== null || $this->factor($uid,true) !== null) return false;
            $account = $this->personalAccount($uid);
            if ($account === null || !$verifyAccount($account)) return false;
            return $this->db->manipulateF('INSERT INTO ' . self::POLICY
                . ' (usr_id,mfa_required,revision,changed_at,changed_by,setup_allowed) VALUES (%s,%s,%s,%s,%s,%s)',
                ['integer','integer','text','integer','integer','integer'],
                [$uid,1,bin2hex(random_bytes(32)),$now,$uid,1]) === 1;
        });
        if ($ok) $this->record('personal_authorize',$uid,$uid);
        return $ok;
    }

    /** Renew only recovery codes (not TOTP secret or policy). The password,
     * live session proof and unused TOTP must be checked before the atomic
     * update. Never return plaintext codes unless COMMIT was confirmed.
     */
    public function personalRenew(int $uid, string $instance, string $expected, string $code,
        int $now, SecretCipher $cipher, TotpService $totp, RecoveryCodes $recovery,
        callable $verifyAccount): ?array
    {
        if ($uid <= 0 || $instance === '' || $now <= 0
            || preg_match('/\A[0-9a-f]{64}\z/', $expected) !== 1
            || preg_match('/\A[0-9]{6}\z/', $code) !== 1) return null;
        $codes = null;
        $ok = $this->transaction(function () use ($uid,$instance,$expected,$code,$now,$cipher,$totp,$recovery,$verifyAccount,&$codes): bool {
            $policy = $this->policy($uid,true);
            if (!($policy['required'] ?? false) || ($policy['setup'] ?? true)
                || !hash_equals($expected,$policy['revision'])) return false;
            $factor = $this->db->fetchAssoc($this->db->queryF(
                'SELECT ciphertext, last_counter, recovery_hashes FROM ' . self::FACTOR . ' WHERE usr_id = %s FOR UPDATE',
                ['integer'], [$uid]));
            if (!is_array($factor) || !is_string($factor['ciphertext'] ?? null)
                || !is_string($factor['recovery_hashes'] ?? null)
                || !preg_match('/\A[0-9]+\z/', (string)($factor['last_counter'] ?? ''))) return false;
            $account = $this->personalAccount($uid);
            if ($account === null || !$verifyAccount($account)) return false;
            $previous = (int)$factor['last_counter'];
            $secret = $cipher->decrypt($factor['ciphertext'],$instance,$uid);
            $next = $totp->matchCounter($secret,$code,$now,$previous);
            if ($next === null) return false;
            $generated = $recovery->generate($instance,$uid,$factor['ciphertext']);
            if ($this->db->manipulateF('UPDATE ' . self::FACTOR
                . ' SET last_counter=%s, recovery_hashes=%s WHERE usr_id=%s AND ciphertext=%s'
                . ' AND last_counter=%s AND recovery_hashes=%s',
                ['integer','text','integer','text','integer','text'],
                [$next,json_encode($generated['hashes'],JSON_THROW_ON_ERROR),$uid,
                    $factor['ciphertext'],$previous,$factor['recovery_hashes']]) !== 1) return false;
            $codes = $generated['codes'];
            return true;
        });
        if (!$ok) return null;
        $this->record('personal_recovery_renewed',$uid,$uid);
        return $codes;
    }
}
