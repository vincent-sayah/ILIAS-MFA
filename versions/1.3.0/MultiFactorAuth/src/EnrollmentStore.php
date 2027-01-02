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
            'SELECT mfa_required, revision, setup_allowed, totp_only FROM ' . self::POLICY . ' WHERE usr_id = %s'
            . ($lock ? ' FOR UPDATE' : ''), ['integer'], [$uid]));
        if ($row === null) return null;
        if (!is_array($row) || !in_array($row['mfa_required'] ?? null, [0,1,'0','1'], true)
            || !in_array($row['setup_allowed'] ?? null, [0,1,'0','1'], true)
            || !in_array($row['totp_only'] ?? null, [0,1,'0','1'], true)
            || ((int)$row['totp_only']===1 && (int)$row['mfa_required']!==1)
            || !is_string($row['revision'] ?? null) || preg_match('/\A[0-9a-f]{64}\z/', $row['revision']) !== 1
            || ((int) $row['setup_allowed'] === 1 && (int) $row['mfa_required'] !== 1)) {
            throw new RuntimeException('Invalid policy.');
        }
        return ['required' => (int) $row['mfa_required'] === 1,
            'setup' => (int) $row['setup_allowed'] === 1, 'revision' => $row['revision'], 'totp_only'=>(int)$row['totp_only']===1];
    }

    private function factor(int $uid, bool $lock = false): ?array
    {
        return $this->db->fetchAssoc($this->db->queryF('SELECT ciphertext, recovery_hashes, factor_method, email_binding, last_counter FROM '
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
            . " AND TABLE_NAME IN ('usr_data','" . self::POLICY . "','" . self::FACTOR . "','" . self::CHALLENGE . "','" . EmailOtpStore::TABLE . "','" . AuditStore::TABLE . "')"));
        if (!is_array($engines) || !in_array($engines['mfa_innodb'] ?? null, [6,'6'], true)) {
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
                || ($action === 'disable' && (!($old['required'] ?? false) || ($old['totp_only'] ?? false)))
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
        array $hashes, int $now, callable $stillCurrent, string $method='totp', string $emailBinding=''): bool
    {
        if (!self::validMethod($method,$emailBinding) || ($method==='email' && $counter!==0)
            || $counter < 0 || $now <= 0 || $ciphertext === ''
            || preg_match('/\A[0-9a-f]{64}\z/', $claim) !== 1
            || !RecoveryCodes::validHashes($hashes) || count($hashes) !== RecoveryCodes::COUNT) return false;
        $ok = $this->transaction(function () use ($ctx,$claim,$ciphertext,$counter,$hashes,$now,$stillCurrent,$method,$emailBinding): bool {
            $policy = $this->policy($ctx->userId, true);
            if (!($policy['required'] ?? false) || !($policy['setup'] ?? false)
                || ($method==='email' && $policy['totp_only']) || $this->factor($ctx->userId,true) !== null) return false;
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
                . ' (usr_id,ciphertext,last_counter,enrolled_at,recovery_hashes,factor_method,email_binding) VALUES (%s,%s,%s,%s,%s,%s,%s)',
                ['integer','text','integer','integer','text','text','text'],
                [$ctx->userId,$ciphertext,$counter,$now,json_encode($hashes, JSON_THROW_ON_ERROR),$method,$emailBinding]) !== 1) return false;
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
        if ($factor!==null && !self::validMethod($factor['factor_method']??null,$factor['email_binding']??null)) throw new RuntimeException('Invalid factor method.');
        return ['policy' => $policy, 'enrolled' => $factor !== null, 'remaining' => count($hashes), 'method'=>$factor['factor_method']??null];
    }

    private function personalAccount(int $uid): ?array
    {
        return $this->db->fetchAssoc($this->db->queryF(
            'SELECT login, passwd, passwd_enc_type, passwd_salt, active, auth_mode, email FROM usr_data WHERE usr_id=%s FOR UPDATE',
            ['integer'], [$uid]));
    }

    /**
     * Voluntary opt-in, including a previously disabled policy. The current
     * password and the exact policy revision are checked on locked rows.
     * A retained factor is never removed or replaced: the next login must
     * prove it. Without a factor, the next login requires enrollment.
     * The retained-factor verifier also rejects a changed/unavailable mailbox.
     */
    public function personalAuthorize(int $uid, int $now, callable $verifyAccount,
        ?string $expected = null, ?callable $verifyRetained = null): bool
    {
        if ($uid <= 0 || $now <= 0 || ($expected !== null && !EmailOtp::isDigest($expected))) return false;
        $ok = $this->transaction(function () use ($uid,$now,$verifyAccount,$expected,$verifyRetained): bool {
            $policy = $this->policy($uid,true);
            if (($policy['revision'] ?? null) !== $expected) return false;
            $factor = $this->factor($uid,true);
            if (!PersonalAction::canEnable($policy,$factor!==null)) return false;
            $account = $this->personalAccount($uid);
            if ($account === null || !$verifyAccount($account)) return false;
            if ($factor!==null && (!self::validMethod($factor['factor_method']??null,$factor['email_binding']??null)
                || $verifyRetained===null || !$verifyRetained($account,$factor))) return false;

            $revision = bin2hex(random_bytes(32));
            $setup = $factor===null ? 1 : 0;
            if ($policy===null) {
                return $this->db->manipulateF('INSERT INTO ' . self::POLICY
                    . ' (usr_id,mfa_required,revision,changed_at,changed_by,setup_allowed,totp_only) VALUES (%s,%s,%s,%s,%s,%s,0)',
                    ['integer','integer','text','integer','integer','integer'],
                    [$uid,1,$revision,$now,$uid,$setup]) === 1;
            }
            return $this->db->manipulateF('UPDATE ' . self::POLICY
                . ' SET mfa_required=1, revision=%s, changed_at=%s, changed_by=%s, setup_allowed=%s'
                . ' WHERE usr_id=%s AND revision=%s AND mfa_required=0 AND setup_allowed=0 AND totp_only=0',
                ['text','integer','integer','integer','integer','text'],
                [$revision,$now,$uid,$setup,$uid,$expected]) === 1;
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
                'SELECT ciphertext, last_counter, recovery_hashes, factor_method, email_binding FROM ' . self::FACTOR . ' WHERE usr_id = %s FOR UPDATE',
                ['integer'], [$uid]));
            if (!is_array($factor) || ($factor['factor_method']??null)!=='totp' || !is_string($factor['ciphertext'] ?? null)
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

    public static function validMethod(mixed $method,mixed $binding): bool
    {
        return ($method==='totp' && $binding==='') || ($method==='email' && EmailOtp::isDigest($binding));
    }

    /** Force TOTP also means mandatory MFA. An existing email factor is reset
     * only after an administrator explicitly confirms the identity. No self-reset.
     * Removing the restriction retains the mandatory policy and factor. */
    public function restrictMethod(int $uid,int $actor,?string $expected,bool $force,int $now): bool
    {
        if (min($uid,$actor,$now)<=0 || (!$force && $uid===$actor)) return false;
        return $this->transaction(function () use ($uid,$actor,$expected,$force,$now): bool {
            $p=$this->policy($uid,true); $f=$this->factor($uid,true);
            if (($p['revision']??null)!==$expected || ($p['totp_only']??false)===$force) return false;
            if ($f!==null && !self::validMethod($f['factor_method']??null,$f['email_binding']??null)) return false;
            $reset=$force && ($f['factor_method']??null)==='email';
            if ($reset && $uid===$actor) return false;
            $account=$this->personalAccount($uid);
            if ($account===null || (int)$account['active']!==1 || !in_array($account['auth_mode'],['local','default'],true)
                || (int)\ilAuthUtils::_getAuthMode($account['auth_mode'])!==\ilAuthUtils::AUTH_LOCAL) return false;
            $revision=bin2hex(random_bytes(32));
            $setup=$force ? ($f===null || $reset) : $p['setup'];
            if ($p===null) {
                $n=$this->db->manipulateF('INSERT INTO '.self::POLICY
                    .' (usr_id,mfa_required,revision,changed_at,changed_by,setup_allowed,totp_only) VALUES (%s,1,%s,%s,%s,%s,1)',
                    ['integer','text','integer','integer','integer'],[$uid,$revision,$now,$actor,(int)$setup]);
            } else {
                $n=$this->db->manipulateF('UPDATE '.self::POLICY
                    .' SET mfa_required=1,revision=%s,changed_at=%s,changed_by=%s,setup_allowed=%s,totp_only=%s WHERE usr_id=%s AND revision=%s',
                    ['text','integer','integer','integer','integer','integer','text'],[$revision,$now,$actor,(int)$setup,(int)$force,$uid,$expected]);
            }
            if ($n!==1) return false;
            if ($reset && $this->db->manipulateF('DELETE FROM '.self::FACTOR.' WHERE usr_id=%s AND ciphertext=%s AND factor_method=%s',
                ['integer','text','text'],[$uid,$f['ciphertext'],'email'])!==1) return false;
            return $this->journal!==null && $this->journal->record($force?'totp_forced':'email_allowed',$uid,$actor,$now);
        });
    }

    /** Reverify old factor and new factor on the locked rows, then replace the
     * factor and recovery codes together. Failed confirmation keeps old factor.
     * The supplied callbacks consume an email OTP in THIS transaction only.
     */
    public function personalReplace(LoginContext $ctx,string $expected,string $target,string $newCiphertext,string $oldCode,
        string $newCode,int $now,SecretCipher $cipher,TotpService $totp,RecoveryCodes $recovery,EmailOtp $email,
        callable $verifyAccount,callable $verifyEmail): ?array
    {
        if (!in_array($target,['totp','email','renew'],true) || $now<=0 || !EmailOtp::isDigest($expected)
            || preg_match('/\A[0-9]{6}\z/',$oldCode)!==1 || ($target!=='renew' && preg_match('/\A[0-9]{6}\z/',$newCode)!==1)) return null;
        $codes=null;
        $ok=$this->transaction(function () use ($ctx,$expected,$target,$newCiphertext,$oldCode,$newCode,$now,$cipher,$totp,$recovery,$email,$verifyAccount,$verifyEmail,&$codes): bool {
            $uid=$ctx->userId; $client=$ctx->client;
            $p=$this->policy($uid,true); $f=$this->factor($uid,true);
            if (!($p['required']??false) || $p['setup'] || $p['revision']!==$expected || $f===null
                || !self::validMethod($f['factor_method']??null,$f['email_binding']??null)) return false;
            $method=$f['factor_method'];
            if (($p['totp_only'] && ($method==='email' || $target==='email')) || $target===$method) return false;
            $account=$this->personalAccount($uid);
            if ($account===null || !$verifyAccount($account)) return false;
            $address=$account['email']??null;
            $emailBinding='';
            if ($method==='email' || $target==='email') {
                if (!EmailOtp::validAddress($address)) return false;
                $emailBinding=$email->addressBinding($client,$uid,$address);
            }
            $counter=0;
            if ($method==='totp') {
                $counter=$totp->matchCounter($cipher->decrypt($f['ciphertext'],$client,$uid),$oldCode,$now,(int)$f['last_counter']);
                if ($counter===null) return false;
            } elseif (!hash_equals($f['email_binding'],$emailBinding) || !$verifyEmail($address,$oldCode,$target==='renew'?'renew':'switch_old')) return false;
            if ($target==='renew') {
                $target=$method; $newCiphertext=$f['ciphertext'];
            } elseif ($target==='totp') {
                $counter=$totp->matchCounter($cipher->decrypt($newCiphertext,$client,$uid),$newCode,$now);
                if ($counter===null) return false;
            } elseif (!$verifyEmail($address,$newCode,'switch_new')) return false;
            if ($target==='email') $counter=0;
            else $emailBinding='';
            if ($newCiphertext==='') return false;
            $generated=$recovery->generate($client,$uid,$newCiphertext);
            if ($this->db->manipulateF('UPDATE '.self::FACTOR
                .' SET ciphertext=%s,last_counter=%s,enrolled_at=%s,recovery_hashes=%s,factor_method=%s,email_binding=%s WHERE usr_id=%s AND ciphertext=%s',
                ['text','integer','integer','text','text','text','integer','text'],
                [$newCiphertext,$counter,$now,json_encode($generated['hashes'],JSON_THROW_ON_ERROR),$target,$emailBinding,$uid,$f['ciphertext']])!==1) return false;
            if ($this->db->manipulateF('UPDATE '.self::POLICY.' SET revision=%s,changed_at=%s,changed_by=%s WHERE usr_id=%s AND revision=%s',
                ['text','integer','integer','integer','text'],[bin2hex(random_bytes(32)),$now,$uid,$uid,$expected])!==1) return false;
            $event=$target===$method?'personal_recovery_renewed':'factor_method_changed';
            if ($this->journal===null || !$this->journal->record($event,$uid,$uid,$now)) return false;
            $codes=$generated['codes']; return true;
        });
        return $ok?$codes:null;
    }
}
