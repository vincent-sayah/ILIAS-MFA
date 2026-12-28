<?php

declare(strict_types=1);

// Loaded only from a root-owned, non-public directory by the closed
// 10.2 recipe. This file must never be directly executable as a web endpoint.
foreach (['FactorStore','TotpService','SecretCipher','PilotEnrollment','LoginContext',
    'LoginAttemptLimiter','LoginChallenge','LoginSessionProof','SqlLoginAttemptLimiter',
    'SqlAttemptGate071','SqlChallengeStore','SqlUserPolicyStore','RecoveryCodes','AuditStore','EnrollmentStore','LoginChallenge061','ProvisioningQr'] as $name) {
    $class = 'IliasMfa\\' . $name;
    $path = __DIR__ . '/src/' . $name . '.php';
    if (class_exists($class, false) || interface_exists($class, false)) {
        if ((new ReflectionClass($class))->getFileName() !== $path) {
            throw new RuntimeException('Unexpected preloaded MFA implementation.');
        }
    } else {
        require_once $path;
    }
}
$factorPath = __DIR__ . '/classes/class.ilMfa10FactorStore.php';
if (class_exists('ilMfa10FactorStore', false)) {
    if ((new ReflectionClass('ilMfa10FactorStore'))->getFileName() !== $factorPath) {
        throw new RuntimeException('Unexpected preloaded MFA factor adapter.');
    }
} else {
    require_once $factorPath;
}
require_once __DIR__ . '/vendor/mfa-otp-bootstrap.php';

use IliasMfa\LoginChallenge061;
use IliasMfa\EnrollmentStore;
use IliasMfa\AuditStore;
use IliasMfa\RecoveryCodes;
use IliasMfa\ProvisioningQr;
use IliasMfa\LoginContext;
use IliasMfa\LoginSessionProof;
use IliasMfa\PilotEnrollment;
use IliasMfa\SecretCipher;
use IliasMfa\SqlChallengeStore;
use IliasMfa\SqlLoginAttemptLimiter;
use IliasMfa\SqlAttemptGate071;
use IliasMfa\LoginAttemptLimiter;
use IliasMfa\SqlUserPolicyStore;
use IliasMfa\TotpService;

final class ilMfa61Bridge
{
    public const PROOF = 'mfa10_login_proof';
    public const PENDING = 'mfa10_pending_uid';
    // ilObjUser::read() constructs passwd_type in memory. In ILIAS 10.2,
    // the persistent password metadata is passwd_enc_type and passwd_salt.
    public const ACCOUNT_SQL = 'SELECT login, passwd, passwd_enc_type, passwd_salt, active, auth_mode FROM usr_data WHERE usr_id = %s';
    private static ?object $standard = null;
    private static ?LoginContext $grant = null;
    private static array $enrollmentCodes = [];
    private static bool $blockedLogged = false;

    /** Fixed diagnostic codes only. No account data, exception message,
     *  session identifier, key, password, TOTP or SQL result in logs. */
    private static function diagnostic(string $event): void
    {
        try {
            error_log('[ILIAS MFA 0.6.1] ' . $event);
        } catch (Throwable $e) {
            // Diagnostics must not change the result of authentication.
        }
    }

    private static function db(): ilDBInterface
    {
        return $GLOBALS['DIC']->database();
    }

    private static function enrollment(): EnrollmentStore
    {
        $db = self::db();
        return new EnrollmentStore($db,new AuditStore($db));
    }

    private static function journal(string $event,int $uid): void
    {
        try { (new AuditStore(self::db()))->record($event,$uid,$uid,time()); }
        catch (Throwable $e) { self::diagnostic('audit_write_failed'); }
    }

    /** A failed or malformed lookup throws. No fallback to disabled. */
    private static function policy(int $uid): ?array
    {
        return self::enrollment()->policy($uid);
    }

    /** Called only for a non-anonymous, non-rescue identity by the recipe. */
    public static function required(int $uid): bool
    {
        try {
            return (self::policy($uid)['required'] ?? false) === true;
        } catch (Throwable $e) {
            self::diagnostic('policy_unavailable');
            throw new RuntimeException('MFA policy unavailable.');
        }
    }

    /** Identity derives exclusively from the server session, not the POST. */
    public static function pendingUser(): ?int
    {
        $uid = ilSession::get(self::PENDING);
        return is_int($uid) && $uid > 0 && $uid !== (int) ANONYMOUS_USER_ID ? $uid : null;
    }

    private static function key(): string
    {
        $path = '/etc/ilias-mfa/master.key';
        $dir = @lstat(dirname($path));
        $file = @lstat($path);
        if (!is_array($dir) || ($dir['mode'] & 0170000) !== 0040000
            || $dir['uid'] !== 0 || ($dir['mode'] & 0022) !== 0
            || !is_array($file) || ($file['mode'] & 0170000) !== 0100000
            || $file['uid'] !== 0 || ($file['mode'] & 0037) !== 0
            || $file['nlink'] !== 1 || $file['size'] !== 32) {
            throw new RuntimeException('MFA key unavailable.');
        }
        $key = @file_get_contents($path, false, null, 0, 33);
        if (!is_string($key) || strlen($key) !== 32) {
            throw new RuntimeException('MFA key unavailable.');
        }
        return $key;
    }

    private static function proofService(): LoginSessionProof
    {
        return new LoginSessionProof(hash_hkdf('sha256', self::key(), 32, 'ILIAS-MFA/login-proof/v1'));
    }

    private static function context(int $uid, string $epoch, ?string $passwordDigest = null, bool $allowSetup = false): LoginContext
    {
        if (!defined('CLIENT_ID') || session_status() !== PHP_SESSION_ACTIVE) {
            self::diagnostic('context_session_unavailable');
            throw new RuntimeException('MFA session unavailable.');
        }
        $policy = self::policy($uid);
        if (($policy['required'] ?? false) !== true) {
            throw new RuntimeException('MFA policy no longer required.');
        }
        $db = self::db();
        try {
            $row = $db->fetchAssoc($db->queryF(self::ACCOUNT_SQL, ['integer'], [$uid]));
        } catch (Throwable $e) {
            self::diagnostic('context_account_query_failed');
            throw new RuntimeException('MFA account unavailable.');
        }
        if (!is_array($row) || (int) ($row['active'] ?? 0) !== 1
            || !is_string($row['login'] ?? null) || !is_string($row['passwd'] ?? null)
            || $row['passwd'] === '' || !array_key_exists('passwd_enc_type', $row)
            || !array_key_exists('passwd_salt', $row)
            || !in_array($row['auth_mode'] ?? null, ['default','local'], true)
            || (int) ilAuthUtils::_getAuthMode($row['auth_mode']) !== ilAuthUtils::AUTH_LOCAL) {
            self::diagnostic('context_account_ineligible');
            throw new RuntimeException('MFA account unavailable.');
        }
        if ($passwordDigest !== null && !hash_equals($passwordDigest, hash('sha256', $row['passwd']))) {
            self::diagnostic('context_password_revision_changed');
            throw new RuntimeException('MFA account changed.');
        }
        try {
            $factor = (new ilMfa10FactorStore($db))->find($uid);
        } catch (Throwable $e) {
            self::diagnostic('context_factor_query_failed');
            throw new RuntimeException('MFA factor unavailable.');
        }
        if (($factor === null && (!$allowSetup || !$policy['setup'])) || ($factor !== null && $policy['setup'])) {
            self::diagnostic('context_factor_missing');
            throw new RuntimeException('MFA factor unavailable.');
        }
        // No password hash or secret is stored in the challenge. Factor
        // replacement invalidates pending challenges and previously issued proofs.
        $revision = hash_hmac('sha256', json_encode([
            $uid, $row['login'], $row['passwd'], $row['passwd_enc_type'], $row['passwd_salt'],
            $row['active'], $row['auth_mode'],
            $factor['ciphertext'] ?? null, $factor['enrolled_at'] ?? null, $policy['revision'], $policy['setup'],
        ], JSON_THROW_ON_ERROR), hash_hkdf('sha256', self::key(), 32, 'ILIAS-MFA/account-revision/v1'));
        return new LoginContext((string) CLIENT_ID, $uid, session_id(), $revision, $epoch);
    }

    private static function store(): SqlChallengeStore
    {
        $db = self::db();
        return new SqlChallengeStore(
            static function (string $sql, array $types, array $values) use ($db): ?array {
                $row = $db->fetchAssoc($db->queryF($sql, $types, $values));
                return is_array($row) ? $row : null;
            },
            static fn(string $sql, array $types, array $values): int => $db->manipulateF($sql, $types, $values)
        );
    }

    private static function recovery(): RecoveryCodes
    {
        return new RecoveryCodes(hash_hkdf('sha256', self::key(), 32, 'ILIAS-MFA/recovery/v1'));
    }

    private static function engine(?callable $setupVerifier = null, ?LoginAttemptLimiter $gate = null): LoginChallenge061
    {
        $db = self::db();
        $limiter = $gate ?? new SqlLoginAttemptLimiter((string) CLIENT_ID,
            static fn(string $sql, array $types, array $values): int => $db->manipulateF($sql, $types, $values));
        $pilot = new PilotEnrollment(new TotpService(), new SecretCipher(self::key()), new ilMfa10FactorStore($db));
        return new LoginChallenge061($limiter,
            static function (string $client, int $uid, string $code, int $now) use ($pilot,$setupVerifier): bool {
                if ($setupVerifier !== null) return $setupVerifier($client,$uid,$code,$now);
                if (preg_match('/\A[0-9]{6}\z/', $code) === 1) return $pilot->verify($client,$uid,$code,$now);
                return self::enrollment()->recover($client,$uid,$code,self::recovery());
            });
    }

    /** Return the secret only from the same authorized, password-verified,
     * unexpired session and its current challenge. No external QR service. */
    public static function setupDetails(int $uid, string $epoch, string $token): ?array
    {
        if (self::pendingUser() !== $uid) return null;
        $ctx = self::context($uid,$epoch,null,true);
        $row = self::store()->read($ctx);
        if ($row === null || !self::engine()->isPending($row['state'],$ctx,time())
            || !hash_equals($row['state']['csrf'],$token)) return null;
        if (!(self::policy($uid)['setup'] ?? false)) return null;
        $ciphertext = $row['state']['setup_ciphertext'] ?? null;
        if (!is_string($ciphertext)) throw new RuntimeException('Setup unavailable.');
        $secret = (new SecretCipher(self::key()))->decrypt($ciphertext,$ctx->client,$uid);
        $qr = null;
        try { $qr = (new ProvisioningQr(new TotpService()))->dataUri($secret,$ctx->client,$uid); }
        catch (Throwable $e) { /* manual key available */ }
        return ['secret'=>$secret,'qr'=>$qr];
    }

    /** Plain recovery codes exist only in the successful confirmation request. */
    public static function takeEnrollmentCodes(): array
    {
        $codes = self::$enrollmentCodes;
        self::$enrollmentCodes = [];
        return $codes;
    }

    /** Only the native startup form may begin a challenge. */
    public static function enterStandard(object $frontend): void
    {
        self::$standard = $frontend;
    }

    public static function standardAllowed(): bool
    {
        return self::$standard !== null;
    }

    public static function leaveStandard(): void
    {
        self::$standard = null;
    }

    public static function begin(object $frontend, ilAuthSession $session, int $uid, string $epoch, ?string $passwordDigest): bool
    {
        if (self::$standard !== $frontend) {
            self::diagnostic('begin_not_standard');
            return false;
        }
        if ($passwordDigest === null) {
            self::diagnostic('begin_password_evidence_missing');
            return false;
        }
        if ($session->getUserId() !== (int) ANONYMOUS_USER_ID) {
            self::diagnostic('begin_session_not_anonymous');
            return false;
        }
        $stage = 'begin_context';
        try {
            self::context($uid, $epoch, $passwordDigest, true);
            self::cancelPending();
            $oldId = session_id();
            $stage = 'begin_cancel_previous';
            self::store()->cancel($uid, $oldId);
            $stage = 'begin_regenerate_session';
            $session->regenerateId();
            if ($oldId === session_id()) {
                self::diagnostic('begin_session_not_regenerated');
                return false;
            }
            $stage = 'begin_context_after_regeneration';
            $ctx = self::context($uid, $epoch, $passwordDigest, true);
            $stage = 'begin_store_challenge';
            $state = self::engine()->begin($ctx, time());
            if (self::policy($uid)['setup'] ?? false) {
                $state['setup_ciphertext'] = (new SecretCipher(self::key()))->encrypt(
                    (new TotpService())->generateSecret(), $ctx->client, $uid);
            }
            if ($ctx->bindings() !== self::context($uid,$epoch,$passwordDigest,true)->bindings()) return false;
            self::store()->start($ctx, $state);
            ilSession::set(self::PENDING, $uid);
            self::diagnostic('challenge_started');
            self::journal('login_started',$uid);
            return true;
        } catch (Throwable $e) {
            self::diagnostic($stage . '_failed');
            return false;
        }
    }

    public static function token(int $uid, string $epoch): ?string
    {
        if (self::pendingUser() !== $uid) {
            return null;
        }
        try {
            $ctx = self::context($uid, $epoch, null, true);
            $row = self::store()->read($ctx);
            return $row !== null && self::engine()->isPending($row['state'], $ctx, time())
                ? $row['state']['csrf'] : null;
        } catch (Throwable $e) {
            self::diagnostic('token_read_failed');
            return null;
        }
    }

    public static function submit(int $uid, string $epoch, string $csrf, string $code): bool
    {
        self::$grant = null;
        self::$enrollmentCodes = [];
        if (self::pendingUser() !== $uid) {
            return false;
        }
        try {
            $gate = new SqlAttemptGate071(self::db(),(string) CLIENT_ID);
            $result = $gate->run($uid, static fn(): bool => self::submitLocked($uid,$epoch,$csrf,$code,$gate));
            if (!$result) self::blockedSeconds($uid,$epoch);
            return $result;
        } catch (Throwable $e) {
            self::$grant = null;
            self::diagnostic('submit_failed');
            self::journal('login_failed',$uid);
            return false;
        }
    }

    /** Called only after a native password-bound, server-side pending identity. */
    public static function blockedSeconds(int $uid, string $epoch): int
    {
        if (self::pendingUser() !== $uid) return 0;
        try {
            self::context($uid,$epoch,null,true);
            $seconds = (new SqlAttemptGate071(self::db(),(string) CLIENT_ID))->remaining($uid,time());
            if ($seconds > 0 && !self::$blockedLogged) {
                self::$blockedLogged = true;
                self::journal('login_blocked',$uid);
            }
            return $seconds;
        } catch (Throwable $e) {
            self::diagnostic('attempt_status_unavailable');
            return 0;
        }
    }

    private static function submitLocked(int $uid, string $epoch, string $csrf, string $code, SqlAttemptGate071 $gate): bool
    {
        try {
            $ctx = self::context($uid, $epoch, null, true);
            $store = self::store();
            $engine = self::engine(null,$gate);
            $row = $store->read($ctx);
            $now = time();
            if ($row === null || !$engine->isPending($row['state'], $ctx, $now)
                || !hash_equals($row['state']['csrf'], $csrf)) {
                return false;
            }
            $claim = $store->claim($ctx, $row['lease']);
            if ($claim === null) {
                return false;
            }
            $state = $row['state'];
            if (self::policy($uid)['setup'] ?? false) {
                if (!is_string($state['setup_ciphertext'] ?? null)) return false;
                $ciphertext = $state['setup_ciphertext'];
                $counter = null;
                $secret = (new SecretCipher(self::key()))->decrypt($ciphertext,$ctx->client,$uid);
                $setupEngine = self::engine(static function (string $client,int $user,string $otp,int $at) use (&$counter,$secret): bool {
                    if (preg_match('/\A[0-9]{6}\z/',$otp) !== 1) return false;
                    $counter = (new TotpService())->matchCounter($secret,$otp,$at);
                    return $counter !== null;
                },$gate);
                $ok = $setupEngine->submit($state,$ctx,$csrf,$code,$now);
                if (!$ok) {
                    $store->finish($ctx,$claim,$state);
                    self::journal('enrollment_failed',$uid);
                    return false;
                }
                $recovery = self::recovery()->generate($ctx->client,$uid,$ciphertext);
                if (!self::enrollment()->complete($ctx,$claim,$ciphertext,$counter,
                    $recovery['hashes'],$now,static fn(): bool =>
                        $ctx->bindings() === self::context($uid,$epoch,null,true)->bindings())) return false;
                self::$enrollmentCodes = $recovery['codes'];
                $gate->accept($uid);
                ilSession::clear(self::PENDING);
                // Even a confirmed enrollment NEVER authenticates the
                // credential-only session. Require a new password + TOTP.
                return false;
            }
            if (array_key_exists('setup_ciphertext',$state)) return false;
            $ok = $engine->submit($state, $ctx, $csrf, $code, $now);
            if (!$store->finish($ctx, $claim, $state) || !$ok) {
                self::journal('login_failed',$uid);
                return false;
            }
            if ($ctx->bindings() !== self::context($uid, $epoch)->bindings()) {
                return false;
            }
            $gate->accept($uid);
            self::$grant = $ctx;
            EnrollmentStore::audit('login_verified',$uid,$uid);
            self::journal('login_verified',$uid);
            return true;
        } catch (Throwable $e) {
            self::diagnostic('submit_failed');
            self::journal('login_failed',$uid);
            return false;
        }
    }

    public static function cancelPending(): void
    {
        $uid = self::pendingUser();
        // Clear first, also when storage cancellation fails.
        ilSession::clear(self::PENDING);
        if ($uid !== null) {
            try {
                self::store()->cancel($uid, session_id());
                self::journal('login_cancelled',$uid);
            } catch (Throwable $e) {
                self::diagnostic('cancel_storage_unavailable');
            }
        }
    }

    public static function hasGrant(int $uid, string $epoch): bool
    {
        try {
            return self::$grant !== null
                && self::$grant->bindings() === self::context($uid, $epoch)->bindings();
        } catch (Throwable $e) {
            return false;
        }
    }

    public static function takeGrant(int $uid, string $epoch): LoginContext
    {
        if (!self::hasGrant($uid, $epoch)) {
            throw new RuntimeException('MFA validation required.');
        }
        $grant = self::$grant;
        self::$grant = null;
        return $grant;
    }

    public static function clearGrant(): void
    {
        self::$grant = null;
    }

    public static function issueProof(LoginContext $grant, int $uid, string $epoch): void
    {
        $ctx = self::context($uid, $epoch);
        if ($ctx->sessionBinding === $grant->sessionBinding || $ctx->userId !== $grant->userId
            || $ctx->client !== $grant->client || $ctx->revision !== $grant->revision
            || $ctx->epoch !== $grant->epoch) {
            throw new RuntimeException('MFA session regeneration failed.');
        }
        ilSession::set(self::PROOF, self::proofService()->issue($ctx, time()));
        self::journal('session_issued',$uid);
    }

    public static function resume(int $uid, string $epoch): bool
    {
        try {
            $proof = ilSession::get(self::PROOF);
            return is_array($proof) && self::proofService()->verify($proof, self::context($uid, $epoch), time());
        } catch (Throwable $e) {
            return false;
        }
    }
}
