<?php

declare(strict_types=1);

// Loaded only from a root-owned, non-public directory by the closed
// 10.2 recipe. This file must never be directly executable as a web endpoint.
foreach (['FactorStore','TotpService','SecretCipher','PilotEnrollment','LoginContext',
    'LoginAttemptLimiter','LoginChallenge','LoginSessionProof','SqlLoginAttemptLimiter',
    'SqlChallengeStore','SqlUserPolicyStore'] as $name) {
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

use IliasMfa\LoginChallenge;
use IliasMfa\LoginContext;
use IliasMfa\LoginSessionProof;
use IliasMfa\PilotEnrollment;
use IliasMfa\SecretCipher;
use IliasMfa\SqlChallengeStore;
use IliasMfa\SqlLoginAttemptLimiter;
use IliasMfa\SqlUserPolicyStore;
use IliasMfa\TotpService;

final class ilMfaPolicyBridge
{
    public const PROOF = 'mfa10_login_proof';
    public const PENDING = 'mfa10_pending_uid';
    // ilObjUser::read() constructs passwd_type in memory. In ILIAS 10.2,
    // the persistent password metadata is passwd_enc_type and passwd_salt.
    public const ACCOUNT_SQL = 'SELECT login, passwd, passwd_enc_type, passwd_salt, active, auth_mode FROM usr_data WHERE usr_id = %s';
    private static ?object $standard = null;
    private static ?LoginContext $grant = null;

    /** Fixed diagnostic codes only. No account data, exception message,
     *  session identifier, key, password, TOTP or SQL result in logs. */
    private static function diagnostic(string $event): void
    {
        try {
            error_log('[ILIAS MFA 0.6.0-alpha2] ' . $event);
        } catch (Throwable $e) {
            // Diagnostics must not change the result of authentication.
        }
    }

    private static function db(): ilDBInterface
    {
        return $GLOBALS['DIC']->database();
    }

    /** A failed or malformed lookup throws. No fallback to disabled. */
    private static function policy(int $uid): ?array
    {
        $db = self::db();
        $store = new SqlUserPolicyStore(
            static function (string $sql, array $types, array $values) use ($db): ?array {
                $row = $db->fetchAssoc($db->queryF($sql, $types, $values));
                if ($row !== null && !is_array($row)) {
                    throw new RuntimeException('Invalid policy result.');
                }
                return $row;
            },
            static function (): int {
                throw new LogicException('Login runtime is read-only for policy.');
            }
        );
        return $store->find($uid);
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

    private static function context(int $uid, string $epoch, ?string $passwordDigest = null): LoginContext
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
        if ($factor === null) {
            self::diagnostic('context_factor_missing');
            throw new RuntimeException('MFA factor unavailable.');
        }
        // No password hash or secret is stored in the challenge. Factor
        // replacement invalidates pending challenges and previously issued proofs.
        $revision = hash_hmac('sha256', json_encode([
            $uid, $row['login'], $row['passwd'], $row['passwd_enc_type'], $row['passwd_salt'],
            $row['active'], $row['auth_mode'],
            $factor['ciphertext'], $factor['enrolled_at'], $policy['revision'],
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

    private static function engine(): LoginChallenge
    {
        $db = self::db();
        $limiter = new SqlLoginAttemptLimiter((string) CLIENT_ID,
            static fn(string $sql, array $types, array $values): int => $db->manipulateF($sql, $types, $values));
        $pilot = new PilotEnrollment(new TotpService(), new SecretCipher(self::key()), new ilMfa10FactorStore($db));
        return new LoginChallenge($limiter,
            static fn(string $client, int $uid, string $code, int $now): bool => $pilot->verify($client, $uid, $code, $now));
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
            self::context($uid, $epoch, $passwordDigest);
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
            $ctx = self::context($uid, $epoch, $passwordDigest);
            $stage = 'begin_store_challenge';
            self::store()->start($ctx, self::engine()->begin($ctx, time()));
            ilSession::set(self::PENDING, $uid);
            self::diagnostic('challenge_started');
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
            $ctx = self::context($uid, $epoch);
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
        if (self::pendingUser() !== $uid) {
            return false;
        }
        try {
            $ctx = self::context($uid, $epoch);
            $store = self::store();
            $engine = self::engine();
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
            $ok = $engine->submit($state, $ctx, $csrf, $code, $now);
            if (!$store->finish($ctx, $claim, $state) || !$ok) {
                return false;
            }
            if ($ctx->bindings() !== self::context($uid, $epoch)->bindings()) {
                return false;
            }
            self::$grant = $ctx;
            return true;
        } catch (Throwable $e) {
            self::diagnostic('submit_failed');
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
