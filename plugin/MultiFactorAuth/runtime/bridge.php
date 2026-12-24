<?php

declare(strict_types=1);

// Loaded only from a root-owned, non-public directory by the closed
// 10.2 recipe. This file must never be directly executable as a web endpoint.
foreach (['FactorStore','TotpService','SecretCipher','PilotEnrollment','LoginContext',
    'LoginAttemptLimiter','LoginChallenge','LoginSessionProof','SqlLoginAttemptLimiter',
    'SqlChallengeStore'] as $name) {
    require_once __DIR__ . '/src/' . $name . '.php';
}
require_once __DIR__ . '/classes/class.ilMfa10FactorStore.php';
require_once __DIR__ . '/vendor/mfa-otp-bootstrap.php';

use IliasMfa\LoginChallenge;
use IliasMfa\LoginContext;
use IliasMfa\LoginSessionProof;
use IliasMfa\PilotEnrollment;
use IliasMfa\SecretCipher;
use IliasMfa\SqlChallengeStore;
use IliasMfa\SqlLoginAttemptLimiter;
use IliasMfa\TotpService;

final class ilMfaLoginBridge
{
    public const PROOF = 'mfa10_login_proof';
    private static ?object $standard = null;
    private static ?LoginContext $grant = null;

    private static function db(): ilDBInterface
    {
        return $GLOBALS['DIC']->database();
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
            throw new RuntimeException('MFA session unavailable.');
        }
        $db = self::db();
        $row = $db->fetchAssoc($db->queryF(
            'SELECT login, passwd, passwd_type, active, auth_mode FROM usr_data WHERE usr_id = %s',
            ['integer'], [$uid]
        ));
        $factor = (new ilMfa10FactorStore($db))->find($uid);
        if (!is_array($row) || (int) $row['active'] !== 1 || !is_string($row['passwd'])
            || !in_array($row['auth_mode'], ['default','local'], true)
            || (int) ilAuthUtils::_getAuthMode($row['auth_mode']) !== ilAuthUtils::AUTH_LOCAL
            || $factor === null) {
            throw new RuntimeException('MFA account unavailable.');
        }
        if ($passwordDigest !== null && !hash_equals($passwordDigest, hash('sha256', $row['passwd']))) {
            throw new RuntimeException('MFA account changed.');
        }
        // No password hash or secret is stored in the challenge. Factor
        // replacement invalidates pending challenges and previously issued proofs.
        $revision = hash_hmac('sha256', json_encode([
            $uid, $row['login'], $row['passwd'], $row['passwd_type'], $row['active'], $row['auth_mode'],
            $factor['ciphertext'], $factor['enrolled_at'],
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
        if (self::$standard !== $frontend || $passwordDigest === null
            || $session->getUserId() !== (int) ANONYMOUS_USER_ID) {
            return false;
        }
        try {
            self::context($uid, $epoch, $passwordDigest);
            $oldId = session_id();
            self::store()->cancel($uid, $oldId);
            $session->regenerateId();
            if ($oldId === session_id()) {
                return false;
            }
            $ctx = self::context($uid, $epoch, $passwordDigest);
            self::store()->start($ctx, self::engine()->begin($ctx, time()));
            ilSession::set('mfa10_pending', true);
            return true;
        } catch (Throwable $e) {
            return false;
        }
    }

    public static function token(int $uid, string $epoch): ?string
    {
        try {
            $ctx = self::context($uid, $epoch);
            $row = self::store()->read($ctx);
            return $row !== null && self::engine()->isPending($row['state'], $ctx, time())
                ? $row['state']['csrf'] : null;
        } catch (Throwable $e) {
            return null;
        }
    }

    public static function submit(int $uid, string $epoch, string $csrf, string $code): bool
    {
        self::$grant = null;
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
            return false;
        }
    }

    public static function cancel(int $uid): void
    {
        try {
            self::store()->cancel($uid, session_id());
            ilSession::clear('mfa10_pending');
        } catch (Throwable $e) {
            // A destroyed or regenerated session can no longer use this challenge.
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
