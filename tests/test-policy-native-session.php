<?php

declare(strict_types=1);

// Test the generated native ilAuthSession in a disposable copy.
// DB, MFA crypto and logger are fixtures; no real user, DB or key is touched.
if (PHP_SAPI !== 'cli' || $argc !== 3 || !is_dir($argv[1])
    || strpos(basename($argv[1]), 'mfa-policy-check-') !== 0) {
    exit(2);
}
$root = $argv[1];
$rescue = (int) $argv[2];
if ($rescue !== 99) {
    exit(2);
}
define('ANONYMOUS_USER_ID', 13);
final class ilLogger {
    public function debug(string $s): void {}
    public function error(string $s): void {}
    public function info(string $s): void {}
    public function logStack($s): void {}
}
final class ilSession {
    public static function get(string $k) { return $_SESSION[$k] ?? null; }
    public static function set(string $k, $v): void { $_SESSION[$k] = $v; }
    public static function clear(string $k): void { unset($_SESSION[$k]); }
    public static function lookupExpireTime(string $id): int { return time() + 3600; }
}
final class ilMfaPolicyBridge {
    public static array $policy = [101 => 'revision-1', 102 => 'revision-2'];
    public static bool $down = false;
    public static ?array $grant = null;
    public static function required(int $uid): bool {
        if (self::$down) {
            throw new RuntimeException('fixture policy unavailable');
        }
        return isset(self::$policy[$uid]);
    }
    public static function resume(int $uid, string $epoch): bool {
        return self::required($uid) && ilSession::get('mfa10_login_proof')
            === [$uid, $epoch, session_id(), self::$policy[$uid]];
    }
    public static function grant(int $uid): void {
        self::$grant = [$uid, session_id(), self::$policy[$uid]];
    }
    public static function takeGrant(int $uid, string $epoch): array {
        if (!self::required($uid) || self::$grant !== [$uid, session_id(), self::$policy[$uid]]) {
            throw new RuntimeException('fixture missing/stale grant');
        }
        $grant = self::$grant;
        self::$grant = null;
        return $grant;
    }
    public static function issueProof(array $before, int $uid, string $epoch): void {
        if ($before[0] !== $uid || $before[1] === session_id()
            || !self::required($uid) || $before[2] !== self::$policy[$uid]) {
            throw new RuntimeException('fixture invalid session proof');
        }
        ilSession::set('mfa10_login_proof', [$uid, $epoch, session_id(), self::$policy[$uid]]);
    }
    public static function cancelPending(): void { ilSession::clear('mfa10_pending_uid'); }
}
function assertPolicySession(bool $ok, string $message): void {
    if (!$ok) {
        throw new RuntimeException($message);
    }
}
file_put_contents($root . '/.mfa-login-runtime/bridge.php', "<?php\n// stand-in declared in fixture\n");
$sessions = $root . '/test-sessions';
mkdir($sessions, 0700);
ini_set('session.save_path', $sessions);
ini_set('session.use_cookies', '0');
ini_set('session.cache_limiter', '');
require $root . '/components/ILIAS/Authentication/classes/class.ilAuthSession.php';
$native = ilAuthSession::getInstance(new ilLogger());
session_start();
ilSession::set('_authsession_user_id', 101);
ilSession::set('_authsession_authenticated', true);
ilSession::set('_authsession_expired', 0);
session_write_close();
assertPolicySession($native->init() && $native->getUserId() === ANONYMOUS_USER_ID, 'old session not rejected');
$native->setAuthenticated(true, 103);
assertPolicySession($native->getUserId() === 103 && $native->isValid(), 'ordinary account affected');
// Activate a policy for an already signed-in account.
ilMfaPolicyBridge::$policy[103] = 'new-policy';
session_write_close();
assertPolicySession($native->init() && $native->getUserId() === ANONYMOUS_USER_ID, 'activation did not revoke old session');
unset(ilMfaPolicyBridge::$policy[103]);
$native->setAuthenticated(true, 103);
assertPolicySession($native->getUserId() === 103, 'disabled policy affected native login');
$native->setUserId(101);
assertPolicySession($native->getUserId() === ANONYMOUS_USER_ID, 'direct identity setter bypass');
foreach ([101, 102] as $uid) {
    try {
        $native->setAuthenticated(true, $uid);
        throw new LogicException('direct authentication accepted');
    } catch (RuntimeException $e) {
        assertPolicySession($native->getUserId() === ANONYMOUS_USER_ID, 'failure leaves privileged identity');
    }
    $before = session_id();
    ilMfaPolicyBridge::grant($uid);
    $native->setAuthenticated(true, $uid);
    assertPolicySession($native->getUserId() === $uid && $native->isValid() && $before !== session_id(),
        'grant did not create regenerated session');
    session_write_close();
    assertPolicySession($native->init() && $native->getUserId() === $uid && $native->isValid(), 'MFA proof lost on resume');
    $native->setAuthenticated(true, 103);
    assertPolicySession(ilSession::get('mfa10_login_proof') === null, 'proof transferred to ordinary account');
}
ilMfaPolicyBridge::grant(101);
$native->setAuthenticated(true, 101);
ilMfaPolicyBridge::$policy[101] = 'revision-modified';
session_write_close();
assertPolicySession($native->init() && $native->getUserId() === ANONYMOUS_USER_ID, 'old revision accepted');
// A grant for a different account/revision cannot authorize the target.
ilMfaPolicyBridge::grant(101);
try {
    $native->setAuthenticated(true, 102);
    throw new LogicException('cross-account grant accepted');
} catch (RuntimeException $e) {
    assertPolicySession($native->getUserId() === ANONYMOUS_USER_ID, 'cross-account failure');
}
ilMfaPolicyBridge::$grant = null;
$native->setAuthenticated(true, 103);
ilMfaPolicyBridge::$down = true;
session_write_close();
assertPolicySession($native->init() && $native->getUserId() === ANONYMOUS_USER_ID, 'storage failure allowed old session');
try {
    $native->setAuthenticated(true, 103);
    throw new LogicException('storage failure allowed ordinary login');
} catch (RuntimeException $e) {
    assertPolicySession($native->getUserId() === ANONYMOUS_USER_ID, 'storage failure left identity');
}
$native->setAuthenticated(true, $rescue);
assertPolicySession($native->getUserId() === $rescue && $native->isValid(), 'rescue account affected by policy outage');
session_write_close();
assertPolicySession($native->init() && $native->getUserId() === $rescue, 'rescue session cannot resume');
$native->setAuthenticated(true, ANONYMOUS_USER_ID);
assertPolicySession($native->getUserId() === ANONYMOUS_USER_ID, 'anonymous identity affected');
session_destroy();
echo "OK : session native multi-comptes — activation, révocation, grants, révisions, panne de politique, secours et isolement.\n";
