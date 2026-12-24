<?php

declare(strict_types=1);

// Smoke-test the actual generated ilAuthSession in a disposable tree. The
// native logger, ILIAS DB session persistence and MFA crypto are stand-ins.
// No real ILIAS account, database, file or session is touched.
if (PHP_SAPI !== 'cli' || $argc !== 3 || !is_dir($argv[1])
    || strpos(basename($argv[1]), 'mfa-login-check-') !== 0) {
    exit(2);
}
$root = $argv[1];
$target = (int) $argv[2];
if ($target <= 0) {
    exit(2);
}
define('ANONYMOUS_USER_ID', $target + 1);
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
final class ilMfaLoginBridge {
    public static bool $grant = false;
    public static function resume(int $uid, string $epoch): bool {
        return ilSession::get('mfa10_login_proof') === [$uid, $epoch, session_id()];
    }
    public static function takeGrant(int $uid, string $epoch): string {
        if (!self::$grant) {
            throw new RuntimeException('fixture: no grant');
        }
        self::$grant = false;
        return session_id();
    }
    public static function issueProof(string $before, int $uid, string $epoch): void {
        if ($before === session_id()) {
            throw new RuntimeException('fixture: no regeneration');
        }
        ilSession::set('mfa10_login_proof', [$uid, $epoch, session_id()]);
    }
    public static function cancel(int $uid): void {}
}
function assertSession(bool $ok, string $message): void {
    if (!$ok) {
        throw new RuntimeException($message);
    }
}
$runtime = $root . '/.mfa-login-runtime/bridge.php';
// Replace only the isolated bridge after the candidate has been linted.
file_put_contents($runtime, "<?php\n// stand-in already declared in fixture\n");
$sessions = $root . '/test-sessions';
mkdir($sessions, 0700);
ini_set('session.save_path', $sessions);
ini_set('session.use_cookies', '0');
ini_set('session.cache_limiter', '');
require $root . '/components/ILIAS/Authentication/classes/class.ilAuthSession.php';
$native = ilAuthSession::getInstance(new ilLogger());
$other = $target + 2;
session_start();
ilSession::set('_authsession_user_id', $target);
ilSession::set('_authsession_authenticated', true);
ilSession::set('_authsession_expired', 0);
session_write_close();
assertSession($native->init() && $native->getUserId() === ANONYMOUS_USER_ID, 'old privileged session not rejected');
$native->setAuthenticated(true, $other);
assertSession($native->getUserId() === $other && $native->isValid(), 'other account affected');
$native->setUserId($target);
assertSession($native->getUserId() === ANONYMOUS_USER_ID, 'direct identity setter bypass');
try {
    $native->setAuthenticated(true, $target);
    throw new LogicException('direct authentication accepted');
} catch (RuntimeException $e) {
    assertSession($native->getUserId() === ANONYMOUS_USER_ID, 'failed grant leaves privileged identity');
}
$before = session_id();
ilMfaLoginBridge::$grant = true;
$native->setAuthenticated(true, $target);
assertSession($native->getUserId() === $target && $native->isValid() && $before !== session_id(),
    'valid grant did not create regenerated native session');
session_write_close();
assertSession($native->init() && $native->getUserId() === $target && $native->isValid(),
    'session proof did not survive native resume');
$native->setAuthenticated(true, $other);
assertSession(ilSession::get('mfa10_login_proof') === null, 'proof transferred to another account');
session_destroy();
echo "OK : session native générée — ancienne session refusée, autres comptes, grant unique, régénération, reprise et isolement.\n";
