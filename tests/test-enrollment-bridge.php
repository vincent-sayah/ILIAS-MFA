<?php

declare(strict_types=1);

// Real staged policy bridge with synthetic DB and session adapters only.
// No key, actual user, native session, or real database involved.
if (PHP_SAPI !== 'cli' || $argc !== 2 || !is_dir($argv[1])
    || strpos(basename($argv[1]), 'mfa-enrollment-check-') !== 0) {
    exit(2);
}
define('ANONYMOUS_USER_ID', 13);
interface ilDBInterface {
    public function queryF(string $sql, array $types, array $values);
    public function fetchAssoc($statement): ?array;
    public function manipulateF(string $sql, array $types, array $values): int;
}
final class PolicyDbFixture implements ilDBInterface {
    public array $rows = [101 => ['mfa_required' => '1', 'setup_allowed'=>'0', 'revision' => 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'],
                          102 => ['mfa_required' => '0', 'setup_allowed'=>'0', 'revision' => 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb']];
    public bool $down = false;
    public array $writes = [];
    public function queryF(string $sql, array $types, array $values) {
        if ($this->down) {
            throw new RuntimeException('fixture outage');
        }
        if ($sql !== 'SELECT mfa_required, revision, setup_allowed FROM auth_authhk_mfa10_policy WHERE usr_id = %s'
            || $types !== ['integer'] || count($values) !== 1) {
            throw new RuntimeException('unexpected fixture query');
        }
        return $values[0];
    }
    public function fetchAssoc($statement): ?array { return $this->rows[$statement] ?? null; }
    public function manipulateF(string $sql, array $types, array $values): int {
        if ($this->down) {
            throw new RuntimeException('fixture outage');
        }
        $this->writes[] = [$sql,$types,$values];
        return 1;
    }
}
final class PolicyDicFixture {
    public function __construct(private PolicyDbFixture $db) {}
    public function database(): ilDBInterface { return $this->db; }
}
final class ilSession {
    public static array $state = [];
    public static function get(string $key) { return self::$state[$key] ?? null; }
    public static function set(string $key, $value): void { self::$state[$key] = $value; }
    public static function clear(string $key): void { unset(self::$state[$key]); }
}
function checkBridge(bool $ok, string $msg): void {
    if (!$ok) throw new RuntimeException($msg);
}
$db = new PolicyDbFixture();
$GLOBALS['DIC'] = new PolicyDicFixture($db);
require $argv[1] . '/.mfa-login-runtime/bridge.php';
checkBridge(ilMfa61Bridge::required(101), 'required policy ignored');
checkBridge(!ilMfa61Bridge::required(102) && !ilMfa61Bridge::required(103), 'disabled/no policy');
$db->rows[102]['mfa_required'] = '1';
$db->rows[102]['setup_allowed'] = '1';
checkBridge(ilMfa61Bridge::required(102), 'policy cached across change');
$db->rows[104] = ['mfa_required'=>'2','revision'=>str_repeat('c',64)];
try {
    ilMfa61Bridge::required(104);
    throw new LogicException('corrupted policy not refused');
} catch (RuntimeException $e) {
    checkBridge($e->getMessage() === 'MFA policy unavailable.', 'incorrect failure');
}
$db->rows[104] = ['mfa_required'=>'0','setup_allowed'=>'1','revision'=>str_repeat('c',64)];
try {
    ilMfa61Bridge::required(104);
    throw new LogicException('setup on disabled policy not refused');
} catch (RuntimeException $e) {
    checkBridge($e->getMessage() === 'MFA policy unavailable.', 'incorrect failure');
}
$db->down = true;
try {
    ilMfa61Bridge::required(101);
    throw new LogicException('policy outage not refused');
} catch (RuntimeException $e) {
    checkBridge($e->getMessage() === 'MFA policy unavailable.', 'incorrect failure');
}
ilSession::set(ilMfa61Bridge::PENDING,101);
checkBridge(ilMfa61Bridge::pendingUser() === 101, 'server identity missing');
checkBridge(ilMfa61Bridge::token(102,str_repeat('a',64)) === null, 'cross-account token');
checkBridge(!ilMfa61Bridge::submit(102,str_repeat('a',64),'','000000'), 'cross-account submit');
session_id('mfa-policy-test-fixture');
ilMfa61Bridge::cancelPending();
checkBridge(ilMfa61Bridge::pendingUser() === null, 'outage retained pending identity');
ilSession::set(ilMfa61Bridge::PENDING,'101');
checkBridge(ilMfa61Bridge::pendingUser() === null, 'malformed pending identity accepted');
echo "OK : runtime dynamique — politique, erreurs, identité de défi et isolation.\n";
