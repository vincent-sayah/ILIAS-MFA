<?php

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    exit(2);
}
require_once __DIR__ . '/../src/SqlUserPolicyStore.php';

use IliasMfa\SqlUserPolicyStore;

function checkPolicy(bool $ok, string $label): void
{
    if (!$ok) {
        throw new RuntimeException($label);
    }
    echo "OK politique : " . $label . PHP_EOL;
}
$rows = [];
$factors = [101 => true];
$writes = [];
$competingInsert = false;
$fetch = static function (string $sql, array $types, array $values) use (&$rows): ?array {
    if ($sql !== 'SELECT mfa_required, revision FROM ' . SqlUserPolicyStore::TABLE . ' WHERE usr_id = %s'
        || $types !== ['integer'] || count($values) !== 1) {
        throw new RuntimeException('Unexpected query.');
    }
    return $rows[$values[0]] ?? null;
};
$manipulate = static function (string $sql, array $types, array $values) use (&$rows, &$factors, &$writes, &$competingInsert): int {
    if (substr_count($sql, '%s') !== count($values) || count($types) !== count($values)) {
        throw new RuntimeException('Unexpected placeholders.');
    }
    $writes[] = $sql;
    if (str_starts_with($sql, 'INSERT INTO ')) {
        [$revision, $now, $actor, $uid] = $values;
        if (!isset($factors[$uid])) {
            return 0;
        }
        if ($competingInsert) {
            $rows[$uid] = ['mfa_required' => '1', 'revision' => str_repeat('b', 64)];
            return 1; // FOUND_ROWS cannot be mistaken for our insert.
        }
        if (isset($rows[$uid])) {
            return 0;
        }
        $rows[$uid] = ['mfa_required' => '1', 'revision' => $revision];
        return 1;
    }
    [$required, $revision, $now, $actor, $uid, $expected, $old] = $values;
    if (!isset($rows[$uid]) || $rows[$uid]['revision'] !== $expected
        || (int) $rows[$uid]['mfa_required'] !== $old || ($required && !isset($factors[$uid]))) {
        return 0;
    }
    $rows[$uid] = ['mfa_required' => (string) $required, 'revision' => $revision];
    return 1;
};
$store = new SqlUserPolicyStore($fetch, $manipulate);
checkPolicy($store->find(101) === null, 'absence de politique');
checkPolicy(!$store->change(101, 101, true, null, 1000), 'auto-activation refusée');
checkPolicy(!$store->change(102, 99, true, null, 1000), 'compte sans facteur refusé');
checkPolicy($store->find(102) === null, 'absence de création sans facteur');
checkPolicy($store->change(101, 99, true, null, 1000), 'enregistrement compte enrôlé');
$first = $store->find(101);
checkPolicy($first['required'] && strlen($first['revision']) === 64, 'révision unique');
checkPolicy(!$store->change(101, 99, false, null, 1001), 'formulaire ancien rejeté');
checkPolicy(!$store->change(101, 99, false, 'bad', 1001), 'révision malformée rejetée');
checkPolicy($store->change(101, 99, false, $first['revision'], 1001), 'désactivation explicite');
$disabled = $store->find(101);
checkPolicy(!$disabled['required'] && $disabled['revision'] !== $first['revision'], 'révision renouvelée, ligne conservée');
checkPolicy(!$store->change(101, 99, true, $first['revision'], 1002), 'ancienne révision réutilisée refusée');
unset($factors[101]);
checkPolicy(!$store->change(101, 99, true, $disabled['revision'], 1002), 'réactivation sans facteur refusée');
$factors[101] = true;
checkPolicy($store->change(101, 99, true, $disabled['revision'], 1003), 'réactivation avec facteur');
$enabled = $store->find(101);
checkPolicy($enabled['required'] && $enabled['revision'] !== $first['revision'], 'ancienne politique non réutilisée');
unset($factors[101]);
checkPolicy($store->change(101, 99, false, $enabled['revision'], 1004), 'désactivation possible si facteur absent');
checkPolicy(str_contains(implode("\n", $writes), 'SELECT f.usr_id, 1, %s, %s, %s FROM ' . SqlUserPolicyStore::FACTORS), 'INSERT conditionné par facteur persistant');
checkPolicy(str_contains(implode("\n", $writes), 'INNER JOIN ' . SqlUserPolicyStore::FACTORS), 'UPDATE conditionné par facteur persistant');
checkPolicy(str_contains(implode("\n", $writes), 'AND p.revision = %s AND p.mfa_required = %s'), 'UPDATE compare-and-set');
$factors[103] = true;
$competingInsert = true;
checkPolicy(!$store->change(103, 99, true, null, 1005), 'insertion concurrente non attribuée à notre requête');
$rows[104] = ['mfa_required' => '2', 'revision' => str_repeat('a',64)];
try {
    $store->find(104);
    throw new LogicException('Corrupt policy accepted.');
} catch (RuntimeException $e) {
    checkPolicy($e->getMessage() === 'Invalid policy record.', 'politique corrompue refusée');
}

// Exercise the actual account eligibility gate independently of ILIAS,
// with synthetic native lookups only.
define('ANONYMOUS_USER_ID', 13);
define('SYSTEM_ROLE_ID', 2);
class ilPluginConfigGUI {}
final class ilAuthUtils {
    public const AUTH_LOCAL = 1;
    public static function _getAuthMode(string $mode): int { return in_array($mode, ['local','default'], true) ? 1 : 7; }
}
final class ilObjUser {
    public static function _lookupLogin(int $id): string { return $id === 999 ? '' : 'test-' . $id; }
    public static function _lookupActive(int $id): bool { return $id !== 105; }
    public static function _lookupAuthMode(int $id): string { return $id === 106 ? 'ldap' : 'default'; }
}
final class PolicyRbacFixture {
    public function rbac(): self { return $this; }
    public function review(): self { return $this; }
    public function isAssigned(int $id, int $role): bool { return $role === SYSTEM_ROLE_ID && in_array($id,[99,9],true); }
}
$GLOBALS['DIC'] = new PolicyRbacFixture();
require_once __DIR__ . '/../plugin/MultiFactorAuth/classes/class.ilMultiFactorAuthConfigGUI.php';
$gui = (new ReflectionClass(ilMultiFactorAuthConfigGUI::class))->newInstanceWithoutConstructor();
$method = new ReflectionMethod($gui, 'eligibleAccount');
checkPolicy($method->invoke($gui,101,99) === 'test-101', 'compte local actif éligible');
checkPolicy($method->invoke($gui,101,99,101) === null, 'secours explicitement exclu');
foreach ([99,9,13,105,106,999,0] as $uid) {
    checkPolicy($method->invoke($gui,$uid,99) === null, 'compte inéligible rejeté ID fictif ' . $uid);
}
echo "Qualification isolée de la politique administrative terminée. Aucun compte ILIAS modifié.\n";
