<?php

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    exit(2);
}
if (!defined('ILIAS_MFA_TEST_BOOTSTRAPPED')) {
    require_once __DIR__ . '/../src/PilotTarget.php';
}
use IliasMfa\PilotTarget;

function targetCheck(bool $ok, string $test): void
{
    if (!$ok) {
        throw new RuntimeException('ECHEC cible pilote : ' . $test);
    }
    echo "OK cible pilote : {$test}\n";
}

$target = PilotTarget::parse("123\ttest-account\n");
targetCheck($target->userId === 123 && $target->login === 'test-account', 'configuration explicite');
foreach (["", "0\ttest-account\n", "-1\ttest-account\n", "01\ttest-account\n",
    "2147483648\ttest-account\n", "123\ttest account\n", "123\ttest-account\nextra",
    "123\ttest-account", "123\ttest-account\r\n"] as $bad) {
    $rejected = false;
    try {
        PilotTarget::parse($bad);
    } catch (RuntimeException $exception) {
        $rejected = true;
    }
    targetCheck($rejected, 'format invalide refusé');
}
targetCheck($target->isEligible(6, 13, 'test-account', true, true, false), 'compte local actif non administrateur');
targetCheck(!$target->isEligible(123, 13, 'test-account', true, true, false), 'compte opérateur exclu');
targetCheck(!$target->isEligible(6, 123, 'test-account', true, true, false), 'compte anonyme exclu');
targetCheck(!$target->isEligible(6, 13, 'changed-account', true, true, false), 'identité modifiée refusée');
targetCheck(!$target->isEligible(6, 13, 'test-account', false, true, false), 'compte inactif refusé');
targetCheck(!$target->isEligible(6, 13, 'test-account', true, false, false), 'compte non local refusé');
targetCheck(!$target->isEligible(6, 13, 'test-account', true, true, true), 'administrateur exclu');

// Exercise the actual file validation without touching /etc/ilias-mfa.
$dir = sys_get_temp_dir() . '/ilias-mfa-target-' . bin2hex(random_bytes(12));
if (!mkdir($dir, 0700)) {
    throw new RuntimeException('Fixture creation failed.');
}
$path = $dir . '/selector';
$mustReject = static function (string $file): bool {
    clearstatcache(true, $file);
    try {
        PilotTarget::load($file);
    } catch (RuntimeException $exception) {
        return true;
    }
    return false;
};
try {
    targetCheck($mustReject($path), 'sélecteur absent refusé');
    file_put_contents($path, "123\ttest-account\n");
    chmod($path, 0640);
    clearstatcache(true, $path);
    if (fileowner($path) === 0) {
        targetCheck(PilotTarget::load($path)->userId === 123, 'sélecteur root valide');
    } else {
        targetCheck($mustReject($path), 'sélecteur non root refusé');
    }
    chmod($path, 0660);
    targetCheck($mustReject($path), 'fichier modifiable par groupe refusé');
    chmod($path, 0640);
    chmod($dir, 0777);
    clearstatcache(true, $dir);
    targetCheck($mustReject($path), 'répertoire modifiable refusé');
    chmod($dir, 0700);
    clearstatcache(true, $dir);
    symlink($path, $dir . '/link');
    targetCheck($mustReject($dir . '/link'), 'lien symbolique refusé');
    link($path, $dir . '/hardlink');
    targetCheck($mustReject($path), 'lien physique refusé');
} finally {
    foreach ([$dir . '/link', $dir . '/hardlink', $path] as $entry) {
        if (file_exists($entry) || is_link($entry)) {
            unlink($entry);
        }
    }
    rmdir($dir);
}
echo "Tous les contrôles du sélecteur d'enrôlement sont passés. Aucun compte ILIAS modifié.\n";
