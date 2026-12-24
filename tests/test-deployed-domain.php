<?php

declare(strict_types=1);

if (PHP_SAPI !== 'cli' || $argc !== 3) {
    fwrite(STDERR, "Usage : php tests/test-deployed-domain.php ILIAS_ROOT PLUGIN_STAGE\n");
    exit(2);
}

$root = rtrim($argv[1], '/');
$stage = rtrim($argv[2], '/');
require $root . '/vendor/composer/vendor/autoload.php';
require $stage . '/vendor/mfa-otp-bootstrap.php';
foreach (['FactorStore', 'TotpService', 'SecretCipher', 'PilotEnrollment', 'ProvisioningQr', 'PilotTarget'] as $name) {
    require_once $stage . '/src/' . $name . '.php';
}
require_once $stage . '/classes/class.ilMfa10FactorStore.php';
if (!(new ReflectionClass(ilMfa10FactorStore::class))->implementsInterface(IliasMfa\FactorStore::class)) {
    throw new RuntimeException('Contrat de stockage ILIAS incompatible.');
}
define('ILIAS_MFA_TEST_BOOTSTRAPPED', true);
require __DIR__ . '/test-totp.php';
require __DIR__ . '/test-pilot.php';
require __DIR__ . '/test-pilot-target.php';
require __DIR__ . '/test-qr.php';
echo "OK : services et adaptateur chargés avec l’autoloader et les dépendances ILIAS.\n";
