<?php

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    exit(1);
}

$root = rtrim($argv[1] ?? '/var/www/ilias', '/');
$autoload = $root . '/vendor/composer/vendor/autoload.php';
if (!is_readable($autoload)) {
    fwrite(STDERR, "Autoloader ILIAS introuvable : {$autoload}\n");
    exit(2);
}

require $autoload;
// Load the candidate directly, before any installation in the ILIAS tree.
require_once __DIR__ . '/../plugin/MultiFactorAuth/classes/class.ilMultiFactorAuthPlugin.php';
require_once __DIR__ . '/../plugin/MultiFactorAuth/classes/class.ilMultiFactorAuthConfigGUI.php';

$class = new ReflectionClass(ilMultiFactorAuthPlugin::class);
if ($class->getParentClass()->getName() !== ilAuthPlugin::class) {
    throw new RuntimeException('Mauvais parent du plugin.');
}
// No constructor, DIC, database connection, login or session needed.
$plugin = $class->newInstanceWithoutConstructor();
if ($plugin->getAuthIds() !== [] || $plugin->isAuthActive(0) ||
    $plugin->getMultipleAuthModeOptions(0) !== []) {
    throw new RuntimeException('Le prototype expose une méthode active.');
}
if (!(new ReflectionClass(ilMultiFactorAuthConfigGUI::class))->isSubclassOf(ilPluginConfigGUI::class)) {
    throw new RuntimeException('Configuration incompatible.');
}
echo "OK : classes et signatures ILIAS compatibles ; aucune méthode active.\n";
