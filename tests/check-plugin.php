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
if (!$class->implementsInterface(ilAuthDefinition::class) || $class->isAbstract()) {
    throw new RuntimeException('Le contrat ilAuthDefinition est incomplet.');
}
foreach ((new ReflectionClass(ilAuthDefinition::class))->getMethods() as $method) {
    if (!$class->hasMethod($method->getName()) ||
        $class->getMethod($method->getName())->isAbstract()) {
        throw new RuntimeException('Méthode ilAuthDefinition manquante : ' . $method->getName());
    }
}
// No constructor, DIC, database connection, login or session needed.
$plugin = $class->newInstanceWithoutConstructor();
if ($plugin->getAuthIds() !== [] || $plugin->isAuthActive(0) ||
    $plugin->getMultipleAuthModeOptions(0) !== [] ||
    $plugin->getAuthIdByName('local_mfa') !== 0 ||
    $plugin->supportsMultiCheck(0) ||
    $plugin->isPasswordModificationAllowed(0) ||
    $plugin->getLocalPasswordValidationType(0) !== ilAuthUtils::LOCAL_PWV_NO) {
    throw new RuntimeException('Le prototype expose une méthode active.');
}
if (!(new ReflectionClass(ilMultiFactorAuthConfigGUI::class))->isSubclassOf(ilPluginConfigGUI::class)) {
    throw new RuntimeException('Configuration incompatible.');
}
echo "OK : contrat complet ilAuthDefinition ; aucune méthode active.\n";

// Since 0.6.1 enrollment and code verification belong to the native
// login form, not the administrative configuration. The actual generated
// login source is checked by tests/test-enrollment-recipe.py.
$guiSource = file_get_contents(__DIR__ . '/../plugin/MultiFactorAuth/classes/class.ilMultiFactorAuthConfigGUI.php');
if ($guiSource === false) {
    throw new RuntimeException('Source de configuration introuvable.');
}
foreach (['mfa_code', 'revealPending(', '->dataUri(', '->decrypt('] as $forbidden) {
    if (str_contains($guiSource, $forbidden)) {
        throw new RuntimeException('La configuration administrative ne doit pas recueillir de code ni afficher de secret.');
    }
}
echo "OK : configuration administrative sans saisie de TOTP ni affichage de secret.\n";
