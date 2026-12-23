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

// Regression: ILIAS HTML_Template_IT strips unknown brace placeholders,
// including numeric quantifiers such as {6}. Test the actual source pattern
// against the same placeholder shape and representative form values.
$guiSource = file_get_contents(__DIR__ . '/../plugin/MultiFactorAuth/classes/class.ilMultiFactorAuthConfigGUI.php');
if ($guiSource === false || preg_match('/ pattern="([^"]+)"/', $guiSource, $matches) !== 1) {
    throw new RuntimeException('Motif HTML du code TOTP introuvable.');
}
$pattern = $matches[1];
$rendered = preg_replace('/\{\s*[.0-9A-Za-z_-]+\s*\}/', '', $pattern);
if ($rendered !== $pattern) {
    throw new RuntimeException('Motif HTML TOTP altérable par le template ILIAS.');
}
foreach (['123456', '012345', '000000'] as $value) {
    if (preg_match('~\A(?:' . $pattern . ')\z~', $value) !== 1) {
        throw new RuntimeException('Motif HTML TOTP : six chiffres refusés.');
    }
}
foreach (['', '1', '12345', '1234567', '12345a', '１２３４５６', '12345 ', "123456\n"] as $value) {
    if (preg_match('~\A(?:' . $pattern . ')\z~', $value) !== 0) {
        throw new RuntimeException('Motif HTML TOTP : format incorrect accepté.');
    }
}
echo "OK : motif HTML TOTP à six chiffres, compatible avec les placeholders ILIAS.\n";
