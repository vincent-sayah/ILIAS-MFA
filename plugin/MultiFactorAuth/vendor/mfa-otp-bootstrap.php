<?php

declare(strict_types=1);

// Only OTPHP is bundled from the separately audited development dependencies.
// ILIAS already loads compatible ParagonIE, PSR Clock and Symfony contracts.
// Do not register a second Composer autoloader in the ILIAS process.
spl_autoload_register(static function (string $class): void {
    $prefix = 'OTPHP\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }
    $relative = substr($class, strlen($prefix));
    if (preg_match('/\A[A-Za-z_][A-Za-z0-9_]*(?:\\\\[A-Za-z_][A-Za-z0-9_]*)*\z/', $relative) !== 1) {
        return;
    }
    $file = __DIR__ . '/spomky-labs/otphp/src/' . str_replace('\\', '/', $relative) . '.php';
    if (is_file($file)) {
        require_once $file;
    }
});
