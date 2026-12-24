<?php

declare(strict_types=1);

// Only these pinned libraries are bundled from the separate development
// dependencies. ILIAS already loads compatible ParagonIE, PSR Clock and
// Symfony contracts. Do not register a second Composer autoloader.
spl_autoload_register(static function (string $class): void {
    $prefixes = [
        'OTPHP\\' => 'spomky-labs/otphp/src/',
        'BaconQrCode\\' => 'bacon/bacon-qr-code/src/',
        'DASPRiD\\Enum\\' => 'dasprid/enum/src/',
    ];
    foreach ($prefixes as $prefix => $directory) {
        if (!str_starts_with($class, $prefix)) {
            continue;
        }
        $relative = substr($class, strlen($prefix));
        if (preg_match('/\A[A-Za-z_][A-Za-z0-9_]*(?:\\\\[A-Za-z_][A-Za-z0-9_]*)*\z/', $relative) !== 1) {
            return;
        }
        $file = __DIR__ . '/' . $directory . str_replace('\\', '/', $relative) . '.php';
        if (is_file($file)) {
            require_once $file;
        }
        return;
    }
});
