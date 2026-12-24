<?php

declare(strict_types=1);

/**
 * Admin-only TOTP pilot and preparatory individual policy (0.6.0-alpha1).
 *
 * This version deliberately exposes no authentication modes, does not
 * authenticate users, and cannot be activated. It is an installation probe,
 * not a security control.
 */
final class ilMultiFactorAuthPlugin extends ilAuthPlugin
{
    public function isExternalAccountNameRequired(int $a_auth_id): bool
    {
        return false;
    }

    public function getProvider(ilAuthCredentials $credentials, string $a_auth_id): ilAuthProviderInterface
    {
        // No provider may authenticate a user until the complete MFA flow
        // and the prevention of fallback authentication have been qualified.
        throw new LogicException('MultiFactorAuth 0.6.0-alpha1: no alternate authentication provider enabled.');
    }

    public function getAuthName(int $a_auth_id): string
    {
        return 'MultiFactorAuth';
    }

    public function getMultipleAuthModeOptions(int $a_auth_id): array
    {
        return [];
    }

    public function isAuthActive(int $a_auth_id): bool
    {
        return false;
    }

    public function getAuthIds(): array
    {
        return [];
    }

    public function getAuthIdByName(string $a_auth_name): int
    {
        // No auth mode is registered by this installation probe.
        // Zero is not an authentication mode offered by this plugin.
        return 0;
    }

    public function supportsMultiCheck(int $a_auth_id): bool
    {
        return false;
    }

    public function isPasswordModificationAllowed(int $a_auth_id): bool
    {
        return false;
    }

    public function getLocalPasswordValidationType(int $a_auth_id): int
    {
        return ilAuthUtils::LOCAL_PWV_NO;
    }

    /**
     * ILIAS' GUI ignores false return values from update/uninstall.
     * Throw on an outstanding core transaction instead. The root-owned
     * backup is not readable by PHP-FPM; the directory name is enough.
     * Never invoke a privileged process from an HTTP request.
     */
    protected function beforeUpdate(): bool
    {
        $this->requireRestoredCore();
        return true;
    }

    protected function beforeUninstall(): bool
    {
        $this->requireRestoredCore();
        return true;
    }

    /** Check from the configuration GUI as well as lifecycle hooks. */
    public function assertRestoredForConfiguration(): void
    {
        $this->requireRestoredCore();
    }

    private function requireRestoredCore(): void
    {
        // classes/MultiFactorAuth/AuthenticationHook/Authentication/Services/
        // plugins/global/Customizing/public -> ILIAS installation root.
        $root = dirname(__DIR__, 9);
        $entries = @scandir($root);
        $paths = [
            '/components/ILIAS/Authentication/classes/Provider/class.ilAuthProviderDatabase.php',
            '/components/ILIAS/Authentication/classes/Frontend/class.ilAuthFrontend.php',
            '/components/ILIAS/Authentication/classes/class.ilAuthSession.php',
            '/components/ILIAS/Init/classes/class.ilStartUpGUI.php',
        ];
        if ($entries === false || in_array('.mfa-core-patch', $entries, true)
            || in_array('.mfa-login-runtime', $entries, true)) {
            throw new RuntimeException($this->txt('core_restore_required'));
        }
        foreach ($paths as $path) {
            $source = @file_get_contents($root . $path);
            if ($source === false || str_contains($source, 'MultiFactorAuth 0.4.0: reversible maintenance probe')
                || str_contains($source, 'MultiFactorAuth 0.5.0: scoped login qualification')) {
                throw new RuntimeException($this->txt('core_restore_required'));
            }
        }
    }

    public function activate(): bool
    {
        // ILIAS 10.2's administration GUI reports activation success even
        // if activate() returns false, so throw a handled exception instead.
        throw new RuntimeException($this->txt('activation_blocked'));
    }
}
