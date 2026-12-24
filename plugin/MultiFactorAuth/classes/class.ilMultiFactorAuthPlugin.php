<?php

declare(strict_types=1);

/**
 * Phase 3: admin-only TOTP pilot and reversible core-maintenance probe.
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
        throw new LogicException('MultiFactorAuth 0.4.1: no authentication provider enabled.');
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

    private function requireRestoredCore(): void
    {
        // classes/MultiFactorAuth/AuthenticationHook/Authentication/Services/
        // plugins/global/Customizing/public -> ILIAS installation root.
        $root = dirname(__DIR__, 9);
        $entries = @scandir($root);
        $source = @file_get_contents($root .
            '/components/ILIAS/Authentication/classes/Provider/class.ilAuthProviderDatabase.php');
        if ($entries === false || $source === false
            || in_array('.mfa-core-patch', $entries, true)
            || str_contains($source, 'MultiFactorAuth 0.4.0: reversible maintenance probe; no authentication effect.')) {
            throw new RuntimeException($this->txt('core_restore_required'));
        }
    }

    public function activate(): bool
    {
        // ILIAS 10.2's administration GUI reports activation success even
        // if activate() returns false, so throw a handled exception instead.
        throw new RuntimeException($this->txt('activation_blocked'));
    }
}
