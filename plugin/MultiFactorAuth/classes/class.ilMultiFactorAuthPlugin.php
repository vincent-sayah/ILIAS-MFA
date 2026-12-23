<?php

declare(strict_types=1);

/**
 * Phase 2: native ILIAS 10.2 registration with an admin-only TOTP pilot.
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
        throw new LogicException('MultiFactorAuth 0.2.1: no authentication provider enabled.');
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

    public function activate(): bool
    {
        // ILIAS 10.2's administration GUI reports activation success even
        // if activate() returns false, so throw a handled exception instead.
        throw new RuntimeException($this->txt('activation_blocked'));
    }
}
