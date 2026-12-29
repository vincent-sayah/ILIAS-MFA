<?php

declare(strict_types=1);

/**
 * Native lifecycle and rate-limit qualification (1.0.0).
 *
 * This version deliberately exposes no authentication modes, does not
 * authenticate users through AuthenticationHook, and cannot be activated.
 * The separate root-managed login integration is a qualification prototype.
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
        throw new LogicException('MultiFactorAuth 1.0.0: no alternate authentication provider enabled.');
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
    protected function afterInstall(): void
    {
        $this->requireRestoredCore();
    }

    private function requireSupportedCoreVersion(): void
    {
        // ILIAS metadata describes a range; only these two exact minor
        // versions are eligible for this maintenance candidate.
        if (!defined('ILIAS_VERSION_NUMERIC') || !in_array(ILIAS_VERSION_NUMERIC, ['10.2', '10.12'], true)) {
            throw new RuntimeException($this->txt('unsupported_core_version'));
        }
    }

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
        $this->requireSupportedCoreVersion();
        // classes/MultiFactorAuth/AuthenticationHook/Authentication/Services/
        // plugins/global/Customizing/public -> ILIAS installation root.
        $root = dirname(__DIR__, 9);
        $entries = @scandir($root);
        $paths = [
            '/components/ILIAS/Authentication/classes/Provider/class.ilAuthProviderDatabase.php',
            '/components/ILIAS/Authentication/classes/Frontend/class.ilAuthFrontend.php',
            '/components/ILIAS/Authentication/classes/class.ilAuthSession.php',
            '/components/ILIAS/Init/classes/class.ilStartUpGUI.php',
            '/components/ILIAS/User/classes/Settings/class.ilPersonalSettingsGUI.php',
        ];
        if ($entries === false || in_array('.mfa-core-patch', $entries, true)
            || in_array('.mfa-login-runtime', $entries, true)) {
            throw new RuntimeException($this->txt('core_restore_required'));
        }
        foreach ($paths as $path) {
            $source = @file_get_contents($root . $path);
            if ($source === false || str_contains($source, 'MultiFactorAuth 0.4.0: reversible maintenance probe')
                || str_contains($source, 'MultiFactorAuth 0.5.0: scoped login qualification')
                || str_contains($source, 'MultiFactorAuth 0.6.0-alpha2: individual policy qualification')
                || str_contains($source, 'MultiFactorAuth 0.6.1: enrollment qualification')
                || str_contains($source, 'MultiFactorAuth 0.6.2: personal settings qualification')) {
                throw new RuntimeException($this->txt('core_restore_required'));
            }
        }
    }

    /** Only an original core or a verified 1.0.0 deployment permits
     * configuration. The active mode permits policy changes; enrollment occurs at login. */
    public function configurationState(): array
    {
        $this->requireSupportedCoreVersion();
        try {
            $this->requireRestoredCore();
            return ['active' => false, 'rescue' => 0, 'epoch' => 'original'];
        } catch (RuntimeException $e) {
            // The old pilot or a partial deployment must remain blocked.
        }
        $root = dirname(__DIR__, 9);
        $runtime = $root . '/.mfa-login-runtime';
        $trusted = static function (string $path, bool $directory): bool {
            $stat = @lstat($path);
            return is_array($stat) && ($stat['mode'] & 0170000) === ($directory ? 0040000 : 0100000)
                && $stat['uid'] === 0 && ($stat['mode'] & 0022) === 0
                && ($directory || $stat['nlink'] === 1);
        };
        $modeFile = $runtime . '/policy-mode.json';
        $bridge = $runtime . '/bridge.php';
        if (!$trusted($root, true) || !$trusted($root . '/.mfa-core-patch', true)
            || !$trusted($runtime, true) || !$trusted($runtime . '/src', true)
            || !$trusted($modeFile, false) || !$trusted($bridge, false)) {
            throw new RuntimeException($this->txt('core_restore_required'));
        }
        $raw = @file_get_contents($modeFile, false, null, 0, 4097);
        if (!is_string($raw) || strlen($raw) > 4096) {
            throw new RuntimeException($this->txt('core_restore_required'));
        }
        $mode = json_decode($raw, true, 16, JSON_THROW_ON_ERROR);
        $paths = [
            'components/ILIAS/Authentication/classes/Provider/class.ilAuthProviderDatabase.php',
            'components/ILIAS/Authentication/classes/Frontend/class.ilAuthFrontend.php',
            'components/ILIAS/Authentication/classes/class.ilAuthSession.php',
            'components/ILIAS/Init/classes/class.ilStartUpGUI.php',
            'components/ILIAS/User/classes/Settings/class.ilPersonalSettingsGUI.php',
        ];
        if (!is_array($mode) || ($mode['schema'] ?? null) !== 5
            || !is_int($mode['rescue_user_id'] ?? null) || $mode['rescue_user_id'] <= 0
            || $mode['rescue_user_id'] > 2147483647
            || !is_string($mode['epoch'] ?? null) || preg_match('/\A[0-9a-f]{64}\z/', $mode['epoch']) !== 1
            || !is_array($mode['patched'] ?? null) || count($mode['patched']) !== count($paths)
            || !is_string($mode['bridge_sha256'] ?? null)
            || !hash_equals($mode['bridge_sha256'], (string) @hash_file('sha256', $bridge))) {
            throw new RuntimeException($this->txt('core_restore_required'));
        }
        if (!is_string($mode['runtime_tree_sha256'] ?? null)
            || !hash_equals($mode['runtime_tree_sha256'], $this->runtimeTreeDigest($runtime, $trusted))) {
            throw new RuntimeException($this->txt('core_restore_required'));
        }
        foreach (['personal_sha256'=>'/personal.php','personal_action_sha256'=>'/src/PersonalAction.php',
            'enrollment_store_sha256'=>'/src/EnrollmentStore.php','audit_store_sha256'=>'/src/AuditStore.php',
            'SqlAttemptGate071_sha256'=>'/src/SqlAttemptGate071.php',
            'SqlLoginAttemptLimiter_sha256'=>'/src/SqlLoginAttemptLimiter.php',
            'LoginChallenge061_sha256'=>'/src/LoginChallenge061.php'] as $field=>$relative) {
            $file = $runtime . $relative;
            if (!$trusted($file,false) || !is_string($mode[$field] ?? null)
                || !hash_equals($mode[$field], (string) @hash_file('sha256',$file))) {
                throw new RuntimeException($this->txt('core_restore_required'));
            }
        }
        foreach ($paths as $path) {
            $file = $root . '/' . $path;
            $source = @file_get_contents($file);
            if (!$trusted($file, false) || !is_string($source)
                || !str_contains($source, str_ends_with($path,'class.ilPersonalSettingsGUI.php')
                    ? 'MultiFactorAuth 0.6.2: personal settings qualification'
                    : 'MultiFactorAuth 0.6.1: enrollment qualification')
                || (str_ends_with($path,'class.ilStartUpGUI.php')
                    && !str_contains($source,'MultiFactorAuth 0.7.1: rate-limit qualification'))
                || !is_string($mode['patched'][$path] ?? null)
                || !hash_equals($mode['patched'][$path], hash('sha256', $source))) {
                throw new RuntimeException($this->txt('core_restore_required'));
            }
        }
        return ['active' => true, 'rescue' => $mode['rescue_user_id'], 'epoch' => $mode['epoch']];
    }

    /** Same canonical inventory as the root maintenance command. */
    private function runtimeTreeDigest(string $runtime, callable $trusted): string
    {
        $records = [];
        $total = 0;
        try {
            $entries = new RecursiveIteratorIterator(
                new RecursiveDirectoryIterator($runtime, FilesystemIterator::SKIP_DOTS),
                RecursiveIteratorIterator::SELF_FIRST
            );
            foreach ($entries as $entry) {
                $file = $entry->getPathname();
                $directory = $entry->isDir() && !$entry->isLink();
                if (!$trusted($file, $directory)) {
                    throw new RuntimeException('Runtime entry not trusted.');
                }
                if ($directory) {
                    continue;
                }
                $relative = substr($file, strlen($runtime) + 1);
                if ($relative === 'policy-mode.json') {
                    continue;
                }
                $size = @filesize($file);
                if (preg_match('/\A[!-~]+\z/', $relative) !== 1 || $size === false
                    || count($records) >= 2048 || ($total += $size) > 67108864) {
                    throw new RuntimeException('Runtime inventory limit.');
                }
                $digest = @hash_file('sha256', $file);
                if (!is_string($digest)) {
                    throw new RuntimeException('Runtime hashing failed.');
                }
                $records[$relative] = $digest;
            }
            if (!$records) {
                throw new RuntimeException('Empty runtime.');
            }
            ksort($records, SORT_STRING);
            $hash = hash_init('sha256');
            foreach ($records as $name => $digest) {
                hash_update($hash, $name . "\0" . $digest . "\n");
            }
            return hash_final($hash);
        } catch (Throwable $e) {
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
