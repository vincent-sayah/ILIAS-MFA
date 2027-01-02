<?php

declare(strict_types=1);

/**
 * Native lifecycle for the Composer-managed distribution (1.3.0 candidate).
 *
 * This version deliberately exposes no authentication modes, does not
 * authenticate users through AuthenticationHook. Activation enables the settings UI.
 * The root-managed core integration enforces policy independently of activation.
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
        throw new LogicException('MultiFactorAuth 1.3.0: no alternate authentication provider enabled.');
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
        $this->requirePreparedCore();
    }

    private function requirePreparedCore(): array
    {
        $state = $this->configurationState();
        if (!($state['prepared'] ?? false)) {
            throw new RuntimeException($this->txt('activation_blocked'));
        }
        return $state;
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
        // A fresh installation can use the explicitly temporary bootstrap.
        // An update must already have the new fully enforcing integration.
        $info = $this->getPluginInfo();
        $current = $info->getCurrentVersion();
        $state = $this->requirePreparedCore();
        if ($current !== null && (!in_array((string)$current,['1.2.0','1.3.0'],true)
            || (string)$info->getAvailableVersion() !== '1.3.0'
            || (int)$info->getCurrentDBVersion() !== ((string)$current==='1.2.0'?7:11) || !$info->isActivated() || !$state['active'])) {
            throw new RuntimeException($this->txt('activation_blocked'));
        }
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
            '/components/ILIAS/Authentication/classes/class.ilObjAuthSettingsGUI.php',
        ];
        if ($entries === false || in_array('.mfa-core-patch', $entries, true)
            || in_array('.mfa-login-runtime', $entries, true)
            || file_exists($root.'/.mfa/transaction') || is_link($root.'/.mfa/transaction')
            || file_exists($root.'/.mfa/runtime') || is_link($root.'/.mfa/runtime')) {
            throw new RuntimeException($this->txt('core_restore_required'));
        }
        $recipeFile = dirname(__DIR__) . '/maintenance/recipes.json';
        $recipes = json_decode((string)@file_get_contents($recipeFile), true, 64, JSON_THROW_ON_ERROR);
        $references = $recipes[ILIAS_VERSION_NUMERIC]['files'] ?? [];
        foreach ($paths as $path) {
            $source = @file_get_contents($root . $path);
            $reference = $references[ltrim($path,'/')]['sha256'] ?? null;
            if (!is_string($source) || !is_string($reference) || !hash_equals($reference,hash('sha256',$source))) {
                throw new RuntimeException($this->txt('core_restore_required'));
            }
        }
    }

    /** Only an original core or a verified 1.1.1 deployment permits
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
        $runtime = $root . '/.mfa/runtime';
        // Ownership/mode are reported separately by the advisory diagnostic.
        // Missing files, links and mismatched contents remain blocking.
        $trusted = static function (string $path, bool $directory): bool {
            $stat = @lstat($path);
            return realpath($path) === $path && is_array($stat) && ($stat['mode'] & 0170000) === ($directory ? 0040000 : 0100000)
                && ($directory || $stat['nlink'] === 1);
        };
        $modeFile = $runtime . '/policy-mode.json';
        $bridge = $runtime . '/bridge.php';
        if (!$trusted($root, true) || !$trusted($root . '/.mfa', true) || !$trusted($root . '/.mfa/transaction', true)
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
            'components/ILIAS/Authentication/classes/class.ilObjAuthSettingsGUI.php',
        ];
        if (!is_array($mode) || ($mode['schema'] ?? null) !== 11
            || !is_int($mode['rescue_user_id'] ?? null) || $mode['rescue_user_id'] < 0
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
                || !str_contains($source, match (basename($path)) {
                    'class.ilPersonalSettingsGUI.php' => 'MultiFactorAuth 0.6.2: personal settings qualification',
                    'class.ilObjAuthSettingsGUI.php' => 'MultiFactorAuth 1.1.1: native administration',
                    default => 'MultiFactorAuth 0.6.1: enrollment qualification',
                })
                || (str_ends_with($path,'class.ilStartUpGUI.php')
                    && !str_contains($source,'MultiFactorAuth 0.7.1: rate-limit qualification'))
                || !is_string($mode['patched'][$path] ?? null)
                || !hash_equals($mode['patched'][$path], hash('sha256', $source))) {
                throw new RuntimeException($this->txt('core_restore_required'));
            }
        }
        global $DIC;
        $db = $DIC->database();
        $identity = $db->fetchAssoc($db->query("SELECT DATABASE() AS db_name, SHA2(CONCAT_WS('|',DATABASE(),@@hostname,@@port,@@server_id,@@socket),256) AS server_identity"));
        if (!defined('CLIENT_ID') || ($mode['client'] ?? null) !== CLIENT_ID
            || ($mode['database'] ?? null) !== ($identity['db_name'] ?? null)
            || ($mode['database_identity'] ?? null) !== ($identity['server_identity'] ?? null)) {
            throw new RuntimeException($this->txt('core_restore_required'));
        }
        return ['active' => $mode['rescue_user_id'] === 0, 'prepared' => true, 'rescue' => $mode['rescue_user_id'], 'epoch' => $mode['epoch']];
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
        $state = $this->requirePreparedCore();
        $info = $this->getPluginInfo();
        if (!$info->isInstalled() || $this->needsUpdate() || (int)$info->getCurrentDBVersion() !== 11) {
            throw new RuntimeException($this->txt('activation_blocked'));
        }
        global $DIC;
        $uid = $state['rescue'];
        if ($uid !== 0 && (!defined('SYSTEM_ROLE_ID') || !defined('ANONYMOUS_USER_ID') || $uid === (int)ANONYMOUS_USER_ID
            || !ilObjUser::_lookupActive($uid)
            || !$DIC->rbac()->review()->isAssigned($uid,(int)SYSTEM_ROLE_ID)
            || (int)ilAuthUtils::_getAuthMode(ilObjUser::_lookupAuthMode($uid)) !== ilAuthUtils::AUTH_LOCAL)) {
            throw new RuntimeException($this->txt('activation_blocked'));
        }
        $db = $DIC->database();
        $row = $db->fetchAssoc($db->query("SELECT COUNT(*) AS n FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND ENGINE='InnoDB' AND TABLE_NAME IN ('auth_authhk_mfa10_totp','auth_authhk_mfa10_policy','auth_authhk_mfa10_login_chal','auth_authhk_mfa10_login_attempt','auth_authhk_mfa10_audit','auth_authhk_mfa10_email_otp')"));
        if ((int)($row['n'] ?? 0) !== 6) throw new RuntimeException($this->txt('activation_blocked'));
        $columns=$db->fetchAssoc($db->query("SELECT COUNT(*) AS n FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND ((TABLE_NAME='auth_authhk_mfa10_totp' AND COLUMN_NAME IN ('factor_method','email_binding')) OR (TABLE_NAME='auth_authhk_mfa10_policy' AND COLUMN_NAME='totp_only'))"));
        if ((int)($columns['n']??0)!==3) throw new RuntimeException($this->txt('activation_blocked'));
        $key = '/etc/ilias-mfa/master.key';
        $stat = @lstat($key);
        $dir = @lstat(dirname($key));
        if (!is_array($dir) || realpath(dirname($key)) !== dirname($key)
            || ($dir['mode'] & 0170000) !== 0040000 || $dir['uid'] !== 0 || ($dir['mode'] & 0027) !== 0
            || realpath($key) !== $key || !is_array($stat) || $stat['nlink'] !== 1 || ($stat['mode'] & 0170000) !== 0100000 || $stat['uid'] !== 0
            || $stat['size'] !== 32 || ($stat['mode'] & 0037) !== 0 || !is_readable($key)) {
            throw new RuntimeException($this->txt('activation_blocked'));
        }
        if (!parent::activate()) throw new RuntimeException($this->txt('activation_blocked'));
        return true;
    }

    public function deactivate(): bool
    {
        // Deactivation must not quietly remove protection or leave an
        // inconsistent native state. Root restores the original first.
        try { $this->requireRestoredCore(); }
        catch (Throwable $e) { throw new InvalidArgumentException($this->txt('core_restore_required')); }
        return parent::deactivate();
    }
}
