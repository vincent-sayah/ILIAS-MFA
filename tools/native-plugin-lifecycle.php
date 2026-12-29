<?php

declare(strict_types=1);

// CLI-only adapter to the native v10.2/v10.12 component APIs. Run as the
// existing web account, never through an HTTP endpoint or as root.
function mfaLifecycleRequire(bool $ok, string $reason): void
{
    if (!$ok) {
        fwrite(STDERR, "MFA_LIFECYCLE_ERROR " . $reason . "\n");
        exit(2);
    }
}

mfaLifecycleRequire(PHP_SAPI === 'cli' && function_exists('posix_geteuid')
    && posix_geteuid() !== 0, 'cli_non_root_required');
mfaLifecycleRequire($argc === 6, 'invalid_arguments');
[, $action, $root, $client, $database, $identity] = $argv;
mfaLifecycleRequire(in_array($action, ['status', 'register', 'unregister'], true)
    && preg_match('/\A[A-Za-z0-9_-]{1,64}\z/', $client) === 1
    && preg_match('/\A[A-Za-z0-9_]{1,64}\z/', $database) === 1
    && preg_match('/\A[0-9a-f]{64}\z/', $identity) === 1
    && realpath($root) === $root && is_dir($root), 'invalid_target');
try {
    chdir($root);
    require $root . '/vendor/composer/vendor/autoload.php';
    // Same initialization context as native cli/cron.php, but NO call to
    // ilCronStartUp::authenticate(), no user impersonation or login.
    ilContext::init(ilContext::CONTEXT_CRON);
    $_GET['client_id'] = $client;
    ilInitialisation::initILIAS();
    global $DIC;
    mfaLifecycleRequire(in_array(ILIAS_VERSION_NUMERIC, ['10.2', '10.12'], true)
        && CLIENT_ID === $client && realpath(ILIAS_ABSOLUTE_PATH) === $root,
        'native_root_client_version_mismatch');
    // Reject shared/multiple clients even if a single client is requested.
    $clientFiles = glob(dirname(CLIENT_WEB_DIR) . '/*/client.ini.php');
    mfaLifecycleRequire(is_array($clientFiles) && count($clientFiles) === 1
        && realpath($clientFiles[0]) === realpath(CLIENT_WEB_DIR . '/client.ini.php'),
        'mono_client_required');
    // The root-side SQL connection is deliberately restricted to the local socket.
    $configuredHost = strtolower((string) $GLOBALS['ilClientIniFile']->readVariable('db', 'host'));
    mfaLifecycleRequire(in_array($configuredHost, ['localhost','127.0.0.1','::1'], true),
        'local_database_required');
    $db = $DIC->database();
    $row = $db->fetchAssoc($db->query(
        "SELECT DATABASE() AS db_name, SHA2(CONCAT_WS('|',DATABASE(),@@hostname,@@port,@@server_id,@@socket),256) AS server_identity"
    ));
    mfaLifecycleRequire(is_array($row) && $row['db_name'] === $database
        && hash_equals($identity, (string) $row['server_identity']), 'database_mismatch');
    $repo = $DIC['component.repository'];
    $id = 'mfa10';
    $path = $root . '/public/Customizing/global/plugins/Services/Authentication/AuthenticationHook/MultiFactorAuth';
    $info = $repo->hasPluginId($id) ? $repo->getPluginById($id) : null;
    $summary = ['client' => CLIENT_ID, 'database' => $database, 'ilias_version' => ILIAS_VERSION_NUMERIC, 'known' => $info !== null,
        'installed' => false, 'activated' => false, 'current' => null, 'available' => null, 'db_version' => null];
    if ($info !== null) {
        mfaLifecycleRequire($info->getName() === 'MultiFactorAuth'
            && $info->getPluginSlot()->getId() === 'authhk'
            && $info->getComponent()->getId() === 'auth'
            && realpath($info->getPath()) === realpath($path)
            && is_file($path . '/plugin.php'), 'plugin_identity_mismatch');
        $summary['installed'] = $info->isInstalled();
        $summary['activated'] = $info->isActivated();
        $summary['current'] = $info->getCurrentVersion() !== null ? (string) $info->getCurrentVersion() : null;
        $summary['available'] = (string) $info->getAvailableVersion();
        $summary['db_version'] = $info->getCurrentDBVersion();
    }
    if ($action !== 'status') {
        mfaLifecycleRequire($info !== null && !$summary['activated'], 'plugin_missing_or_activated');
        // The parent process restores all original hashes; native lifecycle
        // hooks also refuse any outstanding transaction or runtime.
        foreach (['.mfa-core-patch','.mfa-login-runtime'] as $name) {
            mfaLifecycleRequire(!file_exists($root . '/' . $name) && !is_link($root . '/' . $name),
                'core_not_restored');
        }
        $supported = ILIAS_VERSION_NUMERIC === '10.2' ? ['0.6.3', '0.7.0', '0.7.1', '0.8.0', '0.9.0', '1.0.0'] : ['0.8.0', '0.9.0', '1.0.0'];
        mfaLifecycleRequire(in_array($summary['available'], $supported, true)
            && (!$summary['installed'] || in_array($summary['current'], $supported, true)),
            'unsupported_plugin_version');
        $plugin = $DIC['component.factory']->getPlugin($id);
        mfaLifecycleRequire($plugin instanceof ilMultiFactorAuthPlugin, 'unexpected_plugin_type');
        $plugin->assertRestoredForConfiguration();
        if ($action === 'register') {
            mfaLifecycleRequire($summary['available'] === '1.0.0' && $info->isCompliantToILIAS(),
                'candidate_not_available');
            if (!$summary['installed']) {
                $plugin->install();
            }
            mfaLifecycleRequire($plugin->update(), 'native_update_failed');
        } elseif ($summary['installed']) {
            mfaLifecycleRequire($plugin->uninstall(), 'native_uninstall_failed');
        }
        // Verify the postcondition in a NEW PHP process, not this cached
        // component repository. Do not send sensitive DB/exception data.
        echo "MFA_LIFECYCLE_DONE " . $action . "\n";
    } else {
        echo "MFA_LIFECYCLE_JSON " . json_encode($summary, JSON_THROW_ON_ERROR) . "\n";
    }
} catch (Throwable $e) {
    fwrite(STDERR, "MFA_LIFECYCLE_ERROR native_exception_" . get_class($e) . "\n");
    exit(3);
}
