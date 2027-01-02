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
mfaLifecycleRequire(in_array($argc,[6,7],true), 'invalid_arguments');
[, $action, $root, $client, $database, $identity] = $argv;
$preflight=$action==='preflight';
$rescue=$argv[6]??'';
mfaLifecycleRequire((($preflight && $argc===7 && $identity==='auto' && preg_match('/\A[1-9][0-9]{0,9}\z/',$rescue)===1 && (int)$rescue<=2147483647)
    || (in_array($action,['status','upgrade'],true) && $argc===6 && preg_match('/\A[0-9a-f]{64}\z/',$identity)===1))
    && preg_match('/\A[A-Za-z0-9_-]{1,64}\z/', $client) === 1
    && preg_match('/\A[A-Za-z0-9_]{1,64}\z/', $database) === 1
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
        && preg_match('/\A[0-9a-f]{64}\z/',(string)$row['server_identity'])===1
        && ($preflight || hash_equals($identity, (string) $row['server_identity'])), 'database_mismatch');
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
    if ($preflight) {
        $uid=(int)$rescue;
        $local="(BINARY u.auth_mode='local' OR (BINARY u.auth_mode='default' AND EXISTS (SELECT 1 FROM settings s WHERE s.module='common' AND s.keyword='auth_mode' AND s.value='1')))";
        $nonanon="NOT EXISTS (SELECT 1 FROM settings s WHERE s.module='common' AND s.keyword='anonymous_user_id' AND u.usr_id=CAST(s.value AS UNSIGNED))";
        $admin="EXISTS (SELECT 1 FROM rbac_ua ua INNER JOIN settings s ON s.module='common' AND s.keyword='system_role_id' AND ua.rol_id=CAST(s.value AS UNSIGNED) WHERE ua.usr_id=u.usr_id)";
        $names="'auth_authhk_mfa10_totp','auth_authhk_mfa10_policy','auth_authhk_mfa10_login_chal','auth_authhk_mfa10_login_attempt','auth_authhk_mfa10_audit'";
        $fresh=$summary['known'] && !$summary['installed'] && !$summary['activated'] && $summary['current']===null;
        $existing=$summary['known'] && $summary['installed'] && $summary['activated']
            && in_array($summary['current'],['1.2.0','1.3.0'],true) && (int)$summary['db_version']===($summary['current']==='1.2.0'?7:11);
        mfaLifecycleRequire(($fresh || $existing) && $summary['available']==='1.3.0','unsupported_native_state');
        $names.=",'auth_authhk_mfa10_email_otp'";
        $expectedTables=$fresh?0:($summary['current']==='1.2.0'?5:6);
        $queries=[
            ["SELECT COUNT(*) AS n FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ($names)",$expectedTables],
            ["SELECT COUNT(*) AS n FROM settings WHERE module='common' AND keyword IN ('system_role_id','anonymous_user_id')",2],
            ["SELECT COUNT(*) AS n FROM usr_data u WHERE usr_id=$uid AND active=1 AND $local AND $nonanon AND $admin",1],
            ["SELECT COUNT(*) AS n FROM usr_data u WHERE u.active=1 AND $nonanon AND NOT COALESCE($local,0)",0],
        ];
        if ($existing) {
            $queries[]=["SELECT COUNT(*) AS n FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND ENGINE='InnoDB' AND TABLE_NAME IN ($names)",$expectedTables];
            $queries[]=["SELECT COUNT(*) AS n FROM auth_authhk_mfa10_policy p LEFT JOIN auth_authhk_mfa10_totp f ON f.usr_id=p.usr_id LEFT JOIN usr_data u ON u.usr_id=p.usr_id WHERE p.mfa_required=1 AND (u.usr_id IS NULL OR (f.usr_id IS NULL AND p.setup_allowed<>1) OR (f.usr_id IS NOT NULL AND p.setup_allowed<>0))",0];
        }
        if ($existing && $summary['current']==='1.3.0') {
            $queries[]=["SELECT COUNT(*) AS n FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND ((TABLE_NAME='auth_authhk_mfa10_totp' AND COLUMN_NAME IN ('factor_method','email_binding')) OR (TABLE_NAME='auth_authhk_mfa10_policy' AND COLUMN_NAME='totp_only'))",3];
            $queries[]=["SELECT COUNT(*) AS n FROM auth_authhk_mfa10_totp WHERE NOT ((factor_method='totp' AND email_binding='') OR (factor_method='email' AND email_binding REGEXP BINARY '^[0-9a-f]{64}$'))",0];
            $queries[]=["SELECT COUNT(*) AS n FROM auth_authhk_mfa10_policy p LEFT JOIN auth_authhk_mfa10_totp f ON f.usr_id=p.usr_id WHERE p.totp_only NOT IN (0,1) OR (p.totp_only=1 AND (p.mfa_required<>1 OR f.factor_method='email'))",0];
        }
        foreach ($queries as [$query,$expected]) {
            $count=$db->fetchAssoc($db->query($query));
            mfaLifecycleRequire(is_array($count) && isset($count['n']) && (int)$count['n']===$expected,'local_install_preflight_failed');
        }
        $summary['fresh']=$fresh;
        $summary['database_identity']=(string)$row['server_identity'];
        $summary['preflight']=true;
    }
    if ($action==='upgrade') {
        // No browser sign-in before DB 11 is installed. Parent maintenance
        // has verified exact native sources and holds the maintenance lock.
        mfaLifecycleRequire($summary['installed'] && $summary['activated'] && $summary['current']==='1.2.0'
            && $summary['available']==='1.3.0' && (int)$summary['db_version']===7,'upgrade_state');
        $plugin=$DIC['component.factory']->getPlugin($id);
        mfaLifecycleRequire($plugin instanceof ilMultiFactorAuthPlugin && $plugin->configurationState()['active'],'upgrade_core');
        mfaLifecycleRequire($plugin->update(),'upgrade_failed');
        echo "MFA_LIFECYCLE_UPGRADED\n";
    }
    echo "MFA_LIFECYCLE_JSON " . json_encode($summary, JSON_THROW_ON_ERROR) . "\n";
} catch (Throwable $e) {
    fwrite(STDERR, "MFA_LIFECYCLE_ERROR native_exception_" . get_class($e) . "\n");
    exit(3);
}
