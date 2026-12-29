<?php

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    exit(2);
}
define('ILIAS_VERSION_NUMERIC', $argv[1] ?? '10.2');

// Minimal stand-in for the ILIAS lifecycle. The actual plugin class is copied
// to the same relative directory layout in a disposable tree.
class ilAuthPlugin
{
    protected function txt(string $key): string
    {
        return $key;
    }

    public function testUpdate(): bool
    {
        return $this->beforeUpdate();
    }

    public function testInstall(): bool
    {
        $this->afterInstall();
        return true;
    }

    public function testUninstall(): bool
    {
        return $this->beforeUninstall();
    }
}

$root = sys_get_temp_dir() . '/ilias-mfa-lifecycle-' . bin2hex(random_bytes(12));
if (!mkdir($root, 0700)) {
    throw new RuntimeException('Cannot create disposable fixture.');
}
try {
    $classes = $root . '/public/Customizing/global/plugins/Services/Authentication/AuthenticationHook/MultiFactorAuth/classes';
    $provider = $root . '/components/ILIAS/Authentication/classes/Provider/class.ilAuthProviderDatabase.php';
    mkdir($classes, 0755, true);
    mkdir(dirname($provider), 0755, true);
    $class = 'class.ilMultiFactorAuthPlugin.php';
    copy(__DIR__ . '/../plugin/MultiFactorAuth/classes/' . $class, $classes . '/' . $class);
    file_put_contents($provider, "<?php\n// disposable original\n");
    $extra = [
        $root . '/components/ILIAS/Authentication/classes/Frontend/class.ilAuthFrontend.php',
        $root . '/components/ILIAS/Authentication/classes/class.ilAuthSession.php',
        $root . '/components/ILIAS/Init/classes/class.ilStartUpGUI.php',
        $root . '/components/ILIAS/User/classes/Settings/class.ilPersonalSettingsGUI.php',
    ];
    foreach ($extra as $file) {
        if (!is_dir(dirname($file))) { mkdir(dirname($file), 0755, true); }
        file_put_contents($file, "<?php\n// disposable original\n");
    }
    require $classes . '/' . $class;
    $plugin = new ilMultiFactorAuthPlugin();

    if (!in_array(ILIAS_VERSION_NUMERIC, ['10.2', '10.12'], true)) {
        foreach (['testInstall', 'testUpdate', 'testUninstall', 'assertRestoredForConfiguration', 'configurationState'] as $method) {
            try {
                $plugin->$method();
                throw new LogicException('Unsupported ILIAS version accepted.');
            } catch (RuntimeException $exception) {
                if ($exception->getMessage() !== 'unsupported_core_version') throw $exception;
            }
        }
        echo "OK : version ILIAS intermédiaire refusée.\n";
        return;
    }

    $verify = static function (bool $blocked) use ($plugin): void {
        foreach (['testInstall', 'testUpdate', 'testUninstall', 'assertRestoredForConfiguration'] as $method) {
            $result = null;
            try {
                $result = $plugin->$method();
                if ($method === 'assertRestoredForConfiguration') {
                    $result = true;
                }
            } catch (RuntimeException $exception) {
                if (!$blocked || $exception->getMessage() !== 'core_restore_required') {
                    throw $exception;
                }
            }
            if ($blocked ? $result !== null : $result !== true) {
                throw new RuntimeException('Lifecycle guard failed: ' . $method);
            }
        }
    };
    $verify(false);
    mkdir($root . '/.mfa-core-patch', 0700);
    $verify(true);
    rmdir($root . '/.mfa-core-patch');
    file_put_contents($provider, "<?php\n/* MultiFactorAuth 0.4.0: reversible maintenance probe; no authentication effect. */\n");
    $verify(true);
    unlink($provider);
    $verify(true);
    file_put_contents($provider, "<?php\n// restored\n");
    $verify(false);
    foreach (array_merge([$provider], $extra) as $file) {
        file_put_contents($file, "<?php\n/* MultiFactorAuth 0.5.0: scoped login qualification */\n");
        $verify(true);
        file_put_contents($file, "<?php\n// restored\n");
        $verify(false);
    }
    mkdir($root . '/.mfa-login-runtime', 0755);
    $verify(true);
    rmdir($root . '/.mfa-login-runtime');
    $verify(false);
    if ($plugin->configurationState() !== ['active' => false, 'rescue' => 0, 'epoch' => 'original']) {
        throw new RuntimeException('Invalid original configuration state.');
    }
    foreach (array_merge([$provider], $extra) as $file) {
        file_put_contents($file, "<?php\n/* MultiFactorAuth 0.6.0-alpha2: individual policy qualification */\n");
        $verify(true);
    }
    foreach (array_merge([$provider], $extra) as $file) {
        file_put_contents($file, "<?php\n/* MultiFactorAuth 0.6.1: enrollment qualification */\n");
        $verify(true);
    }
    file_put_contents(end($extra), "<?php\n/* MultiFactorAuth 0.6.2: personal settings qualification */\n");
    $verify(true);
    if (fileowner($root) === 0) {
        mkdir($root . '/.mfa-core-patch', 0700);
        mkdir($root . '/.mfa-login-runtime', 0755);
        $bridge = $root . '/.mfa-login-runtime/bridge.php';
        file_put_contents($bridge, "<?php\n// fixture\n");
        mkdir($root . '/.mfa-login-runtime/src',0755);
        $runtime = $root . '/.mfa-login-runtime';
        $personalHashes = [];
        foreach (['personal_sha256'=>'/personal.php','personal_action_sha256'=>'/src/PersonalAction.php',
            'enrollment_store_sha256'=>'/src/EnrollmentStore.php','audit_store_sha256'=>'/src/AuditStore.php',
            'SqlAttemptGate071_sha256'=>'/src/SqlAttemptGate071.php',
            'SqlLoginAttemptLimiter_sha256'=>'/src/SqlLoginAttemptLimiter.php',
            'LoginChallenge061_sha256'=>'/src/LoginChallenge061.php'] as $field=>$relative) {
            file_put_contents($runtime.$relative, "<?php\n// fixture\n");
            chmod($runtime.$relative,0644);
            $personalHashes[$field] = hash_file('sha256',$runtime.$relative);
        }
        $hashes = [];
        foreach (array_merge([$provider], $extra) as $file) {
            if (str_ends_with($file,'class.ilStartUpGUI.php')) {
                file_put_contents($file, "/* MultiFactorAuth 0.7.1: rate-limit qualification */\n", FILE_APPEND);
            }
            chmod($file, 0644);
            $hashes[substr($file, strlen($root) + 1)] = hash_file('sha256', $file);
        }
        $epoch = str_repeat('a',64);
        $mode = $root . '/.mfa-login-runtime/policy-mode.json';
        $records = ['bridge.php'=>hash_file('sha256',$bridge)];
        foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($runtime, FilesystemIterator::SKIP_DOTS)) as $entry) {
            $file = $entry->getPathname();
            $records[substr($file, strlen($runtime)+1)] = hash_file('sha256',$file);
        }
        ksort($records, SORT_STRING);
        $fixture = '';
        foreach ($records as $name=>$digest) $fixture .= $name . "\0" . $digest . "\n";
        file_put_contents($mode, json_encode(['schema'=>5,'runtime_tree_sha256'=>hash('sha256',$fixture),'rescue_user_id'=>99,'epoch'=>$epoch,
            'patched'=>$hashes,'bridge_sha256'=>hash_file('sha256',$bridge)] + $personalHashes, JSON_THROW_ON_ERROR));
        chmod($mode,0644);
        chmod($bridge,0644);
        if ($plugin->configurationState() !== ['active'=>true,'rescue'=>99,'epoch'=>$epoch]) {
            throw new RuntimeException('Verified configuration state refused.');
        }
        file_put_contents($runtime.'/unexpected.php', "<?php // extra");
        try {
            $plugin->configurationState();
            throw new LogicException('Unexpected runtime file accepted.');
        } catch (RuntimeException $exception) {
            if ($exception->getMessage() !== 'core_restore_required') throw $exception;
        }
        unlink($runtime.'/unexpected.php');
        file_put_contents($runtime.'/personal.php', "// changed\n", FILE_APPEND);
        try {
            $plugin->configurationState();
            throw new LogicException('Tampered personal runtime accepted.');
        } catch (RuntimeException $exception) {
            if ($exception->getMessage() !== 'core_restore_required') throw $exception;
        }
        file_put_contents($runtime.'/personal.php', "<?php\n// fixture\n");
        file_put_contents($provider, "// changed\n", FILE_APPEND);
        try {
            $plugin->configurationState();
            throw new LogicException('Tampered core accepted.');
        } catch (RuntimeException $exception) {
            if ($exception->getMessage() !== 'core_restore_required') throw $exception;
        }
    }
    echo "OK : hooks de mise à jour et désinstallation (transaction, marqueur orphelin, fichier absent, restauration).\n";
} finally {
    $files = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($files as $file) {
        $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
    }
    rmdir($root);
}
