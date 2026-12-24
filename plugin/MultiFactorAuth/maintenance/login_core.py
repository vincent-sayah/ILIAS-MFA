#!/usr/bin/env python3
"""Root-only, reversible pilot for local authentication on ILIAS 10.2.
Run from the trusted ILIAS-MFA checkout. Never from an HTTP request.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import secrets

from core_patch import (CorePatch, STATE, PatchError, lint_php, read_file, require,
                        sync_dir, trusted)
from multi_core_patch import MultiCorePatch
from login_recipe_102 import recipe

RUNTIME = '.mfa-login-runtime'
PLUGIN = 'public/Customizing/global/plugins/Services/Authentication/AuthenticationHook/MultiFactorAuth'
TARGET_FILE = '/etc/ilias-mfa/pilot-user'
MODULES = ['FactorStore', 'TotpService', 'SecretCipher', 'PilotEnrollment', 'LoginContext',
           'LoginAttemptLimiter', 'LoginChallenge', 'LoginSessionProof',
           'SqlLoginAttemptLimiter', 'SqlChallengeStore']
REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))


def selector():
    trusted(os.path.dirname(TARGET_FILE), directory=True)
    data = read_file(TARGET_FILE)
    match = re.fullmatch(rb'([1-9][0-9]{0,9})\t([A-Za-z0-9._-]{1,64})\n', data)
    require(match is not None, 'Sélecteur du compte de qualification absent ou invalide.')
    uid = int(match[1])
    require(uid <= 2147483647, 'Identifiant de qualification invalide.')
    return uid, match[2].decode('ascii')


def original_version(root):
    with open(os.path.join(root, 'ilias_version.php'), 'rb') as handle:
        version = handle.read()
    require(re.findall(rb'^\s*const\s+ILIAS_VERSION_NUMERIC\s*=\s*"([^"]+)"\s*;', version, re.M) == [b'10.2'],
            'Cette recette est qualifiée uniquement sur ILIAS 10.2.')


def config(root, allow_new=False):
    state = os.path.join(root, STATE)
    if os.path.lexists(state):
        trusted(state, directory=True, private=True)
        path = os.path.join(state, 'manifest.json')
        trusted(path, private=True)
        manifest = json.loads(read_file(path).decode('utf-8'))
        bundle = manifest.get('bundle', '')
        match = re.fullmatch(r'mfa050-102-([1-9][0-9]{0,9})-([0-9a-f]{64})', bundle)
        require(manifest.get('schema') == 2 and match is not None,
                'Transaction différente : restaurer avec son gestionnaire d’origine.')
        return int(match[1]), match[2]
    if allow_new:
        return selector()[0], secrets.token_hex(32)
    return 1, '0' * 64  # status of original files only; never applied


def manager(root, php, allow_new=False):
    uid, epoch = config(root, allow_new)
    return MultiCorePatch(root, '10.2', 'mfa050-102-{}-{}'.format(uid, epoch),
                          recipe(uid, epoch), lambda p: lint_php(p, php))


def copy_source(relative, dest, strict=True):
    source = os.path.join(REPO, relative)
    if strict:
        trusted(REPO, directory=True)
        parent = REPO
        for part in relative.split('/')[:-1]:
            parent = os.path.join(parent, part)
            trusted(parent, directory=True)
        trusted(source)
    else:
        require(os.path.isfile(source) and not os.path.islink(source), 'Source introuvable : ' + relative)
    os.makedirs(os.path.dirname(dest), mode=0o755, exist_ok=True)
    shutil.copyfile(source, dest)
    os.chmod(dest, 0o644)


def stage_runtime(dest, php, strict=True,
                  bridge_source='plugin/MultiFactorAuth/runtime/bridge.php', extra_modules=()):
    copy_source(bridge_source, os.path.join(dest, 'bridge.php'), strict)
    for name in MODULES + list(extra_modules):
        relative = 'src/' + name + '.php'
        copy_source(relative, os.path.join(dest, relative), strict)
    for relative in ['classes/class.ilMfa10FactorStore.php', 'vendor/mfa-otp-bootstrap.php']:
        copy_source('plugin/MultiFactorAuth/' + relative, os.path.join(dest, relative), strict)
    # Native ILIAS Composer already supplies the shared OTPHP dependencies.
    # Copy only the pinned OTP library from the separate repository.
    package = 'vendor/spomky-labs/otphp'
    vendor = os.path.join(REPO, package)
    source = os.path.join(vendor, 'src')
    require(os.path.isdir(source), 'OTPHP absent : exécuter composer install dans le dépôt.')
    composer = os.path.join(REPO, 'vendor/composer/installed.json')
    if strict:
        trusted(composer)
    with open(composer, 'r', encoding='utf-8') as handle:
        installed = json.load(handle)
    packages = installed.get('packages', []) if isinstance(installed, dict) else installed
    require(any(p.get('name') == 'spomky-labs/otphp' and str(p.get('version')).lstrip('v') == '11.6.0'
                for p in packages), 'Version OTPHP différente de 11.6.0.')
    for directory, dirs, files in os.walk(source, followlinks=False):
        for name in dirs:
            require(not os.path.islink(os.path.join(directory, name)), 'Lien dans la bibliothèque OTP.')
        for name in files:
            relative = os.path.relpath(os.path.join(directory, name), REPO)
            copy_source(relative, os.path.join(dest, relative), strict)
    copy_source(package + '/LICENSE', os.path.join(dest, package, 'LICENSE'), strict)
    for directory, _, files in os.walk(dest):
        os.chmod(directory, 0o755)
        for name in files:
            if name.endswith('.php'):
                lint_php(os.path.join(directory, name), php)


def check(root, php):
    original_version(root)
    # Read-only against ILIAS; all candidates go to a disposable directory.
    require(not os.path.lexists(os.path.join(root, STATE)), 'Restaurez d’abord toute transaction active.')
    uid = selector()[0]
    with tempfile.TemporaryDirectory(prefix='mfa-login-check-') as tmp:
        specs = recipe(uid, '0' * 64)
        with open(os.path.join(root, 'ilias_version.php'), 'rb') as handle:
            version = handle.read()
        with open(os.path.join(tmp, 'ilias_version.php'), 'wb') as handle:
            handle.write(version)
        for spec in specs:
            with open(os.path.join(root, spec.path), 'rb') as handle:
                original = handle.read()
            spec.replacement(original)  # exact original references and anchors
            dest = os.path.join(tmp, spec.path)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, 'wb') as handle:
                handle.write(original)
            os.chmod(dest, 0o644)
            print('OK référence : ' + spec.path, flush=True)
        copy_manager = MultiCorePatch(tmp, '10.2', 'mfa050-check', specs,
                                      lambda p: lint_php(p, php))
        require(copy_manager.apply() == 'applied', 'Échec de l’application sur copie.')
        print('OK : syntaxe PHP et application multi-fichiers sur copie.', flush=True)
        stage_runtime(os.path.join(tmp, RUNTIME), php, strict=False)
        # Verify the runtime loads with the real native dependency autoloader.
        load = ('require $argv[1] . "/vendor/composer/vendor/autoload.php"; '
                'require $argv[2] . "/bridge.php"; '
                'if (!class_exists("ilMfaLoginBridge", false) || !method_exists("ilObjUser", "getPasswd")) exit(1); '
                'echo "OK : runtime et autoloader ILIAS.\\n";')
        result = subprocess.run([php, '-r', load, '--', root, os.path.join(tmp, RUNTIME)])
        require(result.returncode == 0, 'Échec du chargement du raccord avec ILIAS.')
        # Native session gate smoke test, in the disposable copy only.
        command = [php, os.path.join(REPO, 'tests/test-login-native-session.php'), tmp, str(uid)]
        result = subprocess.run(command)
        require(result.returncode == 0, 'Échec du test du garde de session natif.')
        copy_manager.restore()
        require(copy_manager.status() == ['original'] * len(specs), 'Échec de restauration sur copie.')
        print('OK : restauration de tous les fichiers officiels sur copie et métadonnées.', flush=True)
    print('OK : vérification isolée de la recette et des sources PHP. Cœur inchangé.')


def stopped():
    for service in ('httpd', 'php-fpm'):
        result = subprocess.run(['systemctl', 'is-active', service], stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, universal_newlines=True)
        require(result.stdout.strip() == 'inactive', 'Arrêter le service ' + service + ' avant la maintenance.')


def apply(root, php):
    stopped()
    require(not os.path.lexists(os.path.join(root, STATE)), 'Transaction déjà active : restaurer avant tout nouvel apply.')
    require(not os.path.lexists(os.path.join(root, RUNTIME)), 'Runtime résiduel : exécuter restore avant apply.')
    installed = os.path.join(root, PLUGIN, 'plugin.php')
    with open(installed, 'rb') as handle:
        installed_source = handle.read()
        require(any(version in installed_source for version in
                    (b"$version = '0.5.0';", b"$version = '0.6.0-alpha1';")),
                'Installer et mettre à jour le plugin compatible avant apply.')
    uid, login = selector()
    require(uid > 0, 'Compte pilote invalide.')
    m = manager(root, php, allow_new=True)

    def operation():
        require(not os.path.lexists(m.state), 'Transaction concurrente.')
        runtime = os.path.join(root, RUNTIME)
        require(not os.path.lexists(runtime), 'Runtime déjà présent.')
        m.status()  # every reference and trusted path before touching core
        temporary = tempfile.mkdtemp(prefix='.mfa-login-stage-', dir=root)
        try:
            stage_runtime(temporary, php)
            os.rename(temporary, runtime)
            sync_dir(root)
            try:
                result = m._apply()
            except BaseException:
                if not os.path.lexists(m.state):
                    shutil.rmtree(runtime)
                    sync_dir(root)
                raise
            print('ILIAS 10.2 — raccord de qualification appliqué au compte {} (ID {}).'.format(login, uid))
            print('État : ' + result)
        finally:
            if os.path.isdir(temporary):
                shutil.rmtree(temporary)
    CorePatch.locked(m, operation)


def restore(root, php):
    stopped()
    m = manager(root, php)

    def operation():
        result = m._restore()
        runtime = os.path.join(root, RUNTIME)
        if os.path.lexists(runtime):
            trusted(runtime, directory=True)
            # Archive the runtime rather than deleting source or dependencies.
            # The core is verified original before removing its live path.
            if result != 'already-original':
                dest = os.path.join(result, 'runtime')
            else:
                archive = tempfile.mkdtemp(prefix='.mfa-runtime-restored-', dir=root)
                dest = os.path.join(archive, 'runtime')
            os.rename(runtime, dest)
            sync_dir(os.path.dirname(dest))
            sync_dir(root)
        print('ILIAS 10.2 — cœur original vérifié. État : ' + result)
    CorePatch.locked(m, operation)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['check', 'status', 'apply', 'restore'])
    parser.add_argument('--root', required=True)
    parser.add_argument('--php', default='/usr/bin/php')
    parser.add_argument('--confirm-isolated-vm', action='store_true',
                        help='confirme un test local mono-client, facteur fictif, compte de secours et tables préparées')
    args = parser.parse_args()
    require(os.geteuid() == 0, 'Exécuter en root sur la VM de qualification.')
    root = os.path.abspath(args.root)
    require(root == os.path.realpath(root), 'Racine avec lien symbolique.')
    original_version(root)
    if args.action == 'check':
        check(root, args.php)
    elif args.action == 'status':
        m = manager(root, args.php)
        print('ILIAS 10.2 : ' + ', '.join(m.status()))
        print('Runtime : ' + ('présent' if os.path.isdir(os.path.join(root, RUNTIME)) else 'absent'))
    elif args.action == 'apply':
        require(args.confirm_isolated_vm, 'Validation explicite de la VM isolée requise.')
        apply(root, args.php)
    else:
        restore(root, args.php)


if __name__ == '__main__':
    try:
        main()
    except (PatchError, OSError, ValueError, subprocess.SubprocessError) as error:
        print('REFUS : ' + str(error), file=sys.stderr)
        sys.exit(1)
