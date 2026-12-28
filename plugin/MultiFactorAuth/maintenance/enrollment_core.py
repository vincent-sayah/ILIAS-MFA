#!/usr/bin/env python3
"""Root-only individual-policy pilot, ILIAS 10.2. No HTTP entry point."""
import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile

from core_patch import CorePatch, STATE, PatchError, lint_php, read_file, require, sync_dir, trusted
from multi_core_patch import MultiCorePatch
from enrollment_recipe_102 import recipe, MARKER
from login_core import REPO, RUNTIME, PLUGIN, original_version, stage_runtime, stopped, copy_source

BUNDLE_PREFIX = 'mfa061-102-'
MODE_FILE = 'policy-mode.json'
TABLE = 'auth_authhk_mfa10_policy'
FACTOR = 'auth_authhk_mfa10_totp'


def validate_rescue_id(uid):
    require(type(uid) is int and 0 < uid <= 2147483647, 'ID du compte de secours invalide.')


def database_preflight(database, uid, allow_empty=False):
    """Read-only SQL; use the existing root MariaDB local CLI credentials.
    No password, secret, key, TOTP or account hash in the output.
    The caller must select the actual ILIAS mono-client database."""
    validate_rescue_id(uid)
    require(isinstance(database, str) and re.fullmatch(r'[A-Za-z0-9_]{1,64}', database),
            'Nom de base ILIAS invalide.')
    mysql = shutil.which('mysql') or shutil.which('mariadb')
    require(mysql is not None, 'Client MariaDB introuvable.')
    # The settings and RBAC tables match the native v10.2 ilSetting and
    # ilRbacReview. No hardcoded system-role or anonymous-account ID.
    local = ("(BINARY u.auth_mode = 'local' OR (BINARY u.auth_mode = 'default'"
             " AND EXISTS (SELECT 1 FROM settings s WHERE s.module='common'"
             " AND s.keyword='auth_mode' AND s.value='1')))")
    admin = ("EXISTS (SELECT 1 FROM rbac_ua ua INNER JOIN settings s"
             " ON s.module='common' AND s.keyword='system_role_id'"
             " AND ua.rol_id=CAST(s.value AS UNSIGNED) WHERE ua.usr_id=u.usr_id)")
    nonanon = ("NOT EXISTS (SELECT 1 FROM settings s WHERE s.module='common'"
               " AND s.keyword='anonymous_user_id' AND u.usr_id=CAST(s.value AS UNSIGNED))")
    # Require the settings keys to actually exist; missing configuration
    # must not accidentally turn a special account into a rescue candidate.
    sql = (
        "SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE()"
        " AND ((TABLE_NAME='" + TABLE + "' AND COLUMN_NAME='setup_allowed')"
        " OR (TABLE_NAME='" + FACTOR + "' AND COLUMN_NAME='recovery_hashes'));"
        "SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND ENGINE='InnoDB'"
        " AND TABLE_NAME IN ('usr_data','" + TABLE + "','" + FACTOR + "','auth_authhk_mfa10_login_chal');"
        "SELECT COUNT(*) FROM settings WHERE module='common' AND keyword IN ('system_role_id','anonymous_user_id');"
        "SELECT COUNT(*) FROM usr_data u LEFT JOIN " + TABLE + " p ON p.usr_id=u.usr_id"
        " WHERE u.usr_id=" + str(uid) + " AND u.active=1 AND " + local + " AND " + admin
        + " AND " + nonanon + " AND COALESCE(p.mfa_required,0)=0;"
        "SELECT COUNT(*) FROM " + TABLE + " WHERE mfa_required=1;"
        "SELECT COUNT(*) FROM " + TABLE + " p LEFT JOIN usr_data u ON u.usr_id=p.usr_id"
        " LEFT JOIN " + FACTOR + " f ON f.usr_id=p.usr_id"
        " WHERE p.mfa_required NOT IN (0,1) OR p.setup_allowed NOT IN (0,1) OR (p.setup_allowed=1 AND p.mfa_required<>1) OR CHAR_LENGTH(p.revision)<>64"
        " OR p.revision NOT REGEXP '^[0-9a-f]{64}$'"
        " OR (p.mfa_required=1 AND (u.usr_id IS NULL OR COALESCE(u.active,0)<>1 OR (f.usr_id IS NULL AND p.setup_allowed=0) OR (f.usr_id IS NOT NULL AND p.setup_allowed=1)"
        " OR NOT COALESCE(" + local + ",0) OR " + admin + " OR NOT " + nonanon + "));"
    )
    result = subprocess.run([mysql, '--protocol=socket', '--batch', '--skip-column-names', '--raw',
                             '--database', database, '--execute', sql],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
    require(result.returncode == 0, 'Contrôle SQL impossible : vérifier la base, le schéma et l’accès MariaDB local.')
    rows = result.stdout.strip().splitlines()
    require(len(rows) == 6 and all(re.fullmatch(r'[0-9]+', row) for row in rows),
            'Résultat du contrôle SQL inattendu.')
    require(rows[0] == '2' and rows[1] == '4', 'Migration 0.6.1 ou tables InnoDB requises.')
    rows = rows[2:]
    require(rows[0] == '2', 'Paramètres natifs du compte de secours absents ou ambigus.')
    require(rows[1] == '1', 'Secours refusé : vérifier compte actif, local, administrateur système et sans politique MFA.')
    require(allow_empty or int(rows[2]) > 0, 'Aucune politique MFA obligatoire préparée : configurer au moins un compte test.')
    require(rows[3] == '0', 'Politique incohérente : vérifier les comptes, les facteurs et les révisions avant application.')
    print('OK SQL : secours ID {} ; {} politique(s) obligatoire(s) cohérente(s).'.format(uid, rows[2]), flush=True)


def config(root, rescue=None, new=False):
    state = os.path.join(root, STATE)
    if os.path.lexists(state):
        trusted(state, directory=True, private=True)
        path = os.path.join(state, 'manifest.json')
        trusted(path, private=True)
        manifest = json.loads(read_file(path).decode('utf-8'))
        match = re.fullmatch(r'mfa061-102-([1-9][0-9]{0,9})-([0-9a-f]{64})', manifest.get('bundle', ''))
        require(manifest.get('schema') == 2 and match is not None,
                'Transaction différente : restaurer avec son gestionnaire d’origine (policy_core.py pour alpha2).')
        uid, epoch = int(match[1]), match[2]
        validate_rescue_id(uid)
        return uid, epoch
    if new:
        validate_rescue_id(rescue)
        return rescue, secrets.token_hex(32)
    return 99, '0' * 64  # original file inspection only


def manager(root, php, rescue=None, new=False):
    uid, epoch = config(root, rescue, new)
    bundle = BUNDLE_PREFIX + str(uid) + '-' + epoch
    return MultiCorePatch(root, '10.2', bundle, recipe(uid, epoch), lambda p: lint_php(p, php)), uid, epoch


def mode_document(root, specs, rescue, epoch, dest, originals=True):
    # A non-secret, root-owned descriptor for the GUI. A marker alone is
    # insufficient to authorize writable policy administration.
    hashes = {}
    for spec in specs:
        data = read_file(os.path.join(root, spec.path))
        hashes[spec.path] = hashlib.sha256(spec.replacement(data) if originals else data).hexdigest()
    return {'schema': 1, 'rescue_user_id': rescue, 'epoch': epoch, 'patched': hashes,
            'bridge_sha256': hashlib.sha256(read_file(os.path.join(dest, 'bridge.php'))).hexdigest()}


def stage_policy(dest, root, specs, rescue, epoch, php, strict=True):
    stage_runtime(dest, php, strict,
                  bridge_source='plugin/MultiFactorAuth/runtime/enrollment_bridge.php',
                  extra_modules=('SqlUserPolicyStore','RecoveryCodes','EnrollmentStore','LoginChallenge061','ProvisioningQr'))
    # Same immutable, pinned packages used by the validated admin QR. Check
    # their Composer metadata before copying only source and license.
    metadata = json.load(open(os.path.join(REPO,'vendor/composer/installed.json'),encoding='utf-8'))
    packages = metadata.get('packages',[]) if isinstance(metadata,dict) else metadata
    for package, version in [('bacon/bacon-qr-code','3.1.1'),('dasprid/enum','1.0.7')]:
        require(any(p.get('name') == package and str(p.get('version')).lstrip('v') == version for p in packages),
            'Version QR inattendue : ' + package)
        source = os.path.join(REPO,'vendor',package,'src')
        require(os.path.isdir(source), 'Bibliothèque QR absente : ' + package)
        for directory, dirs, files in os.walk(source, followlinks=False):
            require(all(not os.path.islink(os.path.join(directory,name)) for name in dirs), 'Lien dans la bibliothèque QR.')
            for name in files:
                relative = os.path.relpath(os.path.join(directory,name),REPO)
                target = os.path.join(dest,relative)
                copy_source(relative,target,strict)
                if name.endswith('.php'): lint_php(target,php)
        relative = 'vendor/' + package + '/LICENSE'
        copy_source(relative,os.path.join(dest,relative),strict)
    for directory, _, _ in os.walk(dest): os.chmod(directory,0o755)
    mode = mode_document(root, specs, rescue, epoch, dest)
    path = os.path.join(dest, MODE_FILE)
    with open(path, 'x', encoding='utf-8') as handle:
        json.dump(mode, handle, sort_keys=True)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(path, 0o644)
    sync_dir(dest)


def verify_mode(root, specs, rescue, epoch):
    runtime = os.path.join(root, RUNTIME)
    trusted(runtime, directory=True)
    actual = json.loads(read_file(os.path.join(runtime, MODE_FILE)).decode('utf-8'))
    require(actual == mode_document(root, specs, rescue, epoch, runtime, originals=False),
            'Descripteur du raccord ou runtime incohérent.')


def check(root, php, database, rescue):
    original_version(root)
    require(not os.path.lexists(os.path.join(root, STATE)) and not os.path.lexists(os.path.join(root, RUNTIME)),
            'Restaurez d’abord toute transaction active.')
    database_preflight(database, rescue)
    with tempfile.TemporaryDirectory(prefix='mfa-enrollment-check-') as tmp:
        epoch = 'a' * 64
        fixture_rescue = 99
        specs = recipe(fixture_rescue, epoch)
        shutil.copyfile(os.path.join(root, 'ilias_version.php'), os.path.join(tmp, 'ilias_version.php'))
        for spec in specs:
            original = read_file(os.path.join(root, spec.path))
            spec.replacement(original)
            dest = os.path.join(tmp, spec.path)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, 'wb') as handle:
                handle.write(original)
            os.chmod(dest, 0o644)
            print('OK référence : ' + spec.path, flush=True)
        m = MultiCorePatch(tmp, '10.2', 'mfa061-check', specs, lambda p: lint_php(p, php))
        stage_policy(os.path.join(tmp, RUNTIME), tmp, specs, fixture_rescue, epoch, php, strict=False)
        require(m.apply() == 'applied', 'Échec de l’application sur copie.')
        verify_mode(tmp, specs, fixture_rescue, epoch)
        print('OK : syntaxe PHP, application et descripteur sur copie.', flush=True)
        load = ('require $argv[1] . "/vendor/composer/vendor/autoload.php"; '
                'require $argv[2] . "/bridge.php"; '
                'if (!class_exists("ilMfa61Bridge", false) || !method_exists("ilObjUser", "getPasswd")) exit(1); '
                'echo "OK : runtime individuel et autoloader ILIAS.\\n";')
        require(subprocess.run([php, '-r', load, '--', root, os.path.join(tmp, RUNTIME)]).returncode == 0,
                'Échec du chargement du raccord avec ILIAS.')
        require(subprocess.run([php, os.path.join(REPO, 'tests/test-enrollment-bridge.php'), tmp]).returncode == 0,
                'Échec du test du runtime dynamique.')
        command = [php, os.path.join(REPO, 'tests/test-enrollment-native-session.php'), tmp, str(fixture_rescue)]
        require(subprocess.run(command).returncode == 0, 'Échec du test du garde de session natif.')
        require(subprocess.run([php,os.path.join(REPO,'tests/test-enrollment-store.php')]).returncode == 0,
            'Échec du test de stockage / récupération.')
        m.restore()
        require(m.status() == ['original'] * len(specs), 'Échec de restauration sur copie.')
        print('OK : restauration de tous les originaux et métadonnées sur copie.')
    print('OK : qualification isolée ; cœur et base ILIAS inchangés.')


def apply(root, php, database, rescue):
    stopped()
    require(not os.path.lexists(os.path.join(root, STATE)), 'Transaction déjà active : restaurer avant apply.')
    require(not os.path.lexists(os.path.join(root, RUNTIME)), 'Runtime résiduel : restaurer avant apply.')
    installed = os.path.join(root, PLUGIN, 'plugin.php')
    with open(installed, 'rb') as handle:
        require(b"$version = '0.6.1';" in handle.read(), 'Installer et mettre à jour le plugin 0.6.1.')
    database_preflight(database, rescue)
    m, uid, epoch = manager(root, php, rescue, new=True)

    def operation():
        require(not os.path.lexists(m.state), 'Transaction concurrente.')
        runtime = os.path.join(root, RUNTIME)
        require(not os.path.lexists(runtime), 'Runtime déjà présent.')
        m.status()
        temporary = tempfile.mkdtemp(prefix='.mfa-login-stage-', dir=root)
        try:
            stage_policy(temporary, root, m.specs, uid, epoch, php)
            os.rename(temporary, runtime)
            sync_dir(root)
            try:
                result = m._apply()
                verify_mode(root, m.specs, uid, epoch)
            except BaseException:
                if not os.path.lexists(m.state):
                    shutil.rmtree(runtime)
                    sync_dir(root)
                raise
            print('ILIAS 10.2 — politique individuelle appliquée ; secours ID {}.'.format(uid))
            print('État : ' + result)
        finally:
            if os.path.isdir(temporary):
                shutil.rmtree(temporary)
    CorePatch.locked(m, operation)


def restore(root, php):
    stopped()
    m, _, _ = manager(root, php)

    def operation():
        result = m._restore()
        runtime = os.path.join(root, RUNTIME)
        if os.path.lexists(runtime):
            trusted(runtime, directory=True)
            archive = result if result != 'already-original' else tempfile.mkdtemp(prefix='.mfa-runtime-restored-', dir=root)
            os.rename(runtime, os.path.join(archive, 'runtime'))
            sync_dir(archive)
            sync_dir(root)
        print('ILIAS 10.2 — cœur original vérifié. État : ' + result)
    CorePatch.locked(m, operation)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['check', 'status', 'apply', 'restore'])
    parser.add_argument('--root', required=True)
    parser.add_argument('--php', default='/usr/bin/php')
    parser.add_argument('--database')
    parser.add_argument('--rescue-user-id', type=int)
    parser.add_argument('--confirm-isolated-vm', action='store_true')
    args = parser.parse_args()
    require(os.geteuid() == 0, 'Exécuter en root sur la VM de qualification.')
    root = os.path.abspath(args.root)
    require(root == os.path.realpath(root), 'Racine avec lien symbolique.')
    original_version(root)
    if args.action == 'check':
        check(root, args.php, args.database, args.rescue_user_id)
    elif args.action == 'apply':
        require(args.confirm_isolated_vm, 'Validation explicite de la VM isolée requise.')
        apply(root, args.php, args.database, args.rescue_user_id)
    elif args.action == 'restore':
        restore(root, args.php)
    else:
        m, uid, epoch = manager(root, args.php)
        states = m.status()
        print('ILIAS 10.2 : ' + ', '.join(states))
        present = os.path.isdir(os.path.join(root, RUNTIME))
        print('Runtime : ' + ('présent' if present else 'absent'))
        if os.path.lexists(m.state):
            require(all(s == 'patched' for s in states), 'Transaction mixte : restaurer avant de redémarrer.')
            require(present, 'Runtime absent : restaurer.')
            verify_mode(root, m.specs, uid, epoch)
            print('Compte de secours : ID ' + str(uid))
        else:
            require(not os.path.lexists(os.path.join(root, RUNTIME)), 'Runtime orphelin : restaurer.')


if __name__ == '__main__':
    try:
        main()
    except (PatchError, OSError, ValueError, subprocess.SubprocessError) as error:
        print('REFUS : ' + str(error), file=sys.stderr)
        sys.exit(1)
