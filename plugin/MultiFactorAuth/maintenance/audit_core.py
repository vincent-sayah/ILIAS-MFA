#!/usr/bin/env python3
"""Root-only 1.0.0 candidate qualification on exact ILIAS 10.2 / 10.12 originals."""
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
from personal_recipe_102 import recipe, PERSONAL
import rate_recipe_102 as rate
import rate_recipe_1012 as rate1012
from login_core import REPO, RUNTIME, PLUGIN, stopped, copy_source
import personal_core as previous
from runtime_integrity import tree_digest
from auth_boundary import verify_boundary
from enrollment_core import database_preflight as prior_database_preflight, validate_rescue_id

BUNDLE_PREFIX = 'mfa071-102-'
LEGACY_PREFIX = 'mfa063-102-'
BUNDLE_1012 = 'mfa080-1012-'
BUNDLE_100_102 = 'mfa100-102-'
BUNDLE_100_1012 = 'mfa100-1012-'
INTEGRITY_PREFIXES = (BUNDLE_100_102, BUNDLE_100_1012)
MODE_FILE = 'policy-mode.json'


def core_version(root):
    versions = re.findall(rb'^\s*const\s+ILIAS_VERSION_NUMERIC\s*=\s*"([^"]+)"\s*;',
                          read_file(os.path.join(root, 'ilias_version.php')), re.M)
    require(versions in ([b'10.2'], [b'10.12']), 'Seules les versions exactes ILIAS 10.2 et 10.12 sont prises en charge.')
    return versions[0].decode('ascii')


def latest_recipe(version, rescue, epoch):
    require(version in ('10.2', '10.12'), 'Version non prise en charge.')
    return (rate.recipe if version == '10.2' else rate1012.recipe)(rescue, epoch)


def config(root, rescue=None, new=False):
    version = core_version(root)
    prefixes = (LEGACY_PREFIX, BUNDLE_PREFIX, BUNDLE_100_102) if version == '10.2' else (BUNDLE_1012, BUNDLE_100_1012)
    current = BUNDLE_100_102 if version == '10.2' else BUNDLE_100_1012
    state = os.path.join(root, STATE)
    if os.path.lexists(state):
        trusted(state, directory=True, private=True)
        path = os.path.join(state, 'manifest.json')
        trusted(path, private=True)
        manifest = json.loads(read_file(path).decode('utf-8'))
        match = re.fullmatch(r'(mfa063-102-|mfa071-102-|mfa080-1012-|mfa100-102-|mfa100-1012-)([1-9][0-9]{0,9})-([0-9a-f]{64})', manifest.get('bundle', ''))
        require(manifest.get('schema') == 2 and match is not None and match[1] in prefixes
                and manifest.get('version') == version,
                'Transaction ou version différente : restaurer sur la version d’origine avec son gestionnaire.')
        prefix, uid, epoch = match[1], int(match[2]), match[3]
        validate_rescue_id(uid)
        return prefix, uid, epoch
    if new:
        validate_rescue_id(rescue)
        return current, rescue, secrets.token_hex(32)
    return current, 99, '0' * 64  # original file inspection only


def manager(root, php, rescue=None, new=False):
    prefix, uid, epoch = config(root, rescue, new)
    bundle = prefix + str(uid) + '-' + epoch
    version = core_version(root)
    specs = recipe(uid, epoch) if prefix == LEGACY_PREFIX else latest_recipe(version, uid, epoch)
    return MultiCorePatch(root, version, bundle, specs, lambda p: lint_php(p, php)), uid, epoch


def database_preflight(database, rescue, allow_empty=False):
    prior_database_preflight(database,rescue,allow_empty=allow_empty)
    mysql = shutil.which('mysql') or shutil.which('mariadb')
    sql = (
        "SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()"
        " AND TABLE_NAME='auth_authhk_mfa10_audit' AND ENGINE='InnoDB';"
        "SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE()"
        " AND TABLE_NAME='auth_authhk_mfa10_audit' AND ("
        "(COLUMN_NAME='audit_id' AND DATA_TYPE='bigint' AND COLUMN_KEY='PRI' AND EXTRA='auto_increment') OR "
        "(COLUMN_NAME='occurred_at' AND DATA_TYPE='bigint') OR "
        "(COLUMN_NAME='event' AND DATA_TYPE='varchar' AND CHARACTER_MAXIMUM_LENGTH=40) OR "
        "(COLUMN_NAME IN ('usr_id','actor_id') AND DATA_TYPE='int'));")
    result = subprocess.run([mysql,'--protocol=socket','--batch','--skip-column-names','--raw',
                            '--database',database,'--execute',sql],
                            stdout=subprocess.PIPE,stderr=subprocess.PIPE,universal_newlines=True)
    require(result.returncode == 0 and result.stdout.strip().splitlines() == ['1','5'],
            'Migration 7 du journal MFA requise (table InnoDB et 5 colonnes).')
    print('OK SQL : journal MFA, migration 7.',flush=True)


def mode_document(root, specs, rescue, epoch, dest, originals=True, integrity=False):
    mode = previous.mode_document(root,specs,rescue,epoch,dest,originals)
    mode['schema'] = 3
    mode['audit_store_sha256'] = hashlib.sha256(read_file(os.path.join(dest,'src/AuditStore.php'))).hexdigest()
    gui = next(spec for spec in specs if spec.path == rate.GUI)
    gui_data = read_file(os.path.join(root,gui.path))
    if originals:
        gui_data = gui.replacement(gui_data)
    if rate.MARKER.encode('utf-8') in gui_data:
        mode['schema'] = 4
        for name in ('SqlAttemptGate071','SqlLoginAttemptLimiter','LoginChallenge061'):
            mode[name+'_sha256'] = hashlib.sha256(read_file(os.path.join(dest,'src/'+name+'.php'))).hexdigest()
    if integrity:
        require(mode['schema'] == 4, 'Recette 1.0.0 invalide.')
        mode['schema'] = 5
        mode['runtime_tree_sha256'] = tree_digest(dest)
    return mode


def stage_policy(dest, root, specs, rescue, epoch, php, strict=True):
    previous.stage_policy(dest,root,specs,rescue,epoch,php,strict)
    for source, relative in [
        ('plugin/MultiFactorAuth/runtime/audit_bridge.php','bridge.php'),
        ('plugin/MultiFactorAuth/runtime/audit_personal.php','personal.php'),
        ('src/AuditStore.php','src/AuditStore.php'),
        ('src/SqlAttemptGate071.php','src/SqlAttemptGate071.php'),
    ]:
        path = os.path.join(dest,relative)
        copy_source(source,path,strict)
        lint_php(path,php)
    path = os.path.join(dest,MODE_FILE)
    with open(path,'w',encoding='utf-8') as handle:
        json.dump(mode_document(root,specs,rescue,epoch,dest,integrity=True),handle,sort_keys=True)
        handle.flush()
        os.fsync(handle.fileno())
    sync_dir(dest)


def verify_mode(root, specs, rescue, epoch, integrity=None):
    if integrity is None:
        integrity = config(root)[0] in INTEGRITY_PREFIXES
    runtime = os.path.join(root, RUNTIME)
    trusted(runtime, directory=True)
    actual = json.loads(read_file(os.path.join(runtime, MODE_FILE)).decode('utf-8'))
    require(actual == mode_document(root, specs, rescue, epoch, runtime, originals=False, integrity=integrity),
            'Descripteur du raccord ou runtime incohérent.')
    if integrity:
        print('OK : inventaire intégral du runtime (schema 5) vérifié.', flush=True)


def check(root, php, database, rescue, allow_empty=False):
    version = core_version(root)
    require(not os.path.lexists(os.path.join(root, STATE)) and not os.path.lexists(os.path.join(root, RUNTIME)),
            'Restaurez d’abord toute transaction active.')
    verify_boundary(root, version)
    database_preflight(database, rescue, allow_empty=allow_empty)
    with tempfile.TemporaryDirectory(prefix='mfa-enrollment-check-') as tmp:
        epoch = 'a' * 64
        fixture_rescue = 99
        specs = latest_recipe(version, fixture_rescue, epoch)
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
        m = MultiCorePatch(tmp, version, 'mfa080-check', specs, lambda p: lint_php(p, php))
        stage_policy(os.path.join(tmp, RUNTIME), tmp, specs, fixture_rescue, epoch, php, strict=False)
        require(m.apply() == 'applied', 'Échec de l’application sur copie.')
        verify_mode(tmp, specs, fixture_rescue, epoch, integrity=True)
        print('OK : syntaxe PHP, application et descripteur sur copie.', flush=True)
        load = ('require $argv[1] . "/vendor/composer/vendor/autoload.php"; '
                'require $argv[2] . "/personal.php"; '
                'if (!class_exists("ilMfa61Bridge", false) || !class_exists("ilMfa62Personal", false) || !method_exists("ILIAS\\Authentication\\Password\\LocalUserPasswordManager", "getEncoderFactory")) exit(1); '
                'echo "OK : runtime individuel et autoloader ILIAS.\\n";')
        require(subprocess.run([php, '-r', load, '--', root, os.path.join(tmp, RUNTIME)]).returncode == 0,
                'Échec du chargement du raccord avec ILIAS.')
        require(subprocess.run([php, os.path.join(REPO, 'tests/test-enrollment-bridge.php'), tmp]).returncode == 0,
                'Échec du test du runtime dynamique.')
        command = [php, os.path.join(REPO, 'tests/test-enrollment-native-session.php'), tmp, str(fixture_rescue)]
        require(subprocess.run(command).returncode == 0, 'Échec du test du garde de session natif.')
        require(subprocess.run([php,os.path.join(REPO,'tests/test-enrollment-store.php')]).returncode == 0,
            'Échec du test de stockage / récupération.')
        require(subprocess.run([php,os.path.join(REPO,"tests/test-personal-action.php")]).returncode == 0,
                "Échec des contrôles du formulaire personnel.")
        require(subprocess.run([php,os.path.join(REPO,"tests/test-audit.php")]).returncode == 0,
                "Échec des contrôles du journal.")
        require(subprocess.run([php,os.path.join(REPO,'tests/test-rate-limit-071.php')]).returncode == 0,
                'Échec des contrôles du quota 0.7.1.')
        m.restore()
        require(m.status() == ['original'] * len(specs), 'Échec de restauration sur copie.')
        print('OK : restauration de tous les originaux et métadonnées sur copie.')
    print('OK : qualification isolée ; cœur et base ILIAS inchangés.')


def apply(root, php, database, rescue, allow_empty=False, expected_version='1.0.0'):
    version = core_version(root)
    stopped()
    require(not os.path.lexists(os.path.join(root, STATE)), 'Transaction déjà active : restaurer avant apply.')
    require(not os.path.lexists(os.path.join(root, RUNTIME)), 'Runtime résiduel : restaurer avant apply.')
    installed = os.path.join(root, PLUGIN, 'plugin.php')
    with open(installed, 'rb') as handle:
        require(expected_version == '1.0.0', 'Version de maintenance non prise en charge.')
        require(("$version = '" + expected_version + "';").encode("ascii") in handle.read(),
                'Installer et mettre à jour le plugin attendu.')
    verify_boundary(root, version)
    database_preflight(database, rescue, allow_empty=allow_empty)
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
            print('ILIAS {} — politique, paramètres personnels et journal appliqués ; secours ID {}.'.format(version, uid))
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
        print('ILIAS {} — cœur original vérifié. État : {}'.format(m.version, result))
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
    core_version(root)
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
        print('ILIAS {} : {}'.format(m.version, ', '.join(states)))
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
