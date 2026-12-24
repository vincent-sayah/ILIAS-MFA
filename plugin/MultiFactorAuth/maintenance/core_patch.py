#!/usr/bin/env python3
"""MultiFactorAuth 0.4.0: reversible, non-executing core probe (Linux/Python 3.6+).

Run from a trusted deployment checkout, as the existing code owner (CLI
requires root). Never invoke this from a web request. Only the exact official
source is eligible; there are no user-supplied patches or target paths.
"""
import argparse
import base64
import fcntl
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import uuid

TARGET = 'components/ILIAS/Authentication/classes/Provider/class.ilAuthProviderDatabase.php'
REFERENCES = {
    '10.2': ('b376938e687ba86832d88a0e6c9bda2d8ed39e12',
             'd93b46566af0759705f4f2a4b9d69d16b3e3d3a71c25429d583d773db9c7e4cb'),
    '10.12': ('b376938e687ba86832d88a0e6c9bda2d8ed39e12',
              'd93b46566af0759705f4f2a4b9d69d16b3e3d3a71c25429d583d773db9c7e4cb'),
}
PATCH_ID = 'mfa10-probe-v1'
MARKER = b'/* MultiFactorAuth 0.4.0: reversible maintenance probe; no authentication effect. */'
STATE = '.mfa-core-patch'
LOCK = '.mfa-core-patch.lock'


class PatchError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise PatchError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def git_blob(data):
    return hashlib.sha1(b'blob ' + str(len(data)).encode('ascii') + b'\0' + data).hexdigest()


def probe(data):
    require(data.startswith(b'<?php\n') and MARKER not in data, 'Format de source inattendu.')
    return b'<?php\n' + MARKER + b'\n' + data[len(b'<?php\n'):]


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def trusted(path, directory=False, private=False):
    """Refuse symlinks, writable-by-other paths, special files and hard links."""
    st = os.lstat(path)
    require((stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode)),
            'Type de fichier ou lien inattendu : ' + path)
    require(st.st_uid == os.geteuid() and not (st.st_mode & 0o022),
            'Chemin non détenu par le compte de maintenance ou modifiable par un tiers : ' + path)
    if not directory:
        require(st.st_nlink == 1, 'Lien physique interdit : ' + path)
    if private:
        require(not (st.st_mode & 0o077), 'Sauvegarde insuffisamment protégée : ' + path)
    return st


def metadata(path):
    st = trusted(path)
    return {
        'uid': st.st_uid,
        'gid': st.st_gid,
        'mode': stat.S_IMODE(st.st_mode),
        'mtime_ns': st.st_mtime_ns,
        'xattrs': {name: base64.b64encode(os.getxattr(path, name, follow_symlinks=False)).decode('ascii')
                   for name in sorted(os.listxattr(path, follow_symlinks=False))},
    }


def read_file(path):
    trusted(path)
    with open(path, 'rb') as handle:
        return handle.read()


def write_stage(directory, data, meta):
    """Prepare a same-filesystem file; preserve and verify mode/owner/xattrs."""
    fd, path = tempfile.mkstemp(prefix='.mfa-core-tmp-', suffix='.tmp', dir=directory)
    try:
        with os.fdopen(fd, 'wb') as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        st = os.lstat(path)
        if (st.st_uid, st.st_gid) != (meta['uid'], meta['gid']):
            os.chown(path, meta['uid'], meta['gid'], follow_symlinks=False)
        os.chmod(path, meta['mode'])
        existing = set(os.listxattr(path, follow_symlinks=False))
        for name in existing - set(meta['xattrs']):
            os.removexattr(path, name, follow_symlinks=False)
        for name, value in meta['xattrs'].items():
            value = base64.b64decode(value)
            if name not in existing or os.getxattr(path, name, follow_symlinks=False) != value:
                os.setxattr(path, name, value, follow_symlinks=False)
        os.utime(path, ns=(meta['mtime_ns'], meta['mtime_ns']), follow_symlinks=False)
        require(metadata(path) == meta and read_file(path) == data,
                'Impossible de reproduire exactement les métadonnées et le contenu.')
        with open(path, 'rb') as handle:
            os.fsync(handle.fileno())
        return path
    except BaseException:
        os.unlink(path)
        raise


def lint_php(path, php):
    result = subprocess.run([php, '-n', '-l', path], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, universal_newlines=True)
    require(result.returncode == 0, 'Vérification syntaxique PHP échouée : ' + result.stdout.strip())


class CorePatch:
    def __init__(self, root, lint):
        self.root = os.path.abspath(root)
        require(self.root == os.path.realpath(self.root), 'Racine ILIAS avec lien symbolique interdite.')
        trusted(self.root, directory=True)
        version_file = os.path.join(self.root, 'ilias_version.php')
        versions = re.findall(rb'^\s*const\s+ILIAS_VERSION_NUMERIC\s*=\s*"([^"]+)"\s*;',
                              read_file(version_file), re.M)
        require(len(versions) == 1, 'Version ILIAS non vérifiable.')
        self.version = versions[0].decode('ascii')
        require(self.version in REFERENCES, 'Version non qualifiée : ' + self.version)
        require(os.path.isdir(os.path.join(self.root, 'public')), 'Racine ILIAS non reconnue.')
        path = self.root
        for part in TARGET.split('/')[:-1]:
            path = os.path.join(path, part)
            trusted(path, directory=True)
        self.target = os.path.join(self.root, TARGET)
        trusted(self.target)
        self.state = os.path.join(self.root, STATE)
        self.lint = lint

    def snapshot(self):
        return read_file(self.target), metadata(self.target)

    def verify_original(self, data):
        require((git_blob(data), sha(data)) == REFERENCES[self.version] and MARKER not in data,
                'Le fichier du cœur ne correspond pas au tag officiel : aucune modification.')

    def load_state(self):
        trusted(self.state, directory=True, private=True)
        manifest_path = os.path.join(self.state, 'manifest.json')
        trusted(manifest_path, private=True)
        manifest = json.loads(read_file(manifest_path).decode('utf-8'))
        require(isinstance(manifest, dict) and manifest.get('schema') == 1
                and manifest.get('root') == self.root and manifest.get('version') == self.version
                and manifest.get('patch') == PATCH_ID and manifest.get('target') == TARGET,
                'Manifeste incompatible ; aucune restauration automatique.')
        backup = os.path.join(self.state, 'original.bak')
        original = read_file(backup)
        self.verify_original(original)
        require(sha(original) == manifest.get('original_sha256')
                and sha(probe(original)) == manifest.get('patched_sha256')
                and metadata(backup) == manifest.get('original_meta'),
                'Sauvegarde ou manifeste corrompu ; aucune restauration automatique.')
        expected_meta = dict(manifest['original_meta'])
        patched_meta = manifest.get('patched_meta')
        require(isinstance(patched_meta, dict) and type(patched_meta.get('mtime_ns')) is int,
                'Métadonnées du correctif invalides.')
        expected_meta['mtime_ns'] = patched_meta['mtime_ns']
        require(expected_meta == patched_meta, 'Métadonnées du correctif incohérentes.')
        return manifest, original

    def classify(self, manifest, original):
        data, meta = self.snapshot()
        if data == original and meta == manifest['original_meta']:
            return 'original'
        if data == probe(original) and meta == manifest['patched_meta']:
            return 'patched'
        raise PatchError('Conflit : fichier ou métadonnées modifiés hors du gestionnaire. Rien ne sera écrasé.')

    def status(self):
        if not os.path.lexists(self.state):
            self.verify_original(read_file(self.target))
            return 'original (aucune transaction active)'
        manifest, original = self.load_state()
        state = self.classify(manifest, original)
        return 'correctif de test appliqué' if state == 'patched' else 'original présent ; transaction à clôturer via restore'

    def locked(self, action):
        lock = os.path.join(self.root, LOCK)
        fd = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            trusted(lock, private=True)
            st = os.fstat(fd)
            require((st.st_dev, st.st_ino) == (os.lstat(lock).st_dev, os.lstat(lock).st_ino),
                    'Verrou remplacé.')
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return action()
        finally:
            os.close(fd)

    def apply(self):
        return self.locked(self._apply)

    def _apply(self):
        if os.path.lexists(self.state):
            manifest, original = self.load_state()
            require(self.classify(manifest, original) == 'patched',
                    'Transaction non clôturée : exécuter restore avant apply.')
            return 'Correctif déjà appliqué ; sauvegarde originale inchangée.'
        original, original_meta = self.snapshot()
        self.verify_original(original)
        patched = probe(original)
        patched_meta = dict(original_meta)
        patched_meta['mtime_ns'] = int(time.time()) * 1000000000
        if patched_meta['mtime_ns'] == original_meta['mtime_ns']:
            patched_meta['mtime_ns'] += 1000000000

        preparing = tempfile.mkdtemp(prefix='.mfa-core-preparing-', dir=self.root)
        staged = None
        published = False
        try:
            saved = write_stage(preparing, original, original_meta)
            os.replace(saved, os.path.join(preparing, 'original.bak'))
            staged = write_stage(os.path.dirname(self.target), patched, patched_meta)
            self.lint(staged)
            manifest = {
                'schema': 1, 'root': self.root, 'version': self.version,
                'patch': PATCH_ID, 'target': TARGET,
                'original_sha256': sha(original), 'patched_sha256': sha(patched),
                'original_meta': original_meta, 'patched_meta': patched_meta,
            }
            fd = os.open(os.path.join(preparing, 'manifest.json'),
                         os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as handle:
                json.dump(manifest, handle, sort_keys=True, indent=2)
                handle.write('\n')
                handle.flush()
                os.fsync(handle.fileno())
            sync_dir(preparing)
            require(self.snapshot() == (original, original_meta),
                    'Source modifiée pendant la préparation.')
            # Publish the full backup and journal before any change to the core.
            os.rename(preparing, self.state)
            published = True
            sync_dir(self.root)
            require(self.snapshot() == (original, original_meta),
                    'Source modifiée avant remplacement.')
            os.replace(staged, self.target)
            staged = None
            sync_dir(os.path.dirname(self.target))
            require(self.classify(manifest, original) == 'patched', 'Contrôle après installation échoué.')
            return 'Correctif de test appliqué ; sauvegarde originale vérifiée.'
        except BaseException:
            if published:
                # Restore only when the current content/metadata is recognized.
                # If an unexpected writer intervened, keep the journal intact.
                try:
                    self._restore()
                except Exception as error:
                    print('Restauration automatique impossible : ' + str(error), file=sys.stderr)
            raise
        finally:
            if staged is not None and os.path.lexists(staged):
                os.unlink(staged)
            if not published and os.path.isdir(preparing):
                shutil.rmtree(preparing)

    def restore(self):
        return self.locked(self._restore)

    def _restore(self):
        if not os.path.lexists(self.state):
            self.verify_original(read_file(self.target))
            return 'Déjà d’origine ; aucune sauvegarde active.'
        manifest, original = self.load_state()
        state = self.classify(manifest, original)
        if state == 'patched':
            staged = write_stage(os.path.dirname(self.target), original, manifest['original_meta'])
            try:
                self.lint(staged)
                require(self.classify(manifest, original) == 'patched',
                        'Source modifiée avant restauration.')
                os.replace(staged, self.target)
                sync_dir(os.path.dirname(self.target))
            finally:
                if os.path.lexists(staged):
                    os.unlink(staged)
        require(self.classify(manifest, original) == 'original', 'Restauration non vérifiée.')
        # Only after verified restoration remove the active marker. Retain the
        # root-only archive (not a second active transaction) for audit/recovery.
        archive = os.path.join(self.root, '.mfa-core-restored-' + uuid.uuid4().hex)
        os.rename(self.state, archive)
        sync_dir(self.root)
        return 'Original restauré et vérifié (contenu, droits, propriétaire, métadonnées). Archive : ' + archive


def main():
    parser = argparse.ArgumentParser(description='Gestionnaire du correctif de test MultiFactorAuth (mono-client).')
    parser.add_argument('action', choices=['status', 'apply', 'restore'])
    parser.add_argument('--root', required=True, help='Racine ILIAS (hors public)')
    parser.add_argument('--php', default='php', help='Binaire PHP CLI utilisé pour la syntaxe')
    args = parser.parse_args()
    try:
        require(os.geteuid() == 0, 'Exécuter depuis le dépôt de confiance avec le compte root de maintenance.')
        ancestor = os.path.abspath(args.root)
        while True:
            trusted(ancestor, directory=True)
            parent = os.path.dirname(ancestor)
            if parent == ancestor:
                break
            ancestor = parent
        if args.action != 'status':
            php = shutil.which(args.php)
            require(php is not None, 'PHP CLI introuvable.')
            lint = lambda file: lint_php(file, php)
        else:
            lint = None
        manager = CorePatch(args.root, lint)
        print('ILIAS ' + manager.version + ' — ' + getattr(manager, args.action)())
        return 0
    except (OSError, PatchError, ValueError, KeyError, TypeError) as error:
        print('REFUS : ' + str(error), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
