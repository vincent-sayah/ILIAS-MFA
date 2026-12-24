"""Development-only multi-file transaction engine for a future closed recipe.

No CLI or arbitrary patch-file loading is provided. The caller must supply
a compiled-in, version-qualified recipe and must run in a maintenance window.
The 0.4.0 probe manager remains unchanged.
"""
import json
import os
import re
import shutil
import sys
import tempfile
import time
import uuid

from core_patch import (CorePatch, PatchError, STATE, git_blob, sha, metadata,
                        read_file, require, sync_dir, trusted, write_stage)


class PatchSpec:
    def __init__(self, path, original_git, original_sha, transform):
        require(isinstance(path, str) and path.startswith('components/ILIAS/')
                and path.endswith('.php')
                and re.fullmatch(r'[A-Za-z0-9._/-]+', path) is not None
                and all(part not in ('', '.', '..') for part in path.split('/')),
                'Invalid recipe path.')
        require(re.fullmatch(r'[0-9a-f]{40}', original_git) is not None
                and re.fullmatch(r'[0-9a-f]{64}', original_sha) is not None,
                'Invalid recipe fingerprints.')
        self.path = path
        self.original_git = original_git
        self.original_sha = original_sha
        self.transform = transform

    def replacement(self, original):
        require(git_blob(original) == self.original_git and sha(original) == self.original_sha,
                'Source hors référence officielle : ' + self.path)
        patched = self.transform(original)
        require(isinstance(patched, bytes) and patched != original,
                'Recipe produced no valid change : ' + self.path)
        return patched


class MultiCorePatch:
    def __init__(self, root, version, bundle_id, specs, lint):
        self.root = os.path.abspath(root)
        require(self.root == os.path.realpath(self.root), 'Racine avec lien symbolique.')
        trusted(self.root, directory=True)
        require(version in ('10.2', '10.12'), 'Version non qualifiée.')
        self.version = version
        self.bundle_id = bundle_id
        self.specs = list(specs)
        require(isinstance(bundle_id, str) and re.fullmatch(r'[A-Za-z0-9._-]{1,128}', bundle_id)
                and len(self.specs) >= 2 and len({s.path for s in self.specs}) == len(self.specs),
                'Recette multi-fichiers invalide.')
        self.lint = lint
        self.state = os.path.join(self.root, STATE)
        self.check_version()
        self.targets = []
        for spec in self.specs:
            parent = self.root
            for part in spec.path.split('/')[:-1]:
                parent = os.path.join(parent, part)
                trusted(parent, directory=True)
            target = os.path.join(self.root, spec.path)
            trusted(target)
            self.targets.append(target)

    def check_version(self):
        value = read_file(os.path.join(self.root, 'ilias_version.php'))
        versions = re.findall(rb'^\s*const\s+ILIAS_VERSION_NUMERIC\s*=\s*"([^"]+)"\s*;', value, re.M)
        require(versions == [self.version.encode('ascii')], 'Version du cœur modifiée.')

    @staticmethod
    def snapshot(target):
        return read_file(target), metadata(target)

    @staticmethod
    def backup_path(directory, index):
        return os.path.join(directory, 'original-' + str(index).zfill(3) + '.bak')

    def load(self):
        self.check_version()
        trusted(self.state, directory=True, private=True)
        file = os.path.join(self.state, 'manifest.json')
        trusted(file, private=True)
        manifest = json.loads(read_file(file).decode('utf-8'))
        require(isinstance(manifest, dict) and manifest.get('schema') == 2
                and manifest.get('root') == self.root
                and manifest.get('version') == self.version
                and manifest.get('bundle') == self.bundle_id
                and isinstance(manifest.get('entries'), list)
                and len(manifest['entries']) == len(self.specs),
                'Manifeste multi-fichiers incompatible ou incomplet.')
        items = []
        for i, spec in enumerate(self.specs):
            entry = manifest['entries'][i]
            require(isinstance(entry, dict) and entry.get('target') == spec.path,
                    'Chemin du manifeste incohérent.')
            backup = self.backup_path(self.state, i)
            original = read_file(backup)
            patched = spec.replacement(original)
            require(entry.get('original_sha256') == sha(original)
                    and entry.get('patched_sha256') == sha(patched)
                    and entry.get('original_meta') == metadata(backup),
                    'Sauvegarde/empreinte corrompue : ' + spec.path)
            patch_meta = entry.get('patched_meta')
            require(isinstance(patch_meta, dict) and type(patch_meta.get('mtime_ns')) is int,
                    'Métadonnées du correctif invalides.')
            test_meta = dict(entry['original_meta'])
            test_meta['mtime_ns'] = patch_meta['mtime_ns']
            require(test_meta == patch_meta, 'Métadonnées du correctif incohérentes.')
            items.append((entry, original, patched))
        return items

    def classify(self, items):
        states = []
        for target, (entry, original, patched) in zip(self.targets, items):
            data, meta = self.snapshot(target)
            if data == original and meta == entry['original_meta']:
                states.append('original')
            elif data == patched and meta == entry['patched_meta']:
                states.append('patched')
            else:
                raise PatchError('Conflit : ' + entry['target'] + ' ; aucune restauration aveugle.')
        return states

    def status(self):
        self.check_version()
        if not os.path.lexists(self.state):
            for spec, target in zip(self.specs, self.targets):
                spec.replacement(read_file(target))
            return ['original'] * len(self.specs)
        return self.classify(self.load())

    def apply(self):
        return CorePatch.locked(self, self._apply)

    def _apply(self):
        self.check_version()
        if os.path.lexists(self.state):
            require(all(s == 'patched' for s in self.classify(self.load())),
                    'Transaction mixte : restaurer avant une nouvelle application.')
            return 'already-applied'
        preparing = tempfile.mkdtemp(prefix='.mfa-core-preparing-', dir=self.root)
        items = []
        staged = []
        published = False
        try:
            # Lint every candidate and back up every original before making
            # any change to the live code or publishing a transaction.
            for i, (spec, target) in enumerate(zip(self.specs, self.targets)):
                original, meta = self.snapshot(target)
                patched = spec.replacement(original)
                patched_meta = dict(meta)
                patched_meta['mtime_ns'] = int(time.time()) * 1000000000
                if patched_meta['mtime_ns'] == meta['mtime_ns']:
                    patched_meta['mtime_ns'] += 1000000000
                backup = write_stage(preparing, original, meta)
                os.replace(backup, self.backup_path(preparing, i))
                candidate = write_stage(os.path.dirname(target), patched, patched_meta)
                staged.append(candidate)
                self.lint(candidate)
                entry = {'target': spec.path, 'original_sha256': sha(original),
                         'patched_sha256': sha(patched), 'original_meta': meta,
                         'patched_meta': patched_meta}
                items.append((entry, original, patched))
            manifest = {'schema': 2, 'root': self.root, 'version': self.version,
                        'bundle': self.bundle_id, 'entries': [item[0] for item in items]}
            path = os.path.join(preparing, 'manifest.json')
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as file:
                json.dump(manifest, file, sort_keys=True, indent=2)
                file.write('\n')
                file.flush()
                os.fsync(file.fileno())
            sync_dir(preparing)
            require(self.classify(items) == ['original'] * len(items), 'Source changée pendant la préparation.')
            self.check_version()
            os.rename(preparing, self.state)
            published = True
            sync_dir(self.root)
            for i, target in enumerate(self.targets):
                entry, original, _ = items[i]
                require(self.snapshot(target) == (original, entry['original_meta']),
                        'Source changée avant remplacement.')
                self.replace_target(staged[i], target)
            require(self.classify(items) == ['patched'] * len(items), 'Contrôle final échoué.')
            return 'applied'
        except BaseException:
            if published:
                # A partially applied bundle is recognisable. Restore it
                # only if EVERY current file matches its journal.
                try:
                    self._restore()
                except Exception as error:
                    # Keep the protected journal and back-ups for recovery.
                    print('Retour arrière incomplet : ' + str(error), file=sys.stderr)
            raise
        finally:
            for path in staged:
                if os.path.lexists(path):
                    os.unlink(path)
            if not published and os.path.isdir(preparing):
                shutil.rmtree(preparing)

    def replace_target(self, staged, target):
        os.replace(staged, target)
        sync_dir(os.path.dirname(target))

    def restore(self):
        return CorePatch.locked(self, self._restore)

    def _restore(self):
        self.check_version()
        if not os.path.lexists(self.state):
            require(self.status() == ['original'] * len(self.specs), 'État non reconnu.')
            return 'already-original'
        items = self.load()
        states = self.classify(items)
        # No writes if any unexpected source or backup is found. Lint all
        # originals to be restored before beginning the restoration.
        staged = {}
        try:
            for i, state in enumerate(states):
                if state == 'patched':
                    entry, original, _ = items[i]
                    candidate = write_stage(os.path.dirname(self.targets[i]), original,
                                            entry['original_meta'])
                    staged[i] = candidate
                    self.lint(candidate)
            require(self.classify(items) == states, 'Source changée durant la préparation.')
            self.check_version()
            for i, path in staged.items():
                entry, _, patched = items[i]
                require(self.snapshot(self.targets[i]) == (patched, entry['patched_meta']),
                        'Source changée avant restauration.')
                self.replace_target(path, self.targets[i])
            require(self.classify(items) == ['original'] * len(items), 'Restauration incomplète.')
            archive = os.path.join(self.root, '.mfa-core-restored-' + uuid.uuid4().hex)
            os.rename(self.state, archive)
            sync_dir(self.root)
            return archive
        finally:
            for path in staged.values():
                if os.path.lexists(path):
                    os.unlink(path)
