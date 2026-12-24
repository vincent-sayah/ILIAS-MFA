#!/usr/bin/env python3
"""Offline tests for the development-only multi-file transaction engine."""
import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] /
                       'plugin/MultiFactorAuth/maintenance'))
import core_patch as core
from multi_core_patch import MultiCorePatch, PatchSpec


class MultiCoreTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.version = self.root / 'ilias_version.php'
        self.version.write_text('const ILIAS_VERSION_NUMERIC = "10.2";\n')
        self.specs = []
        self.originals = []
        self.files = []
        self.metadata = []
        for i in range(3):
            relative = 'components/ILIAS/Authentication/classes/probe' + str(i) + '.php'
            data = b'<?php\n// disposable original ' + str(i).encode('ascii') + b'\n'
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(0o640)
            os.utime(str(path), ns=(1600000000000000000, 1600000000000000000))
            try:
                os.setxattr(str(path), 'user.mfa-fixture', b'metadata')
            except OSError:
                pass
            self.files.append(path)
            self.originals.append(data)
            self.metadata.append(core.metadata(str(path)))
            self.specs.append(PatchSpec(relative, core.git_blob(data), core.sha(data),
                                        lambda original: original + b'// test patch\n'))
        self.state = self.root / core.STATE
        self.lint = mock.Mock()
        self.manager = MultiCorePatch(str(self.root), '10.2', 'test-bundle', self.specs, self.lint)

    def verify_originals(self):
        self.assertEqual([p.read_bytes() for p in self.files], self.originals)
        self.assertEqual([core.metadata(str(p)) for p in self.files], self.metadata)

    def test_roundtrip(self):
        self.assertEqual(self.manager.status(), ['original'] * 3)
        self.assertFalse((self.root / core.LOCK).exists())
        self.assertEqual(self.manager.apply(), 'applied')
        self.assertEqual(self.manager.status(), ['patched'] * 3)
        self.assertEqual(self.lint.call_count, 3)
        manifest = (self.state / 'manifest.json').read_bytes()
        self.assertEqual(self.manager.apply(), 'already-applied')
        self.assertEqual((self.state / 'manifest.json').read_bytes(), manifest)
        self.assertEqual(self.lint.call_count, 3)
        archive = self.manager.restore()
        self.assertTrue(pathlib.Path(archive).is_dir())
        self.assertEqual(self.lint.call_count, 6)
        self.verify_originals()
        self.assertFalse(self.state.exists())
        self.assertEqual(self.manager.restore(), 'already-original')

    def test_lint_failure_late(self):
        self.lint.side_effect = [None, None, core.PatchError('invalid syntax')]
        with self.assertRaises(core.PatchError):
            self.manager.apply()
        self.verify_originals()
        self.assertFalse(self.state.exists())

    def test_unexpected_original_no_writes(self):
        self.files[2].write_bytes(b'<?php\n// modified independently\n')
        with self.assertRaises(core.PatchError):
            self.manager.apply()
        self.assertFalse(self.state.exists())
        self.assertEqual(self.files[0].read_bytes(), self.originals[0])
        self.assertEqual(self.files[1].read_bytes(), self.originals[1])

    def test_failure_after_first_replacement_rolls_back(self):
        replace = self.manager.replace_target
        calls = [0]

        def failing(staged, target):
            calls[0] += 1
            replace(staged, target)
            if calls[0] == 1:
                raise core.PatchError('simulated crash after first replacement')

        with mock.patch.object(self.manager, 'replace_target', side_effect=failing):
            with self.assertRaises(core.PatchError):
                self.manager.apply()
        self.verify_originals()
        self.assertFalse(self.state.exists())

    def simulate_interrupted_restore(self):
        self.manager.apply()
        items = self.manager.load()
        # Emulate an interruption after only one original was restored,
        # without archiving the journal.
        entry, original, _ = items[0]
        candidate = core.write_stage(str(self.files[0].parent), original, entry['original_meta'])
        os.replace(candidate, str(self.files[0]))

    def test_recover_mixed_state(self):
        self.simulate_interrupted_restore()
        self.assertEqual(self.manager.status(), ['original', 'patched', 'patched'])
        with self.assertRaises(core.PatchError):
            self.manager.apply()
        self.manager.restore()
        self.verify_originals()
        self.assertFalse(self.state.exists())

    def test_interrupted_restore_can_be_resumed(self):
        self.manager.apply()
        replace = self.manager.replace_target
        calls = [0]

        def failing(staged, target):
            calls[0] += 1
            replace(staged, target)
            if calls[0] == 1:
                raise core.PatchError('simulated restoration interruption')

        with mock.patch.object(self.manager, 'replace_target', side_effect=failing):
            with self.assertRaises(core.PatchError):
                self.manager.restore()
        self.assertTrue(self.state.exists())
        self.assertEqual(self.manager.status(), ['original', 'patched', 'patched'])
        self.manager.restore()
        self.verify_originals()

    def test_conflict_blocks_every_restoration(self):
        self.manager.apply()
        self.files[2].write_bytes(b'<?php\n// external modification\n')
        before = [p.read_bytes() for p in self.files]
        with self.assertRaises(core.PatchError):
            self.manager.restore()
        self.assertEqual([p.read_bytes() for p in self.files], before)
        self.assertTrue(self.state.exists())

    def test_corrupt_backup_blocks_every_restoration(self):
        self.manager.apply()
        (self.state / 'original-002.bak').write_bytes(b'corrupt')
        before = [p.read_bytes() for p in self.files]
        with self.assertRaises(core.PatchError):
            self.manager.restore()
        self.assertEqual([p.read_bytes() for p in self.files], before)
        self.assertTrue(self.state.exists())

    def test_restore_lint_failure_blocks_every_restoration(self):
        self.manager.apply()
        before = [p.read_bytes() for p in self.files]
        self.lint.side_effect = [None, None, core.PatchError('invalid syntax')]
        with self.assertRaises(core.PatchError):
            self.manager.restore()
        self.assertEqual([p.read_bytes() for p in self.files], before)
        self.assertTrue(self.state.exists())

    def test_version_change_refused(self):
        self.manager.apply()
        self.version.write_text('const ILIAS_VERSION_NUMERIC = "10.12";\n')
        with self.assertRaises(core.PatchError):
            self.manager.restore()
        self.assertTrue(self.state.exists())

    def test_other_recipe_refused(self):
        self.manager.apply()
        manager = MultiCorePatch(str(self.root), '10.2', 'wrong-bundle', self.specs, self.lint)
        with self.assertRaises(core.PatchError):
            manager.restore()

    def test_old_probe_journal_refused(self):
        self.state.mkdir(mode=0o700)
        manifest = self.state / 'manifest.json'
        manifest.write_text('{"schema": 1}')
        manifest.chmod(0o600)
        with self.assertRaises(core.PatchError):
            self.manager.restore()

    def test_lock_excludes_other_operation(self):
        with self.assertRaises(BlockingIOError):
            core.CorePatch.locked(self.manager, self.manager.apply)

    def test_duplicate_or_traversal_recipe_refused(self):
        with self.assertRaises(core.PatchError):
            MultiCorePatch(str(self.root), '10.2', 'test-bundle', [self.specs[0]] * 2, self.lint)
        with self.assertRaises(core.PatchError):
            PatchSpec('components/ILIAS/../outside.php', '0' * 40, '0' * 64, lambda data: data)


if __name__ == '__main__':
    unittest.main(verbosity=2)
