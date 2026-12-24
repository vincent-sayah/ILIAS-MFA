#!/usr/bin/env python3
"""Offline transaction tests. PHP lint is mocked, not claimed as executed.

Use --reference-file with an unmodified official file to additionally verify
the production Git fingerprint and actual probe/restore round-trip.
"""
import argparse
import importlib.util
import os
import pathlib
import tempfile
import unittest
from unittest import mock
import sys

sys.dont_write_bytecode = True
FILE = pathlib.Path(__file__).resolve().parents[1] / 'plugin/MultiFactorAuth/maintenance/core_patch.py'
spec = importlib.util.spec_from_file_location('core_patch', str(FILE))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

FIXTURE = b"<?php\n\n// disposable test source\nreturn true;\n"
official = None
php_bin = None


class CoreTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.version = self.root / 'ilias_version.php'
        self.version.write_text('const ILIAS_VERSION_NUMERIC = "10.2";\n')
        (self.root / 'public').mkdir()
        self.target = self.root / m.TARGET
        self.target.parent.mkdir(parents=True)
        self.target.write_bytes(FIXTURE)
        self.target.chmod(0o640)
        os.utime(str(self.target), ns=(1600000000000000000, 1600000000000000000))
        try:
            os.setxattr(str(self.target), 'user.mfa-test', b'preserve me')
        except OSError:
            pass
        self.original_meta = m.metadata(str(self.target))
        self.state = self.root / m.STATE
        self.refs = mock.patch.dict(m.REFERENCES, {'10.2': (m.git_blob(FIXTURE), m.sha(FIXTURE)),
                                                  '10.12': (m.git_blob(FIXTURE), m.sha(FIXTURE))})
        self.refs.start()
        self.addCleanup(self.refs.stop)
        self.lint = mock.Mock()

    def manager(self):
        return m.CorePatch(str(self.root), self.lint)

    def test_round_trip_idempotency_metadata(self):
        core = self.manager()
        self.assertIn('original', core.status())
        self.assertFalse((self.root / m.LOCK).exists())
        core.apply()
        self.assertEqual(self.target.read_bytes(), m.probe(FIXTURE))
        self.assertEqual(self.lint.call_count, 1)
        self.assertEqual((self.state / 'original.bak').read_bytes(), FIXTURE)
        manifest = (self.state / 'manifest.json').read_bytes()
        core.apply()
        self.assertEqual((self.state / 'manifest.json').read_bytes(), manifest)
        self.assertEqual(self.lint.call_count, 1)
        core.restore()
        self.assertEqual(self.target.read_bytes(), FIXTURE)
        self.assertEqual(m.metadata(str(self.target)), self.original_meta)
        self.assertFalse(self.state.exists())
        self.assertEqual(self.lint.call_count, 2)
        archives = list(self.root.glob('.mfa-core-restored-*'))
        self.assertEqual(len(archives), 1)
        self.assertEqual((archives[0] / 'original.bak').read_bytes(), FIXTURE)
        core.restore()
        self.assertEqual(len(list(self.root.glob('.mfa-core-restored-*'))), 1)

    def test_second_supported_version(self):
        self.version.write_text('const ILIAS_VERSION_NUMERIC = "10.12";\n')
        self.manager().apply()
        self.manager().restore()
        self.assertEqual(self.target.read_bytes(), FIXTURE)

    def test_wrong_version(self):
        self.version.write_text('const ILIAS_VERSION_NUMERIC = "10.11";\n')
        with self.assertRaises(m.PatchError):
            self.manager()

    def test_preexisting_change(self):
        self.target.write_bytes(FIXTURE + b'// another change\n')
        with self.assertRaises(m.PatchError):
            self.manager().apply()
        self.assertFalse(self.state.exists())

    def test_changed_after_apply(self):
        core = self.manager()
        core.apply()
        data = m.probe(FIXTURE) + b'// unexpected\n'
        self.target.write_bytes(data)
        with self.assertRaises(m.PatchError):
            core.restore()
        self.assertEqual(self.target.read_bytes(), data)
        self.assertTrue(self.state.exists())

    def test_metadata_conflict(self):
        core = self.manager()
        core.apply()
        self.target.chmod(0o644)
        with self.assertRaises(m.PatchError):
            core.restore()
        self.assertEqual(self.target.stat().st_mode & 0o777, 0o644)
        self.assertTrue(self.state.exists())

    def test_backup_damage(self):
        core = self.manager()
        core.apply()
        (self.state / 'original.bak').write_bytes(b'damaged')
        with self.assertRaises(m.PatchError):
            core.restore()
        self.assertEqual(self.target.read_bytes(), m.probe(FIXTURE))

    def test_wrong_version_restore(self):
        self.manager().apply()
        self.version.write_text('const ILIAS_VERSION_NUMERIC = "10.12";\n')
        with self.assertRaises(m.PatchError):
            self.manager().restore()
        self.assertTrue(self.state.exists())

    def test_symlink_and_hardlink_rejected(self):
        other = self.root / 'other.php'
        self.target.rename(other)
        self.target.symlink_to(other)
        with self.assertRaises(m.PatchError):
            self.manager()
        self.target.unlink()
        os.link(str(other), str(self.target))
        with self.assertRaises(m.PatchError):
            self.manager()

    def test_write_permissions(self):
        self.target.chmod(0o666)
        with self.assertRaises(m.PatchError):
            self.manager()

    def test_lint_failure_no_core_change(self):
        self.lint.side_effect = m.PatchError('test failed lint')
        with self.assertRaises(m.PatchError):
            self.manager().apply()
        self.assertEqual(self.target.read_bytes(), FIXTURE)
        self.assertFalse(self.state.exists())

    def test_restore_failure_preserves_backup(self):
        core = self.manager()
        core.apply()
        self.lint.side_effect = m.PatchError('test failed lint')
        with self.assertRaises(m.PatchError):
            core.restore()
        self.assertEqual(self.target.read_bytes(), m.probe(FIXTURE))
        self.assertTrue(self.state.exists())

    def test_resume_after_original_already_restored(self):
        core = self.manager()
        core.apply()
        staged = m.write_stage(str(self.target.parent), FIXTURE, self.original_meta)
        os.replace(staged, str(self.target))
        self.assertIn('clôturer', core.status())
        core.restore()
        self.assertFalse(self.state.exists())

    def test_recover_after_post_replace_error(self):
        core = self.manager()
        classify = core.classify
        calls = [0]

        def fail_once(*args):
            calls[0] += 1
            if calls[0] == 1:
                raise m.PatchError('simulated post-replace failure')
            return classify(*args)

        with mock.patch.object(core, 'classify', side_effect=fail_once):
            with self.assertRaises(m.PatchError):
                core.apply()
        self.assertEqual(self.target.read_bytes(), FIXTURE)
        self.assertEqual(m.metadata(str(self.target)), self.original_meta)
        self.assertFalse(self.state.exists())

    def test_lock(self):
        core = self.manager()
        with self.assertRaises(BlockingIOError):
            core.locked(core.apply)
        self.assertEqual(self.target.read_bytes(), FIXTURE)

    def test_missing_state_for_modified_source(self):
        self.target.write_bytes(m.probe(FIXTURE))
        with self.assertRaises(m.PatchError):
            self.manager().restore()

    def test_state_symlink_rejected(self):
        self.state.symlink_to(self.root / 'public')
        with self.assertRaises(m.PatchError):
            self.manager().apply()

    def test_reference_file(self):
        if official is None:
            self.skipTest('Reference officielle facultative')
        self.refs.stop()
        try:
            self.target.write_bytes(official)
            if php_bin:
                self.lint.side_effect = lambda path: m.lint_php(path, php_bin)
            for version in ('10.2', '10.12'):
                self.version.write_text('const ILIAS_VERSION_NUMERIC = "{}";\n'.format(version))
                core = self.manager()
                self.assertIn('original', core.status())
                core.apply()
                core.restore()
                self.assertEqual(self.target.read_bytes(), official)
        finally:
            self.refs.start()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--reference-file')
    parser.add_argument('--php', help='Real PHP CLI lint for the reference-file round trip')
    args = parser.parse_args()
    php_bin = args.php
    if args.reference_file:
        official = pathlib.Path(args.reference_file).read_bytes()
    unittest.main(argv=[sys.argv[0]], verbosity=2)
