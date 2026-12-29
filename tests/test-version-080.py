"""Exact versions, native changes and byte/metadata restoration on disposable copies."""
import argparse
import json
import pathlib
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO/'plugin/MultiFactorAuth/maintenance'))
import audit_core as audit
from core_patch import PatchError, metadata
import rate_recipe_102 as rate
import rate_recipe_1012 as rate1012

ARGS = None
UID = 99
EPOCH = 'c'*64


class VersionTest(unittest.TestCase):
    def fixture(self):
        tmp = tempfile.TemporaryDirectory(prefix='mfa-version-080-')
        self.addCleanup(tmp.cleanup)
        return pathlib.Path(tmp.name)

    def version(self, root, value):
        (root/'ilias_version.php').write_text('const ILIAS_VERSION_NUMERIC = "'+value+'";\n')

    def test_exact_version_selection(self):
        root = self.fixture()
        for version, prefix in [('10.2', audit.BUNDLE_100_102), ('10.12', audit.BUNDLE_100_1012)]:
            self.version(root, version)
            self.assertEqual(audit.core_version(str(root)), version)
            self.assertEqual(audit.config(str(root))[0], prefix)
            self.assertEqual(audit.config(str(root), UID, new=True)[0], prefix)
        for version in ('10.1', '10.3', '10.11', '10.12.1', '11.0', '10.20'):
            self.version(root, version)
            with self.assertRaises(PatchError): audit.config(str(root))
        self.version(root, '10.2')
        with (root/'ilias_version.php').open('a') as f:
            f.write('const ILIAS_VERSION_NUMERIC = "10.12";\n')
        with self.assertRaises(PatchError): audit.core_version(str(root))

    def test_manifest_cannot_cross_versions(self):
        root = self.fixture()
        state = root/audit.STATE
        state.mkdir(mode=0o700)
        manifest=state/'manifest.json'
        for version, prefix in [('10.2',audit.LEGACY_PREFIX),('10.2',audit.BUNDLE_PREFIX),('10.12',audit.BUNDLE_1012),('10.2',audit.BUNDLE_100_102),('10.12',audit.BUNDLE_100_1012)]:
            self.version(root, version)
            manifest.write_text(json.dumps({'schema':2,'version':version,'bundle':prefix+str(UID)+'-'+EPOCH}))
            manifest.chmod(0o600)
            self.assertEqual(audit.config(str(root)),(prefix,UID,EPOCH))
            self.version(root, '10.12' if version=='10.2' else '10.2')
            with self.assertRaises(PatchError): audit.config(str(root))

    def test_distinct_references(self):
        old={s.path:s for s in rate.recipe(UID,EPOCH)}
        new={s.path:s for s in rate1012.recipe(UID,EPOCH)}
        self.assertEqual(set(old),set(new))
        self.assertEqual(len(old),5)
        changed={p for p in old if old[p].original_git!=new[p].original_git}
        self.assertEqual(changed,{rate1012.base.previous.SESSION,rate1012.base.previous.FRONTEND,rate.GUI})
        self.assertEqual(changed,{p for p in old if old[p].original_sha!=new[p].original_sha})

    def test_official_roundtrip(self):
        if not ARGS.root:
            self.skipTest('Fournir au moins une racine officielle non corrigée.')
        for source in ARGS.root:
            with self.subTest(source=source):
                root=self.fixture()
                # The input is read only; all maintenance operations are on root.
                (root/'ilias_version.php').write_bytes((pathlib.Path(source)/'ilias_version.php').read_bytes())
                version=audit.core_version(str(root))
                specs=audit.latest_recipe(version,UID,EPOCH)
                original={}; meta={}; patched={}
                for spec in specs:
                    data=(pathlib.Path(source)/spec.path).read_bytes()
                    p=root/spec.path; p.parent.mkdir(parents=True,exist_ok=True); p.write_bytes(data); p.chmod(0o640)
                    original[spec.path]=data; meta[spec.path]=metadata(str(p)); patched[spec.path]=spec.replacement(data)
                    with self.assertRaises(PatchError): spec.replacement(data+b'\n// changed\n')
                if version=='10.2':
                    self.assertEqual(patched,{s.path:s.replacement(original[s.path]) for s in rate.recipe(UID,EPOCH)})
                else:
                    other={s.path:s for s in rate.recipe(UID,EPOCH)}
                    for spec in specs:
                        if spec.original_git!=other[spec.path].original_git:
                            with self.assertRaises(PatchError): other[spec.path].replacement(original[spec.path])
                    session=patched[rate1012.base.previous.SESSION]
                    frontend=patched[rate1012.base.previous.FRONTEND]
                    gui=patched[rate.GUI]
                    for anchor in (b'function isFullyAuthenticated()',b'function isAnonymouslyAuthenticated()'):
                        self.assertIn(anchor,session)
                    for anchor in (b'$profile_incomplete || $has_login_attempts',b'Mantis #47987'):
                        self.assertIn(anchor,frontend)
                    for anchor in (b'doLTIAuthentication',b'Redirect URL not allowed',b'blockedSeconds($uid,'):
                        self.assertIn(anchor,gui)
                    self.assertLess(frontend.index(b'ilMfa61Bridge::hasGrant'),frontend.index(b'$has_login_attempts ='))
                manager, uid, epoch=audit.manager(str(root),'/usr/bin/php',UID,new=True)
                manager.lint=lambda path: None
                self.assertEqual(manager.version,version)
                self.assertEqual(manager.status(),['original']*5)
                runtime=root/audit.RUNTIME; (runtime/'src').mkdir(parents=True)
                for rel in ('bridge.php','personal.php','src/PersonalAction.php','src/EnrollmentStore.php','src/AuditStore.php',
                            'src/SqlAttemptGate071.php','src/SqlLoginAttemptLimiter.php','src/LoginChallenge061.php'):
                    (runtime/rel).write_text('<?php // disposable fixture\n')
                mode=audit.mode_document(str(root),manager.specs,uid,epoch,str(runtime),integrity=True)
                self.assertEqual(mode['schema'],5)
                (runtime/audit.MODE_FILE).write_text(json.dumps(mode))
                self.assertEqual(manager.apply(),'applied')
                self.assertEqual(manager.status(),['patched']*5)
                recovered, uid2, epoch2=audit.manager(str(root),'/usr/bin/php')
                recovered.lint=lambda path: None
                self.assertEqual((uid2,epoch2),(uid,epoch))
                audit.verify_mode(str(root),recovered.specs,uid2,epoch2)
                extra=runtime/'vendor-extra.php'
                extra.write_text('<?php // unexpected')
                with self.assertRaises(PatchError): audit.verify_mode(str(root),recovered.specs,uid2,epoch2)
                extra.unlink()
                (runtime/audit.MODE_FILE).write_text(json.dumps(audit.mode_document(str(root),recovered.specs,uid2,epoch2,str(runtime),originals=False)))
                with self.assertRaises(PatchError): audit.verify_mode(str(root),recovered.specs,uid2,epoch2)
                (runtime/audit.MODE_FILE).write_text(json.dumps(mode))
                before=(root/'ilias_version.php').read_bytes()
                self.version(root,'10.12' if version=='10.2' else '10.2')
                with self.assertRaises(PatchError): audit.manager(str(root),'/usr/bin/php')
                with self.assertRaises(PatchError): recovered.restore()
                (root/'ilias_version.php').write_bytes(before)
                recovered.restore()
                self.assertEqual(recovered.status(),['original']*5)
                self.assertEqual({p:(root/p).read_bytes() for p in original},original)
                self.assertEqual({p:metadata(str(root/p)) for p in original},meta)


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--root',action='append',default=[])
    ARGS, rest=parser.parse_known_args()
    unittest.main(argv=[sys.argv[0]]+rest,verbosity=2)
