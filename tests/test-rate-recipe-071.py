"""Verify the exact new GUI delta and restoration of 0.7.0 and 0.7.1."""
import argparse
import pathlib
import tempfile
import json
import sys
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'plugin/MultiFactorAuth/maintenance'))
import audit_core as audit
import rate_recipe_102 as rate
import personal_recipe_102 as old
from multi_core_patch import MultiCorePatch
from core_patch import PatchError

ARGS = None

class RateRecipeTest(unittest.TestCase):
    def test_exact_legacy_and_new_round_trip(self):
        if not (ARGS.root or ARGS.reference_dir):
            self.skipTest('Sources officielles non fournies.')
        rescue, epoch = 99, 'b'*64
        before = old.recipe(rescue,epoch)
        after = rate.recipe(rescue,epoch)
        self.assertEqual(len(before),5)
        self.assertEqual([s.path for s in before],[s.path for s in after])
        with tempfile.TemporaryDirectory(prefix='mfa-rate-test-') as name:
            root=pathlib.Path(name)
            (root/'ilias_version.php').write_text('const ILIAS_VERSION_NUMERIC = "10.2";\n')
            originals={}
            for b,a in zip(before,after):
                source=pathlib.Path(ARGS.root)/a.path if ARGS.root else pathlib.Path(ARGS.reference_dir)/pathlib.Path(a.path).name
                original=source.read_bytes()
                originals[a.path]=original
                legacy,new=b.replacement(original),a.replacement(original)
                if a.path==rate.GUI:
                    self.assertNotEqual(legacy,new)
                    self.assertIn(rate.MARKER.encode(),new)
                    self.assertNotIn(rate.MARKER.encode(),legacy)
                    self.assertIn(b'::blockedSeconds($uid,',new)
                    self.assertIn(b"if ($blocked > 0) $token = null;",new)
                    self.assertIn(b'Authentification MFA temporairement',new)
                    self.assertIn(b'Verification expired or unavailable',new)
                else:
                    self.assertEqual(legacy,new)
                p=root/a.path; p.parent.mkdir(parents=True,exist_ok=True); p.write_bytes(original)
            runtime=root/audit.RUNTIME
            (runtime/'src').mkdir(parents=True)
            fixed=['bridge.php','personal.php','src/PersonalAction.php','src/EnrollmentStore.php','src/AuditStore.php']
            newfixed=['src/SqlAttemptGate071.php','src/SqlLoginAttemptLimiter.php','src/LoginChallenge061.php']
            for filename in fixed:
                (runtime/filename).write_text('<?php // disposable fixture\n')
            with mock.patch.object(audit,'lint_php',lambda *args:None):
                # Apply the OLD transaction; restore using the NEW manager.
                original_mode=audit.mode_document(name,before,rescue,epoch,str(runtime))
                self.assertEqual(original_mode['schema'],3)
                (runtime/audit.MODE_FILE).write_text(json.dumps(original_mode))
                legacy=MultiCorePatch(name,'10.2',audit.LEGACY_PREFIX+str(rescue)+'-'+epoch,before,lambda path:None)
                self.assertEqual(legacy.apply(),'applied')
                selected,uid,ep=audit.manager(name,'/usr/bin/php')
                self.assertEqual(selected.bundle_id,legacy.bundle_id)
                audit.verify_mode(name,selected.specs,uid,ep)
                selected.restore()
                self.assertEqual(selected.status(),['original']*5)
                for filename in newfixed:
                    (runtime/filename).write_text('<?php // disposable fixture\n')
                uid,ep=rescue,epoch
                current=MultiCorePatch(name,'10.2',audit.BUNDLE_PREFIX+str(uid)+'-'+ep,after,lambda path:None)
                self.assertTrue(current.bundle_id.startswith(audit.BUNDLE_PREFIX))
                mode=audit.mode_document(name,current.specs,uid,ep,str(runtime))
                self.assertEqual(mode['schema'],4)
                (runtime/audit.MODE_FILE).write_text(json.dumps(mode))
                self.assertEqual(current.apply(),'applied')
                selected,uid,ep=audit.manager(name,'/usr/bin/php')
                self.assertEqual(selected.bundle_id,current.bundle_id)
                audit.verify_mode(name,selected.specs,uid,ep)
                for filename in newfixed:
                    path=runtime/filename
                    data=path.read_bytes(); path.write_bytes(data+b'tampered')
                    with self.assertRaises(PatchError):
                        audit.verify_mode(name,selected.specs,uid,ep)
                    path.write_bytes(data)
                selected.restore()
                self.assertEqual(selected.status(),['original']*5)
                for path,data in originals.items():
                    self.assertEqual((root/path).read_bytes(),data)

    def test_scoped_runtime_and_maintenance(self):
        bridge=(ROOT/'plugin/MultiFactorAuth/runtime/audit_bridge.php').read_text()
        personal=(ROOT/'plugin/MultiFactorAuth/runtime/audit_personal.php').read_text()
        self.assertIn('$gate->run($uid',bridge)
        self.assertLess(bridge.index('$store->finish($ctx, $claim, $state)'),bridge.rindex('$gate->accept($uid)'))
        self.assertLess(bridge.rindex('$gate->accept($uid)'),bridge.index('self::$grant = $ctx;'))
        self.assertIn('self::$grant = null;',bridge)
        self.assertIn("self::journal('login_blocked',$uid)",bridge)
        self.assertIn('$gate->run($uid',personal)
        self.assertIn('$gate->reserve($client,$uid,$now)',personal)
        self.assertLess(personal.index('$store->personalRenew('),personal.rindex('$gate->accept($uid)'))
        self.assertLess(personal.rindex('$gate->accept($uid)'),personal.index("header('Location: login.php'"))
        self.assertNotIn('new SqlLoginAttemptLimiter',personal)
        deploy=(ROOT/'tools/mfa-lifecycle.py').read_text()
        self.assertLess(deploy.index('tests/test-rate-limit-native-mariadb.php'),deploy.index("command(['systemctl','stop']"))
        self.assertIn("result['db_version']==7",deploy)

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--root')
    parser.add_argument('--reference-dir')
    ARGS,rest=parser.parse_known_args()
    unittest.main(argv=[sys.argv[0]]+rest,verbosity=2)
