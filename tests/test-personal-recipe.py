"""Verify the additional personal-settings recipe and reversal on copies."""
import argparse
import pathlib
import tempfile
import json
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'plugin/MultiFactorAuth/maintenance'))
import personal_recipe_102 as personal
import personal_core as maintenance
import enrollment_recipe_102 as previous
from multi_core_patch import MultiCorePatch
from core_patch import PatchError

ARGS = None

class PersonalRecipeTest(unittest.TestCase):
    def test_scoped_forms(self):
        bridge = (ROOT/'plugin/MultiFactorAuth/runtime/personal.php').read_text()
        self.assertIn("$request->getMethod() === 'POST'",bridge)
        self.assertIn("ilSession::clear(self::FORM);",bridge)
        self.assertIn("PersonalAction::consume(",bridge)
        self.assertIn("$limiter->reserve($client,$uid,$now)",bridge)
        self.assertIn("$auth->setAuthenticated(false,$uid)",bridge)
        self.assertIn("ilMfa61Bridge::resume($uid,$epoch)",bridge)
        self.assertIn("getEncoderByName(",bridge)
        self.assertNotIn("->verifyPassword(",bridge)
        self.assertNotIn("$_POST",bridge)
        self.assertNotIn("$posted['uid']",bridge)
        self.assertIn("SYSTEM_ROLE_ID",bridge)
        self.assertIn("$policy === null && !$status['enrolled']",bridge)
        self.assertIn('pattern="[0-9][0-9][0-9][0-9][0-9][0-9]"',bridge)

    def test_five_official_files_and_reversal(self):
        if not (ARGS.root or ARGS.reference_dir):
            self.skipTest('Sources officielles non fournies.')
        specs = personal.recipe(99,'b'*64)
        old = previous.recipe(99,'b'*64)
        self.assertEqual(len(specs),5)
        self.assertEqual([s.path for s in specs[:4]],[s.path for s in old])
        with tempfile.TemporaryDirectory(prefix='mfa-personal-test-') as name:
            root = pathlib.Path(name)
            (root/'ilias_version.php').write_text('const ILIAS_VERSION_NUMERIC = "10.2";\n')
            originals = {}
            for i,spec in enumerate(specs):
                source = pathlib.Path(ARGS.root)/spec.path if ARGS.root else pathlib.Path(ARGS.reference_dir)/pathlib.Path(spec.path).name
                original = source.read_bytes()
                originals[spec.path] = original
                patched = spec.replacement(original)
                if i < 4:
                    self.assertEqual(patched,old[i].replacement(original))
                else:
                    gui = patched.decode()
                    self.assertIn(personal.MARKER,gui)
                    self.assertIn("if ($cmd === 'showMfaSettings')",gui)
                    self.assertIn("ilMfa62Personal::eligible(",gui)
                    self.assertIn("ilMfa62Personal::render(",gui)
                    self.assertIn("getFormAction($this, 'showMfaSettings')",gui)
                    self.assertIn("getLinkTarget($this, 'showMfaSettings')",gui)
                    self.assertNotIn('@EPOCH@',gui)
                    self.assertNotIn('@RESCUE@',gui)
                destination=root/spec.path
                destination.parent.mkdir(parents=True,exist_ok=True)
                destination.write_bytes(original)
            runtime=root/maintenance.RUNTIME
            (runtime/'src').mkdir(parents=True)
            for filename in ['bridge.php','personal.php','src/PersonalAction.php','src/EnrollmentStore.php']:
                (runtime/filename).write_text('<?php // disposable fixture\n')
            mode=maintenance.mode_document(name,specs,99,'b'*64,str(runtime))
            self.assertEqual(mode['schema'],2)
            self.assertEqual(len(mode['patched']),5)
            (runtime/maintenance.MODE_FILE).write_text(json.dumps(mode))
            engine=MultiCorePatch(name,'10.2','personal-test',specs,lambda path: None)
            self.assertEqual(engine.apply(),'applied')
            maintenance.verify_mode(name,specs,99,'b'*64)
            for filename in ['personal.php','src/PersonalAction.php','src/EnrollmentStore.php']:
                file=runtime/filename
                data=file.read_bytes()
                file.write_bytes(data+b'changed')
                with self.assertRaises(PatchError):
                    maintenance.verify_mode(name,specs,99,'b'*64)
                file.write_bytes(data)
            engine.restore()
            self.assertEqual(engine.status(),['original']*5)
            for path,data in originals.items():
                self.assertEqual((root/path).read_bytes(),data)

if __name__ == '__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--root')
    parser.add_argument('--reference-dir')
    ARGS,rest=parser.parse_known_args()
    unittest.main(argv=[sys.argv[0]]+rest,verbosity=2)
