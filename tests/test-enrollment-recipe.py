"""Static and official-source checks of the individual policy recipe.
No PHP, DB account or ILIAS installation changes: all patch writes on copies.
"""
import argparse
import hashlib
import json
import pathlib
import re
import tempfile
import unittest
from unittest import mock
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'plugin/MultiFactorAuth/maintenance'))
from core_patch import PatchError
from multi_core_patch import MultiCorePatch
import enrollment_recipe_102 as policy
import enrollment_core as maintenance
import login_recipe_102 as legacy

ARGS = None


class PolicyRecipeTest(unittest.TestCase):
    def test_exact_references_and_parameters(self):
        self.assertEqual(policy.REFERENCES, legacy.REFERENCES)
        for uid in (0, -1, 2147483648, '99', True):
            with self.assertRaises(PatchError):
                policy.recipe(uid, 'a' * 64)
        with self.assertRaises(PatchError):
            policy.recipe(99, 'not-an-epoch')

    def test_bridge_has_live_revision_and_session_identity(self):
        bridge = (ROOT / 'plugin/MultiFactorAuth/runtime/enrollment_bridge.php').read_text()
        self.assertIn('EnrollmentStore', bridge)
        self.assertIn("$policy['revision'], $policy['setup']", bridge)
        self.assertIn("($policy['required'] ?? false) !== true", bridge)
        self.assertEqual(bridge.count('self::pendingUser() !== $uid'), 3)
        self.assertIn('ilSession::set(self::PENDING, $uid)', bridge)
        self.assertIn("throw new RuntimeException('MFA policy unavailable.')", bridge)
        self.assertNotIn('$_POST', bridge)

    def test_db_preflight_refuses_ineligible_and_bad_states(self):
        for result in ('2\n4\n2\n0\n2\n0\n', '2\n4\n2\n1\n0\n0\n', '2\n4\n2\n1\n2\n1\n',
                       '2\n4\n1\n1\n2\n0\n', '1\n4\n2\n1\n2\n0\n', '2\n3\n2\n1\n2\n0\n', 'garbage\n'):
            with mock.patch.object(maintenance.shutil,'which',return_value='/usr/bin/mysql'), \
                    mock.patch.object(maintenance.subprocess,'run') as run:
                run.return_value.returncode = 0
                run.return_value.stdout = result
                with self.assertRaises(PatchError):
                    maintenance.database_preflight('ilias',99)
        with mock.patch.object(maintenance.shutil,'which',return_value='/usr/bin/mysql'), \
                mock.patch.object(maintenance.subprocess,'run') as run:
            run.return_value.returncode = 1
            with self.assertRaises(PatchError):
                maintenance.database_preflight('ilias',99)
            run.return_value.returncode = 0
            run.return_value.stdout = '2\n4\n2\n1\n2\n0\n'
            maintenance.database_preflight('ilias',99)
            args = run.call_args[0][0]
            self.assertIn('--database', args)
            self.assertEqual(args[-1].count('SELECT COUNT(*) FROM'), 6)
            self.assertNotRegex(args[-1], r'\b(UPDATE|DELETE|INSERT|CREATE|DROP|ALTER)\b')
            self.assertIn("system_role_id", args[-1])
            self.assertIn("anonymous_user_id", args[-1])
            self.assertIn("u.usr_id=99", args[-1])
        with self.assertRaises(PatchError):
            maintenance.database_preflight('ilias;DROP',99)

    def test_html_totp_pattern_in_generated_login(self):
        # The admin GUI no longer accepts a TOTP. Verify the actual generated
        # ILIAS login form, not merely a string in the recipe or removed GUI.
        if not (ARGS.root or ARGS.reference_dir):
            self.skipTest('Sources officielles non fournies.')
        spec = next(spec for spec in policy.recipe(99,'b'*64) if spec.path == policy.GUI)
        source = pathlib.Path(ARGS.root)/spec.path if ARGS.root else pathlib.Path(ARGS.reference_dir)/pathlib.Path(spec.path).name
        generated = spec.replacement(source.read_bytes()).decode()
        show = generated.split('private function mfa10Show(bool $failed = false): void',1)[1]
        show = show.split('private function showLoginForm(',1)[0]
        self.assertIn('id="mfa10_code" name="mfa10_code" type="text"', show)
        match = re.search(
            r"""\$setup !== null \? ' inputmode="numeric" autocomplete="one-time-code" maxlength="6" pattern="([^"]+)"'\s*: ' autocomplete="one-time-code" maxlength="32"'""",
            show)
        self.assertIsNotNone(match, 'Motif de configuration absent ou format de récupération bridé')
        pattern = match.group(1)
        rendered = re.sub(r'\{\s*[.0-9A-Za-z_-]+\s*\}', '', pattern)
        self.assertEqual(rendered, pattern, 'Motif altérable par le template ILIAS')
        for value in ('123456','012345','000000'):
            self.assertIsNotNone(re.fullmatch(rendered, value), value)
        for value in ('','1','12345','1234567','12345a','１２３４５６','12345 ','123456\n'):
            self.assertIsNone(re.fullmatch(rendered, value), repr(value))
        # The 32-character recovery path is deliberately checked server-side
        # under the same limiter rather than constrained by a six-digit HTML pattern.
        self.assertIn('name="mfa10_step" value="verify"', show)
        self.assertIn('name="mfa10_step" value="cancel" formnovalidate', show)

    def test_official_roundtrip_and_dynamic_guards(self):
        if not (ARGS.root or ARGS.reference_dir):
            self.skipTest('Sources officielles non fournies.')
        specs = policy.recipe(99,'b'*64)
        with tempfile.TemporaryDirectory(prefix='mfa-policy-test-') as name:
            root = pathlib.Path(name)
            (root/'ilias_version.php').write_text('const ILIAS_VERSION_NUMERIC = "10.2";\n')
            originals = {}
            patches = {}
            for spec in specs:
                path = pathlib.Path(ARGS.root)/spec.path if ARGS.root else pathlib.Path(ARGS.reference_dir)/pathlib.Path(spec.path).name
                original = path.read_bytes()
                originals[spec.path] = original
                replacement = spec.replacement(original)
                text = replacement.decode()
                self.assertIn(policy.MARKER,text)
                self.assertNotIn('@UID@',text)
                self.assertNotIn('@RESCUE@',text)
                self.assertIn('99',text)
                patches[spec.path] = text
                destination = root/spec.path
                destination.parent.mkdir(parents=True,exist_ok=True)
                destination.write_bytes(original)
            self.assertIn('ilMfa61Bridge::required($user->getId())', patches[policy.PROVIDER])
            self.assertIn('ilMfa61Bridge::required($uid)', patches[policy.FRONTEND])
            self.assertIn('ilMfa61Bridge::pendingUser()', patches[policy.FRONTEND])
            self.assertIn('ilMfa61Bridge::pendingUser()', patches[policy.GUI])
            self.assertIn('ilMfa61Bridge::cancelPending()', patches[policy.GUI])
            self.assertIn('ilMfa61Bridge::setupDetails(', patches[policy.GUI])
            self.assertIn('ilMfa61Bridge::takeEnrollmentCodes()', patches[policy.GUI])
            self.assertIn('Referrer-Policy: no-referrer', patches[policy.GUI])
            self.assertIn('self::mfa10Required($a_user_id)', patches[policy.SESSION])
            self.assertIn('ilMfa61Bridge::takeGrant($a_user_id', patches[policy.SESSION])
            m = MultiCorePatch(name,'10.2','policy-test',specs,lambda path: None)
            runtime = root/maintenance.RUNTIME
            runtime.mkdir()
            (runtime/'bridge.php').write_text('<?php // disposable fixture\n')
            mode = maintenance.mode_document(name, specs, 99,'b'*64,str(runtime))
            (runtime/maintenance.MODE_FILE).write_text(json.dumps(mode))
            self.assertEqual(m.apply(),'applied')
            maintenance.verify_mode(name,specs,99,'b'*64)
            # Mismatched rescue or runtime must not pass status.
            with self.assertRaises(PatchError):
                maintenance.verify_mode(name,specs,100,'b'*64)
            (runtime/'bridge.php').write_text('<?php // changed fixture\n')
            with self.assertRaises(PatchError):
                maintenance.verify_mode(name,specs,99,'b'*64)
            m.restore()
            self.assertEqual(m.status(), ['original']*4)
            for path, data in originals.items():
                self.assertEqual((root/path).read_bytes(),data)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--root')
    parser.add_argument('--reference-dir')
    ARGS, rest = parser.parse_known_args()
    unittest.main(argv=[sys.argv[0]]+rest,verbosity=2)
