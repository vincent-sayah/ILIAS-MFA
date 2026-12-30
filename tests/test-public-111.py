#!/usr/bin/env python3
"""Compatibility checks of the 1.1.1 recipe in the current public package."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
import sys
import argparse
import subprocess

ROOT=Path(__file__).resolve().parents[1]
PARSER=argparse.ArgumentParser()
PARSER.add_argument('--references',type=Path,required=True)
ARGS,UNKNOWN=PARSER.parse_known_args()
sys.argv=[sys.argv[0],*UNKNOWN]
SPEC=importlib.util.spec_from_file_location('public111',ROOT/'tools/build-public-package.py')
BUILD=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILD)

class Distribution111(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.output=Path(cls.tmp.name)/'public'
        subprocess.run([sys.executable,str(ROOT/'tools/build-public-package.py'),'--references',str(ARGS.references),'--output',str(cls.output)],check=True)
        cls.plugin=cls.output/'MultiFactorAuth'
        cls.recipes=json.loads((cls.plugin/'maintenance/recipes.json').read_text())
    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()
    def test_package(self):
        self.assertEqual({'README.md','MultiFactorAuth'},{p.name for p in self.output.iterdir()})
        self.assertFalse(list(self.plugin.rglob('*.py')))
        self.assertIn("'1.1.2'",(self.plugin/'plugin.php').read_text())
        self.assertEqual('../../../../../../../../.mfa/dependencies',json.loads((self.plugin/'composer.json').read_text())['config']['vendor-dir'])
    def test_native_integration(self):
        for version in ('10.2','10.12'):
            files=self.recipes[version]['files']
            self.assertEqual(len(files),6)
            data=files[BUILD.ADMIN_PATH]
            before=(ARGS.references/version/BUILD.ADMIN_PATH).read_bytes()
            for h in reversed(data['hunks']):
                i=h['offset']; before=before[:i]+h['text'].encode()+before[i+h['length']:]
            new=before.decode()
            self.assertIn("addTab('mfa_settings', 'MFA'",new)
            self.assertIn("checkAccess('write', $this->object->getRefId())",new)
            self.assertIn("isAssigned($DIC->user()->getId(), (int) SYSTEM_ROLE_ID)",new)
            self.assertIn("getPluginById('mfa10')->isActivated()",new)
            self.assertIn("new ilMfa10AdminGUI($plugin, $this, 'mfaSettings')",new)
            self.assertNotIn('.mfa-login-runtime/',json.dumps(files))
            self.assertIn('/.mfa/runtime/',json.dumps(files))
    def test_shared_gui_and_advisory(self):
        gui=(self.plugin/'classes/class.ilMfa10AdminGUI.php').read_text()
        self.assertIn("getFormAction($this->owner,$this->command)",gui)
        self.assertNotIn("getFormAction($this,",gui)
        self.assertIn("str_replace('name=\"cmd[configure]\"'",gui)
        self.assertIn('ilMfa10SecurityDiagnostic::render',gui)
        self.assertIn("hash_equals($state['csrf']",gui)
        config=(self.plugin/'classes/class.ilMultiFactorAuthPlugin.php').read_text()
        state=config.split('public function configurationState()',1)[1].split('private function runtimeTreeDigest',1)[0]
        self.assertNotIn("['uid']",state)
        self.assertNotIn('0022',state)
        self.assertIn('hash_equals',state)
        self.assertIn("'class.ilObjAuthSettingsGUI.php' => 'MultiFactorAuth 1.1.1: native administration'",state)
        self.assertIn("['schema'] ?? null) !== 6",state)
        diag=(self.plugin/'classes/class.ilMfa10SecurityDiagnostic.php').read_text()
        self.assertIn("['uid']!==0",diag)
        self.assertNotIn('proc_open(',diag)
        self.assertNotIn('shell_exec(',diag)
    def test_maintenance(self):
        manager=(self.plugin/'maintenance/manage.php').read_text()
        core=(self.plugin/'maintenance/core.php').read_text()
        self.assertIn("posix_geteuid()!==0",manager)
        self.assertIn("($uid !== 0 && $s['uid'] === $uid",core)
        self.assertIn("asWeb([PHP_BINARY",manager)
        self.assertIn("'preflight',$root",core)
        self.assertIn("substitute($target,$target,$r['sha'],readTrusted($r['backup']))",core)
        self.assertIn("'/restored-'",core)
        self.assertIn("'schema'=>6",manager)
        self.assertIn("'/.mfa/stage-'",manager)
if __name__=='__main__': unittest.main(verbosity=2)
