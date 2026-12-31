#!/usr/bin/env python3
"""Regressions for the current public role operation and permission helper."""
import argparse
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

ROOT=pathlib.Path(__file__).resolve().parents[1]
parser=argparse.ArgumentParser()
parser.add_argument('--references',type=pathlib.Path,required=True)
args,unknown=parser.parse_known_args()
sys.argv=[sys.argv[0],*unknown]

class Public113(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.output=pathlib.Path(cls.tmp.name)/'public'
        subprocess.run([sys.executable,str(ROOT/'tools/build-public-package.py'),'--references',str(args.references),
                        '--output',str(cls.output)],check=True)
        cls.plugin=cls.output/'MultiFactorAuth'
    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()
    def read(self,name):
        return (self.plugin/name).read_text()
    def test_role_plan(self):
        src=self.read('src/RolePolicyStore.php')
        self.assertIn("['enable','disable']",src)
        self.assertIn("$operation === 'disable' && $authorize",src)
        self.assertIn("'operation'=>$operation",src)
        self.assertIn("$plan['authorize'],true,$plan['operation']",src)
        self.assertIn("$required ? ($setup ? 'disable_pending' : 'disable') : 'optional'",src)
        self.assertLess(src.index("=> 'excluded'"),src.index("$operation === 'disable' =>"))
        self.assertLess(src.index("=> 'inconsistent'"),src.index("$operation === 'disable' =>"))
        self.assertIn("SET mfa_required=0,revision=%s,changed_at=%s,changed_by=%s,setup_allowed=0",src)
        self.assertIn("WHERE usr_id=%s AND revision=%s AND mfa_required=1",src)
        self.assertIn("$audit->record($disabling ? 'disable' : $m['action']",src)
        self.assertNotRegex(src,r'(?i)\b(ciphertext|recovery_hashes|last_counter|DELETE|TRUNCATE)\b')
        self.assertNotIn('login_attempt',src)
    def test_preview_confirmation(self):
        ui=self.read('classes/class.ilMfa10RoleAdmin.php')
        self.assertIn("ilias_mfa113_role_admin",ui)
        self.assertIn("name=\"mfa_role_operation\"",ui)
        self.assertIn("self::operation($body['mfa_role_operation']??null,$authorize)",ui)
        self.assertIn("$value==='disable' && $authorize!==null",ui)
        self.assertIn("$store->apply($s['plan'],$now)",ui)
        confirm=ui.split("if ($action === 'confirm')",1)[1].split("elseif ($action === 'preview')",1)[0]
        self.assertNotIn('mfa_role_operation',confirm)
        self.assertIn("!$active || !$valid",confirm)
        self.assertIn("mfa_role_confirm",confirm)
        self.assertIn("role_disable_warning",ui)
        self.assertIn("role_confirm_disable",ui)
        for lang in ('fr','en'):
            keys={line.split('#:#',1)[0] for line in self.read('lang/ilias_'+lang+'.lang').splitlines() if '#:#' in line}
            for key in ('role_operation','role_operation_enable','role_operation_disable','role_member_disable',
                        'role_member_disable_pending','role_member_optional','role_disable_warning','role_confirm_disable','role_apply_disable'):
                self.assertIn(key,keys)
    def test_upgrade(self):
        self.assertIn("'1.2.0'",self.read('plugin.php'))
        self.assertIn("['1.1.3','1.2.0']",self.read('classes/class.ilMultiFactorAuthPlugin.php'))
        self.assertIn("$info['available']==='1.2.0'",self.read('maintenance/core.php'))
        self.assertEqual(list('1234567'),re.findall(r'<#(\d+)>',self.read('sql/dbupdate.php')))
    def test_java_service(self):
        sh=self.read('maintenance/harden-permissions.sh')
        subprocess.run(['bash','-n',str(self.plugin/'maintenance/harden-permissions.sh')],check=True)
        self.assertIn('LoadState --value ilserver.service',sh)
        self.assertIn('ActiveState --value ilserver.service',sh)
        self.assertIn('ps -u "$web" -o pid,ppid,stat,etime,comm',sh)
        self.assertIn('cat /proc/PID/cgroup',sh)
        self.assertLess(sh.index('ActiveState --value ilserver.service'),sh.index('chown --no-dereference "$owner"'))
        self.assertNotIn('systemctl start',sh)
        self.assertIn('systemctl stop ilserver',self.read('classes/class.ilMfa10SecurityDiagnostic.php'))
        self.assertIn('systemctl stop ilserver',(self.output/'README.md').read_text())
if __name__=='__main__':
    unittest.main(verbosity=2)
