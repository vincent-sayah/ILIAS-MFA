#!/usr/bin/env python3
"""Public 1.2.0 packaging and all-accounts integration regressions."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
parser=argparse.ArgumentParser()
parser.add_argument('--references',type=Path,required=True)
args,unknown=parser.parse_known_args()
sys.argv=[sys.argv[0],*unknown]
spec=importlib.util.spec_from_file_location('public120',ROOT/'tools/build-public-package.py')
build=importlib.util.module_from_spec(spec); spec.loader.exec_module(build)

class Public120(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.output=Path(cls.tmp.name)/'public'
        subprocess.run([sys.executable,str(ROOT/'tools/build-public-package.py'),'--references',
                        str(args.references),'--output',str(cls.output)],check=True)
        cls.package=cls.output/'MultiFactorAuth'
        cls.recipes=json.loads((cls.package/'maintenance/recipes.json').read_text())
    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()
    def read(self,name):
        return (self.package/name).read_text()
    def test_exact_legacy_recipe_compatibility(self):
        self.assertEqual(hashlib.sha256((self.package/'maintenance/recipes.json').read_bytes()).hexdigest(),
                         '581d479be65323f7e30a05626a372b02b1edc6f75f35cd41f3ede6932a4c13d1')
        self.assertEqual({'README.md','MultiFactorAuth'},{p.name for p in self.output.iterdir()})
        self.assertEqual([],list(self.package.rglob('*.py')))
    def test_zero_sentinel_reaches_all_core_paths(self):
        for v in ('10.2','10.12'):
            patched={}
            for path,s in self.recipes[v]['files'].items():
                source=(args.references/v/path).read_bytes()
                self.assertEqual(hashlib.sha256(source).hexdigest(),s['sha256'])
                for h in reversed(s['hunks']):
                    off=h['offset']
                    source=source[:off]+h['text'].replace('@RESCUE@','0').replace('@EPOCH@','1'*64).encode()+source[off+h['length']:]
                patched[Path(path).name]=source.decode()
            provider=patched['class.ilAuthProviderDatabase.php']
            self.assertIn('if ($user->getId() !== 0)',provider)
            self.assertIn('ilMfa61Bridge::required($user->getId())',provider)
            session=patched['class.ilAuthSession.php']
            self.assertIn('$uid <= 0 || $uid === (int) ANONYMOUS_USER_ID || $uid === 0',session)
            self.assertIn('return ilMfa61Bridge::required($uid)',session)
            self.assertIn('ilMfa61Bridge::takeGrant($a_user_id',session)
            frontend=patched['class.ilAuthFrontend.php']
            self.assertIn('$uid !== 0 && $uid !== (int) ANONYMOUS_USER_ID',frontend)
            self.assertIn('$uid === null || $uid === 0',frontend)
            self.assertIn('ilMfa61Bridge::required($uid)',frontend)
            gui=patched['class.ilStartUpGUI.php']
            self.assertIn('$uid !== null && $uid !== 0',gui)
            personal=patched['class.ilPersonalSettingsGUI.php']
            self.assertIn('ilMfa62Personal::eligible($this->user, $this->auth_session, 0)',personal)
            for name,src in patched.items():
                self.assertNotIn('@RESCUE@',src,name)
    def test_bootstrap_no_writes_and_upgrade(self):
        manage=self.read('maintenance/manage.php')
        self.assertIn("$uid=$info['fresh']?$uid:0",manage)
        self.assertIn("'format'=>'mfa-php-120'",manage)
        self.assertIn("'schema'=>7",manage)
        self.assertLess(manage.index('dbPreflight('),manage.index('prepareKey('))
        core=self.read('maintenance/core.php')
        self.assertIn("['mfa-php-111','mfa-php-120']",core)
        self.assertIn("($m['format']==='mfa-php-111'?1:0)",core)
        self.assertIn("need($fresh,'Clé manquante sur installation existante",core)
        self.assertIn("chmod($public,0775)",core)
        self.assertIn("chmod($public,$mode)",core)
        state=self.read('classes/class.ilMultiFactorAuthPlugin.php')
        self.assertIn("['schema'] ?? null) !== 7",state)
        self.assertIn("'active' => $mode['rescue_user_id'] === 0",state)
        self.assertIn("|| !$state['active']",state)
        personal=self.read('maintenance/runtime/personal.php.txt')
        eligibility=personal.split('public static function eligible',1)[1].split('private static function key',1)[0]
        self.assertIn('return $rescue === 0',eligibility)
        self.assertNotIn('isAssigned',eligibility)
        self.assertIn('$auth->getUserId() === $uid',eligibility)
        self.assertIn('ilObjUser::_lookupActive($uid)',eligibility)
        self.assertIn('AUTH_LOCAL',eligibility)
    def test_admin_and_roles(self):
        gui=self.read('classes/class.ilMfa10AdminGUI.php')
        self.assertIn('isAssigned($operatorId, (int) SYSTEM_ROLE_ID)',gui)
        eligible=gui.split('private function eligibleAccount',1)[1].split('private function selectionForm',1)[0]
        self.assertNotIn('isAssigned',eligible)
        self.assertNotIn('$uid === $operatorId',eligible)
        self.assertIn('$uid === (int) ANONYMOUS_USER_ID',eligible)
        self.assertIn("($userId !== $operatorId || in_array($action,['policy_enable','authorize'],true))",gui)
        roles=self.read('src/RolePolicyStore.php')
        self.assertIn('($this->rescue > 0 && $role === $this->systemRole)',roles)
        self.assertIn("$operation === 'disable' && $uid === $this->actor => 'excluded_self'",roles)
        self.assertIn('$this->rescue > 0 && (in_array($uid',roles)
        self.assertIn("($uid === $actor && in_array($action,['disable','reset'],true))",self.read('src/EnrollmentStore.php'))
        self.assertIn("'offline_recovery'",self.read('src/AuditStore.php'))
        for lang in ('fr','en'):
            text=self.read('lang/ilias_'+lang+'.lang')
            for key in ('policy_all_local_accounts','policy_self_protection','role_member_excluded_self','audit_event_offline_recovery'):
                self.assertIn(key+'#:#',text)
        self.assertEqual(7,self.read('sql/dbupdate.php').count('<#'))
if __name__=='__main__': unittest.main(verbosity=2)
