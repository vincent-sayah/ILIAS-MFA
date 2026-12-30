"""Static integration regressions; native fixture runs before downtime."""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
def read(path):
    return (ROOT/path).read_text()

class RoleTest(unittest.TestCase):
    def test_role_route_is_admin_only_and_isolated(self):
        gui=read('plugin/MultiFactorAuth/classes/class.ilMultiFactorAuthConfigGUI.php')
        self.assertLess(gui.index('isAssigned($operatorId'), gui.index('if ($roleRequested)'))
        self.assertLess(gui.index('if ($roleRequested)'), gui.index('$selectionPost ='))
        self.assertIn("array_key_exists('mfa_audit_action',$body) || array_key_exists('mfa_action',$body)",gui)
        self.assertIn('ilMfa10RoleAdmin::render',gui)
    def test_no_secret_projection_or_delete(self):
        source=read('src/RolePolicyStore.php')
        self.assertNotRegex(source,r'(?i)\b(ciphertext|passwd|recovery_hashes|last_counter|DELETE|TRUNCATE)\b')
        self.assertIn('LIMIT 101',source)
        self.assertIn('REPEATABLE-READ',source)
        self.assertIn('FOR UPDATE',source)
        self.assertIn("$this->preview($plan['role'],$plan['authorize'],true,$plan['operation']) !== $plan",source)
        self.assertIn("!$audit->record",source)
        self.assertIn('ROLLBACK AND NO CHAIN NO RELEASE',source)
    def test_confirmation_and_translations(self):
        ui=read('plugin/MultiFactorAuth/classes/class.ilMfa10RoleAdmin.php')
        self.assertIn("hash_equals($state['token'],$token)",ui)
        self.assertIn("$now-$state['created']<300",ui)
        self.assertLess(ui.index('ilSession::set(self::KEY,[]);'),ui.index('$store->apply'))
        self.assertIn("!$active || !$valid",ui)
        fr=read('plugin/MultiFactorAuth/lang/ilias_fr.lang')
        en=read('plugin/MultiFactorAuth/lang/ilias_en.lang')
        keys=lambda s: {line.split('#:#')[0] for line in s.splitlines() if '#:#' in line}
        self.assertEqual(keys(fr),keys(en))
        for key in re.findall(r"\$t\('(role_[a-z_]+)'\)",ui):
            self.assertIn(key,keys(fr))
        self.assertIn('role_member_authorize',keys(fr))
    def test_no_db_migration(self):
        self.assertEqual(re.findall(r'<#(\d+)>',read('plugin/MultiFactorAuth/sql/dbupdate.php')),list('1234567'))
        self.assertIn("RolePolicyStore.php",read('tools/deploy-dev-plugin.sh'))
        self.assertIn("tests/test-role-native-mariadb.php",read('tools/mfa-lifecycle.py'))
if __name__=='__main__': unittest.main(verbosity=2)
