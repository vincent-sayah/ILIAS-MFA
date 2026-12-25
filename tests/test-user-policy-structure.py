"""Static regression checks; actual PHP and MariaDB tests are separate."""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


class PolicyStructureTest(unittest.TestCase):
    def test_schema_is_additive(self):
        migration = read("plugin/MultiFactorAuth/sql/dbupdate.php")
        self.assertEqual(re.findall(r"<#(\d+)>", migration), ["1", "2", "3", "4", "5", "6", "7"])
        step = migration.split("<#4>")[1].split("<#5>")[0]
        self.assertIn("CREATE TABLE IF NOT EXISTS auth_authhk_mfa10_policy", step)
        self.assertIn("PRIMARY KEY (usr_id)", step)
        self.assertIn("revision CHAR(64)", step)
        self.assertNotRegex(step, r"(?i)\b(DROP|DELETE|UPDATE|ALTER)\b")

    def test_deploy_and_schema_guard(self):
        deploy = read("tools/deploy-dev-plugin.sh")
        self.assertIn("SqlUserPolicyStore,EnrollmentStore,RecoveryCodes}.php", deploy)
        self.assertIn('tests/test-user-policy.php', deploy)
        gui = read("plugin/MultiFactorAuth/classes/class.ilMultiFactorAuthConfigGUI.php")
        self.assertIn("tableExists(\\IliasMfa\\SqlUserPolicyStore::TABLE)", gui)
        self.assertIn("SYSTEM_ROLE_ID", gui)
        self.assertIn("hash_equals($selected['csrf'], $token)", gui)
        self.assertIn("hash_equals($state['csrf'], $token)", gui)
        self.assertIn("mfa_policy_confirm", gui)
        self.assertIn("mfa_revision", gui)
        self.assertIn("ilSession::set(self::SESSION_KEY, [])", gui)

    def test_translations(self):
        def keys(lang):
            raw = read("plugin/MultiFactorAuth/lang/ilias_" + lang + ".lang")
            names = [line.split("#:#",1)[0] for line in raw.splitlines() if "#:#" in line]
            self.assertEqual(len(names), len(set(names)))
            return set(names)
        fr = keys("fr")
        self.assertEqual(fr, keys("en"))
        gui = read("plugin/MultiFactorAuth/classes/class.ilMultiFactorAuthConfigGUI.php")
        self.assertTrue(set(re.findall(r"['\"](policy_[a-z_]+)['\"]", gui)) <= fr | {"policy_enable", "policy_disable"})

    def test_legacy_and_active_policy_are_separate(self):
        # The scope of the existing validated login bridge is unchanged.
        self.assertNotIn("SqlUserPolicyStore", read("plugin/MultiFactorAuth/runtime/bridge.php"))
        self.assertIn("@UID@", read("plugin/MultiFactorAuth/maintenance/login_recipe_102.py"))
        self.assertIn("SqlUserPolicyStore", read("plugin/MultiFactorAuth/runtime/policy_bridge.php"))
        self.assertIn("configurationState()", read("plugin/MultiFactorAuth/classes/class.ilMultiFactorAuthConfigGUI.php"))
        self.assertIn("MFA prévu (non appliqué)", read("plugin/MultiFactorAuth/lang/ilias_fr.lang"))
        self.assertIn("mfa_required = 0", read("plugin/MultiFactorAuth/classes/class.ilMfa10FactorStore.php"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
