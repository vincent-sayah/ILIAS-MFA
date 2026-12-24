"""Regression: the read-only MariaDB schema probe must match the runtime query."""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class AccountSchemaTest(unittest.TestCase):
    def test_native_account_projection(self):
        bridge = (ROOT / 'plugin/MultiFactorAuth/runtime/bridge.php').read_text(encoding='utf-8')
        sql = (ROOT / 'tests/test-login-account-schema.sql').read_text(encoding='utf-8')
        runtime = re.search(r"public const ACCOUNT_SQL = '([^']+)';", bridge).group(1)
        expected = ('SELECT login, passwd, passwd_enc_type, passwd_salt, active, auth_mode '
                    'FROM usr_data WHERE usr_id = %s')
        self.assertEqual(runtime, expected)
        self.assertIn("'" + runtime.replace('%s', '?') + "'", sql)
        self.assertIn("$row['passwd_enc_type']", bridge)
        self.assertIn("$row['passwd_salt']", bridge)
        self.assertNotIn("$row['passwd_type']", bridge)
        # A schema probe must never return the password data.
        self.assertNotRegex(sql, r'(?im)^\s*EXECUTE\s+')
        self.assertNotRegex(sql, r'(?im)^\s*(INSERT|UPDATE|DELETE|ALTER|DROP)\s+')


if __name__ == '__main__':
    unittest.main(verbosity=2)
