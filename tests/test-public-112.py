#!/usr/bin/env python3
"""Verify the 1.1.2 package and its scoped responsive diagnostic layout."""
import argparse
import hashlib
import html
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
PARSER=argparse.ArgumentParser()
PARSER.add_argument('--references',type=Path,required=True)
PARSER.add_argument('--browser',action='store_true')
ARGS,UNKNOWN=PARSER.parse_known_args()
sys.argv=[sys.argv[0],*UNKNOWN]

class Public112(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.output=Path(cls.tmp.name)/'public'
        subprocess.run([sys.executable,str(ROOT/'tools/build-public-package.py'),'--references',str(ARGS.references),'--output',str(cls.output)],check=True)
        cls.plugin=cls.output/'MultiFactorAuth'
    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_native_payload_unchanged(self):
        # The byte-for-byte reference values are from the qualified 1.1.1 package.
        for path, digest in BASELINE.items():
            if path in {"src/RolePolicyStore.php","src/EnrollmentStore.php","src/AuditStore.php","maintenance/runtime/personal.php.txt"}:
                continue # Deliberate 1.2.0 changes; test-public-120.py verifies them.
            self.assertEqual(hashlib.sha256((self.plugin/path).read_bytes()).hexdigest(),digest,path)
        self.assertIn("'1.2.0'",(self.plugin/'plugin.php').read_text())
        self.assertEqual({'README.md','MultiFactorAuth'},{p.name for p in self.output.iterdir()})
        self.assertFalse(list(self.plugin.rglob('*.py')))

    def test_ui_routes(self):
        gui=(self.plugin/'classes/class.ilMfa10AdminGUI.php').read_text()
        self.assertIn("$tabs = $DIC->tabs();", gui)
        self.assertIn("$tabs->addSubTab",gui)
        self.assertIn("$tabs->activateSubTab",gui)
        self.assertIn("getFormAction($this->owner,$this->command)",gui)
        self.assertIn("self::requestSection",gui)
        self.assertIn("hash_equals($state['csrf']",gui)
        self.assertLess(gui.index("isAssigned($operatorId"),gui.index("$this->subTabs();"))
        for section in ('diagnostic','dashboard','users','roles','audit'):
            self.assertIn(f"'{section}' => 'admin_tab_{section}'",gui)
            for lang in ('fr','en'):
                self.assertIn(f"admin_tab_{section}#:#",(self.plugin/f'lang/ilias_{lang}.lang').read_text())
        roles=(self.plugin/'classes/class.ilMfa10RoleAdmin.php').read_text()
        self.assertNotIn("$store->summary()",roles)
        self.assertIn("$store->summary()",gui)
        life=(self.plugin/'classes/class.ilMultiFactorAuthPlugin.php').read_text()
        self.assertIn("['1.1.3','1.2.0']",life)
        self.assertIn("getCurrentDBVersion() !== 7",life)

    def test_script(self):
        script=self.plugin/'maintenance/harden-permissions.sh'
        subprocess.run(['bash','-n',str(script)],check=True)
        body=script.read_text()
        self.assertIn('if [[ $action == --check ]]',body)
        self.assertIn('find -P',body)
        self.assertIn('flock -n -x',body)
        self.assertIn('diff -qr --no-dereference',body)
        self.assertIn('tree "$base/transaction" private',body)
        self.assertIn('tree "$base/runtime" public',body)
        self.assertLess(body.index('if [[ $action == --check ]]'),body.index('chown --no-dereference "$owner"'))
        self.assertNotIn('chown -R',body)
        self.assertNotIn('systemctl start',body)
        self.assertNotIn('openssl rand',body)
        recipes=json.loads((self.plugin/'maintenance/recipes.json').read_text())
        for data in recipes.values():
            for path in [*data['files'],*data['boundary']]:
                self.assertIn(path, body)
        diag=(self.plugin/'classes/class.ilMfa10SecurityDiagnostic.php').read_text()
        self.assertIn('/opt/ILIAS10-MFA/MultiFactorAuth/maintenance/harden-permissions.sh',diag)
        self.assertIn('mfa-diagnostic-mobile-label',diag)
        self.assertNotIn('proc_open(',diag)
        self.assertNotIn('shell_exec(',diag)

    @unittest.skipUnless(ARGS.browser,'Pass --browser for Chromium layout verification.')
    def test_responsive_layout(self):
        from playwright.sync_api import sync_playwright
        css=(self.plugin/'css/mfa-admin.css').read_text()
        path='/var/www/ilias/public/Customizing/global/plugins/Services/Authentication/AuthenticationHook/MultiFactorAuth/maintenance/'+'unbrokenpath'*20+'.php'
        labels=['Chemin','UID:GID','Droits','Résultat']
        values=[path,'1000:1000','0775','Propriétaire non root ou écriture possible']
        cells=''.join(f'<td role="cell"><span class="mfa-diagnostic-mobile-label" aria-hidden="true">{k}</span>{html.escape(v)}</td>' for k,v in zip(labels,values))
        markup='<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1"><style>body{margin:8px;font:16px sans-serif}.panel{max-width:100%; min-width:0}.table{border-collapse:collapse}.table td,.table th{padding:8px;box-sizing:border-box;white-space:nowrap}.table-responsive{overflow-x:auto}'+css+'</style><div class="panel"><section class="mfa-diagnostic"><details open><summary>Script de résolution</summary><pre>'+html.escape(path)+'</pre></details><div class="table-responsive mfa-diagnostic-table"><table role="table" class="table"><thead role="rowgroup"><tr role="row">'+''.join(f'<th scope="col" role="columnheader">{k}</th>' for k in labels)+'</tr></thead><tbody role="rowgroup"><tr role="row">'+cells+'</tr></tbody></table></div></section></div>'
        with sync_playwright() as pw:
            browser=pw.chromium.launch(executable_path='/usr/bin/chromium',args=['--no-sandbox'])
            for viewport,panel in [(320,304),(390,374),(768,440),(1024,500),(1600,1300)]:
                page=browser.new_page(viewport={'width':viewport,'height':800})
                page.set_content(markup)
                page.locator('.panel').evaluate('(el,w)=>el.style.width=w+"px"',panel)
                sizes=page.evaluate('''() => ({doc:document.documentElement.scrollWidth, viewport:innerWidth, table:document.querySelector(".mfa-diagnostic-table").scrollWidth, container:document.querySelector(".mfa-diagnostic-table").clientWidth, cells:[...document.querySelectorAll("td")].every(e=>e.scrollWidth<=e.clientWidth+1), mobile:getComputedStyle(document.querySelector(".mfa-diagnostic-mobile-label")).display})''')
                self.assertLessEqual(sizes['doc'],sizes['viewport']+1,(viewport,sizes))
                self.assertLessEqual(sizes['table'],sizes['container']+1,(viewport,sizes))
                self.assertTrue(sizes['cells'],(viewport,sizes))
                self.assertEqual(sizes['mobile'],'block' if viewport<768 else 'none')
                print(f'OK CSS : viewport {viewport}px / content {panel}px, no overflow.')
                page.close()
            browser.close()

BASELINE = {'maintenance/recipes.json': '581d479be65323f7e30a05626a372b02b1edc6f75f35cd41f3ede6932a4c13d1', 'maintenance/runtime/bridge.php.txt': '411eafaf8ec981886f83385e2ddeaeda1d7962e50e92ae4e83682da86bfd9714', 'maintenance/runtime/personal.php.txt': '06730a8acd562ca9c35db362fb9ea5a710bee0c940a5397dc47027b7ed261b0a', 'sql/dbupdate.php': '04c6ea013f1acc56ee1597b46f10c22ea95ea6eeedb28fdd4bbb56c4dc2c08d6', 'src/AuditStore.php': '38f4a68db97f09238bd2ca1400c8ba84e55d96564fa240ff01f4204df81ea159', 'src/EnrollmentStore.php': 'a07685e04a779d6ccaff76236b2875669e9f316b55fbad7caa584bc6ac3c4e21', 'src/FactorStore.php': '37fd2f1be9f6ccc3b75612c9c92aa17bf81a053eb2d925ea9cc91a495adae74d', 'src/LoginAttemptLimiter.php': '066a4fb37338919c29c99301a4c7f52cb0f40cf98dc4cd5253557fadc1b3742c', 'src/LoginChallenge.php': '0dabf547cfd4a452a6238f7d08e1f1306ff49a3ad3aa198927be597891b81450', 'src/LoginChallenge061.php': '5060b23916ae9dcf39e7a9b34c6eaffda75c3c06f7d54718aa76ce0f9f512448', 'src/LoginContext.php': 'c502db52e80c074103fb2993f37648eaccef8dfc03828e98b76a73a904ff6861', 'src/LoginSessionProof.php': '0cdae08b4dca26770a59c7cf894b0d1c2e34cbb955b445c983e47d7f70960575', 'src/PersonalAction.php': 'e119d8017eb2116e7d78b054021786021cb44133365bc2a3fc2003ef4887289d', 'src/PilotEnrollment.php': '1af4e643ccfbbcb7810f1fa14db35e812fa775abfc89e4131065d275ca7617a2', 'src/PilotTarget.php': '062f3ad077bc7a63f5b8b2bdbda841ff0d7e28f338f698b15a0fe402ad691462', 'src/ProvisioningQr.php': '81bfc33584871bd7b4c359eca4df97bd311d160b436f22041aa2a124f340dc00', 'src/RecoveryCodes.php': '31e928827a877f35be494b3e951862ac57831bbcaadb787deb80860d7d8e016f', 'src/RolePolicyStore.php': '33b9c4785bdaff5890f71a707f3af7f0e1e56127c1ee9f7f558b42d10e204dd8', 'src/SecretCipher.php': 'b1ba43a37a9611696797b5e76928e74b417b57296fb53698d444455f73fea9d7', 'src/SqlAttemptGate071.php': 'bc880812c91e7db53b38ef6a4d7af5a3bf425ef2a673b6d5ca74854363e8888d', 'src/SqlChallengeStore.php': 'b23b00f99d8bcde0cfade4548c2582e58242c9b4b30d0d3b8dbd0626ef8511ca', 'src/SqlLoginAttemptLimiter.php': 'cb2db5606d677e79abcd4d865c3f92af5171c9fd1ffb42710cf3e8787b784475', 'src/SqlUserPolicyStore.php': '6b5f711307c340cb591809eae0aa2e47714304e599d2d6d62d0634f2ae0ae593', 'src/TotpService.php': 'c93c799a49eeb6859ba39fb3a9ff38604bff0e95530072f78b8582f629dd93b3'}
if __name__=='__main__': unittest.main(verbosity=2)
