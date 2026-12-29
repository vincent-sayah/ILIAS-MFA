"""Static regression and exact core descriptor tests, no live modifications."""
import argparse, pathlib, sys, tempfile, json, unittest, re
from unittest import mock
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'plugin/MultiFactorAuth/maintenance'))
import audit_core as audit
import personal_core as old
from multi_core_patch import MultiCorePatch
from core_patch import PatchError
ARGS = None

def read(path):
    return (ROOT/path).read_text()

class AuditTest(unittest.TestCase):
    def test_additive_schema_fixed_fields(self):
        migration=read('plugin/MultiFactorAuth/sql/dbupdate.php')
        step=migration.split('<#7>',1)[1]
        self.assertIn('CREATE TABLE IF NOT EXISTS auth_authhk_mfa10_audit',step)
        for column in ('audit_id','occurred_at','event','usr_id','actor_id'):
            self.assertRegex(step,r'(?m)^    `?'+column+r'`? ')
        self.assertNotRegex(step,r'(?i)\b(DROP|ALTER|DELETE|UPDATE|password|token|secret|ip_address|session_id)\b')
        self.assertIn('ENGINE=InnoDB',step)

    def test_admin_guard_and_export(self):
        gui=read('plugin/MultiFactorAuth/classes/class.ilMultiFactorAuthConfigGUI.php')
        self.assertLess(gui.index('isAssigned($operatorId'),gui.index('ilMfa10AuditAdmin::render('))
        self.assertLess(gui.index('ilMfa10AuditAdmin::render('),gui.index('$selectionPost ='))
        view=read('plugin/MultiFactorAuth/classes/class.ilMfa10AuditAdmin.php')
        self.assertIn('ilSession::clear(self::SESSION)',view)
        self.assertIn('self::valid($state,$operator,$client,$session,$now',view)
        self.assertIn("$store->record('audit_export',$operator,$operator,time())",view)
        self.assertIn('Content-Disposition: attachment;',view)
        self.assertNotIn('$_GET',view)
        store=read('src/AuditStore.php')
        self.assertIn('ORDER BY audit_id DESC LIMIT',store)
        self.assertIn('self::EVENTS',store)
        self.assertNotRegex(store,r'(?i)\b(DELETE FROM|UPDATE auth_authhk|SELECT \*)\b')
        events=re.search(r'public const EVENTS = \[(.*?)\];',store,re.S).group(1)
        for lang in ['fr','en']:
            translations=read('plugin/MultiFactorAuth/lang/ilias_'+lang+'.lang')
            for event in re.findall(r"'([a-z_]+)'",events):
                self.assertIn('audit_event_'+event+'#:#',translations)

    def test_audit_does_not_change_authentication_guards(self):
        # The exact validated recipe is imported, not reimplemented.
        self.assertIs(audit.recipe,old.recipe)
        bridge=read('plugin/MultiFactorAuth/runtime/audit_bridge.php')
        self.assertIn("self::journal('login_failed',$uid)",bridge)
        self.assertIn("self::journal('session_issued',$uid)",bridge)
        self.assertIn("self::journal('enrollment_failed',$uid)",bridge)
        self.assertIn('self::$grant = $ctx;',bridge)
        self.assertIn("self::proofService()->issue($ctx, time())",bridge)
        self.assertNotIn('$_POST',bridge)
        store=read('src/EnrollmentStore.php')
        self.assertIn('if ($ok) $this->record(',store)
        self.assertIn('$this->journal->record($event,$uid,$actor,time())',store)
        self.assertIn('private readonly ?AuditStore $journal = null',store)

    def test_schema_preflight(self):
        with mock.patch.object(audit,'prior_database_preflight'), mock.patch.object(audit.shutil,'which',return_value='/usr/bin/mysql'), mock.patch.object(audit.subprocess,'run') as run:
            run.return_value.returncode=0
            for value in ('0\n5\n','1\n4\n','garbage'):
                run.return_value.stdout=value
                with self.assertRaises(PatchError): audit.database_preflight('fixture',99)
            run.return_value.stdout='1\n5\n'
            audit.database_preflight('fixture',99)

    def test_exact_five_and_audit_descriptor(self):
        if not (ARGS.root or ARGS.reference_dir):
            self.skipTest('Sources officielles non fournies.')
        specs=audit.recipe(99,'b'*64)
        with tempfile.TemporaryDirectory(prefix='mfa-audit-test-') as name:
            root=pathlib.Path(name)
            (root/'ilias_version.php').write_text('const ILIAS_VERSION_NUMERIC = "10.2";\n')
            originals={}
            for s in specs:
                src=pathlib.Path(ARGS.root)/s.path if ARGS.root else pathlib.Path(ARGS.reference_dir)/pathlib.Path(s.path).name
                original=src.read_bytes()
                originals[s.path]=original
                p=root/s.path
                p.parent.mkdir(parents=True,exist_ok=True)
                p.write_bytes(original)
            runtime=root/audit.RUNTIME
            (runtime/'src').mkdir(parents=True)
            for filename in ['bridge.php','personal.php','src/PersonalAction.php','src/EnrollmentStore.php','src/AuditStore.php']:
                (runtime/filename).write_text('<?php // disposable fixture\n')
            mode=audit.mode_document(name,specs,99,'b'*64,str(runtime))
            self.assertEqual(mode['schema'],3)
            self.assertEqual(len(mode['patched']),5)
            (runtime/audit.MODE_FILE).write_text(json.dumps(mode))
            engine=MultiCorePatch(name,'10.2',audit.LEGACY_PREFIX+'99-'+('b'*64),specs,lambda path: None)
            self.assertEqual(engine.apply(),'applied')
            audit.verify_mode(name,specs,99,'b'*64)
            path=runtime/'src/AuditStore.php'
            path.write_text('tampered')
            with self.assertRaises(PatchError): audit.verify_mode(name,specs,99,'b'*64)
            engine.restore()
            self.assertEqual(engine.status(),['original']*5)
            for path,data in originals.items(): self.assertEqual((root/path).read_bytes(),data)

if __name__ == '__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--root')
    parser.add_argument('--reference-dir')
    ARGS,rest=parser.parse_known_args()
    unittest.main(argv=[sys.argv[0]]+rest,verbosity=2)
