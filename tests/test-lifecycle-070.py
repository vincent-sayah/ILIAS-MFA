"""Simulated native lifecycle. Never runs systemctl, Composer, PHP or MariaDB."""
import importlib.util
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

ROOT=pathlib.Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('lifecycle',str(ROOT/'tools/mfa-lifecycle.py'))
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def info(current='0.6.3', available='0.6.3', installed=True, known=True):
    return {'known':known,'installed':installed,'activated':False,'current':current,
            'available':available,'db_version':7 if installed else None}


class LifecycleTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=pathlib.Path(self.temp.name)
        self.l=m.Lifecycle.__new__(m.Lifecycle)
        self.l.root=str(self.root); self.l.php='/usr/bin/php'
        self.l.client='fixture'; self.l.database='fixture'; self.l.rescue=6
        self.l.archive=None
        self.events=[]
        self.patches=[]
        for name, effect in [
            ('command',lambda args,**kw:self.events.append(tuple(args))),
            ('stopped',lambda:self.events.append('stopped')),
            ('inspect_core',lambda *args:('patched',6)),
            ('output',lambda *args,**kw:'active\nactive'),
        ]:
            p=mock.patch.object(m,name,side_effect=effect)
            self.patches.append(p.start()); self.addCleanup(p.stop)
        p=mock.patch.object(m.subprocess,'run',return_value=mock.Mock(returncode=0,stdout='active\n'))
        self.subrun=p.start(); self.addCleanup(p.stop)
        p=mock.patch.object(m.time,'sleep')
        self.sleep=p.start(); self.addCleanup(p.stop)
        p=mock.patch.object(m.audit,'check',side_effect=lambda *a,**k:self.events.append('check'))
        self.check=p.start(); self.addCleanup(p.stop)
        p=mock.patch.object(m.audit,'apply',side_effect=lambda *a,**k:self.events.append('apply'))
        self.apply=p.start(); self.addCleanup(p.stop)
        self.l.preflight=mock.Mock(side_effect=lambda *a:self.events.append('preflight'))
        self.l.status=mock.Mock(return_value=('patched','0.7.0',info('0.7.0','0.7.0'),m.TABLES))
        self.l.backup=mock.Mock(side_effect=lambda t:(self.events.append('backup'), 'digest')[1])
        self.l.restore=mock.Mock(side_effect=lambda:self.events.append('restore'))
        self.l.verify_key=mock.Mock(side_effect=lambda *a,**k:self.events.append('key'))
        self.l.rebuild=mock.Mock(side_effect=lambda:self.events.append('rebuild'))
        self.l.tables=mock.Mock(return_value=m.TABLES)
        self.l.data_digest=mock.Mock(return_value='digest')
        self.l.native=mock.Mock(side_effect=self.native)
        self.native_states=[]

    def native(self, action):
        self.events.append('native_'+action)
        if action=='status':
            return self.native_states.pop(0)
        return None

    def expect_order(self,*steps):
        indexes=[self.events.index(x) for x in steps]
        self.assertEqual(indexes,sorted(indexes))

    def test_upgrade_all_stages_before_reopen(self):
        self.native_states=[info(available='0.7.1'),info('0.7.1','0.7.1')]
        self.l.run('upgrade')
        self.expect_order('preflight',('systemctl','stop','httpd','php-fpm'),'stopped','backup','restore',
                          'key','rebuild','native_register','check','apply',
                          ('systemctl','start','php-fpm'),('systemctl','start','httpd'))
        self.apply.assert_called_once_with(self.l.root,self.l.php,'fixture',6,
                                          allow_empty=True,expected_version='0.7.1')
        self.assertEqual([call[0][0] for call in self.subrun.call_args_list],
                         [['systemctl','is-active',s] for s in m.SERVICES]*2)
        self.sleep.assert_called_once_with(1)

    def test_first_install_without_policy(self):
        absent=info(None,None,False,False)
        self.l.status.return_value=('original',None,absent,())
        self.native_states=[info(None,'0.7.1',False),info('0.7.1','0.7.1')]
        self.l.run('install')
        self.l.backup.assert_called_once_with(())
        self.l.verify_key.assert_called_once_with((),create=True)
        self.expect_order('restore','native_register','check','apply',('systemctl','start','httpd'))

    def test_already_applied_idempotent(self):
        self.l.status.return_value=('patched','0.7.1',info('0.7.1','0.7.1'),m.TABLES)
        self.l.run('upgrade')
        self.assertEqual(self.events,['preflight'])
        self.l.backup.assert_not_called()

    def test_data_change_blocks_reopen(self):
        self.native_states=[info(available='0.7.1'),info('0.7.1','0.7.1')]
        self.l.data_digest.return_value='changed'
        with self.assertRaises(m.PatchError): self.l.run('upgrade')
        self.apply.assert_not_called()
        self.assertNotIn(('systemctl','start','httpd'),self.events)
        self.subrun.assert_called_with(['systemctl','stop','httpd','php-fpm'],check=False)

    def test_db_version_mismatch_blocks_apply(self):
        wrong=info('0.7.1','0.7.1'); wrong['db_version']=6
        self.native_states=[info(available='0.7.1'),wrong]
        with self.assertRaises(m.PatchError): self.l.run('upgrade')
        self.check.assert_not_called()
        self.assertNotIn(('systemctl','start','httpd'),self.events)

    def test_check_failure_keeps_services_stopped(self):
        self.native_states=[info(available='0.7.1'),info('0.7.1','0.7.1')]
        self.check.side_effect=m.PatchError('fixture check failed')
        with self.assertRaises(m.PatchError): self.l.run('upgrade')
        self.apply.assert_not_called()
        self.assertNotIn(('systemctl','start','php-fpm'),self.events)

    def test_restart_failure_stops_both(self):
        self.native_states=[info(available='0.7.1'),info('0.7.1','0.7.1')]
        cmd=m.command
        orig=cmd.side_effect
        def fail(args,**kw):
            orig(args,**kw)
            if args==['systemctl','start','httpd']: raise m.subprocess.CalledProcessError(1,args)
        cmd.side_effect=fail
        with self.assertRaises(m.subprocess.CalledProcessError): self.l.run('upgrade')
        self.subrun.assert_called_with(['systemctl','stop','httpd','php-fpm'],check=False)

    def test_restart_waits_for_stable_individual_states(self):
        self.native_states=[info(available='0.7.1'),info('0.7.1','0.7.1')]
        active=mock.Mock(returncode=0,stdout='active\n')
        activating=mock.Mock(returncode=3,stdout='activating\n')
        # A transient active sample followed by a regression must not suffice.
        self.subrun.side_effect=[active,active,activating,active,active,active,active,active]
        self.l.run('upgrade')
        self.assertEqual([call[0][0] for call in self.subrun.call_args_list],
                         [['systemctl','is-active',s] for s in m.SERVICES]*4)
        self.assertEqual(self.sleep.call_count,3)

    def test_one_inactive_service_stops_both_after_bounded_wait(self):
        self.native_states=[info(available='0.7.1'),info('0.7.1','0.7.1')]
        active=mock.Mock(returncode=0,stdout='active\n')
        inactive=mock.Mock(returncode=3,stdout='inactive\n')
        self.subrun.side_effect=[active,inactive]*10+[active]
        with self.assertRaisesRegex(m.PatchError,'php-fpm=inactive'):
            self.l.run('upgrade')
        self.assertEqual(self.sleep.call_count,9)
        self.assertEqual(self.subrun.call_count,21)
        self.subrun.assert_called_with(['systemctl','stop','httpd','php-fpm'],check=False)

    def test_active_text_with_nonzero_exit_is_not_success(self):
        self.native_states=[info(available='0.7.1'),info('0.7.1','0.7.1')]
        self.subrun.return_value=mock.Mock(returncode=1,stdout='active\n')
        with self.assertRaisesRegex(m.PatchError,'code 1'):
            self.l.run('upgrade')
        self.subrun.assert_called_with(['systemctl','stop','httpd','php-fpm'],check=False)

    def test_restart_probe_timeout_stops_both(self):
        self.native_states=[info(available='0.7.1'),info('0.7.1','0.7.1')]
        self.subrun.side_effect=[m.subprocess.TimeoutExpired(['systemctl'],5),mock.Mock(returncode=0)]
        with self.assertRaises(m.subprocess.TimeoutExpired):
            self.l.run('upgrade')
        self.subrun.assert_called_with(['systemctl','stop','httpd','php-fpm'],check=False)

    def test_backup_failure_precedes_restore(self):
        self.l.backup.side_effect=OSError('fixture')
        with self.assertRaises(OSError): self.l.run('upgrade')
        self.l.restore.assert_not_called()
        self.assertNotIn(('systemctl','start','httpd'),self.events)

    def test_uninstall_restore_then_native_then_archive(self):
        target=self.root/m.PLUGIN
        target.mkdir(parents=True)
        (target/'plugin.php').write_text('fixture')
        archive=self.root/'archive'; archive.mkdir()
        self.l.archive=str(archive)
        self.native_states=[info(None,'0.6.3',False),info(None,None,False,False)]
        m.inspect_core.side_effect=lambda *a:('original',None)
        self.l.run('uninstall')
        self.expect_order('backup','restore','native_unregister','native_status','rebuild',
                          ('systemctl','start','httpd'))
        self.assertFalse(target.exists())
        self.assertTrue((archive/'MultiFactorAuth/plugin.php').exists())
        self.apply.assert_not_called()

    def test_uninstall_refuses_unconfirmed_native_removal(self):
        target=self.root/m.PLUGIN; target.mkdir(parents=True)
        self.native_states=[info()]
        with self.assertRaises(m.PatchError): self.l.run('uninstall')
        self.assertTrue(target.exists())
        self.l.rebuild.assert_not_called()

    def test_wrong_operation_no_service_change(self):
        with self.assertRaises(m.PatchError): self.l.run('install')
        self.assertEqual(self.events,['preflight'])

    def test_lock_excludes_parallel_operation(self):
        with m.locked(self.l.root):
            with self.assertRaises(m.PatchError):
                with m.locked(self.l.root): pass

    def test_plugin_symlink_and_write_permission_rejected(self):
        target=self.root/m.PLUGIN
        target.parent.mkdir(parents=True)
        target.symlink_to(self.root)
        with self.assertRaises(m.PatchError): m.inspect_plugin_path(self.l.root)
        target.unlink(); target.mkdir()
        (target/'plugin.php').write_text("<?php\n$id = 'mfa10';\n$version = '0.7.1';\n")
        self.assertEqual(m.inspect_plugin_path(self.l.root,True),'0.7.1')
        for version in ('0.6.3','0.7.0'):
            (target/'plugin.php').write_text("<?php\n$id = 'mfa10';\n$version = '"+version+"';\n")
            self.assertEqual(m.inspect_plugin_path(self.l.root,True),version)
        target.chmod(0o777)
        with self.assertRaises(m.PatchError): m.inspect_plugin_path(self.l.root,True)

    def test_missing_key_with_retained_tables_rejected(self):
        with mock.patch.object(m,'KEY',str(self.root/'does-not-exist')):
            with self.assertRaises(m.PatchError): m.Lifecycle.verify_key(self.l,m.TABLES,create=True)

    def test_zero_policy_only_new_explicit_path(self):
        import enrollment_core as en
        with mock.patch.object(en.shutil,'which',return_value='/usr/bin/mysql'), \
             mock.patch.object(en.subprocess,'run') as r:
            r.return_value.returncode=0; r.return_value.stdout='2\n4\n2\n1\n0\n0\n'
            with self.assertRaises(m.PatchError): en.database_preflight('fixture',6)
            en.database_preflight('fixture',6,allow_empty=True)
            r.return_value.stdout='2\n4\n2\n0\n0\n0\n' # invalid rescue must still refuse
            with self.assertRaises(m.PatchError): en.database_preflight('fixture',6,allow_empty=True)
            r.return_value.stdout='2\n4\n2\n1\n0\n1\n' # incoherent policy
            with self.assertRaises(m.PatchError): en.database_preflight('fixture',6,allow_empty=True)

    def test_native_helper_never_authenticates_or_activates(self):
        source=(ROOT/'tools/native-plugin-lifecycle.php').read_text()
        self.assertIn("PHP_SAPI === 'cli'",source)
        self.assertIn('posix_geteuid() !== 0',source)
        self.assertIn('hash_equals($identity',source)
        self.assertIn('$plugin->uninstall()',source)
        self.assertIn('$plugin->update()',source)
        self.assertNotIn('->authenticate(',source)
        self.assertNotIn('->activate(',source)
        self.assertNotIn('DROP TABLE',source)


if __name__=='__main__':
    unittest.main(verbosity=2)
