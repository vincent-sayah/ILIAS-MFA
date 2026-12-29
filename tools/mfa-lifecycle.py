#!/usr/bin/env python3
"""MultiFactorAuth 1.0.0: coordinated lifecycle on isolated ILIAS 10.2 / 10.12.

Native registration uses the web account, never a privileged PHP web action.
Both the legacy and 0.7.1 recipes are recognized for restoration.
"""
import argparse
import contextlib
import fcntl
import grp
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, 'plugin/MultiFactorAuth/maintenance'))
import audit_core as audit
from core_patch import PatchError, require, trusted, read_file, sync_dir
from login_core import PLUGIN, RUNTIME, STATE, stopped
from enrollment_core import validate_rescue_id

VERSION = '1.0.0'
VERSIONS = ('0.6.3', '0.7.0', '0.7.1', '0.8.0', '0.9.0', VERSION)
TABLES = tuple('auth_authhk_mfa10_' + suffix for suffix in
               ('audit', 'login_attempt', 'login_chal', 'policy', 'totp'))
KEY = '/etc/ilias-mfa/master.key'
WEB = 'apache'
SERVICES = ('httpd', 'php-fpm')


def command(args, **kw):
    subprocess.run(args, check=True, **kw)


def output(args, **kw):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            universal_newlines=True, **kw)
    require(result.returncode == 0, 'Échec de ' + os.path.basename(args[0]) + ' (sortie privée non affichée).')
    return result.stdout.strip()


def wait_for_web_services():
    # Check each unit separately: a combined is-active call is not a reliable
    # all-units check. Require two consecutive complete active observations,
    # allowing a short, bounded settling period after systemctl start.
    consecutive = 0
    for attempt in range(10):
        observations = []
        for service in SERVICES:
            result = subprocess.run(['systemctl', 'is-active', service],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    universal_newlines=True, timeout=5)
            state = result.stdout.strip()
            observations.append((service, state, result.returncode))
        if all(state == 'active' and code == 0 for _, state, code in observations):
            consecutive += 1
            if consecutive == 2:
                print('Services vérifiés : httpd et php-fpm actifs.', flush=True)
                return
        else:
            consecutive = 0
        if attempt < 9:
            time.sleep(1)
    detail = ', '.join('{}={} (code {})'.format(service, state or 'inconnu', code)
                       for service, state, code in observations)
    raise PatchError('Redémarrage incomplet ou instable : ' + detail)


def sha_file(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def trusted_chain(path, directory=True):
    path = os.path.abspath(path)
    require(os.path.realpath(path) == path, 'Lien symbolique refusé : ' + path)
    parent = os.path.dirname(path)
    while parent != '/':
        trusted(parent, directory=True)
        parent = os.path.dirname(parent)
    trusted(path, directory=directory)


def inspect_plugin_path(root, strict=False):
    """No root write through a link or an Apache-writable ancestor."""
    current = root
    for part in PLUGIN.split('/'):
        current = os.path.join(current, part)
        if not os.path.lexists(current):
            break
        require(os.path.isdir(current) and not os.path.islink(current),
                'Chemin de plugin non sûr : ' + current)
        if strict:
            trusted(current, directory=True)
    target = os.path.join(root, PLUGIN)
    if os.path.lexists(target):
        plugin = os.path.join(target, 'plugin.php')
        if strict:
            trusted(plugin)
        else:
            require(os.path.isfile(plugin) and not os.path.islink(plugin),
                    'Fichier plugin.php invalide.')
        with open(plugin, 'rb') as handle:
            data = handle.read(8192)
        require(b"$id = 'mfa10';" in data, 'Identité du plugin inattendue.')
        versions = re.findall(rb"\$version = '([^']+)';", data)
        require(len(versions) == 1 and versions[0].decode('ascii') in VERSIONS,
                'Seules les versions 0.6.3, 0.7.0, 0.7.1, 0.8.0, 0.9.0 et 1.0.0 sont prises en charge.')
        if strict:
            for parent, directories, files in os.walk(target, followlinks=False):
                for name in directories:
                    trusted(os.path.join(parent, name), directory=True)
                for name in files:
                    trusted(os.path.join(parent, name))
        return versions[0].decode('ascii')
    return None


def inspect_core(root, php):
    m, uid, epoch = audit.manager(root, php)
    states = m.status()
    runtime = os.path.join(root, RUNTIME)
    if os.path.lexists(m.state):
        require(states == ['patched'] * len(m.specs) and os.path.isdir(runtime),
                'Transaction incomplète : restauration contrôlée nécessaire.')
        audit.verify_mode(root, m.specs, uid, epoch)
        return 'patched', uid
    require(states == ['original'] * len(m.specs) and not os.path.lexists(runtime),
            'Runtime orphelin ou cœur non original.')
    return 'original', None


@contextlib.contextmanager
def locked(root):
    path = os.path.join(root, '.mfa-lifecycle.lock')
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        trusted(path, private=True)
        s, t = os.fstat(fd), os.lstat(path)
        require((s.st_dev, s.st_ino) == (t.st_dev, t.st_ino), 'Verrou remplacé.')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise PatchError('Une autre maintenance MFA est en cours.')
        yield
    finally:
        os.close(fd)


class Lifecycle:
    def __init__(self, args):
        self.root, self.php = args.root, args.php
        self.database, self.client, self.rescue = args.database, args.client_id, args.rescue_user_id
        require(re.fullmatch(r'[A-Za-z0-9_]{1,64}', self.database) is not None, 'Base invalide.')
        require(re.fullmatch(r'[A-Za-z0-9_-]{1,64}', self.client) is not None, 'Client invalide.')
        validate_rescue_id(self.rescue)
        require(os.geteuid() == 0, 'Exécuter en root sur la VM isolée.')
        trusted_chain(self.root)
        self.core_version = audit.core_version(self.root)
        self.mysql = shutil.which('mysql') or shutil.which('mariadb')
        self.dump = shutil.which('mysqldump') or shutil.which('mariadb-dump')
        self.composer = shutil.which('composer')
        self.runuser = shutil.which('runuser')
        require(self.mysql and self.runuser and os.path.isfile(self.php) and os.access(self.php,os.X_OK),
                'MariaDB, runuser et PHP CLI requis.')
        self.identity = self.sql("SELECT SHA2(CONCAT_WS('|',DATABASE(),@@hostname,@@port,@@server_id,@@socket),256);")
        require(re.fullmatch(r'[0-9a-f]{64}',self.identity) is not None, 'Identité SQL invalide.')
        self.archive = None

    def sql(self, sql):
        return output([self.mysql,'--protocol=socket','--batch','--skip-column-names','--raw',
                       '--database='+self.database,'--execute',sql])

    def native(self, action):
        helper = os.path.join(REPO,'tools/native-plugin-lifecycle.php')
        # Native ILIAS receives no credentials, only the explicitly selected
        # client/database and a fingerprint of the local MariaDB socket.
        result = subprocess.run([self.runuser,'-u',WEB,'--',self.php,helper,action,self.root,
                                 self.client,self.database,self.identity], cwd=self.root,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        if result.returncode != 0:
            errors = re.findall(r'(?m)^MFA_LIFECYCLE_ERROR ([a-zA-Z0-9_\\]+)$',result.stderr)
            raise PatchError('API native ILIAS : ' + (errors[-1] if errors else 'initialisation/commande échouée'))
        if action == 'status':
            lines = [line[len('MFA_LIFECYCLE_JSON '):] for line in result.stdout.splitlines()
                     if line.startswith('MFA_LIFECYCLE_JSON ')]
            require(len(lines) == 1,'Réponse native ILIAS absente ou ambiguë.')
            value = json.loads(lines[0])
            require(isinstance(value,dict) and value.get('client') == self.client
                    and value.get('database') == self.database
                    and value.get('ilias_version') == self.core_version
                    and all(type(value.get(k)) is bool for k in ('known','installed','activated'))
                    and value.get('current') in (None,) + VERSIONS
                    and value.get('available') in (None,) + VERSIONS
                    and (value.get('db_version') is None or type(value['db_version']) is int),
                    'État natif inattendu.')
            return value
        require(result.stdout.splitlines().count('MFA_LIFECYCLE_DONE '+action) == 1,
                'Action native non confirmée.')

    def tables(self):
        names = ",".join("'" + t + "'" for t in TABLES)
        rows = self.sql("SELECT TABLE_NAME,ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()"
                        " AND TABLE_NAME IN ("+names+") ORDER BY TABLE_NAME;")
        found = []
        for line in rows.splitlines():
            row = line.split('\t')
            require(len(row)==2 and row[0] in TABLES and row[1]=='InnoDB','Table MFA inattendue ou non InnoDB.')
            found.append(row[0])
        require(not found or tuple(found)==TABLES,'Schéma MFA incomplet : diagnostic manuel requis.')
        return tuple(found)

    def verify_key(self, existing, create=False):
        if not os.path.lexists(KEY):
            require(not existing, 'Clé absente avec données MFA existantes : ne jamais régénérer.')
            if not create:
                print('Clé : absente (création possible uniquement sans tables MFA).',flush=True)
                return
            directory = os.path.dirname(KEY)
            gid = grp.getgrnam(WEB).gr_gid
            if not os.path.lexists(directory):
                os.mkdir(directory,0o750)
                os.chown(directory,0,gid)
            trusted_chain(directory)
            fd = os.open(KEY,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,'wb') as handle:
                handle.write(os.urandom(32))
                handle.flush()
                os.fsync(handle.fileno())
                os.fchown(handle.fileno(),0,gid)
                os.fchmod(handle.fileno(),0o640)
            sync_dir(directory)
            print('Clé créée hors du webroot, sans afficher son contenu.',flush=True)
        trusted_chain(os.path.dirname(KEY))
        st = trusted(KEY)
        require(st.st_size==32 and not (stat.S_IMODE(st.st_mode)&0o037),'Clé : permissions ou taille invalides.')
        command([self.runuser,'-u',WEB,'--','test','-r',KEY])
        print('Clé : présente, permissions et lisibilité vérifiées (contenu non affiché).',flush=True)

    def backup(self, tables):
        self.archive = tempfile.mkdtemp(prefix='.mfa-lifecycle-backup-',dir=self.root)
        trusted(self.archive,directory=True,private=True)
        print('Sauvegarde privée : '+self.archive,flush=True)
        if not tables:
            sync_dir(self.archive)
            sync_dir(self.root)
            return None
        path = os.path.join(self.archive,'mfa-tables.sql')
        fd = os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(fd,'wb') as f:
            command([self.dump,'--protocol=socket','--single-transaction','--skip-lock-tables',
                     '--skip-add-drop-table','--skip-triggers','--hex-blob','--skip-dump-date',
                     self.database]+list(tables),stdout=f,stderr=subprocess.DEVNULL)
            f.flush()
            os.fsync(f.fileno())
        require(os.path.getsize(path)>0,'Sauvegarde SQL vide.')
        with open(os.path.join(self.archive,'mfa-tables.sha256'),'x') as f:
            os.chmod(f.name,0o600)
            f.write(sha_file(path)+'  mfa-tables.sql\n')
            f.flush()
            os.fsync(f.fileno())
        sync_dir(self.archive)
        sync_dir(self.root)
        return self.data_digest(tables)

    def data_digest(self, tables):
        if not tables:
            return None
        # Stream data into a private file; never print factors, recovery hashes
        # or any other row data. A stable data-only dump detects changed rows.
        with tempfile.TemporaryFile(mode='w+b',dir=self.root) as f:
            command([self.dump,'--protocol=socket','--single-transaction','--skip-lock-tables',
                     '--skip-triggers','--compact','--no-create-info','--skip-extended-insert',
                     '--order-by-primary','--skip-dump-date','--hex-blob',self.database]+list(tables),
                    stdout=f,stderr=subprocess.DEVNULL)
            f.seek(0)
            h = hashlib.sha256()
            for chunk in iter(lambda:f.read(1024*1024),b''):
                h.update(chunk)
            return h.hexdigest()

    def status(self, strict=False):
        core, uid = inspect_core(self.root,self.php)
        source = inspect_plugin_path(self.root,strict)
        info = self.native('status')
        tables = self.tables()
        require(not info['activated'],'Activation AuthenticationHook inattendue.')
        require(info['installed']==(info['current'] is not None)
                and (info['installed'] or info['db_version'] is None),
                'État natif de version incohérent.')
        require((source is not None)==info['known'] and source==info['available'],
                'État du plugin et autoloader différents : vérifier les artefacts.')
        require(self.core_version == '10.2' or (source in (None, '0.8.0', '0.9.0', VERSION)
                and info['current'] in (None, '0.8.0', '0.9.0', VERSION)),
                'ILIAS 10.12 nécessite la version 0.8.0, 0.9.0 ou 1.0.0 ; ne pas migrer ILIAS avec un raccord actif.')
        require(not info['installed'] or info['db_version']==7,'DB-Version 7 nécessaire.')
        require(core!='patched' or (info['installed'] and uid==self.rescue),
                'Runtime actif sans plugin installé ou compte de secours différent.')
        if core == 'patched':
            mode = json.loads(read_file(os.path.join(self.root,RUNTIME,audit.MODE_FILE)).decode('utf-8'))
            require(source == info['current'] and mode.get('schema') == (5 if source == VERSION else 4 if source in ('0.7.1', '0.8.0', '0.9.0') else 3),
                    'Version native et descripteur runtime incohérents.')
        if tables:
            audit.database_preflight(self.database,self.rescue,allow_empty=True)
        elif info['installed'] or core=='patched':
            raise PatchError('Tables MFA absentes pour un plugin installé.')
        self.verify_key(tables)
        print('ILIAS '+self.core_version+' ; Cœur : '+core+' ; plugin : '+str(source)+' ; état natif : '+str(info['current'])+
              ' ; DB-Version : '+str(info['db_version'])+' ; tables MFA : '+str(len(tables)),flush=True)
        return core, source, info, tables

    def preflight(self, action='check'):
        require(self.dump and self.composer,'mysqldump et Composer requis.')
        # These checks execute no code as the web user with root privileges.
        trusted_chain(REPO)
        for directory in ('tools','src','plugin','plugin/MultiFactorAuth','plugin/MultiFactorAuth/maintenance'):
            trusted_chain(os.path.join(REPO,directory))
        for directory in ('tools','src','plugin','tests'):
            for parent, directories, files in os.walk(os.path.join(REPO,directory),followlinks=False):
                for name in directories:
                    trusted(os.path.join(parent,name),directory=True)
                for name in files:
                    trusted(os.path.join(parent,name))
        inspect_plugin_path(self.root,True)
        if action!='uninstall':
            require(output(['timedatectl','show','-p','NTPSynchronized','--value'])=='yes',
                    'Synchroniser la VM avant toute modification (chrony).')
        states = [subprocess.run(['systemctl','is-active',service],stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT,universal_newlines=True).stdout.strip() for service in SERVICES]
        require(states in (['active','active'],['inactive','inactive']),
                'Les deux services doivent être actifs ou tous deux arrêtés.')
        if action!='uninstall':
            require(os.path.isfile(os.path.join(REPO,'composer.lock')) and
                    os.path.isfile(os.path.join(REPO,'vendor/autoload.php')),
                    'Installer les dépendances épinglées dans le dépôt ILIAS-MFA auparavant.')
            self.account_schema()
            self.role_schema()
            audit.verify_boundary(self.root, self.core_version)
            self.local_inventory()

    def account_schema(self):
        # Verify the runtime's native account projection before downtime,
        # including on a fresh instance with no MFA tables yet. No row or
        # password/hash is selected from usr_data.
        require(self.sql("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE()"
                         " AND TABLE_NAME='usr_data' AND COLUMN_NAME IN"
                         " ('usr_id','login','passwd','passwd_enc_type','passwd_salt','active','auth_mode');") == '7',
                'Colonnes natives de compte ILIAS incompatibles avec le runtime MFA.')
        print('OK SQL : projection du compte local (colonnes uniquement).',flush=True)

    def role_schema(self):
        require(self.sql("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE()"
                         " AND ((TABLE_NAME='object_data' AND COLUMN_NAME IN ('obj_id','type','title'))"
                         " OR (TABLE_NAME='rbac_ua' AND COLUMN_NAME IN ('rol_id','usr_id'))"
                         " OR (TABLE_NAME='settings' AND COLUMN_NAME IN ('module','keyword','value')));") == '8',
                'Colonnes natives des rôles ILIAS incompatibles.')
        require(self.sql("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()"
                         " AND TABLE_TYPE='BASE TABLE' AND ENGINE='InnoDB'"
                         " AND TABLE_NAME IN ('usr_data','object_data','rbac_ua','settings');") == '4',
                'Gestion collective : quatre tables natives InnoDB requises (aucune conversion automatique).')
        print('OK SQL : projection et moteurs des rôles ILIAS.',flush=True)

    def local_inventory(self):
        # Aggregate only; no usernames, identifiers or credentials.
        result = self.sql("SELECT COUNT(*) FROM usr_data u WHERE u.active=1"
                          " AND NOT EXISTS (SELECT 1 FROM settings s WHERE s.module='common'"
                          " AND s.keyword='anonymous_user_id' AND u.usr_id=CAST(s.value AS UNSIGNED))"
                          " AND NOT COALESCE((BINARY u.auth_mode='local' OR (BINARY u.auth_mode='default'"
                          " AND EXISTS (SELECT 1 FROM settings s WHERE s.module='common'"
                          " AND s.keyword='auth_mode' AND s.value='1'))),0);")
        require(re.fullmatch(r'[0-9]+', result) is not None, 'Inventaire des comptes non vérifiable.')
        print('Inventaire : ' + result + ' compte(s) actif(s) hors authentification locale reconnue.', flush=True)
        if result != '0':
            print('ATTENTION : authentifications alternatives hors périmètre de qualification.', flush=True)
        print('Périmètre : VM isolée uniquement ; HTTPS et accès alternatifs restent à qualifier.', flush=True)

    def rebuild(self):
        # Same artifact-generation procedure already qualified in 0.6.3.
        # Only on a trusted isolated VM; a root-run Composer executes native
        # ILIAS code and its build scripts, not a web request.
        env = dict(os.environ,COMPOSER_ALLOW_SUPERUSER='1')
        command([self.composer,'dump-autoload','--no-interaction'],cwd=self.root,env=env)

    def restore(self):
        audit.restore(self.root,self.php)
        require(inspect_core(self.root,self.php)==('original',None),'Restauration incomplète.')

    def run(self, action):
        self.preflight(action)
        core, source, info, tables = self.status(strict=True)
        if action=='deploy':
            action = 'upgrade' if info['installed'] else 'install'
        if action=='install':
            require(core=='original' and not info['installed'],'Installation : utiliser upgrade si déjà installé.')
        elif action=='upgrade':
            require(source in VERSIONS and info['installed'],'Mise à jour : plugin 0.6.3/0.7.0/0.7.1/0.8.0/0.9.0/1.0.0 installé requis.')
        else:
            require(source in VERSIONS,'Désinstallation : plugin présent requis.')
        if action!='uninstall' and source==VERSION and info['current']==VERSION and core=='patched':
            print('1.0.0 déjà appliquée et vérifiée : aucune modification. '
                  'Si services arrêtés, contrôler pourquoi avant redémarrage.',flush=True)
            return
        if action != 'uninstall':
            # Real native DB/lock regression on a disposable schema, before outage.
            # Candidate-specific fixtures also run before stopping web services.
            command([sys.executable,'-B',os.path.join(REPO,'tests/test-integrity-100.py')])
            command([sys.executable,'-B',os.path.join(REPO,'tests/test-transport-100.py')])
            command([self.php,os.path.join(REPO,'tests/test-core-lifecycle.php'),self.core_version])
            command([self.php,os.path.join(REPO,'tests/test-role-form-090.php')])
            command([self.php,os.path.join(REPO,'tests/test-role-native-mariadb.php'),
                     self.root,'--confirm-isolated-vm'])
            command([self.php,os.path.join(REPO,'tests/test-rate-limit-071.php')])
            command([self.php,os.path.join(REPO,'tests/test-rate-limit-native-mariadb.php'),
                     self.root,'--confirm-isolated-vm'])
            if self.core_version == '10.12':
                command([self.php,os.path.join(REPO,'tests/test-audit-native-mariadb.php'),
                         self.root,'--confirm-isolated-vm'])
        # After this boundary, never restart an unqualified or original core
        # on upgrade failure, since doing so would remove MFA enforcement.
        try:
            command(['systemctl','stop']+list(SERVICES))
            stopped()
            # Fresh check with no HTTP/FPM writers.
            core, source, info, tables = self.status(strict=True)
            before = self.backup(tables)
            self.restore()
            if action=='uninstall':
                self.native('unregister')
                registered = self.native('status')
                require(not registered['installed'] and not registered['activated'],
                        'Désinstallation native non confirmée.')
                require(self.tables()==tables and self.data_digest(tables)==before,
                        'Données MFA modifiées : restaurer le snapshot avant redémarrage.')
                target = os.path.join(self.root,PLUGIN)
                os.rename(target,os.path.join(self.archive,'MultiFactorAuth'))
                sync_dir(os.path.dirname(target))
                sync_dir(self.archive)
                self.rebuild()
                registered = self.native('status')
                require(not registered['known'] and not registered['installed'],
                        'Plugin encore découvert après archivage.')
                require(inspect_core(self.root,self.php)==('original',None),'Cœur non restauré.')
                require(self.tables()==tables and self.data_digest(tables)==before,
                        'Données MFA modifiées après reconstruction.')
                print('Désinstallation vérifiée : cœur original, plugin archivé, données conservées.',flush=True)
            else:
                self.verify_key(tables,create=True)
                args = ['bash',os.path.join(REPO,'tools/deploy-dev-plugin.sh'),self.root]
                if source is not None:
                    args.append('--upgrade')
                command(args,env=dict(os.environ,PHP_BIN=self.php))
                self.rebuild()
                candidate = self.native('status')
                require(candidate['known'] and candidate['available']==VERSION and not candidate['activated'],
                        'Nouveau plugin non découvert.')
                self.native('register')
                result = self.native('status')
                require(result['installed'] and not result['activated'] and result['current']==VERSION
                        and result['db_version']==7,'Enregistrement natif 1.0.0/DB 7 non confirmé.')
                require(self.tables()==TABLES,'Tables MFA incomplètes.')
                if tables:
                    require(self.data_digest(tables)==before,'Données MFA modifiées : restauration du snapshot requise.')
                audit.check(self.root,self.php,self.database,self.rescue,allow_empty=True)
                audit.apply(self.root,self.php,self.database,self.rescue,allow_empty=True,expected_version=VERSION)
                require(inspect_core(self.root,self.php)==('patched',self.rescue),'Raccord non vérifié.')
                if tables:
                    require(self.data_digest(tables)==before,'Données MFA modifiées pendant les contrôles.')
                print('1.0.0 installée, DB 7 ; MFA rétabli avant réouverture.',flush=True)
            command(['systemctl','start','php-fpm'])
            command(['systemctl','start','httpd'])
            wait_for_web_services()
        except BaseException:
            # Do not silently restore SQL/native versions or restart with MFA
            # suspended. Retain all archives and stop both services if one
            # started. The core engine itself rolls back partial applications.
            try:
                subprocess.run(['systemctl','stop']+list(SERVICES),check=False)
            except OSError:
                pass
            print('ÉCHEC : services laissés arrêtés ; ne pas redémarrer à l’aveugle. '
                  'Conserver tous les journaux et sauvegardes. Repli VM/BDD si nécessaire.',file=sys.stderr,flush=True)
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['status','check','install','upgrade','deploy','uninstall'])
    parser.add_argument('--root',default='/var/www/ilias')
    parser.add_argument('--php',default='/usr/bin/php')
    parser.add_argument('--database',required=True)
    parser.add_argument('--client-id',required=True)
    parser.add_argument('--rescue-user-id',type=int,required=True)
    parser.add_argument('--confirm-isolated-vm',action='store_true')
    args=parser.parse_args()
    require(args.root==os.path.abspath(args.root),'Racine absolue requise.')
    os.umask(0o022)
    lifecycle=Lifecycle(args)
    if args.action=='status':
        lifecycle.status()
        return
    if args.action=='check':
        lifecycle.status()
        lifecycle.preflight()
        print('OK : préqualification du cycle 1.0.0 ; aucun correctif ni migration appliqué.')
        return
    require(args.confirm_isolated_vm,'Confirmation explicite VM isolée requise.')
    with locked(args.root):
        lifecycle.run(args.action)


if __name__=='__main__':
    try:
        main()
    except (PatchError,OSError,ValueError,subprocess.SubprocessError) as error:
        # subprocess errors may contain command arguments, but never a password.
        print('REFUS : '+str(error),file=sys.stderr)
        sys.exit(1)
