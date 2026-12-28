#!/usr/bin/env bash
# Root-only orchestrator for an isolated AlmaLinux 8 / ILIAS 10.2 VM.
# Restores the exact transaction with its own manager before deploy/uninstall.
set -euo pipefail
umask 022
[[ $EUID -eq 0 ]] || { echo 'Exécuter en root.' >&2; exit 2; }
repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
action="${1:-}"
root="${2:-/var/www/ilias}"
[[ "$action" == 'prepare-upgrade' || "$action" == 'prepare-uninstall' ]] || {
    echo 'Usage : maintenance-063.sh prepare-upgrade|prepare-uninstall /var/www/ilias --confirm-isolated-vm' >&2; exit 2; }
[[ "${3:-}" == '--confirm-isolated-vm' ]] || { echo 'Confirmation VM isolée obligatoire.' >&2; exit 2; }
[[ "$(realpath -- "$root")" == "$root" && -d "$root" ]] || { echo 'Racine invalide.' >&2; exit 2; }
python_bin="$(command -v python3 || command -v /usr/libexec/platform-python)"
php_bin="${PHP_BIN:-/usr/bin/php}"
maintenance="$repo/plugin/MultiFactorAuth/maintenance"
# Root-owned manifest determines the manager; no shell eval or web command.
manager="$("$python_bin" -B - "$root" "$maintenance" <<'PY'
import os,sys,json,re
from pathlib import Path
sys.path.insert(0,sys.argv[2])
from core_patch import trusted,read_file
root=sys.argv[1]
trusted(root,directory=True)
state=os.path.join(root,'.mfa-core-patch')
runtime=os.path.join(root,'.mfa-login-runtime')
if not os.path.lexists(state):
    if os.path.lexists(runtime):
        raise SystemExit('Runtime orphelin : diagnostic manuel requis.')
    print('audit_core.py')
else:
    trusted(state,directory=True,private=True)
    file=os.path.join(state,'manifest.json')
    trusted(file,private=True)
    manifest=json.loads(read_file(file).decode('utf-8'))
    bundle=manifest.get('bundle','')
    mapping={'mfa063':'audit_core.py','mfa062':'personal_core.py','mfa061':'enrollment_core.py','mfa060a2':'policy_core.py','mfa050':'login_core.py'}
    match=re.fullmatch(r'(mfa063|mfa062|mfa061|mfa060a2|mfa050)-102-[1-9][0-9]{0,9}-[0-9a-f]{64}',bundle)
    if manifest.get('schema')!=2 or not match:
        raise SystemExit('Transaction inconnue : utiliser le gestionnaire original.')
    print(mapping[match[1]])
PY
)"
if [[ "$action" == 'prepare-upgrade' ]] && ! grep -Fq "\$version = '0.6.3';" "$repo/plugin/MultiFactorAuth/plugin.php"; then
    echo 'Ce dépôt ne contient plus le candidat 0.6.3 : utiliser tools/mfa-lifecycle.py.' >&2
    exit 2
fi
echo "Gestionnaire de restauration sélectionné : $manager"
systemctl stop httpd php-fpm
trap 'echo "Échec de maintenance : ne pas redémarrer avant vérification/restauration du cœur." >&2' ERR
"$python_bin" "$maintenance/$manager" restore --root "$root" --php "$php_bin"
# The new manager checks all five exact original hashes and absent runtime.
"$python_bin" "$maintenance/audit_core.py" status --root "$root" --php "$php_bin"
if [[ "$action" == 'prepare-upgrade' ]]; then
    bash "$repo/tools/deploy-dev-plugin.sh" "$root" --upgrade
    (cd "$root"; COMPOSER_ALLOW_SUPERUSER=1 composer dump-autoload --no-interaction)
fi
systemctl start php-fpm
systemctl start httpd
systemctl is-active php-fpm httpd
if [[ "$action" == 'prepare-upgrade' ]]; then
    echo 'Cœur original restauré, plugin copié. Mettre à jour vers 0.6.3 dans les Plugins ILIAS (DB-Version 7 requise).'
else
    echo 'Cœur original restauré. Désinstaller maintenant le plugin depuis les Plugins ILIAS. Aucune suppression de données par ce script.'
fi
