#!/usr/bin/env bash
# One deployment key per isolated ILIAS VM, never inside the webroot/repo.
set -euo pipefail
umask 077
[[ "$EUID" -eq 0 ]] || { echo 'Exécuter comme root.' >&2; exit 2; }
group="${1:-apache}"
getent group "$group" >/dev/null || { echo "Groupe PHP-FPM introuvable : $group" >&2; exit 2; }
dir='/etc/ilias-mfa'
key="$dir/master.key"
[[ ! -L "$dir" && ! -L "$key" ]] || { echo 'Lien symbolique refusé.' >&2; exit 2; }
if [[ -e "$key" ]]; then
    echo "La clé existe déjà : $key. Aucune modification."
    echo 'Ne pas régénérer une clé employée par des facteurs existants.'
    exit 0
fi
install -d -o root -g "$group" -m 0750 "$dir"
php_bin="${PHP_BIN:-$(command -v php || true)}"
[[ -n "$php_bin" && -x "$php_bin" ]] || { echo 'PHP CLI introuvable.' >&2; exit 2; }
"$php_bin" -r '
    $fp = fopen($argv[1], "xb");
    if ($fp === false) { exit(1); }
    $bytes = random_bytes(32);
    if (fwrite($fp, $bytes) !== 32 || !fflush($fp)) { fclose($fp); exit(1); }
    fclose($fp);
' -- "$key"
chown root:"$group" "$key"
chmod 0640 "$key"
echo "Clé de 32 octets créée hors du webroot : $key (root:$group, 0640)."
echo 'Ne jamais afficher, transmettre ou publier le contenu de cette clé.'
