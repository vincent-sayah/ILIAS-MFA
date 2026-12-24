#!/usr/bin/env bash
# Select one local test account for enrollment only; never modify ILIAS or its DB.
set -euo pipefail
umask 077
export LC_ALL=C

[[ "$EUID" -eq 0 ]] || { echo 'Exécuter comme root.' >&2; exit 2; }
[[ "$#" -ge 2 && "$#" -le 3 ]] || {
    echo 'Usage : bash configure-pilot-user.sh USER_ID LOGIN [GROUPE_PHP]' >&2; exit 2;
}
id="$1"
login="$2"
group="${3:-apache}"
[[ "$id" =~ ^[1-9][0-9]{0,9}$ && "$id" -le 2147483647 && "$login" =~ ^[A-Za-z0-9._-]{1,64}$ ]] || {
    echo 'Identifiant ou login de test non valide.' >&2; exit 2;
}
getent group "$group" >/dev/null || { echo 'Groupe PHP-FPM introuvable.' >&2; exit 2; }

dir='/etc/ilias-mfa'
file="$dir/pilot-user"
[[ -d "$dir" && ! -L "$dir" ]] || {
    echo 'Répertoire de clé absent ou non conforme. Ne pas régénérer la clé existante.' >&2; exit 2;
}
owner="$(stat -c '%u' -- "$dir")"
perm="$(stat -c '%a' -- "$dir")"
[[ "$owner" == 0 ]] && (( (8#$perm & 0022) == 0 )) || {
    echo 'Répertoire de configuration non protégé.' >&2; exit 2;
}
[[ -f "$dir/master.key" && ! -L "$dir/master.key" ]] || { echo 'Clé existante introuvable.' >&2; exit 2; }
if [[ -e "$file" || -L "$file" ]]; then
    echo 'Sélecteur déjà présent. Aucune modification ; vérifier la configuration existante.' >&2
    exit 3
fi

stage="$(mktemp "$dir/.pilot-user.XXXXXX")"
trap 'rm -f -- "$stage"' EXIT
printf '%s\t%s\n' "$id" "$login" > "$stage"
chown root:"$group" "$stage"
chmod 0640 "$stage"
# Atomic create without replacing an existing selector.
ln -- "$stage" "$file"
rm -- "$stage"
printf 'Compte de test sélectionné pour enrôlement : %s (ID %s).\n' "$login" "$id"
echo 'Aucune politique MFA active, aucun fichier du cœur modifié.'
