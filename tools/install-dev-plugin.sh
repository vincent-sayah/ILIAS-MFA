#!/usr/bin/env bash
# Installation du prototype volontairement inactif sur une VM de test ILIAS 10.2.
set -euo pipefail
umask 022

repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
root="${1:-/var/www/ilias}"
[[ -d "$root" ]] || { echo "Racine ILIAS absente : $root" >&2; exit 2; }
root="$(cd -- "$root" && pwd -P)"
base="$root/public/Customizing/global/plugins"
target="$base/Services/Authentication/AuthenticationHook/MultiFactorAuth"
source_dir="$repo/plugin/MultiFactorAuth"

[[ -r "$root/ilias_version.php" ]] || { echo 'Version ILIAS non vérifiable.' >&2; exit 2; }
grep -Eq 'ILIAS_VERSION_NUMERIC[[:space:]]*=[[:space:]]*"10\.2"' "$root/ilias_version.php" \
    || { echo 'Ce prototype cible exclusivement ILIAS 10.2.' >&2; exit 2; }
[[ -d "$base" ]] || { echo 'Racine des plugins ILIAS absente.' >&2; exit 2; }
[[ -d "$source_dir" ]] || { echo 'Sources du prototype absentes.' >&2; exit 2; }
if [[ -e "$target" || -L "$target" ]]; then
    echo "Installation interrompue : le chemin existe déjà : $target" >&2
    exit 3
fi

php_bin="${PHP_BIN:-$(command -v php || true)}"
[[ -n "$php_bin" && -x "$php_bin" ]] || { echo 'PHP CLI introuvable.' >&2; exit 2; }
while IFS= read -r -d '' file; do
    "$php_bin" -l "$file"
done < <(find "$source_dir" -type f -name '*.php' -print0)

"$php_bin" "$repo/tests/check-plugin.php" "$root"

mkdir -p -- "$(dirname -- "$target")"
mkdir -- "$target"
cp -R -- "$source_dir/." "$target/"
printf '\nPrototype 0.1.1 copié vers %s\n' "$target"
echo 'Aucune méthode MFA activée. Reconstruire ensuite les métadonnées/autoload ILIAS.'
echo 'Dans l’administration ILIAS, installer le plugin sans l’activer.'
