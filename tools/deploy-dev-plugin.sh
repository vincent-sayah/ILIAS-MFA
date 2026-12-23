#!/usr/bin/env bash
# Deploy the non-enforcing 0.2.1 pilot to the isolated ILIAS 10.2 VM.
# Run the installed-dependency tests before copying; never modify ILIAS core.
set -euo pipefail
umask 022

repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
root="${1:-/var/www/ilias}"
mode="${2:-}"
[[ -d "$root" ]] || { echo "Racine ILIAS absente : $root" >&2; exit 2; }
root="$(cd -- "$root" && pwd -P)"
base="$root/public/Customizing/global/plugins"
target="$base/Services/Authentication/AuthenticationHook/MultiFactorAuth"
source_dir="$repo/plugin/MultiFactorAuth"
otp_dir="$repo/vendor/spomky-labs/otphp"
php_bin="${PHP_BIN:-$(command -v php || true)}"

[[ "$mode" == '' || "$mode" == '--upgrade' ]] || { echo 'Option inconnue.' >&2; exit 2; }
[[ -r "$root/ilias_version.php" ]] || { echo 'Version ILIAS non vérifiable.' >&2; exit 2; }
grep -Eq 'ILIAS_VERSION_NUMERIC[[:space:]]*=[[:space:]]*"10\.2"' "$root/ilias_version.php" \
    || { echo 'Ce pilote cible exclusivement ILIAS 10.2.' >&2; exit 2; }
[[ -d "$base" && -d "$source_dir" ]] || { echo 'Racine ou sources du plugin absentes.' >&2; exit 2; }
[[ -n "$php_bin" && -x "$php_bin" ]] || { echo 'PHP CLI introuvable.' >&2; exit 2; }
if [[ -L "$target" ]]; then
    echo 'Le chemin du plugin est un lien symbolique : opération interrompue.' >&2
    exit 3
fi
if [[ -e "$target" ]]; then
    [[ "$mode" == '--upgrade' && -f "$target/plugin.php" ]] || {
        echo 'Le plugin existe déjà. Utiliser --upgrade pour les versions 0.1.1 ou 0.2.0.' >&2; exit 3;
    }
    grep -Fq "\$id = 'mfa10';" "$target/plugin.php" &&
        { grep -Fq "\$version = '0.1.1';" "$target/plugin.php" ||
          grep -Fq "\$version = '0.2.0';" "$target/plugin.php"; } || {
        echo 'Seules les mises à jour 0.1.1 ou 0.2.0 vers 0.2.1 sont autorisées.' >&2; exit 3;
    }
elif [[ "$mode" == '--upgrade' ]]; then
    echo 'Plugin à mettre à jour introuvable.' >&2
    exit 3
fi

[[ -f "$repo/composer.lock" && -f "$repo/vendor/autoload.php" && -f "$otp_dir/LICENSE" && -d "$otp_dir/src" ]] || {
    echo 'Dépendances absentes. Exécuter composer install dans le dépôt ILIAS-MFA, pas dans ILIAS.' >&2; exit 2;
}
"$php_bin" -r 'require $argv[1]; exit(\Composer\InstalledVersions::getPrettyVersion("spomky-labs/otphp") === "11.6.0" ? 0 : 1);' -- "$repo/vendor/autoload.php" \
    || { echo 'OTPHP 11.6.0 est requis.' >&2; exit 2; }

echo '=== Validation des sources ==='
"$php_bin" "$repo/tests/check-plugin.php" "$root"
"$php_bin" "$repo/tests/test-totp.php"
"$php_bin" "$repo/tests/test-pilot.php"

# Stage outside the web root and away from the core Composer classmap.
stage="$(mktemp -d "$root/.mfa-stage.XXXXXX")"
trap '[[ ! -d "$stage" ]] || rm -rf -- "$stage"' EXIT
cp -R -- "$source_dir/." "$stage/"
mkdir -p -- "$stage/src" "$stage/vendor/spomky-labs/otphp"
cp -- "$repo/src/"{FactorStore,TotpService,SecretCipher,PilotEnrollment}.php "$stage/src/"
cp -R -- "$otp_dir/src" "$stage/vendor/spomky-labs/otphp/"
cp -- "$otp_dir/LICENSE" "$otp_dir/composer.json" "$stage/vendor/spomky-labs/otphp/"
# cp -R can retain restrictive source modes even with umask 022.
# Only normalize the staged distributable plugin, never the existing ILIAS
# tree, the repository, the backup, or the encryption key.
if [[ -n "$(find "$stage" ! -type d ! -type f -print -quit)" ]]; then
    echo 'Le plugin contient un lien ou fichier spécial : déploiement interrompu.' >&2
    exit 3
fi
find "$stage" -type d -exec chmod 0755 {} +
find "$stage" -type f -exec chmod 0644 {} +
if [[ -n "$(find "$stage" \( -type d ! -perm 0755 -o -type f ! -perm 0644 \) -print -quit)" ]]; then
    echo 'Permissions du plugin préparé non conformes.' >&2
    exit 3
fi
echo 'OK : permissions du plugin préparé (répertoires 0755, fichiers 0644).'
while IFS= read -r -d '' file; do
    "$php_bin" -l "$file"
done < <(find "$stage/classes" "$stage/src" "$stage/plugin.php" "$stage/vendor/mfa-otp-bootstrap.php" -type f -name '*.php' -print0)

echo '=== Validation avec les dépendances natives ILIAS ==='
"$php_bin" "$repo/tests/test-deployed-domain.php" "$root" "$stage"

backup=''
mkdir -p -- "$(dirname -- "$target")"
if [[ -d "$target" ]]; then
    backup="$(mktemp -d "$root/.mfa-backup.XXXXXX")"
    mv -- "$target" "$backup/MultiFactorAuth"
fi
if ! mv -- "$stage" "$target"; then
    if [[ -n "$backup" && ! -e "$target" ]]; then
        mv -- "$backup/MultiFactorAuth" "$target"
    fi
    echo 'Déploiement interrompu ; vérifier les chemins, restaurer la sauvegarde si nécessaire.' >&2
    exit 4
fi
printf '\nPilote 0.2.1 copié vers %s\n' "$target"
[[ -z "$backup" ]] || printf 'Ancienne version conservée hors du webroot : %s/MultiFactorAuth\n' "$backup"
echo 'Avec umask 022, reconstruire les artefacts ILIAS, puis mettre à jour (ou installer) le plugin dans l’administration.'
echo 'Ne pas activer le plugin : le pilote ne protège pas les connexions ILIAS.'
