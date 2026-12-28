#!/usr/bin/env bash
# Deploy the 0.7.1 candidate; policy integration is applied separately to the isolated ILIAS 10.2 VM.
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
packages=(spomky-labs/otphp bacon/bacon-qr-code dasprid/enum)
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
        echo 'Le plugin existe déjà. Utiliser --upgrade pour les versions 0.1.1, 0.2.0, 0.2.1, 0.3.0, 0.4.0, 0.4.1, 0.5.0, 0.6.0-alpha1, 0.6.0-alpha2, 0.6.1, 0.6.2, 0.6.3, 0.7.0 ou 0.7.1.' >&2; exit 3;
    }
    grep -Fq "\$id = 'mfa10';" "$target/plugin.php" &&
        { grep -Fq "\$version = '0.1.1';" "$target/plugin.php" ||
          grep -Fq "\$version = '0.2.0';" "$target/plugin.php" ||
          grep -Fq "\$version = '0.2.1';" "$target/plugin.php" ||
          grep -Fq "\$version = '0.3.0';" "$target/plugin.php" ||
          grep -Fq "\$version = '0.4.0';" "$target/plugin.php" ||
          grep -Fq "\$version = '0.4.1';" "$target/plugin.php" ||
          grep -Fq "\$version = '0.5.0';" "$target/plugin.php" ||
          grep -Fq "\$version = '0.6.0-alpha1';" "$target/plugin.php" ||
          grep -Fq "\$version = '0.6.0-alpha2';" "$target/plugin.php" ||
          grep -Fq "\$version = '0.6.1';" "$target/plugin.php" ||
          grep -Fq "\$version = '0.6.2';" "$target/plugin.php" ||
          grep -Fq "\$version = '0.6.3';" "$target/plugin.php" ||
          grep -Fq "\$version = '0.7.0';" "$target/plugin.php" ||
          grep -Fq "\$version = '0.7.1';" "$target/plugin.php"; } || {
        echo 'Seules les mises à jour 0.1.1, 0.2.0, 0.2.1, 0.3.0, 0.4.0, 0.4.1, 0.5.0, 0.6.0-alpha1 ou 0.6.0-alpha2 ou 0.6.1 ou 0.6.2 ou 0.6.3 ou 0.7.0 ou 0.7.1 vers 0.7.1 sont autorisées.' >&2; exit 3;
    }
elif [[ "$mode" == '--upgrade' ]]; then
    echo 'Plugin à mettre à jour introuvable.' >&2
    exit 3
fi

[[ -f "$repo/composer.lock" && -f "$repo/vendor/autoload.php" ]] || {
    echo 'Dépendances absentes. Voir le guide 0.5.0 et exécuter Composer dans le dépôt ILIAS-MFA, pas dans ILIAS.' >&2; exit 2;
}
for package in "${packages[@]}"; do
    [[ -d "$repo/vendor/$package/src" && -f "$repo/vendor/$package/LICENSE" && -f "$repo/vendor/$package/composer.json" ]] || {
        echo "Sources ou licence absentes : $package" >&2; exit 2;
    }
done
"$php_bin" -r '
    require $argv[1];
    if (!extension_loaded("gd") || !function_exists("imagepng") || !extension_loaded("iconv")) {
        fwrite(STDERR, "Extensions GD (PNG) et iconv requises.\n"); exit(1);
    }
    foreach (["spomky-labs/otphp" => "11.6.0", "bacon/bacon-qr-code" => "3.1.1", "dasprid/enum" => "1.0.7"] as $package => $version) {
        if (!\Composer\InstalledVersions::isInstalled($package)
            || ltrim((string) \Composer\InstalledVersions::getPrettyVersion($package), "v") !== $version) {
            fwrite(STDERR, "Version de dépendance inattendue : $package ($version requis).\n");
            exit(1);
        }
    }
' -- "$repo/vendor/autoload.php"

[[ ! -e "$root/.mfa-core-patch" && ! -L "$root/.mfa-core-patch" && ! -e "$root/.mfa-login-runtime" && ! -L "$root/.mfa-login-runtime" ]] || {
    echo 'Transaction cœur active : exécuter restore avant le déploiement.' >&2; exit 3;
}
core_files=(
  components/ILIAS/Authentication/classes/Provider/class.ilAuthProviderDatabase.php
  components/ILIAS/Authentication/classes/Frontend/class.ilAuthFrontend.php
  components/ILIAS/Authentication/classes/class.ilAuthSession.php
  components/ILIAS/Init/classes/class.ilStartUpGUI.php
  components/ILIAS/User/classes/Settings/class.ilPersonalSettingsGUI.php
)
for file in "${core_files[@]}"; do
    [[ -r "$root/$file" ]] || { echo "Source du cœur introuvable : $file" >&2; exit 3; }
    if grep -Eq 'MultiFactorAuth 0\.4\.0: reversible maintenance probe|MultiFactorAuth 0\.5\.0: scoped login qualification|MultiFactorAuth 0\.6\.0-alpha2: individual policy qualification|MultiFactorAuth 0\.6\.1: enrollment qualification|MultiFactorAuth 0\.6\.2: personal settings qualification' "$root/$file"; then
        echo 'Correctif détecté : exécuter restore avant le déploiement.' >&2; exit 3
    fi
done
python_bin="$(command -v python3 || command -v /usr/libexec/platform-python || true)"
[[ -n "$python_bin" ]] || { echo 'Python 3 requis pour les tests du gestionnaire.' >&2; exit 2; }
# Test only disposable fixtures; no core modification here.
"$python_bin" -B "$repo/tests/test-core-patch.py" \
    --reference-file "$root/components/ILIAS/Authentication/classes/Provider/class.ilAuthProviderDatabase.php" \
    --php "$php_bin"
"$php_bin" "$repo/tests/test-core-lifecycle.php"
"$php_bin" "$repo/tests/test-pilot-target.php"

"$python_bin" -B "$repo/tests/test-multi-core-patch.py"
"$python_bin" -B "$repo/tests/test-lifecycle-070.py"
"$php_bin" "$repo/tests/test-login-challenge.php"
"$php_bin" "$repo/tests/test-rate-limit-071.php"
"$python_bin" -B "$repo/tests/test-rate-recipe-071.py" --root "$root"
"$python_bin" -B "$repo/tests/test-user-policy-structure.py"
"$python_bin" -B "$repo/tests/test-policy-recipe.py" --root "$root"
"$php_bin" "$repo/tests/test-user-policy.php"
"$python_bin" -B "$repo/tests/test-enrollment-recipe.py" --root "$root"
"$php_bin" "$repo/tests/test-enrollment-store.php"
"$python_bin" -B "$repo/tests/test-personal-recipe.py" --root "$root"
"$php_bin" "$repo/tests/test-personal-action.php"
"$python_bin" -B "$repo/tests/test-audit-structure.py" --root "$root"
"$php_bin" "$repo/tests/test-audit.php"

echo '=== Validation des sources ==='
"$php_bin" "$repo/tests/check-plugin.php" "$root"
"$php_bin" "$repo/tests/test-totp.php"
"$php_bin" "$repo/tests/test-pilot.php"
"$php_bin" "$repo/tests/test-qr.php"

# Stage outside the web root and away from the core Composer classmap.
stage="$(mktemp -d "$root/.mfa-stage.XXXXXX")"
trap '[[ ! -d "$stage" ]] || rm -rf -- "$stage"' EXIT
cp -R -- "$source_dir/." "$stage/"
# Runtime is staged separately outside the public directory by maintenance.
rm -rf -- "$stage/runtime"
mkdir -p -- "$stage/src"
cp -- "$repo/src/AuditStore.php" "$stage/src/"
cp -- "$repo/src/"{FactorStore,TotpService,SecretCipher,PilotEnrollment,ProvisioningQr,PilotTarget,SqlUserPolicyStore,EnrollmentStore,RecoveryCodes}.php "$stage/src/"
for package in "${packages[@]}"; do
    mkdir -p -- "$stage/vendor/$package"
    cp -R -- "$repo/vendor/$package/src" "$stage/vendor/$package/"
    cp -- "$repo/vendor/$package/LICENSE" "$repo/vendor/$package/composer.json" "$stage/vendor/$package/"
done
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
printf '\nCandidat 0.7.1 copié vers %s\n' "$target"
[[ -z "$backup" ]] || printf 'Ancienne version conservée hors du webroot : %s/MultiFactorAuth\n' "$backup"
echo 'Avec umask 022, reconstruire les artefacts ILIAS, puis mettre à jour (ou installer) le plugin dans l’administration.'
echo 'Ne pas activer le plugin. Le raccord au login reste non appliqué ; suivre le guide 0.7.1 et tools/mfa-lifecycle.py.'
