#!/usr/bin/env bash
# Deploy the 1.0.0 candidate; policy integration is applied separately to isolated ILIAS 10.2 / 10.12.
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
ilias_version="$(sed -nE 's/^[[:space:]]*const[[:space:]]+ILIAS_VERSION_NUMERIC[[:space:]]*=[[:space:]]*"([^"]+)"[[:space:]]*;.*/\1/p' "$root/ilias_version.php")"
[[ "$ilias_version" == '10.2' || "$ilias_version" == '10.12' ]] \
    || { echo 'Ce pilote cible exclusivement ILIAS 10.2 et 10.12.' >&2; exit 2; }
[[ -d "$base" && -d "$source_dir" ]] || { echo 'Racine ou sources du plugin absentes.' >&2; exit 2; }
[[ -n "$php_bin" && -x "$php_bin" ]] || { echo 'PHP CLI introuvable.' >&2; exit 2; }
if [[ -L "$target" ]]; then
    echo 'Le chemin du plugin est un lien symbolique : opération interrompue.' >&2
    exit 3
fi
if [[ -e "$target" ]]; then
    [[ "$mode" == '--upgrade' && -f "$target/plugin.php" ]] || {
        echo 'Le plugin existe déjà. Utiliser --upgrade pour les versions 0.1.1, 0.2.0, 0.2.1, 0.3.0, 0.4.0, 0.4.1, 0.5.0, 0.6.0-alpha1, 0.6.0-alpha2, 0.6.1, 0.6.2, 0.6.3, 0.7.0, 0.7.1, 0.8.0, 0.9.0 ou 1.0.0.' >&2; exit 3;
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
          grep -Fq "\$version = '0.7.1';" "$target/plugin.php" ||
          grep -Fq "\$version = '0.8.0';" "$target/plugin.php" ||
          grep -Fq "\$version = '0.9.0';" "$target/plugin.php" ||
          grep -Fq "\$version = '1.0.0';" "$target/plugin.php"; } || {
        echo 'Version du plugin à mettre à jour vers 1.0.0 non reconnue.' >&2; exit 3;
    }
    [[ "$ilias_version" == '10.2' ]] || grep -Fq "\$version = '0.8.0';" "$target/plugin.php" || grep -Fq "\$version = '0.9.0';" "$target/plugin.php" || grep -Fq "\$version = '1.0.0';" "$target/plugin.php" || {
        echo 'ILIAS 10.12 : seules les versions MFA 0.8.0, 0.9.0 et 1.0.0 sont compatibles avec ce cycle.' >&2; exit 3;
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
"$php_bin" "$repo/tests/test-core-lifecycle.php" "$ilias_version"
"$php_bin" "$repo/tests/test-core-lifecycle.php" '10.3'
"$php_bin" "$repo/tests/test-pilot-target.php"

"$python_bin" -B "$repo/tests/test-multi-core-patch.py"
"$python_bin" -B "$repo/tests/test-lifecycle-070.py"
"$python_bin" -B "$repo/tests/test-integrity-100.py"
"$python_bin" -B "$repo/tests/test-transport-100.py"
"$python_bin" -B "$repo/tests/test-role-090.py"
"$php_bin" "$repo/tests/test-role-form-090.php"
"$php_bin" "$repo/tests/test-login-challenge.php"
"$php_bin" "$repo/tests/test-rate-limit-071.php"
"$python_bin" -B "$repo/tests/test-version-080.py" --root "$root"
# Historical exact-reference tests belong to v10.2. On v10.12 use the
# explicit new recipe above and keep the independent structural checks.
legacy_reference=()
if [[ "$ilias_version" == '10.2' ]]; then legacy_reference=(--root "$root"); fi
"$python_bin" -B "$repo/tests/test-rate-recipe-071.py" "${legacy_reference[@]}"
"$python_bin" -B "$repo/tests/test-user-policy-structure.py"
"$python_bin" -B "$repo/tests/test-policy-recipe.py" "${legacy_reference[@]}"
"$php_bin" "$repo/tests/test-user-policy.php"
"$python_bin" -B "$repo/tests/test-enrollment-recipe.py" "${legacy_reference[@]}"
"$php_bin" "$repo/tests/test-enrollment-store.php"
"$python_bin" -B "$repo/tests/test-personal-recipe.py" "${legacy_reference[@]}"
"$php_bin" "$repo/tests/test-personal-action.php"
"$python_bin" -B "$repo/tests/test-audit-structure.py" "${legacy_reference[@]}"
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
cp -- "$repo/src/AuditStore.php" "$repo/src/RolePolicyStore.php" "$stage/src/"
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
printf '\nCandidat 1.0.0 copié vers %s\n' "$target"
[[ -z "$backup" ]] || printf 'Ancienne version conservée hors du webroot : %s/MultiFactorAuth\n' "$backup"
echo 'Avec umask 022, reconstruire les artefacts ILIAS, puis mettre à jour (ou installer) le plugin dans l’administration.'
echo 'Ne pas activer le plugin. Le raccord au login reste non appliqué ; suivre le guide 1.0.0 et tools/mfa-lifecycle.py.'
