#!/usr/bin/env bash
# Diagnostic sans écriture sur ILIAS. Exécuter avec bash.
set -u

root="${1:-/var/www/ilias}"
if [[ ! -d "$root" ]]; then
    printf 'ERREUR : racine ILIAS absente : %s\n' "$root" >&2
    exit 2
fi
root="$(cd -- "$root" && pwd -P)" || exit 2
warnings=0
warn() {
    printf 'ATTENTION : %s\n' "$1"
    warnings=$((warnings + 1))
}

printf '\n=== ILIAS MFA : DIAGNOSTIC EN LECTURE SEULE ===\n'
printf 'Racine ILIAS : %s\n' "$root"

printf '\n--- Version ILIAS ---\n'
version_file=''
for candidate in "$root/ilias_version.php" "$root/public/ilias_version.php"; do
    if [[ -r "$candidate" ]]; then
        version_file="$candidate"
        break
    fi
done
if [[ -n "$version_file" ]]; then
    grep -E 'ILIAS_VERSION(_NUMERIC)?[[:space:]]*=' "$version_file" || warn 'Constantes de version non identifiées.'
    if ! grep -Eq 'ILIAS_VERSION_NUMERIC[[:space:]]*=[[:space:]]*"10\.(2|12)"' "$version_file"; then
        # La version est affichée ci-dessus ; cette vérification n'est pas une certification.
        warn 'Une version cible exacte 10.2 ou 10.12 n’a pas été confirmée par le diagnostic.'
    fi
else
    warn 'Fichier ilias_version.php introuvable ou non lisible.'
fi

printf '\n--- API d’authentification ---\n'
auth="$root/components/ILIAS/Authentication/classes"
for rel in class.ilAuthPlugin.php class.ilAuthUtils.php class.ilAuthModeDetermination.php \
    Provider/class.ilAuthProvider.php Provider/class.ilAuthProviderDatabase.php \
    Provider/class.ilAuthProviderFactory.php Frontend/class.ilAuthFrontend.php; do
    if [[ -r "$auth/$rel" ]]; then
        printf 'OK  %s\n' "$rel"
    else
        warn "Fichier absent ou non lisible : $rel"
    fi
done
if [[ -r "$auth/class.ilAuthPlugin.php" ]]; then
    printf '\nSignatures des méthodes abstraites du hook :\n'
    grep -nE 'abstract (public )?function' "$auth/class.ilAuthPlugin.php" || warn 'Signatures non identifiées.'
fi
auth_definition="$root/components/ILIAS/Authentication/interfaces/interface.ilAuthDefinition.php"
if [[ -r "$auth_definition" ]]; then
    printf '\nContrat hérité ilAuthDefinition :\n'
    grep -nE 'public[[:space:]]+function[[:space:]]+' "$auth_definition" || warn 'Signatures de l’interface non identifiées.'
else
    warn 'Interface ilAuthDefinition absente ou non lisible.'
fi
if [[ -r "$root/components/ILIAS/Authentication/service.xml" ]]; then
    grep -n 'AuthenticationHook' "$root/components/ILIAS/Authentication/service.xml" || warn 'Slot AuthenticationHook non identifié.'
else
    warn 'Descripteur du service Authentication non lisible.'
fi

printf '\n--- Emplacement prévu du plugin ---\n'
plugin_base="$root/public/Customizing/global/plugins/Services/Authentication/AuthenticationHook"
printf 'Candidat (à confirmer) : %s/MultiFactorAuth\n' "$plugin_base"
if [[ -d "$root/public/Customizing/global/plugins" ]]; then
    printf 'OK  racine de personnalisation existante\n'
    if [[ -d "$plugin_base" ]]; then
        printf 'OK  répertoire du slot existant\n'
    else
        printf 'INFO : le répertoire du slot n’existe pas encore ; aucune création effectuée.\n'
    fi
else
    warn 'Racine public/Customizing/global/plugins non trouvée.'
fi

printf '\n--- PHP CLI ---\n'
php_bin="${PHP_BIN:-}"
if [[ -z "$php_bin" ]]; then
    php_bin="$(command -v php || true)"
fi
if [[ -n "$php_bin" && -x "$php_bin" ]]; then
    printf 'Binaire : %s\n' "$php_bin"
    "$php_bin" -r 'echo "PHP ", PHP_VERSION, " (", PHP_SAPI, ")", PHP_EOL;' \
        || warn 'Impossible d’exécuter le binaire PHP.'
    if ! "$php_bin" -r 'exit(version_compare(PHP_VERSION,"8.2.0",">=") ? 0 : 1);'; then
        warn 'PHP CLI est inférieur à 8.2 ou la version n’est pas lisible.'
    fi
    for extension in hash sodium openssl mbstring; do
        if "$php_bin" -r 'exit(extension_loaded($argv[1]) ? 0 : 1);' -- "$extension"; then
            printf 'OK  extension %s\n' "$extension"
        else
            warn "Extension PHP CLI manquante : $extension"
        fi
    done
else
    warn 'Binaire PHP CLI non trouvé ; renseigner PHP_BIN.'
fi
printf 'INFO : comparer PHP CLI et la version réellement utilisée par PHP-FPM.\n'
printf 'Binaires PHP Remi éventuellement installés :\n'
for candidate in /opt/remi/php*/root/usr/bin/php; do
    [[ -x "$candidate" ]] && printf '  %s\n' "$candidate"
done

printf '\n--- Synchronisation horaire (TOTP) ---\n'
if command -v timedatectl >/dev/null 2>&1; then
    sync="$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)"
    if [[ "$sync" == 'yes' ]]; then
        printf 'OK  horloge signalée synchronisée\n'
    elif [[ "$sync" == 'no' ]]; then
        warn 'Horloge signalée non synchronisée.'
    else
        warn 'État NTP non disponible ; contrôler le service horaire.'
    fi
else
    warn 'timedatectl absent ; contrôler le service horaire.'
fi

printf 'Heure UTC : '
date -u '+%Y-%m-%d %H:%M:%S UTC'
if command -v chronyc >/dev/null 2>&1; then
    tracking="$(LC_ALL=C chronyc -n tracking 2>/dev/null)" || tracking=''
    sources="$(LC_ALL=C chronyc -n sources -v 2>/dev/null)" || sources=''
    if [[ -z "$tracking" || -z "$sources" ]]; then
        warn 'Chrony : mesures indisponibles.'
    else
        printf '%s\n%s\n' "$tracking" "$sources"
        if ! printf '%s\n' "$tracking" | grep -Eq '^Leap status[[:space:]]*:[[:space:]]*Normal[[:space:]]*$'; then
            warn 'Chrony : état Leap différent de Normal.'
        fi
        if ! printf '%s\n' "$tracking" | awk -F: '/^System time[[:space:]]*:/ { n=split($2,a," "); if (n>=2 && a[1] ~ /^[0-9]+([.][0-9]+)?$/ && a[1] <= 1) ok=1 } END { exit !ok }'; then
            warn 'Chrony : correction restante supérieure à une seconde ou non interprétable.'
        fi
        if ! printf '%s\n' "$sources" | grep -Eq '^[=^]\*[[:space:]]'; then
            warn 'Chrony : aucune source réseau sélectionnée.'
        fi
    fi
else
    printf 'INFO : chronyc absent ; vérifier le service NTP utilisé.\n'
fi
printf 'INFO : comparer aussi l’heure avec le téléphone ; ces contrôles ne prouvent pas la justesse UTC.\n'
printf '\n=== BILAN ===\n'
printf '%s avertissement(s). Aucune modification ILIAS effectuée.\n' "$warnings"
printf 'Ne pas activer de nouvelle méthode d’authentification avant la qualification.\n'
if (( warnings > 0 )); then
    exit 1
fi
exit 0
