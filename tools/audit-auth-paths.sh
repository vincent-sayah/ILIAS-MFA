#!/usr/bin/env bash
# Read-only source audit for the ILIAS 10.2 local MFA integration.
set -euo pipefail
export LC_ALL=C

root="${1:-/var/www/ilias}"
[[ -d "$root" ]] || { echo "Racine ILIAS absente : $root" >&2; exit 2; }
root="$(cd -- "$root" && pwd -P)"
cd -- "$root"
[[ -r ilias_version.php && -d components/ILIAS && -d public ]] || {
    echo 'Racine ILIAS non reconnue.' >&2; exit 2;
}
grep -Eq 'ILIAS_VERSION_NUMERIC[[:space:]]*=[[:space:]]*"10\.2"' ilias_version.php || {
    echo 'Ce relevé de référence cible exclusivement ILIAS 10.2.' >&2; exit 2;
}
command -v git >/dev/null || { echo 'Git est requis pour comparer les empreintes des fichiers.' >&2; exit 2; }

printf '=== ILIAS MFA : CARTOGRAPHIE AUTHENTIFICATION (LECTURE SEULE) ===\nRacine : %s\n\n' "$root"
grep -E 'const ILIAS_VERSION(_NUMERIC)?[[:space:]]*=' ilias_version.php

echo
echo '--- Empreintes des fichiers de référence du tag officiel v10.2 ---'
differences=0
while read -r expected file; do
    if [[ ! -r "$file" || ! -f "$file" ]]; then
        printf 'ABSENT   %s\n' "$file"
        differences=$((differences+1))
        continue
    fi
    actual="$(git hash-object --no-filters -- "$file")"
    if [[ "$actual" == "$expected" ]]; then
        printf 'OK       %s\n' "$file"
    else
        printf 'DIFF     %s\n         attendu : %s\n         observé : %s\n' "$file" "$expected" "$actual"
        differences=$((differences+1))
    fi
done <<'FINGERPRINTS'
8abe9b96a365d9b55b1853a08f96b5f806965294 components/ILIAS/Authentication/classes/class.ilAuthUtils.php
a7011a0cd3137858e2db37622178a38feb03167b components/ILIAS/Authentication/classes/class.ilAuthModeDetermination.php
b376938e687ba86832d88a0e6c9bda2d8ed39e12 components/ILIAS/Authentication/classes/Provider/class.ilAuthProviderDatabase.php
c037e5286c1518e264c6fedcd2ec0a110284e992 components/ILIAS/Authentication/classes/Provider/class.ilAuthProviderFactory.php
886ded126dcc1cb9c800c39247fb848c0eecfe3e components/ILIAS/Authentication/classes/Frontend/class.ilAuthFrontend.php
23fbbba91f49d6ef7863f3a836ad2d766f99a2d2 components/ILIAS/Authentication/classes/Frontend/class.ilAuthFrontendHTTP.php
9da2b11d9611575696ff47cf33bdd5a8e8714266 components/ILIAS/Authentication/classes/class.ilAuthSession.php
2a177deda009088836cd1761e11211084cef544a components/ILIAS/Authentication/classes/class.ilAuthStatus.php
e7ed5df2e52a8e977311f6d87760b4577fef2135 components/ILIAS/Init/classes/class.ilStartUpGUI.php
c09eba2a475d4cf6e906477bd3cc224b1d0e0308 components/ILIAS/Init/classes/class.ilInitialisation.php
FINGERPRINTS

# Restrict the search to distributed code. No client data, configuration,
# database, sessions, logs or secrets. -o prints only the matched token, not
# the whole source line. This inventory is not proof of complete coverage.
pattern='->setAuthenticated[[:space:]]*\([[:space:]]*(true|false)?|->withoutPasswordVerification[[:space:]]*\(|_authsession_(authenticated|user_id)|->setStatus\([[:space:]]*ilAuthStatus::STATUS_AUTHENTICATED|::resumeUserSession[[:space:]]*\('
echo
echo '--- Appels et marqueurs de création/reprise de session dans components/ILIAS ---'
if grep -rnoHE --include='*.php' --exclude-dir=test --exclude-dir=tests --exclude-dir=Tests \
    --exclude-dir=vendor --exclude-dir=node_modules -- "$pattern" components/ILIAS; then
    :
else
    rc=$?
    [[ "$rc" == 1 ]] || { echo 'Relevé des composants interrompu.' >&2; exit "$rc"; }
fi

echo
echo '--- Marqueurs dans les points d’entrée PHP publics ---'
shopt -s nullglob
entries=(public/*.php)
if (("${#entries[@]}" > 0)); then
    if grep -noHE -- "$pattern" "${entries[@]}"; then
        :
    else
        rc=$?
        [[ "$rc" == 1 ]] || { echo 'Relevé des points d’entrée interrompu.' >&2; exit "$rc"; }
    fi
fi

echo
printf 'Bilan : %s fichier(s) de référence absent(s) ou différent(s).\n' "$differences"
echo 'Inventaire statique : les chemins effectivement activés doivent être qualifiés séparément.'
echo 'Aucune modification, aucune connexion à la base, aucune lecture de données utilisateur.'
echo 'Le rapport ne constitue pas une preuve d’absence de contournement MFA.'
