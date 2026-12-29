# MultiFactorAuth pour ILIAS 10

**Version 1.1.0 — candidat de qualification de l'installation native.**

Ce dépôt contient uniquement le paquet distribuable `MultiFactorAuth` et ce guide. Le raccord de connexion 1.0.0 a été qualifié sur une VM ILIAS 10.12. Le nouveau cycle Composer/PHP + interface ILIAS doit encore être qualifié sur une installation vierge. Ne pas déployer cette version en production avant cette qualification et la revue de sécurité.

## Fonctionnalités

- Double authentification locale : mot de passe ILIAS puis code TOTP à six chiffres (30 secondes), compatible avec Google Authenticator et autres applications TOTP compatibles RFC 6238.
- Association par QR code généré localement ou saisie manuelle de la clé ; aucun service QR distant.
- Secret TOTP chiffré, clé maîtresse hors du répertoire public ; prévention de la réutilisation d'un code déjà consommé.
- Huit codes de récupération à usage unique ; renouvellement et révocation des anciens codes ; leur valeur n'est pas conservée en clair.
- Activation personnelle pour les utilisateurs éligibles, onglet MFA dans les paramètres personnels, consultation du nombre de codes de récupération restants.
- Obligation MFA par compte ou par action administrative sur les membres d'un rôle éligible. La sélection par rôle applique une politique **individuelle** aux membres concernés au moment de l'action ; ce n'est pas une règle d'héritage dynamique pour les futurs membres.
- Enrôlement autorisé, réinitialisation du facteur et gestion administrative des politiques. Les révisions de politique invalident les anciennes preuves de session.
- Après cinq validations MFA consécutives refusées, blocage individuel de cinq minutes avec délai restant ; une réussite remet à zéro le quota. Un autre compte n'est pas bloqué par ce quota.
- Journal d'audit MFA accessible aux administrateurs système : filtres par compte, événement et période, export CSV borné, sans mot de passe, TOTP, clé ni code de récupération.
- Vérification des sources officielles d'ILIAS, sauvegarde des cinq fichiers modifiés et restauration réversible par le plugin, hors du répertoire public.

## Prérequis et limites

- Uniquement **ILIAS 10.2 ou 10.12 d'origine**, authentification locale, un seul client ILIAS et MariaDB locale (tables InnoDB). Les versions intermédiaires ne sont pas prises en charge. LDAP, SAML, CAS, OIDC, SOAP, LTI, autres entrées et configurations multi-clients ne sont pas qualifiés.
- Linux avec systemd, GNU coreutils, Apache `httpd` et `php-fpm` (noms des services de la procédure), PHP CLI 8.2/8.3 avec GD, iconv, sodium et POSIX, Composer 2 à jour. Utiliser un PHP CLI de même version que PHP-FPM. Le compte système PHP-FPM et son groupe doivent être de même nom dans cette procédure (par exemple `apache`).
- Horloge serveur et téléphone synchronisées (NTP), sauvegarde intégrale VM/base/fichiers, accès shell administrateur et compte de secours ILIAS local et actif doté du rôle administrateur système. Ce compte est explicitement exempté du MFA et doit être protégé et contrôlé séparément. Les comptes administrateurs système ne sont pas éligibles à l'enrôlement de cette version.
- **HTTPS indispensable en production** : HTTP n'est admis que pour un laboratoire isolé, sans données ni identifiants réels. Cette version exige la confirmation explicite de la VM de qualification.
- Les sources ILIAS et le plugin doivent être fiables, non modifiables par PHP-FPM ; aucun `chmod 777`, aucun `sudo` accordé au serveur web. Le répertoire des données, caches et journaux conserve ses permissions fonctionnelles propres.
- Installation neuve seulement : les cinq tables MFA doivent être absentes et aucune version du plugin ne doit être enregistrée dans ILIAS. Une ancienne transaction doit être restaurée avec son propre gestionnaire avant de changer de version. **Ne pas utiliser ce paquet pour mettre à niveau 1.0.0.**

## Installation (sans Python)

Les commandes ci-dessous sont destinées à l'administrateur système. Adapter les cinq valeurs suivantes. L'ID est celui du **véritable compte de secours**, pas une valeur à supposer : le vérifier dans l'administration ILIAS et tester sa connexion avant la maintenance.

```bash
ROOT=/var/www/ilias
WEB=apache
DB=ilias
CLIENT=monclient # remplacer par le client réel
RESCUE=6 # exemple : vérifier l’ID du compte de secours réel
SLOT="$ROOT/public/Customizing/global/plugins/Services/Authentication/AuthenticationHook"
PLUGIN="$SLOT/MultiFactorAuth"
```

### 1. Déposer le plugin

Exécuter en root, après sauvegarde. Télécharger par Git dans un emplacement de travail hors du webroot, ou transférer le répertoire `MultiFactorAuth` depuis l'archive GitHub par SFTP. Ne jamais déposer `.git` ni l'intégralité du dépôt dans le répertoire public.

```bash
umask 022
systemctl stop httpd php-fpm
mkdir -p "$SLOT"
git clone https://github.com/vincent-sayah/ILIAS10-MFA.git /opt/ILIAS10-MFA
# La destination doit être absente : ne pas écraser un plugin existant.
test ! -e "$PLUGIN" && test ! -L "$PLUGIN" && \
  cp -a /opt/ILIAS10-MFA/MultiFactorAuth "$PLUGIN"
```

Si la copie est refusée, interrompre l'installation. Vérifier la provenance du code et l'absence de liens symboliques/fichiers spéciaux avant d'exécuter Composer.

### 2. Propriétaire et permissions

Le plugin doit appartenir à root et être lisible par PHP-FPM, mais non modifiable par ce dernier. Si l'installation ILIAS a été copiée avec `apache:apache`, sécuriser explicitement les chemins du raccord. Ce bloc ne modifie ni les données utilisateur ni les autres répertoires inscriptibles. Sur une installation déjà sécurisée, vérifier plutôt que modifier les droits.

```bash
chown -R "root:$WEB" "$PLUGIN"
find "$PLUGIN" -type d -exec chmod 0755 {} +
find "$PLUGIN" -type f -exec chmod 0644 {} +

DIRS=(
  "$ROOT" "$ROOT/components" "$ROOT/components/ILIAS"
  "$ROOT/components/ILIAS/Authentication"
  "$ROOT/components/ILIAS/Authentication/classes"
  "$ROOT/components/ILIAS/Authentication/classes/Frontend"
  "$ROOT/components/ILIAS/Authentication/classes/Provider"
  "$ROOT/components/ILIAS/Init" "$ROOT/components/ILIAS/Init/classes"
  "$ROOT/components/ILIAS/User" "$ROOT/components/ILIAS/User/classes"
  "$ROOT/components/ILIAS/User/classes/Settings"
  "$ROOT/public" "$ROOT/public/Customizing"
  "$ROOT/public/Customizing/global" "$ROOT/public/Customizing/global/plugins"
  "$ROOT/public/Customizing/global/plugins/Services"
  "$ROOT/public/Customizing/global/plugins/Services/Authentication" "$SLOT"
)
FILES=(
  "$ROOT/ilias_version.php"
  "$ROOT/components/ILIAS/Authentication/classes/class.ilAuthSession.php"
  "$ROOT/components/ILIAS/Authentication/classes/class.ilAuthUtils.php"
  "$ROOT/components/ILIAS/Authentication/classes/class.ilAuthStatus.php"
  "$ROOT/components/ILIAS/Authentication/classes/class.ilAuthModeDetermination.php"
  "$ROOT/components/ILIAS/Authentication/classes/Provider/class.ilAuthProviderDatabase.php"
  "$ROOT/components/ILIAS/Authentication/classes/Provider/class.ilAuthProviderFactory.php"
  "$ROOT/components/ILIAS/Authentication/classes/Frontend/class.ilAuthFrontend.php"
  "$ROOT/components/ILIAS/Authentication/classes/Frontend/class.ilAuthFrontendHTTP.php"
  "$ROOT/components/ILIAS/Init/classes/class.ilStartUpGUI.php"
  "$ROOT/components/ILIAS/Init/classes/class.ilInitialisation.php"
  "$ROOT/components/ILIAS/User/classes/Settings/class.ilPersonalSettingsGUI.php"
)
# Vérifier que tous les chemins sont les fichiers/répertoires réels attendus,
# sans alias ni symlink, avant d'exécuter ces commandes.
chown "root:$WEB" "${DIRS[@]}" "${FILES[@]}"
chmod 0755 "${DIRS[@]}"
chmod 0644 "${FILES[@]}"
```

Même si seuls ces chemins sont contrôlés par la recette, l'administrateur doit vérifier l'intégrité de **tout le code ILIAS et de son Composer** avant son exécution privilégiée. Ne jamais exécuter Composer en root sur du code modifiable par un tiers non fiable.

### 3. Lancer Composer

Vérifier l'horloge (`timedatectl`, `chronyc tracking` le cas échéant) et les services arrêtés. Les dépendances sont téléchargées à l'extérieur du webroot. Le script Composer du plugin déclenche automatiquement la préparation PHP, la vérification des références et la sauvegarde du cœur. Il reconstruit aussi les artefacts natifs ILIAS. Le code PHP ne s'exécute pas depuis une requête HTTP.

```bash
export MFA_CONFIRM_TEST=1 MFA_DATABASE="$DB" MFA_CLIENT_ID="$CLIENT"
export MFA_RESCUE_USER_ID="$RESCUE" MFA_WEB_USER="$WEB"
COMPOSER_ALLOW_SUPERUSER=1 COMPOSER_VENDOR_DIR="$ROOT/.mfa-dependencies" \
    composer --working-dir="$PLUGIN" install --no-dev --no-plugins --no-interaction --prefer-dist
```

En cas d'erreur, **ne pas redémarrer les services**, ne pas supprimer les sauvegardes. La commande de restauration ci-dessous permet de remettre le cœur d'origine si le journal est présent et cohérent. Composer installe trois bibliothèques directement épinglées ; ce candidat ne fournit pas encore de fichier `composer.lock`, il faut donc vérifier les dépendances résolues avant un usage réel (`composer audit` avec la même valeur de `COMPOSER_VENDOR_DIR`).

Vérifier la préparation :

```bash
COMPOSER_ALLOW_SUPERUSER=1 composer --working-dir="$PLUGIN" mfa:status
```

Les cinq fichiers doivent être `patched`, le runtime présent et vérifié. Les tables seront créées par ILIAS, **pas** par cette commande. En attendant l'installation native des tables, le raccord refuse les connexions qui ne peuvent pas vérifier leur politique ; seul le compte de secours doit être utilisé. Restreindre l'accès réseau à l'administrateur pendant toute cette opération.

```bash
systemctl start php-fpm
systemctl start httpd
systemctl is-active php-fpm httpd
```

### 4. Installer, activer et configurer dans ILIAS

1. Se connecter avec le compte de secours.
2. Ouvrir **Administration → Plugins** et rechercher `MultiFactorAuth`.
3. Choisir **Installer**. ILIAS exécute les sept migrations et crée les cinq tables MFA. Vérifier la version `1.1.0` et la DB-Version `7`.
4. Choisir **Activer**. L'activation est refusée si le raccord, les tables, la clé ou le compte de secours ne sont pas vérifiés.
5. Choisir **Configurer**. Tester dans un premier temps un seul utilisateur local non administrateur ; imposer le MFA et autoriser l'enrôlement après vérification de son identité. Ne pas utiliser le secours comme compte de test.
6. Dans une nouvelle session, connecter ce compte avec son mot de passe, scanner le QR code, saisir un TOTP valide, puis conserver les huit codes de récupération hors ligne. Se déconnecter et vérifier que la prochaine connexion exige un nouveau TOTP.

## Fonctionnement quotidien

L'utilisateur peut consulter son onglet **Double authentification (MFA)** dans les paramètres personnels, activer son facteur lorsqu'il est éligible et renouveler les codes de récupération avec les vérifications demandées. Lorsqu'une politique impose le MFA, le mot de passe seul ne suffit pas. L'administrateur peut gérer les politiques par compte, effectuer une action administrative sur un rôle, réinitialiser un facteur et consulter/exporter le journal d'audit. Après perte du téléphone, utiliser un code de récupération restant ; à défaut, demander un réenrôlement à l'administrateur après vérification d'identité.

Si des codes valides sont refusés, vérifier d'abord l'heure serveur et téléphone. Ne pas élargir la fenêtre TOTP ni désactiver la protection pour compenser une horloge décalée. Ne jamais transmettre un QR code, la clé de configuration, un code de récupération ou une capture qui les contient.

## Désinstallation et restauration

Un bouton dans ILIAS ne peut pas restaurer des fichiers appartenant à root sans donner des privilèges dangereux au processus web. La restauration est donc exécutée par **le plugin lui-même via Composer**, en maintenance système. La désactivation et la désinstallation natives sont bloquées tant que le cœur n'est pas restitué. Les mêmes empreintes officielles sont contrôlées avant et après.

1. Sauvegarder la VM, la base et la clé ; isoler l'accès réseau afin qu'aucun utilisateur protégé ne puisse se connecter pendant la période où le MFA va être retiré.
2. Arrêter les services, puis restaurer les fichiers et vérifier le statut :

```bash
systemctl stop httpd php-fpm
MFA_CONFIRM_TEST=1 COMPOSER_ALLOW_SUPERUSER=1 \
    composer --working-dir="$PLUGIN" mfa:restore
COMPOSER_ALLOW_SUPERUSER=1 composer --working-dir="$PLUGIN" mfa:status
```

Le gestionnaire archive les sauvegardes dans le répertoire ILIAS, hors du webroot. Le résultat attendu est `cœur original`. Les tables et la clé sont conservées. Si une empreinte ou une métadonnée est incohérente, la restauration refuse d'écraser les fichiers ; garder les archives et revenir à la sauvegarde si nécessaire.

3. Redémarrer uniquement sous accès administrateur isolé. Dans **Administration → Plugins**, désactiver puis désinstaller le plugin. Vérifier son état natif avant de déplacer le répertoire `MultiFactorAuth` hors du webroot. Arrêter de nouveau les services pour ce déplacement ; reconstruire les artefacts avec `composer dump-autoload --no-interaction` depuis la racine ILIAS, vérifier et rouvrir les services.
4. Les cinq tables sont volontairement conservées pour pouvoir récupérer les données. Ne les supprimer qu'après sauvegarde et sur décision explicite de l'administrateur. Une suppression efface définitivement politiques, facteurs, codes de récupération, défis, quotas et journal. Prévoir un nouvel enrôlement de tous les utilisateurs. Ne pas supprimer la clé si des données chiffrées doivent être récupérées.

## Qualification à réaliser avant diffusion stable

- Installation native vierge : découverte, installation DB 7, activation et configuration ; accès du secours et des comptes ordinaires.
- Enrôlement, TOTP correct/incorrect/rejoué ; absence de session sans TOTP, récupération et blocage de cinq minutes ; politiques et rôle ; paramètres personnels et audit.
- Restauration en cas d'échec et restauration normale, désinstallation native, contrôle des cinq fichiers et des références non modifiées, réinstallation vierge.
- Qualification sur les deux versions exactes, environnement HTTPS, vérification des chemins d'accès alternatifs et revue de sécurité indépendante.

## Composants externes

ILIAS est distribué sous GPL-3.0 ; les raccords ciblent les sources officielles [v10.2](https://github.com/ILIAS-eLearning/ILIAS/tree/v10.2) et [v10.12](https://github.com/ILIAS-eLearning/ILIAS/tree/v10.12). Les notices de licence des bibliothèques OTPHP, BaconQrCode et DASPRiD Enum sont fournies par Composer et copiées avec leurs sources lors de la préparation. Aucune clé secrète, donnée client, archive de sauvegarde ni table SQL réelle n'est incluse dans ce dépôt.
