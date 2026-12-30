# MultiFactorAuth pour ILIAS 10

**Version 1.1.1 — candidat de qualification : installation native, permissions compatibles et onglet MFA.**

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
- Administration native : **Administration → Gestion des utilisateurs → Authentification / Nouvelle inscription → MFA**. La configuration du plugin conserve les mêmes fonctionnalités et le diagnostic des permissions.
- Journal d'audit MFA accessible aux administrateurs système : filtres par compte, événement et période, export CSV borné, sans mot de passe, TOTP, clé ni code de récupération.
- Vérification des sources officielles d'ILIAS, sauvegarde des six fichiers modifiés et restauration réversible par le plugin, hors du répertoire public.

## Prérequis et limites

- Uniquement **ILIAS 10.2 ou 10.12 d'origine**, authentification locale, un seul client ILIAS et MariaDB locale (tables InnoDB). Les versions intermédiaires ne sont pas prises en charge. LDAP, SAML, CAS, OIDC, SOAP, LTI, autres entrées et configurations multi-clients ne sont pas qualifiés.
- Linux avec systemd, GNU coreutils, Apache `httpd` et `php-fpm` (noms des services de la procédure), PHP CLI 8.2/8.3 avec GD, iconv, sodium et POSIX, Composer 2 à jour. Utiliser un PHP CLI de même version que PHP-FPM. Le compte système PHP-FPM et son groupe doivent être de même nom dans cette procédure (par exemple `apache`).
- Horloge serveur et téléphone synchronisées (NTP), sauvegarde intégrale VM/base/fichiers, accès shell administrateur et compte de secours ILIAS local et actif doté du rôle administrateur système. Ce compte est explicitement exempté du MFA et doit être protégé et contrôlé séparément. Les comptes administrateurs système ne sont pas éligibles à l'enrôlement de cette version.
- **HTTPS indispensable en production** : HTTP n'est admis que pour un laboratoire isolé, sans données ni identifiants réels. Cette version exige la confirmation explicite de la VM de qualification.
- Deux modes d'installation : **compatible Apache**, avec Composer exécuté sous le compte web non privilégié (par exemple `apache:apache`), ou maintenance privilégiée avec chemins protégés appartenant à root. En mode compatible, le code modifiable par PHP-FPM représente un risque de contournement du MFA ; le diagnostic le signale sans désactiver la protection. En production, privilégier la séparation des propriétaires. Ne jamais donner sudo à Apache ni utiliser `chmod 777`.
- La clé de 32 octets reste dans `/etc/ilias-mfa/master.key`, hors ILIAS, détenue par root et lisible par le groupe web. Ses exigences de sécurité restent bloquantes indépendamment du mode compatible. Les fichiers d’état, les dépendances, les sauvegardes et le verrou sont regroupés sous `$ROOT/.mfa/`, **hors du DocumentRoot** (qui doit être `$ROOT/public`).
- Installation neuve seulement : les cinq tables MFA doivent être absentes et aucune version du plugin ne doit être enregistrée dans ILIAS. Une ancienne transaction doit être restaurée avec son propre gestionnaire avant de changer de version. **Ne pas utiliser ce paquet pour mettre à niveau une installation 1.0.0 ou 1.1.0 active.** Restaurer et désinstaller avec le gestionnaire de la version d'origine avant de préparer une installation vierge. Ne jamais déplacer à la main un runtime actif.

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

### 2. Propriétaire, permissions et clé

**Mode compatible Apache (recommandé pour une qualification sur ILIAS déjà détenu par Apache).** Ce mode évite d'exécuter du code modifiable par Apache avec les privilèges root. Il ne faut pas relancer Composer en root dans cette arborescence.

Après la copie et pendant l'arrêt des services :

```bash
chown -R "$WEB:$WEB" "$PLUGIN"
find "$PLUGIN" -type d -exec chmod 0755 {} +
find "$PLUGIN" -type f -exec chmod 0644 {} +
# Le répertoire ILIAS doit déjà être accessible en écriture au compte web
# pour la préparation (sources ciblées et artefacts).
install -d -m 0755 -o "$WEB" -g "$WEB" "$ROOT/.mfa"
install -d -m 0700 -o "$WEB" -g "$WEB" "$ROOT/.mfa/composer-home"
```

Ne pas modifier récursivement les droits d'une installation déjà durcie. Le mode compatible suppose que les fichiers du cœur ciblés et leurs répertoires sont détenus par le compte web (ou que celui-ci peut lire les chemins non modifiés et écrire les cibles lorsque nécessaire). Ne pas mettre `chmod 777`.

La première création de la clé nécessite root ; ne jamais écraser une clé existante. Vérifier auparavant que `/etc/ilias-mfa` et les éventuels fichiers de clé sont des chemins réels et non des liens symboliques.

```bash
test ! -L /etc/ilias-mfa && test ! -L /etc/ilias-mfa/master.key || exit 1
if [ ! -d /etc/ilias-mfa ]; then
    install -d -m 0750 -o root -g "$WEB" /etc/ilias-mfa
fi
if [ ! -e /etc/ilias-mfa/master.key ]; then
    (umask 077; set -o noclobber; openssl rand 32 > /etc/ilias-mfa/master.key) &&
    chown "root:$WEB" /etc/ilias-mfa/master.key &&
    chmod 0640 /etc/ilias-mfa/master.key || exit 1
fi
runuser -u "$WEB" -- test -r /etc/ilias-mfa/master.key
```

Si une clé existe déjà, ne pas la recréer ni changer son contenu ; le gestionnaire vérifie son format et ses permissions. Les extensions PHP de votre serveur sont nécessaires indépendamment des droits choisis.

### 3. Lancer Composer sous le compte web (sans Python)

Vérifier l'horloge (`timedatectl`, `chronyc tracking`) et les services arrêtés. Les paramètres désignent votre base, votre client et le compte de secours réels. La configuration Composer fixe automatiquement son répertoire de dépendances dans `$ROOT/.mfa/dependencies`. Le script de post-installation prépare les six fichiers du cœur, leurs sauvegardes, le runtime et les artefacts ILIAS.

```bash
runuser -u "$WEB" -- env \
    COMPOSER_HOME="$ROOT/.mfa/composer-home" \
    MFA_CONFIRM_TEST=1 MFA_DATABASE="$DB" MFA_CLIENT_ID="$CLIENT" \
    MFA_RESCUE_USER_ID="$RESCUE" MFA_WEB_USER="$WEB" \
    composer --working-dir="$PLUGIN" install --no-dev --no-plugins --no-interaction --prefer-dist
```

Les vérifications SQL sont effectuées par le compte natif ILIAS, sans mot de passe de base en argument. Si une erreur survient, laisser les services arrêtés et conserver le journal ; ne pas réexécuter en root pour contourner une erreur de droits. La préparation vérifie les empreintes exactes du cœur et refuse les installations tierces ou partielles. Les trois dépendances directes sont épinglées ; ce candidat ne fournit pas de fichier `composer.lock` préconstruit. Vérifier les dépendances résolues avant un usage réel.

Vérifier ensuite :

```bash
runuser -u "$WEB" -- env MFA_WEB_USER="$WEB" \
    COMPOSER_HOME="$ROOT/.mfa/composer-home" \
    composer --working-dir="$PLUGIN" mfa:status
```

Les **six fichiers** doivent être `patched`, le runtime présent et vérifié. Les tables seront créées par ILIAS, pas par Composer. En attendant l'installation native des tables, seul le compte de secours doit être utilisé. Restreindre l'accès réseau à l'administrateur pendant toute cette opération.

```bash
systemctl start php-fpm
systemctl start httpd
systemctl is-active php-fpm httpd
```

### 4. Installer, activer et configurer dans ILIAS

1. Se connecter avec le compte de secours.
2. Ouvrir **Administration → Plugins** et rechercher `MultiFactorAuth`.
3. Choisir **Installer**. ILIAS exécute les sept migrations et crée les cinq tables MFA. Vérifier la version `1.1.1` et la DB-Version `7`.
4. Choisir **Activer**. L'activation est refusée si le raccord, les tables, la clé ou le compte de secours ne sont pas vérifiés.
5. Choisir **Configurer**. Consulter le diagnostic de sécurité ; les avertissements relatifs aux propriétaires/droits ne bloquent pas les politiques MFA. Tester dans un premier temps un seul utilisateur local non administrateur ; imposer le MFA et autoriser l'enrôlement après vérification de son identité. Ne pas utiliser le secours comme compte de test.
6. Dans une nouvelle session, connecter ce compte avec son mot de passe, scanner le QR code, saisir un TOTP valide, puis conserver les huit codes de récupération hors ligne. Se déconnecter et vérifier que la prochaine connexion exige un nouveau TOTP.

## Fonctionnement quotidien

L'onglet **MFA** d'Administration → Gestion des utilisateurs → Authentification / Nouvelle inscription donne accès aux mêmes actions, filtres et exports que la configuration du plugin. Les deux routes utilisent le même contrôleur, les mêmes jetons de formulaire et les mêmes règles réservées aux administrateurs système. L'onglet n'est affiché que pour un plugin activé et un administrateur autorisé à modifier les paramètres d'authentification.

Dans la configuration du plugin, le diagnostic contrôle les chemins concernés, affiche les propriétaires et modes non restrictifs et propose des commandes à examiner et à exécuter manuellement sur le serveur. Il ne modifie aucun droit. Les anomalies de structure ou d'intégrité (fichier manquant, lien, contenu différent) peuvent toujours empêcher l'activation ou l'administration ; les permissions moins strictes seules ne le font pas. Le passage de `root:apache` à `apache:apache` dans le webroot ne change ni les politiques ni les facteurs. Le contrôle de la clé hors webroot, du protocole et de l'intégrité reste distinct.

L'utilisateur peut consulter son onglet **Double authentification (MFA)** dans les paramètres personnels, activer son facteur lorsqu'il est éligible et renouveler les codes de récupération avec les vérifications demandées. Lorsqu'une politique impose le MFA, le mot de passe seul ne suffit pas. L'administrateur peut gérer les politiques par compte, effectuer une action administrative sur un rôle, réinitialiser un facteur et consulter/exporter le journal d'audit. Après perte du téléphone, utiliser un code de récupération restant ; à défaut, demander un réenrôlement à l'administrateur après vérification d'identité.

Si des codes valides sont refusés, vérifier d'abord l'heure serveur et téléphone. Ne pas élargir la fenêtre TOTP ni désactiver la protection pour compenser une horloge décalée. Ne jamais transmettre un QR code, la clé de configuration, un code de récupération ou une capture qui les contient.

## Désinstallation et restauration

La restauration est exécutée par le plugin via Composer, en maintenance système. La désactivation et la désinstallation natives restent bloquées tant que le cœur n'est pas restitué. Les mêmes empreintes officielles sont contrôlées avant et après.

1. Sauvegarder la VM, la base et la clé ; isoler l'accès réseau afin qu'aucun utilisateur protégé ne puisse se connecter pendant la période où le MFA va être retiré.
2. Arrêter les services, puis restaurer et vérifier avec le même compte de maintenance utilisé lors de la préparation en mode Apache :

```bash
systemctl stop httpd php-fpm
runuser -u "$WEB" -- env MFA_CONFIRM_TEST=1 MFA_WEB_USER="$WEB" \
    COMPOSER_HOME="$ROOT/.mfa/composer-home" \
    composer --working-dir="$PLUGIN" mfa:restore
runuser -u "$WEB" -- env MFA_WEB_USER="$WEB" \
    COMPOSER_HOME="$ROOT/.mfa/composer-home" \
    composer --working-dir="$PLUGIN" mfa:status
```

Le gestionnaire archive les sauvegardes sous `$ROOT/.mfa/archives/`. Le résultat attendu est `cœur original`. Les tables et la clé sont conservées. Les six sources sont restaurées avec leurs octets officiels, leur horodatage original et les propriétaires/droits actuels (un changement volontaire des permissions n'est pas annulé). Si un contenu ou un horodatage ne correspond pas au journal, ne pas écraser les fichiers, conserver les archives et revenir à la sauvegarde si nécessaire.

3. Redémarrer uniquement sous accès administrateur isolé. Dans **Administration → Plugins**, désactiver puis désinstaller le plugin. Vérifier son état natif avant de déplacer le répertoire `MultiFactorAuth` hors du webroot. Arrêter de nouveau les services pour ce déplacement ; reconstruire les artefacts avec `runuser -u "$WEB" -- composer --working-dir="$ROOT" dump-autoload --no-interaction`, vérifier et rouvrir les services.
4. Les cinq tables sont volontairement conservées pour pouvoir récupérer les données. Ne les supprimer qu'après sauvegarde et sur décision explicite de l'administrateur. Une suppression efface définitivement politiques, facteurs, codes de récupération, défis, quotas et journal. Prévoir un nouvel enrôlement de tous les utilisateurs. Ne pas supprimer la clé si des données chiffrées doivent être récupérées.

## Organisation des fichiers et durcissement

```text
/var/www/ilias/.mfa/
├── transaction/       sauvegardes officielles et manifeste actif
├── runtime/           code utilisé par les raccords du cœur
├── dependencies/      dépendances Composer
├── composer-home/     configuration/cache Composer du compte de maintenance
├── archives/          restaurations précédentes (si présentes)
└── maintenance.lock   verrou des opérations CLI
/etc/ilias-mfa/master.key
```

Les répertoires temporaires `stage-*` sont créés sous `.mfa/` ; ils peuvent rester après une préparation interrompue. La substitution atomique utilise brièvement un fichier temporaire au voisinage du fichier natif. Aucun ancien répertoire de sauvegarde 1.0.0/1.1.0 n'est supprimé automatiquement.

En mode Apache, le diagnostic avertit d'une exposition du code et des sauvegardes au processus web. Dans une installation déjà durcie, la maintenance privilégiée demeure possible : elle exige les chemins de maintenance et toutes leurs ascendances détenus par root et non modifiables par un tiers, ainsi que l'intégrité de l'ensemble des sources Composer du plugin. Les commandes natives ILIAS restent lancées sous le compte web. **Ne jamais exécuter le Composer du plugin en root sur du code ou des répertoires modifiables par Apache.**

Pour passer d'un arbre Apache à un arbre protégé, sauvegarder et vérifier l'intégrité des fichiers contre les distributions fiables ; examiner les commandes proposées par le diagnostic, les liens, ACL, archives privées et les besoins en écriture des artefacts ILIAS. Conserver les données et caches avec leurs permissions fonctionnelles. Ne pas appliquer une commande récursive à tout ILIAS. Une fois le code et les sauvegardes fiabilisés et protégés, exécuter les prochaines opérations CLI en root (`MFA_CONFIRM_TEST=1 composer mfa:restore`, puis `composer mfa:status`, dans le répertoire du plugin). Les empreintes et l'horodatage sont toujours vérifiés.

## Qualification à réaliser avant diffusion stable

- Installation native vierge en mode Apache : découverte, installation DB 7, activation et configuration ; accès du secours et des comptes ordinaires. Vérifier que le diagnostic avertit mais laisse les règles MFA actives après `chown -R apache:apache` sur ILIAS, sans changer la clé.
- Onglet MFA natif : accès des administrateurs autorisés, refus des autres utilisateurs et administrateurs sans droit d’écriture, gestion individuelle et par rôle, filtrage/export et formulaires CSRF sur les deux routes.
- Enrôlement, TOTP correct/incorrect/rejoué ; absence de session sans TOTP, récupération et blocage de cinq minutes ; politiques et rôle ; paramètres personnels et audit.
- Restauration en cas d'échec et restauration normale, désinstallation native, contrôle des six fichiers et des références non modifiées, réinstallation vierge.
- Qualification sur les deux versions exactes, environnement HTTPS, vérification des chemins d'accès alternatifs et revue de sécurité indépendante.

## Composants externes

ILIAS est distribué sous GPL-3.0 ; les raccords ciblent les sources officielles [v10.2](https://github.com/ILIAS-eLearning/ILIAS/tree/v10.2) et [v10.12](https://github.com/ILIAS-eLearning/ILIAS/tree/v10.12). Les notices de licence des bibliothèques OTPHP, BaconQrCode et DASPRiD Enum sont fournies par Composer et copiées avec leurs sources lors de la préparation. Aucune clé secrète, donnée client, archive de sauvegarde ni table SQL réelle n'est incluse dans ce dépôt.
