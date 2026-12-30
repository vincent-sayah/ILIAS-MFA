# MultiFactorAuth pour ILIAS 10

**Version 1.1.3 — candidat de qualification : désactivation en lot de l’obligation MFA par rôle, diagnostic et durcissement.**

Ce dépôt contient uniquement le paquet distribuable `MultiFactorAuth` et ce guide. Le raccord de connexion 1.0.0 a été qualifié sur une VM ILIAS 10.12. La 1.1.1 a été préparée sur ILIAS 10.12 avec Composer sous Apache et l’onglet MFA natif est visible. Les cinq sous-onglets et l’application du script de durcissement 1.1.2 ont été validés sur la VM ILIAS 10.12. La 1.1.3 conserve le même raccord, le même runtime et la DB-Version 7 ; la nouvelle opération collective et la mise à jour doivent encore être qualifiées. Ne pas déployer cette version en production avant cette qualification et la revue de sécurité.

## Fonctionnalités

- Double authentification locale : mot de passe ILIAS puis code TOTP à six chiffres (30 secondes), compatible avec Google Authenticator et autres applications TOTP compatibles RFC 6238.
- Association par QR code généré localement ou saisie manuelle de la clé ; aucun service QR distant.
- Secret TOTP chiffré, clé maîtresse hors du répertoire public ; prévention de la réutilisation d'un code déjà consommé.
- Huit codes de récupération à usage unique ; renouvellement et révocation des anciens codes ; leur valeur n'est pas conservée en clair.
- Activation personnelle pour les utilisateurs éligibles, onglet MFA dans les paramètres personnels, consultation du nombre de codes de récupération restants.
- Activation ou désactivation de l’obligation MFA par compte ou par action administrative sur les membres d'un rôle éligible. La sélection par rôle applique une politique **individuelle** aux membres concernés au moment de l'action ; ce n'est pas une règle d'héritage dynamique pour les futurs membres.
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
- Installation neuve : les cinq tables MFA doivent être absentes et aucune version du plugin ne doit être enregistrée dans ILIAS. La seule mise à jour directe prise en charge par ce paquet est depuis la 1.1.2 activée et vérifiée (voir plus bas). Une ancienne transaction doit être restaurée avec son propre gestionnaire avant de changer de version. **Ne pas utiliser ce paquet pour mettre à niveau une installation 1.0.0 ou 1.1.0 active.** Restaurer et désinstaller avec le gestionnaire de la version d'origine avant de préparer une installation vierge. Ne jamais déplacer à la main un runtime actif.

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

### 0. Vérifier la plateforme et sauvegarder

Exemple AlmaLinux/RHEL : les noms de services, paquets et comptes doivent correspondre à votre installation ILIAS **déjà fonctionnelle**, avec DocumentRoot configuré sur `$ROOT/public`. Les commandes suivantes ne changent pas la configuration du serveur.

```bash
php -v
php -m | grep -Ei '^(gd|iconv|sodium|posix|pdo_mysql|mysqli)$'
composer --version
command -v git openssl runuser flock findmnt pgrep diff mysql mysqldump
grep '^const ILIAS_VERSION_NUMERIC' "$ROOT/ilias_version.php"
id "$WEB"
systemctl is-active php-fpm httpd
timedatectl
chronyc tracking
```

Si une extension manque, installer le paquet correspondant à **la même version PHP que PHP-FPM** (par exemple `php-gd` et `php-process` sur une installation Remi utilisant PHP non-SCL). Ne pas installer une autre version PHP par inadvertance. Corriger la synchronisation NTP avant les premiers tests, notamment après reprise d'une VM suspendue. Le code TOTP dépend de l'heure réelle et non du fuseau horaire.

Depuis la VM, vérifier le client réellement configuré et l'identité du compte de secours dans l'administration utilisateur. Avec un accès MariaDB administrateur local, une vérification complémentaire en lecture seule est possible :

```bash
mysql "$DB" -e "SELECT usr_id,login,auth_mode,active FROM usr_data WHERE usr_id=$RESCUE;"
mysql "$DB" -e "SHOW TABLES LIKE 'auth_authhk_mfa10_%';"
```

Le gestionnaire vérifie exactement les cinq tables, le rôle administrateur système et les modes d'authentification locaux ; la requête ci-dessus ne remplace pas ces vérifications. Vérifier dans Administration → Plugins qu'aucune ancienne version n'est installée. Une base dont les tables MFA ont été supprimées peut encore contenir une déclaration de plugin active : la désinstaller depuis ILIAS **après** restauration vérifiée du cœur avec le gestionnaire de l'ancienne version, pas par effacement SQL de métadonnées.

Faire un snapshot de la VM et une sauvegarde cohérente des fichiers et de la base ILIAS, hors du webroot, avec droits restreints. Par exemple, avec accès MariaDB administrateur via socket et après arrêt du web et des tâches planifiées :

```bash
systemctl stop httpd php-fpm
umask 077
BACKUP=$(mktemp -d /root/ilias-mfa-before-install.XXXXXXXX)
mysqldump --single-transaction --routines --triggers --events "$DB" > "$BACKUP/ilias.sql"
test -s "$BACKUP/ilias.sql"
```

Sauvegarder également le répertoire ILIAS, les données externes et la clé si elle existe. Ne pas continuer si une sauvegarde a échoué. Les sauvegardes peuvent contenir des données sensibles ; ne pas les déposer sur GitHub ou dans `public/`.

### 1. Déposer le plugin

Exécuter en root, après sauvegarde. Télécharger par Git dans un emplacement de travail hors du webroot, ou transférer le répertoire `MultiFactorAuth` depuis l'archive GitHub par SFTP. Ne jamais déposer `.git` ni l'intégralité du dépôt dans le répertoire public.

```bash
umask 022
systemctl stop httpd php-fpm
mkdir -p "$SLOT"
git clone https://github.com/vincent-sayah/ILIAS10-MFA.git /opt/ILIAS10-MFA
# Si le dépôt est déjà présent : git -C /opt/ILIAS10-MFA pull --ff-only origin main
grep '^\$version' /opt/ILIAS10-MFA/MultiFactorAuth/plugin.php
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

Vérifier les métadonnées, sans afficher le secret :

```bash
stat -c '%n %U:%G %a %s octets' /etc/ilias-mfa /etc/ilias-mfa/master.key
runuser -u "$WEB" -- test -r /etc/ilias-mfa/master.key
```

Le fichier doit contenir exactement **32 octets binaires** (et non 64 caractères hexadécimaux), appartenir à `root:$WEB` avec mode `0640` ; le répertoire `/etc/ilias-mfa` doit être `root:$WEB`, mode `0750`. Sauvegarder la clé séparément en lieu sûr, avec accès root uniquement. Sa perte empêche de déchiffrer les facteurs déjà enregistrés. Ne jamais utiliser `cat`, envoyer la clé par messagerie ou la copier dans le dépôt.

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

Si Composer refuse « Le plugin doit être découvert mais jamais installé » après le build des artefacts, exécuter :

```bash
runuser -u "$WEB" -- php "$PLUGIN/maintenance/native.php" \
    preflight "$ROOT" "$CLIENT" "$DB" auto "$RESCUE"
runuser -u "$WEB" -- env MFA_WEB_USER="$WEB" php "$PLUGIN/maintenance/manage.php" status
```

Attendu avant une installation neuve : `known:true`, `installed:false`, `activated:false`, `current:null`, `available:"1.1.3"`, `preflight:true`. Si une ancienne version est encore enregistrée, et **uniquement si le cœur est vérifié original**, restreindre le réseau au seul administrateur, redémarrer, désactiver/désinstaller dans Administration → Plugins (ne pas supprimer les nouveaux fichiers et ne pas choisir Mettre à jour), puis arrêter de nouveau les services et relancer ce précontrôle. Si le cœur n'est pas original, restaurer avec son gestionnaire de version d'origine. Ne pas modifier directement la table native des plugins.

Une fois le précontrôle conforme, relancer seulement la préparation, avec les mêmes variables que l'installation :

```bash
runuser -u "$WEB" -- env COMPOSER_HOME="$ROOT/.mfa/composer-home" \
    MFA_CONFIRM_TEST=1 MFA_DATABASE="$DB" MFA_CLIENT_ID="$CLIENT" \
    MFA_RESCUE_USER_ID="$RESCUE" MFA_WEB_USER="$WEB" \
    composer --working-dir="$PLUGIN" mfa:prepare
```

Vérifier `mfa:status` avant tout redémarrage. Ne pas continuer si la préparation refuse un chemin ou une empreinte.

### 4. Installer, activer et configurer dans ILIAS

1. Se connecter avec le compte de secours depuis une nouvelle fenêtre privée (URL de connexion : `https://<serveur>/login.php?client_id=<client>` ; HTTP uniquement sur VM isolée). Après reconstruction des artefacts, ne pas réutiliser une ancienne URL avec `cmdNode`.
2. Ouvrir **Administration → Plugins** et rechercher `MultiFactorAuth`.
3. Choisir **Installer**. ILIAS exécute les sept migrations et crée les cinq tables MFA. Vérifier la version `1.1.3` et la DB-Version `7`.
4. Choisir **Activer**. L'activation est refusée si le raccord, les tables, la clé ou le compte de secours ne sont pas vérifiés.
5. Choisir **Configurer**, puis **Diagnostic sécurité**. Consulter le diagnostic ; les avertissements relatifs aux propriétaires/droits ne bloquent pas les politiques MFA. Tester dans un premier temps un seul utilisateur local non administrateur ; imposer le MFA et autoriser l'enrôlement après vérification de son identité. Ne pas utiliser le secours comme compte de test.
6. Dans une nouvelle session, connecter ce compte avec son mot de passe, scanner le QR code, saisir un TOTP valide, puis conserver les huit codes de récupération hors ligne. Se déconnecter et vérifier que la prochaine connexion exige un nouveau TOTP.

## Fonctionnement quotidien

L'onglet **MFA** d'Administration → Gestion des utilisateurs → Authentification / Nouvelle inscription donne accès aux mêmes actions, filtres et exports que la configuration du plugin. Les deux routes utilisent le même contrôleur, les mêmes jetons de formulaire et les mêmes règles réservées aux administrateurs système. L'onglet n'est affiché que pour un plugin activé et un administrateur autorisé à modifier les paramètres d'authentification. Les deux points d'accès présentent cinq sous-onglets natifs ILIAS (`ilTabsGUI`) :

| Sous-onglet | Contenu |
|---|---|
| Diagnostic sécurité | Contrôle des permissions, risques et script de durcissement à lancer sur le serveur. Le tableau s'adapte aux petits écrans. |
| Tableau de bord MFA | Nombre de comptes ayant une politique ou un facteur, comptes protégés, enrôlements en attente, incohérences, facteurs facultatifs, heure UTC et compte de secours. |
| Gestion des utilisateurs | Recherche par identifiant, obligation individuelle, autorisation d'enrôlement, réinitialisation et liste des comptes concernés. |
| Gestion par rôle | Recherche d'un rôle, choix entre imposer ou désactiver l’obligation MFA, prévisualisation des membres et confirmation des changements individuels. |
| Journal d'audit | Événements, filtres, pagination et export CSV. |

Le tableau de bord est ouvert par défaut. Les formulaires restent dans le sous-onglet courant et utilisent les protections CSRF existantes. Aucun changement de politique ne peut être envoyé depuis le diagnostic ou le tableau de bord.

Dans les deux menus, le diagnostic contrôle les chemins concernés, affiche les propriétaires et modes non restrictifs et propose les commandes de vérification et d'application du script fourni. Il ne modifie aucun droit. Les anomalies de structure ou d'intégrité (fichier manquant, lien, contenu différent) peuvent toujours empêcher l'activation ou l'administration ; les permissions moins strictes seules ne le font pas. Le passage de `root:apache` à `apache:apache` dans le webroot ne change ni les politiques ni les facteurs. Le contrôle de la clé hors webroot, du protocole et de l'intégrité reste distinct.

L'utilisateur peut consulter son onglet **Double authentification (MFA)** dans les paramètres personnels, activer son facteur lorsqu'il est éligible et renouveler les codes de récupération avec les vérifications demandées. Lorsqu'une politique impose le MFA, le mot de passe seul ne suffit pas. L'administrateur peut gérer les politiques par compte, effectuer une action administrative sur un rôle, réinitialiser un facteur et consulter/exporter le journal d'audit. Après perte du téléphone, utiliser un code de récupération restant ; à défaut, demander un réenrôlement à l'administrateur après vérification d'identité.

### Désactiver l’obligation MFA par rôle

1. Ouvrir **Gestion par rôle**, rechercher puis sélectionner le rôle.
2. Choisir **Désactiver l’obligation MFA** (laisser l’autorisation d’enrôlement décochée).
3. Cliquer sur **Afficher l’aperçu**. Examiner tous les comptes, les exclusions et le nombre de modifications.
4. Confirmer explicitement le retrait, puis vérifier le journal d’audit (événement de désactivation par compte).

Cette action ponctuelle retire l’obligation des membres directs éligibles (100 membres maximum), sans modifier les affectations RBAC. Les comptes concernés peuvent ensuite se connecter avec leur seul mot de passe. Elle touche leurs politiques **individuelles**, même si l’obligation avait été imposée directement ou via un autre rôle ; il n’existe pas de priorité/héritage de politiques par rôle. Les comptes hors rôle, de secours, administrateurs, anonymes, inactifs, externes et incohérents sont exclus. Les facteurs, codes de récupération et compteurs d’essai existants sont conservés ; les autorisations d’enrôlement en attente sont annulées. Une nouvelle révision invalide les anciens défis/preuves. Toute modification d’un membre ou d’une politique entre l’aperçu et la confirmation fait refuser le lot entier, comme toute panne de l’écriture de l’audit. Pour réimposer le MFA, choisir l’opération inverse ; les facteurs encore enregistrés sont réutilisables.

Si des codes valides sont refusés, vérifier d'abord l'heure serveur et téléphone. Ne pas élargir la fenêtre TOTP ni désactiver la protection pour compenser une horloge décalée. Ne jamais transmettre un QR code, la clé de configuration, un code de récupération ou une capture qui les contient.

## Mise à jour depuis la version 1.1.2 (sans perte de données)

La 1.1.3 ne modifie **ni les six raccords du cœur, ni le runtime actif, ni les tables ni la clé** de la 1.1.2. Effectuer cette mise à jour uniquement sur une 1.1.2 installée, activée, DB-Version 7, cœur `patched` et runtime vérifié. Les autres versions doivent suivre leur procédure de restauration. Cette méthode est destinée au mode compatible Apache, avant application du durcissement ; pour un arbre déjà durci, organiser un déploiement des artefacts et de l'autoloader avec des droits de maintenance adaptés, sans relancer du PHP modifiable par Apache en root.

1. Sauvegarder VM, base, fichiers et clé ; isoler le trafic et arrêter les tâches planifiées de maintenance. Vérifier l'état avec `mfa:status` avant de remplacer les fichiers.
2. En root, récupérer le paquet 1.1.3 dans le dépôt de confiance et remplacer **uniquement** le répertoire du plugin, en conservant l'ancien hors du webroot :

```bash
git -C /opt/ILIAS10-MFA pull --ff-only origin main
grep '^\$version' /opt/ILIAS10-MFA/MultiFactorAuth/plugin.php
systemctl stop httpd php-fpm
OLD=$(mktemp -d /root/mfa-plugin-112.XXXXXXXX)
mv -- "$PLUGIN" "$OLD/MultiFactorAuth" &&
cp -a /opt/ILIAS10-MFA/MultiFactorAuth "$PLUGIN" || { echo "Copie refusée : conserver les services arrêtés"; exit 1; }
# Si la copie a réussi, conserver le verrou Composer créé localement :
if [ -f "$OLD/MultiFactorAuth/composer.lock" ]; then
    cp -a "$OLD/MultiFactorAuth/composer.lock" "$PLUGIN/composer.lock"
fi
# Choisir le mode de permissions correspondant à l’installation existante.
# Mode compatible Apache :
chown -R "$WEB:$WEB" "$PLUGIN"
# OU, en mode déjà durci, à la place du chown précédent :
# chown -R "root:$WEB" "$PLUGIN"
find "$PLUGIN" -type d -exec chmod 0755 {} +
find "$PLUGIN" -type f -exec chmod 0644 {} +
```

En cas d'erreur, arrêter la procédure et restaurer le répertoire conservé. Ne jamais supprimer ni déplacer `$ROOT/.mfa` ou renouveler la clé. Ne pas exécuter `composer install` dans le plugin pour cette mise à jour : son hook de préparation est réservé aux installations vierges.

3. Reconstruire les artefacts **ILIAS**, sous le compte Apache, et vérifier le raccord inchangé :

```bash
runuser -u "$WEB" -- env COMPOSER_HOME="$ROOT/.mfa/composer-home" \
    composer --working-dir="$ROOT" dump-autoload --no-interaction
runuser -u "$WEB" -- env MFA_WEB_USER="$WEB" \
    php "$PLUGIN/maintenance/manage.php" status
```

Sur un arbre durci, exécuter le contrôle d’état en root via le gestionnaire PHP fiabilisé, pas sous Apache (le journal est privé). Si la reconstruction native échoue sur les droits, ne jamais la relancer en root sur un arbre contenant du code non fiable ; conserver les services arrêtés et organiser le droit de déploiement ciblé nécessaire.

Attendu : six fichiers `patched`, runtime présent et vérifié. Si un contrôle échoue, laisser les services arrêtés et revenir à la sauvegarde. Sinon, redémarrer PHP-FPM et Apache sous accès administrateur isolé, ouvrir une nouvelle page de connexion, puis **Administration → Plugins → MultiFactorAuth → Mettre à jour**. Vérifier version actuelle 1.1.3, DB-Version 7 et activation. Il n'y a pas de nouvelle migration de données. Tester les cinq sous-onglets, un utilisateur MFA déjà enrôlé, le secours, les deux routes administratives et les formulaires. Ne pas réouvrir au trafic si une protection a régressé.

## Désinstallation et restauration

La restauration est exécutée par le plugin via Composer, en maintenance système. La désactivation et la désinstallation natives restent bloquées tant que le cœur n'est pas restitué. Les mêmes empreintes officielles sont contrôlées avant et après.

1. Sauvegarder la VM, la base et la clé ; isoler l'accès réseau afin qu'aucun utilisateur protégé ne puisse se connecter pendant la période où le MFA va être retiré.
2. Arrêter les services, puis restaurer et vérifier avec le compte de maintenance compatible avec les droits actuels (Apache si non durci, root si durci et code fiabilisé – voir le script plus bas) :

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

La commande root après durcissement est `MFA_CONFIRM_TEST=1 MFA_WEB_USER="$WEB" php "$PLUGIN/maintenance/manage.php" restore`, puis `MFA_WEB_USER="$WEB" php "$PLUGIN/maintenance/manage.php" status`. Ne pas utiliser le cache Composer détenu par Apache sous root.

3. Redémarrer uniquement sous accès administrateur isolé. Dans **Administration → Plugins**, désactiver puis désinstaller le plugin. Vérifier son état natif avant de déplacer le répertoire `MultiFactorAuth` hors du webroot. Arrêter de nouveau les services pour ce déplacement ; reconstruire les artefacts avec `runuser -u "$WEB" -- composer --working-dir="$ROOT" dump-autoload --no-interaction`, vérifier et rouvrir les services. Sur un arbre durci, préparer des droits de déploiement temporaires strictement ciblés pour le rebuild natif, ou reconstruire depuis une arborescence de maintenance fiable. Ne pas lancer Composer natif en root sur du code non fiable.
4. Les cinq tables sont volontairement conservées pour pouvoir récupérer les données. Ne les supprimer qu'après sauvegarde et sur décision explicite de l'administrateur. Une suppression efface définitivement politiques, facteurs, codes de récupération, défis, quotas et journal. Prévoir un nouvel enrôlement de tous les utilisateurs. Ne pas supprimer la clé si des données chiffrées doivent être récupérées.

### Option : réinstallation totalement vierge (effacement volontaire des données MFA)

Uniquement après désinstallation native réussie et sauvegarde des cinq tables et de la clé, sur décision de l'administrateur. Ces commandes effacent irréversiblement les facteurs et politiques MFA et l'audit, mais pas les comptes ILIAS. Tous les utilisateurs devront se réenrôler. Arrêter les services et toute tâche planifiée avant l'opération. Vérifier le nom de la base avant toute suppression.

```sql
-- Dans le client MariaDB, après USE <base ILIAS> :
DROP TABLE IF EXISTS
  auth_authhk_mfa10_login_chal,
  auth_authhk_mfa10_login_attempt,
  auth_authhk_mfa10_audit,
  auth_authhk_mfa10_policy,
  auth_authhk_mfa10_totp;
```

Ne pas supprimer manuellement l'enregistrement natif du plugin ; la désinstallation ILIAS s'en charge. Conserver la clé et les archives tant qu'une restauration pourrait être nécessaire. Pour refaire l'installation depuis zéro, reprendre la procédure au début.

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

### Durcir les permissions (optionnel, après installation ou mise à jour)

Le script livré `MultiFactorAuth/maintenance/harden-permissions.sh` corrige le périmètre du diagnostic **à la demande**. Il ne fonctionne pas en arrière-plan, ne s'exécute jamais via l'interface web, ne change pas les politiques MFA et ne redémarre jamais les services. Les commandes exactes sont aussi affichées depuis le sous-onglet Diagnostic sécurité.

Exécuter en root **depuis le dépôt vérifié détenu par root sous /opt/ILIAS10-MFA**, jamais depuis la copie du plugin modifiable par Apache. Les fichiers installés doivent correspondre à cette version du paquet (le `composer.lock` propre au serveur est excepté). Faire un snapshot, vérifier les sources ILIAS, le runtime et les sauvegardes contre une source indépendante de confiance, vérifier l'état MFA.

```bash
ROOT=/var/www/ilias
WEB=apache
SCRIPT=/opt/ILIAS10-MFA/MultiFactorAuth/maintenance/harden-permissions.sh
PLUGIN="$ROOT/public/Customizing/global/plugins/Services/Authentication/AuthenticationHook/MultiFactorAuth"

# Précontrôle : aucun changement de permissions
bash "$SCRIPT" --check "$ROOT" "$WEB"
```

Si le résultat est conforme, isoler le serveur et arrêter Apache, PHP-FPM, ilServer (Java/Lucene, s’il est installé) et cron/worker si ces derniers utilisent le compte web. Noter les services actifs afin de ne redémarrer ensuite que ceux qui étaient actifs. Le script refuse et affiche tout processus restant de ce compte (PID, PPID, nom sans arguments ; identifier le service avec `cat /proc/PID/cgroup`), une transaction concurrente, un lien, un fichier spécial ou un montage dans les arbres de code concernés. Il ne doit pas être forcé.

```bash
systemctl stop httpd php-fpm
# Si le serveur Java ILIAS existe :
if [ "$(systemctl show -p LoadState --value ilserver.service)" = loaded ]; then
    systemctl stop ilserver
fi
ps -u "$WEB" -o pid,ppid,stat,etime,comm
bash "$SCRIPT" --apply "$ROOT" "$WEB"
```

| Périmètre | Propriétaire | Droits |
|---|---|---|
| Répertoires de code ciblés et ascendances ILIAS | root:apache | 0755 |
| Fichiers du plugin, runtime, dépendances et 15 fichiers natifs/de configuration ciblés | root:apache | 0644 (0755 si déjà exécutable) |
| Journal, archives, verrou MFA | root:root | 0700 / 0600 |
| Répertoire de clé | root:apache | 0750 |
| Fichier de clé existant | root:apache | 0640 |

Le script ne modifie ni les données utilisateur, ni leurs fichiers, ni le contenu ou la date de modification des fichiers du cœur. Il exclut les caches et artefacts ILIAS, la configuration/cache Composer du compte web et les fichiers natifs hors périmètre. Une anomalie sur la clé (absente, taille invalide, propriétaire non-root, lien) doit être résolue manuellement sans régénérer le secret. Les modifications de permissions ne sont pas transactionnelles : si le script s'interrompt, conserver les services arrêtés et vérifier les changements ou utiliser le snapshot. Le script ne constitue pas un durcissement intégral du serveur ni une preuve d'absence de compromission.

Après `APPLY OK`, **seulement si le code a été vérifié et fiabilisé indépendamment** :

```bash
MFA_WEB_USER="$WEB" php "$PLUGIN/maintenance/manage.php" status
# Si les six fichiers sont patched et le runtime vérifié :
# Redémarrer ilserver s’il était actif avant la maintenance :
# systemctl start ilserver
systemctl start php-fpm
systemctl start httpd
systemctl is-active php-fpm httpd
```

Vérifier les connexions avec et sans MFA, l'onglet et le diagnostic actualisé. Le compte Apache ne peut plus écrire dans les chemins durcis. Pour les maintenances ultérieures réaliser les opérations MFA sur le code protégé en root, avec un Composer et un répertoire de travail fiables, distincts du cache Apache. La reconstruction native de l'autoloader pourra nécessiter une procédure de déploiement dédiée : ne pas redonner récursivement la propriété de tout ILIAS à Apache pour corriger cette situation, ni exécuter du code natif modifiable par Apache en root. Si les permissions sont volontairement remises à Apache, le diagnostic les signalera ; elles ne bloquent pas le MFA tant que les exigences d'intégrité et de clé sont respectées.

## Qualification à réaliser avant diffusion stable

- Installation native vierge en mode Apache : découverte, installation DB 7, activation et configuration ; accès du secours et des comptes ordinaires. Vérifier que le diagnostic avertit mais laisse les règles MFA actives après `chown -R apache:apache` sur ILIAS, sans changer la clé.
- Cinq sous-onglets MFA natifs : accès des administrateurs autorisés, refus des autres utilisateurs et administrateurs sans droit d’écriture, gestion individuelle et par rôle, filtrage/export et formulaires CSRF sur les deux routes. Vérifier le tableau de diagnostic à différentes largeurs et le script en mode check puis apply sur VM sauvegardée.
- Enrôlement, TOTP correct/incorrect/rejoué ; absence de session sans TOTP, récupération et blocage de cinq minutes ; politiques et rôle ; paramètres personnels et audit.
- Restauration en cas d'échec et restauration normale, désinstallation native, contrôle des six fichiers et des références non modifiées, réinstallation vierge.
- Qualification sur les deux versions exactes, environnement HTTPS, vérification des chemins d'accès alternatifs et revue de sécurité indépendante.

## Composants externes

ILIAS est distribué sous GPL-3.0 ; les raccords ciblent les sources officielles [v10.2](https://github.com/ILIAS-eLearning/ILIAS/tree/v10.2) et [v10.12](https://github.com/ILIAS-eLearning/ILIAS/tree/v10.12). Les notices de licence des bibliothèques OTPHP, BaconQrCode et DASPRiD Enum sont fournies par Composer et copiées avec leurs sources lors de la préparation. Aucune clé secrète, donnée client, archive de sauvegarde ni table SQL réelle n'est incluse dans ce dépôt.
