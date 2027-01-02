> **Archive historique — 1.2.0.** Les commandes de ce document concernent uniquement cette ancienne version. Pour la version stable 1.3.0, suivre le [guide du dépôt administrateur](https://github.com/vincent-sayah/ILIAS10-MFA). Le [dossier 1.3.0](../docs/public-distribution-1.3.0.md) décrit les évolutions.

# MultiFactorAuth pour ILIAS 10

**Version 1.2.0 — candidat de qualification : MFA pour tous les comptes locaux actifs, y compris root et administrateurs système.**

Ce dépôt contient uniquement le paquet distribuable `MultiFactorAuth` et ce guide. Cette version conserve la DB-Version 7, les facteurs, politiques, codes, quotas, journaux et la clé. Les six raccords sont reconstruits avec une nouvelle génération et **sans compte exempté** après finalisation. Les versions 1.1.2 et 1.1.3 ont été qualifiées sur ILIAS 10.12 ; la nouvelle intégration doit être qualifiée sur VM avant tout déploiement réel.

## Fonctionnalités

- Double authentification locale : mot de passe ILIAS puis code TOTP à six chiffres (30 secondes), compatible avec Google Authenticator et autres applications TOTP compatibles RFC 6238.
- Association par QR code généré localement ou saisie manuelle de la clé ; aucun service QR distant.
- Secret TOTP chiffré, clé maîtresse hors du répertoire public ; prévention de la réutilisation d'un code déjà consommé.
- Huit codes de récupération à usage unique ; renouvellement et révocation des anciens codes ; leur valeur n'est pas conservée en clair.
- Activation personnelle pour tous les utilisateurs locaux actifs, y compris les administrateurs et le compte ILIAS root, onglet MFA dans les paramètres personnels, consultation du nombre de codes de récupération restants.
- Activation ou désactivation de l’obligation MFA par compte ou par action administrative sur les membres de tout rôle ILIAS, y compris le rôle Administrateur système. La sélection par rôle applique une politique **individuelle** aux membres concernés au moment de l'action ; ce n'est pas une règle d'héritage dynamique pour les futurs membres.
- Enrôlement autorisé, réinitialisation du facteur et gestion administrative des politiques. Les révisions de politique invalident les anciennes preuves de session.
- Après cinq validations MFA consécutives refusées, blocage individuel de cinq minutes avec délai restant ; une réussite remet à zéro le quota. Un autre compte n'est pas bloqué par ce quota.
- Administration native : **Administration → Gestion des utilisateurs → Authentification / Nouvelle inscription → MFA**. La configuration du plugin conserve les mêmes fonctionnalités et le diagnostic des permissions.
- Journal d'audit MFA accessible aux administrateurs système : filtres par compte, événement et période, export CSV borné, sans mot de passe, TOTP, clé ni code de récupération.
- Vérification des sources officielles d'ILIAS, sauvegarde des six fichiers modifiés et restauration réversible par le plugin, hors du répertoire public.

## Prérequis et limites

- Uniquement **ILIAS 10.2 ou 10.12 d'origine**, authentification locale, un seul client ILIAS et MariaDB locale (tables InnoDB). Les versions intermédiaires ne sont pas prises en charge. LDAP, SAML, CAS, OIDC, SOAP, LTI, autres entrées et configurations multi-clients ne sont pas qualifiés.
- Linux avec systemd, GNU coreutils, Apache `httpd` et `php-fpm` (noms des services de la procédure), PHP CLI 8.2/8.3 avec GD, iconv, sodium et POSIX, Composer 2 à jour. Utiliser un PHP CLI de même version que PHP-FPM. Le compte système PHP-FPM et son groupe doivent être de même nom dans cette procédure (par exemple `apache`).
- Horloge serveur et téléphone synchronisées (NTP), sauvegarde intégrale VM/base/fichiers, accès shell administrateur et compte ILIAS local et actif doté du rôle administrateur système. Sur installation neuve uniquement, ce compte sert temporairement à installer et activer le plugin ; la finalisation retire son exemption. Les comptes anonymes, inactifs et non locaux restent non éligibles. Prévoir des codes de récupération hors ligne et une procédure de secours avant de protéger tous les administrateurs.
- **HTTPS indispensable en production** : HTTP n'est admis que pour un laboratoire isolé, sans données ni identifiants réels. Cette version exige la confirmation explicite de la VM de qualification.
- Deux modes d'installation : **compatible Apache**, avec Composer exécuté sous le compte web non privilégié (par exemple `apache:apache`), ou maintenance privilégiée avec chemins protégés appartenant à root. En mode compatible, le code modifiable par PHP-FPM représente un risque de contournement du MFA ; le diagnostic le signale sans désactiver la protection. En production, privilégier la séparation des propriétaires. Ne jamais donner sudo à Apache ni utiliser `chmod 777`.
- La clé de 32 octets reste dans `/etc/ilias-mfa/master.key`, hors ILIAS, détenue par root et lisible par le groupe web. Ses exigences de sécurité restent bloquantes indépendamment du mode compatible. Les fichiers d’état, les dépendances, les sauvegardes et le verrou sont regroupés sous `$ROOT/.mfa/`, **hors du DocumentRoot** (qui doit être `$ROOT/public`).
- Installation neuve : les cinq tables MFA doivent être absentes et aucune version du plugin ne doit être enregistrée dans ILIAS. La seule mise à jour directe prise en charge par ce paquet est depuis la 1.1.2 activée et vérifiée (voir plus bas). Une ancienne transaction doit être restaurée avec son propre gestionnaire avant de changer de version. **Ne pas utiliser ce paquet pour mettre à niveau une installation 1.0.0 ou 1.1.0 active.** Restaurer et désinstaller avec le gestionnaire de la version d'origine avant de préparer une installation vierge. Ne jamais déplacer à la main un runtime actif.

## Installation (sans Python)

Les commandes ci-dessous sont destinées à l'administrateur système. Adapter les cinq valeurs suivantes. L'ID est celui du **véritable compte d’installation / maintenance**, pas une valeur à supposer : le vérifier dans l'administration ILIAS et tester sa connexion avant la maintenance.

```bash
ROOT=/var/www/ilias
WEB=apache
DB=ilias
CLIENT=monclient # remplacer par le client réel
RESCUE=6 # exemple : vérifier l’ID du compte d’installation / maintenance réel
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

Depuis la VM, vérifier le client réellement configuré et l'identité du compte d’installation dans l'administration utilisateur. Avec un accès MariaDB administrateur local, une vérification complémentaire en lecture seule est possible :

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

Vérifier l'horloge (`timedatectl`, `chronyc tracking`) et les services arrêtés. Les paramètres désignent votre base, votre client et le compte d’installation / maintenance réels. La configuration Composer fixe automatiquement son répertoire de dépendances dans `$ROOT/.mfa/dependencies`. Le script de post-installation prépare les six fichiers du cœur, leurs sauvegardes, le runtime et les artefacts ILIAS.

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

Les **six fichiers** doivent être `patched`, le runtime présent et vérifié. Les tables seront créées par ILIAS, pas par Composer. En attendant l’installation native des tables et la finalisation, seul le compte d’installation doit être utilisé. Restreindre l'accès réseau à l'administrateur pendant toute cette opération.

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

Attendu avant une installation neuve : `known:true`, `installed:false`, `activated:false`, `current:null`, `available:"1.2.0"`, `preflight:true`. Si une ancienne version est encore enregistrée, et **uniquement si le cœur est vérifié original**, restreindre le réseau au seul administrateur, redémarrer, désactiver/désinstaller dans Administration → Plugins (ne pas supprimer les nouveaux fichiers et ne pas choisir Mettre à jour), puis arrêter de nouveau les services et relancer ce précontrôle. Si le cœur n'est pas original, restaurer avec son gestionnaire de version d'origine. Ne pas modifier directement la table native des plugins.

Une fois le précontrôle conforme, relancer seulement la préparation, avec les mêmes variables que l'installation :

```bash
runuser -u "$WEB" -- env COMPOSER_HOME="$ROOT/.mfa/composer-home" \
    MFA_CONFIRM_TEST=1 MFA_DATABASE="$DB" MFA_CLIENT_ID="$CLIENT" \
    MFA_RESCUE_USER_ID="$RESCUE" MFA_WEB_USER="$WEB" \
    composer --working-dir="$PLUGIN" mfa:prepare
```

Vérifier `mfa:status` avant tout redémarrage. Ne pas continuer si la préparation refuse un chemin ou une empreinte.

### 4. Installer, activer et configurer dans ILIAS

1. Se connecter avec le compte d’installation depuis une nouvelle fenêtre privée (URL de connexion : `https://<serveur>/login.php?client_id=<client>` ; HTTP uniquement sur VM isolée). Après reconstruction des artefacts, ne pas réutiliser une ancienne URL avec `cmdNode`.
2. Ouvrir **Administration → Plugins** et rechercher `MultiFactorAuth`.
3. Choisir **Installer**. ILIAS exécute les sept migrations et crée les cinq tables MFA. Vérifier la version `1.2.0` et la DB-Version `7`.
4. Choisir **Activer**. L'activation est refusée si le raccord, les tables, la clé ou le compte d’installation ne sont pas vérifiés.
5. **Ne pas configurer le MFA avant la finalisation ci-dessous.** Choisir **Configurer**, puis **Diagnostic sécurité** après finalisation. Consulter le diagnostic ; les avertissements relatifs aux propriétaires/droits ne bloquent pas les politiques MFA. Tester dans un premier temps un seul utilisateur local non administrateur ; imposer le MFA et autoriser l'enrôlement après vérification de son identité. Ensuite, tester un administrateur secondaire puis root.
6. Dans une nouvelle session, connecter ce compte avec son mot de passe, scanner le QR code, saisir un TOTP valide, puis conserver les huit codes de récupération hors ligne. Se déconnecter et vérifier que la prochaine connexion exige un nouveau TOTP.

### 5. Finalisation obligatoire après la première activation native

La première préparation est volontairement limitée au compte d’installation, car les tables n’existent pas encore. Le menu MFA ne permet aucune modification et l’onglet personnel n’est pas accessible tant que cette étape n’est pas terminée. **Ne pas ouvrir le service aux utilisateurs dans cet état.** Après avoir installé et activé la 1.2.0 (DB 7), conserver l’accès réseau isolé et arrêter les services et tâches planifiées :

```bash
systemctl stop httpd php-fpm
runuser -u "$WEB" -- env MFA_WEB_USER="$WEB" MFA_CONFIRM_TEST=1 \
    php "$PLUGIN/maintenance/manage.php" restore &&
runuser -u "$WEB" -- env MFA_WEB_USER="$WEB" MFA_CONFIRM_TEST=1 \
    MFA_DATABASE="$DB" MFA_CLIENT_ID="$CLIENT" MFA_RESCUE_USER_ID="$RESCUE" \
    php "$PLUGIN/maintenance/manage.php" prepare &&
runuser -u "$WEB" -- env MFA_WEB_USER="$WEB" \
    php "$PLUGIN/maintenance/manage.php" status
```

En mode durci, lancer les commandes PHP de maintenance sous root uniquement si tous les chemins et le paquet sont fiabilisés. Composer natif est exécuté sous le compte web par le gestionnaire. Attendre **six fichiers patched**, runtime vérifié et **Aucune exemption de compte** avant de relancer PHP-FPM puis Apache. Ne pas redémarrer si une étape échoue.

## Fonctionnement quotidien

L'onglet **MFA** d'Administration → Gestion des utilisateurs → Authentification / Nouvelle inscription donne accès aux mêmes actions, filtres et exports que la configuration du plugin. Les deux routes utilisent le même contrôleur, les mêmes jetons de formulaire et les mêmes règles réservées aux administrateurs système. L'onglet n'est affiché que pour un plugin activé et un administrateur autorisé à modifier les paramètres d'authentification. Les deux points d'accès présentent cinq sous-onglets natifs ILIAS (`ilTabsGUI`) :

| Sous-onglet | Contenu |
|---|---|
| Diagnostic sécurité | Contrôle des permissions, risques et script de durcissement à lancer sur le serveur. Le tableau s'adapte aux petits écrans. |
| Tableau de bord MFA | Nombre de comptes ayant une politique ou un facteur, comptes protégés, enrôlements en attente, incohérences, facteurs facultatifs, heure UTC et confirmation de l’absence de compte exempté. |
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

Cette action ponctuelle retire l’obligation des membres directs éligibles (100 membres maximum), sans modifier les affectations RBAC. Les comptes concernés peuvent ensuite se connecter avec leur seul mot de passe. Elle touche leurs politiques **individuelles**, même si l’obligation avait été imposée directement ou via un autre rôle ; il n’existe pas de priorité/héritage de politiques par rôle. Les comptes hors rôle, anonymes, inactifs, externes et incohérents sont exclus. Les administrateurs, y compris root, sont inclus. L’administrateur qui effectue le retrait est exclu de son propre retrait ; il peut imposer le MFA à son compte mais un autre administrateur est nécessaire pour le désactiver ou le réinitialiser. Les facteurs, codes de récupération et compteurs d’essai existants sont conservés ; les autorisations d’enrôlement en attente sont annulées. Une nouvelle révision invalide les anciens défis/preuves. Toute modification d’un membre ou d’une politique entre l’aperçu et la confirmation fait refuser le lot entier, comme toute panne de l’écriture de l’audit. Pour réimposer le MFA, choisir l’opération inverse ; les facteurs encore enregistrés sont réutilisables.

Si des codes valides sont refusés, vérifier d'abord l'heure serveur et téléphone. Ne pas élargir la fenêtre TOTP ni désactiver la protection pour compenser une horloge décalée. Ne jamais transmettre un QR code, la clé de configuration, un code de récupération ou une capture qui les contient.

## Mise à jour depuis la version 1.1.3 (sans perte de données)

Le raccord actif **doit être remplacé**, contrairement à la mise à jour 1.1.2 vers 1.1.3. Effectuer cette opération uniquement sur la 1.1.3 installée et activée, DB-Version 7. Ne pas désinstaller le plugin, supprimer les tables, remplacer la clé ou réinitialiser les utilisateurs. Les révisions de génération invalident les anciennes preuves MFA ; les utilisateurs devront se reconnecter, sans nouvel enrôlement.

1. Sauvegarder la VM, la base, la clé et les fichiers ; isoler le trafic, arrêter les tâches planifiées, vérifier l’horloge et arrêter httpd/php-fpm (et ilserver s’il est actif). Vérifier le cœur et runtime avec le gestionnaire 1.1.3, puis les restaurer avec **ce même gestionnaire**.
2. Récupérer la 1.2.0 depuis le dépôt public de confiance, copier le seul répertoire du plugin en archivant l’ancien hors du webroot, avec le même propriétaire de maintenance que précédemment. Conserver le verrou Composer installé localement. Les dépendances restent dans `$ROOT/.mfa/dependencies`.
3. Lancer `maintenance/manage.php prepare` avec les variables de l’installation (ci-dessus), sous le même compte de maintenance que pour la restauration. Le précontrôle accepte une 1.1.3 active avec exactement les cinq tables, DB 7 ; le compte d’installation est vérifié mais **aucune exemption n’est réappliquée**. Le gestionnaire refuse une clé manquante sur une installation existante.
4. Vérifier `maintenance/manage.php status` : six fichiers patched, runtime vérifié, aucune exemption. Sur un arbre durci, le gestionnaire accorde temporairement le droit d’écriture du groupe Apache au seul répertoire public immédiat, uniquement si les tâches du compte web sont arrêtées, puis rétablit le mode 0755 dans tous les cas ordinaires. Vérifier ce mode avant réouverture. Ne jamais exécuter Composer natif en root sur du code modifiable par Apache.
5. Avec les services et accès réseau contrôlés, ouvrir une nouvelle page de connexion, **Administration → Plugins → MultiFactorAuth → Mettre à jour**. Vérifier la 1.2.0 installée, activée, DB 7 ; tester d’abord un facteur existant, puis les nouveaux cas administrateur et root. Ne pas rouvrir au trafic en cas d’erreur ; revenir au snapshot complet.

## Protéger les administrateurs et root

Dans **Paramètres personnels → Double authentification (MFA)**, le titulaire d’un compte local actif peut activer son facteur avec son mot de passe, comme un utilisateur ordinaire. Dans **Administration → Gestion des utilisateurs → Authentification / Nouvelle inscription → MFA → Gestion des utilisateurs**, les administrateurs peuvent également imposer le MFA à root, à un autre administrateur ou à leur propre compte. Le rôle Administrateur système est disponible dans **Gestion par rôle** ; utiliser l’aperçu et vérifier les nouveaux enrôlements. Les comptes non protégés restent non protégés tant qu’une activation n’est pas décidée.

Ne pas activer simultanément le MFA de tous les administrateurs avant d’avoir testé au moins un administrateur secondaire, sauvegardé les codes de récupération et validé la procédure d’urgence. Aucun compte n’a de passe-droit MFA en fonctionnement normal. L’administrateur connecté ne peut pas retirer sa propre obligation ni réinitialiser son facteur via le menu administratif, y compris par rôle.

### Récupération d’urgence

Privilégier un code de récupération restant, ou faire vérifier l’identité du titulaire et réinitialiser son facteur par un autre administrateur. Si tous les administrateurs sont bloqués, seul un administrateur système disposant d’un accès de maintenance local à la VM et à MariaDB peut intervenir. Ne jamais restaurer le cœur pour rouvrir tout ILIAS sans MFA.

Procédure exceptionnelle en maintenance isolée : arrêter httpd, php-fpm et tâches planifiées, sauvegarder la base et contrôler le raccord (six patched, aucune exemption). Vérifier la base et l’identité du **seul administrateur à rétablir**. Exemple pour le compte ILIAS root (adapter son ID, ne pas supposer 6) :

```sql
-- Dans une session MariaDB locale ouverte sur la base ILIAS vérifiée.
-- Vérifier l'identité avant toute modification.
SELECT DATABASE();
SELECT u.usr_id,u.login,u.active,u.auth_mode
FROM usr_data u JOIN rbac_ua a ON a.usr_id=u.usr_id
JOIN settings s ON s.module='common' AND s.keyword='system_role_id'
 AND a.rol_id=CAST(s.value AS UNSIGNED)
WHERE u.login='root';
```

Uniquement après vérification des résultats, choisir l'ID exact (exemple 6). Générer une nouvelle révision avec `openssl rand -hex 32` dans un autre terminal ; reporter les 64 caractères hexadécimaux (ce n’est pas le secret TOTP). Dans la même session MariaDB :

```sql
SET @uid = 6;
SET @revision = 'COLLER_ICI_LES_64_CARACTERES_HEXADECIMAUX';
START TRANSACTION;
SELECT usr_id,mfa_required,setup_allowed
FROM auth_authhk_mfa10_policy WHERE usr_id=@uid FOR UPDATE;
-- Continuer uniquement si la ligne existe et mfa_required=1.
UPDATE auth_authhk_mfa10_policy
SET mfa_required=0,setup_allowed=0,revision=@revision,
    changed_at=UNIX_TIMESTAMP(),changed_by=@uid
WHERE usr_id=@uid AND mfa_required=1
AND @revision REGEXP BINARY '^[0-9a-f]{64}$';
SET @changed=ROW_COUNT();
INSERT INTO auth_authhk_mfa10_audit (occurred_at,`event`,usr_id,actor_id)
SELECT UNIX_TIMESTAMP(),'offline_recovery',@uid,@uid WHERE @changed=1;
SELECT @changed AS politiques_modifiees,ROW_COUNT() AS evenements_ajoutes;
-- COMMIT uniquement si les deux résultats valent 1, sinon ROLLBACK.
```

Le facteur, les codes et compteurs ne sont pas supprimés. L'événement `offline_recovery` identifie une intervention système hors session ILIAS ; les IDs utilisateur/acteur correspondent au compte rétabli, pas à une prétendue authentification de cet administrateur. Journaliser séparément l'identité de l'opérateur système. Vérifier la politique, relancer les services en accès isolé, puis réenrôler ou réactiver le facteur après vérification d’identité. Cette procédure ne dispense pas de connaître le mot de passe.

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

- Installation native vierge en mode Apache : découverte, installation DB 7, activation et configuration ; finalisation sans exemption, accès des administrateurs et des comptes ordinaires. Vérifier que le diagnostic avertit mais laisse les règles MFA actives après `chown -R apache:apache` sur ILIAS, sans changer la clé.
- Cinq sous-onglets MFA natifs : accès des administrateurs autorisés, refus des autres utilisateurs et administrateurs sans droit d’écriture, gestion individuelle et par rôle, filtrage/export et formulaires CSRF sur les deux routes. Vérifier le tableau de diagnostic à différentes largeurs et le script en mode check puis apply sur VM sauvegardée.
- Enrôlement, TOTP correct/incorrect/rejoué ; absence de session sans TOTP, récupération et blocage de cinq minutes ; politiques et rôle ; paramètres personnels et audit.
- Restauration en cas d'échec et restauration normale, désinstallation native, contrôle des six fichiers et des références non modifiées, réinstallation vierge.
- Qualification sur les deux versions exactes, environnement HTTPS, vérification des chemins d'accès alternatifs et revue de sécurité indépendante.

- 1.2.0 : tester le rôle Administrateur système, root et un second administrateur ; mot de passe seul refusé après activation, TOTP correct accepté, rejeu refusé, anciennes sessions refusées. Tester les codes de récupération et le retrait administratif par un autre administrateur.

## Composants externes

ILIAS est distribué sous GPL-3.0 ; les raccords ciblent les sources officielles [v10.2](https://github.com/ILIAS-eLearning/ILIAS/tree/v10.2) et [v10.12](https://github.com/ILIAS-eLearning/ILIAS/tree/v10.12). Les notices de licence des bibliothèques OTPHP, BaconQrCode et DASPRiD Enum sont fournies par Composer et copiées avec leurs sources lors de la préparation. Aucune clé secrète, donnée client, archive de sauvegarde ni table SQL réelle n'est incluse dans ce dépôt.

