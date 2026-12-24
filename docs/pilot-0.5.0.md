# MultiFactorAuth 0.5.0 — raccord de connexion candidat, ILIAS 10.2

**VM de qualification isolée, mono-client, authentification locale uniquement.**
Le moteur de défi PHP, les 14 tests du gestionnaire multi-fichiers et
les cinq contrôles SQL de réservation ont réussi sur ILIAS 10.2,
PHP 8.3 et MariaDB 10.3.39 le 24 décembre 2026. Le raccord corrigé 0.5.0-r1 a ensuite passé les neuf scénarios fonctionnels
sur la VM de test le 24 décembre 2026 (voir bilan ci-dessous). Cette
qualification ciblée ne constitue pas une homologation de sécurité ni
une validation de tous les chemins d'accès.

## Architecture

Quatre fichiers du tag officiel v10.2 sont modifiés par une recette
fermée (les chemins et les empreintes sont dans `login_recipe_102.py`) :

- fournisseur local : seul le mot de passe réellement vérifié dans le
  formulaire natif peut amorcer le défi ciblé ; les autres voies sont
  refusées pour ce compte ;
- frontend : après les contrôles natifs du compte, mais avant la création
  de la session et les événements de succès, création du défi ; après
  preuve TOTP, reprise des contrôles natifs sans stocker ni resoumettre
  le mot de passe ;
- startup GUI : formulaire du code, annulation et retour à la connexion ;
- session native : grant à usage unique, régénération de session et preuve
  HMAC liée au compte, client, révision (mot de passe, état, facteur) et
  génération de politique ; rejet des anciennes sessions sans preuve.

Le gestionnaire de sessions ILIAS utilisant la BDD, le défi n'est pas
stocké uniquement en session PHP : une table de défi par compte et un
lease aléatoire consommé par UPDATE conditionnel protègent deux
soumissions concurrentes. Un second UPDATE/DELETE conditionnel empêche
une réponse tardive de rétablir un défi remplacé. Le compteur TOTP et la
limite de cinq tentatives sur cinq minutes restent atomiques en base.
Un nouveau mot de passe correct dans une autre session remplace le défi
antérieur de ce compte (choix volontaire pour le pilote, une seule
procédure en cours par compte). Le succès ne réinitialise pas le budget.

La recette embarque l'ID sélectionné en maintenance et une génération
aléatoire. La suppression du sélecteur n'autorise donc pas à elle seule
une connexion sans MFA. La logique reste extérieure au cœur, dans une
copie du code du plugin hors webroot, root-owned : `.mfa-login-runtime`.
Le gestionnaire root restaure les originaux à partir du manifeste même
si le sélecteur a été modifié. Le plugin bloque les opérations de
désinstallation et de mise à jour tant que le raccord, un marqueur
orphelin ou le runtime n'ont pas été restaurés/archivés. Ne jamais donner
des droits root au serveur web. La configuration des facteurs est
suspendue pendant la transaction.

## 1. Contrôle avant mise à jour

Prendre un instantané VM et BDD, disposer d'un compte de secours distinct
et d'une console root accessible. Employer exclusivement un facteur
fictif (HTTP ne convient pas à une utilisation réelle). Vérifier que le
compte déjà enrôlé n'est pas administrateur et que l'horloge est stable.
Régénérer tout facteur dont le QR ou le secret a été partagé.

```bash
cd /opt/ILIAS-MFA
umask 022
git pull --ff-only origin main
PYTHON_BIN="$(command -v python3 || command -v /usr/libexec/platform-python)"
"$PYTHON_BIN" plugin/MultiFactorAuth/maintenance/login_core.py \
    check --root /var/www/ilias --php /usr/bin/php
```

`check` lit les sources officielles, réalise une application et une
restauration dans un répertoire temporaire, exécute la syntaxe PHP, charge
le runtime avec l'autoloader natif et teste le garde de session natif
avec des doubles de session/crypto. Il ne touche pas au cœur ni à la BDD.
PHP et MariaDB ne sont pas disponibles dans l'environnement de
développement : ce test doit passer sur la VM avant toute installation.
Dans MariaDB, tester les réclamations atomiques avec une table temporaire :

```sql
SOURCE /opt/ILIAS-MFA/tests/test-login-challenge-mariadb.sql;
```

Les quatre contrôles doivent afficher OK. Ce test SQL est séquentiel ;
des requêtes réellement concurrentes doivent encore être qualifiées.

## 2. Déploiement sans raccord actif

```bash
cd /opt/ILIAS-MFA
bash tools/deploy-dev-plugin.sh /var/www/ilias --upgrade
cd /var/www/ilias
(umask 022; COMPOSER_ALLOW_SUPERUSER=1 composer dump-autoload --no-interaction)
```

Dans Administration > Plugins, mettre à jour à 0.5.0, **ne pas activer le
plugin**. Le mode AuthenticationHook ne doit pas créer un deuxième
fournisseur ; le raccord pilote est une opération de maintenance explicite.
Vérifier dans Configurer que le facteur est encore enregistré.
Le script SQL du plugin crée deux tables supplémentaires. Dans la BDD
du client vérifier leur existence et l'enrôlement, sans SELECT des secrets :

```sql
SHOW TABLES LIKE 'auth_authhk_mfa10_login%';
SELECT usr_id, enrolled_at FROM auth_authhk_mfa10_totp WHERE usr_id = 123;
```

Remplacer 123 par l’ID du compte de qualification. Attendu : `auth_authhk_mfa10_login_attempt`,
`auth_authhk_mfa10_login_chal` et une ligne pour le compte sélectionné.
Vérifier que le compte de secours peut se connecter.

## 3. Application explicite en maintenance, après validation

Cette opération est réservée à l'instance de test. Le gestionnaire refuse
les chemins modifiables par PHP-FPM, les liens, les différences de contenu
et les versions non qualifiées. Vérifier les propriétaires des répertoires
parents et des quatre fichiers ; si nécessaire les durcir *uniquement
sur ces chemins* (aucun chmod/chown récursif). Ne pas élargir les droits
d'Apache. Les droits durcis sont le nouvel état de référence ; la
restauration restitue exactement les métadonnées au moment de l'apply.

```bash
ROOT=/var/www/ilias
DIRS=(
  "$ROOT" "$ROOT/components" "$ROOT/components/ILIAS"
  "$ROOT/components/ILIAS/Authentication"
  "$ROOT/components/ILIAS/Authentication/classes"
  "$ROOT/components/ILIAS/Authentication/classes/Provider"
  "$ROOT/components/ILIAS/Authentication/classes/Frontend"
  "$ROOT/components/ILIAS/Init" "$ROOT/components/ILIAS/Init/classes"
)
FILES=(
  "$ROOT/ilias_version.php"
  "$ROOT/components/ILIAS/Authentication/classes/Provider/class.ilAuthProviderDatabase.php"
  "$ROOT/components/ILIAS/Authentication/classes/Frontend/class.ilAuthFrontend.php"
  "$ROOT/components/ILIAS/Authentication/classes/class.ilAuthSession.php"
  "$ROOT/components/ILIAS/Init/classes/class.ilStartUpGUI.php"
)
# Uniquement si nécessaire sur la VM root:apache :
chown root:apache "${DIRS[@]}" "${FILES[@]}"
chmod 755 "${DIRS[@]}"
chmod 644 "${FILES[@]}"
```

Vérifier que le sélecteur désigne le bon compte non administrateur
(ne pas afficher la clé master.key). Arrêter les services ; le script
vérifie leur arrêt sur cette VM AlmaLinux.

```bash
cd /opt/ILIAS-MFA
PYTHON_BIN="$(command -v python3 || command -v /usr/libexec/platform-python)"
systemctl stop httpd php-fpm
"$PYTHON_BIN" plugin/MultiFactorAuth/maintenance/login_core.py \
  status --root /var/www/ilias
"$PYTHON_BIN" plugin/MultiFactorAuth/maintenance/login_core.py \
  apply --root /var/www/ilias --php /usr/bin/php --confirm-isolated-vm
"$PYTHON_BIN" plugin/MultiFactorAuth/maintenance/login_core.py \
  status --root /var/www/ilias
```

Ne relancer PHP-FPM et Apache que si l'application a réussi et que
les quatre fichiers sont patchés avec runtime présent, ou si une
restauration a réussi. Le correctif n'est pas compatible avec 10.12.

```bash
systemctl start php-fpm
systemctl start httpd
```

## 4. Qualification sur le navigateur

Utiliser des profils de navigateur distincts, un compte de secours et
le compte de qualification. Ne pas partager les codes/QR/logs sensibles.

- Compte de secours : mot de passe seul, connexion inchangée.
- Compte ciblé : mot de passe incorrect, pas de défi ; mot de passe correct,
  étape TOTP. À ce stade aucun accès authentifié en tant que cible en
  ouvrant directement une ressource protégée dans le même profil.
- Code erroné, nouveau code correct ; code réutilisé après déconnexion
  refusé ; après cinq essais, temporisation ; annulation, expiration
  après trois minutes et nouvelle connexion ; aucune session ciblée.
- Deux navigateurs : une seule consommation pour un même code. Un nouveau
  défi de ce compte remplace l'ancien ; qualifier également deux POST
  concurrents avec le même jeton dans le même profil.
- Session créée avant pose du raccord : preuve absente, pas de réutilisation
  en compte cible. Reprise d'une session après MFA, déconnexion, reconnection.
- Compte désactivé, mot de passe ou facteur changé entre les étapes ;
  indisponibilité du stockage/clé ; accès alternatifs : refus du compte
  ciblé sans preuve. Ne pas exposer une interface externe non qualifiée.

Le bilan de qualification ci-dessous distingue les scénarios réels
confirmés des contrôles restant à effectuer.
Surveiller les restrictions natives et les non-régressions.
Pour un déploiement réel, HTTPS, durcissement complet de l'installation,
durée de session, secours, enrôlement utilisateur, journalisation et
qualification de tous les chemins restent indispensables.

## 5. Restauration / désinstallation

```bash
cd /opt/ILIAS-MFA
PYTHON_BIN="$(command -v python3 || command -v /usr/libexec/platform-python)"
systemctl stop httpd php-fpm
"$PYTHON_BIN" plugin/MultiFactorAuth/maintenance/login_core.py \
  restore --root /var/www/ilias --php /usr/bin/php
"$PYTHON_BIN" plugin/MultiFactorAuth/maintenance/login_core.py \
  status --root /var/www/ilias
bash tools/audit-auth-paths.sh /var/www/ilias
```

Attendu : quatre originaux, runtime absent, dix empreintes d'origine
conformes. Le runtime et les sauvegardes sont archivés sous un répertoire
privé hors webroot. En cas de conflit, aucune restauration aveugle ; ne
pas relancer le web si l'état est mixte. Une restauration réussie rend
de nouveau possible la connexion locale sans MFA (retour au cœur
original). Le facteur et la base sont conservés pour qualification ;
les choix de purge des données et invalidation des sessions avant
mise en production seront traités séparément.

```bash
systemctl start php-fpm
systemctl start httpd
```

Après restauration vérifiée, une mise à jour ou une désinstallation
normale via ILIAS est de nouveau autorisée. Une désinstallation depuis
le navigateur ne lance jamais une commande privilégiée.

## Correctif runtime 0.5.0-r1 (schéma du compte natif)

Le premier essai réel du raccord a rejeté le mot de passe correct avant
l'affichage du formulaire TOTP. La requête de contexte interrogeait
`passwd_type`, une propriété construite en mémoire par `ilObjUser::read()`
dans ILIAS 10.2. Le runtime utilise désormais les colonnes persistantes
`passwd_enc_type` et `passwd_salt` et les inclut dans la révision du compte.
Des marqueurs techniques fixes `[ILIAS MFA 0.5.0-r1]` permettent de distinguer
les échecs de contexte et de création du défi, sans données personnelles,
secret, identifiant de session, mot de passe ni message d'exception.

La version du plugin dans ILIAS reste 0.5.0 : seule la copie du runtime hors
webroot change. Restaurer d'abord le raccord actif avec l'ancien gestionnaire
(section 5), services arrêtés. Puis, avant d'appliquer à nouveau (section 3) :

```bash
cd /opt/ILIAS-MFA
umask 022
git pull --ff-only origin main
mysql ilias < tests/test-login-account-schema.sql
"$PYTHON_BIN" -B tests/test-login-account-schema.py
"$PYTHON_BIN" plugin/MultiFactorAuth/maintenance/login_core.py \
  check --root /var/www/ilias --php /usr/bin/php
```

Adapter le nom de la base si nécessaire. Le contrôle SQL ne lit aucune ligne
utilisateur : il vérifie les noms de colonnes et prépare la requête sans
l'exécuter. Attendu : `OK` et aucune erreur SQL. Exiger aussi le succès des
contrôles Python/PHP. Aucune nouvelle migration, modification du mot de passe,
réinstallation du plugin ou modification manuelle des fichiers du cœur. Le
nouvel `apply` crée une nouvelle génération de politique ; tout ancien défi
ou preuve est ainsi invalide. Tester en navigation privée. La qualification
sur la VM reste obligatoire : le test Python du schéma est un contrôle statique
et ne remplace ni MariaDB ni l'exécution PHP réelle.

## Bilan de qualification fonctionnelle — 24 décembre 2026

Configuration : ILIAS 10.2, PHP 8.3, MariaDB 10.3.39, instance de test
isolée, mono-client, authentification locale, runtime 0.5.0-r1
(commit `d9ba219`). Résultats déclarés par le responsable de la VM :

| Scénario | Résultat |
| --- | --- |
| Mot de passe incorrect | OK |
| Mot de passe correct sans validation TOTP : accès protégé refusé | OK |
| Code TOTP incorrect | OK |
| Code TOTP correct : connexion ouverte | OK |
| Réutilisation du code TOTP refusée | OK |
| Annulation du défi MFA | OK |
| Expiration du défi MFA | OK |
| Connexion du compte administrateur non ciblé | OK |
| Cinq tentatives TOTP incorrectes : temporisation | OK |

Le contrôle SQL du schéma natif a retourné OK, avec les colonnes
`passwd_enc_type` et `passwd_salt`. Le test statique et `login_core.py check`
ont également réussi sur la VM, ainsi que la restauration du cœur original
avant installation du runtime corrigé. Les quatre fichiers sont patchés
et le runtime est présent après réapplication.

Restent notamment à qualifier en conditions réelles : requêtes concurrentes,
sessions préexistantes, modification de l'état du compte ou du facteur
pendant un défi, indisponibilité du stockage et de la clé, autres points
d'entrée effectivement exposés et cycle complet de désinstallation. La
compatibilité 10.12, HTTPS et le durcissement complet restent à traiter.

## Étape suivante envisagée : 0.6.0

Commencer par une politique MFA individuelle administrable, en remplaçant
le ciblage d'un seul compte fixé dans la recette par une politique côté serveur.
Laisser le compte de secours hors du périmètre pilote. Distinguer l'état
« facteur enrôlé » de l'état « MFA obligatoire » ; empêcher une activation
sans facteur vérifié dans la première itération. Les modifications de
politique et la révocation d'un facteur doivent invalider les défis et les
preuves de session concernés. Conserver les protections atomiques existantes
et le mécanisme de maintenance privilégiée réversible. L'enrôlement autonome,
les politiques globale/par rôle et la récupération feront l'objet d'étapes
ultérieures. Ce périmètre est une proposition, pas une fonctionnalité livrée.
