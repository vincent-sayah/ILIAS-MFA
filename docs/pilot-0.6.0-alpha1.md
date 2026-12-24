# MultiFactorAuth 0.6.0-alpha1 — politique individuelle préparatoire

**Jalon de développement, ILIAS 10.2 uniquement, VM isolée.**
Le raccord 0.5.0-r1 a passé neuf scénarios fonctionnels en VM
(commit de référence `d9ba219`, bilan dans `pilot-0.5.0.md`).
La présente étape découple la gestion administrative des facteurs et de
la politique de la modification du chemin de connexion.

## Ce qui change

- La configuration du plugin, réservée aux administrateurs système,
  permet de sélectionner un compte local actif non administrateur
  par son identifiant ILIAS. Le compte de l'opérateur et les comptes anonymes
  sont exclus. L'ancien fichier `pilot-user` ne sert qu'à proposer une
  sélection initiale ; chaque opération admin vérifie l'éligibilité native.
- Sélection et opérations sur un compte par POST et jetons CSRF, état
  d'enrôlement lié au compte/client/opérateur. Changer de compte annule
  l'enrôlement en attente dans cette session.
- Tableau de suivi des 50 premiers comptes ayant un facteur ou une politique
  (sélection directe par login pour les autres) : le tableau ne lit ni secret,
  ni hash de mot de passe, ni code.
- Séparation stockage du facteur / politique prévue. Nouvelle migration
  additive #4 : `auth_authhk_mfa10_policy`. Chaque changement conserve
  une révision aléatoire, la date et l'identifiant de l'opérateur.
  Aucun enrôlement existant n'est écrasé et aucune obligation n'est
  créée automatiquement à la migration.
- Activer la politique prévue exige un facteur confirmé. Désactiver conserve
  le facteur. Une suppression de facteur requiert le retrait de l'obligation
  prévue ; une condition SQL supplémentaire refuse une suppression obsolète.
  Les changements de politique vérifient également la révision du formulaire.

**Important : « MFA prévu » ne signifie pas « MFA appliqué ».** La recette
du cœur et le runtime de connexion 0.5.0-r1 ne lisent pas les nouvelles
politiques. Ils restent limités au compte de qualification root. Les futures
révisions seront intégrées à la preuve de session dans l'étape suivante.
L'interface affiche cette limitation et refuse toute modification si le
raccord est présent (transaction, runtime ou marqueur de correctif).
Le mode AuthenticationHook reste inactif. Il n'y a pas de déploiement
automatique sur la VM, de nouvelle permission Apache ou de modification
manuelle du cœur. L'interface et les tests PHP/SQL doivent être exécutés
sur la VM avant de considérer cette étape qualifiée.

## 1. Contrôles préalables (aucune interruption)

Prendre un instantané VM et BDD ; garder le compte administrateur de
secours et la console root accessibles. Ne manipuler que des comptes
fictifs locaux sur la VM de test.

```bash
cd /opt/ILIAS-MFA
umask 022
git pull --ff-only origin main
PYTHON_BIN="$(command -v python3 || command -v /usr/libexec/platform-python)"
"$PYTHON_BIN" -B tests/test-user-policy-structure.py
php tests/test-user-policy.php
mysql ilias < tests/test-user-policy-mariadb.sql
```

Le test PHP utilise des doubles, sans compte ni base ILIAS. Le test
MariaDB crée et supprime des tables **temporaires distinctes uniquement**.
Il doit afficher dix contrôles OK, sans erreur SQL. Ces contrôles ne sont
pas des tests de concurrence réelle.

## 2. Restaurer puis installer

Si les vérifications précédentes ont réussi, arrêter les services et
restaurer le raccord actif 0.5.0-r1 (le gestionnaire garde la même recette).

```bash
cd /opt/ILIAS-MFA
MFA=plugin/MultiFactorAuth/maintenance/login_core.py
systemctl stop httpd php-fpm
"$PYTHON_BIN" "$MFA" restore --root /var/www/ilias --php /usr/bin/php
"$PYTHON_BIN" "$MFA" status --root /var/www/ilias
```

Attendu : quatre originaux, runtime absent. Ne poursuivre qu'après
restauration vérifiée. Le retour au cœur original signifie temporairement
une connexion locale sans MFA, acceptable exclusivement sur cette VM.

```bash
bash tools/deploy-dev-plugin.sh /var/www/ilias --upgrade
cd /var/www/ilias
(umask 022; COMPOSER_ALLOW_SUPERUSER=1 composer dump-autoload --no-interaction)
```

Si le déploiement, la syntaxe PHP et la reconstruction des artefacts
ont réussi, redémarrer les services. Le script conserve une sauvegarde
du plugin précédent hors webroot.

```bash
systemctl start php-fpm
systemctl start httpd
```

Dans Administration > Plugins, mettre à jour MultiFactorAuth
à 0.6.0-alpha1, **ne pas activer le plugin**. Vérifier la migration :

```sql
SHOW TABLES LIKE 'auth_authhk_mfa10_policy';
SELECT usr_id, mfa_required, changed_at, changed_by FROM auth_authhk_mfa10_policy;
```

Attendu : table créée ; vide lors de la première mise à jour. Pas de clé,
secret, hash ou code affiché.

## 3. Recette administrative

Créer un deuxième compte local fictif non administrateur, par exemple
`mfa-test-2`, depuis ILIAS.

1. Configurer le plugin, vérifier que le facteur de `mfa-test` est toujours
   enregistré, et que sa politique prévue est initialement « Non ».
2. Sélectionner `mfa-test-2` ; vérifier l'absence de facteur et d'option
   d'activation avant l'enrôlement.
3. Enrôler `mfa-test-2` avec un facteur fictif distinct. Activer son
   obligation prévue et constater « Oui ». Sélectionner `mfa-test` :
   les deux comptes restent indépendants.
4. Retourner à `mfa-test-2`. La suppression du facteur est bloquée tant
   que l'obligation prévue est active. Désactiver l'obligation, confirmer
   la conservation du facteur et l'affichage « Non ». Réactiver si souhaité.
5. Essayer de sélectionner le compte administrateur, un compte inexistant,
   désactivé ou externe (si disponible) : refus. Changer de compte lors
   d'un enrôlement en cours : le secret précédent ne doit pas revenir.
6. Recharger la configuration après déconnexion/reconnexion : les états
   enregistrés persistent. Les comptes non ciblés se connectent normalement.

Ne pas publier de QR, clé, code ou log contenant des données personnelles.
Ne pas valider le raccord multi-utilisateurs sur la base de cette recette :
il n'est pas encore implémenté. Le raccord mono-compte reste disponible
avec le même gestionnaire de maintenance en cas de besoin, mais son
application suspend l'interface d'administration et n'applique aucune
des nouvelles politiques. Ne pas l'appliquer pendant cette recette.

## 4. Suite de la 0.6.0

Après validation de l'administration : connecter la politique individuelle
aux contrôles natifs de connexion, reprise de session et accès alternatifs.
Prévoir un compte de secours explicite, traiter l'indisponibilité des
politiques sans repli silencieux, lier les preuves à la révision et tester
les changements concurrents. Le périmètre de la cible reste ILIAS 10.2 ;
10.12 sera qualifiée séparément.

L’opérateur a déclaré cette qualification administrative validée.
La suite est décrite dans [le guide 0.6.0-alpha2](pilot-0.6.0-alpha2.md).
