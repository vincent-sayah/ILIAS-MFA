# 1.1.1 — qualification de l'installation Apache et administration native

## Objectifs
- Installation neuve sur ILIAS 10.12 (et recette exacte 10.2 conservée).
- Un seul espace de maintenance et dépendances sous `$ROOT/.mfa` ; clé externe inchangée.
- Composer non privilégié sous le compte propriétaire du code. Les droits Apache ne bloquent ni l'activation ni la gestion MFA ; le diagnostic les signale. Contrôle strict de forme, de contenu et de clé conservé. Pas d'exécution de Composer ILIAS ni du runtime en root lorsque le gestionnaire est privilégié.
- Sixième raccord, `class.ilObjAuthSettingsGUI.php`, pour ajouter l'onglet MFA à Authentification / Nouvelle inscription. Même renderer pour les deux routes ; contrôle RBAC read/write + rôle administrateur système + plugin actif dans la route native ; anciens contrôles CSRF, identité et révision conservés.
- Aucune migration DB supplémentaire (DB 7). Installation vierge uniquement. Une ancienne transaction 1.0.0 ou 1.1.0 doit être restaurée avec sa version. Le refus empêche d'utiliser un journal incompatible.

## Génération et tests
`tools/build-public-package.py --references /tmp/mfa-native --output /tmp/mfa-public-111` : les six fichiers du cœur par version sont contrôlés par Git blob SHA-1 et SHA-256, puis 48 comparaisons de la recette PHP avec la transformation Python pour quatre contextes. La recette 1.0.0 historique n'est pas modifiée.

`python3 tests/test-public-111.py --references /tmp/mfa-native` : package, route native, contrôles et disposition. Les tests existants de cycle, intégrité, rôles, audit et transport sont à exécuter également.

Tests PHP sur la VM, **avant** installation, depuis une copie du paquet public et un répertoire de test dédié (le parent doit appartenir à root ou au compte web et ne pas être modifiable par un tiers non prévu) :

```bash
ROOT=/var/www/ilias
WEB=apache
install -d -o "$WEB" -g "$WEB" -m 0700 /opt/mfa-qualification-111
find /opt/ILIAS10-MFA/MultiFactorAuth -name '*.php' -type f -print0 | xargs -0 -n1 php -l
runuser -u "$WEB" -- php /opt/ILIAS-MFA/tests/test-public-111.php \
    "$ROOT" /opt/ILIAS10-MFA/MultiFactorAuth /opt/mfa-qualification-111
```

Le test PHP travaille uniquement dans un répertoire neuf de qualification puis le supprime ; il contrôle les six patches, lint, conflit de contenu, archives centralisées, conservation des droits volontairement modifiés, idempotence et signalement non bloquant du propriétaire web. Le répertoire de référence doit être original et hors transaction. Si le test révèle un problème, ne pas procéder à la préparation.

## Recette fonctionnelle avant publication stable
1. VM sauvegardée, NTP stable, ILIAS 10.12 vierge, HTTP seulement en laboratoire isolé. Vérifier propriétaire Apache du code, absence des cinq tables MFA et de plugin natif installé. Conserver la clé existante ou créer une clé de laboratoire root:apache hors webroot.
2. Installation documentée dans le README public sous Apache. Status : six fichiers patched ; aucun nouveau répertoire .mfa-* à la racine.
3. Depuis GUI Installer/Activer, vérifier DB 7 ; onglet MFA dans les paramètres d'authentification visibles seulement par administrateur système autorisé. Diagnostic non bloquant, commandes proposées. Vérifier la connexion du secours et d'un utilisateur non protégé.
4. Via l'onglet natif : activation de politique individuelle, enrôlement QR et codes de récupération, TOTP correct/incorrect/rejoué, reset, gestion de rôle, consultation audit, filtres, pagination et export CSV. Vérifier que les actions sont également disponibles via la configuration du plugin et ne divergeaient pas. Tester refus direct avec utilisateur ordinaire.
5. Avec services arrêtés et VM snapshot, appliquer un `chown -R apache:apache /var/www/ilias` dans le laboratoire **seulement** ; ne pas changer /etc/ilias-mfa/master.key. Redémarrer puis vérifier login protégé, administration, audit, diagnostic et paramètres personnels.
6. Restauration Composer sous Apache : six fichiers originaux / runtime absent, archives dans .mfa, onglet retiré. Désactiver et désinstaller via GUI. Vérifier références officielles, cinq tables conservées, aucune donnée perdue. Refaire le test après changements intentionnels des droits (le propriétaire/mode actuel ne doit pas être annulé lors de la restauration).
7. Refaire qualification sur 10.2, HTTPS, examiner surface d'authentification et revue indépendante avant diffusion stable.

## Limites / décisions
Le diagnostic ne certifie pas la sécurité du serveur : il ne couvre pas tous les fichiers natifs, les ACL complètes, l'exposition HTTP ni toutes les entrées d'authentification. Un serveur web compromis peut remplacer code et descripteur dans le mode compatible. Les commandes de durcissement sont des propositions manuelles, jamais exécutées par HTTP. La clé externe garde une exigence stricte. Les sauvegardes peuvent être lisibles par le propriétaire web en mode compatible ; sauvegarde externe indépendante nécessaire. Les anciennes archives ne sont pas migrées automatiquement. Les tests natifs PHP et MariaDB et le parcours navigateur restent à exécuter sur la VM ; des tests de structure et de recettes seuls ne démontrent pas un fonctionnement de production.
