# MultiFactorAuth 0.6.2 — paramètres MFA personnels

Version fonctionnellement qualifiée sur ILIAS 10.2 mono-client, authentification locale uniquement. Le 24 décembre 2026, les 15 scénarios fonctionnels de 0.6.1 ont été déclarés réussis sur la VM, notamment les huit codes de récupération, leur usage unique et le nouvel enrôlement après réinitialisation.

## Résultat de qualification — 25 décembre 2026

Les contrôles PHP et MariaDB sur schéma fictif, les tests de non-régression et le déploiement ont réussi sur la VM ILIAS 10.2. L'opérateur a déclaré réussis les neuf scénarios fonctionnels suivants :

- Connexion du compte de secours sans MFA.
- Connexion des comptes MFA existants.
- Présence de l'onglet MFA dans les paramètres personnels.
- Activation autonome par un nouvel utilisateur local de test.
- Enrôlement par QR code.
- Affichage du nombre de codes de récupération restants.
- Renouvellement des huit codes de récupération.
- Rejet des anciens codes de récupération.
- Respect des politiques administratives.

Qualification fonctionnelle du périmètre de la version 0.6.2 : **9/9 réussis selon la recette opérateur**. Ne vaut pas homologation de sécurité ou autorisation de mise en production.

## Fonctionnalités

Dans les paramètres personnels ILIAS, un nouvel onglet « Double authentification (MFA) » est proposé à l'utilisateur local authentifié et actif, à l'exclusion des administrateurs système, du compte de secours et de l'utilisateur anonyme.

- Consulter l'état de sa politique et de son facteur.
- Si aucun facteur ni politique n'existe : activer volontairement le MFA après confirmation et vérification du mot de passe actuel. L'obligation est immédiatement inscrite ; la session est invalidée. À la prochaine connexion, le parcours 0.6.1 impose l'enrôlement. Toute ancienne session sans preuve est refusée lors de sa prochaine reprise.
- Si le facteur est enrôlé et la politique obligatoire : consulter le nombre de codes de récupération restants et remplacer les huit codes avec mot de passe et nouveau TOTP. Les anciens codes sont invalidés en une transaction ; le facteur TOTP et la politique ne changent pas. Les nouvelles valeurs sont affichées une fois, sans sauvegarde en clair.
- Désactivation et réinitialisation restent réservées à l'administrateur. Une politique explicite, même désactivée, n'est pas modifiable par l'utilisateur dans cet onglet.

Le formulaire est lié à la session, à l'utilisateur, au client, à la recette et à la révision de la politique. Il expire en cinq minutes et est consommé avant toute tentative. Le budget des tentatives (cinq par fenêtre de cinq minutes) est partagé avec la connexion. La validation du mot de passe utilise l'encodeur natif sans modifier les données de connexion. La preuve courante est exigée pour renouveler les codes. Les événements sont enregistrés avec des identifiants numériques uniquement. Le premier enrôlement ne protège pas un compte dont le mot de passe est déjà compromis.

## Préqualification sans interruption

Ne pas partager les QR codes, clés, TOTP ou codes de récupération. Prendre un instantané VM et BDD ; garder la console root opérationnelle. Depuis le dépôt de développement :

```bash
cd /opt/ILIAS-MFA
umask 022
git pull --ff-only origin main
php tests/test-personal-action.php
php tests/test-personal-native-mariadb.php /var/www/ilias --confirm-isolated-vm
FILE=/var/www/ilias/components/ILIAS/User/classes/Settings/class.ilPersonalSettingsGUI.php
sha256sum "$FILE"
namei -l "$FILE"
timedatectl
```

Le test MariaDB crée un schéma fictif aléatoire sur le socket local, puis supprime exclusivement ce schéma. Il ne touche pas aux comptes ni aux facteurs du client ILIAS. Le fichier supplémentaire doit avoir l'empreinte SHA-256 officielle `8d8dd84b5b12e21577bf8a41ad68f56b1061f613fdbe7f3b04101ab3b57b88fd`.

## Déploiement après qualification des tests

Sur la VM isolée uniquement. La protection MFA est temporairement suspendue entre restauration et réapplication. Le nouveau fichier et ses répertoires parents doivent être possédés par root, lisibles mais non modifiables par Apache. Les droits ne sont pas modifiés récursivement. Les quatre correctifs de connexion sont ceux de 0.6.1.

```bash
cd /opt/ILIAS-MFA
ROOT=/var/www/ilias
FILE="$ROOT/components/ILIAS/User/classes/Settings/class.ilPersonalSettingsGUI.php"
DIRS=(
  "$ROOT/components/ILIAS/User"
  "$ROOT/components/ILIAS/User/classes"
  "$ROOT/components/ILIAS/User/classes/Settings"
)
chown root:apache "${DIRS[@]}" "$FILE"
chmod 755 "${DIRS[@]}"
chmod 644 "$FILE"
bash tools/maintenance-062.sh prepare-upgrade "$ROOT" --confirm-isolated-vm
```

Dans Administration > Plugins, mettre à jour vers 0.6.2 (DB-Version 6 inchangée). Ne pas activer AuthenticationHook. La recette de maintenance applique les cinq correctifs uniquement après vérification des références officielles. Aucune élévation de privilège pour Apache. Cœur original conservé et vérifié par transaction.

```bash
cd /opt/ILIAS-MFA
PYTHON_BIN="$(command -v python3 || command -v /usr/libexec/platform-python)"
MFA=plugin/MultiFactorAuth/maintenance/personal_core.py
"$PYTHON_BIN" "$MFA" check --root /var/www/ilias --php /usr/bin/php --database ilias --rescue-user-id 6
systemctl stop httpd php-fpm
"$PYTHON_BIN" "$MFA" apply --root /var/www/ilias --php /usr/bin/php --database ilias --rescue-user-id 6 --confirm-isolated-vm
"$PYTHON_BIN" "$MFA" status --root /var/www/ilias
```

Seulement si les cinq fichiers sont `patched` et le runtime vérifié : `systemctl start php-fpm`, puis `systemctl start httpd`. Si un contrôle échoue, interrompre la procédure et suivre la restauration.

## Recette fonctionnelle

1. Compte de secours root : accès inchangé, pas d'onglet personnel MFA.
2. Comptes déjà protégés : connexion TOTP et état personnel conservés.
3. Nouvel utilisateur local fictif sans politique ni facteur : connexion normale et onglet MFA. Mot de passe incorrect : aucune modification.
4. Mot de passe correct et confirmation : déconnexion et obligation d'enrôlement ; ancienne session refusée à sa prochaine reprise.
5. Scanner le QR et confirmer ; huit codes, nouvelle connexion TOTP.
6. Renouvellement : mauvais mot de passe ou mauvais code refusé ; après un nouveau TOTP et le bon mot de passe, huit nouveaux codes affichés.
7. Ancien code de récupération refusé ; nouveau code accepté une seule fois. Rejeu du TOTP de renouvellement refusé. Autres comptes inchangés.
8. Désactivation depuis l'administration : connexion sans MFA, opt-in personnel absent pour cette politique. Réactivation réservée à l'admin.
9. Paramètres généraux, changement de mot de passe et accès ordinaires continuent à fonctionner.

## Retour arrière

Le gestionnaire 0.6.2 restaure les cinq originaux et leurs métadonnées, archive les sauvegardes hors webroot et retire le runtime. Les données MFA restent en base. Sur la VM isolée, arrêter les services puis lancer :

```bash
"$PYTHON_BIN" "$MFA" restore --root /var/www/ilias --php /usr/bin/php
"$PYTHON_BIN" "$MFA" status --root /var/www/ilias
```

Vérifier cinq états `original`, runtime absent, avant redémarrage. Pour désinstaller, utiliser `bash tools/maintenance-062.sh prepare-uninstall /var/www/ilias --confirm-isolated-vm` puis la désinstallation native ILIAS. L'action native est bloquée tant que la restauration n'est pas reconnue.

Ce candidat ne vaut pas qualification de production. HTTPS, audit de sécurité, autres chemins d'accès et ILIAS 10.12 restent à qualifier.
