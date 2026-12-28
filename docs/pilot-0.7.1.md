# Pilote 0.7.1 — quota MFA et blocage explicite

**Historique :** le contrôle corrigé a été confirmé sur les services réels
de la VM (20 tests OK). Pour une nouvelle intervention, utiliser le
[guide 0.8.0](pilot-0.8.0.md) et le gestionnaire actuel. Les commandes
ci-dessous décrivent la qualification de la 0.7.1 au commit `fa26e96` ;
ne pas utiliser un ancien gestionnaire sur un cœur 0.8.0.

**Candidat pour la VM isolée ILIAS 10.2, authentification locale uniquement,
un client par cœur. DB-Version 7, aucune migration SQL. Pas de production.**

## Correction

En 0.7.0, toutes les tentatives réservées (même les réussites) épuisent
le quota de cinq sur cinq minutes. Le retour après cinq minutes a été
confirmé le 28/12/2026 sur la VM.

- Quota partagé par compte et sessions : cinq essais dans la fenêtre
  de cinq minutes, remise à zéro après un TOTP ou code de récupération
  valablement consommé et défi finalisé. L'enrôlement confirmé et les
  opérations personnelles correctement autorisées réinitialisent aussi
  leur quota. Une erreur de stockage ne donne pas de session.
- Le cinquième échec dans la fenêtre déclenche un blocage de 300 secondes
  depuis cette cinquième réservation. Un refus pendant le blocage ne
  prolonge pas son délai. Les échecs incomplets ou malformés ayant réservé
  un essai sont conservés ; la création, annulation et expiration d'un
  défi ne réinitialisent rien. Les anciens compteurs restent conservés
  lors de la mise à jour et expirent selon leur fenêtre existante.
- Verrou MariaDB par base et compte, non bloquant, détenu par la même
  connexion de l'adaptateur natif. Il couvre réservation, vérification,
  consommation, finalisation et reset. La libération intervient en
  finally ; une erreur de verrou ou remise à zéro refuse la connexion.
  Le verrou ne remplace ni le CAS de consommation ni la preuve de session.
  Les opérations personnelles utilisent aussi ce verrou. Une connexion
  concurrente peut être refusée et devoir recommencer.
- Affichage FR/EN du nombre de secondes restantes après vérification
  du mot de passe ; aucun délai inventé pour une panne ou horloge incohérente.
  Le journal ajoute `login_blocked` et `personal_blocked` sans secret.
- Nouvelle recette `mfa071-102-…` : seulement le GUI du défi diffère
  des cinq correctifs précédents. Descripteur schema 4 avec empreintes
  du module quota et du moteur de défi. Le gestionnaire reconnaît aussi
  la recette `mfa063-102-…` (0.6.3/0.7.0) pour restauration exacte.
  Aucun changement des cinq tables ni de la clé.

## Mise à jour depuis 0.7.0

Faire un instantané VM et sauvegarde base ; conserver le compte de secours
local root ID 6 (aucune politique MFA). Ne pas activer AuthenticationHook.
Sur la VM uniquement (adapter les valeurs pour un autre client) :

```bash
cd /opt/ILIAS-MFA
umask 022
git pull --ff-only origin main
PYTHON_BIN="$(command -v python3 || command -v /usr/libexec/platform-python)"
timedatectl
php tests/test-rate-limit-071.php
php tests/test-rate-limit-native-mariadb.php /var/www/ilias --confirm-isolated-vm
"$PYTHON_BIN" -B tests/test-lifecycle-070.py
"$PYTHON_BIN" -B tools/mfa-lifecycle.py check \
  --root /var/www/ilias --php /usr/bin/php --client-id Eform \
  --database ilias --rescue-user-id 6
```

Le test natif crée et supprime uniquement un schéma fictif aléatoire sur
le socket local, avec deux connexions ILIAS distinctes. Si un test échoue,
ne pas lancer la mise à jour. La vérification native est répétée dans
l'orchestrateur avant l'arrêt des services.

```bash
"$PYTHON_BIN" -B tools/mfa-lifecycle.py upgrade \
  --root /var/www/ilias --php /usr/bin/php --client-id Eform \
  --database ilias --rescue-user-id 6 --confirm-isolated-vm

"$PYTHON_BIN" -B tools/mfa-lifecycle.py status \
  --root /var/www/ilias --php /usr/bin/php --client-id Eform \
  --database ilias --rescue-user-id 6
```

Attendu : cœur patched, plugin/état natif 0.7.1, DB-Version 7,
cinq tables conservées, Apache et PHP-FPM actifs. En cas d'échec après
arrêt, ne pas redémarrer à l'aveugle. Voir le guide 0.7.0 pour le cycle
de sauvegarde/restauration (utiliser le gestionnaire actuel 0.7.1, jamais
une ancienne recette sur un cœur 0.7.1).

## Qualification fonctionnelle

1. Compte secours et utilisateur ordinaire : connexion normale.
2. Compte protégé : six connexions réussies en moins de cinq minutes,
   avec **des codes TOTP distincts et frais** ou des codes de récupération
   distincts. Aucune réinscription.
3. Déconnexion puis récupération avec un code non consommé ; rejeu immédiatement
   rejeté ; autre code valide accepté ; TOTP frais accepté.
4. Quatre essais invalides puis cinquième valide : succès et quota réinitialisé.
5. Cinq essais invalides : message de blocage avec délai restant. Une nouvelle
   session et un code valide restent bloqués ; un autre compte fonctionne.
   Ne pas modifier le compteur en base. Attendre le délai complet, puis
   nouveau TOTP valide. Réessayer ensuite sans blocage.
6. Journal et export filtrés : `login_blocked`, échecs, succès, récupération ;
   aucun secret. Renouvellement personnel et enrôlement existants restent valides.
7. Vérification du cycle de désinstallation/restauration/réinstallation avec
   données et clé inchangées.

### Résultats sur la VM ILIAS 10.2 — 28 décembre 2026

Tests PHP isolés et MariaDB natifs réussis. Mise à jour vers 0.7.1 et
reprise manuelle des services confirmées, DB-Version 7 et cinq politiques
MFA obligatoires conservées. Qualification confirmée par l'opérateur :

- [x] Connexion du compte de secours root sans MFA.
- [x] Connexions successives avec des codes TOTP distincts.
- [x] Connexion avec un code de récupération, puis avec un TOTP valide.
- [x] Quatre codes incorrects suivis d'un cinquième code valide.
- [x] Cinq codes incorrects consécutifs.
- [x] Affichage du délai de blocage restant.
- [x] Refus d'un code valide pendant le blocage.
- [x] Connexion d'un autre utilisateur MFA pendant le blocage.
- [x] Connexion réussie après expiration des cinq minutes.
- [x] Événements de blocage présents dans le journal d'audit.

### Correctif du contrôle de redémarrage (outillage uniquement)

Les journaux de mise à jour ont montré Apache et PHP-FPM démarrés puis
arrêtés par l'orchestrateur après un refus du contrôle final ; les deux
configurations étaient valides. La cause exacte de l'écart de la sortie
du contrôle groupé n'a pas été reproduite. Le contrôle est désormais
individuel : deux observations consécutives où chaque service est `active`
avec un code retour nul, au maximum dix observations espacées d'une
seconde. Une commande d'état a un délai maximal de cinq secondes.
Un résultat instable ou une erreur conserve le traitement d'échec qui
demande l'arrêt des deux services et préserve les sauvegardes. Aucun
changement du runtime, des recettes, de la DB-Version ou de la clé.

Si la 0.7.1 est déjà installée et opérationnelle, ne pas relancer une
mise à jour pour ce correctif d'outillage. Sur la VM, récupérer le dépôt
et tester le contrôle seul (lecture des états systemd, aucun arrêt) :

```bash
cd /opt/ILIAS-MFA
git pull --ff-only origin main
PYTHON_BIN="$(command -v python3 || command -v /usr/libexec/platform-python)"
"$PYTHON_BIN" -B tests/test-lifecycle-070.py
"$PYTHON_BIN" -B -c "import runpy; runpy.run_path('tools/mfa-lifecycle.py')['wait_for_web_services']()"
```

75 contrôles Python passés, dont 20 tests du cycle (sans exécuter les
services réels) et restauration sur copies des cinq fichiers officiels
10.2. Le nouveau contrôle sur les services réels et un cycle complet
d'installation/désinstallation/réinstallation 0.7.1 restent à qualifier
sur la VM. Ne jamais communiquer les secrets TOTP, codes de récupération
ou clé maîtresse. Cette qualification n'autorise pas un usage en production.
