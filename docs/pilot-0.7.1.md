# Pilote 0.7.1 — quota MFA et blocage explicite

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

71 contrôles Python passés (dont restauration sur copies des cinq fichiers
officiels 10.2). Tests PHP
isolés et MariaDB natifs obligatoires sur la VM. Ne jamais communiquer
les secrets TOTP, codes de récupération ou clé maîtresse.
