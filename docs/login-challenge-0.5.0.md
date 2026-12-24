# Préparation de MultiFactorAuth 0.5.0 — moteur du défi de connexion

Document historique de la préparation avant le raccord candidat 0.5.0.
Voir [le guide de qualification actuel](pilot-0.5.0.md).
À ce jalon de développement, la version installable était encore 0.4.1.
Il ne crée ni session ILIAS ni table permanente, ne modifie aucun fichier du
cœur et n'active pas le MFA. Ne pas déployer ces classes seules dans ILIAS.
L'enrôlement ciblé 0.4.1 a été confirmé sur une VM mono-client avec
authentification locale, après resynchronisation de l'horloge.

## Composants isolés

- LoginContext : lie le compte, le client, le condensat de la session de
  pré-authentification, une révision du compte et la génération de politique.
  Ces informations doivent être produites côté serveur, pas choisies dans
  les champs du formulaire.
- LoginChallenge : créé seulement après succès de la vérification native
  du mot de passe ; valable trois minutes et au plus cinq tentatives ;
  aucun mot de passe, code TOTP ou secret TOTP conservé en état. CSRF,
  expiration, rotation du jeton, refus de contexte différent. En cas de
  succès, le défi est consommé ; en cas d'erreur du stockage ou du service
  TOTP, refus, jamais de repli sur le mot de passe seul.
- SqlLoginAttemptLimiter : contrat de réservation en base atomique par
  compte, cinq tentatives sur une fenêtre de cinq minutes, indépendamment
  de la session ou du renouvellement du défi. Le succès de la vérification
  ne réinitialise pas ce budget. L'UPDATE conditionnel InnoDB est à
  qualifier sur MariaDB (y compris les requêtes simultanées).
- LoginSessionProof : preuve HMAC liée à la nouvelle session après
  régénération, au compte, à la révision et à la politique. Elle ne
  remplace ni les restrictions natives ni la vérification d'expiration.
  La clé doit être dérivée de façon séparée de la clé de chiffrement
  (p. ex. HKDF-SHA-256 avec un contexte distinct).
  Les sessions antérieures au déploiement n'ont pas cette preuve.

Le défi s'appuie sur le vérificateur TOTP existant et sa consommation
atomique du compteur. Toute validation et mutation de l'état de défi
doit se dérouler avec une session PHP verrouillée. Les tests isolés
emploient un faux limiteur et un faux vérificateur ; ils ne constituent
pas un test de concurrence, de session ou de connexion ILIAS réelle.

## Qualification isolée sur la VM

```bash
cd /opt/ILIAS-MFA
git pull --ff-only origin main
php tests/test-login-challenge.php
PYTHON_BIN="$(command -v python3 || command -v /usr/libexec/platform-python)"
"$PYTHON_BIN" -B tests/test-multi-core-patch.py
```

Pas de dépendance Composer supplémentaire. Ce test n'initialise pas
ILIAS, n'ouvre aucune connexion SQL et n'affiche aucun secret réel. PHP
n'est pas installé dans l'environnement de développement ; la syntaxe
et l'exécution PHP doivent être confirmées sur la VM.

Dans la console MariaDB de test (base du client, sans mot de passe dans
la ligne de commande), facultativement :

```sql
SOURCE /opt/ILIAS-MFA/tests/test-login-attempts-mariadb.sql;
```

Le script utilise uniquement une table TEMPORARY propre à la connexion
SQL, avec des identifiants fictifs. Il la supprime à la fin. Les cinq
contrôles doivent afficher OK. Le test ne prouve pas encore le
comportement des requêtes réellement concurrentes.

## Raccord ILIAS 10.2 à réaliser

Les sources officielles 10.2 confirment :

- le fournisseur local vérifie le mot de passe ; il existe aussi une voie
  interne sans vérification de mot de passe qu'il ne faut pas utiliser
  comme preuve de premier facteur ;
- le frontend applique les contrôles du compte, puis crée la session
  native et appelle les événements de connexion. Le défi doit être
  lancé avant les effets d'une connexion réussie. La continuation
  authentifiée doit repasser les contrôles du compte, sans stocker le
  mot de passe ni construire une session parallèle ;
- ilStartUpGUI doit distinguer le formulaire TOTP du formulaire de
  connexion et ne pas rediriger vers le portail sur un défi en attente ;
- ilAuthSession doit empêcher la création et la reprise d'une session
  privilégiée du compte ciblé sans preuve. Le simple contrôle du
  formulaire est insuffisant pour les autres points d'entrée.

Un prototype isolé du gestionnaire multi-fichiers journalisé est
disponible dans `plugin/MultiFactorAuth/maintenance/multi_core_patch.py`.
Il ne possède ni commande d'application ni recette MFA de production.
Les quatorze tests Python sur fichiers fictifs ont réussi, y compris
les conflits, le contrôle d'empreintes et de métadonnées, la restauration
et la reprise après interruption partielle. Le gestionnaire 0.4.x reste
inchangé ; toute transaction 0.4.x doit être restaurée avant une future
intégration de ce composant.

Identifier le compte ciblé de manière
stable pour que l'absence du sélecteur ou d'un fichier du plugin ne
permette pas une connexion sans MFA ; ne pas appliquer globalement le
raccord pilote. La révision du compte doit être vérifiée par le
serveur lors de la continuation, sans réexposer le vérificateur de
mot de passe. Conserver un administrateur de secours hors périmètre,
ne pas étendre le pilote aux méthodes externes. Le code de politique
et le code applicatif doivent être protégés contre l'écriture par
PHP-FPM avant une utilisation réelle. HTTP est toléré seulement sur
la VM isolée avec des facteurs fictifs.

Ces étapes sont des exigences de développement et de qualification,
pas une annonce que la version 0.5.0 est fonctionnelle ou disponible
pour installation.
