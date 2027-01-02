> **Document historique de conception.** Pour l’architecture effectivement distribuée en 1.3.0, consulter le [dossier technique actuel](architecture-1.3.0.md).

# Architecture — version initiale

## Périmètre

Plugin ILIAS `MultiFactorAuth`, V1 TOTP hors ligne pour les comptes locaux. Le mode fonctionnel envisagé est `local_mfa` ; son enregistrement et sa persistance doivent être qualifiés sur ILIAS 10.2 avant de figer son implémentation. Ce document décrit des objectifs, pas des fonctionnalités déjà implémentées.

## Vérification de l'API ILIAS 10.2

Le code source du tag officiel [v10.2](https://github.com/ILIAS-eLearning/ILIAS/tree/v10.2) confirme :

| Fichier | Point d'attention |
|---|---|
| [ilAuthPlugin](https://github.com/ILIAS-eLearning/ILIAS/blob/v10.2/components/ILIAS/Authentication/classes/class.ilAuthPlugin.php) | Contrat du plugin d'authentification : identifiants numériques, options, état d'activation, fournisseur. |
| [ilAuthProviderFactory](https://github.com/ILIAS-eLearning/ILIAS/blob/v10.2/components/ILIAS/Authentication/classes/Provider/class.ilAuthProviderFactory.php) | Sélection d'un fournisseur en fonction du mode, ou parcours de plusieurs fournisseurs. |
| [ilAuthFrontend](https://github.com/ILIAS-eLearning/ILIAS/blob/v10.2/components/ILIAS/Authentication/classes/Frontend/class.ilAuthFrontend.php) | Après succès du fournisseur, contrôle du compte et ouverture de la session ILIAS. |
| [ilAuthModeDetermination](https://github.com/ILIAS-eLearning/ILIAS/blob/v10.2/components/ILIAS/Authentication/classes/class.ilAuthModeDetermination.php) | Le mode local standard peut être ajouté à la séquence des méthodes actives même si un plugin est présent. |
| [ilAuthUtils](https://github.com/ILIAS-eLearning/ILIAS/blob/v10.2/components/ILIAS/Authentication/classes/class.ilAuthUtils.php) | La conversion d'un nom de mode inconnu se rabat sur le mode global ; les modes de plugin ne sont pas explicitement traités par le contrôle de validation du mot de passe local. |
| [ilAuthProviderDatabase](https://github.com/ILIAS-eLearning/ILIAS/blob/v10.2/components/ILIAS/Authentication/classes/Provider/class.ilAuthProviderDatabase.php) | L'authentification locale contrôle le mode du compte avant de vérifier son mot de passe. |

**Décision à qualifier :** un AuthenticationHook ajouté au login ne suffit pas à garantir l'obligation MFA. Le fournisseur local, les modes par défaut, les chemins d'accès direct et les autres fournisseurs doivent être étudiés ensemble. Le contrôle doit être rendu incontournable. Si aucun chemin supporté ne le permet, interrompre le développement de cette architecture et évaluer une autre intégration documentée ; ne pas annoncer un MFA obligatoire non démontré.

## Flux cible

1. Identifiant et mot de passe vérifiés avec le mécanisme de mot de passe ILIAS compatible avec le compte ; pas de stockage du mot de passe par le plugin.
2. Défi MFA temporaire, propre à l'instance, au compte et à la session de pré-authentification ; le compte n'a pas encore les droits d'une session authentifiée.
3. Enrôlement sécurisé si nécessaire (appli TOTP) ou vérification d'un facteur déjà enregistré.
4. Succès uniquement lorsque les deux facteurs et les contraintes de compte sont validés.
5. Session authentifiée via le frontend ILIAS, pas de création parallèle de session privilégiée.

## Exigences de sécurité

- TOTP selon [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238), code à six chiffres, pas de 30 secondes ; sélectionner une bibliothèque maintenue et auditer ses dépendances.
- Secrets TOTP aléatoires, chiffrés au repos avec une clé externe à la base de données ; ne jamais les journaliser ni les publier.
- Protection anti-rejeu avec consommation atomique du pas de temps, fenêtre limitée, limitation d'essais persistante et échéance de défi courte.
- Codes de récupération à usage unique, générés de façon cryptographiquement sûre et stockés sous forme de condensats appropriés.
- CSRF, isolation des sessions, renouvellement d'identifiants de session et cookies sécurisés. HTTPS et horloge serveur synchronisée requis pour la qualification réelle.
- Enrôlement confirmé par preuve de possession, réinitialisation administrative autorisée et journalisée ; traitement des comptes existants et des changements de rôle.
- Échec fermé lors d'une indisponibilité du stockage, d'une erreur cryptographique ou d'un défi expiré.
- Aucun contournement par mot de passe seul en mode obligatoire ; le compte de secours reste limité à une procédure distincte et contrôlée.

## Étapes et critères d'acceptation

| Phase | Livrable | Critère de passage |
|---|---|---|
| 0 | Diagnostic et architecture | Version, PHP, emplacement du slot et chemin de connexion validés sur la VM. |
| 1 | Prototype du fournisseur et tests unitaires | Le fournisseur se charge ; aucun succès avant validation des deux facteurs. |
| 2 | Enrôlement TOTP et persistance chiffrée | Vecteurs RFC, QR local ou saisie manuelle, invalidation des codes réutilisés. |
| 3 | Politiques et récupération | Activation ciblée, récupération et audit, accès administratif préservé pendant les tests. |
| 4 | Qualification et déploiement | Tests négatifs et contrôle des accès directs ; procédure de sauvegarde, déploiement et retour arrière. |

### Tests négatifs requis

- Mot de passe erroné, code manquant, erroné, expiré ou déjà consommé.
- Accès direct aux pages protégées depuis un navigateur sans validation MFA.
- Sélection explicite de la méthode locale standard et sélection automatique des fournisseurs.
- Comptes désactivés, expirés, changement de mot de passe requis et restriction d'accès.
- Deux connexions concurrentes avec le même code, expiration du défi, fermeture de session et retour arrière navigateur.
- Erreur de base de données, clé absente, enrôlement interrompu, codes de secours réutilisés.
- Connexion OIDC/SSO et autres chemins activés : vérifier séparément leur politique et leur compatibilité.

La validation devra être exécutée sur une instance ILIAS 10.2 isolée ; aucune conformité de sécurité ni compatibilité de production n'est déclarée avant ces tests.
