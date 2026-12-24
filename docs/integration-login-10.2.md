# Intégration de la connexion MFA — qualification ILIAS 10.2

**État : version 0.3.0 pilote TOTP validée pour le scan du QR, l'enrôlement
et le rejet du rejeu sur la VM de test le 24 décembre 2026.**
Cette qualification ne couvre pas l'authentification réelle. Le plugin reste
inactif, et ce document ne fournit pas de patch installable.

## Pourquoi AuthenticationHook seul ne suffit pas pour l'objectif

Observations du tag officiel ILIAS v10.2 :

- [ilAuthProviderFactory](https://github.com/ILIAS-eLearning/ILIAS/blob/v10.2/components/ILIAS/Authentication/classes/Provider/class.ilAuthProviderFactory.php) : la sélection du mode local crée directement le fournisseur natif de base de données. Le branchement de plugin concerne les autres identifiants.
- [ilAuthModeDetermination](https://github.com/ILIAS-eLearning/ILIAS/blob/v10.2/components/ILIAS/Authentication/classes/class.ilAuthModeDetermination.php) : le mode local est ajouté s'il manque dans la séquence des méthodes actives.
- [ilAuthUtils](https://github.com/ILIAS-eLearning/ILIAS/blob/v10.2/components/ILIAS/Authentication/classes/class.ilAuthUtils.php) : le préfixe local est associé au mode local, un nom inconnu se rabat sur le mode global, et les modes numériques inconnus se convertissent en default. Les comptes locaux autorisent toujours la validation du mot de passe.
- [ilAuthProviderDatabase](https://github.com/ILIAS-eLearning/ILIAS/blob/v10.2/components/ILIAS/Authentication/classes/Provider/class.ilAuthProviderDatabase.php) : après la vérification du mot de passe natif, le fournisseur déclare le succès et l'identifiant de l'utilisateur. Il existe aussi une voie interne sans vérification du mot de passe.
- [ilAuthFrontend](https://github.com/ILIAS-eLearning/ILIAS/blob/v10.2/components/ILIAS/Authentication/classes/Frontend/class.ilAuthFrontend.php) : le succès du fournisseur déclenche les contrôles du compte et la création de session, puis l'événement afterLogin. Un contrôle seulement après cet événement est trop tardif.
- [ilStartUpGUI](https://github.com/ILIAS-eLearning/ILIAS/blob/v10.2/components/ILIAS/Init/classes/class.ilStartUpGUI.php) : le formulaire standard appelle le frontend d'authentification et redirige en cas de succès.
- [ilAuthSession](https://github.com/ILIAS-eLearning/ILIAS/blob/v10.2/components/ILIAS/Authentication/classes/class.ilAuthSession.php) : le succès inscrit dans la session l'état authentifié et l'identifiant utilisateur, puis régénère l'identifiant de session.
- [ilInitialisation](https://github.com/ILIAS-eLearning/ILIAS/blob/v10.2/components/ILIAS/Init/classes/class.ilInitialisation.php) : la reprise d'une session authentifiée rétablit l'utilisateur sans réexécuter le formulaire de connexion.

Pour des comptes locaux conservant leur mode natif, ajouter simplement
un fournisseur MFA ou une deuxième page après ouverture de session ne
garantit donc pas l'obligation du MFA. L'objectif est un contrôle qui ne
peut pas être contourné via une autre voie de connexion ou une session
existante. Le choix technique entre un patch minimal du cœur et une
architecture différente doit être validé avant toute modification du cœur.

## Diagnostic sur la VM

```bash
cd /opt/ILIAS-MFA
umask 022
git pull --ff-only origin main
bash tools/audit-auth-paths.sh /var/www/ilias
```

Le script reconnaît les tags officiels 10.2 et 10.12, compare les empreintes Git des dix fichiers de référence pour la version détectée et
inventorie les marqueurs d'authentification dans les sources PHP distribuées
d'ILIAS. Une différence d'empreinte doit être examinée avant d'élaborer
un patch. Le script ne modifie aucun fichier ni compte, n'ouvre aucune
connexion à la base de données et ne lit ni sessions, ni journaux, ni
secrets, ni configuration de client. Le relevé par motifs n'est pas
exhaustif : les chemins réellement actifs seront contrôlés ensuite.

Indiquer en parallèle, sans communiquer de paramètres confidentiels :
- si l'instance autorise la connexion locale seule ou d'autres méthodes ;
- si les services SOAP, WebDAV ou autres interfaces d'authentification
  non interactives sont utilisés sur cette VM ;
- si un compte de test local non administrateur est disponible.

## Proposition pour le prochain jalon

Le plugin demeure responsable de la logique MFA, du stockage des facteurs,
de la politique et de l'interface d'enrôlement. Si un raccord au cœur est indispensable, il devra être limité, versionné et
géré par le plugin, avec sauvegarde et restauration intégrales. La
qualification commencera sur la VM 10.2 ; 10.12 est une seconde cible.
Aucun patch fonctionnel d'authentification n'est encore fourni et le
déploiement du pilote ne modifie pas le cœur.

La première cible est un seul compte local de test, distinct du compte
administrateur de secours. La politique est configurable de façon explicite
et désactivée par défaut. Le facteur pilote de l'administrateur n'est pas
promu automatiquement en exigence MFA d'une connexion.

1. Vérifier la première preuve via le fournisseur de mot de passe ILIAS.
2. Pour un compte ciblé, créer un défi serveur à durée limitée, associé au
   client, au compte et à la session de pré-authentification. Aucun mot de
   passe n'est stocké ni renvoyé dans un formulaire.
3. Afficher l'étape TOTP sur une session toujours non privilégiée. Protéger
   l'étape par CSRF et compteur d'essais persistant ; annuler sur expiration,
   changement d'identité, nouvelle connexion ou déconnexion.
4. Si nécessaire, permettre l'enrôlement sécurisé avant l'ouverture de la
   session ; ne considérer le facteur actif qu'après preuve de possession.
5. Consommer atomiquement le compteur TOTP et le défi. Revalider les
   contraintes du compte avant le succès natif d'ILIAS. Ne jamais fabriquer
   une session parallèle ni contourner les contrôles de compte existants.
6. Conserver une preuve MFA de session, associée au compte, au client et à
   une version de politique ; invalider les sessions anciennes pour une
   population nouvellement soumise au MFA.
7. Empêcher les sessions de comptes ciblés sans preuve MFA sur chaque chemin
   interactif et non interactif. Les accès alternatifs ne permettant pas le
   défi doivent être refusés pour ces comptes tant qu'une politique sûre
   distincte n'a pas été qualifiée.
8. En cas d'erreur du stockage du facteur ou d'indisponibilité du service
   MFA, ne jamais consentir à un accès par mot de passe seul pour une
   politique obligatoire.

Le plan doit être affiné après l'inventaire de la VM. L'activation réelle
demandera HTTPS, l'horloge synchronisée et un moyen de secours documenté.

## Comparaison des tags officiels v10.2 et v10.12

Comparaison statique du 24 décembre 2026 ; les dix empreintes v10.2
ont été confirmées sur la VM de test.

- Six des dix fichiers de référence sont identiques, ainsi que
  `class.ilAuthPlugin.php` : AuthUtils, AuthModeDetermination,
  AuthProviderDatabase, AuthProviderFactory, AuthFrontendHTTP, AuthStatus.
- Quatre diffèrent : AuthFrontend (notamment gestion des profils et des
  tentatives de connexion), AuthSession (deux méthodes d'état supplémentaires),
  StartUpGUI (notamment LTI, Apache, SSO et déconnexion), Initialisation
  (modifications mineures). La sélection du fournisseur local et la création
  de session restent présentes.
- Les deux versions disposent du même point d'extension AuthenticationHook.
  Le problème d'imposer un second facteur aux comptes locaux conservant leur
  mode natif reste donc le même ; aucun patch 10.2 ne devra être appliqué
  aveuglément à 10.12.
- Le diagnostic en lecture seule a été testé sur des répertoires ne contenant
  que les dix fichiers officiels de chaque version : 10/10 empreintes
  conformes, détection d'un fichier modifié et rejet d'une version non
  reconnue. Cela ne constitue pas un test complet d'ILIAS 10.12.

Références : [v10.2](https://github.com/ILIAS-eLearning/ILIAS/tree/v10.2),
[v10.12](https://github.com/ILIAS-eLearning/ILIAS/tree/v10.12).

## Gestion réversible d'un éventuel raccord au cœur

Exigence du projet : le plugin doit gérer ses propres modifications de
fichiers du cœur, sans édition manuelle, et restituer les originaux à sa
désinstallation normale.

Les classes
[ilPlugin v10.2](https://github.com/ILIAS-eLearning/ILIAS/blob/v10.2/components/ILIAS/Component/classes/class.ilPlugin.php)
et
[ilPlugin v10.12](https://github.com/ILIAS-eLearning/ILIAS/blob/v10.12/components/ILIAS/Component/classes/class.ilPlugin.php)
exposent `afterInstall(): void`, `beforeUpdate(): bool`,
`afterUpdate(): void` et `beforeUninstall(): bool`. La méthode
`uninstall()` renonce à la suppression de l'état du plugin si
`beforeUninstall()` retourne false. Le comportement complet du parcours
de désinstallation devra être testé sur la VM.

Principes à respecter avant de livrer une intégration réelle :

1. Gestionnaire de patchs propre au plugin, limité aux versions et
   empreintes officiellement reconnues ; ni remplacement aveugle ni
   installation partielle.
2. Sauvegarder les originaux hors racine publique, dans un répertoire
   protégé, avec manifeste (version, chemins, empreintes SHA-256 avant/après,
   droits, propriétaires et contexte SELinux le cas échéant). Ne jamais
   écraser une sauvegarde originale lors d'une nouvelle installation.
3. En maintenance, contrôler les droits, préparer les modifications,
   vérifier la syntaxe PHP et remplacer atomiquement chaque fichier ; prévoir
   un journal d'opération et une restauration en cas d'échec.
4. Durant la désinstallation normale, restaurer avant la suppression de
   l'état du plugin ; vérifier les empreintes restaurées. En cas de conflit
   avec une autre modification ou avec une nouvelle version du cœur,
   ne rien écraser et bloquer la désinstallation jusqu'à résolution.
5. Le gestionnaire doit pouvoir fonctionner depuis une commande de
   maintenance fournie par le plugin sous un compte déjà habilité à écrire
   le code du cœur. Ne jamais donner en permanence ces droits à Apache ou
   PHP-FPM, ni conférer de privilèges root à l'interface web. Si les hooks
   exécutés depuis le navigateur n'ont pas les droits nécessaires, demander
   l'exécution de la commande de maintenance ; ne pas annoncer un succès.
6. Le projet est limité aux installations mono-client (sans partage du
   cœur entre clients). Prévoir la reprise après interruption, les mises à
   jour ILIAS, l'actualisation d'OPcache et une procédure de secours hors
   interface web.
7. Une suppression manuelle du répertoire du plugin n'exécute pas son
   hook de désinstallation. Elle ne constitue pas une désinstallation
   correcte. La désactivation et la modification des politiques doivent
   être qualifiées pour éviter tout contournement silencieux.

Le premier prototype du mécanisme (0.4.0), limité à une sonde inoffensive
sur un fichier, est décrit dans [le guide de qualification](pilot-0.4.0.md).
Il ne met pas en œuvre un raccord MFA réel et ne constitue pas une promesse
de compatibilité en production.

## Qualification négative avant activation

| Essai | Résultat requis |
|---|---|
| Mot de passe erroné | Aucun défi utilisable, aucune session privilégiée |
| Mot de passe correct, sans TOTP | Défi, mais aucun accès au compte |
| Accès direct à ilias.php, goto.php, à une ressource protégée | Refus ou redirection jusqu'au succès MFA |
| Accès via mode local explicite ou séquence automatique | Même exigence MFA |
| Code erroné, expiré ou réutilisé | Refus |
| Défi périmé, annulé, rejoué ou provenant d'un autre client/session | Refus |
| Connexions simultanées avec le même code | Un seul succès |
| Connexion par autre fournisseur, API ou WebDAV visant le compte ciblé | Refus sauf politique distincte qualifiée |
| Session créée avant l'obligation MFA | Nouvelle validation requise |
| Compte inactif, expiré ou modifié pendant le défi | Aucun accès si les restrictions l'interdisent |
| Erreur de la base, de la clé ou du plugin | Refus du compte obligatoire, procédure de secours séparée |
| Comptes hors périmètre et administrateur de secours | Non-régression des connexions préexistantes |

Référence de qualification : [OWASP WSTG — Multi-Factor Authentication](https://owasp.github.io/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication/11-Multi-Factor_Authentication).

Aucun résultat de cette liste n'est déclaré validé tant que l'intégration
réelle n'a pas été testée sur l'instance cible.
