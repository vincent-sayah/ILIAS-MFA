# MultiFactorAuth 0.4.0 — qualification du gestionnaire de correctifs

**Périmètre : une seule installation ILIAS, un seul client.** Le plugin
reste un pilote non activable : les facteurs TOTP, la table de stockage et
la clé de chiffrement restent inchangés. Aucune connexion ILIAS n'est
protégée par cette version.

## Principe du test

Le gestionnaire appartient au plugin :
`plugin/MultiFactorAuth/maintenance/core_patch.py`. Il applique exclusivement
un commentaire PHP inoffensif dans
`components/ILIAS/Authentication/classes/Provider/class.ilAuthProviderDatabase.php`.
Ce fichier est identique dans les tags officiels ILIAS 10.2 et 10.12.
L'empreinte Git et le SHA-256 officiels sont exigés. Le gestionnaire refuse
les autres versions et tout fichier inconnu. Aucun changement de logique
d'authentification n'est effectué. La version installable du plugin reste
limitée à ILIAS 10.2 jusqu'à qualification sur une instance 10.12.

Le code de maintenance est livré avec le plugin, mais son exécution
privilégiée se fait depuis un dépôt de confiance hors webroot, par root
en fenêtre de maintenance, avec Python >= 3.6 et PHP CLI. Le plugin
n'exécute jamais de processus privilégié depuis l'interface web. Ne pas
donner de droits d'écriture sur le cœur à Apache/PHP-FPM. Le gestionnaire
refuse les chemins cibles, racine et ancêtres qui ne sont pas possédés par
root ou qui sont modifiables par le groupe/autrui. Ne pas contourner ces
vérifications par chmod/chown récursif : analyser tout refus avant de corriger
des droits. Vérifier également l'intégrité et les droits du dépôt de confiance
avant d'en exécuter des scripts en root.

Le cœur n'est pas modifié pendant le déploiement du plugin. La sonde
est une opération de maintenance explicite pour tester la restauration.

## Déploiement sur la VM isolée 10.2

1. Prendre un instantané VM/BDD, conserver la clé et le facteur fictif 0.3.0.
   S'assurer que le dépôt est sain et sous le contrôle du compte de maintenance.
2. Les dépendances Composer n'ont pas changé. Utiliser le lockfile déjà
   qualifié de 0.3.0 ; ne pas lancer de mise à jour des dépendances sans motif.
   Exécuter les commandes depuis le dépôt, pas depuis ILIAS :

```bash
cd /opt/ILIAS-MFA
umask 022
git pull --ff-only origin main
bash tools/audit-auth-paths.sh /var/www/ilias
COMPOSER_ALLOW_SUPERUSER=1 composer audit
bash tools/deploy-dev-plugin.sh /var/www/ilias --upgrade
```

Le diagnostic doit indiquer zéro différence **avant** de déployer. Le
script exécute les tests Python sur des fichiers temporaires, y compris un
aller-retour du fichier officiel avec le vrai PHP CLI, les tests de garde
des hooks PHP, les tests TOTP/QR et le contrôle de l'API native. En cas
d'échec, il ne remplace pas le plugin.

3. Après succès, reconstruire l'autoload selon la procédure du pilote :

```bash
cd /var/www/ilias
(umask 022; COMPOSER_ALLOW_SUPERUSER=1 composer dump-autoload --no-interaction)
PLUGIN=/var/www/ilias/public/Customizing/global/plugins/Services/Authentication/AuthenticationHook/MultiFactorAuth
runuser -u apache -- find "$PLUGIN" \
  \( ! -readable -o \( -type d ! -executable \) \) -print
```

Aucun fichier inaccessible ne doit apparaître. Dans Administration > Plugins,
mettre à jour puis configurer le plugin **0.4.0**. Ne pas l'activer. Vérifier la
persistance du facteur de test puis la consommation d'un nouveau code.

## Qualification du mécanisme réversible

Commencer par la commande strictement en lecture seule :

```bash
cd /opt/ILIAS-MFA
PYTHON_BIN="$(command -v python3 || command -v /usr/libexec/platform-python)"
"$PYTHON_BIN" plugin/MultiFactorAuth/maintenance/core_patch.py status --root /var/www/ilias
```

Résultat attendu : `ILIAS 10.2 — original (aucune transaction active)`.
Si un refus apparaît, ne pas appliquer le correctif.

Pour la suite, préparer une fenêtre de maintenance : accès console,
instantané, arrêt des services web/FPM concernés, absence de mise à jour ou
autre processus d'écriture du code. Identifier les noms des services avant
toute manipulation. Après chaque remplacement du fichier, redémarrer les
services concernés pour vider les éventuels caches OPcache. N'exécuter
que sur la VM de qualification.

```bash
# Exécuter seulement pendant la fenêtre de maintenance et après status OK.
cd /opt/ILIAS-MFA
"$PYTHON_BIN" plugin/MultiFactorAuth/maintenance/core_patch.py apply --root /var/www/ilias --php /usr/bin/php
"$PYTHON_BIN" plugin/MultiFactorAuth/maintenance/core_patch.py status --root /var/www/ilias
```

Le gestionnaire réalise d'abord une sauvegarde dans
`/var/www/ilias/.mfa-core-patch/original.bak`, avec
`manifest.json`, dans un répertoire 0700 sous la racine non publique. Il
prépare le fichier modifié sur le même système de fichiers, vérifie son
contenu, ses métadonnées et la syntaxe PHP, publie le journal durable,
puis remplace atomiquement le fichier. Le verrou exclusif empêche deux
opérations simultanées du gestionnaire. Un second apply est sans effet :
la sauvegarde originale n'est pas réécrite.

Après redémarrage, la connexion ILIAS doit fonctionner comme auparavant.
L'audit initial doit maintenant signaler **une** différence :
`class.ilAuthProviderDatabase.php`.

### Restauration / désinstallation

Dans l'interface ILIAS, une demande de mise à jour ou de désinstallation
alors que le correctif est présent doit être refusée avec un message
demandant la restauration. Le hook lève une exception explicite car la
GUI ILIAS 10.2/10.12 ignore le retour booléen de ces méthodes. Une
restauration automatique via PHP-FPM ne serait pas sûre sans droits
d'écriture sur le cœur. Le plugin fournit donc l'étape de restauration
privilégiée lui-même ; l'administrateur n'édite/renomme aucun fichier.

En maintenance, exécuter le gestionnaire livré avec le plugin :

```bash
cd /opt/ILIAS-MFA
"$PYTHON_BIN" plugin/MultiFactorAuth/maintenance/core_patch.py restore --root /var/www/ilias --php /usr/bin/php
"$PYTHON_BIN" plugin/MultiFactorAuth/maintenance/core_patch.py status --root /var/www/ilias
bash tools/audit-auth-paths.sh /var/www/ilias
```

Résultats attendus : original restauré, zéro différence. Le contenu,
le propriétaire, le groupe, les droits, la date de modification et les
attributs étendus (ACL/SELinux s'ils existent et peuvent être reproduits)
sont vérifiés. Le journal est archivé dans un répertoire protégé
`.mfa-core-restored-*` ; le répertoire actif disparaît uniquement après
vérification. La commande restore peut être répétée sans modifier le
fichier original. Ne pas effacer manuellement le journal ni les sauvegardes.

Après redémarrage FPM/HTTP, la désinstallation normale via Administration
> Plugins peut être effectuée **si l'on souhaite réellement désinstaller**.
Pour poursuivre le développement, conserver le plugin 0.4.0 installé mais
inactif après la restauration et vérifier la connexion. La désinstallation
peut modifier les métadonnées ILIAS du plugin ; prendre un instantané/sauvegarde
avant un essai destructif. Le test de garde ne supprime pas le facteur de test.

En cas d'erreur, ne pas forcer une suppression. Le gestionnaire refuse
d'écraser un fichier modifié par un tiers, une sauvegarde corrompue ou un
fichier d'une autre version. En cas d'interruption, la sauvegarde et le
manifeste précèdent le remplacement ; restore peut reprendre une transaction
reconnue, ou signaler un conflit à analyser. Les fichiers temporaires
éventuellement laissés par un arrêt brutal ne sont pas des sources PHP.
Aucune garantie de sécurité n'est donnée face à un autre processus root
qui contourne volontairement cette procédure de maintenance.

## Tests et limites

- Tests Python : succès, idempotence, conservation du contenu et des
  métadonnées, conflit de fichier ou de droits, fichier altéré avant
  installation, sauvegarde altérée, version inconnue ou modifiée, liens,
  verrou, échec de syntaxe simulé, reprise après interruption, restauration
  après erreur simulée, référence officielle facultative.
- Tests PHP : garde des hooks sur une arborescence temporaire et vérification
  réelle du contrat ILIAS sur la VM. L'environnement de développement n'a
  pas PHP ; ces validations et la syntaxe PHP réelle sont exigées par le
  script de déploiement avant copie.
- Un seul fichier, un seul correctif prédéfini. Le gestionnaire n'est pas
  encore un moteur générique de patchs multi-fichiers et ne garantit aucune
  protection MFA de la connexion. Le comportement complet sous SELinux
  et la désinstallation réelle restent à valider sur la VM.
- Mono-client exclusivement. Ne pas utiliser sur un cœur partagé par
  plusieurs clients. Aucun patch de production n'est fourni.


## Qualification réelle ILIAS 10.2 — 24 décembre 2026

Sur la VM mono-client, le déploiement 0.4.0 a passé les 18 tests du
gestionnaire (y compris le fichier officiel avec PHP CLI), la garde PHP
des hooks, les contrôles TOTP/QR, la syntaxe et les tests avec l'API
native ILIAS. Le test du raccord inoffensif a ensuite donné :

- application : sauvegarde vérifiée, une seule empreinte différente sur
  les dix relevées (ilAuthProviderDatabase.php) ;
- répertoire de sauvegarde 0700, manifeste 0600 ;
- redémarrage Apache et PHP-FPM réussi, portail accessible ;
- désinstallation prématurée refusée dans l'interface, plugin toujours installé ;
- restauration : contenu, droits, propriétaire et métadonnées vérifiés ;
- état final sans transaction active, zéro différence sur les dix empreintes ;
- redémarrage Apache et PHP-FPM réussi.

Le propriétaire et les permissions des chemins du raccord avaient été
ajustés avant l'essai, sans changement récursif. Les métadonnées restaurées
sont celles sauvegardées au début de la transaction, après cet ajustement.
La désinstallation complète après restauration n'a pas été effectuée,
afin de poursuivre le développement avec le plugin installé.
Cette validation ne porte pas sur un raccord MFA fonctionnel ni sur une
instance ILIAS 10.12 complète.

## Préparation de la 0.5.0

Sur v10.2, ilAuthFrontend::handleAuthenticationSuccess applique les
restrictions du compte avant de créer la session privilégiée.
Le parcours standard de ilStartUpGUI doit distinguer un défi MFA en
attente du succès natif qui redirige vers le portail. Une simple page
après authentification ne suffit pas : ilAuthSession et la reprise de
session doivent également être qualifiés, ainsi que les chemins
alternatifs activés sur l'instance.

Avant tout raccord fonctionnel, déterminer les méthodes autorisées,
les éventuels accès non interactifs et un compte local actif de test,
sans privilèges administrateur. Ne pas appliquer la politique au compte
administrateur de secours ni à une population entière. Les facteurs
du pilote administrateur ne sont pas promus en facteurs de connexion.
Le mécanisme de maintenance actuel est qualifié pour un seul fichier ;
une modification de plusieurs fichiers devra disposer d'un journal de
transaction et d'un retour arrière cohérents avant toute activation.
