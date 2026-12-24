# MultiFactorAuth 0.2.1 — pilote TOTP

Document historique. Pour la version courante sur main, suivre le [guide 0.3.0](pilot-0.3.0.md).

**Uniquement pour ILIAS 10.2 sur une VM isolée.** Cette version permet au compte
administrateur système connecté d'enrôler et de tester son propre facteur TOTP.
Ce facteur n'est pas utilisé pour les connexions ILIAS ; l'activation du plugin
reste bloquée. Ne pas l'utiliser comme contrôle de sécurité réel.

## Préparation

Prendre un instantané de la VM et terminer les traitements en cours.
La version 0.1.1 ou 0.2.0 doit être présente et inactive pour utiliser --upgrade. Vérifier la synchronisation
horaire. Les commandes s'effectuent sur le serveur de test.

```bash
cd /opt/ILIAS-MFA
umask 022
git pull --ff-only origin main
COMPOSER_ALLOW_SUPERUSER=1 composer install --no-interaction --no-plugins --no-scripts --prefer-dist
COMPOSER_ALLOW_SUPERUSER=1 composer audit
php tests/test-totp.php
php tests/test-pilot.php
```

Le fichier composer.lock produit lors de la qualification doit être conservé
et versionné avant une distribution. Ne pas lancer composer update dans ILIAS.

## Déploiement

```bash
cd /opt/ILIAS-MFA
bash tools/deploy-dev-plugin.sh /var/www/ilias --upgrade
```

Ce script vérifie les sources et les tests, puis les exécute aussi avec
l'autoloader et les dépendances natives de la version ILIAS installée.
Il copie seulement OTPHP 11.6.0 (sources et licence) depuis le répertoire
vendor qualifié, sans installer un deuxième autoloader Composer dans ILIAS.
Les dépendances compatibles déjà livrées par ILIAS 10.2 sont utilisées.
Le script fixe explicitement les permissions de la copie temporaire :
répertoires 0755 et fichiers 0644. Il ne modifie pas les permissions du cœur,
des sauvegardes ni de la clé de chiffrement.
Si un test échoue, l'ancien plugin est conservé.
En cas de succès, la version précédente est placée dans un répertoire
`.mfa-backup.*` sous la racine non publique d'ILIAS.
Pour une première installation, lancer le même script sans `--upgrade`.

## Clé de chiffrement

Utiliser le groupe réel du processus PHP-FPM (sur AlmaLinux, généralement
`apache`). Vérifier avant toute création.

```bash
cd /opt/ILIAS-MFA
bash tools/init-dev-key.sh apache
runuser -u apache -- test -r /etc/ilias-mfa/master.key && echo "Clé lisible"
```

La clé de 32 octets est créée hors de la base et du webroot, avec propriétaire
root, groupe PHP-FPM et permissions 0640. Le script ne régénère jamais une clé
existante. Ne jamais la copier dans le dépôt, ni afficher son contenu.
Si l'application n'y accède pas, vérifier également la politique SELinux et
les restrictions PHP-FPM ; ne pas désactiver les protections.

```bash
cd /var/www/ilias
(umask 022; COMPOSER_ALLOW_SUPERUSER=1 composer dump-autoload --no-interaction)
```

La reconstruction sous un umask 0077 peut générer des scripts publics et un
.htaccess illisibles pour Apache. Toujours appliquer umask 022 à cette commande.
Ne pas effectuer de chmod global sur ILIAS. Les opérations sur la clé restent
isolées et conservent les permissions 0640.

Dans **Administration > Plugins**, sélectionner MultiFactorAuth v0.2.1 et
cliquer sur **Mettre à jour** (ou **Installer** si le plugin n'a pas été
installé). La migration crée uniquement la table dédiée
`auth_authhk_mfa10_totp` dans la base du client courant.
Laisser le plugin **inactif**. La 0.2.1 ne change ni le schéma SQL ni
le format des secrets chiffrés. Conserver la clé existante.

La 0.2.1 corrige le champ TOTP : le quantificateur à accolades peut être
interprété par HTML_Template_IT comme un placeholder. Le motif HTML utilise
désormais six classes numériques successives. La validation PHP reste stricte.
Recharger la configuration et recommencer un enrôlement si le précédent a expiré.

## Vérification dans l'interface

1. Avec le compte administrateur système de la VM de test, choisir **Configurer**.
2. Créer un facteur TOTP de test.
3. Ajouter manuellement la clé temporaire dans une application Authenticator,
   type basé sur le temps, 6 chiffres, SHA-1, période de 30 secondes.
   Ne pas employer un vrai facteur de production. Aucun QR code externe n'est généré.
4. Saisir le premier code et confirmer. L'enrôlement expire au bout de 5 minutes
   ou 5 tentatives de confirmation. Le secret temporaire est chiffré dans la session.
5. Attendre le code suivant, vérifier le nouveau code, puis essayer de le
   soumettre immédiatement une seconde fois. La deuxième tentative doit échouer.
6. Supprimer le facteur de test via la case de confirmation si désiré.

L'interface affiche un avertissement si elle est utilisée en HTTP ; ce mode
est exclusivement réservé à une VM isolée et à un facteur fictif sans effet
sur l'authentification. HTTPS est impératif avant tout vrai enrôlement.
Le pilote interdit de sélectionner un autre utilisateur depuis le formulaire.
Le contrôle de réutilisation repose sur une mise à jour SQL conditionnelle et
atomique. La limitation de tentatives de vérification est limitée à la session
de l'administrateur : une authentification réelle nécessitera un compteur
persistant et des protections supplémentaires.

## Retour arrière

Le dossier de sauvegarde de la version précédente (0.1.1 ou 0.2.0) est hors du webroot. Si nécessaire, désinstaller
le prototype uniquement après avoir supprimé le facteur de test par son
interface. Déplacer le nouveau dossier hors du webroot, restaurer le dossier
précédent puis reconstruire les artefacts. La base conserve les métadonnées
de version du plugin et la table pilote ; pour revenir exactement à 0.1.1,
restaurer l'instantané complet VM/BDD. Ne jamais supprimer la clé si une
donnée chiffrée doit être conservée.

## Limites de 0.2.1

Le pilote ne constitue pas un MFA : aucune authentification ILIAS sécurisée,
pas d'enrôlement des utilisateurs ordinaires, pas de QR code intégré, pas de
récupération réelle ni de politique par rôle. Le prochain jalon consiste à
qualifier une intégration obligatoire avant la session, y compris les
fournisseurs de secours et les autres chemins de connexion.
