# MultiFactorAuth 0.3.0 — QR code TOTP local

Pilote de développement pour ILIAS 10.2. Le plugin reste inactif et réservé
à l'administrateur système dans sa session déjà authentifiée.
Aucune connexion ILIAS n'est protégée par ce pilote. HTTPS est obligatoire
pour toute utilisation réelle. HTTP n'est toléré que sur la VM isolée
avec des facteurs fictifs.

## Mise à jour depuis la version 0.2.1 validée

Prendre un instantané VM/BDD avant la mise à jour, conserver le facteur de
test existant et la clé externe. Ne pas supprimer le facteur avant d'avoir
vérifié sa persistance en 0.3.0.

Depuis le dépôt de développement uniquement :

```bash
cd /opt/ILIAS-MFA
umask 022
git pull --ff-only origin main
php -r 'foreach (["gd", "iconv", "sodium"] as $e) echo $e, ": ", extension_loaded($e) ? "OK" : "ABSENT", PHP_EOL;'
```

Si le lockfile local existe (cas de la VM de qualification) :

```bash
COMPOSER_ALLOW_SUPERUSER=1 composer update bacon/bacon-qr-code dasprid/enum \
  --with-dependencies --no-interaction --no-plugins --no-scripts --prefer-dist
```

Sinon, exécuter `COMPOSER_ALLOW_SUPERUSER=1 composer install --no-interaction --no-plugins --no-scripts --prefer-dist`.
Utiliser un Composer 2 maintenu et arrêter si l'audit échoue.

```bash
COMPOSER_ALLOW_SUPERUSER=1 composer audit
php tests/test-totp.php
php tests/test-pilot.php
php tests/test-qr.php
```

Conserver le lockfile produit et le versionner après qualification.
PHP-FPM doit également disposer de GD avec support PNG, iconv et sodium.

## Déploiement

```bash
cd /opt/ILIAS-MFA
bash tools/deploy-dev-plugin.sh /var/www/ilias --upgrade
```

Le script exige les versions OTPHP 11.6.0, BaconQrCode 3.1.1 et DASPRiD Enum
1.0.7. Il vérifie la compatibilité avec les dépendances natives ILIAS avant
le remplacement, copie uniquement les sources et licences des trois
bibliothèques, et normalise les droits de la copie temporaire à 0755/0644.
L'ancien plugin est conservé dans une sauvegarde hors du webroot.

Après succès du script :

```bash
cd /var/www/ilias
(umask 022; COMPOSER_ALLOW_SUPERUSER=1 composer dump-autoload --no-interaction)
PLUGIN=/var/www/ilias/public/Customizing/global/plugins/Services/Authentication/AuthenticationHook/MultiFactorAuth
runuser -u apache -- find "$PLUGIN" \
  \( ! -readable -o \( -type d ! -executable \) \) -print
```

La commande find ne doit signaler aucun fichier ou répertoire inaccessible.
Adapter apache si nécessaire au compte réel de PHP-FPM.
Dans Administration > Plugins, choisir **Mettre à jour** puis
**Configurer**. Ne pas activer le plugin.
La table SQL, le chiffrement et la clé existante ne changent pas.

## Vérification fonctionnelle

1. Vérifier que le facteur enregistré en 0.2.1 existe toujours. Attendre un
   nouveau code, vérifier son acceptation puis son rejet lors du rejeu.
2. Supprimer uniquement le facteur de test via la case de confirmation ; retirer
   son ancienne entrée dans l'application Authenticator.
3. Créer un nouveau facteur. Le QR code s'affiche dans la page, avec une
   alternative repliable de saisie manuelle.
4. Scanner avec une application Authenticator. Le compte est présenté sous
   l'émetteur ILIAS MFA test, avec un libellé de test par client et utilisateur.
5. Saisir le code à six chiffres et confirmer. Le QR code et la clé temporaire
   doivent disparaître une fois le facteur enregistré.
6. Tester un code incorrect, un nouveau code valide, le rejeu immédiat et la
   persistance après déconnexion/reconnexion.
7. Annuler un enrôlement de test et vérifier que l'ancien QR ne permet plus
   de terminer l'enrôlement. Recommencer et vérifier l'expiration à cinq minutes.
8. Tester aussi la saisie manuelle avec un autre enrôlement fictif si nécessaire.

Ne jamais transmettre le QR code ou une capture le contenant. Il encode le
secret TOTP. Ne pas utiliser un décodeur en ligne. Une capture du seul message
de réussite, QR et codes masqués, suffit pour le compte rendu.

## Architecture QR

- OTPHP produit l'URI otpauth avec les paramètres TOTP existants.
- BaconQrCode 3.1.1 (BSD-2-Clause) et DASPRiD Enum 1.0.7 (BSD-2-Clause) génèrent
  un PNG noir/blanc de 320 pixels avec marge de quatre modules.
- Le PNG est généré en mémoire et inclus dans une image de la page autorisée
  via data:image/png;base64, sans fichier temporaire ni service distant.
- Le navigateur reçoit nécessairement le secret encodé pendant l'enrôlement.
  No-store et no-referrer sont conservés ; la page est réservée au compte
  administrateur, au client et à l'enrôlement en attente.
- Si le rendu échoue, l'alternative manuelle est ouverte. Si la politique CSP
  du portail bloque les images data:, l'alternative reste accessible ; ne pas
  assouplir la CSP globale pour faire apparaître le QR.
- Les contrôles automatisés vérifient l'URI, le format/dimensions PNG, la
  marge blanche et les valeurs invalides. Le scan réel confirme le contenu
  du QR, sa lisibilité et la preuve de possession. Ce scan reste à qualifier.

## Retour arrière

Le script conserve les anciens fichiers dans .mfa-backup.* sous la racine
non publique ILIAS. Restaurer l'instantané complet VM/BDD pour garantir
la cohérence des métadonnées et du code si nécessaire. Ne jamais régénérer
ou supprimer la clé si un facteur chiffré doit rester utilisable.

## Suite

Qualifier un contrôle MFA incontournable avant l'ouverture de session, sans
possibilité de retour au mot de passe seul. Le pilote reste volontairement
non actif tant que cette exigence n'est pas démontrée.
