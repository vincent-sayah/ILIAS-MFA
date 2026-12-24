# Version de développement 0.1.1 — ILIAS 10.2

Document historique de qualification de la version 0.1.1. Pour installer
la version courante, suivre [le guide du pilote 0.3.0](pilot-0.3.0.md).

**Instance de test uniquement.** Cette version enregistre un plugin natif mais
n'offre aucune authentification MFA. L'activation est explicitement refusée.
Ne pas modifier les méthodes de connexion ni les comptes existants.

## 1. Préparation de la VM

Prendre un instantané de la VM. Contrôler que PHP CLI et PHP-FPM utilisent une
version compatible et les extensions nécessaires.

Pour une distribution basée sur RHEL 8 utilisant chrony :

```bash
systemctl status chronyd --no-pager
chronyc tracking
chronyc sources -v
```

Si le service est installé mais arrêté, le démarrer sur la VM de test :
`systemctl enable --now chronyd`.
Utiliser une source horaire autorisée et attendre sa synchronisation.
Ne pas modifier brutalement l'heure d'une instance active.

## 2. Vérification du code et copie du plugin

```bash
cd /opt/ILIAS-MFA
git pull --ff-only origin main
bash tools/install-dev-plugin.sh /var/www/ilias
```

Le script vérifie la version exacte, les fichiers PHP et les signatures avec
l'autoloader existant d'ILIAS. Il refuse d'écraser une installation préexistante.
Il copie uniquement le contenu de `plugin/MultiFactorAuth`, sans installer
de dépendances Composer supplémentaires dans ILIAS, ni modifier la base.

## 3. Reconstruction des métadonnées de l'instance

Depuis la racine ILIAS, sous le compte habituellement utilisé pour la maintenance :

```bash
cd /var/www/ilias
composer dump-autoload --no-interaction
```

Ne pas utiliser `composer update` sur ILIAS : le dump reconstruit notamment
l'autoloader et déclenche les scripts de build prévus par le projet ILIAS.
Conserver leur sortie pour le diagnostic.

Dans **Administration > Plugins**, rechercher **MultiFactorAuth**, version
`0.1.1`, puis choisir **Installer**. Ne pas choisir **Activer**.
Vérifier que la méthode de connexion habituelle fonctionne toujours.

## 4. Tests de développement séparés

Ces commandes s'exécutent dans le dépôt de développement seulement, pas dans
la racine ILIAS. Elles requièrent un accès aux dépôts de dépendances Composer.

```bash
cd /opt/ILIAS-MFA
composer install --no-interaction --no-plugins --no-scripts --prefer-dist
composer audit
php tests/test-totp.php
```

La dépendance OTPHP est épinglée à 11.6.0 ; les dépendances transitives devront
être verrouillées et auditées avant toute diffusion. Les tests utilisent
des secrets fictifs ou les vecteurs publics de la RFC, jamais des comptes ILIAS.

## 5. Retour arrière

Si le prototype a été installé dans l'administration, le désinstaller d'abord
depuis cette interface. Déplacer ensuite le répertoire du plugin hors de
`public/Customizing` et relancer le dump-autoload d'ILIAS.
En cas d'erreur de build ou d'administration, restaurer l'instantané de test.

## 6. Critères avant phase suivante

- Script de qualification sans erreur PHP.
- Plugin détecté et installé, mais inactif.
- Connexion standard toujours opérationnelle.
- Tests du module TOTP et du chiffrement passés.
- Horloge synchronisée.

Les services TOTP et de chiffrement ne sont **pas** raccordés à une session,
à une table d'utilisateurs ou à une politique MFA. La consommation atomique
des défis et des compteurs, le contrôle anti-contournement et la récupération
restent à développer.
