# MultiFactorAuth 0.7.0 — cycle de maintenance automatisé

Candidat à qualifier. Base de départ : recette fonctionnelle 0.6.3,
14/14 scénarios validés le 25 décembre 2026 sur ILIAS 10.2. Le code
d'authentification, les cinq correctifs, le runtime audit 0.6.3 et le
descripteur schema 3 ne changent pas. La transaction conserve le préfixe
mfa063 ; les journaux antérieurs restent restaurables par audit_core.py.
La version de plugin devient 0.7.0 ; DB-Version reste **7**.

## Périmètre et précautions

VM de qualification dédiée, AlmaLinux 8, PHP CLI, PHP-FPM et Apache
(services php-fpm/httpd, compte apache), MariaDB local, **un client
ILIAS, authentification locale uniquement, ILIAS 10.2 exact**. Contrôle
du nom du client et de la base réellement ouverts par ILIAS natif et
comparaison avec l'identité MariaDB du socket local. Aucun téléchargement,
aucune dépendance externe installée par le gestionnaire. Les dépendances
Composer du dépôt doivent déjà être préparées comme en 0.6.3.

Prendre un instantané VM et BDD complet, conserver la console root et une
sauvegarde sécurisée hors VM de la clé maître existante. Ne pas modifier
cette clé, ne pas afficher son contenu. Suspendre les tâches de maintenance
et jobs susceptibles de modifier ILIAS durant l'opération. Ne pas lancer
en parallèle de commandes Composer, de scripts de restauration historiques
ou de modifications manuelles. Utiliser uniquement une VM isolée et des
comptes de test : ce candidat n'est pas prévu pour la production.

Le compte de maintenance root doit posséder les répertoires du chemin du
plugin ainsi que les fichiers du plugin, et les chemins des cinq cibles et
leurs fichiers doivent respecter les contrôles du patcher existant.
Aucun lien, chemin modifiable par Apache ou sauvegarde altérée n'est
accepté. Ne jamais corriger les permissions par un chown/chmod récursif
de l'ensemble d'ILIAS. Une anomalie signale le chemin précis à examiner.
Le dossier de données hors webroot et les droits des dossiers écrits par
ILIAS ne doivent pas être modifiés sans diagnostic. Le processus garde
la reconstruction Composer/artefacts native déjà utilisée en 0.6.3,
exécutée par le mainteneur root : cela exécute du code ILIAS et exige une
installation entièrement digne de confiance sur la VM isolée. Le
durcissement global des permissions/code exécutable reste hors qualification.
La passerelle native d'installation est lancée comme apache via runuser,
sans authentification d'un utilisateur ILIAS ni activation de session et
uniquement en CLI. Aucun sudo, service privilégié HTTP ou privilège
root supplémentaire attribué au compte web.

## 1. Contrôle préalable sur la VM (ne déploie rien)

Sur la VM de référence, client Eform, base ilias, secours ID 6 :

```bash
cd /opt/ILIAS-MFA
umask 022
git pull --ff-only origin main
PYTHON_BIN="$(command -v python3 || command -v /usr/libexec/platform-python)"
"$PYTHON_BIN" -B tests/test-lifecycle-070.py
php -l tools/native-plugin-lifecycle.php
timedatectl
"$PYTHON_BIN" -B tools/mfa-lifecycle.py check \
  --root /var/www/ilias --php /usr/bin/php \
  --client-id Eform --database ilias --rescue-user-id 6
```

Le contrôle utilise l'initialisation native en contexte CLI cron
(sans appeler sa méthode d'authentification) et la lecture du dépôt
de composants. Aucune modification du cœur, aucune installation,
migration ou opération sur les comptes/facteurs MFA. L'initialisation
ILIAS normale peut écrire ses propres logs. Vérifier la concordance
du client mono-client, de la version actuelle et disponible 0.6.3, de
la DB-Version 7, du compte secours, des cinq empreintes patchées, du
runtime et de la clé. La commande status fournit l'état sans le contrôle
des prérequis de déploiement. Si check refuse un chemin ou l'API native,
ne rien modifier ni lancer upgrade avant diagnostic.

## 2. Déploiement / mise à jour, seulement après contrôle réussi

```bash
"$PYTHON_BIN" -B tools/mfa-lifecycle.py upgrade \
  --root /var/www/ilias --php /usr/bin/php \
  --client-id Eform --database ilias --rescue-user-id 6 \
  --confirm-isolated-vm
```

- Verrou exclusif de maintenance ; les deux services sont arrêtés dans
  une seule fenêtre. Pas de réouverture intermédiaire sans MFA.
- Sauvegarde privée des cinq tables MFA (si présentes), avec empreinte
  SHA-256, hors du webroot sous .mfa-lifecycle-backup-*. Ce dump contient
  des données sensibles chiffrées ou empreintes : ne jamais transmettre.
  Une empreinte du contenu des tables avant/après contrôle la conservation.
- Restauration vérifiée des cinq fichiers originaux et de leurs métadonnées,
  avec archivage de l'ancien runtime et des originaux. Déploiement et
  archivage de l'ancien plugin, reconstruction des artefacts ILIAS.
- Appels natifs ciblés sur mfa10 : install si absent, update sinon, jamais
  activate. Vérification dans un nouveau processus PHP de la version
  installée 0.7.0, DB-Version 7, activation Non.
- Tests du raccord sur copie avec les cinq originaux, schéma SQL,
  compte de secours et cohérence des politiques. Application transactionnelle
  de la recette 0.6.3 avec une nouvelle époque de session ; vérification
  des cinq fichiers et du runtime avant redémarrage de PHP-FPM et Apache.

En cas d'erreur, les services restent arrêtés et les sauvegardes sont
conservées. Le moteur des correctifs effectue un retour arrière des
remplacements partiels s'il peut vérifier toutes les empreintes. Il ne
restaure pas aveuglément une BDD ni n'écrase une version de plugin devenue
incohérente. **Le snapshot complet** constitue le retour arrière intégral
du cycle (code, base, fichiers et clé synchronisés). Ne pas redémarrer
sur un cœur original si le but est de conserver la protection MFA.
En cas de panne, transmettre les messages de refus sans données privées.

## 3. Qualification installation et désinstallation

Sur une VM clonée/snapshot uniquement : une désinstallation est
volontairement une suspension complète du MFA. Une fois la mise à jour
qualifiée et les quatre facteurs/journal vérifiés, tester :

```bash
"$PYTHON_BIN" -B tools/mfa-lifecycle.py uninstall \
  --root /var/www/ilias --php /usr/bin/php \
  --client-id Eform --database ilias --rescue-user-id 6 \
  --confirm-isolated-vm
```

Le script restaure les cinq originaux, désinstalle le plugin par
ilPlugin::uninstall, vérifie que l'état natif est supprimé, archive
l'arborescence du plugin hors public puis régénère les artefacts.
Les cinq tables, y compris les facteurs, politiques, codes (empreintes),
journal d'audit et la clé sont **conservés volontairement**. Aucune
purge SQL. Vérifier l'absence du runtime et du plugin dans ILIAS, les
empreintes des cinq originaux et le retour à l'authentification locale.

Une réinstallation est réalisable sur la VM de test avec :

```bash
"$PYTHON_BIN" -B tools/mfa-lifecycle.py install \
  --root /var/www/ilias --php /usr/bin/php \
  --client-id Eform --database ilias --rescue-user-id 6 \
  --confirm-isolated-vm
```

L'installation initiale sur un cœur vierge peut créer une clé de 32 octets
seulement lorsqu'aucune table MFA n'existe. Si des tables existent mais
la clé manque, le script refuse de créer une autre clé. Un schéma MFA
partiel est également refusé. L'installation peut commencer avec zéro
politique obligatoire (les contrôles de secours, cohérence et schéma
restent obligatoires). Si les données existaient, elles sont réutilisées
sans remplacer la clé ; qualifier les anciens facteurs, codes et journal.

## 4. Recette opérateur

- check natif sur la 0.6.3 sans modification.
- Mise à jour 0.6.3 -> 0.7.0 en une commande, version DB 7.
- MFA effectif, secours sans MFA, quatre facteurs et journal conservés.
- Seconde mise à jour sans modification lorsque déjà appliquée.
- Désinstallation sur clone ; fichiers originaux à l'identique,
  runtime absent, plugin absent, données MFA conservées.
- Réinstallation sur clone ; mêmes facteurs, codes et journal.
- Installation initiale sur autre clone ILIAS 10.2 vierge, zéro politique ;
  puis enrôlement volontaire et administratif.
- Test de reprise avec erreur simulée, avant ouverture du service.

Les tests Python simulent les étapes et les refus sans arrêter de service
et sans connexion MariaDB, plus tests de régression du moteur de
correction sur les sources officielles 10.2. Le bootstrap PHP natif et
le cycle complet doivent être testés sur la VM par l'opérateur. Ce
candidat ne constitue pas encore une homologation ni une version stable.


## Résultats VM du 28 décembre 2026

Mise à jour native 0.6.3 → 0.7.0, deuxième mise à jour idempotente,
désinstallation (cœur original vérifié, cinq tables et clé conservées),
puis réinstallation 0.7.0 avec cinq politiques obligatoires : confirmées
sur ILIAS 10.2. DB-Version 7. Le test de récupération a cependant révélé un
blocage partagé après cinq validations dans la fenêtre ; l'accès est revenu
après cinq minutes et l'horloge était synchronisée. La qualification
fonctionnelle complète demeure suspendue à la correction 0.7.1.
L'installation sur instance vierge et le déploiement en production ne sont
pas qualifiés. Pour la suite, utiliser le guide 0.7.1.
