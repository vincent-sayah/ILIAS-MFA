# MultiFactorAuth 0.6.1 — enrôlement personnel et récupération

**Candidat de qualification sur VM isolée, ILIAS 10.2 mono-client local.**
Le pilote 0.6.0-alpha2 (commit 288c8eb) a passé les onze tests de connexion
multi-utilisateurs déclarés par l'opérateur. Cette version conserve les
anciens gestionnaires et recettes sans changement. Elle n'est pas stable
ni homologuée pour un usage réel. ILIAS 10.12 reste à qualifier.

### Correctif de qualification : transactions MariaDB

L'API `supportsTransactions()` des pilotes officiels
`ilDBPdoMySQL` et `ilDBPdoMySQLInnoDB` (tag ILIAS v10.2) retourne
`false`. Le pilote 0.6.1 refusait donc toute autorisation ou confirmation
d'enrôlement sur cette configuration malgré les tables InnoDB.
Le correctif conserve les transactions atomiques : commandes SQL explicites
sur la même connexion PDO native, vérification des quatre tables InnoDB,
de l'autocommit et de l'état transactionnel avant/après. Seul l'adaptateur
concret `ilDBPdoMySQLInnoDB` est accepté ; les transactions externes
et autres adaptateurs sont refusés. Aucun changement de
schéma ou nouvelle modification des fichiers du cœur. Le runtime et
le plugin contiennent chacun une copie du stockage : les deux doivent
être redéployés par restauration, préparation de mise à jour et nouvel
`apply`. La version de plugin reste 0.6.1 (DB-Version 6).
Le test PHP isolé simule le pilote natif annonçant `false`, les refus
et le rollback ; le test MariaDB vérifie aussi les commandes SQL et
l'état transactionnel sur des tables temporaires.

Sur la VM isolée, qualifier aussi le véritable adaptateur PDO ILIAS
avant de redéployer le correctif :

```bash
php tests/test-enrollment-native-mariadb.php /var/www/ilias --confirm-isolated-vm
```

Le test utilise exclusivement la connexion locale root par socket (sans
mot de passe) et une nouvelle base fictive à nom aléatoire, ensuite
supprimée. Il ne consulte pas la base ILIAS et ne demande jamais
de modifier l'authentification MariaDB. Il vérifie l'autorisation,
le refus d'une transaction externe, le rollback sur erreur SQL,
la confirmation et la récupération via les vrais appels du stockage.

## Fonctionnement

- L'administrateur sélectionne un compte local actif non administrateur
  et impose une politique. Si le facteur manque, il doit explicitement
  autoriser son enrôlement après vérification de l'identité du titulaire
  et de la maîtrise de ses identifiants hors bande. L'absence accidentelle
  d'un facteur obligatoire n'autorise jamais automatiquement l'enrôlement.
- Après validation native du mot de passe, un utilisateur autorisé reçoit
  directement son QR code local et sa clé, dans une session encore anonyme.
  Le défi expire après trois minutes ; cinq tentatives au maximum dans
  le budget partagé par compte. Une confirmation consomme le premier TOTP,
  l'autorisation et le défi, et enregistre le facteur chiffré.
- Huit codes de récupération de 128 bits sont affichés une seule fois après
  confirmation. Seules leurs empreintes HMAC liées au client, au compte et
  au facteur sont persistées ; ni le texte des codes, ni la clé TOTP ne sont
  affichés à l'administrateur. Une perte de la page nécessite un reset
  administratif pour obtenir de nouveaux codes. Les codes existants
  peuvent être utilisés à la place du TOTP après le mot de passe, chacun
  une seule fois, sous la même limite d'essais.
- La confirmation d'enrôlement **ne crée pas de session authentifiée**.
  Se reconnecter avec le mot de passe puis un nouveau TOTP. Cette séparation
  évite de transférer un grant entre la politique sans facteur et la
  politique avec facteur nouvellement créé.
- L'administrateur peut réinitialiser un facteur après vérification
  explicite de l'identité hors bande. La transaction révoque le facteur,
  ses codes de récupération et les anciennes preuves, conserve l'obligation
  MFA et autorise un nouvel enrôlement. Les requêtes déjà en cours ne sont
  pas annulées. La prochaine reprise de session vérifie la nouvelle révision.
- La désactivation conserve le facteur et ses codes mais révoque toute
  autorisation de setup en attente. L'enrôlement est volontairement réservé
  au parcours de connexion obligatoire : pas encore de menu personnel
  d'opt-in, édition ou régénération libre des codes.
- La migration 5 ajoute `setup_allowed` (0 par défaut), la migration 6
  ajoute `recovery_hashes` (vide par défaut). Les facteurs existants et
  politiques restent inchangés. Ils ne reçoivent pas rétroactivement des
  codes de récupération ; ne les réinitialiser que si nécessaire.
- Les opérations administratives et événements de confirmation, de
  récupération et de vérification de connexion produisent des événements
  fixes dans les logs PHP avec ID numériques, sans secret. Journalisation
  best effort ; pas encore un journal d'audit inaltérable ni une interface
  d'audit centralisée.
- L'orchestrateur root `tools/maintenance-061.sh` reconnaît les recettes
  0.5.0, alpha2 et 0.6.1, restaure les originaux, puis prépare la mise à
  jour ou la désinstallation native. Aucun privilège root n'est donné à
  Apache. La dernière action ILIAS (migration ou désinstallation dans
  l'interface) demeure une opération administrative distincte.

**Limites de qualification :** HTTP seulement sur VM isolée avec comptes
et facteurs fictifs. HTTPS obligatoire pour tout usage réel. Une
autorisation d'enrôlement après le seul mot de passe exige un contrôle
d'identité fiable ; elle ne protège pas un compte dont le mot de passe est
déjà compromis avant le premier enrôlement. La procédure ne constitue
pas une preuve d'absence de contournement, d'audit des autres chemins,
ou de qualification des courses SQL réelles.

## 1. Mettre à jour la VM alpha2

Prendre un instantané VM et BDD. Garder la console root et le compte
administrateur local de secours (ID vérifié, 6 sur la VM de référence).

```bash
cd /opt/ILIAS-MFA
umask 022
git pull --ff-only origin main
bash tools/maintenance-061.sh prepare-upgrade /var/www/ilias --confirm-isolated-vm
```

Le script arrête Apache/PHP-FPM, restaure la recette reconnue en vérifiant
les originaux et leurs métadonnées, exécute les tests et déploie 0.6.1,
reconstruit les artefacts puis démarre les services. En cas d'échec il
s'arrête ; ne redémarrer qu'après vérification du cœur et des fichiers.
La restauration du cœur suspend temporairement l'application du MFA :
cette procédure n'est autorisée que sur la VM de qualification.

Dans Administration > Plugins, **Mettre à jour** MultiFactorAuth vers
0.6.1. La version DB doit être 6. Ne pas activer AuthenticationHook.
La nouvelle numérotation numérique corrige l'affichage alpha1/alpha2.

Vérifier sans exposer de secrets :

```bash
mysql ilias -e "SELECT usr_id,mfa_required,setup_allowed FROM auth_authhk_mfa10_policy; SELECT usr_id,CASE WHEN recovery_hashes='' THEN 'absent' ELSE 'présent' END AS recovery FROM auth_authhk_mfa10_totp;"
mysql ilias < tests/test-enrollment-mariadb.sql
```

Le dernier script crée exclusivement des tables temporaires distinctes ;
dix contrôles doivent afficher OK. Ce n'est pas un test de concurrence.

## 2. Contrôle avant application (lecture seule sur ILIAS)

```bash
cd /opt/ILIAS-MFA
PYTHON_BIN="$(command -v python3 || command -v /usr/libexec/platform-python)"
MFA=plugin/MultiFactorAuth/maintenance/enrollment_core.py
"$PYTHON_BIN" "$MFA" check --root /var/www/ilias --php /usr/bin/php --database ilias --rescue-user-id 6
```

Le script vérifie le schéma et les moteurs InnoDB, le compte secours,
les politiques, la recette sur copie des quatre originaux, la syntaxe PHP,
les fixtures du runtime et de la session native, les transactions
simulées et la restauration. Toutes les vérifications doivent réussir.
Ne pas poursuivre en cas de refus. Vérifier également chrony et l'heure
automatique du téléphone.

## 3. Application sur VM

Après contrôle validé :

```bash
systemctl stop httpd php-fpm
"$PYTHON_BIN" "$MFA" apply --root /var/www/ilias --php /usr/bin/php --database ilias --rescue-user-id 6 --confirm-isolated-vm
"$PYTHON_BIN" "$MFA" status --root /var/www/ilias
```

Attendu : quatre patched, runtime présent, secours ID 6. Après succès :

```bash
systemctl start php-fpm
systemctl start httpd
```

Le secours et le compte ordinaire doivent se connecter nativement.
Les deux comptes alpha2 doivent conserver leurs anciens facteurs.

## 4. Recette spécifique 0.6.1

Créer un troisième compte fictif local non administrateur (mfa-test-3),
ne jamais expérimenter sur le secours. Garder les compteurs d'essais
et la rotation TOTP en tête ; les essais sont persistants par compte.

1. Sélectionner le nouveau compte dans le plugin. Vérifier l'absence de
   secret affiché à l'administrateur. Imposez le MFA et autorisez le setup
   après confirmation explicite. Confirmer l'état « Enrôlement personnel
   autorisé ».
2. Avec un mauvais mot de passe : aucun QR. Avec le vrai mot de passe :
   QR et clé accessibles uniquement dans le défi individuel. Accès direct
   au tableau de bord refusé avant et après confirmation du setup.
3. Scanner localement avec un Authenticator fictif. Essayer un mauvais
   code puis le bon. Les huit codes sont visibles une seule fois. Ne
   jamais les transmettre dans une capture ou un journal de qualification.
4. Retourner à la connexion, saisir le mot de passe puis un TOTP neuf.
   Vérifier la connexion et l'état « facteur enregistré ». Le QR ne doit
   plus être proposé.
5. Se reconnecter avec un code de récupération. Réessayer exactement le
   même code dans une autre connexion : refus ; le TOTP reste opérationnel.
6. Réinitialiser ce seul compte après confirmation d'identité fictive.
   L'obligation est toujours « Oui ». Les anciens codes de récupération
   et le facteur précédent ne doivent pas être acceptés ; l'ancienne
   session ne doit plus fonctionner. Le nouveau parcours demande un
   enrôlement individuel.
7. Annuler et laisser expirer des défis de setup ; vérifier qu'aucune
   session/facteur n'est créé. Tester une nouvelle politique pendant un
   défi et la limite d'essais partagée.
8. Vérifier le compte secours et les deux comptes alpha2, puis le compte
   ordinaire : aucune régression. Vérifier les logs à l'aide de
   `journalctl -u php-fpm` / journaux PHP configurés, ne partager que les
   lignes MFA épurées.

## 5. Restauration ou désinstallation

Retour à l'original pour maintenance/désinstallation :

```bash
cd /opt/ILIAS-MFA
bash tools/maintenance-061.sh prepare-uninstall /var/www/ilias --confirm-isolated-vm
```

L'orchestrateur restaure et vérifie les quatre fichiers et archive le
runtime hors webroot, puis redémarre les services. Les données MFA
restent en base et le MFA n'est plus appliqué. Désinstaller alors depuis
l'administration native ILIAS si souhaité. La désinstallation graphique
reste bloquée tant que le cœur n'est pas restauré ; elle ne déclenche
jamais un processus privilégié depuis une requête HTTP.

Pour revenir à la qualification alpha2, restaurer le snapshot de VM/BDD
(les politiques en setup de 0.6.1 ne sont pas interprétées par alpha2).
Ne pas appliquer l'ancienne recette en présence d'une politique sans facteur.
