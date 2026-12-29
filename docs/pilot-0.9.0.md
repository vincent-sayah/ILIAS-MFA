# MultiFactorAuth 0.9.0 — candidat de qualification

Prérequis inchangés : ILIAS **10.2 ou 10.12 exact**, un client, comptes
locaux, VM isolée, MariaDB/InnoDB, PHP 8.2/8.3, compte de secours exclu.
Ce candidat ajoute uniquement des fonctions administratives. La connexion,
le quota 0.7.1, le runtime, les cinq correctifs du cœur et la migration DB 7
restent identiques à 0.8.0. Le cycle régénère sa génération/epoch : les
sessions MFA existantes devront se réauthentifier. Aucun compte n'est
modifié automatiquement lors de l'installation.

## Gestion collective

Administration → Plugins → MultiFactorAuth → Configurer →
**Tableau de bord MFA et gestion par rôle**.

- Le tableau compte les comptes ILIAS existants avec une politique ou un
  facteur, y compris les comptes inactifs. Il distingue facteur enregistré
  et obligatoire, attente d'enrôlement, obligation incohérente, facteur
  non obligatoire. Il ne certifie pas la capacité à se connecter.
- Rechercher le titre du rôle, choisir son ID (50 résultats maximum,
  recherche à affiner au besoin) puis afficher l'aperçu. Limite de 100
  affectations directes par opération : refus du rôle entier au-delà.
- Par défaut, seulement les membres disposant d'un facteur et sans
  obligation MFA sont modifiés. Les autres comptes restent inchangés.
- Si l'option d'enrôlement est cochée, les membres locaux actifs sans
  facteur et sans MFA obligatoire sont également concernés. L'opérateur
  doit vérifier **hors bande l'identité de chaque titulaire** concerné
  avant de confirmer. Cela ouvre une autorisation d'enrôlement au prochain
  login, comme l'action administrative individuelle existante ; ne jamais
  l'utiliser pour des comptes dont l'identité n'a pas été vérifiée.
- Administrateurs système, opérateur, compte de secours, anonyme,
  comptes inactifs/absents et non locaux exclus. Les politiques déjà
  obligatoires et les facteurs incohérents ne sont pas altérés.
- L'aperçu est lié à l'opérateur, client, session, génération de
  maintenance et jeton CSRF, à usage unique et valable cinq minutes.
  Une transaction sur l'adaptateur natif InnoDB (isolation REPEATABLE READ
  ou SERIALIZABLE) relit et verrouille les affectations, les paramètres
  natifs, comptes et politiques, puis compare tout l'aperçu. Si l'état
  diverge, si une écriture ou journalisation échoue, l'ensemble est
  refusé. Un résultat non confirmé nécessite une nouvelle lecture.
- Chaque changement crée l'événement existant `enable` ou `authorize`
  avec l'ID du compte et de l'acteur, dans la même transaction que la
  politique. Pas de nouvel événement, ni ID de lot ni historique de rôle
  dans le journal ; les filtres existants restent utilisables.
- Aucun facteur, code de récupération, compteur TOTP ou quota de
  tentatives n'est lu en clair, régénéré ou supprimé. Seuls les champs
  de politique et les lignes du journal sont écrits.

Il s'agit **d'une opération ponctuelle**, pas d'une règle héritée et
persistante du rôle. Une affectation ultérieure ne change pas la politique,
et le retrait d'un rôle ne désactive pas le MFA. Pas de désactivation ni
réinitialisation collective ; utiliser les opérations individuelles
existantes. Ce choix évite une révocation implicite et n'ajoute pas de
table à la base. Ne pas utiliser un rôle réel à grande population pour
la première qualification.

## Installation / mise à jour sur la VM

Effectuer un snapshot VM cohérent avant intervention. Sur AlmaLinux,
le compte de maintenance root exécute la procédure ; Apache doit
uniquement lire le code et n'obtient aucun privilège supplémentaire.
Le diagnostic ne modifie ni l'heure ni les fichiers. Vérifier également
l'heure du téléphone : un indicateur NTP seul ne suffit pas.

```bash
cd /opt/ILIAS-MFA
umask 022
PYTHON_BIN="$(command -v python3 || command -v /usr/libexec/platform-python)"
git pull --ff-only origin main
grep '^\$version' plugin/MultiFactorAuth/plugin.php
bash tools/preflight.sh /var/www/ilias
"$PYTHON_BIN" -B tests/test-role-090.py
php tests/test-role-form-090.php
"$PYTHON_BIN" -B tests/test-lifecycle-070.py
"$PYTHON_BIN" -B tools/mfa-lifecycle.py check \
    --root /var/www/ilias --php /usr/bin/php \
    --client-id Eform --database ilias --rescue-user-id 6
```

Si NTP n'est pas synchronisé, traiter ce problème avant la mise à jour.
Le diagnostic lit aussi chronyc tracking/sources si disponible, signale
une correction supérieure à une seconde, un état Leap non normal ou
l'absence de source réseau sélectionnée. L'écran web affiche l'heure UTC
du serveur sans exécuter de commande système.

Après validation des contrôles, une seule commande sélectionne
`install` ou `upgrade` selon l'état natif cohérent :

```bash
"$PYTHON_BIN" -B tools/mfa-lifecycle.py deploy \
    --root /var/www/ilias --php /usr/bin/php \
    --client-id Eform --database ilias --rescue-user-id 6 \
    --confirm-isolated-vm
```

Le test natif `tests/test-role-native-mariadb.php` crée et supprime une
base de données fictive à nom aléatoire **avant** l'arrêt des services.
Si un test échoue, ne pas forcer son passage. Les contrôles réels du
schéma et des moteurs des tables natives précèdent aussi l'arrêt.
Les sauvegardes et vérifications des données du cycle 0.8.0 sont conservées.
Après un échec post-arrêt, conserver les journaux et ne pas redémarrer
à l'aveugle. Ne jamais activer le hook dans l'interface.

```bash
"$PYTHON_BIN" -B tools/mfa-lifecycle.py status \
    --root /var/www/ilias --php /usr/bin/php \
    --client-id Eform --database ilias --rescue-user-id 6
systemctl is-active php-fpm httpd
```

Attendu : plugin et état natif 0.9.0, DB 7, cœur patched, cinq tables,
deux services actifs. Les mêmes commandes uninstall/install, et la
procédure de restauration exacte du [guide 0.8.0](pilot-0.8.0.md)
restent disponibles. Pas de migration du cœur ILIAS tant qu'il est patché.

## Protocole de qualification fonctionnelle

1. Root sans MFA, utilisateur ordinaire sans MFA, cinq comptes protégés
   avec leurs facteurs et politiques existants.
2. Créer un rôle dédié de test et l'affecter à quelques comptes fictifs :
   un compte avec facteur non obligatoire, un sans facteur, un protégé.
   Vérifier les exclusions avec des comptes fictifs seulement ; ne pas
   attribuer de nouveaux privilèges système pour les besoins du test.
3. Aperçu sans l'option d'enrôlement : aucun changement tant que
   non confirmé ; seul le facteur existant non obligatoire est ciblé.
4. Confirmer : MFA exigé pour ce compte, facteurs et autres politiques
   inchangés. Tester la réauthentification après activation.
5. Nouvel aperçu avec option et vérification d'identité : confirmer
   l'autorisation, puis enrôler le compte sur son propre login.
6. Modifier l'affectation dans une autre session entre aperçu et
   confirmation : lot refusé et aucun changement.
7. Attendre cinq minutes entre aperçu et confirmation : refus ; nouvel
   aperçu nécessaire. Vérifier le refus d'une confirmation répétée.
8. Vérifier que le tableau de bord correspond aux états attendus et que
   le journal contient une ligne par compte changé, avec le bon acteur.
9. Ajouter un nouveau membre après le lot : sa politique reste inchangée.
10. Vérifier l'accès administrateur seul, le diagnostic et, ensuite,
    la restauration du cœur et la réinstallation avec conservation
    des cinq tables.

## Résultats de qualification — 29 décembre 2026

VM isolée ILIAS 10.12, PHP 8.3.31, comptes locaux, version 0.9.0
(commit `3fdb019`). Le journal de maintenance fourni par l'opérateur
confirme le prédiagnostic sans avertissement, les 4 tests de structure,
les 9 contrôles de formulaire, les 28 tests du cycle, les tests natifs
MariaDB de rôle et de non-régression, la conservation des cinq politiques
MFA obligatoires préexistantes, DB-Version 7, les cinq tables, le cœur
patché vérifié et les deux services web actifs.

L'opérateur confirme également la réussite des tests fonctionnels
proposés après la mise à jour : accès du compte de secours et des comptes
ordinaires et MFA existants, tableau de bord, gestion par rôle avec et
sans nouvel enrôlement, aperçu avant confirmation, refus d'un aperçu
expiré ou modifié par changement d'affectation, journalisation,
conservation des facteurs et codes, absence d'application automatique
aux nouveaux membres, et accès réservé aux administrateurs.

Qualification technique et fonctionnelle sur cette VM : validée.
Ne pas assimiler cette validation à une homologation de production.
La qualification spécifique 0.9.0 sur 10.2, le cycle réel de
désinstallation/réinstallation 0.9.0, l'installation vierge, HTTPS,
les chemins d'authentification alternatifs et l'audit de sécurité
indépendant restent nécessaires.
Ne transmettre ni QR code d'enrôlement, ni TOTP, ni code de récupération,
ni clé de chiffrement, ni dump des tables de facteurs.
