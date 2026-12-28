# Pilote 0.8.0 — ILIAS 10.2 et 10.12

**Candidat de qualification sur VM isolée, un client par installation,
authentification locale, MariaDB/InnoDB, Apache et PHP-FPM. Pas de production.**

## Sélection des recettes

La maintenance lit `ILIAS_VERSION_NUMERIC` dans `ilias_version.php` et
n'accepte que `10.2` et `10.12`. Les fichiers doivent correspondre aux
originaux officiels des tags [v10.2](https://github.com/ILIAS-eLearning/ILIAS/tree/v10.2)
ou [v10.12](https://github.com/ILIAS-eLearning/ILIAS/tree/v10.12) (empreintes
Git et SHA-256). La plage min/max dans `plugin.php` sert à la découverte
native du plugin ; elle ne qualifie pas les versions intermédiaires, que
les hooks du plugin et l'orchestrateur refusent explicitement.

| Source | 10.2 | 10.12 |
|---|---|---|
| AuthProviderDatabase | Identique à 0.7.1 | Original identique à 10.2 |
| AuthFrontend | Identique à 0.7.1 | Empreintes spécifiques, changements natifs du profil et compteurs conservés |
| AuthSession | Identique à 0.7.1 | Empreintes spécifiques, nouvelles méthodes d'état de session conservées |
| StartUpGUI | Identique à 0.7.1 | Empreintes spécifiques, changements LTI/SSO et de déconnexion conservés |
| PersonalSettingsGUI | Identique à 0.7.1 | Original identique à 10.2 |

Le code des transformations est partagé lorsque ses ancres sont exactes.
L'ensemble de la source officielle de la version cible est conservé ;
aucun fichier complet 10.2 n'est copié sur 10.12. Le bundle 10.2
`mfa071-102-…` est conservé à l'identique, la recette 10.12 utilise
`mfa080-1012-…`. Les anciennes transactions 0.6.3/0.7.0 sur 10.2 restent
restaurables. Toute discordance de version du manifeste, d'empreinte ou
de métadonnées provoque un refus. Le descripteur runtime reste schema 4.

Pas de migration SQL : DB-Version 7, clé maîtresse, facteurs, politiques,
codes de récupération, compteurs, défis et journal conservés. Une nouvelle
génération du raccord invalide les anciennes preuves MFA ; les comptes
protégés doivent se reconnecter. L'état natif du plugin reste inactif
(aucune nouvelle méthode AuthenticationHook). Les nouveaux chemins LTI,
SSO et autres modes d'authentification ne sont pas qualifiés pour un usage
réel. La vérification préalable interroge uniquement les métadonnées des
sept colonnes de compte dont le runtime a besoin ; elle n'affiche aucun
mot de passe ou hash. Sur 10.12 le cycle exécute aussi les tests natifs
de stockage, récupération et audit dans une base fictive avant l'arrêt.

## A. Mise à jour de la VM 10.2 existante

Créer un instantané VM et une sauvegarde base ; vérifier que le compte
de secours local (sur la VM existante ID 6) reste accessible. Ne pas
utiliser la recette sur une instance exposée. Sur la VM de test connue :

```bash
cd /opt/ILIAS-MFA
umask 022
git pull --ff-only origin main
PYTHON_BIN="$(command -v python3 || command -v /usr/libexec/platform-python)"
timedatectl
"$PYTHON_BIN" -B tests/test-lifecycle-070.py
"$PYTHON_BIN" -B tests/test-version-080.py
"$PYTHON_BIN" -B tools/mfa-lifecycle.py check \
  --root /var/www/ilias --php /usr/bin/php --client-id Eform \
  --database ilias --rescue-user-id 6
```

Le test de recettes ci-dessus sans `--root` ne transforme rien (le cœur
est déjà corrigé). Le test sur copies exactes est exécuté automatiquement
par le déploiement, après restauration des originaux et avant application.
Si préqualification, sauvegardes et synchronisation sont confirmées :

```bash
"$PYTHON_BIN" -B tools/mfa-lifecycle.py upgrade \
  --root /var/www/ilias --php /usr/bin/php --client-id Eform \
  --database ilias --rescue-user-id 6 --confirm-isolated-vm

"$PYTHON_BIN" -B tools/mfa-lifecycle.py status \
  --root /var/www/ilias --php /usr/bin/php --client-id Eform \
  --database ilias --rescue-user-id 6
```

Attendu : ILIAS 10.2, cœur patched, plugin et état natif 0.8.0, DB 7,
cinq tables et mêmes données avant réouverture ; les deux services actifs.
L'orchestrateur conserve les archives hors webroot et vérifie chaque
service individuellement. En cas d'échec, ne pas redémarrer à l'aveugle.

## B. Première qualification sur une VM distincte ILIAS 10.12

Utiliser une installation officielle 10.12 non corrigée et isolée, un
admin local de secours, MariaDB locale et le même compte système `apache`.
Adapter les chemins, le client, le nom de base et l'ID de secours au
nouvel environnement ; ne pas supposer que les valeurs de 10.2 sont
identiques. Prérequis : permissions sûres sur les répertoires parents
et les cinq fichiers cibles (root propriétaire, Apache lecture seule),
Composer dans le dépôt ILIAS-MFA avec dépendances épinglées, PHP/ILIAS
opérationnels, heure synchronisée. Ne pas modifier récursivement les
permissions des répertoires de données et de téléversement.

Avant toute installation, sur la VM 10.12 et depuis le dépôt candidat :

```bash
ROOT=/var/www/ilias
PYTHON_BIN="$(command -v python3 || command -v /usr/libexec/platform-python)"
bash tools/preflight.sh "$ROOT"
bash tools/audit-auth-paths.sh "$ROOT"
"$PYTHON_BIN" -B tests/test-version-080.py --root "$ROOT"
php tests/check-plugin.php "$ROOT"
php tests/test-core-lifecycle.php 10.12
php tests/test-core-lifecycle.php 10.3
```

Sur résultats conformes, renseigner `CLIENT`, `DB` et `RESCUE` avec les
valeurs réelles de la VM. Tester `tools/mfa-lifecycle.py check` avec ces
paramètres. Puis effectuer `install` (pas `upgrade` sur installation vierge)
avec les mêmes options et `--confirm-isolated-vm`. Le script installe
les dépendances du plugin depuis le dépôt préparé, utilise l'API native
ILIAS sans authentifier de compte, applique la recette testée et rouvre
les services seulement après vérification. La qualification native sur
v10.12 n'a pas encore été exécutée sur une VM complète.

## C. Qualification et restauration

Sur les deux versions : connexion du compte de secours et d'un utilisateur
sans MFA ; facteur existant ; nouvel enrôlement administratif et personnel ;
code TOTP valide/invalide/rejoué ; codes de récupération à usage unique ;
quatre échecs suivis d'un succès et cinq échecs avec affichage du délai ;
autre compte non bloqué ; expiration ; anciennes sessions sans preuve
refusées ; journal et export sans secret ; gestion administrative.

Sur VM isolée uniquement, vérifier `uninstall` avec confirmation : cœur
original, plugin archivé, cinq tables et clé conservées. Vérifier les
empreintes avec `audit-auth-paths.sh` (et les cinq cibles via la recette),
puis `install` et contrôler les facteurs conservés. Ne jamais mettre à jour
ILIAS lui-même pendant une transaction de correctif active : une restauration
sur une autre version est refusée. Si une migration ILIAS est envisagée,
mettre hors accès utilisateur l'instance de test, désinstaller/restaurer
AVANT la mise à jour du cœur, conserver une sauvegarde complète, puis
requalifier et réinstaller avant réouverture. L'absence temporaire de MFA
après désinstallation n'est acceptable que sur une VM isolée.

## État de qualification

Comparaison des sources officielles et restauration sur copies 10.2/10.12 :
réussies. 84 tests Python (dont 25 du cycle) réussis localement ; les tests
PHP et MariaDB 0.8.0 doivent être réalisés avec les dépendances natives
sur les VM. Les résultats 0.7.1 sont historiques, non une validation de
10.12. Aucun secret TOTP, QR, code de récupération, clé ou hash de mot de
passe ne doit être transmis pour la qualification.
