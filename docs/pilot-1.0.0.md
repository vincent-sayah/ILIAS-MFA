# MultiFactorAuth 1.0.0 — candidate qualifiée sur VM ILIAS 10.12

**Statut : candidate, qualification technique et fonctionnelle confirmée par l'opérateur sur ILIAS 10.12 en VM HTTP isolée le 29 décembre 2026. Aucune qualification de production.** La version 0.9.0 a été
qualifiée par l'opérateur sur ILIAS 10.12 le 29 décembre 2026. La recette
0.8.0 a été qualifiée sur 10.2 et 10.12. La 1.0.0 n'est pas encore une
version certifiée pour la production et aucun tag de version stable ne doit
être publié avant décision de qualification.

## Périmètre et changements

- ILIAS **10.2 ou 10.12 exactement**, mono-client, authentification locale,
  AlmaLinux 8 / Apache / PHP-FPM / MariaDB dans la configuration de test.
- Les cinq fichiers du cœur et leurs transformations sont ceux de 0.9.0.
  Chaque transaction reste liée à la version et conserve les originaux avec
  leurs métadonnées. Les anciennes transactions 0.6.3 à 0.9.0 reconnues
  restent restaurables par la CLI.
- Descripteur runtime **schéma 5** : empreinte SHA-256 de tous les fichiers
  du runtime séparé, y compris modules, adaptateur et bibliothèques copiées.
  Les chemins sont triés et les empreintes des contenus sont associées aux
  noms ; les liens, fichiers spéciaux et droits d'écriture par un tiers
  sont refusés. Le descripteur est contrôlé à part. La CLI de maintenance et
  la configuration administrative valident cet inventaire. Il ne s'agit pas
  d'une signature de distribution ni d'un contrôle à chaque authentification.
- Six sources natives non modifiées supplémentaires sont vérifiées par
  empreinte Git et SHA-256 avant la maintenance et lors de la qualification
  et de l'application : AuthUtils, AuthModeDetermination, ProviderFactory,
  FrontendHTTP, AuthStatus et Initialisation. Références officielles
  [v10.2](https://github.com/ILIAS-eLearning/ILIAS/tree/v10.2) et
  [v10.12](https://github.com/ILIAS-eLearning/ILIAS/tree/v10.12).
  Cela élargit la vérification d'intégrité, pas le périmètre MFA.
- Inventaire agrégé des comptes actifs hors authentification locale
  reconnue, sans identifiant ni donnée personnelle affichés. Un compte hors
  périmètre est signalé, non modifié. Les méthodes natives accessibles
  doivent encore être revues séparément.
- Aucun changement des cinq tables MFA ni de la DB-Version **7**,
  de la clé, des secrets TOTP, des codes de récupération ou du quota.
  La politique de rôle demeure ponctuelle et individuelle.
- Le slot AuthenticationHook reste inactif ; ne pas cliquer sur Activer.
  Le raccord est géré par la CLI du plugin, jamais par un PHP web privilégié.

## 1. VM HTTP : qualification possible

La VM à l'adresse `http://192.168.56.51/` peut rester en HTTP.
Ne pas exposer cette VM, ne pas utiliser de comptes, secrets ni données
réels. Restreindre l'accès au réseau de test et employer des identifiants
fictifs. Ne partager ni QR code, ni clé, ni code de récupération, ni
journaux contenant des sessions. HTTP ne protège pas le mot de passe,
le TOTP, le QR code ou le cookie de session pendant le transport.

Pour toute intervention, vérifier l'heure (après suspension de VM, en
particulier) et comparer l'heure avec celle du téléphone :

```bash
timedatectl
chronyc tracking
chronyc sources -v
```

Si nécessaire, resynchroniser chrony puis attendre l'état synchronisé.
Ne pas désactiver la validation des certificats Git ou Composer.

## 2. Préqualification et sauvegarde

Faire un instantané VM et une sauvegarde cohérente de la base ILIAS et de
la clé `/etc/ilias-mfa/master.key`, hors webroot, avec droits restrictifs.
La sauvegarde automatique MFA n'est pas une sauvegarde intégrale du LMS.
Ne jamais régénérer la clé si les tables MFA existent.

Exemple pour la VM de Vincent, avec les paramètres déjà utilisés :

```bash
cd /opt/ILIAS-MFA
umask 022
PYTHON_BIN="$(command -v python3 || command -v /usr/libexec/platform-python)"
git pull --ff-only origin main
grep '^\$version' plugin/MultiFactorAuth/plugin.php
"$PYTHON_BIN" -B tests/test-integrity-100.py
"$PYTHON_BIN" -B tests/test-transport-100.py
"$PYTHON_BIN" -B tests/test-lifecycle-070.py
php -l plugin/MultiFactorAuth/classes/class.ilMultiFactorAuthPlugin.php
php tests/test-core-lifecycle.php 10.12
php tests/test-core-lifecycle.php 10.2
php -l tools/native-plugin-lifecycle.php
"$PYTHON_BIN" -B tools/mfa-lifecycle.py check \
  --root /var/www/ilias --php /usr/bin/php \
  --client-id Eform --database ilias --rescue-user-id 6
```

Ces contrôles sont sans correction du cœur ni migration sur la base ILIAS.
Le scénario PHP utilise une copie fictive. Le compte de secours doit rester
administrateur système local actif non soumis au MFA. Si un résultat
est refusé, ne pas poursuivre et ne pas modifier massivement les droits.
Le contrôle d'intégrité du runtime courant ne devient exhaustif qu'après
installation du nouveau descripteur.

## 3. Mise à jour, première installation ou réinstallation

Uniquement après succès des contrôles et sauvegarde ; `deploy` choisit
automatiquement l'opération appropriée, conserve les données et teste les
dépendances natives. Sur une installation vierge, le compte de secours
et les paramètres locaux doivent d'abord exister. Selon le cas, l'archive
de sauvegarde contient le SQL des cinq tables. En cas d'échec après arrêt
des services, ceux-ci restent arrêtés : conserver les journaux et archives,
diagnostiquer ou restaurer l'instantané complet. Ne pas redémarrer un
cœur original sur une instance où le MFA devrait rester obligatoire.

```bash
"$PYTHON_BIN" -B tools/mfa-lifecycle.py deploy \
  --root /var/www/ilias --php /usr/bin/php \
  --client-id Eform --database ilias --rescue-user-id 6 \
  --confirm-isolated-vm

"$PYTHON_BIN" -B tools/mfa-lifecycle.py status \
  --root /var/www/ilias --php /usr/bin/php \
  --client-id Eform --database ilias --rescue-user-id 6
systemctl is-active php-fpm httpd
```

Attendu : cœur patched, schéma runtime 5 vérifié, plugin et état natif
1.0.0, DB-Version 7, cinq tables et deux services actifs. Sur l'instance
migrée, les cinq politiques existantes et facteurs doivent être conservés.

## 4. Recette sur VM HTTP

| Contrôle | Attendu |
|---|---|
| Compte de secours et compte ordinaire non soumis au MFA | Connexion habituelle |
| Cinq comptes MFA déjà enrôlés | Mot de passe puis TOTP distinct, sans réenrôlement |
| Mot de passe erroné, défi annulé/expiré | Pas de session authentifiée |
| Code erroné, rejoué ; accès à un contenu protégé sans TOTP | Refus |
| Cinq échecs consécutifs puis code valide | Blocage avec délai ; autre compte indépendant |
| Succès après expiration du blocage | Connexion normale, pas de réutilisation |
| Code de récupération | Usage unique, nouveau TOTP accepté ensuite |
| Enrôlement, renouvellement, revue des politiques | Comportement inchangé |
| Rôle : aperçu et confirmation, révision obsolète | Transaction conforme, obsolescence refusée |
| Journal : accès, filtre et CSV | Événements cohérents, aucun secret |
| Paramètres personnels | Écran disponible et politique respectée |
| Configuration plugin | Affichage 1.0.0 candidat, état actif du raccord, avertissement HTTP |
| Ancienne session d'un compte soumis nouvellement au MFA | Refus après changement de politique |

Pour les canaux alternatifs, dresser l'inventaire des méthodes et services
effectivement activés (LDAP, CAS, SAML, OIDC, LTI, ECS, Apache, SOAP,
calendrier distant, WebAccessChecker, CLI, API et autres plugins).
Sur une VM dédiée et sans données réelles : vérifier pour chaque canal
activé qu'un compte protégé ne peut obtenir ni reprendre de session
authentifiée ni accéder à une ressource protégée sans le facteur requis ;
si le canal n'est pas pris en charge, documenter sa désactivation ou
l'exclusion de périmètre. Ne pas activer un canal uniquement sur la VM
habituellement utilisée sans sauvegarde. L'inventaire statique
`tools/audit-auth-paths.sh` n'établit pas à lui seul l'absence de
contournement. Sur cœur corrigé, les différences des quatre fichiers
historiquement recensés par cet outil sont attendues ; la cinquième
source (paramètres personnels) est vérifiée par le gestionnaire.

## 5. Désinstallation et réinstallation qualifiées

La désinstallation suspend volontairement la protection MFA : la faire
uniquement dans la VM isolée, après snapshot. Les comptes redeviennent
régis par ILIAS natif. Elle archive le plugin, conserve les tables/clé et
restaure les fichiers officiels d'origine. Ne pas effacer les archives.

```bash
"$PYTHON_BIN" -B tools/mfa-lifecycle.py uninstall \
  --root /var/www/ilias --php /usr/bin/php \
  --client-id Eform --database ilias --rescue-user-id 6 \
  --confirm-isolated-vm
bash tools/audit-auth-paths.sh /var/www/ilias
"$PYTHON_BIN" -B tests/test-version-080.py --root /var/www/ilias
"$PYTHON_BIN" -B tools/mfa-lifecycle.py status \
  --root /var/www/ilias --php /usr/bin/php \
  --client-id Eform --database ilias --rescue-user-id 6
```

Attendu : cœur original, aucune transaction runtime active, plugin
désinstallé, cinq tables et clé toujours présentes, aucune différence sur
les références officielles. Puis réinstaller avec `deploy` (section 3),
reprendre les contrôles d'accès MFA et confirmer la conservation du journal.
Ne pas migrer ILIAS avec un raccord actif : restaurer avant migration,
puis qualifier la version exacte du nouveau cœur.

## 6. HTTPS et conditions restant à satisfaire avant production

La commande suivante sur la VM n'envoie aucune requête HTTP ; son code
de sortie 2 est attendu en mode test, ce n'est pas un défaut d'installation :

```bash
"$PYTHON_BIN" -B tools/check-transport.py http://192.168.56.51/
```

Sur une future plateforme HTTPS, utiliser une URL réellement accessible et
un certificat reconnu par la machine de contrôle :

```bash
"$PYTHON_BIN" -B tools/check-transport.py https://ilias.example.org/login.php
```

Cette sonde partielle ne transmet ni identifiant ni cookie. Elle vérifie
la chaîne de confiance, le nom du serveur, la version TLS négociée, HSTS et
les attributs Secure/HttpOnly/SameSite du cookie PHPSESSID s'il est observé.
Elle ne suit pas les redirections, ne lit pas le corps et n'affiche pas
la valeur des cookies. Un résultat 0 est seulement un résultat de sonde,
2 une qualification incomplète et 1 un refus. Le cookie peut ne pas être
émis avant authentification : contrôler alors dans le navigateur.
Le certificat ne doit jamais être ignoré ; ne pas faire confiance à un
en-tête X-Forwarded-Proto fourni par un client quelconque.

Avant toute diffusion en production, valider au minimum :

- HTTPS de bout en bout selon l'architecture TLS approuvée ; aucune
  authentification, enrôlement ou session en HTTP ; redirection ou refus
  du HTTP, cookies de session sécurisés, HSTS adapté et aucune ressource
  mixte. Voir [OWASP TLS](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html).
- Revue de tous les chemins alternatifs et de la configuration réelle des
  méthodes d'authentification ; revue indépendante de sécurité et tests
  d'intrusion autorisés. TOTP n'est pas résistant au phishing.
- Verrouillage de l'ensemble des codes exécutés (cœur, vendor, plugins,
  artefacts, checkout, scripts Composer) contre l'écriture par Apache,
  séparation des répertoires de données et contrôle des droits du processus
  de maintenance. Les quelques permissions ciblées de la VM ne suffisent
  pas à prouver ce durcissement. Le script historique reconstruit Composer
  avec privilèges de maintenance : ne jamais l'exécuter sur un arbre dont
  la provenance ou l'intégrité est douteuse.
- Installation vierge sur les deux versions exactes et qualification
  spécifique de 1.0.0 sur ILIAS 10.2 (dont désinstallation/réinstallation) ;
  vérification des restaurations VM, base et clé, secours, journal et
  supervision horaire. Le cycle sur instance existante 10.12 est confirmé
  dans le bilan ci-dessous.
- Validation des exigences de sécurité de l'organisation, de ses règles
  d'exploitation, du support et de la procédure de mise à jour.

Même après les essais HTTP, la qualification TLS réelle et la revue
indépendante restent ouvertes. Ce document ne constitue pas une attestation
de conformité ANSSI ou une autorisation de mise en production.


## 7. Bilan de qualification sur ILIAS 10.12

Date : 29 décembre 2026. Code testé : commit `c562674`.
Environnement : VM mono-client isolée, HTTP, authentification locale
uniquement. Les résultats techniques ci-dessous proviennent des sorties
transmises par l'opérateur et les scénarios fonctionnels de sa confirmation.
Ils ne constituent pas une certification ou un audit indépendant.

### Préqualification et mise à jour 0.9.0 → 1.0.0

- Tests Python réalisés lors de la préparation : 103/103 (environnement
  de développement, sources officielles 10.2 et 10.12 pour les tests de
  recettes).
- Sur VM : 4/4 contrôles d'intégrité, 5/5 tests simulés de transport,
  31/31 tests de cycle ; syntaxe PHP et tests des hooks 10.2 et 10.12
  confirmés. Ces tests de hooks ne sont pas un test fonctionnel de 10.2.
- Préqualification : horloge synchronisée, six empreintes natives
  conformes, cinq politiques obligatoires cohérentes, cinq tables et clé
  présentes, journal DB 7, zéro compte actif hors authentification locale.
- Les 12 scénarios de la mise à jour sont confirmés :

| Scénario | Résultat opérateur |
|---|---|
| Compte de secours sans MFA | OK |
| Compte ordinaire sans MFA | OK |
| Cinq comptes MFA sans nouvel enrôlement | OK |
| Refus d'accès sans TOTP | OK |
| Refus TOTP incorrect | OK |
| Refus TOTP déjà utilisé | OK |
| Code de récupération | OK |
| Blocage après cinq échecs et délai | OK |
| Paramètres personnels | OK |
| Administration individuelle et par rôle | OK |
| Journal et export CSV | OK |
| Avertissement HTTP | OK |

### Désinstallation

La sortie du script confirme la restauration du cœur, l'archivage du
plugin, la conservation des données et les deux services actifs. L'audit
en lecture seule du tag officiel v10.12 retrouve les dix références
contrôlées : zéro fichier absent ou différent. Le test de version et de
réversibilité sur copie passe 4/4, y compris le descripteur runtime 5.
Le statut après désinstallation confirme l'absence de plugin et d'état
natif, le cœur original, les cinq tables, les cinq politiques cohérentes,
la clé présente et le journal de migration 7. Les avertissements Composer
n'ont pas empêché la reconstruction des artefacts.

### Réinstallation

Les sept scénarios sont confirmés par l'opérateur :

| Scénario | Résultat opérateur |
|---|---|
| Compte de secours sans MFA | OK |
| Compte ordinaire sans MFA | OK |
| Cinq comptes MFA sans nouvel enrôlement | OK |
| Refus du seul mot de passe pour un compte protégé | OK |
| Conservation des politiques administratives | OK |
| Conservation de l'historique du journal | OK |
| Paramètres personnels | OK |

La qualification fonctionnelle du cycle 1.0.0 sur cette VM existante
ILIAS 10.12 est terminée. La sortie CLI de statut après réinstallation
n'a pas été transmise ; la confirmation ci-dessus est fonctionnelle.
Les 12 et 7 scénarios sont deux séries de tests et peuvent se recouper.

Restent ouverts : première installation vierge, qualification fonctionnelle
de 1.0.0 sur ILIAS 10.2, qualification HTTPS de bout en bout, accès
alternatifs, durcissement complet de la plateforme et audit indépendant.
Le numéro de version du code reste 1.0.0 ; aucun tag ni release stable
n'est créé par cette mise à jour documentaire.
