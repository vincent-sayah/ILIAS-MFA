# MultiFactorAuth 0.6.0-alpha2 — raccord des politiques individuelles

**Qualification sur VM isolée, mono-client, ILIAS 10.2, authentification locale uniquement. Pas de production.**

Le raccord mono-compte 0.5.0-r1 a passé les neuf scénarios fonctionnels.
L'administration préparatoire 0.6.0-alpha1 a été déclarée validée par
l'opérateur de la VM. Cette version connecte les politiques individuelles
au raccord natif. Aucun nouveau schéma SQL n'est nécessaire après alpha1.

## Fonctionnement

- Une politique obligatoire exige le mot de passe natif puis un TOTP valide
  avant de créer la session authentifiée. Sans politique ou avec politique
  désactivée, le compte suit la connexion native.
- La preuve est liée au client, à l'identifiant, à la session régénérée,
  aux révisions du compte, du facteur et de la politique ainsi qu'à la
  génération du raccord. Une politique activée ou réactivée est vérifiée
  lors de la prochaine reprise de session ; une session ancienne sans
  preuve adéquate est refusée. Une requête déjà en cours n'est pas annulée.
- Le compte de secours doit être choisi explicitement par root :
  administrateur système actif, local, sans politique obligatoire.
  Il conserve le chemin natif ; l'interface exclut cet ID même si son rôle
  change. Cette exception ne remplace pas un accès root à la console.
- Une erreur de lecture de politique refuse la connexion ou la reprise
  des comptes concernés, sans repli silencieux. L'identité anonyme et
  le compte de secours sont exemptés de la lecture MFA. La disponibilité
  du SGBD et de l'authentification native demeure nécessaire.
- L'administrateur peut activer ou désactiver l'obligation par compte
  avec contrôle de révision ; l'activation exige un facteur existant
  et déchiffrable. La désactivation conserve le facteur. L'enrôlement,
  le test de code administratif et la suppression du facteur sont
  volontairement suspendus pendant que le raccord est appliqué.
  Ils nécessitent de restaurer le cœur pendant une maintenance sur VM.
- Le gestionnaire privilégié fourni par le plugin conserve les quatre
  fichiers officiels d'origine et leurs métadonnées hors webroot ;
  une restauration vérifiée est obligatoire avant mise à jour ou
  désinstallation dans ILIAS. Aucun droit d'écriture sur le cœur
  n'est donné au processus Apache. Le slot AuthenticationHook reste inactif.

Le mécanisme de qualification ne remplace pas un audit complet :
les accès alternatifs, les courses entre requêtes, les performances et les
cas réels de panne restent à mesurer. La recette ne couvre pas ILIAS 10.12.
Une modification directe de la table des politiques par un DBA de confiance
n'est pas contrôlée par le plugin. HTTPS est obligatoire avant un usage réel.
Ne partager ni QR code, ni secret TOTP, ni mot de passe, ni jeton de session.

## 1. Mettre à jour le plugin, cœur original

Prendre un instantané VM et BDD. Garder une console root ouverte et vérifier
que le compte administrateur de secours se connecte nativement.

```bash
cd /opt/ILIAS-MFA
umask 022
git pull --ff-only origin main
PYTHON_BIN="$(command -v python3 || command -v /usr/libexec/platform-python)"
"$PYTHON_BIN" plugin/MultiFactorAuth/maintenance/login_core.py status --root /var/www/ilias
```

Attendu : quatre originaux, runtime absent. Si la recette 0.5.0 est encore
appliquée, arrêter httpd/php-fpm et exécuter son gestionnaire
`login_core.py restore --root /var/www/ilias --php /usr/bin/php`, puis
vérifier le statut. Pour une transaction alpha2, utiliser `policy_core.py`
à la place. Ne jamais mélanger les deux gestionnaires.

```bash
cd /opt/ILIAS-MFA
systemctl stop httpd php-fpm
bash tools/deploy-dev-plugin.sh /var/www/ilias --upgrade
```

Si le script réussit :

```bash
cd /var/www/ilias
(umask 022; COMPOSER_ALLOW_SUPERUSER=1 composer dump-autoload --no-interaction)
```

Après succès :

```bash
systemctl start php-fpm
systemctl start httpd
```

Dans Administration > Plugins, mettre à jour MultiFactorAuth à
0.6.0-alpha2, **ne pas activer le plugin**. Vérifier les facteurs existants.
Pour les deux comptes fictifs locaux non administrateurs, par exemple
`mfa-test` et `mfa-test-2`, préparer l'obligation « Oui ». Un compte
local ordinaire doit rester sans obligation.

## 2. Contrôle en lecture seule

Identifier le compte administrateur habituel par son login et relever son
ID dans cette liste (ne pas choisir un compte de test).

```bash
mysql ilias -e "SELECT u.usr_id,u.login,u.active,u.auth_mode,COALESCE(p.mfa_required,0) AS mfa_required FROM usr_data u JOIN rbac_ua a ON a.usr_id=u.usr_id JOIN settings s ON s.module='common' AND s.keyword='system_role_id' AND a.rol_id=CAST(s.value AS UNSIGNED) LEFT JOIN auth_authhk_mfa10_policy p ON p.usr_id=u.usr_id WHERE u.active=1;"
cd /opt/ILIAS-MFA
PYTHON_BIN="$(command -v python3 || command -v /usr/libexec/platform-python)"
read -rp "ID du compte administrateur de secours : " RESCUE_ID
MFA=plugin/MultiFactorAuth/maintenance/policy_core.py
"$PYTHON_BIN" "$MFA" check --root /var/www/ilias --php /usr/bin/php --database ilias --rescue-user-id "$RESCUE_ID"
```

Le contrôle SQL vérifie l'éligibilité du secours et la cohérence des
politiques obligatoires dans la base mono-client désignée par l'opérateur.
Le contrôle PHP applique, teste et restaure la recette sur une copie
temporaire avec les sources officielles exactes. Il ne modifie ni le
cœur installé, ni les comptes, ni la base. Tout refus doit être résolu
avant application. Vérifier aussi `timedatectl` et `chronyc tracking`
ainsi que l'heure automatique du téléphone.

## 3. Application réservée à la VM isolée

Seulement après tous les contrôles OK, dans le même shell root :

```bash
systemctl stop httpd php-fpm
"$PYTHON_BIN" "$MFA" apply --root /var/www/ilias --php /usr/bin/php --database ilias --rescue-user-id "$RESCUE_ID" --confirm-isolated-vm
"$PYTHON_BIN" "$MFA" status --root /var/www/ilias
```

Attendu : quatre `patched`, runtime présent, ID de secours exact.
En cas de refus, ne pas redémarrer avant vérification/restauration.

```bash
systemctl start php-fpm
systemctl start httpd
systemctl is-active php-fpm httpd
```

## 4. Recette sur VM

Conserver le secours dans une fenêtre séparée, utiliser des profils
ou navigateurs indépendants pour les comptes fictifs.

| Scénario | Attendu |
|---|---|
| Secours et compte ordinaire | Connexion native sans TOTP |
| mfa-test, mfa-test-2 | Mot de passe puis TOTP distinct pour chacun |
| Code erroné, code déjà utilisé, annulation et expiration | Refus |
| Cinq erreurs TOTP sur un compte | Blocage temporaire de ce compte ; l'autre reste indépendant |
| Accès direct au tableau de bord pendant le défi | Aucun accès authentifié |
| Désactivation administrative de la politique d'un seul compte | Facteur conservé ; prochaine connexion native ; autre compte inchangé |
| Réactivation alors que ce compte possède une session sans MFA | Prochaine requête protégée refuse l'ancienne session |
| Désactivation puis réactivation pendant un défi | Défi précédent inutilisable |
| Enrôlement, vérification administrative, suppression en mode actif | Non disponibles |
| Mise à jour/désinstallation ILIAS tant que raccord présent | Refus invitant à restaurer |

Ne pas élargir aux comptes réels. Ne pas simuler de panne par suppression de
table ou de secret. Le test de panne sur double ne qualifie pas encore
une panne réelle de la base ni une concurrence réelle.

## 5. Restauration ou désinstallation

```bash
cd /opt/ILIAS-MFA
PYTHON_BIN="$(command -v python3 || command -v /usr/libexec/platform-python)"
MFA=plugin/MultiFactorAuth/maintenance/policy_core.py
systemctl stop httpd php-fpm
"$PYTHON_BIN" "$MFA" restore --root /var/www/ilias --php /usr/bin/php
"$PYTHON_BIN" "$MFA" status --root /var/www/ilias
```

Attendu : quatre `original`, runtime absent. Les politiques et facteurs
restent enregistrés mais ne protègent plus la connexion. Après succès :

```bash
systemctl start php-fpm
systemctl start httpd
```

Le retour au cœur original est nécessaire avant une mise à jour ou une
désinstallation dans l'administration ILIAS. Le gestionnaire appartient
au plugin ; il est exécuté par root, et non par PHP-FPM. Cette opération
restaure les fichiers sauvegardés, sans toucher au reste du cœur ni aux
données ILIAS.

Les onze tests fonctionnels multi-utilisateurs ont été déclarés OK par l’opérateur.
Suite : [0.6.1](pilot-0.6.1.md).
