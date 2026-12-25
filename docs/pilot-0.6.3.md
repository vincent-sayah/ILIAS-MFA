# MultiFactorAuth 0.6.3 — journal d'audit MFA

Qualification fonctionnelle confirmée pour ILIAS 10.2 mono-client, authentification locale, le 25 décembre 2026.
La qualification fonctionnelle 0.6.2 (9/9) a été confirmée le 25 décembre 2026.

## Événements et données

Dans Administration > Plugins > MultiFactorAuth > Configurer, le bouton
« Journal d’audit MFA » ouvre un écran réservé aux administrateurs système.

- Défi MFA créé, refus de tentative MFA, annulation du défi.
- Second facteur validé et, séparément, preuve de session délivrée.
  La validation du code seule n'est pas une ouverture de session.
- Confirmation d'enrôlement refusée, facteur enrôlé.
- Consommation d'un code de récupération, renouvellement des codes,
  activation personnelle du MFA.
- Autorisation d'enrôlement, obligation, désactivation et réinitialisation
  administratives réussies ; ID du compte cible et ID de l'administrateur.
- Export du journal par administrateur.

Les événements portent uniquement un ID de ligne, un horodatage UTC,
un code énuméré, un ID de compte et un ID d'acteur. Ni mots de passe,
ni TOTP, QR codes, clés, codes de récupération, empreintes, identifiants
de session, adresses IP ou chaînes libres ne sont persistés. Pas de
rétro-import des journaux 0.6.2 et pas de journalisation des échecs du
premier facteur natif ILIAS (le mot de passe). L'événement login_failed
distingue un refus MFA ou une erreur du traitement d'un défi connu ;
il ne permet pas de déduire la cause exacte. La délivrance d'une preuve
est enregistrée lorsqu'elle est émise, pas lors de chaque reprise de session.

Migration 7 : table InnoDB auth_authhk_mfa10_audit avec trois index de
recherche. Tables et données des facteurs, politiques et défis inchangées.
Le code PHP n'expose aucune action de modification ou suppression du
journal. Il ne s'agit pas d'un journal inaltérable : un administrateur
BDD disposant des droits d'écriture peut le modifier. Écriture best effort
après l'opération MFA ; panne de journal signalée par un message fixe
audit_write_failed dans les logs PHP, sans modifier la décision MFA.
Une panne du journal ne rend jamais valide un code invalide. L'export est
refusé si son propre événement ne peut être persisté. Les opérations
refusées ne sont pas présentées comme réussies.

Recherche : sept derniers jours UTC par défaut, au maximum 90 jours par
requête, filtre ID utilisateur (cible) et événement, 100 lignes par page
et navigation des résultats les plus récents vers les suivants. CSV UTF-8
de toute la recherche (et non seulement la page), limité à 5 000 lignes ;
si davantage de résultats sont disponibles, réduire les filtres.
Les dates et les IDs sont validés ; pas de texte fourni par un utilisateur
dans la sortie CSV. Export protégé par jeton de session à durée limitée
et contrôle du rôle natif. Aucune purge automatique ni durée de conservation
imposée à ce stade ; définir ces règles avant un usage réel et surveiller
la taille de la table. Le plafond de recherche ne constitue pas une purge.

## Préqualification sans interruption

Sur la VM isolée, prendre un instantané VM et BDD, conserver l'accès
console root et ne pas diffuser de QR code, TOTP ou code de récupération.

```bash
cd /opt/ILIAS-MFA
umask 022
git pull --ff-only origin main
php tests/test-audit.php
php tests/test-audit-native-mariadb.php /var/www/ilias --confirm-isolated-vm
timedatectl
chronyc tracking
```

Le test natif crée puis supprime uniquement une base fictive aléatoire
sur le socket MariaDB local. Il exécute la nouvelle migration 7 dans cette
base, vérifie les événements après transactions, le filtre et la pagination,
le CSV et une panne de journal simulée. Aucun compte ILIAS réel modifié.

## Déploiement après qualification

Les cinq fichiers du cœur et leurs empreintes originales sont identiques
à la recette 0.6.2. Le nouveau gestionnaire est audit_core.py ; le runtime
est adapté au journal, son empreinte est vérifiée dans le descripteur.
Ne pas donner de privilèges root à Apache. La restauration suspend le MFA
pendant la fenêtre de maintenance : uniquement sur VM isolée.

```bash
cd /opt/ILIAS-MFA
bash tools/maintenance-063.sh prepare-upgrade /var/www/ilias --confirm-isolated-vm
```

Dans Administration > Plugins, exécuter Mettre à jour vers 0.6.3.
DB-Version **7**. Ne pas activer AuthenticationHook.

```bash
cd /opt/ILIAS-MFA
PYTHON_BIN="$(command -v python3 || command -v /usr/libexec/platform-python)"
MFA=plugin/MultiFactorAuth/maintenance/audit_core.py
"$PYTHON_BIN" "$MFA" check --root /var/www/ilias --php /usr/bin/php --database ilias --rescue-user-id 6
```

Uniquement après succès du contrôle :

```bash
systemctl stop httpd php-fpm
"$PYTHON_BIN" "$MFA" apply --root /var/www/ilias --php /usr/bin/php --database ilias --rescue-user-id 6 --confirm-isolated-vm && \
"$PYTHON_BIN" "$MFA" status --root /var/www/ilias
```

Vérifier cinq états patched, runtime présent, secours ID 6 avant
redémarrage de php-fpm puis httpd. Si erreur, arrêter et restaurer.

## Recette fonctionnelle

1. Root se connecte sans MFA et ouvre le journal. Utilisateur ordinaire
   non administrateur : accès au journal et à l'export refusé.
2. Compte protégé : mot de passe correct, TOTP incorrect puis TOTP valide
   (espacer les tests pour ne pas épuiser le budget partagé). Vérifier
   les événements de défi, refus, validation et preuve de session.
3. Enrôler un compte fictif ; vérifier l'événement enrolled.
4. Consommer un code de récupération puis renouveler les codes ; vérifier
   les deux événements. Aucun code ne doit apparaître dans le journal.
5. Administrateur : désactiver et réactiver le MFA sur un compte test ;
   vérifier la cible et l'acteur. Réinitialiser un facteur de test puis
   enrôler à nouveau ; vérifier l'événement reset et l'enrôlement.
6. Filtrer par ID, événement et période ; aucune ligne hors filtre.
   Export CSV : tous les résultats du filtre, non limités à la page ;
   événement audit_export visible dans une nouvelle recherche.
7. Vérifier les neuf scénarios 0.6.2 essentiels, en particulier le
   nouvel onglet et les comptes précédemment protégés.
8. Ne pas envoyer de données réelles ou de secrets dans les captures.

## Résultats de qualification — 25 décembre 2026

Sur la VM ILIAS 10.2, l'opérateur a confirmé le succès des tests PHP et
MariaDB natifs, du contrôle du raccord avant application et des 14 scénarios
fonctionnels suivants :

- [x] Connexion du compte de secours root sans MFA.
- [x] Connexion des quatre comptes protégés.
- [x] Accès administrateur au journal d'audit.
- [x] Enregistrement d'un code TOTP incorrect.
- [x] Enregistrement d'une validation TOTP réussie.
- [x] Enregistrement d'une annulation du défi MFA.
- [x] Enregistrement d'un enrôlement.
- [x] Enregistrement de l'utilisation d'un code de récupération.
- [x] Enregistrement du renouvellement des codes de récupération.
- [x] Traçabilité des actions administratives.
- [x] Filtrage par utilisateur, événement et période.
- [x] Export CSV.
- [x] Refus d'accès au journal pour un utilisateur ordinaire.
- [x] Absence de secrets dans le journal et le CSV.

Ce résultat repose sur le compte rendu de l'opérateur sur sa VM. Il ne
constitue pas une homologation, une vérification d'absence de contournement
sur les autres méthodes d'authentification ni une qualification 10.12.

## Restauration

Le nouveau gestionnaire restaure les cinq originaux et leurs métadonnées,
archive et retire le runtime, sans supprimer les données MFA ni le journal.
Arrêter Apache/PHP-FPM avant :

```bash
"$PYTHON_BIN" "$MFA" restore --root /var/www/ilias --php /usr/bin/php
"$PYTHON_BIN" "$MFA" status --root /var/www/ilias
```

Vérifier cinq états original et runtime absent avant redémarrage.
Pour préparer la désinstallation, utiliser :
`bash tools/maintenance-063.sh prepare-uninstall /var/www/ilias --confirm-isolated-vm`.
La désinstallation native reste distincte et ne doit pas être lancée
pendant que les correctifs sont actifs. La migration 7 est additive ; le
journal n'est pas supprimé par une restauration du cœur.

Version de développement non homologuée. HTTPS, journal inaltérable ou
centralisé, conservation, audit de sécurité et ILIAS 10.12 à qualifier.
