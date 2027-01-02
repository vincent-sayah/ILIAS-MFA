> **Archive historique antérieure à 1.3.0.** Pour la version courante, voir le [README actuel](../README.md). Les liens relatifs ont été adaptés à cet emplacement.

# ILIAS MFA — MultiFactorAuth

Projet de plugin d'authentification multifacteur pour ILIAS 10, destiné aux comptes locaux et utilisable sans accès à Internet.

**Version courante : 1.0.0 candidate, VM isolée uniquement.**
Le [guide 1.0.0](pilot-1.0.0.md) décrit le nouvel inventaire SHA-256
du runtime (descripteur 5), les six empreintes natives supplémentaires,
la sonde HTTPS sans identifiants et le protocole de qualification.
HTTP reste possible uniquement pour les essais fictifs isolés. Aucune
migration SQL ni nouvelle modification des cinq fichiers du cœur. La
qualification 1.0.0, la vraie mise en service HTTPS et la revue indépendante
restent à effectuer ; ne pas considérer cette candidate comme stable.

**Référence : 0.9.0, qualification technique et fonctionnelle confirmée par l'opérateur sur la VM ILIAS 10.12 (mono-client, comptes locaux).** La version 0.8.0 de référence a été qualifiée fonctionnellement sur ILIAS 10.2 et 10.12 ; la qualification spécifique de 0.9.0 sur 10.2 reste à effectuer.
0.9.0 ajoute le tableau de bord des états MFA, la sélection d'un rôle
et l'application ponctuelle de politiques individuelles aux membres
actuels (aperçu, confirmation, transaction et journalisation), le
diagnostic horaire renforcé et la commande de maintenance `deploy`.
Le moteur de connexion et la migration DB 7 sont inchangés. Suivre le
[guide 0.9.0](pilot-0.9.0.md) pour les résultats et le protocole.
Le 29 décembre 2026, la mise à jour 0.9.0 sur ILIAS 10.12 (commit
`3fdb019`) a passé les contrôles de formulaire, de cycle de maintenance,
les tests PHP/MariaDB natifs et les scénarios fonctionnels de gestion
collective, de non-régression et de sécurité confirmés par l'opérateur.
La désinstallation/réinstallation propre à 0.9.0, l'installation vierge,
les chemins alternatifs d'authentification, HTTPS et l'audit indépendant
restent à qualifier avant tout usage de production.
La recette mono-compte 0.5.0-r1 a passé neuf scénarios, alpha2 onze tests
multi-utilisateurs, puis 0.6.1 quinze scénarios fonctionnels le 24 décembre
2026 et 0.6.2 neuf scénarios le 25 décembre 2026.
0.6.3 ajoute un journal local des événements MFA (migration DB 7), un écran
système-administrateur, des filtres UTC et un export CSV borné. Les cinq
correctifs du cœur restent ceux de 0.6.2 ; AuthenticationHook reste inactif.
Les contrôles PHP et MariaDB natifs, le contrôle du raccord et les 14 scénarios
fonctionnels 0.6.3 ont été confirmés sur la VM le 25 décembre 2026.
À ce stade historique (0.6.3), ILIAS 10.12 restait à qualifier.
Les accès alternatifs, l'installation sur instance vierge et l'audit de
sécurité restent à qualifier en 0.8.0. Cette version de développement
n'est pas destinée à la production.

0.7.0 conserve le runtime d'authentification et le journal 0.6.3 (DB-Version 7)
mais automatise le cycle install/upgrade/uninstall par CLI de maintenance.
Le 28 décembre 2026, la VM a confirmé mise à jour, désinstallation avec
cœur original, réinstallation avec données conservées et vérification de
l'état natif. La qualification fonctionnelle a révélé le quota partagé
incluant les succès ; attente de cinq minutes puis reprise confirmées.

0.7.1 corrige ce quota sans migration DB : verrou MariaDB par compte,
remise à zéro après validation réussie, blocage de cinq minutes à compter
du cinquième échec de la fenêtre, délai restant et événements d'audit.
Le nouveau raccord conserve la restauration de la recette 0.7.0.
Suivre le [guide 0.7.1](pilot-0.7.1.md) avant toute intervention.
Le 28 décembre 2026, les tests PHP/MariaDB natifs, la mise à jour et les
dix scénarios fonctionnels de 0.7.1 ont été confirmés sur la VM. Le contrôle
final de redémarrage a été corrigé dans l'orchestrateur (sans changement de
version du plugin) : vérification individuelle et stable des deux services.
Le contrôle corrigé (20 tests et services réels) a ensuite été validé
sur la VM. Le cycle complet spécifique à 0.7.1 reste à qualifier.

0.8.0 conserve le runtime et les cinq tables DB 7 de 0.7.1. Les cinq
correctifs 10.2 produisent les mêmes octets qu'en 0.7.1 pour un même
compte de secours et une même génération. La recette 10.12 utilise les
empreintes Git et SHA-256 propres au tag officiel v10.12 et conserve les
modifications natives de cette version. Les transactions sont liées à
la version du cœur et les versions intermédiaires sont refusées par la
maintenance et le plugin. Les restaurations sur copies des deux versions
ont passé.

Qualification par l'opérateur, les 28 et 29 décembre 2026 :

- ILIAS 10.2 : préqualification, mise à jour et contrôles fonctionnels
  0.8.0 confirmés.
- Migration de la VM 10.2 vers 10.12 : reprise du plugin 0.8.0 après
  reconstruction des artefacts ILIAS, conservation de la clé, des cinq
  tables et des cinq politiques obligatoires.
- ILIAS 10.12 : 10/10 contrôles fonctionnels confirmés, après
  resynchronisation de l'horloge de la VM ; désinstallation avec
  vérification des originaux et conservation des données ; réinstallation
  et 6/6 contrôles finaux, dont connexion sans réenrôlement des cinq
  comptes protégés et refus d'une connexion avec le seul mot de passe.

Le périmètre et les limites sont détaillés dans le
[guide 0.8.0](pilot-0.8.0.md). Cela ne constitue pas un audit de
sécurité indépendant ni une autorisation de déploiement en production.

## Objectifs

- V1 : mot de passe ILIAS + code TOTP (RFC 6238), enrôlement et récupération sécurisés.
- Appliquer le second facteur **avant** l'ouverture de la session authentifiée ILIAS.
- Privilégier le point d'extension natif `AuthenticationHook`, sans modifier le cœur si cela permet réellement d'empêcher les contournements.
- Cibler d'abord ILIAS 10.2 sur une instance de test isolée, puis qualifier les autres versions 10.x.
- Administration : activation progressive, politique MFA par population, réinitialisation contrôlée et journalisation.
- V2 envisagée : WebAuthn/FIDO2.

L'authentification OIDC relève d'une politique distincte : ne pas considérer une authentification externe comme multifacteur sans assurance vérifiée du fournisseur d'identité.

## Phase 0 — diagnostic en lecture seule

Sur le **serveur de test**, avec un compte habilité à lire les fichiers ILIAS :

```bash
git clone https://github.com/vincent-sayah/ILIAS-MFA.git
cd ILIAS-MFA
bash tools/preflight.sh /var/www/ilias
```

Le chemin en argument est à adapter à l'installation réelle. Si PHP-FPM utilise une version PHP différente du CLI par défaut, sélectionner explicitement le binaire compatible avec le serveur :

```bash
PHP_BIN=/opt/remi/php82/root/usr/bin/php bash tools/preflight.sh /var/www/ilias
```

Le diagnostic ne crée, ne supprime et ne modifie aucun fichier ni compte ILIAS et ne lit pas les secrets de configuration. Il vérifie la version ILIAS, les API d'authentification, les chemins de personnalisation, PHP CLI, les extensions nécessaires et l'état de synchronisation horaire si disponible. Il n'atteste pas que PHP-FPM utilise le même environnement que PHP CLI.

## Documentation de développement

- [Architecture et points de sécurité à qualifier](architecture.md)
- [Qualification de l’intégration MFA à la connexion ILIAS 10.2, comparaison 10.12 et gestion réversible du cœur](integration-login-10.2.md)
- [Audit en lecture seule des sources ILIAS 10.2 et 10.12](../tools/audit-auth-paths.sh)
- [Diagnostic préalable de la VM](../tools/preflight.sh)
- [Candidate 1.0.0 : intégrité, qualification et exploitation](pilot-1.0.0.md)
- [Pilote 0.9.0 : gestion collective et diagnostic](pilot-0.9.0.md)
- [Pilote 0.8.0 : compatibilité 10.2 / 10.12 et qualification](pilot-0.8.0.md)
- [Pilote 0.4.1 : enrôlement du compte local de qualification](pilot-0.4.1.md)
- [Pilote 0.7.1 : quota, tests et mise à jour](pilot-0.7.1.md)
- [Pilote 0.7.0 : cycle automatisé, sauvegarde et restauration](pilot-0.7.0.md)
- [Pilote 0.6.3 : journal d'audit, filtres, export CSV et maintenance](pilot-0.6.3.md)
- [Pilote 0.6.2 : paramètres personnels, renouvellement des codes et maintenance](pilot-0.6.2.md)
- [Pilote 0.6.1 : enrôlement individuel, récupération et maintenance](pilot-0.6.1.md)
- [Pilote 0.6.0-alpha2 : raccord individuel, qualification et restauration](pilot-0.6.0-alpha2.md)
- [Pilote 0.6.0-alpha1 : administration et politique individuelle préparatoire](pilot-0.6.0-alpha1.md)
- [Pilote 0.5.0-r1 : raccord, recette fonctionnelle et retour arrière](pilot-0.5.0.md)
- [Historique de la préparation 0.5.0 : moteur du défi et preuve de session](login-challenge-0.5.0.md)
- [Pilote 0.4.0 : gestionnaire de correctifs réversibles et qualification](pilot-0.4.0.md)
- [Pilote 0.3.0 : QR code local, mise à jour et tests](pilot-0.3.0.md)
- [Historique du pilote 0.2.1](pilot-0.2.0.md)
- [Installation et tests du prototype historique 0.1.1](installation-dev.md)

Le module TOTP utilise OTPHP et le stockage chiffré libsodium. Les tests de
la version 0.1.1 (22 contrôles) ont passé sur une VM ILIAS 10.2 avec PHP 8.3.
La version 0.2.0 ajoute les tests du pilote et une adaptation à la base du
client ILIAS. La 0.2.1 corrige le motif de validation HTML du code TOTP :
le moteur de templates ILIAS peut interpréter les accolades du quantificateur
comme une variable. Les tests fonctionnels de la 0.2.1 ont été validés sur la VM
de test le 23 décembre 2026 (enrôlement, vérification, rejeu, persistance).
La 0.3.0 ajoute le QR code PNG généré localement avec BaconQrCode et GD ;
la configuration manuelle reste disponible. La qualification de lecture par
une application Authenticator, la confirmation et le rejet du rejeu ont été
validés sur la VM ILIAS 10.2 le 24 décembre 2026 après resynchronisation NTP. Le mode de connexion
et le schéma SQL sont inchangés.

Avant le développement de l'intégration, réaliser un instantané de la VM et prévoir un compte de test distinct du compte administrateur de secours. Ne jamais publier de clés, secrets TOTP, bases de données, identifiants réels ni configuration propre à un environnement.

## Distribution publique séparée (1.1.0, candidat)

Le paquet destiné aux administrateurs est publié séparément dans [ILIAS10-MFA](https://github.com/vincent-sayah/ILIAS10-MFA). Le présent dépôt reste l'espace de développement, de tests et de documentation technique. Voir [le générateur et les contrôles du nouveau cycle Composer/PHP](public-distribution-1.1.0.md). Le nouveau cycle doit encore être qualifié sur une installation vierge ; l'ancien cycle 1.0.0 reste disponible pour restaurer les déploiements existants.

### Distribution 1.1.1 (candidat)

Le paquet public [ILIAS10-MFA](https://github.com/vincent-sayah/ILIAS10-MFA) regroupe l'espace de maintenance dans `.mfa/`, permet le cycle Composer sous le compte web non privilégié, ajoute un diagnostic de permissions non bloquant et l'onglet MFA à l'administration native de l'authentification. Voir [qualification 1.1.1](public-distribution-1.1.1.md). Installation vierge uniquement ; l'ancien cycle Python et les anciennes versions restent documentés à titre historique.

### Distribution 1.1.2 (candidat)

Le paquet public [ILIAS10-MFA](https://github.com/vincent-sayah/ILIAS10-MFA) sépare l'administration MFA en cinq sous-onglets natifs, adapte le tableau de diagnostic aux écrans étroits et fournit un script de durcissement limité aux chemins MFA/authentification. Le README public couvre l'installation de A à Z, la clé, la mise à jour depuis la 1.1.1 et la désinstallation. Les six recettes, le runtime et le schéma DB 7 sont inchangés. Voir [qualification 1.1.2](public-distribution-1.1.2.md).


### Distribution 1.1.3 (candidat)

Nouvelle opération collective de retrait de l'obligation MFA dans Gestion par rôle, avec aperçu, avertissement explicite, confirmation, révision de politique et audit transactionnel. Conservation des facteurs, codes, quotas, du runtime, des recettes et de la DB 7. Le script de durcissement identifie aussi ilServer et les processus restants. Voir [qualification 1.1.3](public-distribution-1.1.3.md).

### Distribution 1.2.0 (candidat)

Activation MFA pour tous les comptes locaux actifs, y compris root et administrateurs système. Le rôle système est disponible dans les opérations collectives. Plus d'exemption persistante après finalisation ; le compte initial ne sert qu'à installer les tables sur une installation vierge. Raccord et runtime régénérés, DB 7 et données conservées. Voir [qualification 1.2.0](public-distribution-1.2.0.md).
