# ILIAS MFA — MultiFactorAuth

Projet de plugin d'authentification multifacteur pour ILIAS 10, destiné aux comptes locaux et utilisable sans accès à Internet.

**Statut : 0.6.2, qualification fonctionnelle réussie sur la VM ILIAS 10.2 mono-client (25 décembre 2026).**
La recette mono-compte 0.5.0-r1 a passé neuf scénarios, alpha2 onze tests
multi-utilisateurs, puis 0.6.1 quinze scénarios fonctionnels d'enrôlement
et récupération le 24 décembre 2026.
0.6.2 ajoute la consultation du statut, l'activation volontaire pour un
compte sans politique et le renouvellement des codes de récupération
avec mot de passe et TOTP. Les quatre correctifs de connexion antérieurs
restent identiques ; un cinquième correctif réversible permet l'onglet
personnel. DB-Version 6 inchangée. AuthenticationHook reste inactif.
Les contrôles PHP et MariaDB ont réussi sur la VM ; les neuf scénarios
fonctionnels de la version 0.6.2 ont été déclarés réussis par l'opérateur.
ILIAS 10.12, les accès alternatifs, le cycle complet d'installation et
de désinstallation et l'audit de sécurité restent à qualifier. Cette
version de développement n'est pas destinée à la production.
Suivre le guide 0.6.2 avant toute intervention.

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

- [Architecture et points de sécurité à qualifier](docs/architecture.md)
- [Qualification de l’intégration MFA à la connexion ILIAS 10.2, comparaison 10.12 et gestion réversible du cœur](docs/integration-login-10.2.md)
- [Audit en lecture seule des sources ILIAS 10.2 et 10.12](tools/audit-auth-paths.sh)
- [Diagnostic préalable de la VM](tools/preflight.sh)
- [Pilote 0.4.1 : enrôlement du compte local de qualification](docs/pilot-0.4.1.md)
- [Pilote 0.6.2 : paramètres personnels, renouvellement des codes et maintenance](docs/pilot-0.6.2.md)
- [Pilote 0.6.1 : enrôlement individuel, récupération et maintenance](docs/pilot-0.6.1.md)
- [Pilote 0.6.0-alpha2 : raccord individuel, qualification et restauration](docs/pilot-0.6.0-alpha2.md)
- [Pilote 0.6.0-alpha1 : administration et politique individuelle préparatoire](docs/pilot-0.6.0-alpha1.md)
- [Pilote 0.5.0-r1 : raccord, recette fonctionnelle et retour arrière](docs/pilot-0.5.0.md)
- [Historique de la préparation 0.5.0 : moteur du défi et preuve de session](docs/login-challenge-0.5.0.md)
- [Pilote 0.4.0 : gestionnaire de correctifs réversibles et qualification](docs/pilot-0.4.0.md)
- [Pilote 0.3.0 : QR code local, mise à jour et tests](docs/pilot-0.3.0.md)
- [Historique du pilote 0.2.1](docs/pilot-0.2.0.md)
- [Installation et tests du prototype historique 0.1.1](docs/installation-dev.md)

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
