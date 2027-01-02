# ILIAS MFA — historique et documentation technique

**Version stable du projet : 1.3.0 (révision 3), validée par le mainteneur le 2 janvier 2027 sur la VM ILIAS 10.12.** Le plugin `MultiFactorAuth` permet de protéger les comptes locaux d'ILIAS par application TOTP ou par code e-mail ; l'utilisateur peut activer volontairement le MFA, et l'administrateur peut imposer TOTP aux comptes sensibles.

## Où télécharger et installer ?

| Dépôt | Rôle |
|---|---|
| [ILIAS10-MFA](https://github.com/vincent-sayah/ILIAS10-MFA) | **Distribution officielle pour les administrateurs** : code à installer, guide complet depuis un ILIAS vierge, mise à jour et exploitation. |
| ILIAS-MFA (ce dépôt) | Historique, prototypes, évolutions, tests et documentation technique. Les anciens outils Python et sources de développement ne constituent pas le paquet stable. |

## Version 1.3.0

- [Dossier technique 1.3.0](docs/architecture-1.3.0.md) : principes MFA/TOTP/OTP e-mail, architecture, séquences, classes, données et sécurité.
- [Évolution et qualification 1.3.0](docs/public-distribution-1.3.0.md) : révisions, migrations, tests, périmètre et limites de qualification.
- [Sources et tests figés de la version 1.3.0](versions/1.3.0/README.md) : archive technique du code validé, pas un deuxième canal de distribution.
- [Guide d'installation complet](https://github.com/vincent-sayah/ILIAS10-MFA/blob/main/README.md) : suivre exclusivement le dépôt administrateur pour installer.

Le code de la révision 3 est celui validé sur la VM (commit [`fcbbf13`](https://github.com/vincent-sayah/ILIAS10-MFA/commit/fcbbf138b8982961955523547dccb873b018fe2e)). La DB-Version native est 11. Les recettes 10.2 et 10.12 sont prévues ; la qualification fonctionnelle de la 1.3.0 est confirmée sur 10.12, pas une certification générale ni un audit externe. L'installation vierge de cette révision et 10.2 doivent encore être rejouées en environnement de recette.

## Historique des versions

| Version | Évolution | Dossier |
|---|---|---|
| **1.3.0** | TOTP/e-mail, activation volontaire, changement de méthode, restriction TOTP, écran DSFR | [Évolution et validation](docs/public-distribution-1.3.0.md) |
| 1.2.0 | Tous les comptes locaux, y compris les administrateurs et le compte ILIAS root ; suppression de l'exemption après finalisation | [1.2.0](docs/public-distribution-1.2.0.md) |
| 1.1.3 | Retrait collectif de l'obligation par rôle avec aperçu et audit | [1.1.3](docs/public-distribution-1.1.3.md) |
| 1.1.2 | Sous-onglets administratifs, diagnostic et durcissement des permissions | [1.1.2](docs/public-distribution-1.1.2.md) |
| 1.1.1 | Maintenance `.mfa/`, Composer sous compte web, onglet natif MFA | [1.1.1](docs/public-distribution-1.1.1.md) |
| 1.1.0 | Distribution publique séparée, cycle Composer/PHP | [1.1.0](docs/public-distribution-1.1.0.md) |
| 1.0.0 | Inventaire d'intégrité et diagnostic HTTPS | [1.0.0](docs/pilot-1.0.0.md) |
| 0.9.0 | Tableau de bord et actions ponctuelles par rôle ILIAS | [0.9.0](docs/pilot-0.9.0.md) |
| 0.8.0 | Recettes natives 10.2 et 10.12 | [0.8.0](docs/pilot-0.8.0.md) |
| 0.7.1 | Quota SQL par utilisateur, blocage et réarmement après succès | [0.7.1](docs/pilot-0.7.1.md) |
| 0.7.0 | Automatisation du cycle de vie | [0.7.0](docs/pilot-0.7.0.md) |
| 0.6.3 | Journal d'audit | [0.6.3](docs/pilot-0.6.3.md) |
| 0.6.2 | Paramètres personnels, renouvellement des codes | [0.6.2](docs/pilot-0.6.2.md) |
| 0.6.1 | Enrôlement individuel et récupération | [0.6.1](docs/pilot-0.6.1.md) |
| 0.6.0 | Politique individuelle et raccord multi-utilisateurs | [alpha1](docs/pilot-0.6.0-alpha1.md), [alpha2](docs/pilot-0.6.0-alpha2.md) |
| 0.5.0 | Défi avant session authentifiée et preuve de session | [moteur](docs/login-challenge-0.5.0.md), [pilote](docs/pilot-0.5.0.md) |
| 0.4.0–0.4.1 | Correctifs réversibles, enrôlement de qualification | [0.4.0](docs/pilot-0.4.0.md), [0.4.1](docs/pilot-0.4.1.md) |
| 0.2.0–0.3.0 | Développement TOTP, QR local et premier pilote | [0.2.0](docs/pilot-0.2.0.md), [0.3.0](docs/pilot-0.3.0.md) |

## Archive de la phase de développement

- [Ancien README et historique détaillé jusqu'à 1.2.0](docs/historique-jusqua-1.2.0.md).
- [Analyse initiale de l'architecture](docs/architecture.md), [étude du raccord natif ILIAS 10.2/10.12](docs/integration-login-10.2.md) et [guide du prototype](docs/installation-dev.md).
- `plugin/`, `src/`, `tools/`, `tests/` et `distribution/` à la racine restent les sources et outils historiques des phases de développement. Les fichiers de la version stable 1.3.0 sont isolés dans `versions/1.3.0/` pour ne pas altérer les anciens tests ou générateurs. Pour installer, utiliser [ILIAS10-MFA](https://github.com/vincent-sayah/ILIAS10-MFA).

Ne jamais publier de clé maîtresse, secret TOTP, QR d'enrôlement, code de récupération, mot de passe, copie de base de données ou configuration d'un environnement réel.
