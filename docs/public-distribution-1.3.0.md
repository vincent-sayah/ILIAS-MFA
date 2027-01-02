# Distribution publique 1.3.0 — historique, migration et validation

**Statut : stable du projet**, décision du mainteneur le 2 janvier 2027 après validation sur une VM ILIAS 10.12, mono-client, authentification locale. DB-Version 11. Le dépôt administrateur est [ILIAS10-MFA](https://github.com/vincent-sayah/ILIAS10-MFA). Ce document conserve la traçabilité, pas un guide parallèle d'installation.

## Évolutions depuis 1.2.0

| Révision | Changements |
|---|---|
| 1.3.0 initiale | Choix TOTP/e-mail à l'enrôlement, OTP e-mail à usage unique et SMTP TLS, changement de méthode avec ancien/nouveau facteur, restriction TOTP imposable à un compte sensible, quatre migrations SQL. |
| Révision 2 | Activation volontaire par l'utilisateur sans obligation administrative, y compris réactivation d'un facteur conservé ; validation du mot de passe et de la révision. Correction du motif HTML des codes à six chiffres (pas de quantificateur entre accolades interprétable par le moteur de templates ILIAS). Tests supplémentaires (`6abb3ca`, puis `7e9095f`, correction du chargement des classes de test). |
| Révision 3 | Présentation du choix en deux cartes accessibles, exemples d'applications Android/iOS, principes TOTP et e-mail ; CSS local adapté aux variables DSFR clair/sombre et affichage responsive. `MethodChoiceView` n'autorise aucun nouveau parcours : mêmes champs POST, jeton CSRF, décisions de politique et contrôles natifs. Deux commits documentaires/de code `a905c5a`, `fcbbf13`. |

La version native reste `1.3.0` dans les trois révisions. La révision 3 n'a changé ni les dépendances, ni la migration SQL, ni les services OTP, ni les contrôles du changement de méthode. Seul le raccord de présentation dans `class.ilStartUpGUI.php` a changé, pour les deux versions ILIAS prévues ; `core.php` et le bridge chargent le nouveau composant de présentation. Le code distribué de référence est [fcbbf13](https://github.com/vincent-sayah/ILIAS10-MFA/commit/fcbbf138b8982961955523547dccb873b018fe2e).

## Données et maintenance

Migration native 7 → 11 :

| Étape | Modification |
|---|---|
| 8 | `auth_authhk_mfa10_totp.factor_method` (`totp` par défaut, ou `email`) |
| 9 | `auth_authhk_mfa10_totp.email_binding` (empreinte HMAC de l'adresse) |
| 10 | `auth_authhk_mfa10_policy.totp_only` (restriction TOTP, défaut 0) |
| 11 | `auth_authhk_mfa10_email_otp` (état d'un code envoyé par utilisateur) |

Les cinq tables antérieures, les secrets TOTP chiffrés, les facteurs, les codes de récupération et le journal sont conservés ; la clé maîtresse n'est pas recréée. Un nouveau runtime invalide les preuves de session liées à l'ancienne génération. La maintenance 1.3.0 `prepare` accepte une 1.2.0 active DB 7 ou une 1.3.0 active DB 11, ou un état neuf découvert et sans table. Le remplacement nécessite d'abord la restauration des six originaux via le gestionnaire qui les avait appliqués. La migration 1.2.0 → 1.3.0 est exécutée par le cycle natif en CLI avant ouverture HTTP. Aucun changement de DB-Version entre les révisions 1, 2 et 3.

## Qualification du 2 janvier 2027

Résultats observés ou rapportés dans les échanges avec le mainteneur :

| Contrôle | Statut / preuve |
|---|---|
| Dépendances et syntaxe PHP, tests `test-email-otp.php` | Réussis sur VM ; Assertions OTP e-mail (doublure de base). |
| Migration 1.2.0 → 1.3.0, DB 7 → 11 | Réussie sur ILIAS 10.12 ; trois facteurs TOTP conservés, selon le compte rendu de migration. |
| SMTP de laboratoire | Mailpit STARTTLS, CA locale reconstruite et importée ; `openssl verify` OK, curl a vérifié la chaîne et le nom/IP du certificat et reçu SMTP `250` après DATA. Enrôlement/connexion e-mail fonctionnels selon le mainteneur. |
| Révision 2 | `lint-and-unit.sh` réussi au commit `7e9095f` ; activation volontaire et correction de formulaire validées par le mainteneur. |
| Révision 3 | Checkout `fcbbf13`, `lint-and-unit.sh` réussi (syntaxe et trois suites unitaires). Vérification des champs POST, CSRF, actions autorisées, absence de ressources externes, traductions, échappement, masquage du choix e-mail quand interdit. |
| Raccords 10.2 / 10.12 | Comparaisons des recettes aux origines officielles lors de la construction ; modification de présentation isolée et comparée sur copies des deux versions. |
| Déploiement révision 3 sur 10.12 | Restauration officielle avec ancien gestionnaire, rebuild natif, six fichiers `patched`, inventaire runtime vérifié, aucune exemption de compte. Le durcissement avait refusé `ilserver` en état `failed` ; la procédure documente maintenant le diagnostic, l'arrêt et la réinitialisation de cet état si approprié. |
| Décision finale | Le mainteneur a déclaré la version stable après essais de la révision 3 sur sa VM. |

Les tests PHP unitaires avec doublure de base ne prouvent pas la concurrence MariaDB réelle ni la résistance à toutes les attaques. L'environnement de développement n'a pas exécuté les tests PHP ni affiché le rendu réel dans un navigateur local lors de la création de la révision 3 ; les résultats PHP viennent de la VM. L'approbation du mainteneur valide l'usage de la version dans son périmètre, pas toutes les combinaisons de plateformes et politiques.

### Recette à rejouer avant une nouvelle exploitation

- Nouvelle installation complète, finalisation sans compte exempté, sauvegarde/restauration/désinstallation sur une VM isolée ; rejouer spécifiquement sur 10.2 et 10.12 exacts.
- Connexions TOTP existantes, nouveau TOTP QR/manuelle, nouveau e-mail ; OTP invalide, expiré et consommé, renvoi 60 s, seconde session, panne SMTP, certificat invalide ; contrôle des journaux.
- Activation personnelle sur compte sans politique et désactivé avec facteur conservé ; changement dans les deux sens et refus si ancien facteur ou nouveau code incorrect, CSRF invalide, abandon ; politique TOTP seule et impossibilité de la contourner ; changement d'adresse e-mail contrôlé.
- Quota par compte et validation en concurrence réelle MariaDB, invalidation de session après modification de politique ; vérification des comptes privilégiés, codes de récupération, audit et parcours alternatifs non autorisés.
- Test visuel et accessibilité clavier sur DSFR clair/sombre, écran étroit, langue française et anglaise ; revue de sécurité indépendante.

La procédure neuve, la qualification 1.3.0 sur 10.2 et la revue indépendante ne sont pas déclarées acquises. Voir [architecture 1.3.0](architecture-1.3.0.md) et [installation administrateur](https://github.com/vincent-sayah/ILIAS10-MFA).
