# Dossier technique — MultiFactorAuth pour ILIAS 10, version stable 1.3.0

Date de référence : 2 janvier 2027 · révision 3 · plugin `mfa10` · DB-Version 11. Code auditable : [archive 1.3.0](../versions/1.3.0/README.md). [Qualification et évolution](public-distribution-1.3.0.md). [Guide d'installation administrateur](https://github.com/vincent-sayah/ILIAS10-MFA).

## 1. Qu'est-ce que le MFA ?

L'authentification multifacteur (MFA, Multi-Factor Authentication) vérifie une identité en combinant des facteurs de catégories différentes : connaissance (mot de passe), possession (par exemple un appareil d'authentification) ou inhérence (par exemple une biométrie). L'authentification à deux facteurs est un cas de MFA. Deux mots de passe ne constituent pas deux catégories distinctes.

ILIAS contrôle toujours le mot de passe avec sa propre authentification locale. Si l'utilisateur est soumis à une politique MFA, le plugin demande ensuite une preuve supplémentaire avant de finaliser la connexion. Le mot de passe seul ne suffit plus. L'utilisateur n'est pas obligé d'utiliser Internet sur son téléphone pour le TOTP ; la méthode e-mail exige en revanche un accès à sa boîte de messagerie.

```mermaid
flowchart LR
    A[Identifiant et mot de passe] --> B{Mot de passe valide ?}
    B -- Non --> C[Connexion refusée]
    B -- Oui --> D{MFA exigé ?}
    D -- Non --> E[Session ILIAS native]
    D -- Oui --> F[Défi MFA temporaire]
    F --> G{Preuve valide et non rejouée ?}
    G -- Non --> H[Refus ou temporisation]
    G -- Oui --> E
```

### 1.1. Application TOTP : RFC 6238

Le [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238.html), publié en 2011 par l'IETF à titre informatif, décrit TOTP (*Time-Based One-Time Password*), extension temporelle de HOTP ([RFC 4226](https://www.rfc-editor.org/rfc/rfc4226.html)). Le serveur et l'application partagent un secret aléatoire : au lieu de le transmettre à chaque connexion, chacun calcule indépendamment un mot de passe à usage unique à partir du secret et du temps courant.

Le calcul conceptuel est `TOTP = HOTP(K, T)`, avec le compteur `T = floor((UnixTime - T0) / X)`. `K` désigne le secret, `T0` l'origine du temps (0 par défaut), `X` le pas de temps. Dans ce plugin, `X = 30 secondes`, HMAC-SHA-1 et six chiffres (OTPHP). HOTP applique HMAC au compteur, une troncature dynamique puis un modulo 10^6. Le code est représenté sur six chiffres, y compris les zéros initiaux. La clé secrète est constituée de 20 octets aléatoires encodés en Base32 non rembourré ; elle n'est pas le code à six chiffres.

```mermaid
flowchart TB
    A[Enrôlement : ILIAS génère un secret K] --> B[QR code local ou clé manuelle]
    B --> C[Application du téléphone enregistre K]
    A --> D[ILIAS conserve K chiffré]
    C --> E[Calcul TOTP : K et heure du téléphone]
    D --> F[Calcul TOTP : K et heure du serveur]
    E --> G[Utilisateur saisit le code dans ILIAS]
    F --> H{Code correspondant et compteur non utilisé ?}
    G --> H
    H -- Oui --> I[Consommation atomique et connexion]
    H -- Non --> J[Refus]
```

Le QR code encode une URI de configuration `otpauth://` contenant le secret. Il est donc confidentiel, au même titre que la clé manuelle ; il ne représente pas un code de connexion. Il est généré localement (BaconQrCode/GD), sans transmission à un service QR tiers. Le serveur stocke le secret chiffré avec libsodium XChaCha20-Poly1305 et une clé maîtresse binaire de 32 octets hors webroot, liée au contexte d'instance et utilisateur. Pour tolérer un faible décalage d'horloge, `TotpService` examine le compteur courant et les deux compteurs adjacents (±1 pas). Le dernier compteur accepté est conservé et l'adaptateur SQL impose une mise à jour atomique : une nouvelle preuve doit correspondre à un compteur supérieur. La synchronisation NTP est donc importante.

Le téléphone peut utiliser une application compatible TOTP (par exemple Google Authenticator, Microsoft Authenticator, 2FAS ou Aegis selon le système). Le TOTP est recommandé pour les comptes à privilèges, mais il n'est pas résistant au phishing : un utilisateur peut être trompé et transmettre un code à un faux site. HTTPS et les politiques de sécurité restent essentiels.

### 1.2. Code e-mail : OTP aléatoire, distinct de TOTP

Ce code n'utilise pas RFC 6238 : il est généré par `random_int(0,999999)` et formaté sur six chiffres. Le serveur le transmet à l'adresse **déjà enregistrée** du compte via les paramètres SMTP ILIAS. Aucun destinataire arbitraire n'est accepté depuis le formulaire. Le code doit être entré au cours du même parcours ; il expire au plus tard après 300 secondes (ou plus tôt à l'expiration du défi), et il est consommé une seule fois.

```mermaid
sequenceDiagram
    participant U as Utilisateur
    participant I as ILIAS / MFA
    participant M as Relais SMTP TLS
    participant B as Boîte e-mail
    U->>I: Mot de passe puis choix e-mail
    I->>I: Génère OTP et réserve son empreinte liée au défi
    I->>M: Envoie le code par TLS vérifié
    M->>B: Remise du message
    U->>B: Consulte sa messagerie
    U->>I: Saisit le code à six chiffres
    I->>I: Contrôle contexte, délai, livraison et consommation SQL
    I-->>U: Connexion seulement si tous les contrôles sont valides
```

`EmailOtp` dérive une clé dédiée par HKDF-SHA-256 à partir de la clé maîtresse, puis calcule des HMAC pour la liaison d'adresse, le défi et la preuve (code, nonce aléatoire et dates). Le code en clair n'est conservé ni en base, ni dans le journal applicatif ; il est nécessaire temporairement pour le message SMTP. `EmailOtpStore` réserve l'envoi avant SMTP et enregistre la livraison seulement si la réponse correspond toujours au même état. Un échec ne permet pas de valider le défi et conserve le délai de renvoi de 60 s. Une seule ligne existe par compte pour tous les parcours/sessions ; un nouvel envoi remplace l'ancien, le succès efface l'empreinte, la consommation compare et modifie en une opération SQL conditionnelle. Le serveur SMTP est joint via PHPMailer avec TLS (`tls` ou `ssl`) et chaîne/nom de certificat vérifiés, sans debug ou fallback `mail()`. L'adresse associée est liée au facteur enregistré ; une modification de cette adresse exige une réinitialisation administrative contrôlée.

La méthode e-mail est moins protectrice : elle dépend d'un autre système d'authentification et des intermédiaires de messagerie. Le [NIST SP 800-63B-4, section 3.1.3.1](https://pages.nist.gov/800-63-4/sp800-63b.html#out-of-band-authenticators) n'admet pas l'e-mail comme canal d'authentification hors bande. Le code e-mail n'est donc pas à présenter comme MFA forte au sens de ce référentiel. TOTP et e-mail ne sont pas phishing-resistant. Les comptes sensibles peuvent être limités à TOTP.

## 2. Fonctionnement dans ILIAS

### 2.1. Périmètre et raccordement natif

`MultiFactorAuth/plugin.php` enregistre l'id `mfa10`, version 1.3.0, plage ILIAS 10.2–10.12. Malgré cette plage de métadonnées, le gestionnaire n'accepte **que** 10.2 et 10.12 officielles (version exacte et empreintes des fichiers), en mono-client, MariaDB/InnoDB locale, authentification locale. Le point d'extension AuthenticationHook seul ne permet pas de garantir toute la chaîne de connexion souhaitée ; six raccords contrôlés sont appliqués par maintenance CLI, sans patch manuel.

| Fichier natif (dans `components/ILIAS/`) | Rôle du raccord |
|---|---|
| `Authentication/classes/Provider/class.ilAuthProviderDatabase.php` | Après vérification du mot de passe local, initier le défi au lieu d'émettre immédiatement l'authentification lorsque la politique l'exige. |
| `Authentication/classes/Frontend/class.ilAuthFrontend.php` | Contrôler la finalisation de l'authentification et la preuve MFA. |
| `Authentication/classes/class.ilAuthSession.php` | Contrôler le maintien de la session native et la preuve liée à cette session. |
| `Init/classes/class.ilStartUpGUI.php` | Rendre le défi de connexion, le choix TOTP/e-mail et les étapes d'enrôlement. |
| `User/classes/Settings/class.ilPersonalSettingsGUI.php` | Ajouter l'onglet personnel MFA ; activation, renouvellement et changement de méthode. |
| `Authentication/classes/class.ilObjAuthSettingsGUI.php` | Insérer la gestion administrative dans l'interface d'authentification ILIAS. |

Le gestionnaire `maintenance/manage.php` supporte `prepare`, `restore`, `status`. `core.php` vérifie les chemins, les empreintes exactes Git/SHA-256 du cœur, les dépendances, le périmètre et le journal ; il crée la copie du runtime, le manifeste et les sauvegardes sous `.mfa/`. `native.php` utilise les API de cycle de vie ILIAS en contexte CLI, compte web non-root (contrôles et migration 1.2.0 → 1.3.0). `recipes.json` contient les recettes de raccord. `harden-permissions.sh` renforce les propriétaires et modes sur un périmètre borné. Le plugin bloque une désinstallation tant que la restauration du cœur n'est pas vérifiée.

```mermaid
flowchart TD
    Browser[Utilisateur / navigateur] --> Start[StartUpGUI et fournisseur local ILIAS]
    Start --> Bridge[ilMfa61Bridge : runtime de connexion]
    Bridge --> Domain[Classes IliasMfa : défi, politique, facteurs]
    Domain --> DB[(MariaDB : 6 tables MFA)]
    Domain --> Key[Clé maîtresse hors webroot]
    Domain --> SMTP[SMTP ILIAS TLS si e-mail]
    Bridge --> Native[Frontend et session native : preuve contrôlée]
    Browser --> Pers[Paramètres personnels / ilMfa62Personal]
    Pers --> Domain
    Browser --> Admin[Administration ILIAS / ilMfa10AdminGUI]
    Admin --> Domain
    Maint[Maintenance CLI] --> Runtime[.mfa/runtime et journal d'intégrité]
    Runtime --> Bridge
    Runtime --> Pers
```

La préparation initiale sur une installation vierge utilise le compte système d'installation temporaire, pour que l'administrateur crée les tables natives et active le plugin. Le compte n'est pas une exemption d'exploitation. La seconde préparation (après restauration du cœur) exige l'état natif actif DB 11 et produit la sentinelle `0`, qui ne correspond pas à un compte authentifiable. La configuration des politiques et l'activation personnelle sont bloquées avant finalisation. Une erreur de lecture/intégrité de la politique ou d'un facteur doit conduire au refus, pas à une authentification de secours par mot de passe seul.

### 2.2. Parcours utilisateur et politiques

L'utilisateur non soumis à une obligation administrative peut activer le MFA en prouvant son mot de passe dans ses paramètres personnels. Une politique explicite autorise le nouvel enrôlement ; lors de la reconnexion, l'écran présente TOTP et e-mail si disponible. Si un facteur est déjà conservé, la réactivation demande la preuve du facteur existant ; elle ne permet pas de le remplacer silencieusement. Lors d'un changement de méthode, le mot de passe, le facteur précédent et le nouveau facteur sont contrôlés, dans le contexte de la session et de l'utilisateur. En cas d'échec, l'ancien facteur reste enregistré ; une réussite renouvelle les codes de récupération et invalide les anciennes preuves de session.

Une politique administrative peut exiger le MFA, autoriser l'enrôlement/réinitialiser le facteur ou imposer TOTP. La préférence utilisateur ne peut pas contourner ces restrictions. La révocation du facteur e-mail pour imposer TOTP nécessite contrôle d'identité côté administrateur. Les décisions collectives par rôle affectent les membres actuels via des politiques individuelles auditées ; elles ne s'héritent pas automatiquement. Les modifications de politique utilisent une révision aléatoire et des mises à jour conditionnelles. Le quota d'essais est commun aux sessions et aux parcours du même utilisateur ; cinq échecs entraînent une temporisation de cinq minutes, puis reprise. Une validation réussie remet le quota à zéro. L'utilisateur dispose de huit codes de récupération à usage unique dont seules des empreintes à clé sont conservées ; les renouveler invalide les anciens.

## 3. Inventaire des classes et responsabilités

Les chemins correspondent à `versions/1.3.0/MultiFactorAuth/` dans cette archive. Les classes dans `src/` utilisent l'espace de noms `IliasMfa`. Le runtime généré charge des copies contrôlées des classes utiles ; certains composants hérités des pilotes demeurent livrés, sans être l'interface native actuelle.

### 3.1. Présentation et adaptation ILIAS (`classes/`)

| Classe | Rôle |
|---|---|
| `ilMultiFactorAuthPlugin` | Plugin AuthenticationHook, état de configuration/intégrité, contrôles du cycle d'installation, mise à jour et désinstallation. |
| `ilMultiFactorAuthConfigGUI` | Point d'entrée configuration native du plugin. |
| `ilMfa10AdminGUI` | Interface administrative, navigation et traitement des actions MFA avec contrôle des droits et formulaire. |
| `ilMfa10PolicyAdmin` | Accès aux comptes locaux et à la gestion individuelle de la politique. |
| `ilMfa10RoleAdmin` | Vue d'aperçu et confirmation des opérations ponctuelles sur les membres d'un rôle. |
| `ilMfa10AuditAdmin` | Vue du journal, filtres, export borné et contrôles de requête. |
| `ilMfa10SecurityDiagnostic` | Diagnostic des fichiers, intégrité, permissions et état de sécurité dans l'administration. |
| `ilMfa10FactorStore` | Adaptation SQL du contrat `FactorStore` à `ilDBInterface`, lecture/enregistrement/consommation atomique du compteur TOTP. |

### 3.2. Domaine MFA (`src/`)

| Classe/interface | Rôle |
|---|---|
| `TotpService` | Secret, URI, calcul et contrôle du TOTP/compteur (OTPHP). |
| `SecretCipher` | Chiffrement authentifié du secret de facteur, liaison au client/compte. |
| `ProvisioningQr` | Génération locale du PNG contenant l'URI de provisionnement. |
| `RecoveryCodes` | Création de codes de secours à forte entropie et empreintes à clé. |
| `FactorStore` | Contrat de persistance et consommation des facteurs ; implémenté par `ilMfa10FactorStore`. |
| `EnrollmentStore` | Transactions de politique, autorisation/enrôlement, récupération, renouvellement, activation personnelle et remplacement TOTP/e-mail ; contrôle `totp_only`. |
| `SqlUserPolicyStore` | Lecture et mise à jour conditionnelle de politique individuelle. |
| `RolePolicyStore` | Application collective ponctuelle des politiques et audit dans la même transaction. |
| `AuditStore` | Enregistrement et lecture filtrée des événements MFA (vocabulaire fixe sans secrets). |
| `LoginContext` | Contexte déterminé par le serveur (client, compte, session, génération et révision). |
| `LoginChallenge061` | Machine d'état du défi préalable à l'authentification, durée cinq minutes, CSRF, essais. |
| `LoginChallenge` | Variante historique du moteur de défi, conservée dans les sources. |
| `LoginSessionProof` | Preuve émise après validation du défi et contrôles natifs, liée à l'identifiant de session régénéré. |
| `SqlChallengeStore` | Réservation/remplacement du défi d'un compte, liaison à la session et bail SQL atomique. |
| `LoginAttemptLimiter` | Contrat de réservation atomique des essais. |
| `SqlLoginAttemptLimiter` | Implémentation SQL historique de fenêtre d'essais fixe. |
| `SqlAttemptGate071` | Garde SQL/MariaDB utilisée pour coordonner les essais par compte et réarmer après validation réussie. |
| `PersonalAction` | État à usage unique des actions personnelles, vérifications d'éligibilité opt-in, motif HTML des codes. |
| `EmailOtp` | Génération et liaison cryptographique des OTP e-mail, expiration et validation d'adresse. |
| `EmailOtpStore` | Réservation d'envoi et consommation SQL conditionnelle, temporisation de renvoi. |
| `IliasSmtpMailer` | Reprise des paramètres SMTP natifs et envoi avec PHPMailer/TLS. |
| `MethodChoiceView` | Rendu FR/EN de l'écran d'enrôlement, TOTP recommandé et e-mail disponible selon politique. Ne décide pas des droits : POST/CSRF d'origine inchangés. |
| `PilotTarget`, `PilotEnrollment` | Composants historiques de sélection et enrôlement du compte pilote ; ne constituent pas la politique d'authentification native actuelle. |

`maintenance/runtime/bridge.php.txt` (classe `ilMfa61Bridge`) relie le fournisseur/front-end natif aux services du domaine ; `personal.php.txt` (`ilMfa62Personal`) relie le domaine aux paramètres personnels. `css/mfa-enrollment.css` adapte la présentation au DSFR et aux écrans étroits, sans requêtes externes. Le code installé du runtime et ses copies sont vérifiés par un inventaire SHA-256. Les dépendances directes de Composer sont OTPHP, BaconQrCode et dasprid/enum ; PHPMailer provient d'ILIAS. `vendor/mfa-otp-bootstrap.php` raccorde les dépendances au code local.

## 4. Base de données : six tables dans la base du client ILIAS

Il n'est pas créé de deuxième base. Le script `MultiFactorAuth/sql/dbupdate.php` contient 11 étapes de migration SQL native ; cinq tables étaient déjà présentes en 1.2.0, une sixième est ajoutée en 1.3.0. Les noms ci-dessous utilisent le préfixe réel `auth_authhk_mfa10_`. Toutes les tables sont InnoDB. Les relations sont **logiques** sur `usr_id` (et `actor_id`/`changed_by`) : le script n'ajoute pas de contrainte `FOREIGN KEY` vers `usr_data`. Les écritures et les garanties d'intégrité relèvent des contrôles applicatifs et SQL.

| Table (suffixe) | Clé et principaux champs | Rôle |
|---|---|---|
| `totp` | `usr_id` PK, `ciphertext`, `last_counter`, `enrolled_at`, `recovery_hashes`, `factor_method`, `email_binding` | Registre unique du facteur d'un compte, TOTP ou e-mail. Pour TOTP : secret chiffré et dernier compteur ; pour e-mail : méthode et empreinte de liaison de l'adresse. Codes de secours à clé. |
| `policy` | `usr_id` PK, `mfa_required`, `setup_allowed`, `revision`, `changed_at`, `changed_by`, `totp_only` | Décision individuelle, autorisation d'enrôlement, restriction TOTP, révision et origine de modification. |
| `login_chal` | `usr_id` PK, `session_binding`, `lease`, `state_blob` | État éphémère d'un défi, associé à une session et à un bail ; ne stocke pas le mot de passe. |
| `login_attempt` | `usr_id` PK, `window_start`, `attempts` | Quota SQL par utilisateur, commun à ses sessions. |
| `email_otp` | `usr_id` PK, `sent_at`, `expires_at`, `binding`, `nonce`, `digest`, `delivered` | État OTP e-mail et renvoi ; code non stocké en clair, preuve liée au défi, livraison, expiration, consommation. |
| `audit` | `audit_id` PK auto-incrémentée, `occurred_at`, `event`, `usr_id`, `actor_id` + index temps/compte/événement | Événements opérationnels MFA ; plusieurs lignes par compte, sans données secrètes. |

```mermaid
erDiagram
    USR_DATA ||--o| MFA_FACTOR : "usr_id"
    USR_DATA ||--o| MFA_POLICY : "usr_id"
    USR_DATA ||--o| MFA_LOGIN_CHAL : "usr_id"
    USR_DATA ||--o| MFA_LOGIN_ATTEMPT : "usr_id"
    USR_DATA ||--o| MFA_EMAIL_OTP : "usr_id"
    USR_DATA ||--o{ MFA_AUDIT : "usr_id logique"
    USR_DATA ||--o{ MFA_AUDIT : "actor_id logique"
    USR_DATA {
        int usr_id PK
        string login
        string email
    }
    MFA_FACTOR {
        int usr_id PK
        string ciphertext
        bigint last_counter
        string recovery_hashes
        string factor_method
        string email_binding
    }
    MFA_POLICY {
        int usr_id PK
        int mfa_required
        int setup_allowed
        int totp_only
        string revision
    }
    MFA_LOGIN_CHAL {
        int usr_id PK
        string session_binding
        string lease
        string state_blob
    }
    MFA_LOGIN_ATTEMPT {
        int usr_id PK
        bigint window_start
        int attempts
    }
    MFA_EMAIL_OTP {
        int usr_id PK
        bigint sent_at
        bigint expires_at
        string binding
        string nonce
        string digest
        int delivered
    }
    MFA_AUDIT {
        bigint audit_id PK
        bigint occurred_at
        string event
        int usr_id
        int actor_id
    }
```

Le diagramme montre les cardinalités pour un compte ILIAS existant : 0 ou 1 ligne dans les cinq tables à clé utilisateur, 0 à n événements d'audit. Les événements système peuvent utiliser un acteur sentinelle ; les liens d'audit ne sont pas des contraintes référentielles. Les relations entre politique, facteur, défi, quota et OTP s'effectuent par le même `usr_id`, dans la base dédiée au client. Les modifications concomitantes sont gérées par transactions/verrous/compare-and-set selon les opérations. L'invariant de persistance est vérifié lors de la préparation ; les métadonnées d'ILIAS ne sont pas modifiées directement par SQL manuel.

## 5. Sécurité opérationnelle et limites

- Conserver les fichiers `.mfa/transaction`, `.mfa/archives` et la clé `/etc/ilias-mfa/master.key` hors du webroot et sauvegardés ; protéger les accès shell et DBA. Ne jamais journaliser ou partager des QR, codes OTP, codes de secours ou secrets.
- Installer en accès restreint, vérifier l'intégrité, finaliser sans exemption, durcir les permissions. Une restauration avant mise à jour du cœur passe par le gestionnaire actif ; ne jamais écraser des patchs avec une recette de version différente.
- Le TOTP dépend de l'heure, l'e-mail d'un SMTP TLS et d'une boîte accessible. L'e-mail est désactivé comme choix si la configuration ou politique l'interdit ; il ne sert pas de secours automatique à un facteur TOTP.
- Il ne s'agit pas d'une certification de sécurité. Périmètre validé par le mainteneur : VM ILIAS 10.12, local, mono-client. Les versions intermédiaires, systèmes externes d'identité et multi-client ne sont pas qualifiés. Voir [résultats de qualification](public-distribution-1.3.0.md) pour les tests effectivement réalisés et ceux restant à conduire.
