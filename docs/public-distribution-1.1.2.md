# Distribution 1.1.2 – qualification interface / permissions

Évolution du paquet 1.1.1, sans modification des six recettes officielles, du runtime, des classes métier `src/` ni du schéma SQL 7. Le marqueur et le format du journal `mfa-php-111` restent intentionnellement inchangés. Le seul chemin d'upgrade direct autorisé est la 1.1.1 activée, avec vérification du raccord et DB 7 ; les nouvelles installations suivent le cycle Composer/PHP habituel, sans Python sur le serveur.

## Interface
- Cinq sous-onglets `ilTabsGUI` sur les deux routes : Diagnostic sécurité, Tableau de bord MFA (par défaut), Gestion des utilisateurs, Gestion par rôle, Journal d'audit.
- Paramètre `mfa_section` à liste fermée (GET de navigation ; POST uniquement dans une section correspondant à la famille d'opérations). Les anciens gardes RBAC, contrôles CSRF, révision, identité, session et confirmations restent en place. Le tableau de bord est en lecture seule ; les compteurs ont été retirés de la page rôles.
- Diagnostic : table fixe avec retour à la ligne des chemins longs, repli en lignes empilées à petite largeur et en-têtes accessibles, stylesheet limité au diagnostic, script de résolution visible avant la liste.
- Le script shell n'est jamais exécuté depuis HTTP. Vérification sans modification, application explicite en root depuis le dépôt externe de confiance, services/tâches arrêtés, refus des liens, fichiers spéciaux, montages et collisions de maintenance. L'inventaire est borné. Aucun contenu de clé, base, runtime, sauvegarde ou fichier natif n'est réécrit. Ne pas exécuter de code modifiable par Apache en root. Le diagnostic reste non bloquant pour le mode Apache ; le durcissement est optionnel, partiel et non transactionnel.

## Tests

```bash
python3 tests/test-public-111.py --references /tmp/mfa-native
python3 tests/test-public-112.py --references /tmp/mfa-native
# Optionnel si Chromium et Playwright sont disponibles :
python3 tests/test-public-112.py --references /tmp/mfa-native --browser
# Sur la VM :
php tests/test-public-112.php /opt/ILIAS10-MFA/MultiFactorAuth
find /opt/ILIAS10-MFA/MultiFactorAuth -type f \( -name '*.php' -o -name '*.php.txt' \) -print0 | xargs -0 -n1 php -l
bash -n /opt/ILIAS10-MFA/MultiFactorAuth/maintenance/harden-permissions.sh
```

Les tests de génération comparent 48 recettes et les empreintes des fichiers 1.1.1 (runtime, schéma SQL et composants métier inchangés). Les contrôles Python de structure et la syntaxe shell ont réussi. L'environnement de développement ne dispose pas de PHP ni d'un binaire Chromium utilisable ; le test PHP isolé, le contrôle du rendu réel sous ILIAS et l'application du script sur une VM sauvegardée restent à faire.

## Qualification VM
1. Procéder à la mise à jour documentée dans le README sans restauration du cœur et sans suppression des tables, compte Apache (ou installation neuve indépendante). Confirmer version actuelle 1.1.2, activation et DB 7. Comparer les six fichiers et le runtime avant/après, tester le secours et un compte protégé déjà enrôlé.
2. Sur les deux routes administratives, tester les cinq onglets et l'onglet actif après sélection, prévisualisation, validation de politique/rôle, filtrage, pagination et export CSV. Vérifier les accès non autorisés, CSRF, refus des POST ambigus ou envoyés à une section différente ; vérifier que le dashboard ne déclenche aucune mutation.
3. Réduire la largeur de la fenêtre et déplier le panneau latéral ; tester 320/390/768/1024 px avec chemins longs et bloc du script. Le tableau ne doit pas élargir la page. Contrôler le clavier et la lecture des titres.
4. Via l'onglet diagnostic, vérifier que le propriétaire Apache est signalé, sans désactiver MFA. Sur snapshot, exécuter le script en mode check puis apply ; confirmer que seuls les chemins annoncés sont affectés. Contrôler l'état en maintenance root fiable, redémarrer puis tester MFA, récupération, audit et diagnostic actualisé.
5. Tester restauration et désinstallation en mode Apache et après durcissement (attention aux droits nécessaires au rebuild natif, à organiser séparément). Vérifier que les sources officielles et les données attendues sont conservées. Refaire une installation vierge, puis la qualification 10.2 et HTTPS avant toute diffusion stable.
