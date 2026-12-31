# Candidat public 1.2.0 — tous les comptes locaux et tous les rôles

## Décision de sécurité

La version précédente excluait le compte de secours dans les raccords du fournisseur, du frontend, de la session native et du formulaire ; rendre le bouton visible n'aurait pas protégé ce compte. La recette paramétrée existante accepte désormais la sentinelle 0, qui ne désigne aucun compte authentifiable. La recette portable JSON demeure strictement identique aux versions 1.1.1 à 1.1.3 ; les six raccords sont reconstruits avec une nouvelle génération et l'ID 0 sur une installation native active. Le journal de transaction 1.2.0 utilise le format mfa-php-120 et le descripteur runtime schema 7. Le gestionnaire accepte encore la restauration du format 111 avec ses empreintes originales. Aucun compte n'est forcé par la mise à jour.

Un compte système reste temporairement exempt **uniquement** pour l'installation native vierge. Il permet de créer les tables et activer le plugin ; aucune administration de politique ni activation personnelle ne sont disponibles dans cet état. La seconde préparation après restauration, la même commande Composer/PHP, exige l'installation native active DB 7 et produit le raccord sans exemption. Ne pas exposer une installation non finalisée.

Les rôles directs (100 membres maximum) comprennent le rôle système administrateur. Les comptes inactifs, anonymes, non locaux ou incohérents restent exclus. Le titulaire administrateur peut imposer ou autoriser le MFA sur son propre compte, mais pas retirer sa propre obligation ni réinitialiser son facteur par l'interface d'administration. Les deux opérations de retrait (individuelle et par rôle) conservent cette protection. Les utilisateurs ordinaires continuent de prouver leur mot de passe lors de l'opt-in et ne peuvent pas annuler une décision administrative. Les rôles n'ont toujours aucune politique héritée ou dynamique.

Ne jamais recréer la clé sur une installation existante. Une panne de la lecture des politiques bloque aussi root. Les codes de récupération ou un administrateur secondaire constituent le premier secours ; le README documente une récupération locale exceptionnelle, transactionnelle et journalisée, sans exemption permanente ni restauration globale du cœur.

## Contrôles de construction

- Test public 111/112/113 et 120 : génération à partir des 12 originaux officiels ; 60 comparaisons exactes par génération (deux versions, six fichiers, cinq contextes dont 0).
- Empreinte SHA-256 recettes JSON inchangée : `581d479be65323f7e30a05626a372b02b1edc6f75f35cd41f3ede6932a4c13d1`.
- Tests de contrat statiques : session native protégée, fourniture de grant, pas d'exclusion administrateur, installation initiale, état natif existant, préservation du schéma, refus clé absente et auto-retrait.
- Exécuter sur VM : lint PHP, test d'enrôlement, test des rôles natif MariaDB, test-public-111.php avec MFA_TEST_ALL_ACCOUNTS=1 sur un original officiel (fixture isolée et session native avec root fictif). Ces tests PHP/MariaDB n'ont pas été exécutés dans l'environnement de construction.
- Sur la VM, qualifier la mise à jour après restauration 1.1.3, puis les connexions existantes, les deux routes administratives, activation de l'administrateur secondaire, activation de root, rejets sans MFA et mauvaises valeurs, renouvellement/récupération, gestion par rôle (aperçu et confirmation, propre compte exclu au retrait), vérification des facteurs existants et journal. Qualifier aussi la procédure complète d'installation vierge, finalisation et restauration.

Ne pas publier comme version stable avant les tests VM en HTTPS et la revue de sécurité.
