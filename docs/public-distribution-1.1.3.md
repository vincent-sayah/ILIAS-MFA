# Distribution 1.1.3 — désactivation de l'obligation MFA par rôle

Base : 1.1.2 (interface et application du durcissement validées sur la VM 10.12). Candidat à qualifier, pas une certification de production.

- Dans les deux menus administratifs, choisir l'opération lors de l'aperçu. Le retrait exige une confirmation distincte et un avertissement : l'obligation individuelle est retirée même si elle provient d'une autre opération par rôle ou d'une décision individuelle. Les affectations RBAC restent inchangées ; aucune règle dynamique par rôle n'est introduite.
- Membres directs, 100 au maximum ; exclusions et gardes existants préservés (secours, administrateurs, acteur, anonyme, inactifs, comptes externes, incohérences à traiter individuellement). Facteurs, codes de récupération et budgets de tentative non modifiés. Les autorisations en attente sont annulées ; chaque modification renouvelle la révision.
- Le serveur conserve l'opération dans le plan de prévisualisation, lié à la session, au client, à l'acteur, à la génération du raccord et à un jeton à usage unique de cinq minutes. Le choix du POST de confirmation ne peut pas substituer une autre opération. Plan revalidé et verrouillé au sein de la transaction InnoDB. Chaque nouvelle politique et son audit `disable` sont validés ensemble. Un refus provoque un rollback global.
- Script : contrôle du service optionnel ilserver.service ; liste des processus du compte web restants (sans leurs arguments). Aucun arrêt/redémarrage automatique. README et diagnostic mettent à jour les consignes.
- Mise à jour directe depuis 1.1.2 activée, DB 7 et raccord vérifié. Ni recette du cœur, ni runtime, ni schéma, ni clé ne changent. Ancien plan de rôle invalidé par changement de clé de session.

## Qualification

```bash
python3 tests/test-role-090.py
python3 tests/test-public-111.py --references /tmp/mfa-native
python3 tests/test-public-112.py --references /tmp/mfa-native
python3 tests/test-public-113.py --references /tmp/mfa-native
# Sur VM de qualification (aucune écriture dans la base ILIAS réelle) :
php tests/test-role-form-090.php
php tests/test-role-native-mariadb.php /var/www/ilias --confirm-isolated-vm
php tests/test-public-112.php /opt/ILIAS10-MFA/MultiFactorAuth
```

Qualification fonctionnelle : créer un rôle de test regroupant deux utilisateurs locaux déjà enrôlés (et éventuellement un compte dont l'enrôlement est autorisé), laisser un autre compte protégé hors du rôle. Prévisualiser le retrait puis annuler ; vérifier que rien ne change. Refaire et confirmer, contrôler le nombre de modifications et l'audit, tester les connexions par seul mot de passe des membres et le maintien du MFA hors rôle. Réimposer le MFA et confirmer la réutilisation des facteurs et codes non utilisés. Vérifier les exclusions, la révision, le refus d'une confirmation expirée ou rejouée, l'absence de changement sur une prévisualisation obsolète, les deux routes administratives et le compte de secours. Revalider ensuite la désinstallation et l'installation vierge, et les versions/conditions de déploiement déjà documentées.
