# MultiFactorAuth 0.4.1 — enrôlement du compte local de qualification

Étape intermédiaire avant 0.5.0 (raccord MFA fonctionnel). Mono-client,
ILIAS 10.2 uniquement, VM isolée. La 0.4.0 a été qualifiée sur la VM :
installation d'un commentaire inoffensif, blocage de la désinstallation,
restauration et dix empreintes conformes. Le déploiement 0.4.1 ne modifie
aucun fichier du cœur et ne protège encore aucune connexion.

## Pourquoi séparer le compte de qualification

Les facteurs existants de la 0.3.0/0.4.0 sont associés à l'administrateur
qui les a enrôlés. Il faut un facteur distinct pour le compte local
non administrateur sur lequel sera expérimenté le parcours 0.5.0.

Le sélecteur d'enrôlement `/etc/ilias-mfa/pilot-user` appartient à root,
n'est pas modifiable par PHP-FPM et désigne un ID et un login exacts.
Il ne constitue pas encore une politique MFA. La configuration du plugin
vérifie l'identité, l'activation, le mode local explicite ou le mode default
résolu effectivement en local, et l'absence de rôle système administrateur.
Le compte opérateur et le compte anonyme sont exclus. Aucun ID cible
n'est accepté depuis une requête HTTP. La session d'enrôlement est liée
à l'opérateur, à la cible et au client. Le secret demeure chiffré, le QR
reste local et le compteur TOTP est consommé atomiquement.

Le facteur administrateur précédent n'est ni supprimé ni réutilisé.
Ce mode d'enrôlement par un administrateur est réservé à la qualification
sur la VM, et ne constitue pas un parcours d'enrôlement de production.
Pas de modification de la table SQL, de la clé externe ni des dépendances.

## Déploiement

Après sauvegarde VM et confirmation que le cœur est restauré :

```bash
cd /opt/ILIAS-MFA
umask 022
git pull --ff-only origin main
bash tools/deploy-dev-plugin.sh /var/www/ilias --upgrade
```

Le script exécute les tests de l'ancienne version, ainsi que les tests
du sélecteur (format, droits, liens, cible interdite) et d'isolation des
facteurs. PHP est disponible sur la VM mais pas dans l'environnement
de développement : les tests PHP doivent passer sur la VM avant copie.

```bash
cd /var/www/ilias
(umask 022; COMPOSER_ALLOW_SUPERUSER=1 composer dump-autoload --no-interaction)
```

Créer le sélecteur avec l'ID et le login du compte **local de test**,
en adaptant les placeholders ci-dessous. Le script ne modifie aucune
donnée ILIAS et ne remplace jamais un sélecteur déjà existant.

```bash
cd /opt/ILIAS-MFA
bash plugin/MultiFactorAuth/maintenance/configure-pilot-user.sh USER_ID LOGIN apache
runuser -u apache -- test -r /etc/ilias-mfa/pilot-user && echo "Sélecteur accessible"
```

Laisser la clé master.key existante intacte. Si le sélecteur est refusé,
analyser les droits ou l'identité du compte ; ne pas élargir les droits
sur /etc ou le cœur ILIAS.

Dans Administration > Plugins, mettre à jour MultiFactorAuth et ouvrir
Configurer. Vérifier la version 0.4.1 et le libellé exact du compte
de qualification. Créer un facteur TOTP distinct dans Google Authenticator,
confirmer un code valide, attendre le suivant, vérifier son succès puis
son rejet au rejeu. Ne jamais transmettre de QR code, secret ou code TOTP.

Contrôle optionnel en lecture seule dans la BDD du client, sans lire les
secrets, pour vérifier la présence de deux enregistrements distincts :

```sql
SELECT usr_id, enrolled_at
FROM auth_authhk_mfa10_totp
ORDER BY usr_id;
```

Ne pas activer le plugin. Vérifier que le compte de test et l'administrateur
peuvent toujours se connecter normalement. La 0.5.0 devra imposer un défi
avant validation de la session native, préserver les contrôles du compte,
empêcher les accès directs sans preuve MFA et prévoir une limitation
persistante des essais. Un correctif multi-fichiers versionné devra être
qualifié avant d'activer cette politique.
