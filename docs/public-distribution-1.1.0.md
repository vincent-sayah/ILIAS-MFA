# Paquet public 1.1.0 — candidat de qualification

Le dépôt de développement reste la source de vérité pour le raccord 1.0.0 et son historique. Le nouveau paquet autonome est construit à partir des sources, avec l'overlay `distribution/` et `tools/build-public-package.py`. Les deux recettes portables sont dérivées des sources officielles 10.2/10.12, avec empreintes Git et SHA-256 d'origine et contrôles sur quatre identités/générations différentes pour chacune des cinq sources. Aucun script Python n'est embarqué dans le paquet.

```bash
python3 tools/build-public-package.py --references /opt/official-ilias --output /tmp/ilias10-mfa-public
```

Les sous-répertoires `/opt/official-ilias/10.2` et `/opt/official-ilias/10.12` doivent contenir les cinq fichiers officiels vierges. Le générateur n'est pas exécuté par les administrateurs qui installent la distribution. Le nouveau gestionnaire est réservé à une première installation, et l'ancien gestionnaire reste inchangé pour restaurer les déploiements 1.0.0. L'inscription native est réalisée par ILIAS depuis sa GUI ; l'ancien helper PHP est réduit à un contrôle en lecture seule. La protection des politiques reste fail-closed même si l'état d'activation natif est incohérent ; la configuration et l'opt-in personnel requièrent une activation native. La désactivation et la désinstallation nécessitent une restauration Composer au préalable.

Sur une VM, après restauration de l'ancien raccord et avant de lancer Composer, vérifier les sources PHP du paquet public (y compris les deux templates) et exécuter le test suivant en root :

```bash
find "$PLUGIN" -type f \( -name '*.php' -o -name '*.php.txt' \) -exec php -l {} \;
php /opt/ILIAS-MFA/tests/test-public-110.php /var/www/ilias "$PLUGIN"
```

Le test crée une racine jetable sous `/root` et éprouve le port PHP des cinq fichiers, le conflit tardif, la restauration exacte et l'idempotence. Il ne traite aucun compte et ne modifie pas la racine source. La VM doit ensuite qualifier l'installation Composer, les migrations natives, l'activation, l'enrôlement, les refus et la restauration/désinstallation. La version 1.1.0 ne doit pas être présentée comme stable avant ces contrôles. Le projet garde l'ancienne commande de maintenance Python pour l'ancien journal ; elle ne sait pas restaurer le nouveau format PHP.
