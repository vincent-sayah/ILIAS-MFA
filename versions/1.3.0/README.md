# Archive technique : MultiFactorAuth 1.3.0 (révision 3)

Cette archive conserve **les sources et tests exacts** de la version validée par le mainteneur le 2 janvier 2027 sur ILIAS 10.12, provenant du commit public [`fcbbf138b8982961955523547dccb873b018fe2e`](https://github.com/vincent-sayah/ILIAS10-MFA/commit/fcbbf138b8982961955523547dccb873b018fe2e). Les octets de chaque fichier du paquet `MultiFactorAuth/` et de `tests/` correspondent à ce commit ; aucun secret, données de test réelles, dépendance téléchargée, archive de cœur ILIAS ni configuration VM ne sont inclus.

**Installation : utiliser exclusivement le dépôt [ILIAS10-MFA](https://github.com/vincent-sayah/ILIAS10-MFA) et son guide.** Cette copie figée est destinée à l'analyse et à la traçabilité, pas un deuxième canal de mise à jour.

- [Architecture et données](../../docs/architecture-1.3.0.md)
- [Évolution et qualification](../../docs/public-distribution-1.3.0.md)
- Tests hors installation du snapshot : `bash tests/lint-and-unit.sh` avec PHP CLI compatible. Les tests emploient une doublure de base ; ils ne qualifient pas un déploiement complet.
