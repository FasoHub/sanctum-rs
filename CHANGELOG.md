# Changelog

Toutes les modifications notables de `sanctum-rs` sont documentées dans ce fichier.

Le format suit [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) et ce projet adhère au [Semantic Versioning](https://semver.org/lang/fr/).

## [0.1.0] - 2026-12-25

### Added
- Core token engine (`#![forbid(unsafe_code)]`) : génération CSPRNG base62 via `getrandom`, hachage SHA-256 (`sha2`), vérification en temps constant (`subtle`), parsing `<id>|<secret>` et repli par hash.
- Gestion des abilities (`*`, `can`, `cant`, `can_all`, `can_any`, `authorize_all`, `authorize_any`), expiration, révocation individuelle/globale et purge par lots (`prune_expired`).
- Trait `TokenStore`, `MemoryStore` thread-safe (`RwLock`) et throttling configurable de `last_used_at`.
- Migrations SQL versionnées et réversibles (`up.sql` + `down.sql`) embarquées pour PostgreSQL, MySQL et SQLite.
- Helpers SPA stateful (`is_stateful_origin`, `validate_csrf` en temps constant), `extract_bearer_token` et `AuthContext::acting_as`.
- Suite complète de tests d’intégration et de concurrence multi-thread.
