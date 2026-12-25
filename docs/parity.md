# Parité fonctionnelle — Sanctum (Rust)

Référence Laravel PHP : `laravel/sanctum`

| Fonctionnalité | Statut | Notes d’implémentation |
|---|---|---|
| Personal Access Tokens (création, hachage SHA-256, révocation) | Implémenté | `#![forbid(unsafe_code)]`, `getrandom`, `sha2`, comparaison temps constant (`subtle`) |
| Token Abilities / Scopes (`can`, `cant`, `can_all`, `can_any`, `authorize_*`) | Implémenté | Wildcard `*`, gardes AND (`authorize_all`) et OR (`authorize_any`) |
| Expiration des tokens (`expires_at` + purge par lots) | Implémenté | `with_expires_at`, `with_default_ttl`, `prune_expired` avec limite de lot |
| Authentification SPA basée sur cookies & CSRF | Implémenté | `with_stateful_domains`, `is_stateful_origin`, `validate_csrf` en temps constant |
| Persistance (`TokenStore` trait, `MemoryStore`) & migrations réversibles | Implémenté | Migrations `up`/`down` embarquées (Postgres, MySQL, SQLite) |
| Helpers de test (`AuthContext::acting_as`) | Implémenté | Injection directe d’un contexte utilisateur + abilities en test |
| Adaptateurs optionnels `axum` / `sqlx` (feature flags) | Planifié (`0.2.0`) | Intégration directe extracteur Axum + `SqlxTokenStore` async |

> Ce tableau est mis à jour à chaque pull request ajoutant ou modifiant une fonctionnalité.
