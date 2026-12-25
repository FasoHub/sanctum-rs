# FasoHub Sanctum for Laravel Rust (`fasohub-sanctum`)

> Authentification par tokens personnels (API) et sessions SPA pour **Laravel Rust** — port idiomatique, `#![forbid(unsafe_code)]`, de `laravel/sanctum`.

[![Priorité](https://img.shields.io/badge/priorit%C3%A9-P0-blue)](https://github.com/FasoHub/ecosystem)
[![Licence: MIT](https://img.shields.io/badge/licence-MIT-green.svg)](LICENSE)

## Fonctionnalités

- **Personal Access Tokens** au format Laravel Sanctum (`<id>|<secret>`), générés via `getrandom` sans biais modulo, hachés en **SHA-256** (`sha2`) et vérifiés en **temps constant** (`subtle`).
- **Abilities / Scopes** (`*`, `can`, `cant`, `can_all`, `can_any`) et gardes `authorize_all` / `authorize_any`.
- **Expiration, révocation & purge par lots** (`prune_expired`) + throttling configurable de `last_used_at` (60s par défaut).
- **Persistance extensible** : trait `TokenStore` + `MemoryStore` thread-safe + **migrations SQL réversibles embarquées** (`Postgres`, `MySql`, `Sqlite`).
- **Authentification SPA stateful** : vérification `Origin`/`Referer` (`is_stateful_origin`), validation CSRF double-submit en temps constant (`validate_csrf`) et extracteur Bearer (`extract_bearer_token`).
- **Helpers de test** : `AuthContext::acting_as` pour tester les routes protégées sans base de données.

- Dépôt Go frère : [`FasoHub/sanctum-go`](https://github.com/FasoHub/sanctum-go)
- Roadmap globale : [`FasoHub/ecosystem`](https://github.com/FasoHub/ecosystem)
- Suivi de parité : [`docs/parity.md`](docs/parity.md)

## Installation

```bash
cargo add fasohub-sanctum
```

## Exemple rapide

```rust
use fasohub_sanctum::{
    CreateTokenOptions, ManagerConfig, MemoryStore, SanctumManager, Tokenable,
};
use std::time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mgr = SanctumManager::new(
        MemoryStore::new(),
        ManagerConfig::default()
            .with_token_prefix("fh_")
            .with_default_ttl(Duration::from_secs(86_400)),
    );

    let user = Tokenable::new("App\\Models\\User", "42");
    let created = mgr.create_token(
        &user,
        "mobile-app",
        CreateTokenOptions::default().with_abilities(["orders:read", "orders:write"]),
    )?;

    let token = mgr.authenticate_token(&created.plain_text_token)?;
    SanctumManager::<MemoryStore>::authorize_all(&token, &["orders:read"])?;
    Ok(())
}
```

### Migrations SQL embarquées

```rust
use fasohub_sanctum::{migration_down, migration_up, SqlDialect};

let up_sql = migration_up(SqlDialect::Postgres);
let down_sql = migration_down(SqlDialect::Postgres);
```

## Compatibilité

| `fasohub-sanctum` | Laravel Rust | Référence Laravel PHP |
|---|---|---|
| `0.1.0` | `0.4.x` (Tokio / Axum) | `11.x`, `12.x` (`laravel/sanctum`) |

## Développement local

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

## Licence

Distribué sous licence [MIT](LICENSE).
