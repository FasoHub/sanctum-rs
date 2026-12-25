# FasoHub Sanctum for Laravel Rust (`fasohub-sanctum`)

> Authentification par tokens personnels (API) et sessions SPA pour Laravel Rust — port idiomatique de `laravel/sanctum`.

[![Priorité](https://img.shields.io/badge/priorit%C3%A9-P0-blue)](https://github.com/FasoHub/ecosystem)
[![Licence: MIT](https://img.shields.io/badge/licence-MIT-green.svg)](LICENSE)

## À propos

`fasohub-sanctum` fait partie de l’écosystème [FasoHub](https://github.com/FasoHub/ecosystem). Il porte les fonctionnalités de `laravel/sanctum` vers **Laravel Rust**.

- Dépôt Go frère : [`FasoHub/sanctum-go`](https://github.com/FasoHub/sanctum-go)
- Roadmap globale : [`FasoHub/ecosystem`](https://github.com/FasoHub/ecosystem)
- Suivi de parité : [`docs/parity.md`](docs/parity.md)

## Installation

```bash
cargo add fasohub-sanctum
```

## Compatibilité

| `fasohub-sanctum` | Laravel Rust | Référence Laravel PHP |
|---|---|---|
| `0.1.x` (en préparation) | `0.4.x` | `11.x`, `12.x` (`laravel/sanctum`) |

## Développement local

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

## Contribuer & Sécurité

Consulte [CONTRIBUTING.md](CONTRIBUTING.md) et [SECURITY.md](SECURITY.md).

## Licence

Distribué sous licence [MIT](LICENSE).
