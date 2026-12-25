//! FasoHub Laravel Rust port of `laravel/sanctum`.
//!
//! Provides cryptographically secure personal access tokens (SHA-256 hashed at rest,
//! verified in constant time), token abilities/scopes, expiration and batched pruning,
//! stateful SPA origin and CSRF validation, `acting_as` testing helpers, and reversible
//! SQL migrations for PostgreSQL, MySQL, and SQLite.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod error;
pub mod manager;
pub mod migrations;
pub mod store;
pub mod token;

pub use error::SanctumError;
pub use manager::{AuthContext, CreateTokenOptions, ManagerConfig, SanctumManager};
pub use migrations::{migration_down, migration_up, SqlDialect};
pub use store::{ListOptions, MemoryStore, TokenStore};
pub use token::{
    format_plain_text_token, generate_secret, hash_token, parse_plain_text_token,
    verify_token_hash, NewAccessToken, ParsedToken, PersonalAccessToken, Tokenable,
    WILDCARD_ABILITY,
};

/// Current crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Metadata describing this FasoHub package and its Laravel PHP reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageInfo {
    /// Crate name on crates.io.
    pub name: &'static str,
    /// Current semantic version.
    pub version: &'static str,
    /// Original Laravel PHP package being ported.
    pub php_reference: &'static str,
    /// Target Laravel runtime.
    pub target: &'static str,
}

/// Returns static metadata for `fasohub-sanctum`.
#[must_use]
pub const fn info() -> PackageInfo {
    PackageInfo {
        name: "fasohub-sanctum",
        version: VERSION,
        php_reference: "laravel/sanctum",
        target: "laravel-rust",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn returns_expected_package_metadata() {
        let meta = info();
        assert_eq!(meta.name, "fasohub-sanctum");
        assert_eq!(meta.php_reference, "laravel/sanctum");
        assert_eq!(meta.target, "laravel-rust");
        assert_eq!(meta.version, VERSION);
    }
}
