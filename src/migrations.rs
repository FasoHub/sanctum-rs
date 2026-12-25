//! Versioned, reversible SQL migrations for `personal_access_tokens`.

/// Supported SQL database dialects for Sanctum migrations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlDialect {
    /// PostgreSQL (`BIGSERIAL`, `TIMESTAMPTZ`, partial `expires_at` index).
    Postgres,
    /// MySQL 8+ / MariaDB (`InnoDB`, `utf8mb4`).
    MySql,
    /// SQLite 3 (`INTEGER PRIMARY KEY AUTOINCREMENT`, partial `expires_at` index).
    Sqlite,
}

/// Returns the versioned UP SQL migration creating `personal_access_tokens` and its indexes.
#[must_use]
pub const fn migration_up(dialect: SqlDialect) -> &'static str {
    match dialect {
        SqlDialect::Postgres => {
            include_str!("../migrations/postgres/0001_create_personal_access_tokens.up.sql")
        }
        SqlDialect::MySql => {
            include_str!("../migrations/mysql/0001_create_personal_access_tokens.up.sql")
        }
        SqlDialect::Sqlite => {
            include_str!("../migrations/sqlite/0001_create_personal_access_tokens.up.sql")
        }
    }
}

/// Returns the reversible DOWN SQL migration dropping `personal_access_tokens`.
#[must_use]
pub const fn migration_down(dialect: SqlDialect) -> &'static str {
    match dialect {
        SqlDialect::Postgres => {
            include_str!("../migrations/postgres/0001_create_personal_access_tokens.down.sql")
        }
        SqlDialect::MySql => {
            include_str!("../migrations/mysql/0001_create_personal_access_tokens.down.sql")
        }
        SqlDialect::Sqlite => {
            include_str!("../migrations/sqlite/0001_create_personal_access_tokens.down.sql")
        }
    }
}
