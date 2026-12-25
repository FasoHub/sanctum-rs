//! Error types returned by `fasohub-sanctum`.

use thiserror::Error;

/// Errors returned by Sanctum token, store, and authorization operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SanctumError {
    /// The bearer token format or SHA-256 digest is invalid.
    #[error("sanctum: invalid token format or digest")]
    InvalidToken,

    /// No persisted token matched the requested ID or hash.
    #[error("sanctum: token not found")]
    TokenNotFound,

    /// The token exists and matches, but its `expires_at` timestamp has passed.
    #[error("sanctum: token expired")]
    TokenExpired,

    /// Request carries no valid authentication credentials.
    #[error("sanctum: unauthenticated")]
    Unauthenticated,

    /// Authenticated token lacks the required ability or abilities.
    #[error("sanctum: insufficient token abilities")]
    Forbidden,

    /// Caller supplied invalid input parameters.
    #[error("sanctum: invalid input: {0}")]
    InvalidInput(String),

    /// Stateful SPA request failed double-submit CSRF validation.
    #[error("sanctum: csrf token mismatch")]
    CsrfMismatch,

    /// Operating system CSPRNG failed while generating secret bytes.
    #[error("sanctum: random entropy error: {0}")]
    Entropy(String),

    /// Backing token store encountered an error.
    #[error("sanctum: store error: {0}")]
    Store(String),
}
