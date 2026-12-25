//! Core personal access token types, CSPRNG secret generation, SHA-256 hashing,
//! constant-time digest verification, and ability checks.

use crate::error::SanctumError;
use sha2::{Digest, Sha256};
use std::time::SystemTime;
use subtle::ConstantTimeEq;

/// Wildcard ability granting every permission, matching Laravel Sanctum's `["*"]`.
pub const WILDCARD_ABILITY: &str = "*";

/// Default secret length matching Laravel Sanctum's 40 base62 characters (~238 bits).
pub const DEFAULT_SECRET_CHARS: usize = 40;

const BASE62_ALPHABET: &[u8; 62] =
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Identifies an entity (typically a user or service model) owning access tokens.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Tokenable {
    /// Model type identifier (e.g. `"App\\Models\\User"` or `"User"`).
    pub tokenable_type: String,
    /// Model primary identifier (supports integer IDs, UUIDs, and ULIDs).
    pub tokenable_id: String,
}

impl Tokenable {
    /// Creates a new `Tokenable` identity.
    #[must_use]
    pub fn new(tokenable_type: impl Into<String>, tokenable_id: impl Into<String>) -> Self {
        Self {
            tokenable_type: tokenable_type.into(),
            tokenable_id: tokenable_id.into(),
        }
    }

    /// Validates that type and ID conform to database column constraints.
    pub fn validate(&self) -> Result<(), SanctumError> {
        if self.tokenable_type.trim().is_empty() {
            return Err(SanctumError::InvalidInput(
                "tokenable_type must not be empty".to_string(),
            ));
        }
        if self.tokenable_type.len() > 255 {
            return Err(SanctumError::InvalidInput(
                "tokenable_type exceeds 255 characters".to_string(),
            ));
        }
        if self.tokenable_id.trim().is_empty() {
            return Err(SanctumError::InvalidInput(
                "tokenable_id must not be empty".to_string(),
            ));
        }
        if self.tokenable_id.len() > 64 {
            return Err(SanctumError::InvalidInput(
                "tokenable_id exceeds 64 characters".to_string(),
            ));
        }
        Ok(())
    }
}

/// Persisted Sanctum personal access token record.
///
/// `token_hash` stores only the lowercase 64-character SHA-256 hex digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonalAccessToken {
    /// Auto-increment primary key.
    pub id: i64,
    /// Owner model type.
    pub tokenable_type: String,
    /// Owner model ID.
    pub tokenable_id: String,
    /// Human-readable token label (e.g. `"mobile-app"`).
    pub name: String,
    /// Lowercase 64-character SHA-256 hex digest of the raw secret.
    pub token_hash: String,
    /// Granted abilities (e.g. `["posts:read"]` or `["*"]`).
    pub abilities: Vec<String>,
    /// Last authentication timestamp (updated according to throttle window).
    pub last_used_at: Option<SystemTime>,
    /// Optional expiration timestamp.
    pub expires_at: Option<SystemTime>,
    /// Creation timestamp.
    pub created_at: SystemTime,
    /// Last update timestamp.
    pub updated_at: SystemTime,
}

impl PersonalAccessToken {
    /// Returns the `Tokenable` owner of this token.
    #[must_use]
    pub fn tokenable(&self) -> Tokenable {
        Tokenable {
            tokenable_type: self.tokenable_type.clone(),
            tokenable_id: self.tokenable_id.clone(),
        }
    }

    /// Returns `true` if the token has expired at reference time `now`.
    #[must_use]
    pub fn is_expired(&self, now: SystemTime) -> bool {
        self.expires_at.is_some_and(|exp| exp <= now)
    }

    /// Returns `true` if this token grants `ability` (or holds `"*"`).
    #[must_use]
    pub fn can(&self, ability: &str) -> bool {
        if ability.is_empty() {
            return false;
        }
        self.abilities
            .iter()
            .any(|a| a == WILDCARD_ABILITY || a == ability)
    }

    /// Returns `true` if this token lacks `ability`.
    #[must_use]
    pub fn cant(&self, ability: &str) -> bool {
        !self.can(ability)
    }

    /// Returns `true` if this token grants every ability in `abilities` (AND semantics).
    #[must_use]
    pub fn can_all(&self, abilities: &[&str]) -> bool {
        !abilities.is_empty() && abilities.iter().all(|ability| self.can(ability))
    }

    /// Returns `true` if this token grants at least one ability in `abilities` (OR semantics).
    #[must_use]
    pub fn can_any(&self, abilities: &[&str]) -> bool {
        !abilities.is_empty() && abilities.iter().any(|ability| self.can(ability))
    }
}

/// Returned exactly once upon token creation.
///
/// `plain_text_token` should be returned to the caller over HTTPS and never persisted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAccessToken {
    /// Stored token record (contains only the SHA-256 hash).
    pub access_token: PersonalAccessToken,
    /// Plaintext bearer token formatted as `"<id>|<secret>"`.
    pub plain_text_token: String,
}

/// Components parsed from a bearer token string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedToken {
    /// Optional primary key prefix for `O(log N)` lookup before hash verification.
    pub id: Option<i64>,
    /// Raw secret component to hash and verify in constant time.
    pub secret: String,
}

/// Generates a cryptographically secure base62 secret of `len` characters
/// using rejection sampling over OS entropy (no modulo bias).
pub fn generate_secret(len: usize) -> Result<String, SanctumError> {
    if len < 32 {
        return Err(SanctumError::InvalidInput(
            "secret length must be at least 32 characters".to_string(),
        ));
    }
    // Largest multiple of 62 <= 255 is 248 (62 * 4).
    const MAX_UNBIASED: u8 = 248;

    let mut out = Vec::with_capacity(len);
    let mut buf = vec![0u8; len * 2];

    while out.len() < len {
        getrandom::getrandom(&mut buf).map_err(|e| SanctumError::Entropy(e.to_string()))?;
        for &byte in &buf {
            if byte >= MAX_UNBIASED {
                continue;
            }
            out.push(BASE62_ALPHABET[usize::from(byte % 62)]);
            if out.len() == len {
                break;
            }
        }
    }

    String::from_utf8(out).map_err(|e| SanctumError::Entropy(e.to_string()))
}

/// Formats a plaintext Sanctum bearer token as `"<id>|<secret>"`.
#[must_use]
pub fn format_plain_text_token(id: i64, secret: &str) -> String {
    format!("{id}|{secret}")
}

/// Computes the lowercase 64-character SHA-256 hex digest of `secret`.
#[must_use]
pub fn hash_token(secret: &str) -> String {
    let digest = Sha256::digest(secret.as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

/// Verifies `secret` against a stored 64-character SHA-256 hex digest in constant time.
#[must_use]
pub fn verify_token_hash(secret: &str, expected_hex_hash: &str) -> bool {
    if secret.is_empty() || expected_hex_hash.len() != 64 {
        return false;
    }
    let computed = hash_token(secret);
    bool::from(computed.as_bytes().ct_eq(expected_hex_hash.as_bytes()))
}

/// Parses either `"<id>|<secret>"` or a raw `"<secret>"` token string.
pub fn parse_plain_text_token(raw: &str) -> Result<ParsedToken, SanctumError> {
    if raw.is_empty() || raw.trim() != raw {
        return Err(SanctumError::InvalidToken);
    }

    let Some((id_part, secret)) = raw.split_once('|') else {
        return Ok(ParsedToken {
            id: None,
            secret: raw.to_string(),
        });
    };

    if id_part.is_empty() || secret.is_empty() || secret.contains('|') {
        return Err(SanctumError::InvalidToken);
    }

    let id = id_part
        .parse::<i64>()
        .map_err(|_| SanctumError::InvalidToken)?;
    if id <= 0 {
        return Err(SanctumError::InvalidToken);
    }

    Ok(ParsedToken {
        id: Some(id),
        secret: secret.to_string(),
    })
}
