//! Sanctum manager, SPA origin & CSRF protection, ability guards, and `acting_as` test helpers.

use crate::error::SanctumError;
use crate::store::{ListOptions, TokenStore};
use crate::token::{
    format_plain_text_token, generate_secret, hash_token, parse_plain_text_token,
    verify_token_hash, NewAccessToken, PersonalAccessToken, Tokenable, DEFAULT_SECRET_CHARS,
    WILDCARD_ABILITY,
};
use std::time::{Duration, SystemTime};
use subtle::ConstantTimeEq;

/// Authenticated request context (for Axum/Tower extensions and Laravel Rust handlers).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthContext {
    /// Authenticated owner identity.
    pub user: Tokenable,
    /// Associated personal access token (or transient token for SPA/test sessions).
    pub token: PersonalAccessToken,
}

impl AuthContext {
    /// Builds an authenticated transient context for unit/integration tests (`acting_as`).
    #[must_use]
    pub fn acting_as(user: Tokenable, abilities: &[&str]) -> Self {
        let granted: Vec<String> = if abilities.is_empty() {
            vec![WILDCARD_ABILITY.to_string()]
        } else {
            abilities.iter().map(|s| (*s).to_string()).collect()
        };
        let now = SystemTime::now();
        let token = PersonalAccessToken {
            id: 0,
            tokenable_type: user.tokenable_type.clone(),
            tokenable_id: user.tokenable_id.clone(),
            name: "acting-as-transient".to_string(),
            token_hash: String::new(),
            abilities: granted,
            last_used_at: None,
            expires_at: None,
            created_at: now,
            updated_at: now,
        };
        Self { user, token }
    }
}

/// Configuration for [`SanctumManager`].
#[derive(Debug, Clone)]
pub struct ManagerConfig {
    /// Optional secret prefix (e.g. `"fh_"` for secret scanning).
    pub token_prefix: String,
    /// Random secret length in base62 characters (minimum 32, default 40).
    pub secret_chars: usize,
    /// Optional default TTL applied when creating tokens without an explicit expiration.
    pub default_ttl: Option<Duration>,
    /// Minimum interval between `last_used_at` store writes (`None` disables updates).
    pub last_used_throttle: Option<Duration>,
    /// Allowed first-party SPA domains (`host` or `host:port`, lowercase).
    pub stateful_domains: Vec<String>,
}

impl Default for ManagerConfig {
    fn default() -> Self {
        Self {
            token_prefix: String::new(),
            secret_chars: DEFAULT_SECRET_CHARS,
            default_ttl: None,
            last_used_throttle: Some(Duration::from_secs(60)),
            stateful_domains: Vec::new(),
        }
    }
}

impl ManagerConfig {
    /// Sets an optional secret prefix.
    #[must_use]
    pub fn with_token_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.token_prefix = prefix.into();
        self
    }

    /// Sets the random secret length (clamped to minimum 32).
    #[must_use]
    pub fn with_secret_chars(mut self, len: usize) -> Self {
        if len >= 32 {
            self.secret_chars = len;
        }
        self
    }

    /// Sets a default token TTL.
    #[must_use]
    pub fn with_default_ttl(mut self, ttl: Duration) -> Self {
        self.default_ttl = Some(ttl);
        self
    }

    /// Sets the `last_used_at` write throttle interval (`None` disables updates).
    #[must_use]
    pub fn with_last_used_throttle(mut self, throttle: Option<Duration>) -> Self {
        self.last_used_throttle = throttle;
        self
    }

    /// Configures allowed first-party SPA stateful domains (`host` or `host:port`).
    #[must_use]
    pub fn with_stateful_domains<I, S>(mut self, domains: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.stateful_domains = domains
            .into_iter()
            .map(|d| d.into().trim().to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        self
    }
}

/// Options applied when creating a new personal access token.
#[derive(Debug, Clone)]
pub struct CreateTokenOptions {
    /// Abilities granted to the token (defaults to `["*"]`).
    pub abilities: Vec<String>,
    /// Explicit expiration timestamp.
    pub expires_at: Option<SystemTime>,
}

impl Default for CreateTokenOptions {
    fn default() -> Self {
        Self {
            abilities: vec![WILDCARD_ABILITY.to_string()],
            expires_at: None,
        }
    }
}

impl CreateTokenOptions {
    /// Sets the token abilities.
    #[must_use]
    pub fn with_abilities<I, S>(mut self, abilities: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.abilities = abilities.into_iter().map(Into::into).collect();
        self
    }

    /// Sets an explicit expiration timestamp.
    #[must_use]
    pub fn with_expires_at(mut self, expires_at: SystemTime) -> Self {
        self.expires_at = Some(expires_at);
        self
    }
}

/// Orchestrates Sanctum token lifecycle, authentication, authorization, and SPA CSRF checks.
#[derive(Debug)]
pub struct SanctumManager<S: TokenStore> {
    store: S,
    config: ManagerConfig,
}

impl<S: TokenStore> SanctumManager<S> {
    /// Builds a new `SanctumManager` with the given store and configuration.
    #[must_use]
    pub fn new(store: S, config: ManagerConfig) -> Self {
        Self { store, config }
    }

    /// Returns a reference to the backing store.
    #[must_use]
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Creates a personal access token using `SystemTime::now()`.
    pub fn create_token(
        &self,
        tokenable: &Tokenable,
        name: &str,
        opts: CreateTokenOptions,
    ) -> Result<NewAccessToken, SanctumError> {
        self.create_token_at(tokenable, name, opts, SystemTime::now())
    }

    /// Creates a personal access token at a deterministic timestamp `now`.
    pub fn create_token_at(
        &self,
        tokenable: &Tokenable,
        name: &str,
        opts: CreateTokenOptions,
        now: SystemTime,
    ) -> Result<NewAccessToken, SanctumError> {
        tokenable.validate()?;
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() || trimmed_name.len() > 255 {
            return Err(SanctumError::InvalidInput(
                "token name must be between 1 and 255 characters".to_string(),
            ));
        }

        let expires_at = opts
            .expires_at
            .or_else(|| self.config.default_ttl.map(|ttl| now + ttl));

        let random_part = generate_secret(self.config.secret_chars)?;
        let secret = format!("{}{}", self.config.token_prefix, random_part);
        let digest = hash_token(&secret);

        let record = PersonalAccessToken {
            id: 0,
            tokenable_type: tokenable.tokenable_type.clone(),
            tokenable_id: tokenable.tokenable_id.clone(),
            name: trimmed_name.to_string(),
            token_hash: digest,
            abilities: opts.abilities,
            last_used_at: None,
            expires_at,
            created_at: now,
            updated_at: now,
        };

        let stored = self.store.create(&record)?;
        let plain_text_token = format_plain_text_token(stored.id, &secret);
        Ok(NewAccessToken {
            access_token: stored,
            plain_text_token,
        })
    }

    /// Authenticates a bearer token using `SystemTime::now()`.
    pub fn authenticate_token(
        &self,
        plain_text_token: &str,
    ) -> Result<PersonalAccessToken, SanctumError> {
        self.authenticate_token_at(plain_text_token, SystemTime::now())
    }

    /// Authenticates a bearer token at a deterministic timestamp `now`.
    pub fn authenticate_token_at(
        &self,
        plain_text_token: &str,
        now: SystemTime,
    ) -> Result<PersonalAccessToken, SanctumError> {
        let parsed = parse_plain_text_token(plain_text_token)?;

        let mut stored = match parsed.id {
            Some(id) => match self.store.find_by_id(id) {
                Ok(tok) => tok,
                Err(SanctumError::TokenNotFound) => return Err(SanctumError::InvalidToken),
                Err(err) => return Err(err),
            },
            None => {
                let digest = hash_token(&parsed.secret);
                match self.store.find_by_hash(&digest) {
                    Ok(tok) => tok,
                    Err(SanctumError::TokenNotFound) => return Err(SanctumError::InvalidToken),
                    Err(err) => return Err(err),
                }
            }
        };

        if !verify_token_hash(&parsed.secret, &stored.token_hash) {
            return Err(SanctumError::InvalidToken);
        }

        if stored.is_expired(now) {
            return Err(SanctumError::TokenExpired);
        }

        if let Some(throttle) = self.config.last_used_throttle {
            let threshold = now.checked_sub(throttle).unwrap_or(SystemTime::UNIX_EPOCH);
            let should_touch = stored.last_used_at.is_none_or(|last| last < threshold);
            if should_touch {
                self.store.touch_last_used(stored.id, now, threshold)?;
                stored.last_used_at = Some(now);
            }
        }

        Ok(stored)
    }

    /// Revokes a single token by ID.
    pub fn revoke_token(&self, token_id: i64) -> Result<(), SanctumError> {
        if token_id <= 0 {
            return Err(SanctumError::InvalidInput(
                "token_id must be positive".to_string(),
            ));
        }
        self.store.delete_by_id(token_id)
    }

    /// Revokes all tokens owned by `tokenable`.
    pub fn revoke_all_tokens(&self, tokenable: &Tokenable) -> Result<u64, SanctumError> {
        tokenable.validate()?;
        self.store.delete_all_by_tokenable(tokenable)
    }

    /// Lists tokens owned by `tokenable`.
    pub fn list_tokens(
        &self,
        tokenable: &Tokenable,
        opts: ListOptions,
    ) -> Result<Vec<PersonalAccessToken>, SanctumError> {
        tokenable.validate()?;
        self.store.list_by_tokenable(tokenable, opts)
    }

    /// Prunes expired tokens older than `before`, optionally bounded by `batch_size`.
    pub fn prune_expired(
        &self,
        before: SystemTime,
        batch_size: Option<usize>,
    ) -> Result<u64, SanctumError> {
        self.store.prune_expired(before, batch_size)
    }

    /// Extracts a Bearer token from an HTTP `Authorization` header value.
    #[must_use]
    pub fn extract_bearer_token(authorization: Option<&str>) -> Option<&str> {
        let raw = authorization?;
        let prefix = raw.get(..7)?;
        if !prefix.eq_ignore_ascii_case("Bearer ") {
            return None;
        }
        let token = raw.get(7..)?.trim();
        if token.is_empty() {
            None
        } else {
            Some(token)
        }
    }

    /// Checks whether an `Origin` or `Referer` URL belongs to a configured stateful SPA domain.
    #[must_use]
    pub fn is_stateful_origin(&self, origin_or_referer: Option<&str>) -> bool {
        if self.config.stateful_domains.is_empty() {
            return false;
        }
        let Some(raw) = origin_or_referer else {
            return false;
        };
        let Some(host_with_port) = extract_url_host(raw) else {
            return false;
        };
        let host_lower = host_with_port.to_ascii_lowercase();
        let host_only = host_lower
            .split_once(':')
            .map_or(host_lower.as_str(), |(h, _)| h);

        self.config
            .stateful_domains
            .iter()
            .any(|domain| domain == &host_lower || domain == host_only)
    }

    /// Validates double-submit CSRF cookie vs header in constant time for mutating HTTP methods.
    pub fn validate_csrf(
        &self,
        method: &str,
        cookie_value: Option<&str>,
        header_value: Option<&str>,
    ) -> Result<(), SanctumError> {
        if matches!(
            method.to_ascii_uppercase().as_str(),
            "GET" | "HEAD" | "OPTIONS" | "TRACE"
        ) {
            return Ok(());
        }

        let Some(cookie) = cookie_value.filter(|v| !v.is_empty()) else {
            return Err(SanctumError::CsrfMismatch);
        };
        let Some(header) = header_value.filter(|v| !v.is_empty()) else {
            return Err(SanctumError::CsrfMismatch);
        };

        if cookie.len() != header.len() || !bool::from(cookie.as_bytes().ct_eq(header.as_bytes())) {
            return Err(SanctumError::CsrfMismatch);
        }
        Ok(())
    }

    /// Enforces that `token` grants ALL specified abilities (AND semantics).
    pub fn authorize_all(
        token: &PersonalAccessToken,
        abilities: &[&str],
    ) -> Result<(), SanctumError> {
        if token.can_all(abilities) {
            Ok(())
        } else {
            Err(SanctumError::Forbidden)
        }
    }

    /// Enforces that `token` grants AT LEAST ONE specified ability (OR semantics).
    pub fn authorize_any(
        token: &PersonalAccessToken,
        abilities: &[&str],
    ) -> Result<(), SanctumError> {
        if token.can_any(abilities) {
            Ok(())
        } else {
            Err(SanctumError::Forbidden)
        }
    }
}

fn extract_url_host(raw: &str) -> Option<&str> {
    let (_, after_scheme) = raw.split_once("://")?;
    let authority = after_scheme.split('/').next()?;
    let host_port = authority.rsplit('@').next()?;
    if host_port.is_empty() {
        None
    } else {
        Some(host_port)
    }
}
