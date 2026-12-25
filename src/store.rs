//! Persistence trait (`TokenStore`) and thread-safe in-memory implementation (`MemoryStore`).

use crate::error::SanctumError;
use crate::token::{PersonalAccessToken, Tokenable};
use std::collections::HashMap;
use std::sync::RwLock;
use std::time::SystemTime;

/// Pagination options for listing personal access tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListOptions {
    /// Maximum number of records to return (`0` means no limit in `MemoryStore`).
    pub limit: usize,
    /// Number of leading records to skip.
    pub offset: usize,
}

impl Default for ListOptions {
    fn default() -> Self {
        Self {
            limit: 50,
            offset: 0,
        }
    }
}

/// Persistence contract for Sanctum personal access tokens.
pub trait TokenStore: Send + Sync {
    /// Inserts a new token record and returns the stored record with its assigned ID.
    fn create(&self, token: &PersonalAccessToken) -> Result<PersonalAccessToken, SanctumError>;

    /// Retrieves a token by primary key.
    fn find_by_id(&self, id: i64) -> Result<PersonalAccessToken, SanctumError>;

    /// Retrieves a token by its SHA-256 hex digest.
    fn find_by_hash(&self, token_hash: &str) -> Result<PersonalAccessToken, SanctumError>;

    /// Lists tokens owned by `tokenable`, sorted newest first (ID descending).
    fn list_by_tokenable(
        &self,
        tokenable: &Tokenable,
        opts: ListOptions,
    ) -> Result<Vec<PersonalAccessToken>, SanctumError>;

    /// Updates `last_used_at` only if currently `None` or older than `min_threshold`.
    fn touch_last_used(
        &self,
        id: i64,
        used_at: SystemTime,
        min_threshold: SystemTime,
    ) -> Result<(), SanctumError>;

    /// Deletes a single token by ID.
    fn delete_by_id(&self, id: i64) -> Result<(), SanctumError>;

    /// Deletes all tokens belonging to `tokenable` and returns the deleted count.
    fn delete_all_by_tokenable(&self, tokenable: &Tokenable) -> Result<u64, SanctumError>;

    /// Deletes tokens expired at or before `before`, bounded by `batch_size` when `Some`.
    fn prune_expired(
        &self,
        before: SystemTime,
        batch_size: Option<usize>,
    ) -> Result<u64, SanctumError>;
}

#[derive(Debug, Default)]
struct MemoryState {
    next_id: i64,
    by_id: HashMap<i64, PersonalAccessToken>,
    by_hash: HashMap<String, i64>,
}

/// Thread-safe in-memory `TokenStore` suitable for tests and local development.
#[derive(Debug)]
pub struct MemoryStore {
    state: RwLock<MemoryState>,
}

impl Default for MemoryStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryStore {
    /// Creates an empty `MemoryStore`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: RwLock::new(MemoryState {
                next_id: 1,
                by_id: HashMap::new(),
                by_hash: HashMap::new(),
            }),
        }
    }
}

impl TokenStore for MemoryStore {
    fn create(&self, token: &PersonalAccessToken) -> Result<PersonalAccessToken, SanctumError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| SanctumError::Store("memory store lock poisoned".to_string()))?;

        if guard.by_hash.contains_key(&token.token_hash) {
            return Err(SanctumError::InvalidInput(
                "duplicate token hash".to_string(),
            ));
        }

        let id = guard.next_id;
        guard.next_id += 1;

        let mut stored = token.clone();
        stored.id = id;

        guard.by_hash.insert(stored.token_hash.clone(), id);
        guard.by_id.insert(id, stored.clone());
        Ok(stored)
    }

    fn find_by_id(&self, id: i64) -> Result<PersonalAccessToken, SanctumError> {
        let guard = self
            .state
            .read()
            .map_err(|_| SanctumError::Store("memory store lock poisoned".to_string()))?;

        guard
            .by_id
            .get(&id)
            .cloned()
            .ok_or(SanctumError::TokenNotFound)
    }

    fn find_by_hash(&self, token_hash: &str) -> Result<PersonalAccessToken, SanctumError> {
        let guard = self
            .state
            .read()
            .map_err(|_| SanctumError::Store("memory store lock poisoned".to_string()))?;

        let Some(&id) = guard.by_hash.get(token_hash) else {
            return Err(SanctumError::TokenNotFound);
        };
        guard
            .by_id
            .get(&id)
            .cloned()
            .ok_or(SanctumError::TokenNotFound)
    }

    fn list_by_tokenable(
        &self,
        tokenable: &Tokenable,
        opts: ListOptions,
    ) -> Result<Vec<PersonalAccessToken>, SanctumError> {
        let guard = self
            .state
            .read()
            .map_err(|_| SanctumError::Store("memory store lock poisoned".to_string()))?;

        let mut matched: Vec<PersonalAccessToken> = guard
            .by_id
            .values()
            .filter(|t| {
                t.tokenable_type == tokenable.tokenable_type
                    && t.tokenable_id == tokenable.tokenable_id
            })
            .cloned()
            .collect();

        matched.sort_by(|a, b| b.id.cmp(&a.id));

        if opts.offset >= matched.len() {
            return Ok(Vec::new());
        }

        let sliced = &matched[opts.offset..];
        let result = if opts.limit > 0 && opts.limit < sliced.len() {
            sliced[..opts.limit].to_vec()
        } else {
            sliced.to_vec()
        };
        Ok(result)
    }

    fn touch_last_used(
        &self,
        id: i64,
        used_at: SystemTime,
        min_threshold: SystemTime,
    ) -> Result<(), SanctumError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| SanctumError::Store("memory store lock poisoned".to_string()))?;

        let Some(tok) = guard.by_id.get_mut(&id) else {
            return Err(SanctumError::TokenNotFound);
        };

        let should_update = tok
            .last_used_at
            .is_none_or(|last| last < min_threshold);
        if should_update {
            tok.last_used_at = Some(used_at);
            tok.updated_at = used_at;
        }
        Ok(())
    }

    fn delete_by_id(&self, id: i64) -> Result<(), SanctumError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| SanctumError::Store("memory store lock poisoned".to_string()))?;

        let Some(removed) = guard.by_id.remove(&id) else {
            return Err(SanctumError::TokenNotFound);
        };
        guard.by_hash.remove(&removed.token_hash);
        Ok(())
    }

    fn delete_all_by_tokenable(&self, tokenable: &Tokenable) -> Result<u64, SanctumError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| SanctumError::Store("memory store lock poisoned".to_string()))?;

        let ids: Vec<i64> = guard
            .by_id
            .values()
            .filter(|t| {
                t.tokenable_type == tokenable.tokenable_type
                    && t.tokenable_id == tokenable.tokenable_id
            })
            .map(|t| t.id)
            .collect();

        let count = ids.len() as u64;
        for id in ids {
            if let Some(removed) = guard.by_id.remove(&id) {
                guard.by_hash.remove(&removed.token_hash);
            }
        }
        Ok(count)
    }

    fn prune_expired(
        &self,
        before: SystemTime,
        batch_size: Option<usize>,
    ) -> Result<u64, SanctumError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| SanctumError::Store("memory store lock poisoned".to_string()))?;

        let mut ids: Vec<i64> = guard
            .by_id
            .values()
            .filter(|t| t.expires_at.is_some_and(|exp| exp <= before))
            .map(|t| t.id)
            .collect();

        if let Some(limit) = batch_size {
            ids.truncate(limit);
        }

        let count = ids.len() as u64;
        for id in ids {
            if let Some(removed) = guard.by_id.remove(&id) {
                guard.by_hash.remove(&removed.token_hash);
            }
        }
        Ok(count)
    }
}
