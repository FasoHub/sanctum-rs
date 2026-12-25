use fasohub_sanctum::{
    hash_token, info, migration_down, migration_up, parse_plain_text_token, verify_token_hash,
    AuthContext, CreateTokenOptions, ListOptions, ManagerConfig, MemoryStore, SanctumError,
    SanctumManager, SqlDialect, Tokenable,
};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime};

#[test]
fn exposes_public_package_info() {
    let meta = info();
    assert_eq!(meta.name, "fasohub-sanctum");
    assert_eq!(meta.target, "laravel-rust");
    assert_eq!(meta.php_reference, "laravel/sanctum");
}

#[test]
fn token_lifecycle_throttling_expiration_and_pruning() {
    let base_time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let mgr = SanctumManager::new(
        MemoryStore::new(),
        ManagerConfig::default()
            .with_token_prefix("fh_")
            .with_last_used_throttle(Some(Duration::from_secs(60))),
    );

    let user = Tokenable::new("App\\Models\\User", "user-42");
    let created = mgr
        .create_token_at(
            &user,
            "mobile-client",
            CreateTokenOptions::default()
                .with_abilities(["orders:read", "orders:write"])
                .with_expires_at(base_time + Duration::from_secs(600)),
            base_time,
        )
        .expect("token creation should succeed");

    let expected_prefix = format!("{}|fh_", created.access_token.id);
    assert!(created.plain_text_token.starts_with(&expected_prefix));
    assert_eq!(created.access_token.token_hash.len(), 64);
    assert_ne!(created.access_token.token_hash, created.plain_text_token);

    // 1. Authenticate using "<id>|<secret>"
    let authed = mgr
        .authenticate_token_at(&created.plain_text_token, base_time)
        .expect("token should authenticate");
    assert_eq!(authed.tokenable(), user);
    assert_eq!(authed.last_used_at, Some(base_time));
    assert!(authed.can("orders:read"));
    assert!(authed.cant("orders:delete"));
    assert!(authed.can_all(&["orders:read", "orders:write"]));
    assert!(!authed.can_all(&["orders:read", "orders:delete"]));
    assert!(authed.can_any(&["orders:delete", "orders:write"]));

    // 2. Fallback authentication using raw secret inside throttle window
    let (_, raw_secret) = created
        .plain_text_token
        .split_once('|')
        .expect("token should contain pipe");
    let t_plus_30 = base_time + Duration::from_secs(30);
    let authed_raw = mgr
        .authenticate_token_at(raw_secret, t_plus_30)
        .expect("raw secret fallback should authenticate");
    assert_eq!(authed_raw.last_used_at, Some(base_time));

    // 3. Past throttle window -> last_used_at updates
    let t_plus_90 = base_time + Duration::from_secs(90);
    let authed_later = mgr
        .authenticate_token_at(&created.plain_text_token, t_plus_90)
        .expect("token should authenticate after throttle window");
    assert_eq!(authed_later.last_used_at, Some(t_plus_90));

    // 4. Tampered token rejected
    let tampered = format!("{}x", created.plain_text_token);
    assert_eq!(
        mgr.authenticate_token_at(&tampered, t_plus_90),
        Err(SanctumError::InvalidToken)
    );

    // 5. Expired token rejected
    let t_expired = base_time + Duration::from_secs(700);
    assert_eq!(
        mgr.authenticate_token_at(&created.plain_text_token, t_expired),
        Err(SanctumError::TokenExpired)
    );

    // 6. Prune removes expired token
    let pruned = mgr
        .prune_expired(t_expired, Some(100))
        .expect("prune should succeed");
    assert_eq!(pruned, 1);
}

#[test]
fn parses_and_verifies_tokens_strictly() {
    let parsed = parse_plain_text_token("7|secretValue").expect("valid token");
    assert_eq!(parsed.id, Some(7));
    assert_eq!(parsed.secret, "secretValue");

    let raw = parse_plain_text_token("secretWithoutId").expect("valid raw token");
    assert_eq!(raw.id, None);
    assert_eq!(raw.secret, "secretWithoutId");

    for bad in [
        "", " 1|abc", "0|abc", "-2|abc", "abc|def", "1|", "|abc", "1|a|b",
    ] {
        assert_eq!(parse_plain_text_token(bad), Err(SanctumError::InvalidToken));
    }

    let digest = hash_token("my-secret-value");
    assert!(verify_token_hash("my-secret-value", &digest));
    assert!(!verify_token_hash("wrong-secret", &digest));
}

#[test]
fn spa_stateful_origin_csrf_and_acting_as() {
    let mgr = SanctumManager::new(
        MemoryStore::new(),
        ManagerConfig::default().with_stateful_domains(["app.fasohub.dev", "localhost:5173"]),
    );

    assert!(mgr.is_stateful_origin(Some("https://app.fasohub.dev/dashboard")));
    assert!(mgr.is_stateful_origin(Some("http://localhost:5173")));
    assert!(!mgr.is_stateful_origin(Some("https://evil.example.com")));
    assert!(!mgr.is_stateful_origin(None));

    // Safe HTTP method skips CSRF
    assert!(mgr.validate_csrf("GET", None, None).is_ok());
    // Mutating method requires matching cookie & header
    assert_eq!(
        mgr.validate_csrf("POST", Some("tok123"), None),
        Err(SanctumError::CsrfMismatch)
    );
    assert_eq!(
        mgr.validate_csrf("POST", Some("tok123"), Some("tok999")),
        Err(SanctumError::CsrfMismatch)
    );
    assert!(mgr
        .validate_csrf("POST", Some("tok123"), Some("tok123"))
        .is_ok());

    // Bearer extraction
    assert_eq!(
        SanctumManager::<MemoryStore>::extract_bearer_token(Some("Bearer 1|abc")),
        Some("1|abc")
    );
    assert_eq!(
        SanctumManager::<MemoryStore>::extract_bearer_token(Some("Basic xyz")),
        None
    );

    // ActingAs + authorize helpers
    let ctx = AuthContext::acting_as(Tokenable::new("User", "99"), &["posts:read"]);
    assert!(SanctumManager::<MemoryStore>::authorize_all(&ctx.token, &["posts:read"]).is_ok());
    assert_eq!(
        SanctumManager::<MemoryStore>::authorize_all(&ctx.token, &["posts:read", "posts:write"]),
        Err(SanctumError::Forbidden)
    );
    assert!(SanctumManager::<MemoryStore>::authorize_any(
        &ctx.token,
        &["posts:write", "posts:read"]
    )
    .is_ok());
}

#[test]
fn revocation_pagination_and_thread_safety() {
    let mgr = Arc::new(SanctumManager::new(
        MemoryStore::new(),
        ManagerConfig::default().with_last_used_throttle(Some(Duration::ZERO)),
    ));

    let user = Tokenable::new("User", "500");
    for idx in 1..=5 {
        mgr.create_token(&user, &format!("dev-{idx}"), CreateTokenOptions::default())
            .expect("create token");
    }

    let page = mgr
        .list_tokens(
            &user,
            ListOptions {
                limit: 2,
                offset: 1,
            },
        )
        .expect("list tokens");
    assert_eq!(page.len(), 2);
    assert_eq!(page[0].id, 4);
    assert_eq!(page[1].id, 3);

    mgr.revoke_token(1).expect("revoke single token");
    let remaining = mgr.revoke_all_tokens(&user).expect("revoke all");
    assert_eq!(remaining, 4);

    // Concurrent create -> authenticate -> revoke across 8 threads
    let mut handles = Vec::new();
    for t in 0..8 {
        let mgr_clone = Arc::clone(&mgr);
        handles.push(thread::spawn(move || {
            let owner = Tokenable::new("User", format!("worker-{t}"));
            let created = mgr_clone
                .create_token(&owner, "concurrent", CreateTokenOptions::default())
                .expect("concurrent create");
            for _ in 0..10 {
                mgr_clone
                    .authenticate_token(&created.plain_text_token)
                    .expect("concurrent auth");
            }
            mgr_clone
                .revoke_token(created.access_token.id)
                .expect("concurrent revoke");
        }));
    }
    for handle in handles {
        handle.join().expect("thread should not panic");
    }
}

#[test]
fn embedded_migrations_cover_all_dialects() {
    for dialect in [SqlDialect::Postgres, SqlDialect::MySql, SqlDialect::Sqlite] {
        let up = migration_up(dialect);
        let down = migration_down(dialect);
        assert!(up.contains("personal_access_tokens"));
        assert!(up.contains("idx_pat_token_unique"));
        assert!(down.contains("DROP TABLE IF EXISTS personal_access_tokens"));
    }
}
