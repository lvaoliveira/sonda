//! Server tests. Those that need PostgreSQL run against a fresh database
//! created on the server named by SONDA_TEST_DATABASE_URL, and are skipped
//! when it is unset, unless SONDA_REQUIRE_DB_TESTS is set (as in CI), which
//! turns a missing database into a failure instead of a silent skip.

mod common;

use axum::http::StatusCode;
use common::{TestDb, get, state, unreachable_pool};
use sonda_server::{db, http};

#[tokio::test]
async fn migrations_create_the_schema_and_rerun_cleanly() {
    let Some(db) = TestDb::new().await else {
        return;
    };
    db::migrate(&db.pool).await.unwrap();
    db::migrate(&db.pool).await.unwrap();
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT table_name::text FROM information_schema.tables
         WHERE table_schema = 'public' AND table_name NOT LIKE '\\_sqlx%'
         ORDER BY table_name",
    )
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert_eq!(
        tables,
        [
            "advisories",
            "advisory_imports",
            "advisory_packages",
            "advisory_sync",
            "analyses",
            "analysis_dependencies",
            "analysis_files",
            "api_tokens",
            "decorations",
            "deleted_projects",
            "dependency_review_events",
            "dependency_reviews",
            "encrypted_secrets",
            "github_app",
            "issue_events",
            "issues",
            "new_code_resets",
            "project_changes",
            // The view (migration 0030): information_schema.tables lists views too.
            "project_off_rules",
            "project_rule_settings",
            "projects",
            "quality_gates",
            "rule_profile_rules",
            "rule_profiles",
            "sessions",
            "sign_in_failures",
            "sources",
            "users"
        ]
    );
}

#[tokio::test]
async fn foreign_keys_on_tables_that_grow_with_uploads_are_indexed() {
    // Deleting a row checks every foreign key that points at it: without an
    // index, that's a scan of the whole table, for each row deleted.
    // Retention deletes analyses daily, and with a million issues each one
    // took 340 ms to delete.
    let Some(db) = TestDb::new().await else {
        return;
    };
    db::migrate(&db.pool).await.unwrap();
    let unindexed: Vec<(String, String)> = sqlx::query_as(
        "SELECT c.conrelid::regclass::text, a.attname::text
         FROM pg_constraint c
         JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = c.conkey[1]
         WHERE c.contype = 'f'
           AND c.conrelid::regclass::text IN
               ('analyses', 'issues', 'issue_events', 'analysis_files', 'analysis_dependencies')
           AND NOT EXISTS (SELECT 1 FROM pg_index i
                           WHERE i.indrelid = c.conrelid AND i.indkey[0] = c.conkey[1])
         ORDER BY 1, 2",
    )
    .fetch_all(&db.pool)
    .await
    .unwrap();
    // API tokens are revoked, never deleted.
    assert_eq!(
        unindexed,
        [("analyses".to_string(), "token_id".to_string())]
    );
}

#[tokio::test]
async fn the_schema_rejects_invalid_data() {
    let Some(db) = TestDb::new().await else {
        return;
    };
    db::migrate(&db.pool).await.unwrap();
    for key in ["../x", "-x", "", "a b"] {
        let insert = sqlx::query("INSERT INTO projects (key) VALUES ($1)")
            .bind(key)
            .execute(&db.pool)
            .await;
        assert!(insert.is_err(), "accepted project key {key:?}");
    }
    let bad_digest = sqlx::query("INSERT INTO sources (sha256, content) VALUES ($1, '')")
        .bind(vec![0u8; 31])
        .execute(&db.pool)
        .await;
    assert!(bad_digest.is_err(), "accepted a 31-byte sha256");
}

#[tokio::test]
async fn health_is_ok_when_the_database_answers() {
    let Some(db) = TestDb::new().await else {
        return;
    };
    let (status, body) = get(http::router(state(db.pool.clone()), None), "/api/health").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("ok"), "{body}");
}

#[tokio::test]
async fn every_response_carries_a_request_id() {
    use tower::ServiceExt;
    let app = http::router(state(unreachable_pool()), None);
    for path in ["/api/health", "/api/no-such-route"] {
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::get(path)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let id = response.headers()["x-request-id"].to_str().unwrap();
        assert_eq!(id.len(), 32, "{path}: {id}");
    }
}

#[tokio::test]
async fn every_response_carries_the_browsers_security_headers() {
    use tower::ServiceExt;
    let web = tempfile::tempdir().unwrap();
    std::fs::write(web.path().join("index.html"), "<!doctype html>app").unwrap();
    let app = http::router(state(unreachable_pool()), Some(web.path()));
    for path in ["/", "/issues", "/api/health", "/api/no-such-route"] {
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::get(path)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let h = |name: &str| response.headers()[name].to_str().unwrap().to_string();
        let csp = h("content-security-policy");
        for directive in [
            "default-src 'self'",
            "script-src 'self';",
            "object-src 'none'",
            "frame-ancestors 'none'",
            // The App's manifest is posted to GitHub's own page.
            "form-action 'self' https://github.com",
        ] {
            assert!(csp.contains(directive), "{path}: {directive} not in {csp}");
        }
        assert!(!csp.contains("unsafe-eval"), "{csp}");
        assert_eq!(h("x-content-type-options"), "nosniff", "{path}");
        assert_eq!(h("x-frame-options"), "DENY", "{path}");
        assert_eq!(h("referrer-policy"), "same-origin", "{path}");
    }
}

#[tokio::test]
async fn metrics_are_served_on_their_own_router_only() {
    let state = state(unreachable_pool());
    let metrics = state.metrics.clone();
    let api = http::router(state, None);
    get(api.clone(), "/api/no-such-route").await;
    for path in ["/metrics", "/api/metrics"] {
        let (status, _) = get(api.clone(), path).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }
    let (status, body) = get(
        http::metrics_router(metrics, unreachable_pool()),
        "/metrics",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    for line in [
        r#"sonda_http_requests_total{method="GET",route="-",status="404"} 3"#,
        // Read from the pool at scrape time: none open, as it never connects.
        r#"sonda_db_pool_connections{state="idle"} 0"#,
        r#"sonda_db_pool_connections{state="in_use"} 0"#,
        "sonda_db_pool_max_connections 10",
    ] {
        assert!(body.contains(line), "{line} not in\n{body}");
    }
    assert!(body.ends_with("# EOF\n"), "{body}");
}

#[tokio::test]
async fn health_is_503_when_the_database_is_down() {
    let (status, _) = get(http::router(state(unreachable_pool()), None), "/api/health").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn the_web_app_is_served_but_never_for_api_paths() {
    let web = tempfile::tempdir().unwrap();
    std::fs::write(web.path().join("index.html"), "<!doctype html>app").unwrap();
    std::fs::write(web.path().join("app.js"), "console.log(1)").unwrap();
    let app = || http::router(state(unreachable_pool()), Some(web.path()));

    assert_eq!(
        get(app(), "/app.js").await,
        (StatusCode::OK, "console.log(1)".into())
    );
    // Client-side routes get index.html.
    let (status, body) = get(app(), "/issues").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("app"), "{body}");
    // A mistyped API path must not look like success.
    let (status, body) = get(app(), "/api/isues").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(!body.contains("doctype"), "{body}");
    // Paths cannot escape the web directory.
    let (status, _) = get(app(), "/../Cargo.toml").await;
    assert_ne!(status, StatusCode::INTERNAL_SERVER_ERROR);
    let (_, body) = get(app(), "/..%2fCargo.toml").await;
    assert!(!body.contains("[package]"), "{body}");
}
