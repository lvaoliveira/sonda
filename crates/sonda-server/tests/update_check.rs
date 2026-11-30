//! The update check (ADR-0035), against a fake GitHub served on localhost.

use axum::Router;
use axum::http::StatusCode;
use axum::routing::get;
use sonda_server::update_check::{Latest, check_once};

/// A server whose `/latest` answers `status` and `body`; its URL.
async fn github(status: StatusCode, body: &'static str) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new().route("/latest", get(move || async move { (status, body) }));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{address}/latest")
}

#[tokio::test]
async fn a_newer_release_is_recorded_and_a_later_check_can_clear_it() {
    let latest = Latest::default();
    let newer = github(
        StatusCode::OK,
        r#"{"tag_name": "v99.0.0", "body": "notes"}"#,
    )
    .await;
    assert_eq!(
        check_once(&newer, &latest).await.unwrap().as_deref(),
        Some("99.0.0")
    );
    assert_eq!(latest.newer().as_deref(), Some("99.0.0"));

    // The server was upgraded past it, or the release was withdrawn.
    let older = github(StatusCode::OK, r#"{"tag_name": "v0.0.1"}"#).await;
    assert_eq!(check_once(&older, &latest).await.unwrap(), None);
    assert_eq!(latest.newer(), None);
}

#[tokio::test]
async fn a_failed_check_keeps_what_was_known() {
    let latest = Latest::default();
    latest.set(Some("99.0.0".into()));
    for url in [
        github(StatusCode::INTERNAL_SERVER_ERROR, "").await,
        github(StatusCode::OK, "<html>a captive portal</html>").await,
        github(StatusCode::OK, r#"{"tag_name": "nightly"}"#).await,
        // Nothing listens there.
        "http://127.0.0.1:9/latest".to_string(),
    ] {
        assert!(check_once(&url, &latest).await.is_err(), "{url}");
        assert_eq!(latest.newer().as_deref(), Some("99.0.0"), "{url}");
    }
}
