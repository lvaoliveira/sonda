//! The server as `main` starts it: `run` connects, migrates, serves the API
//! and the metrics listener, and stops on SIGTERM. Database tests skip
//! without SONDA_TEST_DATABASE_URL (see server.rs).
#![cfg(unix)]

mod common;

use common::TestDb;
use sonda_server::config::{Config, Env};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct Vars(Vec<(&'static str, String)>);

impl Env for Vars {
    fn var(&self, name: &str) -> Option<String> {
        self.0
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.clone())
    }
}

/// An address nothing listens on yet.
fn free_address() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

/// The status line and body of `GET path`, or None while nothing answers.
async fn get(address: SocketAddr, path: &str) -> Option<(u16, String)> {
    let mut stream = TcpStream::connect(address).await.ok()?;
    let request = format!("GET {path} HTTP/1.0\r\nHost: test\r\n\r\n");
    stream.write_all(request.as_bytes()).await.ok()?;
    let mut response = String::new();
    stream.read_to_string(&mut response).await.ok()?;
    let status = response.split(' ').nth(1)?.parse().ok()?;
    let body = response.split_once("\r\n\r\n")?.1.to_string();
    Some((status, body))
}

async fn until_up(address: SocketAddr, path: &str) -> (u16, String) {
    for _ in 0..200 {
        if let Some(answer) = get(address, path).await {
            return answer;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("nothing answered at {address}{path}");
}

#[tokio::test(flavor = "multi_thread")]
async fn run_serves_the_api_and_metrics_and_stops_on_sigterm() {
    let Some(db) = TestDb::new().await else {
        return;
    };
    let url = std::env::var("SONDA_TEST_DATABASE_URL").unwrap();
    let (listen, metrics) = (free_address(), free_address());
    let base = Config::load(listen, None, &Vars(vec![("DATABASE_URL", url)])).unwrap();
    let config = Config {
        database: (*db.pool.connect_options()).clone(),
        admin: Some(("ada".into(), "a long enough passphrase".into())),
        metrics_listen: Some(metrics),
        plain_http: true,
        thin_analyses_after_days: Some(30),
        // Nothing answers there: the sync logs its failure and goes on.
        advisory_sync: Some("http://127.0.0.1:9".into()),
        // Never GitHub from a test; this one fails the same way.
        update_check: Some("http://127.0.0.1:9".into()),
        ..base
    };
    let server = tokio::spawn(sonda_server::run(config));

    let (status, body) = until_up(listen, "/api/health").await;
    assert_eq!((status, body.contains("ok")), (200, true), "{body}");
    let (status, body) = until_up(metrics, "/metrics").await;
    assert_eq!(status, 200, "{body}");
    // Started before the first request: the first admin exists, and the
    // schema is migrated.
    let admins: (i64,) = sqlx::query_as("SELECT count(*) FROM users WHERE username = 'ada'")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(admins.0, 1);

    // The shutdown handlers are installed once the server answers.
    let killed = std::process::Command::new("kill")
        .arg(std::process::id().to_string())
        .status()
        .unwrap();
    assert!(killed.success());
    let stopped = tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("the server stops on SIGTERM")
        .unwrap();
    assert!(stopped.is_ok(), "{stopped:?}");
}
