//! Infrastructure: whether a newer sonda has been released (ADR-0035). On
//! unless SONDA_UPDATE_CHECK=false: at startup and then daily, the server asks
//! GitHub for the latest release, and the web app says when it's newer than
//! this server. The request carries nothing about the installation but the
//! server's version in its User-Agent, as every request the server makes does.

use std::sync::RwLock;
use std::time::Duration;

/// GitHub's latest release of sonda: never a draft or a pre-release.
pub const DEFAULT_URL: &str = "https://api.github.com/repos/lvaoliveira/sonda/releases/latest";
pub const INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
/// A release's JSON, with its notes: a few kilobytes.
const MAX_BYTES: u64 = 1 << 20;

/// The latest release's version, while it's newer than this server.
#[derive(Default)]
pub struct Latest(RwLock<Option<String>>);

impl Latest {
    pub fn newer(&self) -> Option<String> {
        self.0.read().ok()?.clone()
    }

    pub fn set(&self, version: Option<String>) {
        if let Ok(mut v) = self.0.write() {
            *v = version;
        }
    }
}

/// One check: what the latest release is, recorded in `latest`; its version
/// when it's newer than this server.
pub async fn check_once(url: &str, latest: &Latest) -> anyhow::Result<Option<String>> {
    let url = url.to_string();
    let json = tokio::task::spawn_blocking(move || {
        let agent = crate::advisory_sync::agent(Duration::from_secs(60));
        crate::advisory_sync::get(&agent, &url, MAX_BYTES)
    })
    .await??;
    let newer = newer_than(&json, env!("CARGO_PKG_VERSION"))?;
    latest.set(newer.clone());
    Ok(newer)
}

/// The version of the release `json` describes, when it's newer than
/// `current`. Only a plain `x.y.z` tag (`v` optional) counts, so what reaches
/// the web app is three numbers, whatever the response held.
pub fn newer_than(json: &str, current: &str) -> anyhow::Result<Option<String>> {
    #[derive(serde::Deserialize)]
    struct Release {
        tag_name: String,
    }
    let release: Release = serde_json::from_str(json)?;
    let latest = parse(&release.tag_name).ok_or_else(|| {
        anyhow::anyhow!(
            "the latest release's tag {:?} isn't x.y.z",
            release.tag_name
        )
    })?;
    let current =
        parse(current).ok_or_else(|| anyhow::anyhow!("this version {current:?} isn't x.y.z"))?;
    Ok((latest > current).then(|| format!("{}.{}.{}", latest.0, latest.1, latest.2)))
}

/// `v1.2.3` or `1.2.3`, as numbers to compare.
fn parse(version: &str) -> Option<(u64, u64, u64)> {
    let mut parts = version.strip_prefix('v').unwrap_or(version).split('.');
    let mut number = || -> Option<u64> {
        let part = parts.next()?;
        (!part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
            .then(|| part.parse().ok())
            .flatten()
    };
    let version = (number()?, number()?, number()?);
    parts.next().is_none().then_some(version)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(tag: &str) -> String {
        serde_json::json!({ "tag_name": tag, "html_url": "https://example.com", "body": "notes" })
            .to_string()
    }

    #[test]
    fn a_later_release_is_newer() {
        assert_eq!(
            newer_than(&release("v0.5.0"), "0.4.0").unwrap().as_deref(),
            Some("0.5.0")
        );
        assert_eq!(
            newer_than(&release("0.4.1"), "0.4.0").unwrap().as_deref(),
            Some("0.4.1")
        );
        // Compared as numbers, not text.
        assert_eq!(
            newer_than(&release("v0.10.0"), "0.9.0").unwrap().as_deref(),
            Some("0.10.0")
        );
        assert_eq!(
            newer_than(&release("v1.0.0"), "0.99.99")
                .unwrap()
                .as_deref(),
            Some("1.0.0")
        );
    }

    #[test]
    fn the_same_or_an_earlier_release_is_not() {
        assert_eq!(newer_than(&release("v0.4.0"), "0.4.0").unwrap(), None);
        assert_eq!(newer_than(&release("v0.3.2"), "0.4.0").unwrap(), None);
    }

    #[test]
    fn anything_but_a_plain_version_is_an_error() {
        for tag in [
            "v0.5.0-rc.1",
            "v0.5",
            "v0.5.0.1",
            "latest",
            "v0.5.x",
            "",
            "v<script>",
        ] {
            assert!(newer_than(&release(tag), "0.4.0").is_err(), "{tag}");
        }
        assert!(newer_than("not json", "0.4.0").is_err());
        assert!(newer_than("{}", "0.4.0").is_err());
        assert!(newer_than(&release("v0.5.0"), "0.4.0-dev").is_err());
    }

    #[test]
    fn latest_holds_what_was_set() {
        let latest = Latest::default();
        assert_eq!(latest.newer(), None);
        latest.set(Some("0.5.0".into()));
        assert_eq!(latest.newer().as_deref(), Some("0.5.0"));
        latest.set(None);
        assert_eq!(latest.newer(), None);
    }
}
