//! The text checks of SonarQube's PHP security rules
//! ([ADR-0041](../../../../../docs/adr/0041-php-parity-5.md)): which
//! clear-text URLs are exceptions, and the parts of Java's URI parser
//! they and the credential rule rely on.

use std::sync::LazyLock;

use regex::Regex;

/// The clear-text protocols S5332 looks for.
pub(super) const CLEARTEXT_PREFIXES: &[&str] = &["http://", "ftp://", "telnet://"];

/// Hosts of URIs that name XML namespaces and schemas.
const NAMESPACE_HOSTS: &[&str] = &[
    "www.w3.org",
    "xml.apache.org",
    "schemas.xmlsoap.org",
    "schemas.openxmlformats.org",
    "rdfs.org",
    "purl.org",
    "xmlns.com",
    "schemas.google.com",
    "a9.com",
    "ns.adobe.com",
    "ltsc.ieee.org",
    "docbook.org",
    "graphml.graphdrawing.org",
    "json-schema.org",
];

/// A loopback address, IPv4 or IPv6.
pub(super) static LOOPBACK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^127(?:\.[0-9]+){0,2}\.[0-9]+$|^(?:0*:){0,7}?:?0*1$").expect("valid pattern")
});

/// Whether a clear-text URL (in lower case) is one SonarQube lets be: one
/// with no host, or whose host is local, a namespace's, or an example's.
/// A text that isn't a URI isn't an exception.
pub(super) fn has_exception_host(url: &str) -> bool {
    let Some(uri) = parse_uri(url) else {
        return false;
    };
    let Some(host) = uri.host.or(uri.authority) else {
        return true;
    };
    let example = |domain: &str| {
        host == domain
            || host
                .strip_suffix(domain)
                .is_some_and(|rest| rest.ends_with('.'))
    };
    host == "localhost"
        || LOOPBACK.is_match(&host)
        || NAMESPACE_HOSTS.contains(&host.as_str())
        || example("example.com")
        || example("example.org")
        || example("test.com")
}

// ------------------------------------------------------------ URIs

/// What Java's `java.net.URI` finds in a text that parses.
#[derive(Debug, Default)]
pub(super) struct Uri {
    pub(super) scheme: Option<String>,
    /// A registry-based authority, which has no host.
    pub(super) authority: Option<String>,
    pub(super) user_info: Option<String>,
    pub(super) host: Option<String>,
}

const MARK: &str = "-_.!~*'()";
const PATH: &str = ":@&=+$,;/";
const URIC: &str = ";/?:@&=+$,[]";
const USERINFO: &str = ";:&=+$,";
const REG_NAME: &str = "$,;:@&=+";
const SERVER: &str = ";:&=+$,.:@[]";

fn is_unreserved(c: char) -> bool {
    c.is_ascii_alphanumeric() || MARK.contains(c)
}

/// Java's "other" characters: visible ones beyond ASCII.
fn is_other(c: char) -> bool {
    !c.is_ascii() && !c.is_whitespace() && !c.is_control()
}

/// Whether every character of `s` is unreserved, escaped (`%41`), visible
/// beyond ASCII, or in `extra`.
fn legal(s: &str, extra: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    for (at, c) in s.char_indices() {
        if at < i {
            continue;
        }
        if c == '%' {
            let hex = |k: usize| b.get(k).is_some_and(u8::is_ascii_hexdigit);
            if !(hex(at + 1) && hex(at + 2)) {
                return false;
            }
            i = at + 3;
        } else if !(is_unreserved(c) || is_other(c) || extra.contains(c)) {
            return false;
        }
    }
    true
}

/// Java's `new URI(text)`: none when it throws.
pub(super) fn parse_uri(s: &str) -> Option<Uri> {
    let mut uri = Uri::default();
    let stop = s.find(['/', '?', '#']).unwrap_or(s.len());
    let rest = match s[..stop].find(':') {
        Some(0) => return None,
        Some(colon) => {
            let scheme = &s[..colon];
            let mut c = scheme.chars();
            let valid = c.next().is_some_and(|f| f.is_ascii_alphabetic())
                && c.all(|k| k.is_ascii_alphanumeric() || "+-.".contains(k));
            if !valid {
                return None;
            }
            uri.scheme = Some(scheme.to_string());
            let rest = &s[colon + 1..];
            if !rest.starts_with('/') {
                // Opaque: `mailto:a@b`.
                let (part, fragment) = rest.split_once('#').unwrap_or((rest, ""));
                return (!rest.is_empty() && legal(part, URIC) && legal(fragment, URIC))
                    .then_some(uri);
            }
            rest
        }
        None => s,
    };
    hierarchical(rest, &mut uri).then_some(uri)
}

fn hierarchical(s: &str, uri: &mut Uri) -> bool {
    let mut p = s;
    if let Some(after) = p.strip_prefix("//") {
        let end = after.find(['/', '?', '#']).unwrap_or(after.len());
        if end > 0 {
            if !authority(&after[..end], uri) {
                return false;
            }
        } else if end == after.len() {
            return false;
        }
        p = &after[end..];
    }
    let (before_fragment, fragment) = match p.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (p, None),
    };
    let (path, query) = match before_fragment.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (before_fragment, None),
    };
    legal(path, PATH)
        && query.is_none_or(|q| legal(q, URIC))
        && fragment.is_none_or(|f| legal(f, URIC))
}

fn authority(a: &str, uri: &mut Uri) -> bool {
    let server_chars = legal(a, SERVER);
    let reg_chars = legal(a, REG_NAME);
    if server_chars && let Some((user_info, host)) = server(a) {
        uri.user_info = user_info;
        uri.host = Some(host);
        return true;
    }
    // Registry-based: no host.
    if reg_chars {
        uri.authority = Some(a.to_string());
    }
    reg_chars
}

/// `[userinfo@]host[:port]`: the user info and the host.
fn server(a: &str) -> Option<(Option<String>, String)> {
    let (user_info, rest) = match a.find('@') {
        Some(at) => {
            let user = &a[..at];
            if !legal(user, USERINFO) {
                return None;
            }
            (Some(user.to_string()), &a[at + 1..])
        }
        None => (None, a),
    };
    let (host, after) = if rest.starts_with('[') {
        let end = rest.find(']')?;
        let inside = &rest[1..end];
        if inside.is_empty()
            || !inside
                .chars()
                .all(|c| c.is_ascii_hexdigit() || ":.".contains(c))
        {
            return None;
        }
        (&rest[..=end], &rest[end + 1..])
    } else {
        let end = ipv4_end(rest).or_else(|| hostname_end(rest))?;
        (&rest[..end], &rest[end..])
    };
    let port_ok = after.is_empty()
        || after
            .strip_prefix(':')
            .is_some_and(|p| p.chars().all(|c| c.is_ascii_digit()));
    port_ok.then(|| (user_info, host.to_string()))
}

/// Where an IPv4 address at the start of `s` ends, when it's followed by
/// nothing or a port.
fn ipv4_end(s: &str) -> Option<usize> {
    let end = s.find(':').unwrap_or(s.len());
    let parts: Vec<&str> = s[..end].split('.').collect();
    let valid = parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 3
                && p.chars().all(|c| c.is_ascii_digit())
                && p.parse::<u16>().is_ok_and(|n| n <= 255)
        });
    valid.then_some(end)
}

/// Where a host name at the start of `s` ends: labels of letters, digits
/// and inner dashes, the last one starting with a letter.
fn hostname_end(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    let mut p = 0;
    let mut last_label = None;
    while b.get(p).is_some_and(u8::is_ascii_alphanumeric) {
        last_label = Some(p);
        p = label_end(b, p)?;
        if b.get(p) != Some(&b'.') {
            break;
        }
        p += 1;
    }
    if p < b.len() && b[p] != b':' {
        return None;
    }
    let label = last_label?;
    (label == 0 || b[label].is_ascii_alphabetic()).then_some(p)
}

/// The end of the label starting at `start`, letters, digits and inner
/// hyphens; `None` if it ends with a hyphen.
fn label_end(b: &[u8], start: usize) -> Option<usize> {
    let mut p = start;
    while b
        .get(p)
        .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'-')
    {
        p += 1;
    }
    (b[p - 1] != b'-').then_some(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uris_parse_as_java_parses_them() {
        let uri = parse_uri("mysql://root:pw@db.local:3306/x").expect("parses");
        assert_eq!(uri.user_info.as_deref(), Some("root:pw"));
        assert_eq!(uri.host.as_deref(), Some("db.local"));
        assert!(parse_uri("http://a b").is_none());
        assert!(parse_uri("http://x/{id}").is_none());
        assert!(parse_uri("http://").is_none());
        // An underscore makes the authority a registry name, with no host.
        let registry = parse_uri("http://my_host/x").expect("parses");
        assert_eq!(
            (registry.host, registry.authority.as_deref()),
            (None, Some("my_host"))
        );
        assert_eq!(parse_uri("http://1.2.3/x").expect("parses").host, None);
    }

    #[test]
    fn clear_text_urls_to_local_namespace_or_example_hosts_are_exceptions() {
        for url in [
            "http://localhost/x",
            "http://localhost:8080/x",
            "http://127.0.0.1",
            "http://www.w3.org/2000/svg",
            "http://foo.example.com",
            "http:/no/authority",
        ] {
            assert!(has_exception_host(url), "{url}");
        }
        for url in [
            "http://example.org.evil.com",
            "http://intranet/{id}",
            "http://a.b.com",
        ] {
            assert!(!has_exception_host(url), "{url}");
        }
    }
}
