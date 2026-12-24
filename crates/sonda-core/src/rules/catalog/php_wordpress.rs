//! WordPress's `wp-config.php` rules of SonarQube's PHP analyzer
//! ([ADR-0042](../../../../../docs/adr/0042-php-parity-6.md)): the options a
//! site's configuration sets with `define()`, read as that analyzer reads
//! them. Only a file named exactly `wp-config.php` is read.
//!
//! One pass over the file finds every rule's issues; each rule reports its
//! own.

use std::ops::Range;

use super::php_hotspots_read::{
    argument, callee, is_false_value, is_name, is_string_with_value, is_true_value, operands,
    string_value, unparenthesized,
};
use super::prelude::*;
use super::{js_index, text_of};
use crate::lang::PHP;

macro_rules! wordpress_filters {
    ($($name:ident => $key:literal),* $(,)?) => {
        $(
            fn $name(n: Node, src: &[u8]) -> Vec<Range<usize>> {
                reported(n, src, $key)
            }
        )*
    };
}

wordpress_filters! {
    file_editor => "S6341",
    disabled_updates => "S6343",
    external_requests => "S6345",
    database_repair => "S6346",
    late_options => "S6347",
    unfiltered_html => "S6348",
    misspelled_options => "S6349",
}

macro_rules! wordpress_rule {
    ($id:literal, $name:literal, $description:literal, $message:literal, $category:ident,
     $effort:literal, $key:literal, $filter:ident, $bad:literal, $good:literal) => {
        Rule {
            id: $id,
            name: $name,
            description: $description,
            message: $message,
            category: $category,
            severity: Major,
            effort_minutes: $effort,
            sonar: &[exact($key)],
            check: Check::Query {
                langs: PHP,
                query: "(program) @match",
                filter: Some(FindRanges($filter)),
            },
            example: Some(Example {
                lang: Lang::Php,
                bad: $bad,
                good: $good,
            }),
        }
    };
}

/// The file the rules read, which their examples are analyzed as.
pub(crate) const CONFIG_FILE: &str = "wp-config.php";

pub(super) static RULES: &[Rule] = &[
    wordpress_rule!(
        "php/wordpress-file-editor",
        "Disable direct file editing in WordPress admin interface",
        "Unless `DISALLOW_FILE_EDIT` (or `DISALLOW_FILE_MODS`) is set, an administrator account, or anyone who takes one over, can edit the PHP of plugins and themes from the dashboard and run any code on the server.",
        "Plugin and theme files editor is active",
        Vulnerability,
        5,
        "S6341",
        file_editor,
        "<?php\ndefine('DB_NAME', 'site');\ndefine('DISALLOW_FILE_EDIT', false);\n",
        "<?php\ndefine('DB_NAME', 'site');\ndefine('DISALLOW_FILE_EDIT', true);\n"
    ),
    wordpress_rule!(
        "php/wordpress-auto-update-disabled",
        "Automatic updates should not be disabled",
        "With automatic updates off, security releases of WordPress, its plugins and themes wait for someone to install them by hand, and known vulnerabilities stay open meanwhile.",
        "Make sure deactivating automatic updates is intended.",
        Vulnerability,
        5,
        "S6343",
        disabled_updates,
        "<?php\ndefine('AUTOMATIC_UPDATER_DISABLED', true);\n",
        "<?php\ndefine('WP_AUTO_UPDATE_CORE', 'minor');\n"
    ),
    wordpress_rule!(
        "php/wordpress-external-requests",
        "External requests should be restricted in WordPress to prevent data leaks and SSRF",
        "Unless `WP_HTTP_BLOCK_EXTERNAL` is set, WordPress and its plugins can send requests to any host, which a plugin can leak data through or an attacker can turn against internal services. Allow the hosts needed in `WP_ACCESSIBLE_HOSTS`.",
        "Make sure allowing external requests is intended.",
        Vulnerability,
        5,
        "S6345",
        external_requests,
        "<?php\ndefine('WP_HTTP_BLOCK_EXTERNAL', false);\n",
        "<?php\ndefine('WP_HTTP_BLOCK_EXTERNAL', true);\ndefine('WP_ACCESSIBLE_HOSTS', 'api.wordpress.org');\n"
    ),
    wordpress_rule!(
        "php/wordpress-db-repair",
        "Prevent unauthenticated WordPress database repair for enhanced security",
        "`WP_ALLOW_REPAIR` opens `/wp-admin/maint/repair.php` to anyone, without logging in, who can then keep the database busy repairing and optimizing its tables.",
        "Make sure allowing unauthenticated database repair is intended.",
        Vulnerability,
        5,
        "S6346",
        database_repair,
        "<?php\ndefine('WP_ALLOW_REPAIR', true);\n",
        "<?php\ndefine('WP_ALLOW_REPAIR', false);\n"
    ),
    wordpress_rule!(
        "php/wordpress-late-config",
        "WordPress options should not be defined at the end of \"wp-config.php\"",
        "`wp-settings.php` reads the options as it loads WordPress, so one defined after it is required is ignored.",
        "Configuration options at this location will not be taken into account.",
        CodeSmell,
        5,
        "S6347",
        late_options,
        "<?php\nrequire_once ABSPATH . 'wp-settings.php';\ndefine('WP_POST_REVISIONS', 3);\n",
        "<?php\ndefine('WP_POST_REVISIONS', 3);\nrequire_once ABSPATH . 'wp-settings.php';\n"
    ),
    wordpress_rule!(
        "php/wordpress-unfiltered-html",
        "Prevent unfiltered HTML exposure in WordPress for enhanced security",
        "Unless `DISALLOW_UNFILTERED_HTML` is set, editors and administrators can publish any HTML, scripts included, so one account taken over can attack every visitor.",
        "Make sure allowing unfiltered HTML is intended.",
        Vulnerability,
        5,
        "S6348",
        unfiltered_html,
        "<?php\ndefine('DISALLOW_UNFILTERED_HTML', false);\n",
        "<?php\ndefine('DISALLOW_UNFILTERED_HTML', true);\n"
    ),
    wordpress_rule!(
        "php/wordpress-option-typo",
        "WordPress option names should not be misspelled",
        "An option whose name is one letter off a known one, or differs only in case, is a constant WordPress never reads: the setting it meant to change keeps its default.",
        "Unknown WordPress option: did you mean a known one?",
        CodeSmell,
        2,
        "S6349",
        misspelled_options,
        "<?php\ndefine('WP_DEBUG_LOGS', true);\n",
        "<?php\ndefine('WP_DEBUG_LOG', true);\n"
    ),
];

/// The options WordPress reads from `wp-config.php`.
const KNOWN_OPTIONS: &[&str] = &[
    "ADMIN_COOKIE_PATH",
    "ALTERNATE_WP_CRON",
    "AUTH_KEY",
    "AUTH_SALT",
    "AUTOMATIC_UPDATER_DISABLED",
    "AUTOSAVE_INTERVAL",
    "CONCATENATE_SCRIPTS",
    "COOKIE_DOMAIN",
    "COOKIEPATH",
    "CUSTOM_USER_META_TABLE",
    "CUSTOM_USER_TABLE",
    "DB_CHARSET",
    "DB_COLLATE",
    "DB_HOST",
    "DB_NAME",
    "DB_PASSWORD",
    "DB_USER",
    "DISABLE_WP_CRON",
    "DISALLOW_FILE_EDIT",
    "DISALLOW_FILE_MODS",
    "DO_NOT_UPGRADE_GLOBAL_TABLES",
    "EMPTY_TRASH_DAYS",
    "FORCE_SSL_ADMIN",
    "FS_CHMOD_DIR",
    "FS_CHMOD_FILE",
    "FS_METHOD",
    "FTP_BASE",
    "FTP_CONTENT_DIR",
    "FTP_HOST",
    "FTP_PASS",
    "FTP_PLUGIN_DIR",
    "FTP_PRIKEY",
    "FTP_PUBKEY",
    "FTP_SSL",
    "FTP_USER",
    "IMAGE_EDIT_OVERWRITE",
    "LOGGED_IN_KEY",
    "LOGGED_IN_SALT",
    "NOBLOGREDIRECT",
    "NONCE_KEY",
    "NONCE_SALT",
    "PLUGINDIR",
    "PLUGINS_COOKIE_PATH",
    "SAVEQUERIES",
    "SCRIPT_DEBUG",
    "SECURE_AUTH_KEY",
    "SECURE_AUTH_SALT",
    "SITECOOKIEPATH",
    "STYLESHEETPATH",
    "TEMPLATEPATH",
    "UPLOADS",
    "WP_ACCESSIBLE_HOSTS",
    "WP_ALLOW_MULTISITE",
    "WP_ALLOW_REPAIR",
    "WP_AUTO_UPDATE_CORE",
    "WP_CACHE",
    "WP_CONTENT_DIR",
    "WP_CONTENT_URL",
    "WP_CRON_LOCK_TIMEOUT",
    "WP_DEBUG",
    "WP_DEBUG_DISPLAY",
    "WP_DEBUG_LOG",
    "WP_DISABLE_FATAL_ERROR_HANDLER",
    "WP_ENVIRONMENT_TYPE",
    "WP_HOME",
    "WP_HTTP_BLOCK_EXTERNAL",
    "WPLANG",
    "WP_LANG_DIR",
    "WP_MAX_MEMORY_LIMIT",
    "WP_MEMORY_LIMIT",
    "WP_PLUGIN_DIR",
    "WP_PLUGIN_URL",
    "WP_POST_REVISIONS",
    "WP_SITEURL",
];

// ------------------------------------------------------------ per file

struct Finding {
    rule: &'static str,
    at: Range<usize>,
}

fn reported(n: Node, src: &[u8], rule: &str) -> Vec<Range<usize>> {
    let findings = js_index::memo(src, ("php_wordpress", b""), || findings(n, src));
    findings
        .iter()
        .filter(|f| f.rule == rule)
        .map(|f| f.at.clone())
        .collect()
}

/// The findings of every rule, over the file: none unless it's
/// `wp-config.php`.
fn findings(root: Node, src: &[u8]) -> Vec<Finding> {
    let path = js_index::file_path(src).unwrap_or_default();
    if path.rsplit(['/', '\\']).next() != Some(CONFIG_FILE) {
        return Vec::new();
    }
    let mut options = Vec::new();
    let mut settings_loaded = false;
    let mut out = Vec::new();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if is_settings_inclusion(n, src) {
            settings_loaded = true;
        }
        if let Some(option) = define(n, src) {
            if settings_loaded {
                out.push(Finding {
                    rule: "S6347",
                    at: range(n),
                });
            }
            options.push(option);
        }
        let mut c = n.walk();
        let kids: Vec<Node> = n.named_children(&mut c).collect();
        stack.extend(kids.into_iter().rev());
    }
    // Issues about the whole file are reported on its first line.
    let file = root.named_child(0).map_or(0..0, range);
    file_editor_findings(&options, src, &file, &mut out);
    for option in &options {
        option_findings(option, src, &mut out);
    }
    required_option(
        &options,
        src,
        "WP_HTTP_BLOCK_EXTERNAL",
        "S6345",
        &file,
        &mut out,
    );
    required_option(
        &options,
        src,
        "DISALLOW_UNFILTERED_HTML",
        "S6348",
        &file,
        &mut out,
    );
    out
}

fn range(n: Node) -> Range<usize> {
    n.start_byte()..n.end_byte()
}

/// A `define()` call: the call, its name argument and its value argument.
struct Define<'t> {
    call: Node<'t>,
    name: Option<Node<'t>>,
    value: Option<Node<'t>>,
}

impl Define<'_> {
    /// Whether its name is a string literal of `key`, whatever its case.
    fn is(&self, key: &str, src: &[u8]) -> bool {
        self.name.is_some_and(|n| is_string_with_value(n, src, key))
    }

    /// Whether its value is false, `0`, `''`, `'0'` or `null`.
    fn is_false(&self, src: &[u8]) -> bool {
        self.value.is_some_and(|v| is_false_value(v, src))
    }
}

fn define<'t>(n: Node<'t>, src: &[u8]) -> Option<Define<'t>> {
    if n.kind() != "function_call_expression" {
        return None;
    }
    let function = callee(n);
    let name = text_of(function, src);
    if !is_name(function) || !name.trim_start_matches('\\').eq_ignore_ascii_case("define") {
        return None;
    }
    Some(Define {
        call: n,
        name: argument(n, "constant_name", 0, src),
        value: argument(n, "value", 1, src),
    })
}

/// `require_once ABSPATH . 'wp-settings.php'`, which reads the options.
fn is_settings_inclusion(n: Node, src: &[u8]) -> bool {
    if n.kind() != "require_once_expression" {
        return false;
    }
    let Some(path) = n.named_child(0).map(unparenthesized) else {
        return false;
    };
    operands(path, ".", src)
        .is_some_and(|(_, file)| is_string_with_value(file, src, "wp-settings.php"))
}

/// S6341: the file editor is on unless `DISALLOW_FILE_MODS` is set (to
/// anything but false) or `DISALLOW_FILE_EDIT` is; the last of each counts.
fn file_editor_findings(
    options: &[Define],
    src: &[u8],
    file: &Range<usize>,
    out: &mut Vec<Finding>,
) {
    let last = |key: &str| options.iter().rev().find(|o| o.is(key, src));
    if last("DISALLOW_FILE_MODS").is_some_and(|mods| !mods.is_false(src)) {
        return;
    }
    match last("DISALLOW_FILE_EDIT") {
        None => out.push(Finding {
            rule: "S6341",
            at: file.clone(),
        }),
        Some(edit) if edit.is_false(src) => out.push(Finding {
            rule: "S6341",
            at: range(edit.call),
        }),
        Some(_) => {}
    }
}

/// S6345 and S6348: an option that must be set, and not to false.
fn required_option(
    options: &[Define],
    src: &[u8],
    key: &str,
    rule: &'static str,
    file: &Range<usize>,
    out: &mut Vec<Finding>,
) {
    let set: Vec<&Define> = options.iter().filter(|o| o.is(key, src)).collect();
    if set.is_empty() {
        out.push(Finding {
            rule,
            at: file.clone(),
        });
    }
    out.extend(
        set.into_iter()
            .filter(|o| o.is_false(src))
            .map(|o| Finding {
                rule,
                at: range(o.call),
            }),
    );
}

/// S6343, S6346 and S6349, which look at one option at a time.
fn option_findings(option: &Define, src: &[u8], out: &mut Vec<Finding>) {
    let mut report = |rule| {
        out.push(Finding {
            rule,
            at: range(option.call),
        });
    };
    let value = |check: fn(Node, &[u8]) -> bool| option.value.is_some_and(|v| check(v, src));
    // The key as written; SonarQube tells `WP_AUTO_UPDATE_CORE` apart from
    // the other two in its exact case only.
    let written = option.name.and_then(|n| string_value(n, src));
    if option.is("WP_AUTO_UPDATE_CORE", src)
        || option.is("AUTOMATIC_UPDATER_DISABLED", src)
        || option.is("DISALLOW_FILE_MODS", src)
    {
        let disabled = if written == Some("WP_AUTO_UPDATE_CORE") {
            value(is_false_value)
        } else {
            written.is_some() && value(is_true_value)
        };
        if disabled {
            report("S6343");
        }
    }
    if option.is("WP_ALLOW_REPAIR", src) && value(is_true_value) {
        report("S6346");
    }
    if written.is_some_and(is_misspelled) {
        report("S6349");
    }
}

/// An option that isn't a known one, but differs from one only in case or
/// by a single edit.
fn is_misspelled(name: &str) -> bool {
    !KNOWN_OPTIONS.contains(&name)
        && KNOWN_OPTIONS
            .iter()
            .any(|known| known.eq_ignore_ascii_case(name) || edit_distance(name, known) == 1)
}

/// The Levenshtein distance between two strings.
fn edit_distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let substitution = diagonal + usize::from(ca != *cb);
            diagonal = row[j + 1];
            row[j + 1] = substitution.min(row[j] + 1).min(diagonal + 1);
        }
    }
    row[b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edit_distances() {
        assert_eq!(edit_distance("WP_DEBUG", "WP_DEBUG"), 0);
        assert_eq!(edit_distance("WP_DEBUGG", "WP_DEBUG"), 1);
        assert_eq!(edit_distance("WP_DEBGU", "WP_DEBUG"), 2);
        assert_eq!(edit_distance("", "ABC"), 3);
        assert!(is_misspelled("wp_debug"));
        assert!(is_misspelled("WP_DEBUG_LOGS"));
        assert!(!is_misspelled("WP_DEBUG"));
        assert!(!is_misspelled("MY_PLUGIN_SETTING"));
    }
}
