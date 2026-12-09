//! The rule catalog, one module per language. Each rule records the
//! SonarQube rules it corresponds to (ADR-0007).

/// A taint rule's `find` function (ADR-0027): a request's value reaching
/// this kind of sink, found by the language's taint engine. Defined before
/// the modules, so each of them can use it.
macro_rules! taint_rule_fn {
    ($engine:ident, $name:ident, $kind:ident) => {
        fn $name<'t>(
            m: &crate::semantic::Model<'t>,
            src: &[u8],
        ) -> crate::semantic::taint::TaintResult<'t> {
            crate::semantic::$engine::find(m, src, crate::semantic::taint::SinkKind::$kind)
        }
    };
}

mod c;
mod common;
mod cpp;
mod cpp_security;
mod cs;
mod cs_bugs;
mod cs_classes;
mod cs_dataflow;
mod cs_documented;
pub(crate) use cs_documented::in_csharp_test_project;
mod cs_extra;
mod cs_final;
mod cs_flow;
mod cs_inferred;
mod cs_more;
mod cs_opt;
mod cs_opt2;
mod cs_opt3;
pub(crate) mod cs_project;
mod cs_security;
mod cs_semantic;
mod cs_smells;
mod cs_tail;
mod cs_typed;
mod cs_types;
mod go;
mod go_injection;
mod go_security;
mod java;
mod java_bugs;
mod java_close;
mod java_end;
mod java_extra;
mod java_final;
mod java_final2;
mod java_flow;
mod java_last;
mod java_last2;
mod java_more;

/// Whether a Java comment line reads as code, for the comment walker.
pub(crate) fn java_line_looks_like_code(line: &[u8]) -> bool {
    java_more::line_looks_like_code(line)
}
mod aria;
pub(crate) mod cpp_project;
pub(crate) mod java_project;
mod java_regex;
mod java_rest;
mod java_security;
mod java_smells;
mod java_tail;
mod java_tests;
mod js;
mod js_a11y;
mod js_checks;
mod js_extra;
pub(crate) mod js_index;
mod js_last;
mod js_modern;
mod js_more;
mod js_regex;
mod js_security;
mod js_semantic;
mod js_syntax;
mod js_syntax2;
mod js_vue;
mod php;
mod php_hotspots;
mod php_hotspots_read;
mod php_hotspots_text;
mod php_injection;
mod php_liveness;
mod php_parity;
mod php_parity2;
mod php_parity3;
pub(crate) mod php_project;
#[cfg(test)]
mod php_project_probes;
mod php_regex;
mod php_security;
#[cfg(test)]
mod php_security_probes;
pub(super) mod php_wordpress;
mod py;
mod py_cdk;
mod py_extra;
mod py_final;
mod py_last;
mod py_more;
mod py_quality;
mod py_regex;
mod py_security;
mod regex_checks;
mod rs;
mod rs_correctness;
mod rs_correctness2;
mod rs_extra;
mod rs_more;
mod rs_rest;
mod rs_security;
mod ruby;
mod ruby_injection;
mod ruby_security;
mod slang;
mod slang_rules;
#[cfg(test)]
mod slang_tests;
pub(super) mod standards;

pub(super) use super::Filter::{Find, FindAll, FindRanges, FindSaying, Keep};
pub(super) use super::{Check, Example, Rule, exact, related};
pub(super) use crate::lang::{
    C_CPP, C_ONLY, CPP_ONLY, CSHARP, JAVA, JS_TS, JSX, Lang, PYTHON, RUST, TS,
};
pub(super) use crate::model::Category::{Bug, CodeSmell, Vulnerability};
pub(super) use crate::model::Severity::{Blocker, Critical, Info, Major, Minor};
use std::sync::LazyLock;
pub(super) use tree_sitter::Node;

/// Whether a name holds a credential (a password, a secret, a key), for the
/// rules about hard-coded ones in every language.
/// Words that make a name one that holds a credential.
const CREDENTIAL_WORDS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "apikey",
    "api_key",
    "privatekey",
    "private_key",
    "accesskey",
    "access_key",
];

/// Words that make a name about a credential, not one: where it's read from,
/// or what a form calls it.
const NOT_A_CREDENTIAL: &[&str] = &[
    "table",
    "class",
    "input",
    "column",
    "button",
    "env",
    "file",
    "path",
    "url",
    "name",
    "label",
    "prompt",
    "hint",
    "header",
    "field",
    "flag",
    "param",
    "regex",
    "pattern",
    "format",
    "text",
    "message",
    "msg",
    "title",
    "placeholder",
    "length",
    "policy",
    "hash",
    // Measured on twenty open-source repositories: names about a
    // credential's handling, not holding one (`ScopePasswordResetEmail`,
    // `ErrSitekeySecretMismatch`, `SecretsInherit`, `INVALID_PASSWORD`,
    // `OUTPUT_TOKENS`, `SECRET_MASK`).
    "reset",
    "scope",
    "dir",
    "mismatch",
    "inherit",
    "prefix",
    "mask",
    "tokens",
    "invalid",
    "error",
    "purpose",
    "status",
    "count",
    "limit",
    "redacted",
];

pub(super) fn is_credential_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    CREDENTIAL_WORDS.iter().any(|w| lower.contains(w))
        && !NOT_A_CREDENTIAL.iter().any(|w| lower.contains(w))
}

/// The text of a node.
pub(super) fn text_of<'a>(n: Node, src: &'a [u8]) -> &'a str {
    std::str::from_utf8(&src[n.byte_range()]).unwrap_or_default()
}

/// Calls `f` for `n` and every node below it, in source order.
pub(super) fn visit<'t>(n: Node<'t>, f: &mut impl FnMut(Node<'t>)) {
    f(n);
    let mut c = n.walk();
    for child in n.children(&mut c) {
        visit(child, f);
    }
}

/// A node's text without whitespace, so `a.b` and `a . b` compare equal.
pub(super) fn squeezed(n: Node, src: &[u8]) -> String {
    text_of(n, src)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

/// A mode written as an octal literal: `0777`, `0o666`.
pub(super) fn octal_value(literal: &str) -> Option<u32> {
    let t = literal.replace('_', "");
    let digits = t
        .strip_prefix("0o")
        .or_else(|| t.strip_prefix("0O"))
        .or_else(|| t.strip_prefix('0'))?;
    u32::from_str_radix(digits, 8).ok()
}

/// Words that make a value a placeholder, not a secret.
const PLACEHOLDERS: &[&str] = &[
    "here",
    "your",
    "example",
    "change",
    "xxx",
    "password",
    "secret",
    "sample",
    "dummy",
    "placeholder",
    "enter",
    "insert",
];

/// A value with no digit that says `pass` or `key` (`FTP_PASS`, `api_key`,
/// `user_pass`) names the setting that holds the secret, not the secret.
fn names_another_setting(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    !value.chars().any(|c| c.is_ascii_digit())
        && ["pass", "pwd", "key", "secret", "token"]
            .iter()
            .any(|w| lower.contains(w))
}

/// A value that is a name, not a secret: letters joined by `_`, `-`, `:`,
/// `.` or `/` and nothing else, with no digit anywhere. `"password_reset_email"`,
/// `"X-CSRF-Token"`, `"clientSecret"`, `"standard"`, `"REDACTED"`, `"/etc/secrets"`
/// name a scope, a header, a field, a mode or a path; a credential someone
/// typed has a digit or a symbol in it (`"hunter2"`, `"s3cr3t-value"`). Measured
/// on twenty open-source repositories, every reported value of this shape was
/// a name. A lowercase word used as a password (`"letmein"`) is the trade-off.
pub(super) fn is_a_name_not_a_secret(value: &str) -> bool {
    !value.is_empty()
        && !value.chars().any(|c| c.is_ascii_digit())
        && value
            .chars()
            .all(|c| c.is_ascii_alphabetic() || matches!(c, '_' | '-' | ':' | '.' | '/'))
}

/// Whether the text of a string a credential's name is assigned could be the
/// credential: not empty, a placeholder, a mask, a format, the name of
/// another setting or a name of any kind.
pub(super) fn looks_like_a_secret(t: &str) -> bool {
    t.len() >= 4
        && !is_a_name_not_a_secret(t)
        && !t.contains(char::is_whitespace)
        && !t.contains(['%', '{', '$', '<'])
        && !PLACEHOLDERS.iter().any(|w| t.to_ascii_lowercase().contains(w))
        && !names_another_setting(t)
        // `*****`, `-----`: a mask, not a secret.
        && t.chars().any(|c| c.is_alphanumeric())
        && t.chars().collect::<std::collections::HashSet<_>>().len() > 2
}

/// What the catalog's files share, as `use super::prelude::*`: named here,
/// so a file's imports say where its names come from, and the wildcard is
/// the one Rust and SonarQube allow (a module named `prelude`).
/// The first node below `root`, in source order, that satisfies `pred`,
/// not looking inside a node `descend` refuses (a nested scope, say).
pub(super) fn first_below<'t>(
    root: Node<'t>,
    descend: impl Fn(Node<'t>) -> bool,
    pred: impl Fn(Node<'t>) -> bool,
) -> Option<Node<'t>> {
    let mut cursor = root.walk();
    if !cursor.goto_first_child() {
        return None;
    }
    loop {
        let node = cursor.node();
        if pred(node) {
            return Some(node);
        }
        if descend(node) && cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() || cursor.node().id() == root.id() {
                return None;
            }
        }
    }
}

mod prelude {
    pub(super) use super::{
        Blocker, Bug, C_CPP, C_ONLY, CPP_ONLY, CSHARP, Check, CodeSmell, Critical, Example, Find,
        FindAll, FindRanges, FindSaying, Info, JAVA, JS_TS, JSX, Keep, Lang, Major, Minor, Node,
        PYTHON, RUST, Rule, TS, Vulnerability, bare_except, empty_block, exact, first_below,
        has_equality_operator, no_arguments, not_nullish_comparison, related,
    };
}

/// Every catalog module, in a fixed order (structural rules first, then by
/// language), so reports and docs/rules.md stay deterministic: its rules,
/// and which of them are off by default. A module lists its own
/// off-by-default rules next to their definitions, so a new module only
/// adds its line here.
static MODULES: &[(&[Rule], &[&str])] = &[
    (common::RULES, common::OFF_BY_DEFAULT),
    (js::RULES, &[]),
    (js_security::RULES, &[]),
    (js_modern::RULES, &[]),
    (js_a11y::RULES, &[]),
    (js_extra::RULES, &[]),
    (js_more::RULES, &[]),
    (js_semantic::RULES, js_semantic::OFF_BY_DEFAULT),
    (js_syntax::RULES, js_syntax::OFF_BY_DEFAULT),
    (js_regex::RULES, js_regex::OFF_BY_DEFAULT),
    (js_checks::RULES, js_checks::OFF_BY_DEFAULT),
    (js_last::RULES, js_last::OFF_BY_DEFAULT),
    (js_vue::RULES, js_vue::OFF_BY_DEFAULT),
    (js_syntax2::RULES, js_syntax2::OFF_BY_DEFAULT),
    (py::RULES, &[]),
    (py_security::RULES, &[]),
    (py_quality::RULES, &[]),
    (py_more::RULES, py_more::OFF_BY_DEFAULT),
    (py_extra::RULES, py_extra::OFF_BY_DEFAULT),
    (py_cdk::RULES, &[]),
    (py_regex::RULES, &[]),
    (py_last::RULES, py_last::OFF_BY_DEFAULT),
    (py_final::RULES, py_final::OFF_BY_DEFAULT),
    (java::RULES, &[]),
    (java_security::RULES, &[]),
    (java_bugs::RULES, &[]),
    (java_smells::RULES, java_smells::OFF_BY_DEFAULT),
    (java_more::RULES, &[]),
    (java_tests::RULES, &[]),
    (java_extra::RULES, java_extra::OFF_BY_DEFAULT),
    (java_regex::RULES, java_regex::OFF_BY_DEFAULT),
    (java_last::RULES, java_last::OFF_BY_DEFAULT),
    (java_final::RULES, java_final::OFF_BY_DEFAULT),
    (java_tail::RULES, java_tail::OFF_BY_DEFAULT),
    (java_rest::RULES, &[]),
    (java_flow::RULES, java_flow::OFF_BY_DEFAULT),
    (java_end::RULES, java_end::OFF_BY_DEFAULT),
    (java_close::RULES, java_close::OFF_BY_DEFAULT),
    (java_last2::RULES, java_last2::OFF_BY_DEFAULT),
    (java_final2::RULES, java_final2::OFF_BY_DEFAULT),
    (c::RULES, &[]),
    (cpp::RULES, cpp::OFF_BY_DEFAULT),
    (cs::RULES, cs::OFF_BY_DEFAULT),
    (cs_security::RULES, &[]),
    (cs_bugs::RULES, &[]),
    (cs_smells::RULES, cs_smells::OFF_BY_DEFAULT),
    (cs_more::RULES, cs_more::OFF_BY_DEFAULT),
    (cs_extra::RULES, cs_extra::OFF_BY_DEFAULT),
    (cs_final::RULES, cs_final::OFF_BY_DEFAULT),
    (cs_tail::RULES, cs_tail::OFF_BY_DEFAULT),
    (cs_opt::RULES, cs_opt::OFF_BY_DEFAULT),
    (cs_opt2::RULES, cs_opt2::OFF_BY_DEFAULT),
    (cs_opt3::RULES, cs_opt3::OFF_BY_DEFAULT),
    (cs_typed::RULES, cs_typed::OFF_BY_DEFAULT),
    (cs_classes::RULES, cs_classes::OFF_BY_DEFAULT),
    (cs_flow::RULES, cs_flow::OFF_BY_DEFAULT),
    (cs_dataflow::RULES, cs_dataflow::OFF_BY_DEFAULT),
    (cs_semantic::RULES, cs_semantic::OFF_BY_DEFAULT),
    (rs::RULES, rs::OFF_BY_DEFAULT),
    (rs_more::RULES, rs_more::OFF_BY_DEFAULT),
    (rs_extra::RULES, rs_extra::OFF_BY_DEFAULT),
    (rs_correctness::RULES, rs_correctness::OFF_BY_DEFAULT),
    (rs_correctness2::RULES, rs_correctness2::OFF_BY_DEFAULT),
    (rs_rest::RULES, rs_rest::OFF_BY_DEFAULT),
    (rs_security::RULES, rs_security::OFF_BY_DEFAULT),
    (cpp_security::RULES, cpp_security::OFF_BY_DEFAULT),
    (go::RULES, &[]),
    (go_security::RULES, &[]),
    (go_injection::RULES, go_injection::OFF_BY_DEFAULT),
    (php::RULES, php::OFF_BY_DEFAULT),
    (php_security::RULES, &[]),
    (php_parity::RULES, php_parity::OFF_BY_DEFAULT),
    (php_parity2::RULES, &[]),
    (php_parity3::RULES, &[]),
    (php_regex::RULES, php_regex::OFF_BY_DEFAULT),
    (php_hotspots::RULES, &[]),
    (php_wordpress::RULES, &[]),
    (php_project::CATALOG, &[]),
    (ruby::RULES, ruby::OFF_BY_DEFAULT),
    (slang::RULES, slang::OFF_BY_DEFAULT),
    (ruby_security::RULES, &[]),
    (ruby_injection::RULES, &[]),
    (php_injection::RULES, php_injection::OFF_BY_DEFAULT),
];

/// Every rule, in `MODULES` order.
pub static RULES: LazyLock<Vec<&'static Rule>> =
    LazyLock::new(|| MODULES.iter().flat_map(|(rules, _)| rules.iter()).collect());

/// CWE ids and OWASP categories by rule id.
pub(super) fn standards(id: &str) -> super::Standards {
    // The 2025 categories, derived once from each rule's CWE ids.
    static DERIVED: LazyLock<Vec<Vec<super::Owasp>>> = LazyLock::new(|| {
        standards::STANDARDS
            .iter()
            .map(|(_, cwe, _)| super::owasp::from_cwe_2025(cwe))
            .collect()
    });
    match standards::STANDARDS
        .iter()
        .position(|(rule, ..)| *rule == id)
    {
        Some(i) => {
            let (_, cwe, owasp_2021) = standards::STANDARDS[i];
            super::Standards {
                cwe,
                owasp_2021,
                owasp_2025: &DERIVED[i],
            }
        }
        None => super::Standards::default(),
    }
}

/// Rules that are off unless `rules.enabled` lists them: those outside
/// SonarQube's default profile that report style choices many codebases
/// make on purpose. Each module lists its own (`OFF_BY_DEFAULT`).
pub(super) static OFF_BY_DEFAULT: LazyLock<Vec<&'static str>> = LazyLock::new(|| {
    MODULES
        .iter()
        .flat_map(|(_, off)| off.iter().copied())
        .collect()
});

// ---------------------------------------------------- shared filters

pub(super) fn empty_block(node: Node, _: &[u8]) -> bool {
    // Comments are named nodes, so a block holding only a comment is not empty.
    node.named_child_count() == 0
}

pub(super) fn not_nullish_comparison(operator: Node, src: &[u8]) -> bool {
    let Some(expr) = operator.parent() else {
        return true;
    };
    let nullish = |field: &str| {
        expr.child_by_field_name(field).is_some_and(|n| {
            matches!(n.kind(), "null" | "undefined") || n.utf8_text(src) == Ok("undefined")
        })
    };
    !nullish("left") && !nullish("right")
}

pub(super) fn bare_except(node: Node, _: &[u8]) -> bool {
    node.named_child(0).is_some_and(|c| c.kind() == "block")
}

pub(super) fn has_equality_operator(node: Node, _: &[u8]) -> bool {
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .any(|c| matches!(c.kind(), "==" | "!="))
}

pub(super) fn has_string_literal_operand(node: Node, _: &[u8]) -> bool {
    ["left", "right"].iter().any(|f| {
        node.child_by_field_name(f)
            .is_some_and(|n| n.kind() == "string_literal")
    })
}

pub(super) fn no_arguments(node: Node, _: &[u8]) -> bool {
    node.child_by_field_name("arguments")
        .is_some_and(|a| a.named_child_count() == 0)
}

#[cfg(test)]
mod tests {
    #[test]
    fn names_are_not_secrets() {
        for name in [
            "password_reset_email",
            "X-CSRF-Token",
            "clientSecret",
            "standard",
            "REDACTED",
            "/etc/secrets",
            "transition:",
            "test-access-key",
        ] {
            assert!(super::is_a_name_not_a_secret(name), "{name}");
        }
        // Shapes a typed credential has; none of these is one.
        for shape in [
            "hunter2",
            "s3cr3t-value",
            "Tr0ub4dor&3",
            "aB3dE5fG7hJ9kL1mN3pQ",
            "28P01",
        ] {
            assert!(!super::is_a_name_not_a_secret(shape), "{shape}");
        }
    }

    use super::*;

    /// A module lists only its own rules as off by default, so the list
    /// stays next to the rules it describes.
    #[test]
    fn modules_list_only_their_own_rules_as_off_by_default() {
        for (rules, off) in MODULES {
            for id in *off {
                assert!(
                    rules.iter().any(|r| r.id == *id),
                    "{id} is off by default in a module that doesn't define it"
                );
            }
        }
    }
}
