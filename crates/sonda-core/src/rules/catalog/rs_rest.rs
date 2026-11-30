//! Rust rules, batch 6 (ADR-0007, ADR-0026): the nine SonarQube keys the
//! first five batches left out, each needing a type or a regex parser.
//! Settled on probe files as batches 4 and 5 were (ADR-0026, "Batch 6").
//! Where a lint needs a type, a rule reports what the file's own
//! declarations prove and is `related` to its key.

use std::collections::HashSet;

use super::java_security::text;
use super::prelude::*;
use super::rs::{
    arguments, block_items, is_integer, is_macro, method, path_tail, receiver, same_expression,
    type_arguments,
};
use super::rs_correctness::{
    ancestors, declaration, descendants, function_name, literal_suffix, method_is, unparen,
};

/// Rules that are off unless `rules.enabled` lists them (see
/// `catalog::OFF_BY_DEFAULT`). SonarQube's default profile leaves out
/// `redundant_closure_for_method_calls` (pedantic) and
/// `branches_sharing_code` (nursery).
pub(super) static OFF_BY_DEFAULT: &[&str] =
    &["rs/redundant-method-closure", "rs/branches-sharing-code"];

/// Every method call; `rs.rs` has the same query, matched once for both.
const METHOD_CALL: &str = "(call_expression function: (field_expression field: (field_identifier)) arguments: (arguments)) @match";

/// A call whose function's name mentions `transmute`: the rules check it's
/// the function itself.
const TRANSMUTE_CALL: &str = "(call_expression function: (_) @f (#match? @f \"transmute\")) @match";

/// How far a value is followed through the locals it was assigned from.
const MAX_DEPTH: u8 = 6;

pub(super) static RULES: &[Rule] = &[
    Rule {
        id: "rs/redundant-method-closure",
        name: "Closures should not only call a method of their argument",
        description: "`.map(|l| l.trim())` only calls a method on what it's given; the method's path, \
                      `.map(str::trim)`, says the same with less to read.",
        message: "Pass the method's path instead of this closure.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 2,
        sonar: &[related("S1612")],
        check: Check::Query {
            langs: RUST,
            query: "(closure_expression) @match",
            filter: Some(Keep(redundant_method_closure)),
        },
        example: Some(Example {
            lang: Lang::Rust,
            bad: "fn f(s: &str) -> Vec<&str> { s.lines().map(|l| l.trim()).collect() }",
            good: "fn f(s: &str) -> Vec<&str> { s.lines().map(str::trim).collect() }",
        }),
    },
    Rule {
        id: "rs/string-to-string",
        name: "\"to_string()\" should not be called on a String",
        description: "`to_string()` on a `String` copies it, as `clone()` would, while reading as if it \
                      converted something.",
        message: "Use `clone()`, or the `String` itself, instead of `to_string()`.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 2,
        sonar: &[related("S1858")],
        check: Check::Query {
            langs: RUST,
            query: METHOD_CALL,
            filter: Some(Keep(string_to_string)),
        },
        example: Some(Example {
            lang: Lang::Rust,
            bad: "fn f(s: &String) -> String { s.to_string() }",
            good: "fn f(s: &String) -> String { s.clone() }",
        }),
    },
    Rule {
        id: "rs/invalid-regex",
        name: "Regular expressions should be syntactically valid",
        description: "`Regex::new` returns an error for a pattern the `regex` crate can't parse, such as \
                      `a(`, or a look-around, which it doesn't support: a constant pattern that is \
                      invalid fails every time it runs.",
        message: "Fix this regular expression's syntax.",
        category: Bug,
        severity: Critical,
        effort_minutes: 5,
        sonar: &[exact("S5856")],
        check: Check::Query {
            langs: RUST,
            // The path must name `Regex`, `RegexBuilder` or `RegexSet` itself:
            // resolving the file's imports for every `T::new()` cost 10% of
            // a scan, so an import renamed (`Regex as R`) isn't followed.
            query: "(call_expression function: (scoped_identifier path: (_) @p name: (identifier) @n \
                    (#match? @p \"Regex(Builder|Set)?$\") (#eq? @n \"new\")) arguments: (arguments)) @match",
            filter: Some(FindSaying(invalid_regex)),
        },
        example: Some(Example {
            lang: Lang::Rust,
            bad: "use regex::Regex;\nfn f() { let _ = Regex::new(\"a(\"); }",
            good: "use regex::Regex;\nfn f() { let _ = Regex::new(\"a\\\\(\"); }",
        }),
    },
    Rule {
        id: "rs/branches-sharing-code",
        name: "Shared code in all branches should be extracted",
        description: "Statements every branch of an `if` starts or ends with, or a value every arm of a \
                      `match` ends with, run whatever the condition; written once, before or after, they \
                      leave the branches showing only what depends on it.",
        message: "Move the code all branches share out of the `if`.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 5,
        sonar: &[exact("S7411")],
        check: Check::Query {
            langs: RUST,
            query: "(if_expression) @match\n(match_expression) @match",
            filter: Some(Find(branches_sharing_code)),
        },
        example: Some(Example {
            lang: Lang::Rust,
            bad: "fn f(c: bool) -> i32 { if c { g(); 1 } else { g(); 2 } }\nfn g() {}",
            good: "fn f(c: bool) -> i32 { g(); if c { 1 } else { 2 } }\nfn g() {}",
        }),
    },
    Rule {
        id: "rs/zero-sized-offset",
        name: "Pointer arithmetic should not be performed on zero-sized types",
        description: "A pointer to a zero-sized type, such as `*const ()`, moves by zero bytes however far \
                      it is offset: the call does nothing, and was probably meant for another type.",
        message: "Remove this offset, or offset a pointer to a type that has a size.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 5,
        sonar: &[related("S7412")],
        check: Check::Query {
            langs: RUST,
            query: METHOD_CALL,
            filter: Some(Keep(zero_sized_offset)),
        },
        example: Some(Example {
            lang: Lang::Rust,
            bad: "unsafe fn f(p: *const ()) -> *const () { p.add(1) }",
            good: "unsafe fn f(p: *const u8) -> *const u8 { p.add(1) }",
        }),
    },
    Rule {
        id: "rs/async-yields-async",
        name: "Futures an async block returns should be awaited",
        description: "An `async` block whose value is itself a future yields it unawaited: awaiting the \
                      block gives back a future, and the work that one stands for hasn't run.",
        message: "Add `.await` here: as it is, the async block yields a future instead of its result.",
        category: Bug,
        severity: Critical,
        effort_minutes: 5,
        sonar: &[related("S7413")],
        check: Check::Query {
            langs: RUST,
            query: "(async_block) @match\n(closure_expression body: (block)) @match",
            filter: Some(Find(async_yields_async)),
        },
        example: Some(Example {
            lang: Lang::Rust,
            bad: "async fn a() -> i32 { 1 }\nasync fn f() -> i32 { async { a() }.await.await }",
            good: "async fn a() -> i32 { 1 }\nasync fn f() -> i32 { async { a().await }.await }",
        }),
    },
    Rule {
        id: "rs/wrong-transmute",
        name: "Floats and characters should not be transmuted into pointers or references",
        description: "No architecture gives a float's or a `char`'s bits a meaning as an address: \
                      transmuting one into a pointer or a reference is undefined behavior once used.",
        message: "Remove this transmute: a float or `char` is never a valid pointer or reference.",
        category: Bug,
        severity: Major,
        effort_minutes: 10,
        sonar: &[related("S7414")],
        check: Check::Query {
            langs: RUST,
            query: TRANSMUTE_CALL,
            filter: Some(Keep(wrong_transmute)),
        },
        example: Some(Example {
            lang: Lang::Rust,
            bad: "unsafe fn f(x: f64) -> *const u8 { std::mem::transmute(x) }",
            good: "fn f(x: f64) -> u64 { x.to_bits() }",
        }),
    },
    Rule {
        id: "rs/collection-transmute",
        name: "Collections should not be transmuted to element types of a different size or alignment",
        description: "A `Vec<u8>` transmuted into a `Vec<u32>` keeps its length and capacity counted in \
                      the old elements: the new one reads and frees memory it doesn't own.",
        message: "Build a new collection from the elements instead of transmuting this one.",
        category: Bug,
        severity: Major,
        effort_minutes: 10,
        sonar: &[related("S7420")],
        check: Check::Query {
            langs: RUST,
            query: TRANSMUTE_CALL,
            filter: Some(Keep(collection_transmute)),
        },
        example: Some(Example {
            lang: Lang::Rust,
            bad: "unsafe fn f(v: Vec<u8>) -> Vec<u32> { std::mem::transmute::<Vec<u8>, Vec<u32>>(v) }",
            good: "fn f(v: Vec<u8>) -> Vec<u32> { v.into_iter().map(u32::from).collect() }",
        }),
    },
    Rule {
        id: "rs/slice-cast-different-sizes",
        name: "Raw slice pointers should not be cast to elements of a different size",
        description: "Casting `*const [u8]` to `*const [u32]` keeps the length, which now counts four \
                      times the bytes the slice has: reading it goes past its end.",
        message: "Build the slice with `ptr::slice_from_raw_parts` and the length in the new elements.",
        category: Bug,
        severity: Blocker,
        effort_minutes: 10,
        sonar: &[related("S7433")],
        check: Check::Query {
            langs: RUST,
            query: "(type_cast_expression) @match",
            filter: Some(Keep(slice_cast_different_sizes)),
        },
        example: Some(Example {
            lang: Lang::Rust,
            bad: "fn f(p: *const [u8]) -> *const [u32] { p as *const [u32] }",
            good: "fn f(p: *const [u8]) -> *const [i8] { p as *const [i8] }",
        }),
    },
];

// ---------------------------------------------------------------- the file

/// The root of the tree a node is in.
fn root(n: Node) -> Node {
    ancestors(n).last().unwrap_or(n)
}

/// The file's items of `kind` named `name`: at the top level, in modules and
/// in `impl` and `trait` blocks, not inside function bodies.
fn items_named<'t>(at: Node<'t>, kind: &str, name: &[u8], src: &[u8]) -> Vec<Node<'t>> {
    let mut found = Vec::new();
    let mut stack = vec![root(at)];
    while let Some(n) = stack.pop() {
        let mut c = n.walk();
        for child in n.named_children(&mut c) {
            if child.kind() == kind
                && child
                    .child_by_field_name("name")
                    .is_some_and(|m| text(m, src) == name)
            {
                found.push(child);
            }
            if matches!(child.kind(), "mod_item" | "impl_item" | "trait_item")
                && let Some(body) = child.child_by_field_name("body")
            {
                stack.push(body);
            }
        }
    }
    found
}

/// The one const or static the file declares by this name, with its value.
fn constant_value<'t>(name: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let id = text(name, src);
    let mut items = items_named(name, "const_item", id, src);
    items.extend(items_named(name, "static_item", id, src));
    match items.as_slice() {
        [item] => item.child_by_field_name("value"),
        _ => None,
    }
}

/// Whether a pattern, closure's parameters or `if let` between `at` and its
/// function binds `at`'s name again, which `declaration` doesn't see.
fn rebound(at: Node, src: &[u8]) -> bool {
    let name = text(at, src);
    let binds = |pattern: Node| {
        descendants(pattern, &[])
            .into_iter()
            .any(|n| n.kind() == "identifier" && text(n, src) == name)
    };
    for a in ancestors(at) {
        let patterns: Vec<Node> = match a.kind() {
            "function_item" => return false,
            "closure_expression" => a.child_by_field_name("parameters").into_iter().collect(),
            "for_expression" | "match_arm" => {
                a.child_by_field_name("pattern").into_iter().collect()
            }
            "if_expression" | "while_expression" => a
                .child_by_field_name("condition")
                .map(|c| descendants(c, &["closure_expression"]))
                .unwrap_or_default()
                .into_iter()
                .filter(|n| n.kind() == "let_condition")
                .filter_map(|l| l.child_by_field_name("pattern"))
                .collect(),
            _ => Vec::new(),
        };
        if patterns
            .into_iter()
            .any(|p| !p.byte_range().contains(&at.start_byte()) && binds(p))
        {
            return true;
        }
    }
    false
}

/// Through parentheses, `&` and `*`.
fn peel<'t>(mut n: Node<'t>, src: &[u8]) -> Node<'t> {
    loop {
        n = unparen(n);
        let inner = match n.kind() {
            "reference_expression" => n.child_by_field_name("value"),
            "unary_expression" if text(n, src).starts_with(b"*") => n.named_child(0),
            _ => None,
        };
        match inner {
            Some(i) => n = i,
            None => return n,
        }
    }
}

// ---------------------------------------------------------------- closures

/// Iterator and `Option` adapters whose closure gets each item by value.
const BY_VALUE_ADAPTERS: &[&str] = &[
    "map",
    "for_each",
    "any",
    "all",
    "position",
    "rposition",
    "find_map",
    "filter_map",
    "flat_map",
    "map_while",
    "try_for_each",
    "and_then",
];
/// Adapters that pass their items on as they are.
const SAME_ITEMS: &[&str] = &[
    "filter",
    "skip",
    "take",
    "rev",
    "skip_while",
    "take_while",
    "peekable",
    "fuse",
    "step_by",
    "inspect",
];
/// What yields `&str`s.
const STR_SOURCES: &[&str] = &[
    "lines",
    "split",
    "rsplit",
    "split_terminator",
    "rsplit_terminator",
    "split_whitespace",
    "split_ascii_whitespace",
    "split_inclusive",
    "splitn",
    "rsplitn",
    "matches",
];
/// `str` methods taking `&self` and nothing else.
const STR_METHODS: &[&str] = &[
    "len",
    "is_empty",
    "trim",
    "trim_start",
    "trim_end",
    "to_string",
    "to_owned",
    "to_uppercase",
    "to_lowercase",
    "to_ascii_uppercase",
    "to_ascii_lowercase",
    "as_bytes",
    "parse",
];
/// `char` methods taking `self` and nothing else.
const CHAR_METHODS: &[&str] = &[
    "is_alphabetic",
    "is_alphanumeric",
    "is_numeric",
    "is_whitespace",
    "is_uppercase",
    "is_lowercase",
    "is_control",
    "to_uppercase",
    "to_lowercase",
    "len_utf8",
    "len_utf16",
];
/// Methods any `&T` has, through blanket implementations, with `T` itself as
/// their `Self`.
const BLANKET_METHODS: &[&str] = &["clone", "to_owned", "to_string"];

/// `|x| x.method()` given to an adapter whose items the method takes as
/// they are: Clippy reports a closure only when the method's receiver is the
/// argument's own type, with no `&` or `*` added, which needs both types.
/// This knows them where the items' source says: `iter()` and the like give
/// references, which the blanket methods take; `lines()` and `split()` give
/// `&str`; `chars()` gives `char`s, which its methods take by value.
fn redundant_method_closure(closure: Node, src: &[u8]) -> bool {
    let (Some(name), Some(source)) = (
        method_called_on_parameter(closure, src),
        items_source(closure, src),
    ) else {
        return false;
    };
    item_methods(source, src).is_some_and(|methods| methods.iter().any(|m| m.as_bytes() == name))
}

/// The method a closure `|x| x.method()` calls, with no arguments, a return
/// type or a turbofish (but `parse::<T>`).
fn method_called_on_parameter<'a>(closure: Node, src: &'a [u8]) -> Option<&'a [u8]> {
    if closure.child_by_field_name("return_type").is_some() {
        return None;
    }
    let params = closure.child_by_field_name("parameters")?;
    let body = closure
        .child_by_field_name("body")
        .filter(|b| b.kind() == "call_expression" && arguments(*b).is_empty())?;
    let mut c = params.walk();
    let params: Vec<Node> = params.named_children(&mut c).collect();
    let [param] = params.as_slice() else {
        return None;
    };
    let on = receiver(body)?;
    let name = text(method(body)?, src);
    let turbofish = body
        .child_by_field_name("function")
        .is_some_and(|f| f.kind() == "generic_function");
    (param.kind() == "identifier"
        && on.kind() == "identifier"
        && text(on, src) == text(*param, src)
        && (!turbofish || name == b"parse"))
        .then_some(name)
}

/// The call whose items reach a closure, which is the only argument of an
/// adapter passing them by value: `v.iter()` in `v.iter().rev().map(|x| ..)`.
fn items_source<'t>(closure: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let adapter = closure
        .parent()
        .filter(|a| a.kind() == "arguments" && a.named_child_count() == 1)
        .and_then(|a| a.parent())
        .filter(|a| method_is(*a, src, BY_VALUE_ADAPTERS))?;
    let mut source = receiver(adapter);
    while let Some(s) =
        source.filter(|s| s.kind() == "call_expression" && method_is(*s, src, SAME_ITEMS))
    {
        source = receiver(s);
    }
    source.filter(|s| s.kind() == "call_expression")
}

/// The methods that take the items `source` gives as they are.
fn item_methods(source: Node, src: &[u8]) -> Option<&'static [&'static str]> {
    if method_is(source, src, &["iter", "keys", "values", "as_ref"])
        && arguments(source).is_empty()
        && !(method_is(source, src, &["iter"]) && of_a_map(source, src))
    {
        Some(BLANKET_METHODS)
    } else if method_is(source, src, &["as_deref"]) {
        Some(&["to_string", "to_owned"])
    } else if method_is(source, src, STR_SOURCES) {
        Some(STR_METHODS)
    } else if method_is(source, src, &["chars"]) {
        Some(CHAR_METHODS)
    } else {
        None
    }
}

/// Whether a method is called on a local declared as a map: a map's
/// `iter()` gives `(&K, &V)` tuples by value, which `clone` takes by
/// reference.
fn of_a_map(call: Node, src: &[u8]) -> bool {
    receiver(call)
        .filter(|r| r.kind() == "identifier" && !rebound(*r, src))
        .is_some_and(|r| {
            declaration(r, src)
                .and_then(|(ty, _)| ty)
                .and_then(|t| type_name(t, src))
                .is_some_and(|name| name.ends_with(b"Map"))
        })
}

// ---------------------------------------------------------------- to_string

/// `s.to_string()` where the file shows `s` is a `String` or a reference to
/// one: the lint that had S1858, `string_to_string`, is now part of
/// `implicit_clone`, which reports both.
fn string_to_string(call: Node, src: &[u8]) -> bool {
    method_is(call, src, &["to_string"])
        && arguments(call).is_empty()
        && receiver(call).is_some_and(|r| is_string(r, src, false, 0))
}

/// Whether the file proves `e` is a `String`, or a reference to one. A
/// `format!` counts once bound to a local (`from_macro`): as the receiver
/// itself, it comes from a macro, which Clippy leaves alone.
fn is_string(e: Node, src: &[u8], from_macro: bool, depth: u8) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    let e = peel(e, src);
    match e.kind() {
        "call_expression" => {
            if let Some((ty, name)) = e
                .child_by_field_name("function")
                .and_then(|f| path_tail(f, src))
            {
                return ty == "String" && matches!(name.as_str(), "new" | "from" | "with_capacity");
            }
            let (Some(m), Some(r)) = (method(e), receiver(e)) else {
                return false;
            };
            match text(m, src) {
                b"to_string" => true,
                b"clone" | b"to_owned" | b"to_uppercase" | b"to_lowercase" | b"replace"
                | b"replacen" | b"repeat" => {
                    matches!(peel(r, src).kind(), "string_literal" | "raw_string_literal")
                        || is_string(r, src, false, depth + 1)
                }
                _ => false,
            }
        }
        "macro_invocation" => from_macro && is_macro(e, src, b"format"),
        "identifier" => {
            if rebound(e, src) {
                return false;
            }
            match declaration(e, src) {
                Some((Some(ty), _)) => is_string_type(ty, src),
                Some((None, Some(value))) => is_string(value, src, true, depth + 1),
                _ => false,
            }
        }
        "field_expression" => field_type(e, src).is_some_and(|t| is_string_type(t, src)),
        _ => false,
    }
}

/// `String`, `&String` or `&mut String`, by any path.
fn is_string_type(ty: Node, src: &[u8]) -> bool {
    let mut t = ty;
    while t.kind() == "reference_type" {
        match t.child_by_field_name("type") {
            Some(inner) => t = inner,
            None => return false,
        }
    }
    let name = text(t, src);
    matches!(t.kind(), "type_identifier" | "scoped_type_identifier")
        && (name == b"String" || name.ends_with(b"::String"))
}

/// The declared type of `owner.field`, where the file declares the struct:
/// `self`'s in its `impl`, or a local's by its declared type.
fn field_type<'t>(e: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let owner = e.child_by_field_name("value")?;
    let field = text(e.child_by_field_name("field")?, src);
    let implemented = || {
        ancestors(e)
            .find(|a| a.kind() == "impl_item")?
            .child_by_field_name("type")
    };
    let mut ty = match owner.kind() {
        "self" => implemented()?,
        "identifier" if !rebound(owner, src) => declaration(owner, src)?.0?,
        _ => return None,
    };
    while ty.kind() == "reference_type" {
        ty = ty.child_by_field_name("type")?;
    }
    // Only a type named without a path is the file's own: `goblin::Import`
    // isn't the `Import` declared here.
    if ty.kind() == "generic_type" {
        ty = ty.child_by_field_name("type")?;
    }
    if ty.kind() != "type_identifier" {
        return None;
    }
    if text(ty, src) == b"Self" {
        ty = implemented()?;
    }
    let name = type_name(ty, src)?;
    let [strukt] = items_named(e, "struct_item", name, src)[..] else {
        return None;
    };
    let body = strukt.child_by_field_name("body")?;
    let mut c = body.walk();
    let declared = body.named_children(&mut c).find(|f| {
        f.kind() == "field_declaration"
            && f.child_by_field_name("name")
                .is_some_and(|n| text(n, src) == field)
    })?;
    declared.child_by_field_name("type")
}

/// A type's own name, through references and without generic arguments:
/// `W` for `&mut W<'a>`.
fn type_name<'a>(ty: Node, src: &'a [u8]) -> Option<&'a [u8]> {
    let mut t = ty;
    loop {
        t = match t.kind() {
            "reference_type" | "pointer_type" => t.child_by_field_name("type")?,
            "generic_type" => t.child_by_field_name("type")?,
            "scoped_type_identifier" => t.child_by_field_name("name")?,
            "type_identifier" => return Some(text(t, src)),
            _ => return None,
        };
    }
}

// ---------------------------------------------------------------- regex

/// `Regex::new(pattern)`, `RegexBuilder::new` and `RegexSet::new(&[...])`
/// of the `regex` crate, and their `bytes` forms, with a constant pattern
/// that `regex-syntax`, the parser Clippy uses, rejects. A pattern is a
/// string literal, a `const` or `static` of the file, or `concat!` of
/// literals. A `Regex` the file imports from another crate (`fancy_regex`
/// has look-around) is left alone.
fn invalid_regex<'t>(call: Node<'t>, src: &[u8]) -> Option<(Node<'t>, String)> {
    let path = call
        .child_by_field_name("function")?
        .child_by_field_name("path")?;
    let (kind, bytes) = regex_type(path, src)?;
    let first = *arguments(call).first()?;
    let patterns = if kind == "RegexSet" {
        // Clippy reads a set's patterns from an array behind a reference only.
        let array = unparen(
            unparen(first)
                .child_by_field_name("value")
                .filter(|_| first.kind() == "reference_expression")?,
        );
        if array.kind() != "array_expression" {
            return None;
        }
        let mut c = array.walk();
        array
            .named_children(&mut c)
            .filter(|n| !n.kind().ends_with("comment"))
            .collect()
    } else {
        vec![first]
    };
    patterns.into_iter().find_map(|p| {
        let pattern = constant_str(p, src, 0)?;
        let error = regex_syntax::ParserBuilder::new()
            .utf8(!bytes)
            .build()
            .parse(&pattern)
            .err()?;
        let why = match &error {
            regex_syntax::Error::Parse(e) => e.kind().to_string(),
            regex_syntax::Error::Translate(e) => e.kind().to_string(),
            other => other.to_string(),
        };
        Some((p, format!("Fix this regular expression: {why}.")))
    })
}

/// Which of the `regex` crate's types a path names, and whether it's the
/// `bytes` one: through the full path, or the file's imports.
fn regex_type(path: Node, src: &[u8]) -> Option<(&'static str, bool)> {
    let written: String = String::from_utf8_lossy(text(path, src))
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let written = written.trim_start_matches("::");
    let mut segments = written.split("::");
    let first = segments.next()?;
    let rest: Vec<&str> = segments.collect();
    let resolved = if first == "regex" {
        written.to_string()
    } else {
        let imports = imports(path, src);
        match imports.iter().find(|(local, _)| local == first) {
            Some((_, full)) => std::iter::once(full.as_str())
                .chain(rest.iter().copied())
                .collect::<Vec<_>>()
                .join("::"),
            None if rest.is_empty() => {
                let glob = imports
                    .iter()
                    .filter(|(local, full)| {
                        local == "*" && (full == "regex" || full == "regex::bytes")
                    })
                    .map(|(_, full)| full.as_str())
                    .max()?;
                format!("{glob}::{first}")
            }
            None => return None,
        }
    };
    let resolved = resolved.trim_start_matches("::");
    if !resolved.starts_with("regex::") {
        return None;
    }
    let kind = match resolved.rsplit("::").next()? {
        "Regex" => "Regex",
        "RegexBuilder" => "RegexBuilder",
        "RegexSet" => "RegexSet",
        _ => return None,
    };
    Some((kind, resolved.contains("::bytes::")))
}

/// What the file's `use` declarations bring in: (local name, full path), and
/// ("*", path) for a glob.
fn imports(at: Node, src: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for u in descendants(root(at), &["function_item"]) {
        if let Some(argument) = u
            .child_by_field_name("argument")
            .filter(|_| u.kind() == "use_declaration")
        {
            use_tree(argument, src, &mut out);
        }
    }
    out
}

/// The names one `use` brings in, into `out`.
fn use_tree(argument: Node, src: &[u8], out: &mut Vec<(String, String)>) {
    let mut stack: Vec<(Node, String)> = vec![(argument, String::new())];
    while let Some((n, prefix)) = stack.pop() {
        match n.kind() {
            "identifier" | "scoped_identifier" => {
                let full = joined(&prefix, &squeezed(n, src));
                let local = full.rsplit("::").next().unwrap_or_default().to_string();
                out.push((local, full));
            }
            "use_as_clause" => {
                if let (Some(p), Some(a)) = (
                    n.child_by_field_name("path"),
                    n.child_by_field_name("alias"),
                ) {
                    out.push((squeezed(a, src), joined(&prefix, &squeezed(p, src))));
                }
            }
            "use_wildcard" => {
                let full = squeezed(n, src);
                let base = full.trim_end_matches('*').trim_end_matches("::");
                out.push(("*".to_string(), joined(&prefix, base)));
            }
            "scoped_use_list" => {
                let path = n
                    .child_by_field_name("path")
                    .map_or_else(|| prefix.clone(), |p| joined(&prefix, &squeezed(p, src)));
                stack.extend(n.child_by_field_name("list").map(|l| (l, path)));
            }
            "use_list" => {
                let mut c = n.walk();
                stack.extend(
                    n.named_children(&mut c)
                        .map(|child| (child, prefix.clone())),
                );
            }
            _ => {}
        }
    }
}

/// `prefix::path`, without a leading `::`.
fn joined(prefix: &str, path: &str) -> String {
    let path = path.trim_start_matches("::");
    if prefix.is_empty() {
        path.to_string()
    } else {
        format!("{prefix}::{path}")
    }
}

/// A node's text without whitespace.
fn squeezed(n: Node, src: &[u8]) -> String {
    String::from_utf8_lossy(text(n, src))
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

/// The string a constant expression has: a literal, a `const` or `static`
/// of the file, or `concat!` of literals.
fn constant_str(e: Node, src: &[u8], depth: u8) -> Option<String> {
    if depth > MAX_DEPTH {
        return None;
    }
    let e = unparen(e);
    match e.kind() {
        "reference_expression" => constant_str(e.child_by_field_name("value")?, src, depth + 1),
        "string_literal" => string_value(e, src),
        "raw_string_literal" => {
            let mut c = e.walk();
            let content = e
                .named_children(&mut c)
                .find(|n| n.kind() == "string_content");
            Some(
                content
                    .map(|n| String::from_utf8_lossy(text(n, src)).into_owned())
                    .unwrap_or_default(),
            )
        }
        "identifier" => constant_str(constant_value(e, src)?, src, depth + 1),
        "macro_invocation" if is_macro(e, src, b"concat") => {
            let mut c = e.walk();
            let tokens = e
                .named_children(&mut c)
                .find(|n| n.kind() == "token_tree")?;
            let mut c = tokens.walk();
            let mut out = String::new();
            for t in tokens.named_children(&mut c) {
                out.push_str(
                    &constant_str(t, src, depth + 1)
                        .filter(|_| t.kind().ends_with("string_literal"))?,
                );
            }
            Some(out)
        }
        _ => None,
    }
}

/// A string literal's value, its escapes decoded. None for a byte string or
/// an escape this doesn't know.
fn string_value(literal: Node, src: &[u8]) -> Option<String> {
    if text(literal, src).first() != Some(&b'"') {
        return None;
    }
    let mut out = String::new();
    let mut c = literal.walk();
    let mut continued = false;
    for part in literal.named_children(&mut c) {
        let t = std::str::from_utf8(text(part, src)).ok()?;
        match part.kind() {
            "string_content" if continued => out.push_str(t.trim_start()),
            "string_content" => out.push_str(t),
            "escape_sequence" => {
                let body = t.strip_prefix('\\')?;
                continued = body.starts_with(['\n', '\r']);
                if continued {
                    continue;
                }
                out.push(match body {
                    "n" => '\n',
                    "r" => '\r',
                    "t" => '\t',
                    "\\" => '\\',
                    "0" => '\0',
                    "'" => '\'',
                    "\"" => '"',
                    _ if body.starts_with('x') => {
                        char::from(u8::from_str_radix(body.get(1..)?, 16).ok()?)
                    }
                    _ if body.starts_with("u{") => char::from_u32(
                        u32::from_str_radix(
                            body.get(2..body.len() - 1)?.replace('_', "").as_str(),
                            16,
                        )
                        .ok()?,
                    )?,
                    _ => return None,
                });
            }
            _ => {}
        }
        if part.kind() == "string_content" {
            continued = false;
        }
    }
    Some(out)
}

// ---------------------------------------------------------------- branches

/// An `if` chain with a final `else` whose branches all start with the same
/// statements (reported at the `if`), or all end with them (reported at the
/// last branch's first shared statement or value); or a `match` ending its
/// block whose arms are blocks all ending with the same value (reported at
/// the `match`). As Clippy compares them: code with a closure is never the
/// same, nor is code using a local the branch binds itself (in its
/// `if let`, its pattern, or a `let` that isn't moved too). A shared start
/// stops at a statement using a local the conditions read, which moving it
/// before them could change. Otherwise statements compare as text,
/// comments and spacing aside.
fn branches_sharing_code<'t, 's>(node: Node<'t>, src: &'s [u8]) -> Option<Node<'t>> {
    if node.kind() == "match_expression" {
        return match_arms_sharing_value(node, src);
    }
    if node.parent().is_some_and(|p| p.kind() == "else_clause") {
        return None;
    }
    let chain = if_chain(node)?;
    let read: HashSet<&'s [u8]> = chain
        .iter()
        .filter_map(|(_, c)| *c)
        .flat_map(|c| identifiers(c, src))
        .collect();
    let branches: Vec<Branch> = chain
        .iter()
        .map(|(block, condition)| Branch::new(*block, *condition, src))
        .collect();
    if shared_start(&branches, &read, src) > 0 {
        return Some(node);
    }
    shared_end(&branches, src)
}

/// Each block of an `if` chain, and the condition it runs under (none for
/// the final `else`). None without a final `else`.
fn if_chain(node: Node) -> Option<Vec<(Node, Option<Node>)>> {
    let mut chain = Vec::new();
    let mut current = node;
    loop {
        let condition = current.child_by_field_name("condition")?;
        chain.push((current.child_by_field_name("consequence")?, Some(condition)));
        // Most `if`s have no `else`: this is where they leave.
        let alternative = current.child_by_field_name("alternative")?;
        let mut c = alternative.walk();
        let next = alternative
            .named_children(&mut c)
            .find(|n| !n.kind().ends_with("comment"))?;
        match next.kind() {
            "block" => {
                chain.push((next, None));
                return Some(chain);
            }
            "if_expression" => current = next,
            _ => return None,
        }
    }
}

/// How many statements every branch starts with: the same text, using no
/// name its own `if let` binds, and not changing a local the conditions
/// read.
fn shared_start(branches: &[Branch], read: &HashSet<&[u8]>, src: &[u8]) -> usize {
    let Some((first, rest)) = branches.split_first() else {
        return 0;
    };
    (0..first.statements.len())
        .take_while(|&i| {
            // The text first: it fails fastest.
            rest.iter().all(|b| {
                b.statements
                    .get(i)
                    .is_some_and(|s| same_code(*s, first.statements[i], src))
            }) && branches
                .iter()
                .all(|b| !uses_any(b.statements[i], &b.bound, src))
                && !mutates_any(first.statements[i], read, src)
        })
        .count()
}

/// The first of the statements, or the value, every branch ends with that
/// can move after the `if`, in the last branch.
fn shared_end<'t>(branches: &[Branch<'t, '_>], src: &[u8]) -> Option<Node<'t>> {
    let (first, rest) = branches.split_first()?;
    let values_equal = match first.value {
        None => rest.iter().all(|b| b.value.is_none()),
        Some(v0) => rest
            .iter()
            .all(|b| b.value.is_some_and(|v| same_code(v, v0, src))),
    };
    if !values_equal {
        return None;
    }
    let shortest = branches.iter().map(|b| b.statements.len()).min()?;
    let end = (0..shortest)
        .take_while(|&k| {
            let s0 = first.statements[first.statements.len() - 1 - k];
            rest.iter()
                .all(|b| same_code(b.statements[b.statements.len() - 1 - k], s0, src))
        })
        .count();
    if end == 0 && first.value.is_none() {
        return None;
    }
    let kept = kept_at_end(branches, end, src);
    // A value that can't move keeps everything before it in the branch.
    if branches.iter().any(|b| {
        b.value
            .is_some_and(|v| uses_any(v, &b.bound_before(end - kept, src), src))
    }) {
        return None;
    }
    let last = branches.last()?;
    if kept < end {
        Some(last.statements[last.statements.len() - (end - kept)])
    } else {
        last.value
    }
}

/// How many of the `end` statements the branches share at their end stay:
/// they use a name the branch binds before them, which differs between
/// branches. One pass per branch: a statement that stays keeps those before
/// it, whose names the ones after it then can't use either. Another branch
/// keeping more can make this one keep more, so until none changes; each
/// round only grows `kept`, so it ends.
fn kept_at_end(branches: &[Branch], end: usize, src: &[u8]) -> usize {
    let mut kept = 0;
    loop {
        let before = kept;
        for b in branches {
            let mut names = b.bound_before(end - kept, src);
            let split = b.statements.len() - end;
            for (j, s) in b.statements[split..].iter().enumerate().skip(kept) {
                if uses_any(*s, &names, src) {
                    names.extend(
                        b.statements[split + kept..=split + j]
                            .iter()
                            .flat_map(|s| declared_names(*s, src)),
                    );
                    kept = j + 1;
                }
            }
        }
        if kept == before {
            return kept;
        }
    }
}

/// One branch of an `if` chain.
struct Branch<'t, 's> {
    statements: Vec<Node<'t>>,
    value: Option<Node<'t>>,
    /// What its own `if let` binds.
    bound: HashSet<&'s [u8]>,
}

impl<'t, 's> Branch<'t, 's> {
    fn new(block: Node<'t>, condition: Option<Node<'t>>, src: &'s [u8]) -> Self {
        let bound = condition
            .map(|c| descendants(c, &["closure_expression"]))
            .unwrap_or_default()
            .into_iter()
            .filter(|n| n.kind() == "let_condition")
            .filter_map(|l| l.child_by_field_name("pattern"))
            .flat_map(|p| identifiers(p, src))
            .collect();
        let (statements, value) = statements_and_value(block);
        Branch {
            statements,
            value,
            bound,
        }
    }

    /// The names it binds before its last `moving` statements: its `if let`'s
    /// and its `let`s'.
    fn bound_before(&self, moving: usize, src: &'s [u8]) -> HashSet<&'s [u8]> {
        let mut names = self.bound.clone();
        names.extend(
            self.statements[..self.statements.len() - moving]
                .iter()
                .flat_map(|s| declared_names(*s, src)),
        );
        names
    }
}

/// A `match` ending its block, with two arms or more, each a block ending
/// with the same value, which isn't `()` or a name the arm binds, and some
/// arm with statements before it.
fn match_arms_sharing_value<'t>(node: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let parent = node.parent()?;
    let ends_block = match parent.kind() {
        "expression_statement" => parent
            .parent()
            .filter(|b| b.kind() == "block")
            .is_some_and(|b| statements_and_value(b).1 == Some(node)),
        "block" => statements_and_value(parent).1 == Some(node),
        _ => false,
    };
    if !ends_block {
        return None;
    }
    let body = node.child_by_field_name("body")?;
    let mut c = body.walk();
    let arms: Vec<Node> = body
        .named_children(&mut c)
        .filter(|a| a.kind() == "match_arm")
        .collect();
    if arms.len() < 2 {
        return None;
    }
    let mut values = Vec::new();
    let mut any_statements = false;
    for arm in &arms {
        let block = arm
            .child_by_field_name("value")
            .filter(|v| v.kind() == "block")?;
        let (statements, value) = statements_and_value(block);
        let value = value?;
        let mut bound: HashSet<&[u8]> = arm
            .child_by_field_name("pattern")
            .map(|p| identifiers(p, src))
            .unwrap_or_default();
        bound.extend(statements.iter().flat_map(|s| declared_names(*s, src)));
        if uses_any(value, &bound, src) {
            return None;
        }
        any_statements |= !statements.is_empty();
        values.push(value);
    }
    let (first, rest) = values.split_first()?;
    // A value from a macro (`vec![]`) is left alone, as Clippy does.
    (any_statements
        && !matches!(first.kind(), "unit_expression" | "macro_invocation")
        && rest.iter().all(|v| same_code(*v, *first, src)))
    .then_some(node)
}

/// The same code, as Clippy compares it: as text, but never with a
/// closure in it.
fn same_code(a: Node, b: Node, src: &[u8]) -> bool {
    let has_closure = |n: Node| {
        descendants(n, &[])
            .iter()
            .any(|d| d.kind() == "closure_expression")
    };
    same_expression(a, b, src) && !has_closure(a)
}

/// Methods that change their receiver, by name: `next`, `push`, `set_*` and
/// `*_mut` ones.
const CHANGING_METHODS: &[&str] = &[
    "push",
    "push_str",
    "push_back",
    "push_front",
    "pop",
    "pop_back",
    "pop_front",
    "insert",
    "remove",
    "clear",
    "truncate",
    "extend",
    "append",
    "drain",
    "retain",
    "sort",
    "sort_by",
    "sort_by_key",
    "sort_unstable",
    "dedup",
    "reverse",
    "swap",
    "take",
    "replace",
    "next",
    "next_back",
    "nth",
    "advance",
    "set",
    "write",
    "write_all",
    "read",
    "read_exact",
    "read_line",
    "flush",
    "seek",
    "entry",
    "resize",
    "split_off",
    "reserve",
    "fill",
    "rotate_left",
    "rotate_right",
    "get_or_insert",
    "get_or_insert_with",
];

fn changes_receiver(call: Node, src: &[u8]) -> bool {
    method(call).is_some_and(|m| {
        let name = text(m, src);
        CHANGING_METHODS.iter().any(|c| c.as_bytes() == name)
            || name.starts_with(b"set_")
            || name.ends_with(b"_mut")
    })
}

/// Whether a statement may change one of these locals, so that it can't run
/// before conditions that read them: assigns to one or a part of it,
/// borrows it `&mut`, calls a method on it that changes it, or
/// moves it into a call or a `let`, where the file doesn't show it's `Copy`.
fn mutates_any(statement: Node, names: &HashSet<&[u8]>, src: &[u8]) -> bool {
    let named = |n: Option<Node>| {
        n.and_then(|n| root_name(n, src))
            .is_some_and(|r| names.contains(r))
    };
    descendants(statement, &[])
        .into_iter()
        .any(|n| match n.kind() {
            "assignment_expression" | "compound_assignment_expr" => {
                named(n.child_by_field_name("left"))
            }
            "reference_expression" => {
                let mut c = n.walk();
                n.named_children(&mut c)
                    .any(|m| m.kind() == "mutable_specifier")
                    && named(n.child_by_field_name("value"))
            }
            "call_expression" => {
                named(receiver(n)) && changes_receiver(n, src)
                    || arguments(n).into_iter().any(|a| moved(a, names, src))
            }
            "let_declaration" => n
                .child_by_field_name("value")
                .is_some_and(|v| moved(v, names, src)),
            _ => false,
        })
}

/// Whether an argument or initializer is one of these locals itself, passed
/// by value, and the file doesn't show its type is `Copy`.
fn moved(e: Node, names: &HashSet<&[u8]>, src: &[u8]) -> bool {
    e.kind() == "identifier"
        && names.contains(text(e, src))
        && !matches!(declaration(e, src), Some((Some(t), _)) if matches!(t.kind(), "primitive_type" | "pointer_type")
            || t.kind() == "reference_type" && !text(t, src).windows(3).any(|w| w == b"mut"))
}

/// The local a place starts from: `v` in `v.a[0]`, `*v` or `(v)`.
fn root_name<'a>(mut n: Node, src: &'a [u8]) -> Option<&'a [u8]> {
    loop {
        n = match n.kind() {
            "identifier" => return Some(text(n, src)),
            "field_expression" => n.child_by_field_name("value")?,
            "index_expression" | "parenthesized_expression" | "unary_expression" => {
                n.named_child(0)?
            }
            _ => return None,
        };
    }
}

/// The identifiers in a node, as names.
fn identifiers<'a>(n: Node, src: &'a [u8]) -> HashSet<&'a [u8]> {
    descendants(n, &[])
        .into_iter()
        .filter(|d| d.kind() == "identifier")
        .map(|d| text(d, src))
        .collect()
}

/// A block's statements, and the expression it ends with, if any.
fn statements_and_value<'t>(block: Node<'t>) -> (Vec<Node<'t>>, Option<Node<'t>>) {
    let mut items = block_items(block);
    let Some(last) = items.last().copied() else {
        return (items, None);
    };
    let value = match last.kind() {
        // A block-like expression (`if`, `match`, `async {}`) ending a block
        // without a `;` reads as a statement, but is the block's value.
        "expression_statement" => last.named_child(0).filter(|_| {
            last.child(last.child_count().saturating_sub(1))
                .is_some_and(|t| t.kind() != ";")
        }),
        "let_declaration"
        | "empty_statement"
        | "attribute_item"
        | "inner_attribute_item"
        | "use_declaration"
        | "macro_definition" => None,
        k if k.ends_with("_item") => None,
        _ => Some(last),
    };
    if value.is_some() {
        items.pop();
    }
    (items, value)
}

/// The names a `let` binds.
fn declared_names<'a>(statement: Node, src: &'a [u8]) -> Vec<&'a [u8]> {
    if statement.kind() != "let_declaration" {
        return Vec::new();
    }
    statement
        .child_by_field_name("pattern")
        .map(|p| {
            descendants(p, &[])
                .into_iter()
                .filter(|n| n.kind() == "identifier")
                .map(|n| text(n, src))
                .collect()
        })
        .unwrap_or_default()
}

fn uses_any(n: Node, names: &HashSet<&[u8]>, src: &[u8]) -> bool {
    descendants(n, &[])
        .into_iter()
        .any(|d| d.kind() == "identifier" && names.contains(text(d, src)))
}

// ---------------------------------------------------------------- zero-sized

/// `p.add(n)` and the other offsets, where the file shows `p` points to a
/// zero-sized type.
fn zero_sized_offset(call: Node, src: &[u8]) -> bool {
    method_is(
        call,
        src,
        &[
            "offset",
            "add",
            "sub",
            "wrapping_offset",
            "wrapping_add",
            "wrapping_sub",
        ],
    ) && arguments(call).len() == 1
        && receiver(call)
            .and_then(|r| pointee(r, src, 0))
            .is_some_and(|t| is_zero_sized(t, src, 0))
}

/// The type a pointer expression points to, as the file writes it: a
/// cast's, `cast::<T>()`'s, `ptr::null::<T>()`'s and
/// `NonNull::<T>::dangling()`'s, or a local's declared pointer type.
fn pointee<'t>(e: Node<'t>, src: &[u8], depth: u8) -> Option<Node<'t>> {
    if depth > MAX_DEPTH {
        return None;
    }
    let e = unparen(e);
    match e.kind() {
        "type_cast_expression" => pointer_target(e.child_by_field_name("type")?, src),
        "call_expression" => {
            let function = e.child_by_field_name("function")?;
            if let Some(m) = method(e) {
                return match text(m, src) {
                    b"cast" => type_arguments(function)?.named_child(0),
                    b"cast_mut" | b"cast_const" | b"as_ptr" | b"as_mut_ptr" => {
                        pointee(receiver(e)?, src, depth + 1)
                    }
                    _ => None,
                };
            }
            match path_tail(function, src)? {
                (ty, name)
                    if (ty == "ptr"
                        && matches!(
                            name.as_str(),
                            "null" | "null_mut" | "dangling" | "dangling_mut"
                        ))
                        || (ty == "NonNull" && name == "dangling") =>
                {
                    type_arguments(function)?.named_child(0)
                }
                _ => None,
            }
        }
        "identifier" if !rebound(e, src) => match declaration(e, src)? {
            (Some(ty), _) => pointer_target(ty, src),
            (None, Some(value)) => pointee(value, src, depth + 1),
            _ => None,
        },
        _ => None,
    }
}

/// What a `*const T`, `*mut T` or `NonNull<T>` points to.
fn pointer_target<'t>(ty: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    match ty.kind() {
        "pointer_type" => ty.child_by_field_name("type"),
        "generic_type" if type_name(ty, src) == Some(b"NonNull") => {
            ty.child_by_field_name("type_arguments")?.named_child(0)
        }
        _ => None,
    }
}

/// `()`, `PhantomData`, an empty array or tuple of those, or a struct or
/// enum of the file without data: no fields or only zero-sized ones, no
/// variants or one without fields (and no `repr` giving it an integer).
fn is_zero_sized(ty: Node, src: &[u8], depth: u8) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    match ty.kind() {
        "unit_type" => true,
        "tuple_type" => all_zero_sized(ty, src, depth),
        "array_type" => ty
            .child_by_field_name("length")
            .is_some_and(|l| is_integer(l, src, 0)),
        "generic_type" => type_name(ty, src).is_some_and(|n| n == b"PhantomData"),
        "scoped_type_identifier" | "type_identifier" => match type_name(ty, src) {
            Some(b"PhantomData" | b"PhantomPinned") => true,
            Some(name) => declared_zero_sized(ty, name, src, depth),
            None => false,
        },
        _ => false,
    }
}

/// Whether every type under a node is zero-sized: a tuple's, a tuple
/// struct's.
fn all_zero_sized(n: Node, src: &[u8], depth: u8) -> bool {
    let mut c = n.walk();
    let types: Vec<Node> = n
        .named_children(&mut c)
        .filter(|t| !t.kind().ends_with("comment"))
        .collect();
    types.into_iter().all(|t| is_zero_sized(t, src, depth + 1))
}

/// Whether the one struct or enum the file declares by this name has no
/// data.
fn declared_zero_sized(at: Node, name: &[u8], src: &[u8], depth: u8) -> bool {
    let structs = items_named(at, "struct_item", name, src);
    let enums = items_named(at, "enum_item", name, src);
    match (structs.as_slice(), enums.as_slice()) {
        ([s], []) => match s.child_by_field_name("body") {
            None => true,
            Some(body) if body.kind() == "field_declaration_list" => {
                let mut c = body.walk();
                let fields: Vec<Node> = body
                    .named_children(&mut c)
                    .filter(|f| f.kind() == "field_declaration")
                    .collect();
                fields.into_iter().all(|f| {
                    f.child_by_field_name("type")
                        .is_some_and(|t| is_zero_sized(t, src, depth + 1))
                })
            }
            Some(body) => all_zero_sized(body, src, depth),
        },
        ([], [e]) => enum_without_data(*e, src),
        _ => false,
    }
}

/// No variants, or one without fields and without a `repr` giving it an
/// integer.
fn enum_without_data(e: Node, src: &[u8]) -> bool {
    let repr = e.prev_named_sibling().is_some_and(|a| {
        a.kind() == "attribute_item" && text(a, src).windows(4).any(|w| w == b"repr")
    });
    let Some(body) = e.child_by_field_name("body") else {
        return false;
    };
    let mut c = body.walk();
    let variants: Vec<Node> = body
        .named_children(&mut c)
        .filter(|v| v.kind() == "enum_variant")
        .collect();
    match variants.as_slice() {
        [] => true,
        [v] => !repr && v.child_by_field_name("body").is_none(),
        _ => false,
    }
}

// ---------------------------------------------------------------- async

/// An `async` block, or an async closure's block, whose value the file shows
/// is a future: another async block, a call to the file's `async fn` or to
/// a function returning `impl Future`, `Box::pin` of one, or a local bound
/// to one; through `if`, `match` and blocks. Reported at the value.
fn async_yields_async<'t>(node: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let block = if node.kind() == "async_block" {
        let mut c = node.walk();
        node.named_children(&mut c).find(|n| n.kind() == "block")?
    } else {
        let mut c = node.walk();
        if !node.children(&mut c).any(|t| t.kind() == "async") {
            return None;
        }
        node.child_by_field_name("body")?
    };
    let value = statements_and_value(block).1?;
    yields_future(value, src, 0).then_some(value)
}

fn yields_future(e: Node, src: &[u8], depth: u8) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    let e = unparen(e);
    let value_of = |block: Option<Node>| {
        block
            .and_then(|b| statements_and_value(b).1)
            .is_some_and(|v| yields_future(v, src, depth + 1))
    };
    match e.kind() {
        "async_block" => true,
        "block" => value_of(Some(e)),
        "unsafe_block" => {
            let mut c = e.walk();
            let block = e.named_children(&mut c).find(|n| n.kind() == "block");
            value_of(block)
        }
        "if_expression" => {
            value_of(e.child_by_field_name("consequence"))
                || e.child_by_field_name("alternative").is_some_and(|a| {
                    let mut c = a.walk();
                    let next = a
                        .named_children(&mut c)
                        .find(|n| !n.kind().ends_with("comment"));
                    next.is_some_and(|n| yields_future(n, src, depth + 1))
                })
        }
        "match_expression" => e.child_by_field_name("body").is_some_and(|body| {
            let mut c = body.walk();
            let arms: Vec<Node> = body
                .named_children(&mut c)
                .filter(|a| a.kind() == "match_arm")
                .collect();
            arms.into_iter().any(|a| {
                a.child_by_field_name("value")
                    .is_some_and(|v| yields_future(v, src, depth + 1))
            })
        }),
        "identifier" if !rebound(e, src) => match declaration(e, src) {
            Some((Some(ty), _)) => text(ty, src).windows(6).any(|w| w == b"Future"),
            Some((None, Some(value))) => yields_future(value, src, depth + 1),
            _ => false,
        },
        "call_expression" => calls_future(e, src, depth),
        _ => false,
    }
}

/// Methods that std and common crates have, which the file's own
/// `async fn` by that name doesn't tell apart: only `self.name()` is taken
/// as the file's.
const COMMON_METHODS: &[&str] = &[
    "get", "insert", "remove", "send", "recv", "read", "write", "call", "run", "next", "poll",
    "wait", "lock", "clone", "map", "then", "flush", "close", "connect", "accept", "spawn", "join",
    "push",
];

fn calls_future(call: Node, src: &[u8], depth: u8) -> bool {
    let Some(function) = call.child_by_field_name("function") else {
        return false;
    };
    if let Some(m) = method(call) {
        let name = text(m, src);
        let on_self = receiver(call).is_some_and(|r| r.kind() == "self");
        let common = COMMON_METHODS.iter().any(|c| c.as_bytes() == name);
        return (on_self || !common) && file_functions_return_future(call, name, true, src);
    }
    match path_tail(function, src) {
        Some((ty, name)) if ty == "Box" && name == "pin" => arguments(call)
            .first()
            .is_some_and(|a| yields_future(*a, src, depth + 1)),
        Some((ty, name)) if ty == "future" && matches!(name.as_str(), "ready" | "pending") => true,
        Some(_) => false,
        None => {
            let function = unparen(function);
            function.kind() == "identifier"
                && file_functions_return_future(call, text(function, src), false, src)
        }
    }
}

/// Whether the file declares functions by this name (methods, taking
/// `self`, or not), and every one is an `async fn` or returns a `Future`.
fn file_functions_return_future(at: Node, name: &[u8], methods: bool, src: &[u8]) -> bool {
    let functions: Vec<Node> = items_named(at, "function_item", name, src)
        .into_iter()
        .filter(|f| {
            let takes_self = f.child_by_field_name("parameters").is_some_and(|p| {
                descendants(p, &["parameter"])
                    .iter()
                    .any(|n| n.kind() == "self_parameter")
            });
            takes_self == methods
        })
        .collect();
    !functions.is_empty()
        && functions.iter().all(|f| {
            let mut c = f.walk();
            let is_async = f.named_children(&mut c).any(|m| {
                m.kind() == "function_modifiers" && text(m, src).windows(5).any(|w| w == b"async")
            });
            is_async
                || f.child_by_field_name("return_type")
                    .is_some_and(|t| text(t, src).windows(6).any(|w| w == b"Future"))
        })
}

// ---------------------------------------------------------------- transmute

/// A `transmute` call's source and target types, as written: the turbofish's
/// (`_` left out), or else the argument's and the `let` annotation's.
fn transmute_types<'t>(call: Node<'t>, src: &[u8]) -> Option<(Option<Node<'t>>, Option<Node<'t>>)> {
    if function_name(call, src) != Some(b"transmute") {
        return None;
    }
    let function = call.child_by_field_name("function")?;
    let written: Vec<Node> = if function.kind() == "generic_function" {
        let args = function.child_by_field_name("type_arguments")?;
        let mut c = args.walk();
        args.named_children(&mut c)
            .filter(|t| !t.kind().ends_with("comment"))
            .collect()
    } else {
        Vec::new()
    };
    let given = |i: usize| written.get(i).copied().filter(|t| text(*t, src) != b"_");
    Some((given(0), given(1).or_else(|| annotated_type(call))))
}

/// The type a `let` declares for the value `e` is, or the function `e` is
/// the value of returns, through `unsafe { e }`.
fn annotated_type<'t>(e: Node<'t>) -> Option<Node<'t>> {
    let mut n = e;
    loop {
        let p = n.parent()?;
        match p.kind() {
            "block" if statements_and_value(p).1 == Some(n) => n = p,
            "unsafe_block" => n = p,
            "let_declaration" if p.child_by_field_name("value") == Some(n) => {
                return p.child_by_field_name("type");
            }
            // A function's value: its return type.
            "function_item" if p.child_by_field_name("body") == Some(n) => {
                return p.child_by_field_name("return_type");
            }
            _ => return None,
        }
    }
}

/// A transmute from `f32`, `f64` or `char` to a pointer or reference.
fn wrong_transmute(call: Node, src: &[u8]) -> bool {
    let Some((from, to)) = transmute_types(call, src) else {
        return false;
    };
    let to_address = to.is_some_and(|t| matches!(t.kind(), "pointer_type" | "reference_type"));
    to_address
        && match from {
            Some(t) => is_float_or_char_type(t, src),
            None => arguments(call)
                .first()
                .is_some_and(|a| is_float_or_char(*a, src, 0)),
        }
}

fn is_float_or_char_type(t: Node, src: &[u8]) -> bool {
    t.kind() == "primitive_type" && matches!(text(t, src), b"f32" | b"f64" | b"char")
}

fn is_float_or_char(e: Node, src: &[u8], depth: u8) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    let e = unparen(e);
    match e.kind() {
        "float_literal" | "char_literal" => true,
        "type_cast_expression" => e
            .child_by_field_name("type")
            .is_some_and(|t| is_float_or_char_type(t, src)),
        "identifier" if !rebound(e, src) => match declaration(e, src) {
            Some((Some(ty), _)) => is_float_or_char_type(ty, src),
            Some((None, Some(value))) => is_float_or_char(value, src, depth + 1),
            _ => false,
        },
        _ => false,
    }
}

/// The standard collections whose layout depends on their elements'.
const COLLECTIONS: &[&str] = &[
    "Vec",
    "VecDeque",
    "BinaryHeap",
    "BTreeSet",
    "HashSet",
    "BTreeMap",
    "HashMap",
];

/// A transmute between the same standard collection with elements (or keys
/// or values) of a different size or alignment, as far as the file shows
/// both: on a 64-bit target, as Clippy computes them.
fn collection_transmute(call: Node, src: &[u8]) -> bool {
    let Some((from, to)) = transmute_types(call, src) else {
        return false;
    };
    let from = match from {
        Some(t) => collection_of_type(t, src),
        None => arguments(call)
            .first()
            .and_then(|a| collection_of_value(*a, src, 0)),
    };
    let (Some((from_name, from_args)), Some((to_name, to_args))) =
        (from, to.and_then(|t| collection_of_type(t, src)))
    else {
        return false;
    };
    from_name == to_name
        && from_args.len() == to_args.len()
        && from_args
            .iter()
            .zip(&to_args)
            .any(|(a, b)| matches!((a, b), (Some(a), Some(b)) if a != b))
}

type Layout = (u64, u64);
type Collection<'a> = (&'a [u8], Vec<Option<Layout>>);

/// A standard collection type's name and its elements' layouts.
fn collection_of_type<'a>(ty: Node, src: &'a [u8]) -> Option<Collection<'a>> {
    if ty.kind() != "generic_type" {
        return None;
    }
    let name = type_name(ty, src)?;
    let count = match name {
        b"BTreeMap" | b"HashMap" => 2,
        _ if COLLECTIONS.iter().any(|c| c.as_bytes() == name) => 1,
        _ => return None,
    };
    let args = ty.child_by_field_name("type_arguments")?;
    let mut c = args.walk();
    let layouts: Vec<Option<Layout>> = args
        .named_children(&mut c)
        .filter(|t| !t.kind().ends_with("comment") && t.kind() != "lifetime")
        .take(count)
        .map(|t| layout(t, src, 0))
        .collect();
    (layouts.len() == count).then_some((name, layouts))
}

/// The collection a value is: a local's declared type, `Vec::<T>::new()`,
/// or `vec![...]` of a suffixed literal.
fn collection_of_value<'a>(e: Node, src: &'a [u8], depth: u8) -> Option<Collection<'a>> {
    if depth > MAX_DEPTH {
        return None;
    }
    let e = unparen(e);
    match e.kind() {
        "identifier" if !rebound(e, src) => match declaration(e, src)? {
            (Some(ty), _) => collection_of_type(ty, src),
            (None, Some(value)) => collection_of_value(value, src, depth + 1),
            _ => None,
        },
        "call_expression" => {
            if method_is(e, src, &["clone"]) {
                return collection_of_value(receiver(e)?, src, depth + 1);
            }
            let path = e
                .child_by_field_name("function")?
                .child_by_field_name("path")?;
            collection_of_type(path, src)
        }
        "macro_invocation" if is_macro(e, src, b"vec") => {
            let mut c = e.walk();
            let tokens = e
                .named_children(&mut c)
                .find(|n| n.kind() == "token_tree")?;
            let first = tokens
                .named_child(0)
                .filter(|n| n.kind() == "integer_literal" || n.kind() == "float_literal")?;
            Some((
                &b"Vec"[..],
                vec![Some(primitive_layout(
                    literal_suffix(first, src).as_bytes(),
                )?)],
            ))
        }
        _ => None,
    }
}

fn primitive_layout(name: &[u8]) -> Option<Layout> {
    Some(match name {
        b"u8" | b"i8" | b"bool" => (1, 1),
        b"u16" | b"i16" => (2, 2),
        b"u32" | b"i32" | b"f32" | b"char" => (4, 4),
        b"u64" | b"i64" | b"f64" | b"usize" | b"isize" => (8, 8),
        b"u128" | b"i128" => (16, 16),
        _ => return None,
    })
}

/// A type's size and alignment on a 64-bit target, for primitives, `()`,
/// pointers and references, arrays and tuples of those. Tuples are laid
/// out as Rust does, largest alignment first, so without padding between
/// such fields.
fn layout(ty: Node, src: &[u8], depth: u8) -> Option<Layout> {
    if depth > MAX_DEPTH {
        return None;
    }
    match ty.kind() {
        "primitive_type" => primitive_layout(text(ty, src)),
        "unit_type" => Some((0, 1)),
        "pointer_type" | "reference_type" => {
            let target = ty.child_by_field_name("type")?;
            let wide = match target.kind() {
                "array_type" => target.child_by_field_name("length").is_none(),
                "dynamic_type" => true,
                "primitive_type" => text(target, src) == b"str",
                "type_identifier"
                | "generic_type"
                | "scoped_type_identifier"
                | "unit_type"
                | "tuple_type"
                | "pointer_type"
                | "reference_type" => false,
                _ => return None,
            };
            Some(if wide { (16, 8) } else { (8, 8) })
        }
        "array_type" => {
            let (size, align) = layout(ty.child_by_field_name("element")?, src, depth + 1)?;
            let length = ty.child_by_field_name("length")?;
            let n = u64::try_from(super::rs::integer_value(length, src)?).ok()?;
            Some((size.checked_mul(n)?, align))
        }
        "tuple_type" => {
            let mut c = ty.walk();
            let fields: Option<Vec<Layout>> = ty
                .named_children(&mut c)
                .filter(|t| !t.kind().ends_with("comment"))
                .map(|t| layout(t, src, depth + 1))
                .collect();
            let fields = fields?;
            let align = fields.iter().map(|f| f.1).max().unwrap_or(1);
            let size: u64 = fields.iter().map(|f| f.0).sum();
            Some((size.div_ceil(align) * align, align))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------- slices

/// The outermost cast of a chain from a raw slice pointer to another whose
/// elements have a different size, as the file shows both: Clippy compares
/// the chain's first slice pointer with its last.
fn slice_cast_different_sizes(cast: Node, src: &[u8]) -> bool {
    let inner_of_cast = ancestors(cast)
        .find(|a| a.kind() != "parenthesized_expression")
        .is_some_and(|a| a.kind() == "type_cast_expression");
    if inner_of_cast {
        return false;
    }
    let Some((start, end)) = slice_chain(cast, src, 0) else {
        return false;
    };
    matches!((layout(start, src, 0), layout(end, src, 0)), (Some(a), Some(b)) if a.0 != b.0)
}

/// The element types of a cast chain's first and last raw slice pointers.
fn slice_chain<'t>(cast: Node<'t>, src: &[u8], depth: u8) -> Option<(Node<'t>, Node<'t>)> {
    if depth > MAX_DEPTH {
        return None;
    }
    let end = slice_element(cast.child_by_field_name("type")?)?;
    let inner = unparen(cast.child_by_field_name("value")?);
    if inner.kind() == "type_cast_expression" {
        if let Some((start, _)) = slice_chain(inner, src, depth + 1) {
            return Some((start, end));
        }
        return Some((slice_element(inner.child_by_field_name("type")?)?, end));
    }
    Some((slice_element_of(inner, src, 0)?, end))
}

/// `T` in `*const [T]` or `*mut [T]`.
fn slice_element<'t>(ty: Node<'t>) -> Option<Node<'t>> {
    let slice = (ty.kind() == "pointer_type").then(|| ty.child_by_field_name("type"))??;
    (slice.kind() == "array_type" && slice.child_by_field_name("length").is_none())
        .then(|| slice.child_by_field_name("element"))?
}

/// The element type of a raw slice pointer value: a local's declared type,
/// or `ptr::slice_from_raw_parts(p, n)` of a pointer the file types.
fn slice_element_of<'t>(e: Node<'t>, src: &[u8], depth: u8) -> Option<Node<'t>> {
    if depth > MAX_DEPTH {
        return None;
    }
    let e = unparen(e);
    match e.kind() {
        "identifier" if !rebound(e, src) => match declaration(e, src)? {
            (Some(ty), _) => slice_element(ty),
            (None, Some(value)) => slice_element_of(value, src, depth + 1),
            _ => None,
        },
        "call_expression" => {
            let (_, name) = path_tail(e.child_by_field_name("function")?, src)?;
            if !matches!(
                name.as_str(),
                "slice_from_raw_parts" | "slice_from_raw_parts_mut"
            ) {
                return None;
            }
            pointee(*arguments(e).first()?, src, depth + 1)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    //! Each source is a probe file Clippy was run on (ADR-0026, "Batch 6"),
    //! with the lines it reported, and where the rule differs and why.
    use super::super::rs::tests::lines_with;

    /// Whether `rule` reports Clippy's lines in `src`, but for `missed` and
    /// with `extra`.
    fn agrees(rule: &str, src: &str, clippy: &[usize], missed: &[usize], extra: &[usize]) {
        let mut found = lines_with(rule, src, super::OFF_BY_DEFAULT);
        found.sort_unstable();
        found.dedup();
        let mut expected: Vec<usize> = clippy
            .iter()
            .copied()
            .filter(|l| !missed.contains(l))
            .chain(extra.iter().copied())
            .collect();
        expected.sort_unstable();
        assert_eq!(found, expected, "{rule}");
    }

    #[test]
    fn method_closures_by_item_type() {
        // Not found: the closures' argument types: an `Option`'s or a `Vec`'s items, whose methods take `self` or `&self` as their type decides.
        agrees(
            "rs/redundant-method-closure",
            METHOD_CLOSURES_BY_ITEM_TYPE,
            &[
                7, 8, 9, 10, 11, 12, 13, 14, 18, 19, 22, 27, 28, 29, 30, 31, 32, 43,
            ],
            &[7, 8, 10, 11, 12, 13, 14, 18, 19, 22, 27, 28, 29, 30, 31, 43],
            &[],
        );
    }

    #[test]
    fn method_closures_by_item_source() {
        // Not found: methods of a type the file doesn't name (`String::len`, `u8::count_ones`), and sources the rule doesn't follow (`iter_mut`, `copied`, `bytes`).
        agrees(
            "rs/redundant-method-closure",
            METHOD_CLOSURES_BY_ITEM_SOURCE,
            &[
                4, 5, 6, 7, 8, 10, 11, 12, 13, 14, 15, 16, 18, 19, 20, 21, 22, 23, 27, 28, 30, 31,
                32, 34, 36, 37, 43, 44, 46, 47, 50, 54, 56, 57, 58, 59,
            ],
            &[12, 13, 15, 30, 31, 32, 34, 37, 43, 46, 47, 50, 58, 59],
            &[],
        );
    }

    #[test]
    fn to_string_on_strings_by_declaration() {
        // Not found: closure arguments, elements and `unwrap()`, whose types aren't written.
        agrees(
            "rs/string-to-string",
            TO_STRING_ON_STRINGS_BY_DECLARATION,
            &[
                3, 4, 7, 9, 11, 13, 15, 17, 18, 19, 21, 22, 23, 24, 25, 28, 30, 32, 34, 35, 37, 40,
            ],
            &[24, 25, 28, 37],
            &[],
        );
    }

    #[test]
    fn to_string_on_string_fields_and_results() {
        // Not found: `unwrap()` of `String::from_utf8`.
        agrees(
            "rs/string-to-string",
            TO_STRING_ON_STRING_FIELDS_AND_RESULTS,
            &[4, 6, 9, 10, 14, 15, 16, 17, 18, 20, 22],
            &[14],
            &[],
        );
    }

    #[test]
    fn invalid_regex_patterns() {
        // Not found: a literal spanning lines is reported at its start, Clippy at the error.
        agrees(
            "rs/invalid-regex",
            INVALID_REGEX_PATTERNS,
            &[
                6, 8, 9, 10, 11, 12, 13, 15, 18, 19, 20, 21, 23, 25, 26, 27, 29, 30, 31, 34, 39,
                40, 42, 43, 44,
            ],
            &[42],
            &[41],
        );
    }

    #[test]
    fn branches_sharing_their_start_or_end() {
        agrees(
            "rs/branches-sharing-code",
            BRANCHES_SHARING_THEIR_START_OR_END,
            &[
                4, 17, 20, 32, 34, 41, 54, 59, 60, 61, 78, 92, 94, 95, 96, 98, 105, 112,
            ],
            &[],
            &[],
        );
    }

    #[test]
    fn branches_sharing_code_around_locals() {
        agrees(
            "rs/branches-sharing-code",
            BRANCHES_SHARING_CODE_AROUND_LOCALS,
            &[9, 11, 31, 34, 41, 57, 59, 68, 69, 71, 78, 80, 87, 89],
            &[],
            &[],
        );
    }

    #[test]
    fn match_arms_closures_and_conditions() {
        agrees(
            "rs/branches-sharing-code",
            MATCH_ARMS_CLOSURES_AND_CONDITIONS,
            &[98, 105, 106, 108, 110, 122, 124, 125, 129],
            &[],
            &[],
        );
    }

    #[test]
    fn offsets_of_pointers_to_zero_sized_types() {
        agrees(
            "rs/zero-sized-offset",
            OFFSETS_OF_POINTERS_TO_ZERO_SIZED_TYPES,
            &[
                7, 8, 9, 10, 11, 12, 13, 16, 17, 19, 20, 21, 23, 25, 27, 29, 31, 32, 33, 34, 35, 36,
            ],
            &[],
            &[],
        );
    }

    #[test]
    fn zero_sized_structs_and_enums() {
        agrees(
            "rs/zero-sized-offset",
            ZERO_SIZED_STRUCTS_AND_ENUMS,
            &[9, 10, 11, 13, 14, 15, 17, 19, 20, 21, 22, 23],
            &[],
            &[],
        );
    }

    #[test]
    fn async_blocks_yielding_futures() {
        agrees(
            "rs/async-yields-async",
            ASYNC_BLOCKS_YIELDING_FUTURES,
            &[
                9, 11, 12, 13, 14, 15, 16, 17, 18, 20, 21, 22, 23, 25, 28, 30, 31,
            ],
            &[],
            &[],
        );
    }

    #[test]
    fn futures_yielded_through_locals_and_branches() {
        // Not found: a function pointer's return type and a `break` value.
        agrees(
            "rs/async-yields-async",
            FUTURES_YIELDED_THROUGH_LOCALS_AND_BRANCHES,
            &[8, 11, 20, 27, 28, 31, 33, 34, 35],
            &[33, 35],
            &[],
        );
    }

    #[test]
    fn floats_transmuted_to_pointers() {
        agrees(
            "rs/wrong-transmute",
            FLOATS_TRANSMUTED_TO_POINTERS,
            &[4, 5, 6, 7, 8, 9, 10, 11, 14, 16, 17, 22, 23],
            &[],
            &[],
        );
    }

    #[test]
    fn collections_transmuted_to_other_layouts() {
        agrees(
            "rs/collection-transmute",
            COLLECTIONS_TRANSMUTED_TO_OTHER_LAYOUTS,
            &[5, 6, 9, 13, 16, 17, 18, 19, 20, 22, 24, 25, 27, 28, 30, 33],
            &[],
            &[],
        );
    }

    #[test]
    fn slice_pointer_casts_between_element_sizes() {
        agrees(
            "rs/slice-cast-different-sizes",
            SLICE_POINTER_CASTS_BETWEEN_ELEMENT_SIZES,
            &[4, 5, 6, 8, 9, 10, 11, 12, 19, 21, 23, 25],
            &[],
            &[],
        );
    }

    const METHOD_CLOSURES_BY_ITEM_TYPE: &str = r##"// Probe: what Clippy reported is in the test below.
pub struct S;
impl S { pub fn get(&self) -> i32 { 1 } pub fn add(&self, x: i32) -> i32 { x } pub fn own(self) -> i32 { 2 } }
pub trait T { fn t(&self) -> i32; }
impl T for S { fn t(&self) -> i32 { 3 } }
pub fn f(v: Vec<String>, o: Option<char>, ss: Vec<S>, r: Vec<&S>) {
    let _ = o.map(|c| c.to_uppercase());
    let _ = v.iter().map(|s| s.len());
    let _ = v.iter().map(|s| s.to_string());
    let _ = v.iter().map(|s| s.as_str());
    let _ = v.into_iter().map(|s| s.into_bytes());
    let _ = ss.iter().map(|s| s.get());
    let _ = ss.iter().map(|s| s.t());
    let _ = ss.into_iter().map(|s| s.own());
    let _ = r.iter().map(|s| s.get());
    let _ = r.iter().map(|s: &&S| s.get());
    let _ = o.map(|c| { c.is_alphabetic() });
    let _ = o.map(|c| c.is_alphabetic() );
    let _ = o.map(move |c| c.is_alphabetic());
    let _ = o.map(|c| c.to_digit(10));
    let _ = o.map(|c| c.clone());
    let _ = Some(1i32).map(|x| x.abs());
    let _ = Some(1i32).map(|x| x.pow(2));
    let _ = Some(1i32).map(|x| -> i32 { x.abs() });
    let _ = Some(Some(1)).map(|x| x.unwrap());
    let _ = Some(vec![1]).map(|x| x.len());
    let _ = Some(vec![1]).as_ref().map(|x| x.len());
    let _ = Some("a").map(|x| x.len());
    let _ = Some("a").map(|x| x.trim());
    let _ = Some(String::new()).as_deref().map(|x| x.trim());
    let _ = Some(1.0f64).map(|x| x.sqrt());
    let _ = [1, 2].iter().map(|x| x.to_string());
    let _ = [1u32, 2].iter().map(|x| x.count_ones());
    let _ = [[1u8]].iter().map(|x| x.len());
    let _ = Some((1, 2)).map(|p| p.clone());
    let _ = Some(Box::new(1)).map(|b| b.clone());
    let _ = Some(std::rc::Rc::new(1)).map(|b| b.clone());
    let _ = (0..3).map(|i| i.to_string());
    let a: Vec<i32> = Vec::new();
    let _ = a.iter().map(|x| x.abs());
    let g = |x: i32| x.abs();
    let _ = Some(1).and_then(|x: i32| x.checked_add(1));
    let _ = Some(Ok::<i32, ()>(1)).map(|r| r.ok());
    let _ = Some(1).map(|x| S.add(x));
    let _ = Some(1).map(|x| x.to_string().len());
    let _ = Some(1).map(|x| foo(x));
}
fn foo(x: i32) -> i32 { x }
"##;

    const METHOD_CLOSURES_BY_ITEM_SOURCE: &str = r##"// Probe: what Clippy reported is in the test below.
use std::collections::HashMap;
pub fn f(mut v: Vec<String>, w: Vec<&str>, n: Vec<i32>, vv: Vec<Vec<u8>>, m: HashMap<String, i32>, s: &str, o: Option<String>) {
    let _ = v.iter().map(|x| x.clone());
    let _ = v.iter().map(|x| x.to_owned());
    let _ = w.iter().map(|x| x.to_string());
    let _ = w.iter().map(|x| x.to_owned());
    let _ = w.iter().map(|x| x.clone());
    let _ = w.iter().map(|x| x.len());
    let _ = n.iter().map(|x| x.clone());
    let _ = n.iter().map(|x| x.to_string());
    let _ = vv.iter().map(|x| x.len());
    let _ = vv.iter().map(|x| x.is_empty());
    let _ = m.keys().map(|k| k.to_string());
    let _ = m.keys().map(|k| k.len());
    let _ = m.values().map(|k| k.to_string());
    let _ = m.iter().map(|k| k.clone());
    let _ = s.lines().map(|l| l.to_string());
    let _ = s.lines().map(|l| l.trim());
    let _ = s.split(',').map(|l| l.trim());
    let _ = s.split_whitespace().map(|l| l.to_owned());
    let _ = s.lines().map(|l| l.parse::<i32>());
    let _ = s.chars().map(|c| c.is_alphabetic());
    let _ = s.chars().map(|c| c.to_ascii_uppercase());
    let _ = s.chars().map(|c| c.is_ascii_digit());
    let _ = s.chars().filter(|c| c.is_alphabetic());
    let _ = s.chars().all(|c| c.is_alphanumeric());
    let _ = s.chars().any(|c| c.is_whitespace());
    let _ = v.iter().filter(|x| x.is_empty());
    let _ = v.iter().any(|x| x.is_empty());
    let _ = v.iter().all(|x| x.is_empty());
    let _ = v.iter().for_each(|x| x.hash_me());
    let _ = v.iter().filter_map(|x| x.parse::<i32>().ok());
    let _ = o.as_ref().map(|x| x.len());
    let _ = o.as_ref().map(|x| x.trim());
    let _ = o.as_deref().map(|x| x.to_string());
    let _ = v.iter().map(|x| x.as_bytes());
    let _ = v.iter().map(|x| x.trim());
    let _ = v.iter().map(|x| x.chars());
    let _ = w.iter().map(|x| x.trim());
    let _ = v.iter().max_by_key(|x| x.len());
    let _ = v.iter().map(|x| x.as_str().len());
    let _ = v.iter_mut().map(|x| x.clear());
    let _ = v.iter().map(|x|
        x.to_string());
    let _ = v.iter().map(|x| x.len()).collect::<Vec<_>>();
    let _ = v.iter().position(|x| x.is_empty());
    let _ = v.iter().find_map(|x| x.parse::<i32>().ok());
    let _ = s.bytes().map(|b| b.is_ascii_digit());
    let _ = s.bytes().map(|b| b.count_ones());
    let _ = s.char_indices().map(|c| c.clone());
    let _ = v.iter().map(|x| x.to_uppercase());
    let _ = w.iter().map(|x| x.to_uppercase());
    let _ = s.split(',').map(|x| x.to_uppercase());
    let _ = s.split(',').map(|x| x.chars());
    let _ = s.split(',').map(|x| x.len());
    let _ = s.split(',').map(|x| x.is_empty());
    let _ = n.clone().into_iter().map(|x| x.abs());
    let _ = n.iter().copied().map(|x| x.abs());
}
trait H { fn hash_me(&self); }
impl H for String { fn hash_me(&self) {} }
"##;

    const TO_STRING_ON_STRINGS_BY_DECLARATION: &str = r##"// Probe: what Clippy reported is in the test below.
pub fn f(p: String, q: &String, r: &str, o: Option<String>, v: Vec<String>) {
    let _ = p.to_string();
    let _ = q.to_string();
    let _ = r.to_string();
    let a = String::new();
    let _ = a.to_string();
    let b = String::from("x");
    let _ = b.to_string();
    let c = format!("{}", 1);
    let _ = c.to_string();
    let d = "x".to_string();
    let _ = d.to_string();
    let e = "x".to_owned();
    let _ = e.to_string();
    let g: String = "x".into();
    let _ = g.to_string();
    let _ = String::new().to_string();
    let _ = String::from("y").to_string();
    let _ = format!("z").to_string();
    let _ = "x".to_string().to_string();
    let _ = (&a).to_string();
    let _ = (*q).to_string();
    let _ = o.clone().map(|s| s.to_string());
    let _ = v.iter().map(|s| s.to_string());
    let _ = v.iter().map(String::to_string);
    let _ = o.as_ref().map(String::to_string);
    let _ = v[0].to_string();
    let h = a.clone();
    let _ = h.to_string();
    let i = &a;
    let _ = i.to_string();
    let mut j = String::with_capacity(1);
    let _ = j.to_string();
    let _ = a.clone().to_string();
    let k = Some(String::new()).unwrap();
    let _ = k.to_string();
}
pub struct W { s: String }
impl W { pub fn f(&self) -> String { self.s.to_string() } }
"##;

    const TO_STRING_ON_STRING_FIELDS_AND_RESULTS: &str = r##"// Probe: what Clippy reported is in the test below.
pub struct W { s: String, t: &'static str, o: Option<String> }
impl W {
    pub fn f(&self) -> String { self.s.to_string() }
    pub fn g(&self) -> String { self.t.to_string() }
    pub fn h(self) -> String { self.s.to_string() }
}
pub fn f(w: W, s: &mut String, b: Box<String>, x: String) {
    let _ = w.s.to_string();
    let _ = s.to_string();
    let _ = b.to_string();
    let _ = x.as_str().to_string();
    let _ = x.trim().to_string();
    let _ = String::from_utf8(vec![]).unwrap().to_string();
    let _ = x.to_uppercase().to_string();
    let _ = x.replace("a", "b").to_string();
    let _ = x.to_owned().to_string();
    let _ = 1.to_string().to_string();
    let y = x.clone();
    let _ = y.to_string();
    let z = x.to_lowercase();
    let _ = z.to_string();
    let x = 5;
    let _ = x.to_string();
}
"##;

    const INVALID_REGEX_PATTERNS: &str = r##"// Probe: what Clippy reported is in the test below.
use regex::{Regex, RegexBuilder, RegexSet, bytes};
const OK: &str = "a+";
const BAD: &str = "a(";
pub fn f(s: &str) {
    let _ = Regex::new("a(");
    let _ = Regex::new("a+");
    let _ = Regex::new(r"\p{Foo}");
    let _ = Regex::new("(?=a)");
    let _ = Regex::new(r"(a)\1");
    let _ = Regex::new("[z-a]");
    let _ = Regex::new("a{2,1}");
    let _ = Regex::new("*");
    let _ = Regex::new("a**");
    let _ = Regex::new(BAD);
    let _ = Regex::new(OK);
    let _ = Regex::new(s);
    let _ = regex::Regex::new("(");
    let _ = RegexBuilder::new("(").build();
    let _ = RegexBuilder::new("(?=x)").case_insensitive(true).build();
    let _ = RegexSet::new(&["a", "("]);
    let _ = RegexSet::new(["(", ")"]);
    let _ = bytes::Regex::new("(");
    let _ = bytes::Regex::new(r"(?-u)\xFF");
    let _ = Regex::new(r"(?-u)\xFF");
    let _ = bytes::RegexBuilder::new(")").build();
    let _ = bytes::RegexSet::new(&["("]);
    let _ = Regex::new(&format!("("));
    let _ = Regex::new(concat!("a", "("));
    let _ = Regex::new("\\");
    let _ = Regex::new(r"\");
    let _ = Regex::new("a{1000000}");
    let _ = Regex::new(r"\d{100000}");
    let _ = Regex::new("(?P<n>a)(?P<n>b)");
    let _ = Regex::new("(?<n>a)");
    let _ = Regex::new(r"\b{start}");
    let _ = Regex::new("[[:alpha:]]");
    let _ = Regex::new("[[:foo:]]");
    let _ = Regex::new(r"\Q");
    let _ = Regex::new("a{,3}");
    let _ = Regex::new("x
(");
    let _ = Regex::new("(?x) a ( # c");
    let _ = Regex::new(r#"(""#);
}
"##;

    const BRANCHES_SHARING_THEIR_START_OR_END: &str = r##"// Probe: what Clippy reported is in the test below.
fn g() {} fn h() -> i32 { 1 } fn k(_: i32) {}
pub fn f(c: bool, d: bool, mut m: i32) -> i32 {
    let a = if c {
        g();
        1
    } else {
        g();
        2
    };
    let b = if c {
        1;
        g();
        h()
    } else {
        2;
        g();
        h()
    };
    if c {
        let x = 1;
        k(x);
    } else {
        let x = 1;
        k(x + 1);
    }
    if c {
        k(1);
        g();
    } else {
        k(2);
        g();
    }
    if c {
        g();
    } else if d {
        g();
    } else {
        g();
    }
    if c {
        g();
        k(1);
    } else if d {
        g();
        k(2);
    } else {
        g();
        k(3);
    }
    if c {
        g();
    }
    if c {
        g();
    } else {
        g();
    }
    if c { m += 1; k(m); } else { m += 1; k(0); }
    let e = if c { h() } else { h() };
    if c {
        let y = h();
        k(y);
    } else {
        let y = h();
        k(y);
        g();
    }
    if c {
        let z = 2;
        g();
        k(z);
    } else {
        let z = 3;
        g();
        k(z);
    }
    if c {
        g();
        return 1;
    } else {
        g();
        return 2;
    }
}
pub fn f2(c: bool) {
    if c {
        k(1);
        g()
    } else {
        k(2);
        g()
    }
    if c { println!("x"); k(1); } else { println!("x"); k(2); }
    if c { k(1); println!("x"); } else { k(2); println!("x"); }
    if c { let v = vec![1]; k(v[0]); } else { let v = vec![1]; k(v[0] + 1); }
    match c { true => { g(); k(1) } false => { g(); k(2) } }
    if let Some(x) = Some(1) { g(); k(x) } else { g(); k(0) }
    if c {
        k(1);
        // c
        g();
    } else {
        k(2);
        g();
    }
    if c {
        k(1);
        g( );
    } else {
        k(2);
        g();
    }
}
"##;

    const BRANCHES_SHARING_CODE_AROUND_LOCALS: &str = r##"// Probe: what Clippy reported is in the test below.
fn g() {} fn k(_: i32) {} fn h() -> i32 { 1 }
pub fn f(c: bool, d: bool, o: Option<i32>) -> i32 {
    if let Some(x) = o {
        k(x);
        g();
    } else {
        k(1);
        g();
    }
    if let Some(x) = o {
        g();
        k(x);
    } else {
        g();
        k(2);
    }
    if c {
        g();
        k(1);
    } else if d {
        g();
        k(2);
    }
    if c {
        k(1);
        g();
        k(3);
    } else {
        k(2);
        g();
        k(3);
    }
    let r = if c {
        g();
        h()
    } else {
        g();
        h() + 1
    };
    if c {
        g();
        k(1);
        g();
    } else {
        g();
        k(2);
        g();
    }
    if c {
        let a = 1;
        k(a);
        g();
    } else {
        let a = 2;
        k(a);
        g();
    }
    if c {
        let a = h();
        k(1);
        k(a);
    } else {
        let a = h();
        k(2);
        k(a);
    }
    if c { g(); } else { g(); k(1); }
    if c { k(1); g(); } else { g(); }
    if c {} else {}
    if c { g() } else { g() }
    if c {
        g();
    } else if d {
        k(1);
        g();
    } else {
        g();
    }
    if c {
        g();
        g();
    } else {
        g();
        g();
    }
    let s = if c { 1 } else { 1 };
    loop {
        if c { g(); break; } else { k(1); break; }
    }
    if c { let t = 1; k(t); 1 } else { let u = 1; k(u); 2 }
}
"##;

    const MATCH_ARMS_CLOSURES_AND_CONDITIONS: &str = r##"// Probe: what Clippy reported is in the test below.
fn g() {} fn k(_: i32) {} fn h() -> i32 { 1 }
pub enum E { A, B, C }
pub fn f(e: E, n: i32, c: bool, o: Option<i32>) -> i32 {
    match e {
        E::A => {
            k(1);
            g();
        }
        E::B => {
            k(2);
            g();
        }
        E::C => {
            k(3);
            g();
        }
    }
    match e {
        E::A => {
            g();
            k(1);
        }
        _ => {
            g();
            k(2);
        }
    }
    let x = match n {
        1 => {
            k(1);
            h()
        }
        _ => {
            // c
            h()
        }
    };
    match n {
        1 => { k(1); h() }
        _ => h(),
    };
    match n {
        1 => h(),
        _ => h(),
    };
    match c {
        true => { g(); k(1) }
        false => { g(); k(2) }
    }
    match n {
        1 if c => { k(1); g() }
        _ => { k(2); g() }
    }
    match o {
        Some(v) => { k(v); g() }
        None => { k(0); g() }
    }
    let _ = match o {
        Some(v) => { g(); v }
        None => { g(); 0 }
    };
    match n {
        1 => { k(1); g() }
    _ => { k(2); g() }
    }
    if c {
        let t = vec![1].iter().map(|x| x + 1).count();
        k(1);
    } else {
        let t = vec![1].iter().map(|x| x + 1).count();
        k(2);
    }
    if c {
        let t = (|| 1)();
        k(1);
    } else {
        let t = (|| 1)();
        k(2);
    }
    if let Some(v) = o {
        k(v);
        v
    } else {
        k(1);
        v_outer()
    };
    let v = 1;
    if let Some(v) = o {
        k(0);
        v
    } else {
        k(1);
        v
    }
}
fn v_outer() -> i32 { 0 }
fn m1(n: i32) -> i32 { match n { 1 => { k(1); h() } _ => { k(2); h() } } }
fn m2(n: i32) -> i32 { match n { 1 => { h() } _ => { h() } } }
fn m3(n: i32) { match n { 1 => { k(1); } _ => { k(2); } } }
fn m4(n: i32) -> i32 { match n { 1 => { k(1); h() } _ => h() } }
fn m6(o: Option<i32>) -> i32 { let v = 1; match o { Some(v) => { k(v); v } None => { k(0); v } } }
fn m7(n: i32) { match n { 1 => { k(1); () } _ => { k(2); () } } }
fn m8(n: i32) -> i32 { let r = match n { 1 => { k(1); h() } _ => { k(2); h() } }; r }
fn m9(n: i32) -> i32 { if n > 0 { match n { 1 => { k(1); h() } _ => { k(2); h() } } } else { 0 } }
fn m10(n: i32) -> Result<(), ()> { match n { 1 => { k(1); Ok(()) } _ => { /* c */ Ok(()) } } }
fn m11(n: i32) -> i32 { match n { 1 => { let a = 1; k(a); a } _ => { let a = 1; k(a); a } } }
fn m12(n: i32) -> i32 { match n { 1 => { k(1); h() }, _ => { k(2); h() }, } }
fn m13(n: i32) -> i32 {
    match n {
        1 => {
            k(1);
            h()
        }
        _ => {
            k(2);
            h()
        }
    }
}
fn m14(n: i32) -> Vec<i32> { match n { 1 => { k(1); vec![1] } _ => { k(2); vec![1] } } }
fn m15(n: i32) -> i32 { match n { 1 => { k(1); h() } 2 => { k(3); h() } _ => { k(2); h() } } }
fn i1(mut x: i32) { if x > 0 { x += 1; k(1); } else { x += 1; k(2); } }
fn i2(x: i32) { if x > 0 { k(x); k(1); } else { k(x); k(2); } }
fn i3(v: Vec<i32>) { if v.is_empty() { k(v.len() as i32); k(1); } else { k(v.len() as i32); k(2); } }
fn i4(mut v: Vec<i32>) { if v.is_empty() { v.push(1); k(1); } else { v.push(1); k(2); } }
fn i5(s: String) { if s.is_empty() { drop(s); k(1) } else { drop(s); k(2) } }
fn i6(mut v: Vec<i32>) { if v.is_empty() { let r = &mut v; k(1); } else { let r = &mut v; k(2); } }
fn i7(v: Vec<i32>) { if v.is_empty() { let r = &v; k(1); } else { let r = &v; k(2); } }
"##;

    const OFFSETS_OF_POINTERS_TO_ZERO_SIZED_TYPES: &str = r##"// Probe: what Clippy reported is in the test below.
pub struct Z;
pub struct E {}
pub struct U(());
pub struct A([u8; 0]);
pub unsafe fn f(p: *const (), q: *mut (), z: *const Z, e: *const E, u: *const u8, a: *const [u8; 0], s: *const [u8]) {
    p.offset(1);
    q.offset(1);
    p.wrapping_add(1);
    p.wrapping_sub(1);
    p.add(1);
    p.sub(1);
    p.wrapping_offset(1);
    p.byte_add(1);
    p.offset_from(p);
    z.offset(1);
    e.offset(1);
    u.offset(1);
    a.offset(1);
    (&() as *const ()).offset(1);
    (&Z as *const Z).add(1);
    let w: *const () = p;
    w.add(1);
    let x = p;
    x.add(1);
    let y = std::ptr::null::<()>();
    y.add(1);
    let n = core::ptr::null_mut::<()>();
    n.wrapping_add(1);
    let c = u as *const ();
    c.add(1);
    (u as *const ()).add(1);
    std::ptr::NonNull::<()>::dangling().as_ptr().add(1);
    (&U(()) as *const U).add(1);
    (&[0u8; 0] as *const [u8; 0]).add(1);
    p.offset(0);
}
"##;

    const ZERO_SIZED_STRUCTS_AND_ENUMS: &str = r##"// Probe: what Clippy reported is in the test below.
use std::marker::PhantomData;
pub struct P(PhantomData<u8>);
pub struct N { a: (), b: [u32; 0] }
pub struct M { a: u8 }
pub enum V {}
pub enum One { A }
pub unsafe fn f(p: *const PhantomData<u8>, q: *const P, r: *const N, s: *const M, t: *const V, u: *const One, w: *const ((), ())) {
    p.add(1);
    q.add(1);
    r.add(1);
    s.add(1);
    t.add(1);
    u.add(1);
    w.add(1);
    let a: *mut () = std::ptr::null_mut();
    a.add(1);
    let b = &mut () as *mut ();
    b.add(1);
    (p as *const ()).add(1);
    (std::ptr::null::<()>()).add(1);
    p.cast::<()>().add(1);
    std::ptr::NonNull::<()>::dangling().add(1);
}
"##;

    const ASYNC_BLOCKS_YIELDING_FUTURES: &str = r##"// Probe: what Clippy reported is in the test below.
use std::future::Future;
async fn a() -> i32 { 1 }
fn b() -> impl Future<Output = i32> { async { 1 } }
fn c() -> std::pin::Pin<Box<dyn Future<Output = i32>>> { Box::pin(async { 1 }) }
struct S;
impl S { async fn m(&self) -> i32 { 1 } fn n(&self) -> impl Future<Output = i32> { async { 1 } } }
pub async fn f() {
    let _ = async { a() };
    let _ = async { a().await };
    let _ = async move { a() };
    let _ = async { async { 1 } };
    let _ = async { async move { 1 } };
    let _ = async { b() };
    let _ = async { c() };
    let _ = async { S.m() };
    let _ = async { S.n() };
    let _ = async { let x = a(); x };
    let _ = async { return a(); };
    let _ = async { if true { a() } else { a() } };
    let _ = async { std::future::ready(1) };
    let _ = async { std::future::pending::<i32>() };
    let _ = async { Box::pin(async { 1 }) };
    let _ = async || a();
    let _ = async || { a() };
    let _ = async move || async { 1 };
    let _ = || async { 1 };
    let _ = async { (a)() };
    let _ = async { 1 };
    let _ = async { { a() } };
    let _ = async { match 1 { _ => a() } };
}
pub async fn g() -> impl Future<Output = i32> { a() }
"##;

    const FUTURES_YIELDED_THROUGH_LOCALS_AND_BRANCHES: &str = r##"// Probe: what Clippy reported is in the test below.
use std::future::Future;
async fn a() -> i32 { 1 }
fn b() -> impl Future<Output = i32> { async { 1 } }
pub async fn f(x: bool) {
    let _ = async {
        let y = 1;
        a()
    };
    let _ = async {
        if x {
            a()
        } else {
            a()
        }
    };
    let _ = async move {
        b()
            .await;
        b()
    };
    let _ = async { a(); };
    let _ = async { b };
    let _ = async { let v = vec![a()]; v };
    let _ = async { Some(a()) };
    let _ = async { (a(), 1) };
    let _ = tokio_like(async { a() });
    let _ = async || -> _ { a() };
    let _ = async {
        let fut = a();
        fut
    };
    let _ = async { async_fn_ptr()() };
    let _ = async { unsafe { a() } };
    let _ = async { loop { break a(); } };
}
fn tokio_like<F>(f: F) -> F { f }
fn async_fn_ptr() -> fn() -> std::pin::Pin<Box<dyn Future<Output = ()>>> { todo!() }
"##;

    const FLOATS_TRANSMUTED_TO_POINTERS: &str = r##"// Probe: what Clippy reported is in the test below.
use std::mem::transmute;
pub unsafe fn f<T>(x: f64, c: char, i: u64, y: f32) {
    let _: *const T = transmute(1.0f64);
    let _: *const T = core::intrinsics::transmute(2.0f64);
    let _ = transmute::<f64, *const T>(x);
    let _ = transmute::<f64, &u8>(1.0);
    let _ = transmute::<f64, *mut u8>(x);
    let _: *const u8 = transmute(x);
    let _: &u32 = transmute(x);
    let _: *const u8 = transmute(1.5);
    let _: *const u8 = transmute(i);
    let _: usize = transmute(x);
    let _ = transmute::<_, *const u8>(1.0f64);
    let _ = transmute::<char, u32>(c);
    let _ = std::mem::transmute::<f64, *const u8>(1.0);
    let p: *const u8 = transmute(x);
    let _: Box<u8> = transmute(x);
    let _: std::ptr::NonNull<u8> = transmute(1.0f64);
    let _: Option<&u8> = transmute(x);
    let _: fn() = transmute(x);
    let _: *const u8 = transmute(x as f64);
    let _: &mut u8 = transmute(x);
    let _: [u8; 8] = transmute(x);
    let _: u32 = transmute(y);
    let _: [u16; 2] = transmute(c);
}
"##;

    const COLLECTIONS_TRANSMUTED_TO_OTHER_LAYOUTS: &str = r##"// Probe: what Clippy reported is in the test below.
use std::collections::{HashMap, HashSet, BTreeMap, BTreeSet, VecDeque, BinaryHeap};
use std::mem::transmute;
pub unsafe fn f(v: Vec<u8>, w: Vec<u32>) {
    let _ = transmute::<_, Vec<u32>>(vec![2_u16]);
    let _ = transmute::<Vec<u8>, Vec<u32>>(v.clone());
    let _ = transmute::<Vec<u8>, Vec<i8>>(v.clone());
    let _ = transmute::<Vec<u32>, Vec<f32>>(w.clone());
    let _ = transmute::<Vec<u32>, Vec<[u8; 4]>>(w.clone());
    let _ = transmute::<Vec<u32>, Vec<char>>(w.clone());
    let _ = transmute::<Vec<u8>, Vec<bool>>(v.clone());
    let _ = transmute::<Vec<u64>, Vec<f64>>(Vec::new());
    let _ = transmute::<Vec<u64>, Vec<u32>>(Vec::new());
    let _ = transmute::<Vec<usize>, Vec<u64>>(Vec::new());
    let _ = transmute::<Vec<usize>, Vec<*const u8>>(Vec::new());
    let _ = transmute::<VecDeque<u8>, VecDeque<u16>>(VecDeque::new());
    let _ = transmute::<BinaryHeap<u8>, BinaryHeap<u16>>(BinaryHeap::new());
    let _ = transmute::<BTreeSet<u8>, BTreeSet<u16>>(BTreeSet::new());
    let _ = transmute::<HashSet<u8>, HashSet<u16>>(HashSet::new());
    let _ = transmute::<BTreeMap<u8, u8>, BTreeMap<u8, u16>>(BTreeMap::new());
    let _ = transmute::<BTreeMap<u8, u8>, BTreeMap<i8, i8>>(BTreeMap::new());
    let _ = transmute::<HashMap<u8, u8>, HashMap<u16, u8>>(HashMap::new());
    let _ = transmute::<Vec<u8>, Vec<u8>>(Vec::new());
    let _: Vec<u32> = transmute(v.clone());
    let _: Vec<u32> = transmute(Vec::<u8>::new());
    let _: Vec<i32> = transmute(w.clone());
    let _ = transmute::<Vec<(u8, u8)>, Vec<u16>>(Vec::new());
    let _ = transmute::<Vec<[u8; 2]>, Vec<u16>>(Vec::new());
    let _ = transmute::<Vec<i128>, Vec<u128>>(Vec::new());
    let _ = transmute::<Vec<u8>, Vec<()>>(Vec::new());
    let _ = transmute::<Vec<&u8>, Vec<usize>>(Vec::new());
    let _ = transmute::<Vec<&u8>, Vec<&u16>>(Vec::new());
    let _ = transmute::<std::vec::Vec<u8>, std::vec::Vec<u16>>(Vec::new());
    let _ = transmute::<Box<[u8]>, Box<[u16]>>(Box::new([]));
}
"##;

    const SLICE_POINTER_CASTS_BETWEEN_ELEMENT_SIZES: &str = r##"// Probe: what Clippy reported is in the test below.
pub fn f(p: *const [u8], m: *mut [u8], s: &[u8], q: *const [u32], x: *const u8) {
    let a = [1_u8, 2, 3, 4];
    let _ = &a as *const [u8] as *const [u32];
    let _ = p as *const [u32];
    let _ = p as *const [u16];
    let _ = p as *const [i8];
    let _ = p as *mut [u32];
    let _ = m as *mut [u32];
    let _ = m as *const [u64];
    let _ = s as *const [u8] as *const [u16];
    let _ = q as *const [u8];
    let _ = q as *const [f32];
    let _ = q as *const [char];
    let _ = q as *const [[u8; 4]];
    let _ = p as *const [u8];
    let _ = p as *const u32;
    let r: *const [u8] = p;
    let _ = r as *const [u32];
    let t = p;
    let _ = t as *const [u16];
    let _ = (p as *const [u16]) as *const [u8];
    let _ = std::ptr::slice_from_raw_parts(x, 1) as *const [u16];
    let _ = s as *const [u8] as *const [u8];
    let _ = &a[..] as *const [u8] as *const [u32];
    let _ = p as *const [u32] as *const [u8];
}
"##;
}
