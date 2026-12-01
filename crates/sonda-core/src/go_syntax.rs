//! Go syntax that tree-sitter-go (0.25) rejects, rewritten for the parser
//! without moving a byte, so every node keeps its position in the real
//! source, which rules still read:
//!
//! - **`new` with a value** (Go 1.26): `new("x")`, `new(time.Date(...))`,
//!   `new(int32(1))`. The grammar knows `new(T)` with a type only. The `new`
//!   becomes `nw_`, an ordinary call for the parser; rules read `new` in
//!   the source.
//! - **Generic methods** (Go 1.26): `func (f *F) Name[T string | int](…)`.
//!   The type parameter list becomes spaces.
//!
//! On gitea and memos these were the parse errors in 73 files. Upstream
//! grammar support would make this module a no-op.

use std::borrow::Cow;

/// `src` as tree-sitter-go can parse it: the same length, and the same
/// lines. Borrowed when nothing needs rewriting.
pub(crate) fn for_parser(src: &str) -> Cow<'_, str> {
    if !(src.contains("new(") || src.contains("func (")) {
        return Cow::Borrowed(src);
    }
    let bytes = src.as_bytes();
    let mut renames: Vec<usize> = Vec::new();
    let mut blank: Vec<(usize, usize)> = Vec::new();
    new_with_a_value(bytes, &mut renames);
    generic_methods(bytes, &mut blank);
    if renames.is_empty() && blank.is_empty() {
        return Cow::Borrowed(src);
    }
    let mut out = bytes.to_vec();
    for at in renames {
        out[at..at + 3].copy_from_slice(b"nw_");
    }
    for (from, to) in blank {
        for b in &mut out[from..to] {
            if *b != b'\n' && *b != b'\r' {
                *b = b' ';
            }
        }
    }
    // Every range starts and ends at an ASCII byte, so whole characters were
    // replaced by ASCII.
    Cow::Owned(String::from_utf8(out).expect("whole characters replaced"))
}

fn is_identifier_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || !b.is_ascii()
}

/// Each `new(` whose argument is a value, not a type: it starts with a
/// literal or an operator, or it has a call in it (`T(x)`, `f()`) without
/// being a type that holds parentheses (`func(...)`, `chan func()`).
fn new_with_a_value(bytes: &[u8], renames: &mut Vec<usize>) {
    let mut at = 0;
    while let Some(found) = find(bytes, b"new(", at) {
        at = found + 4;
        if found > 0 && (is_identifier_byte(bytes[found - 1]) || bytes[found - 1] == b'.') {
            continue;
        }
        let Some(close) = matching_paren(bytes, found + 3) else {
            continue;
        };
        let arg = trim(&bytes[found + 4..close]);
        if arg.is_empty() {
            continue;
        }
        let first = arg[0];
        let literal_or_operator = matches!(
            first,
            b'"' | b'\'' | b'`' | b'-' | b'+' | b'!' | b'&' | b'('
        ) || first.is_ascii_digit();
        let type_with_parens = [
            b"func(" as &[u8],
            b"func (",
            b"chan ",
            b"map[",
            b"[",
            b"*",
            b"struct",
            b"interface",
        ]
        .iter()
        .any(|t| arg.starts_with(t));
        let has_call = arg.contains(&b'(');
        if literal_or_operator || (has_call && !type_with_parens) {
            renames.push(found);
        }
    }
}

/// Each `func (recv) Name[...]`: the type parameter list.
fn generic_methods(bytes: &[u8], blank: &mut Vec<(usize, usize)>) {
    let mut at = 0;
    while let Some(found) = find(bytes, b"func (", at) {
        at = found + 6;
        if found > 0 && is_identifier_byte(bytes[found - 1]) {
            continue;
        }
        let Some(receiver_end) = matching_paren(bytes, found + 5) else {
            continue;
        };
        let mut i = receiver_end + 1;
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        let name_start = i;
        while i < bytes.len() && is_identifier_byte(bytes[i]) {
            i += 1;
        }
        if i == name_start || bytes.get(i) != Some(&b'[') {
            continue;
        }
        let Some(list_end) = matching_bracket(bytes, i) else {
            continue;
        };
        if bytes.get(list_end + 1) == Some(&b'(') {
            blank.push((i, list_end + 1));
            at = list_end + 1;
        }
    }
}

/// The `)` closing the `(` at `open`, over balanced parentheses, brackets
/// and braces, skipping strings and runes; None if the line's end comes
/// first without a closer (a value argument is on one line).
fn matching_paren(bytes: &[u8], open: usize) -> Option<usize> {
    matching(bytes, open, b'(', b')')
}

fn matching_bracket(bytes: &[u8], open: usize) -> Option<usize> {
    matching(bytes, open, b'[', b']')
}

fn matching(bytes: &[u8], open: usize, opener: u8, closer: u8) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = open;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' || b == b'`' {
            i = after_string(bytes, i)?;
            continue;
        }
        if b == opener || matches!(b, b'(' | b'[' | b'{') {
            depth += 1;
        } else if b == closer || matches!(b, b')' | b']' | b'}') {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return (b == closer).then_some(i);
            }
        }
        i += 1;
    }
    None
}

/// The index after the string or rune literal starting at `i`.
fn after_string(bytes: &[u8], i: usize) -> Option<usize> {
    let quote = bytes[i];
    let mut j = i + 1;
    while j < bytes.len() {
        match bytes[j] {
            b'\\' if quote != b'`' => j += 2,
            b if b == quote => return Some(j + 1),
            b'\n' if quote != b'`' => return None,
            _ => j += 1,
        }
    }
    None
}

fn trim(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(start, |e| e + 1);
    &bytes[start..end]
}

/// The first index at or after `from` where `needle` starts.
fn find(bytes: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from >= bytes.len() {
        return None;
    }
    bytes[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|i| from + i)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lang::Lang;

    fn parses(src: &str) -> bool {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&Lang::Go.grammar()).unwrap();
        !parser.parse(src, None).unwrap().root_node().has_error()
    }

    fn check(src: &str, want: &str) {
        assert!(!parses(src), "{src:?} already parses");
        let out = for_parser(src);
        assert_eq!(out, want);
        assert!(parses(&out), "{out:?}");
        assert_eq!(out.len(), src.len());
        assert_eq!(out.lines().count(), src.lines().count());
    }

    #[test]
    fn new_with_a_value_becomes_a_call() {
        check(
            "package p\nfunc a() { x := new(\"s\"); _ = x }\n",
            "package p\nfunc a() { x := nw_(\"s\"); _ = x }\n",
        );
        check(
            "package p\nvar d = D{Deadline: new(time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)), N: new(int32(1 << 3))}\n",
            "package p\nvar d = D{Deadline: nw_(time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)), N: nw_(int32(1 << 3))}\n",
        );
        check(
            "package p\nfunc c() { x := new(f()); y := new(\"a\" + b); _, _ = x, y }\n",
            "package p\nfunc c() { x := nw_(f()); y := nw_(\"a\" + b); _, _ = x, y }\n",
        );
    }

    #[test]
    fn generic_methods_lose_their_type_parameters() {
        check(
            "package p\nimport \"html/template\"\ntype F struct{}\nfunc (f *F) Error[T string | template.HTML](msg T) {}\n",
            "package p\nimport \"html/template\"\ntype F struct{}\nfunc (f *F) Error                          (msg T) {}\n",
        );
    }

    #[test]
    fn everything_else_is_unchanged() {
        for src in [
            "package p\nfunc b() { x := new(int); y := new(T); z := new([]byte); _, _, _ = x, y, z }\n",
            "package p\nfunc b() { x := new(func(int) int); y := new(chan func()); _, _ = x, y }\n",
            "package p\nfunc b() { x := new(map[string]int); y := new(*T); _, _ = x, y }\n",
            "package p\nfunc (f *F) Method(a int) {}\nfunc Generic[T any](x T) T { return x }\n",
            "package p\nfunc b() { x := renew(1); y := pkg.new(2); _, _ = x, y }\n",
            "package p\nvar s = \"new(x)\"\n",
        ] {
            assert!(matches!(for_parser(src), Cow::Borrowed(_)), "{src:?}");
            assert!(parses(src), "{src:?}");
        }
    }

    #[test]
    fn rewriting_keeps_length_and_lines() {
        let src = "package p\nvar é = new(\"ü\")\nfunc (f *F) Ö[T string | int](x T) {}\n";
        let out = for_parser(src);
        assert_eq!(out.len(), src.len());
        assert_eq!(out.lines().count(), src.lines().count());
    }

    #[test]
    fn long_inputs_are_scanned_once() {
        let src = "var x = new(\"s\")\n".repeat(20_000);
        let started = std::time::Instant::now();
        let out = for_parser(&src);
        assert_eq!(out.len(), src.len());
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }
}
