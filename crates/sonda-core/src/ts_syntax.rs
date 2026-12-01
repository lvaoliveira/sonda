//! TypeScript syntax that tree-sitter-typescript (0.23) rejects, rewritten
//! for the parser without moving a byte, so every node keeps its position in
//! the real source, which rules still read:
//!
//! - **Type arguments on a tagged template**: ``styled.div<Props>`…` ``
//!   (styled-components), ``prisma.$queryRaw<Row[]>`…` ``, ``sql<T>`…` ``.
//!   The `<…>` becomes spaces.
//! - **`import()` types**: `typeof import("./x")` (what vitest's
//!   `importOriginal<typeof import("./x")>()` writes) and
//!   `import("./x").Type`. The `import("./x")` becomes an identifier of the
//!   same length, made of underscores, which a type position accepts.
//! - **`abstract override`** on a class member: the `override` becomes
//!   spaces (the member is still abstract).
//! - **`export type * from "…"`** (TS 5.0): the `type` becomes spaces.
//!
//! On twenty open-source repositories these four were the parse errors in
//! 1 to 5% of TypeScript files, and the rules ran on the misparsed rest of
//! each file. Upstream grammar fixes would make this module a no-op.

use std::borrow::Cow;

/// `src` as tree-sitter-typescript can parse it: the same length, and the
/// same lines. Borrowed when nothing needs rewriting.
pub(crate) fn for_parser(src: &str) -> Cow<'_, str> {
    if !(src.contains('`')
        || src.contains("import(")
        || src.contains("abstract")
        || src.contains("export type"))
    {
        return Cow::Borrowed(src);
    }
    let bytes = src.as_bytes();
    let mut edits: Vec<Edit> = Vec::new();
    tagged_template_type_arguments(bytes, &mut edits);
    import_types(bytes, &mut edits);
    abstract_override(bytes, &mut edits);
    export_type_star(bytes, &mut edits);
    if edits.is_empty() {
        return Cow::Borrowed(src);
    }
    let mut out = bytes.to_vec();
    for edit in edits {
        match edit {
            Edit::Blank(from, to) => {
                for b in &mut out[from..to] {
                    if *b != b'\n' && *b != b'\r' {
                        *b = b' ';
                    }
                }
            }
            Edit::Underscores(from, to) => out[from..to].fill(b'_'),
        }
    }
    // Every range starts and ends at an ASCII byte, so whole characters were
    // replaced by ASCII.
    Cow::Owned(String::from_utf8(out).expect("whole characters replaced"))
}

enum Edit {
    /// Bytes become spaces; line breaks stay.
    Blank(usize, usize),
    /// Bytes become `_`: an identifier of the same length.
    Underscores(usize, usize),
}

fn is_identifier_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || !b.is_ascii()
}

/// A `<…>` right before an opening backtick, opened right after an
/// identifier, `)` or `]`: type arguments on a tagged template. Walks back
/// from the `>` over balanced `<>`, skipping `=>`; gives up on a `${`, a
/// quote or a backtick inside, which type arguments never hold.
fn tagged_template_type_arguments(bytes: &[u8], edits: &mut Vec<Edit>) {
    let mut backticks_before = 0usize;
    for close in memchr_all(bytes, b'`') {
        backticks_before += 1;
        // An odd count: this backtick closes a template literal (nesting in
        // a `${}` aside), and `>` before it is the string's last character.
        if backticks_before.is_multiple_of(2) || close == 0 || bytes[close - 1] != b'>' {
            continue;
        }
        let Some(open) = matching_open_angle(bytes, close - 1) else {
            continue;
        };
        let before = open.checked_sub(1).map(|i| bytes[i]);
        if before.is_some_and(|b| is_identifier_byte(b) || b == b')' || b == b']') {
            edits.push(Edit::Blank(open, close));
        }
    }
}

/// The `<` matching the `>` at `close`, scanning backwards, if the text
/// between could be type arguments. A string literal inside (`"left" |
/// "right"`) is stepped over whole.
fn matching_open_angle(bytes: &[u8], close: usize) -> Option<usize> {
    const MAX_LEN: usize = 4096;
    let mut depth = 0usize;
    let mut i = close;
    while close - i <= MAX_LEN {
        match angle_step(bytes, i, &mut depth)? {
            Step::Found => return Some(i),
            Step::Back(to) => i = to.checked_sub(1)?,
        }
    }
    None
}

enum Step {
    /// The `<` that opens the type arguments is at this byte.
    Found,
    /// Keep scanning, from before this byte.
    Back(usize),
}

/// What the byte at `i` means to the backward scan for a `<`; None when
/// the text can't be type arguments.
fn angle_step(bytes: &[u8], i: usize, depth: &mut usize) -> Option<Step> {
    Some(match bytes[i] {
        // `=>` in a function type is not a closing angle.
        b'>' if i > 0 && bytes[i - 1] == b'=' => Step::Back(i - 1),
        b'>' => {
            *depth += 1;
            Step::Back(i)
        }
        b'<' => {
            *depth = depth.checked_sub(1)?;
            if *depth == 0 {
                Step::Found
            } else {
                Step::Back(i)
            }
        }
        b'`' => return None,
        // A string literal type (`"left"`), stepped over whole.
        quote @ (b'\'' | b'"') => Step::Back(string_start(bytes, i, quote)?),
        b'{' if i > 0 && bytes[i - 1] == b'$' => return None,
        _ => Step::Back(i),
    })
}

/// The opening quote of the string literal closing at `i`, on the same line.
fn string_start(bytes: &[u8], i: usize, quote: u8) -> Option<usize> {
    let open = bytes[..i].iter().rposition(|&b| b == quote || b == b'\n')?;
    (bytes[open] == quote).then_some(open)
}

/// `import("…")` where a type is read: after `typeof `, or before `.Type`.
fn import_types(bytes: &[u8], edits: &mut Vec<Edit>) {
    let mut at = 0;
    while let Some(found) = find(bytes, b"import(", at) {
        at = found + 7;
        if found > 0 && is_identifier_byte(bytes[found - 1]) {
            continue;
        }
        // A single string literal, then `)`.
        let Some(&quote) = bytes.get(at).filter(|b| matches!(b, b'"' | b'\'')) else {
            continue;
        };
        let Some(end_quote) = bytes[at + 1..]
            .iter()
            .position(|&b| b == quote || b == b'\n')
        else {
            continue;
        };
        let end_quote = at + 1 + end_quote;
        if bytes[end_quote] != quote || bytes.get(end_quote + 1) != Some(&b')') {
            continue;
        }
        let end = end_quote + 2;
        let after_typeof = bytes[..found]
            .iter()
            .rposition(|b| !matches!(b, b' ' | b'\t'))
            .is_some_and(|i| {
                bytes[..=i].ends_with(b"typeof") && !(i >= 6 && is_identifier_byte(bytes[i - 6]))
            });
        let before_member =
            bytes.get(end) == Some(&b'.') && bytes.get(end + 1).is_some_and(u8::is_ascii_uppercase);
        if after_typeof || before_member {
            edits.push(Edit::Underscores(found, end));
            at = end;
        }
    }
}

/// `abstract override`: the `override` becomes spaces.
fn abstract_override(bytes: &[u8], edits: &mut Vec<Edit>) {
    let mut at = 0;
    while let Some(found) = find(bytes, b"abstract", at) {
        at = found + 8;
        if found > 0 && is_identifier_byte(bytes[found - 1]) {
            continue;
        }
        let i = after_blanks(bytes, at);
        if i > at
            && bytes[i..].starts_with(b"override")
            && bytes
                .get(i + 8)
                .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
        {
            edits.push(Edit::Blank(i, i + 8));
            at = i + 8;
        }
    }
}

/// `export type * from`: the `type` becomes spaces.
fn export_type_star(bytes: &[u8], edits: &mut Vec<Edit>) {
    let mut at = 0;
    while let Some(found) = find(bytes, b"export", at) {
        at = found + 6;
        if found > 0 && is_identifier_byte(bytes[found - 1]) {
            continue;
        }
        let i = after_blanks(bytes, at);
        if i == at || !bytes[i..].starts_with(b"type") {
            continue;
        }
        let j = after_blanks(bytes, i + 4);
        if j > i + 4 && bytes.get(j) == Some(&b'*') {
            edits.push(Edit::Blank(i, i + 4));
            at = j;
        }
    }
}

/// The first index at or after `from` that is not a space or a tab.
fn after_blanks(bytes: &[u8], from: usize) -> usize {
    bytes[from.min(bytes.len())..]
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t'))
        .map_or(bytes.len(), |n| from + n)
}

/// Every index of `needle` in `bytes`.
fn memchr_all(bytes: &[u8], needle: u8) -> impl Iterator<Item = usize> + '_ {
    bytes
        .iter()
        .enumerate()
        .filter(move |&(_, &b)| b == needle)
        .map(|(i, _)| i)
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

    fn parses(lang: Lang, src: &str) -> bool {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&lang.grammar()).unwrap();
        !parser.parse(src, None).unwrap().root_node().has_error()
    }

    /// `src` with every byte from `from` to the end of `to` (inclusive, first
    /// occurrences) made a space, line breaks kept.
    fn blanked(src: &str, from: &str, to: &str) -> String {
        let start = src.find(from).unwrap();
        let end = start + src[start..].find(to).unwrap() + to.len();
        src.char_indices()
            .map(|(i, c)| {
                if (start..end).contains(&i) && c != '\n' {
                    ' '
                } else {
                    c
                }
            })
            .collect()
    }

    fn check(lang: Lang, src: &str, want: &str) {
        assert!(!parses(lang, src), "{src:?} already parses");
        let out = for_parser(src);
        assert_eq!(out, want);
        assert!(parses(lang, &out), "{out:?}");
        assert_eq!(out.len(), src.len());
        assert_eq!(out.lines().count(), src.lines().count());
    }

    #[test]
    fn type_arguments_on_a_tagged_template_are_blanked() {
        check(
            Lang::TypeScript,
            "declare function tag<T>(s: TemplateStringsArray): T;\nconst a = tag<{ id: string }>`select 1`;\n",
            "declare function tag<T>(s: TemplateStringsArray): T;\nconst a = tag                `select 1`;\n",
        );
        let aligned = "export const Row = styled.div<{ align?: \"left\" | 'right'; n: number }>`\n  display: flex;\n`;\n";
        check(Lang::Tsx, aligned, &blanked(aligned, "<{", "}>"));
        let styled = "const S = styled.div<{\n  $zoom: number;\n  onDone: (x: Array<number>) => void;\n}>`\n  color: red;\n`;\n";
        check(Lang::Tsx, styled, &blanked(styled, "<{", "}>"));
        // Parses either way; the rewrite must keep it so.
        let sql = "const rows = await sql<{ db: string | null }>`SELECT 1`.execute(db);\n";
        let out = for_parser(sql);
        assert_eq!(out, blanked(sql, "<{", "}>"));
        assert!(parses(Lang::TypeScript, &out));
    }

    #[test]
    fn import_types_become_identifiers() {
        check(
            Lang::TypeScript,
            "vi.mock(\"./x\", async (importOriginal) => ({ ...(await importOriginal<typeof import(\"./x\")>()) }));\n",
            "vi.mock(\"./x\", async (importOriginal) => ({ ...(await importOriginal<typeof _____________>()) }));\n",
        );
        check(
            Lang::TypeScript,
            "let keys: import('./types').CompactKey[] = [];\n",
            "let keys: _________________.CompactKey[] = [];\n",
        );
    }

    #[test]
    fn abstract_override_and_export_type_star() {
        check(
            Lang::TypeScript,
            "export abstract class A { abstract override readonly x: number; }\n",
            "export abstract class A { abstract          readonly x: number; }\n",
        );
        check(
            Lang::TypeScript,
            "export type * from './other';\nexport type * as NS from './other';\n",
            "export      * from './other';\nexport      * as NS from './other';\n",
        );
    }

    #[test]
    fn everything_else_is_unchanged() {
        for src in [
            "const f = <T,>(x: T) => x;\nconst b = f<{ id: string }>();\n",
            "const s = `a<b>`;\nconst t = `<div>${x}</div>`;\n",
            "if (a > b) {\n  x = `c`;\n}\n",
            "const m = await import('./mod');\nconst n = import('./x').then(m => m);\n",
            "export type A = typeof importOriginal;\nabstract class B { abstract x: number; }\n",
            "export type { X } from './x';\nexport * from './y';\n",
            "const abstract_override = 1;\n",
        ] {
            assert!(matches!(for_parser(src), Cow::Borrowed(_)), "{src:?}");
        }
    }

    #[test]
    fn a_template_literal_holding_angle_brackets_is_left_alone() {
        // The backtick after `>` closes a string here; nothing opens type arguments.
        let src = "const s = `<div>`;\nconst t = x>`y`;\n";
        assert_eq!(for_parser(src), src);
    }

    #[test]
    fn rewriting_keeps_length_and_lines() {
        let src = "const é = styled.div<{ ü: number }>`x`;\nlet k: import('./ö').Ü = 1;\n";
        let out = for_parser(src);
        assert_eq!(out.len(), src.len());
        assert_eq!(out.lines().count(), src.lines().count());
    }

    #[test]
    fn long_inputs_are_scanned_once() {
        let src = "const a = f<T>`x`;\n".repeat(20_000);
        let started = std::time::Instant::now();
        let out = for_parser(&src);
        assert_eq!(out.len(), src.len());
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }
}
