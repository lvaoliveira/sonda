//! PHP's regular expression rules, batch 4 of SonarQube's PHP analyzer
//! ([ADR-0040](../../../../../docs/adr/0040-php-parity-4.md)): the patterns
//! of `preg_*` calls, read the way that analyzer reads them
//! (`crate::regex::pcre`), and checked with its shared regex checks.
//!
//! The pattern is the call's first argument, or its `pattern:` one: a
//! single-quoted string, a double-quoted one without interpolation, or a
//! variable assigned only once, to one of those. Each literal is parsed
//! once per file, and an issue about a part of a pattern is reported once
//! however many calls use it; issues about a call are reported per call.

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::rc::Rc;
use std::sync::LazyLock;

use super::php::function_name;
use super::php_parity2::own_nodes;
use super::prelude::*;
use super::{js_index, text_of};
use crate::lang::PHP;
use crate::regex::pcre::automaton::{Automaton, Reach, State, Sub, intersects, superset_of};
use crate::regex::pcre::charset::Charset;
use crate::regex::pcre::{
    Boundary, Flags, Id, Kind, Modifier, Outcome, Regex, Span, modifier_flags, parse,
};

/// Each rule's findings come from one pass over the file.
macro_rules! regex_rule_filters {
    ($($name:ident => $key:literal),* $(,)?) => {
        $(
            fn $name(n: Node, src: &[u8]) -> Vec<Range<usize>> {
                reported(n, src, $key)
            }
        )*
    };
}

regex_rule_filters! {
    invalid_patterns => "S5856",
    empty_groups => "S6331",
    empty_alternatives => "S6323",
    single_character_classes => "S6397",
    useless_groups => "S6395",
    superfluous_braces => "S6396",
    verbose_syntax => "S6353",
    impossible_backreferences => "S6001",
    replacement_groups => "S6328",
    single_character_alternations => "S6035",
    multiple_spaces => "S6326",
    duplicate_class_members => "S5869",
    graphemes_in_classes => "S5868",
    empty_repetitions => "S5842",
    anchor_alternations => "S5850",
    redundant_alternatives => "S5855",
    possessive_failures => "S5994",
    impossible_boundaries => "S5996",
    contradictory_lookaheads => "S6002",
    reluctant_at_end => "S6019",
    reluctant_instead_of_class => "S5857",
    complex_patterns => "S5843",
    unicode_unaware => "S5867",
    invalid_delimiters => "S6393",
    plain_replacements => "S5361",
}

macro_rules! regex_rule {
    ($id:literal, $name:literal, $description:literal, $message:literal, $category:ident, $severity:ident,
     $effort:literal, $key:literal, $filter:ident, $bad:literal, $good:literal) => {
        Rule {
            id: $id,
            name: $name,
            description: $description,
            message: $message,
            category: $category,
            severity: $severity,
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

/// Rules that are off unless `rules.enabled` lists them (see
/// `catalog::OFF_BY_DEFAULT`): S5856 and S5867, which SonarQube's default
/// PHP profile leaves out.
pub(super) static OFF_BY_DEFAULT: &[&str] = &["php/regex-invalid", "php/regex-unicode-unaware"];

pub(super) static RULES: &[Rule] = &[
    regex_rule!(
        "php/regex-invalid",
        "Regular expressions should be syntactically valid",
        "A pattern PCRE can't compile makes the `preg_*` call fail with a warning and return `false` or `null`.",
        "Fix the syntax of this pattern.",
        Bug,
        Critical,
        10,
        "S5856",
        invalid_patterns,
        "<?php\npreg_match('/(a/', $s);\n",
        "<?php\npreg_match('/(a)/', $s);\n"
    ),
    regex_rule!(
        "php/regex-empty-group",
        "Regular expressions should not contain empty groups",
        "An empty group matches the empty string: it does nothing, or something is missing from it.",
        "Remove the empty group, or fill it.",
        CodeSmell,
        Major,
        2,
        "S6331",
        empty_groups,
        "<?php\npreg_match('/a()b/', $s);\n",
        "<?php\npreg_match('/ab/', $s);\n"
    ),
    regex_rule!(
        "php/regex-empty-alternative",
        "Alternation in regular expressions should not contain empty alternatives",
        "An empty alternative matches the empty string anywhere; an optional group says the same thing plainly.",
        "Remove the empty alternative, or make the group optional.",
        Bug,
        Major,
        5,
        "S6323",
        empty_alternatives,
        "<?php\npreg_match('/a|/', $s);\n",
        "<?php\npreg_match('/a?/', $s);\n"
    ),
    regex_rule!(
        "php/regex-single-character-class",
        "Character classes in regular expressions should not contain only one character",
        "A class of a single character matches just that character.",
        "Write the character itself.",
        CodeSmell,
        Major,
        2,
        "S6397",
        single_character_classes,
        "<?php\npreg_match('/[a]b/', $s);\n",
        "<?php\npreg_match('/ab/', $s);\n"
    ),
    regex_rule!(
        "php/regex-useless-group",
        "Non-capturing groups without quantifier should not be used",
        "A non-capturing group that isn't quantified and holds no alternation groups nothing.",
        "Unwrap the group.",
        CodeSmell,
        Major,
        2,
        "S6395",
        useless_groups,
        "<?php\npreg_match('/(?:ab)c/', $s);\n",
        "<?php\npreg_match('/abc/', $s);\n"
    ),
    regex_rule!(
        "php/regex-superfluous-braces",
        "Superfluous curly brace quantifiers should be avoided",
        "`{1}` repeats once, which is what no quantifier does; `{0}` removes what it quantifies.",
        "Remove the quantifier, or the quantified part.",
        CodeSmell,
        Major,
        2,
        "S6396",
        superfluous_braces,
        "<?php\npreg_match('/ab{1}/', $s);\n",
        "<?php\npreg_match('/ab/', $s);\n"
    ),
    regex_rule!(
        "php/regex-concise-syntax",
        "Regular expression quantifiers and character classes should be used concisely",
        "`\\d` is shorter than `[0-9]`, `+` than `{1,}`, and `{2}` than `{2,2}`.",
        "Use the shorter form.",
        CodeSmell,
        Minor,
        2,
        "S6353",
        verbose_syntax,
        "<?php\npreg_match('/[0-9]+/', $s);\n",
        "<?php\npreg_match('/\\d+/', $s);\n"
    ),
    regex_rule!(
        "php/regex-backreference-order",
        "Back references in regular expressions should only refer to capturing groups that are matched before",
        "A back-reference to a group that hasn't matched yet, or doesn't exist, never matches.",
        "Refer to a group that matches before this reference.",
        Bug,
        Critical,
        5,
        "S6001",
        impossible_backreferences,
        "<?php\npreg_match('/\\1(a)/', $s);\n",
        "<?php\npreg_match('/(a)\\1/', $s);\n"
    ),
    regex_rule!(
        "php/regex-replacement-groups",
        "Replacement strings should reference existing regular expression groups",
        "A `$n` or `\\n` in `preg_replace`'s replacement for a group the pattern doesn't have is replaced with \
         nothing.",
        "Reference a group the pattern has.",
        Bug,
        Major,
        5,
        "S6328",
        replacement_groups,
        "<?php\npreg_replace('/(a)b/', '$2', $s);\n",
        "<?php\npreg_replace('/(a)b/', '$1', $s);\n"
    ),
    regex_rule!(
        "php/regex-single-character-alternation",
        "Single-character alternations in regular expressions should be replaced with character classes",
        "`a|b|c` is `[abc]`, which reads better and backtracks less.",
        "Use a character class.",
        CodeSmell,
        Major,
        2,
        "S6035",
        single_character_alternations,
        "<?php\npreg_match('/(a|b)c/', $s);\n",
        "<?php\npreg_match('/([ab])c/', $s);\n"
    ),
    regex_rule!(
        "php/regex-multiple-spaces",
        "Regular expressions should not contain multiple spaces",
        "A run of spaces is easy to miscount; a quantifier says how many.",
        "Use a quantifier for the spaces.",
        CodeSmell,
        Major,
        2,
        "S6326",
        multiple_spaces,
        "<?php\npreg_match('/a   b/', $s);\n",
        "<?php\npreg_match('/a {3}b/', $s);\n"
    ),
    regex_rule!(
        "php/regex-duplicate-class-member",
        "Character classes in regular expressions should not contain the same character twice",
        "A character a class already holds adds nothing; a range written by mistake often does this.",
        "Remove the duplicate.",
        CodeSmell,
        Major,
        2,
        "S5869",
        duplicate_class_members,
        "<?php\npreg_match('/[aba]/', $s);\n",
        "<?php\npreg_match('/[ab]/', $s);\n"
    ),
    regex_rule!(
        "php/regex-grapheme-in-class",
        "Unicode Grapheme Clusters should be avoided inside regex character classes",
        "A class matches one code point, so a character written with a combining mark is split into its parts.",
        "Match the cluster outside the class.",
        Bug,
        Major,
        5,
        "S5868",
        graphemes_in_classes,
        "<?php\npreg_match('/[e\u{301}a]/u', $s);\n",
        "<?php\npreg_match('/(?:e\u{301}|a)/u', $s);\n"
    ),
    regex_rule!(
        "php/regex-repeat-matches-empty",
        "Repeated patterns in regular expressions should not match the empty string",
        "A repeated part that can match nothing can loop without consuming input.",
        "Make the repeated part consume input.",
        Bug,
        Minor,
        5,
        "S5842",
        empty_repetitions,
        "<?php\npreg_match('/(a*)*/', $s);\n",
        "<?php\npreg_match('/(a)*/', $s);\n"
    ),
    regex_rule!(
        "php/regex-anchor-alternation",
        "Alternatives in regular expressions should be grouped when used with anchors",
        "In `^a|b$` the `^` belongs to `a` only and the `$` to `b` only, which is rarely meant.",
        "Group the alternatives.",
        Bug,
        Major,
        5,
        "S5850",
        anchor_alternations,
        "<?php\npreg_match('/^a|b$/', $s);\n",
        "<?php\npreg_match('/^(?:a|b)$/', $s);\n"
    ),
    regex_rule!(
        "php/regex-redundant-alternative",
        "Regex alternatives should not be redundant",
        "An alternative another one already matches never changes what the pattern matches.",
        "Remove the redundant alternative.",
        Bug,
        Major,
        5,
        "S5855",
        redundant_alternatives,
        "<?php\npreg_match('/(?:a|.)b/', $s);\n",
        "<?php\npreg_match('/.b/', $s);\n"
    ),
    regex_rule!(
        "php/regex-possessive-always-fails",
        "Regex patterns following a possessive quantifier should not always fail",
        "A possessive quantifier keeps all it matched, so a part after it that the repeated part also matches \
         can never match.",
        "Change the part after the possessive quantifier, or the quantifier.",
        Bug,
        Critical,
        5,
        "S5994",
        possessive_failures,
        "<?php\npreg_match('/a++a/', $s);\n",
        "<?php\npreg_match('/a++b/', $s);\n"
    ),
    regex_rule!(
        "php/regex-unmatchable-boundary",
        "Regex boundaries should not be used in a way that can never be matched",
        "A `^` after input the pattern requires, or a `$` before it, can't match.",
        "Move the boundary, or remove it.",
        Bug,
        Critical,
        5,
        "S5996",
        impossible_boundaries,
        "<?php\npreg_match('/a^b/', $s);\n",
        "<?php\npreg_match('/^ab/', $s);\n"
    ),
    regex_rule!(
        "php/regex-contradictory-lookaround",
        "Regex lookahead assertions should not be contradictory",
        "A lookahead that what follows it can never satisfy makes the whole pattern fail.",
        "Fix this lookahead.",
        Bug,
        Critical,
        5,
        "S6002",
        contradictory_lookaheads,
        "<?php\npreg_match('/(?=a)b/', $s);\n",
        "<?php\npreg_match('/(?=a)a/', $s);\n"
    ),
    regex_rule!(
        "php/regex-reluctant-at-end",
        "Reluctant quantifiers in regular expressions should be followed by an expression that can't match the \
         empty string",
        "A reluctant quantifier with nothing after it that consumes input matches as few repetitions as it can: \
         its minimum, every time.",
        "Follow the quantifier with something that consumes input, or make it greedy.",
        CodeSmell,
        Major,
        5,
        "S6019",
        reluctant_at_end,
        "<?php\npreg_match('/a.*?/', $s);\n",
        "<?php\npreg_match('/a.*/', $s);\n"
    ),
    regex_rule!(
        "php/regex-reluctant-instead-of-class",
        "Character classes should be preferred over reluctant quantifiers in regular expressions",
        "`\".*?\"` backtracks over each character, where `\"[^\"]*\"` reads straight to the quote.",
        "Use a negated character class instead of the reluctant quantifier.",
        CodeSmell,
        Minor,
        5,
        "S5857",
        reluctant_instead_of_class,
        "<?php\npreg_match('/<.+?>/', $s);\n",
        "<?php\npreg_match('/<[^>]+>/', $s);\n"
    ),
    regex_rule!(
        "php/regex-too-complex",
        "Regular expressions should not be too complicated",
        "A pattern with more than 20 alternations, quantifiers, classes, lookarounds and back-references, \
         weighted by nesting, is hard to read and to fix.",
        "Split this pattern, or simplify it.",
        CodeSmell,
        Major,
        20,
        "S5843",
        complex_patterns,
        "<?php\npreg_match('/((a+b+)+c+)+((d+e+)+f+)+/', $s);\n",
        "<?php\npreg_match('/(a+b+c+)+(d+e+f+)+/', $s);\n"
    ),
    regex_rule!(
        "php/regex-unicode-unaware",
        "Unicode-aware versions of character classes should be preferred",
        "`[a-z]` misses accented letters, and without the `u` modifier `\\w` and `\\s` only know ASCII.",
        "Use a Unicode-aware class, or the `u` modifier.",
        CodeSmell,
        Minor,
        5,
        "S5867",
        unicode_unaware,
        "<?php\npreg_match('/\\w+/', $s);\n",
        "<?php\npreg_match('/\\w+/u', $s);\n"
    ),
    regex_rule!(
        "php/regex-delimiters",
        "Regular expressions should have valid delimiters",
        "PCRE reads a pattern's first character as its delimiter and wants it again after the pattern: without \
         them, the call fails with a warning.",
        "Delimit this pattern.",
        Bug,
        Critical,
        1,
        "S6393",
        invalid_delimiters,
        "<?php\npreg_match('abc', $s);\n",
        "<?php\npreg_match('/abc/', $s);\n"
    ),
    regex_rule!(
        "php/preg-replace-plain-string",
        "\"str_replace\" should be preferred to \"preg_replace\"",
        "A pattern of plain characters needs no regular expression: `str_replace` does the same, faster.",
        "Use `str_replace()`.",
        CodeSmell,
        Critical,
        2,
        "S5361",
        plain_replacements,
        "<?php\n$t = preg_replace('/abc/', 'x', $s);\n",
        "<?php\n$t = str_replace('abc', 'x', $s);\n"
    ),
];

// ------------------------------------------------------------ per file

/// What a rule reports, and where: bytes of the file.
struct Finding {
    rule: &'static str,
    at: Range<usize>,
}

fn reported(n: Node, src: &[u8], rule: &str) -> Vec<Range<usize>> {
    let findings = js_index::memo(src, ("php_regex", b""), || findings(n, src));
    findings
        .iter()
        .filter(|f| f.rule == rule)
        .map(|f| f.at.clone())
        .collect()
}

const REGEX_FUNCTIONS: &[&str] = &[
    "preg_replace",
    "preg_match",
    "preg_filter",
    "preg_replace_callback",
    "preg_split",
    "preg_match_all",
];

/// The findings of every rule, over the file.
fn findings(root: Node, src: &[u8]) -> Vec<Finding> {
    let mut pass = Pass {
        src,
        out: Vec::new(),
        analyses: HashMap::new(),
        seen: HashSet::new(),
    };
    for call in own_calls(root) {
        pass.call(call);
    }
    pass.out
}

fn range(n: Node) -> Range<usize> {
    n.start_byte()..n.end_byte()
}

/// The pass over a file's `preg_*` calls.
struct Pass<'s> {
    src: &'s [u8],
    out: Vec<Finding>,
    /// Each pattern literal's analysis, by where it starts.
    analyses: HashMap<usize, Rc<Analysis>>,
    /// Issues about a part of a pattern: once per part, per rule.
    seen: HashSet<(&'static str, usize, Span)>,
}

impl Pass<'_> {
    fn at(&mut self, rule: &'static str, at: Range<usize>) {
        self.out.push(Finding { rule, at });
    }

    /// A regex function's call, and its pattern literal.
    fn pattern<'t>(&self, call: Node<'t>) -> Option<(String, Node<'t>)> {
        let name = function_name(call, self.src)?;
        if !REGEX_FUNCTIONS.contains(&name.as_str()) {
            return None;
        }
        let literal =
            argument(call, "pattern", 0, self.src).and_then(|v| literal_of(v, self.src, 0))?;
        Some((name, literal))
    }

    fn call(&mut self, call: Node) {
        let Some((name, literal)) = self.pattern(call) else {
            return;
        };
        let raw = text_of(literal, self.src);
        let pattern = trim_pattern(raw);
        match delimiters(pattern) {
            Delimiters::Short => return,
            Delimiters::NoOpening | Delimiters::NoClosing => {
                self.at("S6393", range(literal));
                return;
            }
            Delimiters::Valid => {}
        }
        // Where the pattern's source starts in the file: after the quote,
        // the spaces and the delimiter.
        let open = pattern.chars().next().map_or(1, char::len_utf8);
        let base =
            literal.start_byte() + (pattern.as_ptr() as usize - raw.as_ptr() as usize) + open;
        let analysis = self
            .analyses
            .entry(literal.start_byte())
            .or_insert_with(|| Rc::new(analyze(pattern, literal.kind() == "encapsed_string")))
            .clone();
        self.pattern_findings(&analysis, literal, base);
        if analysis.unicode_unaware_call {
            self.at("S5867", range(call));
        }
        if name == "preg_replace" {
            self.replace_findings(&analysis, call);
        }
    }

    /// The findings about the pattern, its source starting at `base`.
    fn pattern_findings(&mut self, analysis: &Analysis, literal: Node, base: usize) {
        let file = |span: Span| base + span.start..base + span.end;
        for &(rule, span) in &analysis.elements {
            if self.seen.insert((rule, literal.start_byte(), span)) {
                self.at(rule, file(span));
            }
        }
        for &span in &analysis.space_runs {
            self.at("S6326", file(span));
        }
        if analysis.too_complex {
            self.at("S5843", literal.start_byte()..literal.start_byte() + 1);
        }
    }

    /// S5361 and S6328, on `preg_replace()`.
    fn replace_findings(&mut self, analysis: &Analysis, call: Node) {
        if analysis.plain
            && limit_is_default(call, self.src)
            && let Some(callee) = call.child_by_field_name("function")
        {
            self.at("S5361", range(callee));
        }
        if let Some(groups) = &analysis.groups
            && let Some(replacement) = argument(call, "replacement", 1, self.src)
                .and_then(|v| resolved_literal(v, self.src))
            && references_missing_group(text_of(replacement, self.src), groups)
        {
            self.at("S6328", range(replacement));
        }
    }
}

/// The file's function calls, in order.
fn own_calls(root: Node) -> Vec<Node> {
    let mut out = Vec::new();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if n.kind() == "function_call_expression" {
            out.push(n);
        }
        let mut c = n.walk();
        let kids: Vec<Node> = n.named_children(&mut c).collect();
        stack.extend(kids.into_iter().rev());
    }
    out
}

/// A call's argument by its name, or else at its position when that one
/// has no name: its value.
fn argument<'t>(call: Node<'t>, name: &str, position: usize, src: &[u8]) -> Option<Node<'t>> {
    let list = call.child_by_field_name("arguments")?;
    let mut c = list.walk();
    let args: Vec<Node> = list
        .named_children(&mut c)
        .filter(|a| a.kind() == "argument")
        .collect();
    let value = |a: Node<'t>| {
        let n = a.named_child_count().checked_sub(1)?;
        a.named_child(u32::try_from(n).ok()?)
    };
    let named = args.iter().find(|a| {
        a.child_by_field_name("name")
            .is_some_and(|n| text_of(n, src).eq_ignore_ascii_case(name))
    });
    if let Some(&a) = named {
        return value(a);
    }
    let a = *args.get(position)?;
    if a.child_by_field_name("name").is_some() {
        return None;
    }
    value(a)
}

/// A single-quoted string, or a double-quoted one without interpolation.
pub(super) fn is_plain_string(n: Node) -> bool {
    match n.kind() {
        "string" => true,
        "encapsed_string" => {
            let mut c = n.walk();
            n.named_children(&mut c)
                .all(|k| matches!(k.kind(), "string_content" | "escape_sequence"))
        }
        _ => false,
    }
}

/// The plain string a pattern argument is, directly or through variables
/// assigned once.
fn literal_of<'t>(n: Node<'t>, src: &[u8], depth: usize) -> Option<Node<'t>> {
    if is_plain_string(n) {
        return Some(n);
    }
    if n.kind() == "variable_name" && depth < 10 {
        return literal_of(unique_value(n, src)?, src, depth + 1);
    }
    None
}

/// The literal a replacement argument is, or the value of the variable it
/// is when that's assigned once.
fn resolved_literal<'t>(n: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let n = if n.kind() == "variable_name" {
        unique_value(n, src).unwrap_or(n)
    } else {
        n
    };
    (is_plain_string(n) || matches!(n.kind(), "integer" | "float" | "boolean" | "null"))
        .then_some(n)
}

/// The value of the only assignment to the variable in its function, or
/// in the file outside functions; none when it's also destructured into.
pub(super) fn unique_value<'t>(var: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let name = text_of(var, src);
    let scope = std::iter::successors(var.parent(), Node::parent).find(|p| {
        matches!(
            p.kind(),
            "function_definition" | "method_declaration" | "anonymous_function" | "program"
        )
    })?;
    let mut values = Vec::new();
    for a in own_nodes(scope) {
        if !matches!(
            a.kind(),
            "assignment_expression" | "augmented_assignment_expression"
        ) {
            continue;
        }
        let Some(left) = a.child_by_field_name("left") else {
            continue;
        };
        if left.kind() == "variable_name" {
            if text_of(left, src) == name {
                values.push(a.child_by_field_name("right")?);
            }
        } else if left.kind() == "list_literal"
            && own_nodes(left)
                .iter()
                .any(|v| v.kind() == "variable_name" && text_of(*v, src) == name)
        {
            return None;
        }
    }
    (values.len() == 1).then(|| values[0])
}

/// The literal's text without quotes, trimmed as Java trims.
fn trim_pattern(raw: &str) -> &str {
    let inner = if raw.len() > 1 {
        &raw[1..raw.len() - 1]
    } else {
        raw
    };
    inner.trim_matches(|c: char| c <= ' ')
}

enum Delimiters {
    Valid,
    /// Too short to say.
    Short,
    NoOpening,
    NoClosing,
}

fn end_delimiter(open: char) -> char {
    match open {
        '[' => ']',
        '{' => '}',
        '<' => '>',
        '(' => ')',
        c => c,
    }
}

fn delimiters(pattern: &str) -> Delimiters {
    let mut chars = pattern.chars();
    let Some(first) = chars.next() else {
        return Delimiters::Short;
    };
    if pattern.encode_utf16().count() < 2 {
        return Delimiters::Short;
    }
    let vertical = matches!(
        first,
        '\n' | '\u{b}' | '\u{c}' | '\r' | '\u{85}' | '\u{2028}' | '\u{2029}'
    );
    if first.is_ascii_alphanumeric() || first == '\t' || vertical {
        return Delimiters::NoOpening;
    }
    if !chars.as_str().contains(end_delimiter(first)) {
        return Delimiters::NoClosing;
    }
    Delimiters::Valid
}

/// A preg_replace `limit` left out or negative: every match is replaced.
fn limit_is_default(call: Node, src: &[u8]) -> bool {
    argument(call, "limit", 3, src).is_none_or(|v| {
        v.kind() == "unary_op_expression"
            && v.child_by_field_name("operator")
                .is_some_and(|o| text_of(o, src) == "-")
    })
}

/// Whether the replacement's `$n`, `${n}` or `\n` references, other than
/// `0`, name a group the pattern doesn't have.
fn references_missing_group(raw: &str, groups: &[usize]) -> bool {
    let b = raw.as_bytes();
    // A group number: `0` alone, or a number not starting with 0.
    let number = |at: usize| -> Option<(u64, usize)> {
        match b.get(at)? {
            b'0' if !b.get(at + 1).is_some_and(u8::is_ascii_digit) => Some((0, at + 1)),
            b'1'..=b'9' => {
                let end = (at..b.len())
                    .find(|&i| !b[i].is_ascii_digit())
                    .unwrap_or(b.len());
                raw[at..end].parse().ok().map(|n| (n, end))
            }
            _ => None,
        }
    };
    let mut i = 0;
    while i < b.len() {
        let found = match b[i] {
            b'$' => number(i + 1).or_else(|| {
                if b.get(i + 1) != Some(&b'{') {
                    return None;
                }
                let (n, end) = number(i + 2)?;
                (b.get(end) == Some(&b'}')).then_some((n, end + 1))
            }),
            b'\\' => number(i + 1),
            _ => None,
        };
        match found {
            Some((n, end)) => {
                if n != 0 && !groups.iter().any(|&g| g as u64 == n) {
                    return true;
                }
                i = end;
            }
            None => i += 1,
        }
    }
    false
}

// ------------------------------------------------------------ per pattern

/// What the rules find in one pattern literal.
#[derive(Default)]
struct Analysis {
    /// Issues about parts of the pattern: the rule, and the part.
    elements: Vec<(&'static str, Span)>,
    /// Runs of spaces but their first, each reported for every call.
    space_runs: Vec<Span>,
    too_complex: bool,
    /// `\w` and the like without the `u` modifier: reported on the call.
    unicode_unaware_call: bool,
    /// Only plain characters.
    plain: bool,
    /// The capturing groups' numbers, when the pattern parses.
    groups: Option<Vec<usize>>,
}

fn analyze(pattern: &str, double_quoted: bool) -> Analysis {
    let open = pattern.chars().next().unwrap_or('/');
    let body = &pattern[open.len_utf8()..];
    let end = end_delimiter(open);
    let close = body.rfind(end).unwrap_or(body.len());
    let source = &body[..close];
    let modifiers = body.get(close + end.len_utf8()..).unwrap_or("");
    let mut a = Analysis::default();
    let re = match parse(source, double_quoted, modifier_flags(modifiers)) {
        Outcome::Parsed(re) => re,
        Outcome::Invalid(at) => {
            a.elements.push(("S5856", Span { start: at, end: at }));
            return a;
        }
        Outcome::TooComplex => return a,
    };
    let auto = Automaton::new(&re);
    let mut f = Finders {
        re: &re,
        auto: &auto,
        out: &mut a.elements,
    };
    f.structure();
    f.automata();
    a.space_runs = space_runs(&re);
    a.too_complex = complexity(&re) > MAX_COMPLEXITY;
    a.unicode_unaware_call = f.unicode();
    a.plain = match re.kind(re.root) {
        Kind::Character { .. } => true,
        Kind::Sequence(items) => {
            !items.is_empty()
                && items
                    .iter()
                    .all(|&i| matches!(re.kind(i), Kind::Character { .. }))
        }
        _ => false,
    };
    let mut groups = Vec::new();
    visit(&re, re.root, &mut |id| {
        if let Kind::Capturing { number, .. } = re.kind(id) {
            groups.push(*number);
        }
        true
    });
    a.groups = Some(groups);
    a
}

/// The trees the shared visitor visits under `id`, in its order: class
/// contents included, a conditional's condition only when it's a
/// lookaround.
fn children(re: &Regex, id: Id) -> Vec<Id> {
    match re.kind(id) {
        Kind::Sequence(items) | Kind::Union(items) | Kind::Intersection(items) => items.clone(),
        Kind::Disjunction { alternatives, .. } => alternatives.clone(),
        Kind::Repetition { element, .. }
        | Kind::Capturing { element, .. }
        | Kind::Atomic(element)
        | Kind::Look { element, .. }
        | Kind::NonCapturing {
            element: Some(element),
            ..
        } => vec![*element],
        Kind::Class { contents, .. } => vec![*contents],
        Kind::Conditional { condition, yes, no } => {
            let mut out = Vec::new();
            if matches!(re.kind(*condition), Kind::Look { .. }) {
                out.push(*condition);
            }
            out.push(*yes);
            out.extend(*no);
            out
        }
        _ => Vec::new(),
    }
}

/// Visits the trees in order; `f` returns whether to go into a tree.
fn visit(re: &Regex, id: Id, f: &mut impl FnMut(Id) -> bool) {
    if f(id) {
        for c in children(re, id) {
            visit(re, c, f);
        }
    }
}

/// Visits the trees with their ancestors, innermost last.
fn visit_with_ancestors(
    re: &Regex,
    id: Id,
    ancestors: &mut Vec<Id>,
    f: &mut impl FnMut(Id, &[Id]),
) {
    f(id, ancestors);
    ancestors.push(id);
    for c in children(re, id) {
        visit_with_ancestors(re, c, ancestors, f);
    }
    ancestors.pop();
}

fn is_empty_sequence(re: &Regex, id: Id) -> bool {
    matches!(re.kind(id), Kind::Sequence(items) if items.is_empty())
}

fn is_group(k: &Kind) -> bool {
    matches!(
        k,
        Kind::Capturing { .. } | Kind::NonCapturing { .. } | Kind::Atomic(_) | Kind::Look { .. }
    )
}

struct Finders<'a, 'r> {
    re: &'r Regex,
    auto: &'a Automaton<'r>,
    out: &'a mut Vec<(&'static str, Span)>,
}

impl Finders<'_, '_> {
    fn report(&mut self, rule: &'static str, span: Span) {
        self.out.push((rule, span));
    }

    fn span(&self, id: Id) -> Span {
        self.re.trees[id].span
    }

    /// The rules that look at the trees one at a time.
    fn structure(&mut self) {
        let re = self.re;
        let mut found = Vec::new();
        visit(re, re.root, &mut |id| {
            tree_findings(re, id, &mut found);
            true
        });
        for (rule, span) in found {
            self.report(rule, span);
        }
        self.empty_groups(re.root);
        self.empty_repetitions(re.root);
        self.superfluous_braces(re.root);
        let mut quantified = false;
        self.useless_groups(re.root, &mut quantified);
        self.empty_alternatives(re.root, &mut Vec::new());
        self.impossible_backreferences();
        self.unicode_ranges();
    }

    /// S6331: a group around nothing; not looked into further.
    fn empty_groups(&mut self, id: Id) {
        if is_group(self.re.kind(id))
            && let Some(&element) = children(self.re, id).first()
            && is_empty_sequence(self.re, element)
        {
            self.report("S6331", self.span(id));
            return;
        }
        for c in children(self.re, id) {
            self.empty_groups(c);
        }
    }

    /// S5842: a repeated part that can match nothing; repetitions inside
    /// repetitions aren't looked at.
    fn empty_repetitions(&mut self, id: Id) {
        if let Kind::Repetition { element, .. } = self.re.kind(id) {
            if matches_empty(self.re, *element) {
                self.report("S5842", self.span(*element));
            }
            return;
        }
        for c in children(self.re, id) {
            self.empty_repetitions(c);
        }
    }

    /// S6396: `{1}` and `{0}`; only `{1}`'s element is looked into.
    fn superfluous_braces(&mut self, id: Id) {
        if let Kind::Repetition {
            element,
            quantifier,
        } = self.re.kind(id)
        {
            if quantifier.max == Some(quantifier.min) {
                if quantifier.min == 1 {
                    self.superfluous_braces(*element);
                    self.report("S6396", quantifier.span);
                } else if quantifier.min == 0 {
                    self.report("S6396", self.span(id));
                }
            }
            return;
        }
        for c in children(self.re, id) {
            self.superfluous_braces(c);
        }
    }

    /// S6395: a non-capturing group neither quantified nor around an
    /// alternation.
    fn useless_groups(&mut self, id: Id, quantified: &mut bool) {
        match self.re.kind(id) {
            Kind::Repetition { element, .. } => {
                *quantified = matches!(self.re.kind(*element), Kind::NonCapturing { .. });
            }
            Kind::NonCapturing { element, .. } => {
                let alternation =
                    element.is_some_and(|e| matches!(self.re.kind(e), Kind::Disjunction { .. }));
                if !(*quantified || element.is_none() || alternation) {
                    self.report("S6395", self.span(id));
                }
                *quantified = false;
            }
            _ => {}
        }
        for c in children(self.re, id) {
            self.useless_groups(c, quantified);
        }
    }

    /// S6323: empty alternatives, unless first or last in an unquantified
    /// group; and a group whose first and last alternatives are both empty.
    fn empty_alternatives(&mut self, id: Id, stack: &mut Vec<Id>) {
        let re = self.re;
        let pushed = is_group(re.kind(id)) || matches!(re.kind(id), Kind::Repetition { .. });
        if let Kind::Disjunction { alternatives, ors } = re.kind(id) {
            let in_group = stack.last().is_some_and(|&p| is_group(re.kind(p)));
            let quantified = stack.len() >= 2
                && matches!(re.kind(stack[stack.len() - 2]), Kind::Repetition { .. });
            for or in empty_alternative_ors(re, alternatives, ors, in_group, quantified) {
                self.report("S6323", or);
            }
        }
        if pushed {
            stack.push(id);
        }
        for c in children(re, id) {
            self.empty_alternatives(c, stack);
        }
        if pushed {
            stack.pop();
        }
    }

    /// S6001: back-references to groups that don't exist, or that can't
    /// have matched yet.
    fn impossible_backreferences(&mut self) {
        let mut v = Backrefs {
            re: self.re,
            auto: self.auto,
            groups: HashMap::new(),
            impossible: Vec::new(),
        };
        v.visit(self.re.root);
        for id in v.impossible {
            self.report("S6001", self.span(id));
        }
    }

    /// S5867's ranges: one `a-z` or `A-Z` is reported, several on the
    /// whole pattern.
    fn unicode_ranges(&mut self) {
        let re = self.re;
        let mut ranges = Vec::new();
        visit(re, re.root, &mut |id| {
            if let Kind::Range { lo, hi } = re.kind(id) {
                let code = |t: Id| match re.kind(t) {
                    Kind::Character { code, .. } => *code,
                    _ => 0,
                };
                if matches!((code(*lo), code(*hi)), (0x61, 0x7a) | (0x41, 0x5a)) {
                    ranges.push(id);
                }
            }
            true
        });
        match ranges.len() {
            0 => {}
            1 => self.report("S5867", self.span(ranges[0])),
            _ => self.report("S5867", self.span(re.root)),
        }
    }

    /// S5867's classes: `\s \w` and the like with neither the `u` modifier
    /// nor `(?U)`.
    fn unicode(&self) -> bool {
        let re = self.re;
        let mut unicode = re.flags.has(Flags::UNICODE_CLASS);
        let mut unaware = false;
        visit(re, re.root, &mut |id| {
            match re.kind(id) {
                Kind::Escaped { kind, property } => {
                    let aware_property = property.as_deref().is_some_and(|p| {
                        matches!(
                            p,
                            "Lower"
                                | "Upper"
                                | "Alpha"
                                | "Alnum"
                                | "Punct"
                                | "Graph"
                                | "Print"
                                | "Blank"
                                | "Space"
                        )
                    });
                    unaware |= aware_property || matches!(kind, 's' | 'S' | 'w' | 'W');
                }
                Kind::NonCapturing { .. } => {
                    unicode |= re.trees[id].flags.has(Flags::UNICODE_CLASS)
                }
                _ => {}
            }
            true
        });
        unaware && !unicode
    }

    /// The rules that walk the automaton.
    fn automata(&mut self) {
        let re = self.re;
        let auto = self.auto;
        let mut found = Vec::new();
        visit_with_ancestors(
            re,
            re.root,
            &mut Vec::new(),
            &mut |id, ancestors| match re.kind(id) {
                Kind::Disjunction { alternatives, .. } => {
                    for first in superseded_alternatives(re, auto, alternatives) {
                        found.push(("S5855", re.trees[first].span));
                    }
                }
                Kind::Look {
                    element,
                    negative,
                    behind: false,
                } => {
                    if failing_lookahead(re, auto, id, *element, *negative, ancestors) {
                        found.push(("S6002", re.trees[id].span));
                    }
                }
                Kind::Repetition { .. } => repetition_findings(re, auto, id, ancestors, &mut found),
                _ => {}
            },
        );
        for (rule, span) in found {
            self.report(rule, span);
        }
        let mut b = Boundaries {
            re,
            auto,
            reach: Reach::new(auto, false),
            start: State::Start,
            end: State::Final,
            excluded: HashSet::new(),
            found: Vec::new(),
        };
        b.visit(re.root);
        for id in b.found {
            self.report("S5996", self.span(id));
        }
    }
}

/// S6323's `|`s, for a disjunction in a group or not, quantified or not.
fn empty_alternative_ors(
    re: &Regex,
    alternatives: &[Id],
    ors: &[Span],
    in_group: bool,
    quantified: bool,
) -> Vec<Span> {
    let n = alternatives.len();
    let empty: Vec<usize> = (0..n)
        .filter(|&i| is_empty_sequence(re, alternatives[i]))
        .collect();
    let mut out: Vec<Span> = empty
        .iter()
        .filter(|&&i| !in_group || quantified || (0 < i && i < n - 1))
        .map(|&i| ors[if i < n - 1 { i } else { i - 1 }])
        .collect();
    if in_group && empty.first() == Some(&0) && empty.last() == Some(&(n - 1)) {
        out.push(ors[0]);
    }
    out
}

type Found = Vec<(&'static str, Span)>;

/// The findings of the rules that look at one tree at a time.
fn tree_findings(re: &Regex, id: Id, found: &mut Found) {
    let span = re.trees[id].span;
    match re.kind(id) {
        Kind::Disjunction { alternatives, .. } => {
            if anchored_alternation(re, alternatives) {
                found.push(("S5850", span));
            }
            if alternatives.iter().all(|&a| re.is_class_element(a)) {
                found.push(("S6035", span));
            }
        }
        Kind::Class { negated, contents } => class_findings(re, id, *negated, *contents, found),
        Kind::Union(items) => {
            found.extend(first_duplicate(re, items).map(|f| ("S5869", re.trees[f].span)));
        }
        Kind::Repetition { quantifier, .. } => {
            if verbose_quantifier(re.slice(quantifier.span)) {
                found.push(("S6353", quantifier.span));
            }
        }
        Kind::Sequence(items) => {
            found.extend(reluctant_before_class(re, items).map(|r| ("S5857", re.trees[r].span)));
        }
        _ => {}
    }
}

/// S6397, S6353 and S5868 on a character class.
fn class_findings(re: &Regex, class: Id, negated: bool, contents: Id, found: &mut Found) {
    let span = re.trees[class].span;
    if !negated
        && matches!(re.kind(contents), Kind::Character { .. })
        && !r"\^$*+?.|({[".contains(re.text(contents))
    {
        found.push(("S6397", re.trees[contents].span));
    }
    if verbose_class(re, class) {
        found.push(("S6353", span));
    }
    if let Kind::Union(items) = re.kind(contents)
        && grapheme_clusters(re, items) > 0
    {
        found.push(("S5868", span));
    }
}

/// Where the input before `id` can start, for the automaton checks: at the
/// innermost alternative or repeated element around it.
fn predecessors(re: &Regex, id: Id, ancestors: &[Id]) -> Span {
    let span = re.trees[id].span;
    let branching = ancestors.iter().rev().find(|&&a| {
        matches!(
            re.kind(a),
            Kind::Disjunction { .. } | Kind::Repetition { .. }
        )
    });
    let start = match branching.map(|&b| re.kind(b)) {
        None => 0,
        Some(Kind::Repetition { element, .. }) => re.trees[*element].span.start,
        Some(Kind::Disjunction { alternatives, .. }) => alternatives
            .iter()
            .map(|&a| re.trees[a].span)
            .find(|a| a.contains(span))
            .map_or(span.start, |a| a.start),
        Some(_) => 0,
    };
    Span {
        start,
        end: span.end,
    }
}

/// S5850: an anchor at the start of the first alternative or the end of the
/// last, and none elsewhere.
fn anchored_alternation(re: &Regex, alternatives: &[Id]) -> bool {
    let anchored = |id: Id, at_start: bool| -> bool {
        let Kind::Sequence(items) = re.kind(id) else {
            return false;
        };
        let items: Vec<Id> = items
            .iter()
            .copied()
            .filter(|&i| !matches!(re.kind(i), Kind::NonCapturing { element: None, .. }))
            .collect();
        let edge = if at_start {
            items.first()
        } else {
            items.last()
        };
        edge.is_some_and(|&i| {
            matches!(
                re.kind(i),
                Kind::Boundary(
                    Boundary::InputStart
                        | Boundary::LineStart
                        | Boundary::InputEnd
                        | Boundary::InputEndFinal
                        | Boundary::LineEnd
                )
            )
        })
    };
    let n = alternatives.len();
    let (first, last) = (alternatives[0], alternatives[n - 1]);
    (anchored(first, true) || anchored(last, false))
        && !anchored(first, false)
        && !anchored(last, true)
        && alternatives[1..n - 1]
            .iter()
            .all(|&a| !anchored(a, true) && !anchored(a, false))
}

/// S6353's classes: `[0-9a-zA-Z_]`, `[0-9]`, and `[\w\W]` and the like.
fn verbose_class(re: &Regex, class: Id) -> bool {
    let Kind::Class { negated, contents } = re.kind(class) else {
        return false;
    };
    let text = |i: Id| re.text(i);
    match re.kind(*contents) {
        Kind::Range { .. } => text(*contents) == "0-9",
        Kind::Union(items) if items.len() == 4 => {
            let has = |wanted: &str, range: bool| {
                items.iter().any(|&i| {
                    let kind_ok = if range {
                        matches!(re.kind(i), Kind::Range { .. })
                    } else {
                        matches!(re.kind(i), Kind::Character { .. })
                    };
                    kind_ok && text(i) == wanted
                })
            };
            has("0-9", true) && has("a-z", true) && has("A-Z", true) && has("_", false)
        }
        Kind::Union(items) if items.len() == 2 && !negated => {
            let types: Vec<char> = items
                .iter()
                .filter_map(|&i| match re.kind(i) {
                    Kind::Escaped { kind, .. } => Some(*kind),
                    _ => None,
                })
                .collect();
            let both = |a: char, b: char| types.contains(&a) && types.contains(&b);
            both('w', 'W')
                || both('d', 'D')
                || (both('s', 'S') && re.trees[class].flags.has(Flags::DOTALL))
        }
        _ => false,
    }
}

/// S6353's quantifiers: `{0,1}`, `{0,}`, `{1,}` and `{n,n}`.
fn verbose_quantifier(raw: &str) -> bool {
    let raw = raw.strip_suffix('?').unwrap_or(raw);
    if matches!(raw, "{0,1}" | "{0,}" | "{1,}") {
        return true;
    }
    let Some(inner) = raw.strip_prefix('{').and_then(|r| r.strip_suffix('}')) else {
        return false;
    };
    inner
        .split_once(',')
        .is_some_and(|(a, b)| !a.is_empty() && a.bytes().all(|c| c.is_ascii_digit()) && a == b)
}

static MARK: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"^\p{M}$").expect("valid pattern"));

/// S5868: characters followed by combining marks, written as such in a
/// class.
fn grapheme_clusters(re: &Regex, items: &[Id]) -> usize {
    let mut clusters = 0;
    let mut current = 0;
    for &i in items {
        match re.kind(i) {
            Kind::Character {
                code,
                escape: false,
            } => {
                let is_mark = char::from_u32(*code)
                    .is_some_and(|c| MARK.is_match(c.encode_utf8(&mut [0; 4])));
                if !is_mark {
                    clusters += usize::from(current > 1);
                    current = 1;
                } else if current > 0 {
                    current += 1;
                }
            }
            _ => {
                clusters += usize::from(current > 1);
                current = 0;
            }
        }
    }
    clusters + usize::from(current > 1)
}

/// S5869: the first member of a class that a later member duplicates.
fn first_duplicate(re: &Regex, items: &[Id]) -> Option<Id> {
    let mut seen = Charset::default();
    let mut first = None;
    for &i in items {
        let mut own = Charset::default();
        own.add(re, i);
        let found = own.find_intersections(&seen, false);
        if first.is_none() {
            first = found.first().copied();
        }
        seen.add(re, i);
    }
    first
}

/// S5842: whether a repeated element can match the empty string.
fn matches_empty(re: &Regex, id: Id) -> bool {
    match re.kind(id) {
        Kind::Sequence(items) => items.iter().all(|&i| matches_empty(re, i)),
        Kind::Disjunction { alternatives, .. } => {
            alternatives.iter().any(|&a| matches_empty(re, a))
        }
        Kind::Repetition { quantifier, .. } => quantifier.min == 0,
        Kind::Look { .. } | Kind::Boundary(_) | Kind::Conditional { .. } => true,
        Kind::NonCapturing { element, .. } => element.is_none_or(|e| matches_empty(re, e)),
        Kind::Capturing { element, .. } | Kind::Atomic(element) => matches_empty(re, *element),
        _ => false,
    }
}

/// S5857: `.*?` or `\w+?` and the like, then a last item it could match:
/// the repetition.
fn reluctant_before_class(re: &Regex, items: &[Id]) -> Option<Id> {
    if items.len() < 2 {
        return None;
    }
    let mut pos = items.len() - 2;
    while pos > 0
        && matches!(
            re.kind(items[pos]),
            Kind::NonCapturing { element: None, .. }
        )
    {
        pos -= 1;
    }
    let Kind::Repetition {
        element,
        quantifier,
    } = re.kind(items[pos])
    else {
        return None;
    };
    let mut element = *element;
    while let Kind::NonCapturing { element: inner, .. } = re.kind(element) {
        element = (*inner)?;
    }
    if quantifier.modifier != Modifier::Reluctant || quantifier.fixed {
        return None;
    }
    let base = match re.kind(element) {
        Kind::Dot => None,
        Kind::Escaped { .. } => Some(element),
        _ => return None,
    };
    negatable(re, items[items.len() - 1], base).then_some(items[pos])
}

/// Whether the reluctant part could stop at `last` with a negated class.
fn negatable(re: &Regex, last: Id, base: Option<Id>) -> bool {
    if re.is_class_element(last)
        && let Some(base) = base
    {
        let (mut b, mut l) = (Charset::default(), Charset::default());
        b.add(re, base);
        l.add(re, last);
        if !b.intersects(&l, false) {
            return false;
        }
    }
    match re.kind(last) {
        Kind::Character { .. } | Kind::Escaped { .. } | Kind::Class { .. } => true,
        Kind::NonCapturing {
            element: Some(e), ..
        } => negatable(re, *e, base),
        _ => false,
    }
}

fn has_posix(re: &Regex, id: Id) -> bool {
    let mut found = false;
    visit(re, id, &mut |i| {
        found |= matches!(re.kind(i), Kind::Posix);
        !found
    });
    found
}

fn has_capturing_group(re: &Regex, id: Id) -> bool {
    let mut found = false;
    visit(re, id, &mut |i| {
        found |= matches!(re.kind(i), Kind::Capturing { .. });
        !found
    });
    found
}

/// S5855: for each alternative that others make redundant, the first
/// redundant one.
fn superseded_alternatives(re: &Regex, auto: &Automaton, alternatives: &[Id]) -> Vec<Id> {
    let alts: Vec<Id> = alternatives
        .iter()
        .copied()
        .filter(|&a| !has_posix(re, a))
        .collect();
    let sub = |a: Id| {
        Sub::new(
            State::Tree(a),
            auto.continuation(State::Tree(a)).unwrap_or(State::Final),
            false,
        )
    };
    let mut found = Supersets::default();
    for i in 0..alts.len() {
        for j in i + 1..alts.len() {
            let (a, b) = (alts[i], alts[j]);
            if superset_of(auto, sub(a), sub(b), false) {
                found.add(a, b);
            } else if superset_of(auto, sub(b), sub(a), false)
                && !has_capturing_group(re, a)
                && !has_capturing_group(re, b)
            {
                found.add(b, a);
            }
        }
    }
    found
        .map
        .into_iter()
        .filter_map(|(_, subs)| subs.into_iter().min_by_key(|&s| re.trees[s].span.start))
        .collect()
}

/// S5855's alternatives that cover others, each with those it covers, in
/// the order found.
#[derive(Default)]
struct Supersets {
    map: Vec<(Id, Vec<Id>)>,
    subsets: HashSet<Id>,
}

impl Supersets {
    fn position(&self, id: Id) -> Option<usize> {
        self.map.iter().position(|(k, _)| *k == id)
    }

    /// `sub` is covered by `sup`, which takes over what `sub` covered.
    fn add(&mut self, sup: Id, sub: Id) {
        if self.subsets.contains(&sub) || self.subsets.contains(&sup) {
            return;
        }
        if self.position(sup).is_none() {
            self.map.push((sup, Vec::new()));
        }
        let moved = self.position(sub).map(|q| self.map.remove(q).1);
        let pos = self.position(sup).unwrap_or(0);
        self.map[pos].1.extend(moved.into_iter().flatten());
        self.subsets.insert(sub);
        self.map[pos].1.push(sub);
    }
}

/// S6002: a lookahead what follows it can't satisfy (or, negative, always
/// does).
fn failing_lookahead(
    re: &Regex,
    auto: &Automaton,
    look: Id,
    element: Id,
    negative: bool,
    ancestors: &[Id],
) -> bool {
    let rest = Sub {
        start: auto.continuation(State::Tree(look)).unwrap_or(State::Final),
        end: State::Final,
        excluded: Some(predecessors(re, look, ancestors)),
        allow_prefix: true,
    };
    let own_end = auto
        .continuation(State::Tree(element))
        .unwrap_or(State::Final);
    let inner = Sub::new(State::Tree(element), own_end, !negative);
    if negative {
        superset_of(auto, inner, rest, false)
    } else {
        !intersects(auto, inner, rest, true)
    }
}

/// S5994 and S6019 on a repetition.
fn repetition_findings(re: &Regex, auto: &Automaton, rep: Id, ancestors: &[Id], found: &mut Found) {
    let Kind::Repetition {
        element,
        quantifier,
    } = re.kind(rep)
    else {
        return;
    };
    if let Some(next) = possessive_failure(re, auto, rep, *element, ancestors) {
        found.push(("S5994", re.trees[next].span));
    }
    if quantifier.modifier == Modifier::Reluctant && reluctant_without_continuation(auto, rep) {
        found.push(("S6019", re.trees[rep].span));
    }
}

/// S5994: the item after an open-ended possessive repetition that the
/// repeated part always swallows.
fn possessive_failure(
    re: &Regex,
    auto: &Automaton,
    rep: Id,
    element: Id,
    ancestors: &[Id],
) -> Option<Id> {
    let Kind::Repetition { quantifier, .. } = re.kind(rep) else {
        return None;
    };
    let cont = auto.continuation(State::Tree(rep))?;
    let mut next = Some(cont);
    while let Some(s) = next {
        if auto.tree(s).is_some() {
            break;
        }
        next = auto.continuation(s);
    }
    let next = auto.tree(next?)?;
    if quantifier.max.is_some() || quantifier.modifier != Modifier::Possessive {
        return None;
    }
    let own_end = auto
        .continuation(State::Tree(element))
        .unwrap_or(State::Final);
    let sup = Sub::new(State::Tree(element), own_end, false);
    let rest = Sub {
        start: cont,
        end: State::Final,
        excluded: Some(predecessors(re, rep, ancestors)),
        allow_prefix: true,
    };
    superset_of(auto, sup, rest, false).then_some(next)
}

/// S6019: a reluctant repetition nothing after it makes match more than
/// its minimum.
fn reluctant_without_continuation(auto: &Automaton, rep: Id) -> bool {
    let Some(cont) = auto.continuation(State::Tree(rep)) else {
        return false;
    };
    if auto.is_anchored_at_end(cont) {
        auto.only_matches_empty_suffix(cont)
    } else {
        auto.reaches_without_input_through(cont, State::Final)
    }
}

/// S6001's walk: the groups that can have matched at each point.
struct Backrefs<'a, 'r> {
    re: &'r Regex,
    auto: &'a Automaton<'r>,
    groups: HashMap<String, Id>,
    impossible: Vec<Id>,
}

impl Backrefs<'_, '_> {
    fn add_group(&mut self, g: Id) {
        if let Kind::Capturing { name, number, .. } = self.re.kind(g) {
            self.groups.insert(number.to_string(), g);
            if let Some(name) = name {
                self.groups.insert(name.clone(), g);
            }
        }
    }

    fn visit_children(&mut self, id: Id) {
        for c in children(self.re, id) {
            self.visit(c);
        }
    }

    fn visit(&mut self, id: Id) {
        match self.re.kind(id) {
            Kind::Backref { name } => {
                if !self.groups.contains_key(name) && !self.impossible.contains(&id) {
                    self.impossible.push(id);
                }
            }
            Kind::Capturing { .. } => {
                self.visit_children(id);
                self.add_group(id);
            }
            Kind::Disjunction { alternatives, .. } => {
                let original = self.groups.clone();
                let mut all = HashMap::new();
                for &alt in alternatives {
                    self.groups = original.clone();
                    self.visit(alt);
                    all.extend(self.groups.drain());
                }
                self.groups = all;
            }
            Kind::Repetition {
                element,
                quantifier,
            } => {
                if quantifier.max.is_some_and(|m| m < 2) {
                    self.visit_children(id);
                    return;
                }
                let original_impossible = std::mem::take(&mut self.impossible);
                let original_groups = self.groups.clone();
                self.visit_children(id);
                // Without impossible references inside, the earlier ones
                // are dropped, as SonarQube's walk does.
                if !self.impossible.is_empty() {
                    self.groups = original_groups;
                    let stop = self
                        .auto
                        .continuation(State::Tree(id))
                        .unwrap_or(State::Final);
                    let prelim = std::mem::take(&mut self.impossible);
                    self.reachable_groups(
                        State::Tree(*element),
                        stop,
                        &prelim,
                        &mut HashSet::new(),
                        0,
                    );
                    self.impossible = original_impossible;
                    self.visit_children(id);
                }
            }
            _ => self.visit_children(id),
        }
    }

    fn reachable_groups(
        &mut self,
        start: State,
        stop: State,
        prelim: &[Id],
        visited: &mut HashSet<State>,
        depth: usize,
    ) {
        if start == stop
            || self.auto.tree(start).is_some_and(|t| prelim.contains(&t))
            || visited.contains(&start)
            || depth > 2_000
        {
            return;
        }
        visited.insert(start);
        if let State::EndCapture(g) = start {
            self.add_group(g);
        }
        for s in self.auto.successors(start) {
            self.reachable_groups(s, stop, prelim, visited, depth + 1);
        }
    }
}

/// S5996's walk: boundaries that input before or after them rules out.
struct Boundaries<'a, 'r> {
    re: &'r Regex,
    auto: &'a Automaton<'r>,
    reach: Reach<'a, 'r>,
    start: State,
    end: State,
    /// Boundaries in alternations, for which the softer case isn't
    /// reported.
    excluded: HashSet<Id>,
    found: Vec<Id>,
}

impl Boundaries<'_, '_> {
    fn visit(&mut self, id: Id) {
        let re = self.re;
        match re.kind(id) {
            Kind::Look {
                element,
                behind: true,
                ..
            } => {
                let old = std::mem::replace(&mut self.start, State::Tree(*element));
                self.visit(*element);
                self.start = old;
                return;
            }
            Kind::Look { element, .. } => {
                let end = self
                    .auto
                    .continuation(State::Tree(*element))
                    .unwrap_or(State::Final);
                let old = std::mem::replace(&mut self.end, end);
                self.visit(*element);
                self.end = old;
                return;
            }
            Kind::Disjunction { .. } => {
                let excluded = &mut self.excluded;
                visit(re, id, &mut |i| {
                    if matches!(re.kind(i), Kind::Boundary(_)) {
                        excluded.insert(i);
                    }
                    true
                });
            }
            Kind::Boundary(b) => {
                let multiline = re.trees[id].flags.has(Flags::MULTILINE);
                match b {
                    Boundary::LineStart if !multiline => self.check(id, true),
                    Boundary::InputStart => self.check(id, true),
                    Boundary::LineEnd if !multiline => self.check(id, false),
                    Boundary::InputEnd | Boundary::InputEndFinal => self.check(id, false),
                    _ => {}
                }
            }
            _ => {}
        }
        for c in children(re, id) {
            self.visit(c);
        }
    }

    fn check(&mut self, id: Id, at_start: bool) {
        let b = State::Tree(id);
        let (from, to) = if at_start {
            (self.start, b)
        } else {
            (b, self.end)
        };
        if !self.auto.reaches_without_input(from, to, false)
            || (!self.excluded.contains(&id) && self.reach.with_input(from, to))
        {
            self.found.push(id);
        }
    }
}

const MAX_COMPLEXITY: u32 = 20;

/// S5843: alternations, quantifiers, classes, flag groups and lookarounds,
/// weighted by how deep they're nested, plus back-references.
fn complexity(re: &Regex) -> u32 {
    fn walk(re: &Regex, id: Id, nesting: u32, total: &mut u32) {
        let mut deeper = nesting;
        match re.kind(id) {
            Kind::Disjunction { ors, .. } => {
                *total += nesting + (ors.len() as u32).saturating_sub(1);
                deeper += 1;
            }
            Kind::Repetition { .. } | Kind::Look { .. } => {
                *total += nesting;
                deeper += 1;
            }
            Kind::NonCapturing {
                sets_flags: true, ..
            } => {
                *total += nesting;
                deeper += 1;
            }
            Kind::Class { .. } => {
                *total += 1;
                deeper += 1;
            }
            Kind::Intersection(parts) => {
                *total += (nesting - 1) + (parts.len() as u32).saturating_sub(2);
                deeper += 1;
            }
            Kind::Backref { .. } => *total += 1,
            _ => {}
        }
        for c in children(re, id) {
            walk(re, c, deeper, total);
        }
    }
    let mut total = 0;
    walk(re, re.root, 1, &mut total);
    total
}

/// S6326: runs of two spaces or more, outside free-spacing mode.
fn space_runs(re: &Regex) -> Vec<Span> {
    let mut runs = Vec::new();
    visit(re, re.root, &mut |id| {
        if let Kind::Sequence(items) = re.kind(id)
            && !re.trees[id].flags.has(Flags::COMMENTS)
        {
            let mut run: Vec<Id> = Vec::new();
            for &i in items.iter().chain(std::iter::once(&usize::MAX)) {
                if i != usize::MAX && matches!(re.kind(i), Kind::Character { code: 0x20, .. }) {
                    run.push(i);
                    continue;
                }
                // Reported from the second space to the last.
                if let [_, second, .., last] | [_, second @ last] = run[..] {
                    runs.push(Span {
                        start: re.trees[second].span.start,
                        end: re.trees[last].span.end,
                    });
                }
                run.clear();
            }
        }
        true
    });
    runs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::analyze as analyze_file;
    use crate::config::Config;
    use crate::lang::Lang;
    use crate::rules::RuleSet;
    use std::time::{Duration, Instant};

    /// Each rule's issues over `src`, as (rule, line, column).
    fn issues(src: &str) -> Vec<(&'static str, usize, usize)> {
        let mut cfg = Config::default();
        cfg.rules.enabled = OFF_BY_DEFAULT.iter().map(|&id| id.into()).collect();
        let set = RuleSet::new(&cfg.rules).unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        let found = analyze_file("a.php", Lang::Php, src, None, &set, &cfg, deadline).unwrap();
        found
            .issues
            .iter()
            .filter(|i| i.rule.contains("regex") || i.rule.contains("preg"))
            .map(|i| (i.rule, i.line, i.column))
            .collect()
    }

    #[test]
    fn issues_are_reported_on_their_elements() {
        // Two single-character classes in one literal are two issues, each
        // on its own element; a pattern used twice reports them once.
        let src = "<?php\n$p = '/[a]x[b]/';\npreg_match($p, $s);\npreg_match($p, $t);\n";
        let classes: Vec<_> = issues(src)
            .into_iter()
            .filter(|i| i.0 == "php/regex-single-character-class")
            .collect();
        assert_eq!(
            classes,
            [
                ("php/regex-single-character-class", 2, 9),
                ("php/regex-single-character-class", 2, 13)
            ]
        );
        // A multi-line pattern's issue is on the element's line.
        let src = "<?php\npreg_match('/a\n(?:b)\nc/x', $s);\n";
        assert_eq!(issues(src), [("php/regex-useless-group", 3, 1)]);
        // A syntax error is reported where the parse stopped.
        let src = "<?php\npreg_match('/a\nb(/', $s);\n";
        assert_eq!(issues(src), [("php/regex-invalid", 3, 3)]);
    }

    fn keys(pattern: &str) -> Vec<&'static str> {
        let a = analyze(pattern, false);
        let mut out: Vec<&'static str> = a.elements.iter().map(|e| e.0).collect();
        out.extend(std::iter::repeat_n("S6326", a.space_runs.len()));
        if a.too_complex {
            out.push("S5843");
        }
        if a.unicode_unaware_call {
            out.push("S5867");
        }
        out.sort_unstable();
        out
    }

    fn count(pattern: &str, rule: &str) -> usize {
        keys(pattern).iter().filter(|k| **k == rule).count()
    }

    #[test]
    fn each_finder_follows_the_shared_checks() {
        for (pattern, rule, n) in [
            ("/(/", "S5856", 1),
            ("/a()b/", "S6331", 1),
            ("/(?i:)/", "S6331", 1),
            ("/a||b/", "S6323", 1),
            ("/(|a)/", "S6323", 0),
            ("/(|a|)/", "S6323", 1),
            ("/(|a)*/", "S6323", 1),
            ("/[a]/", "S6397", 1),
            ("/[^a]/", "S6397", 0),
            ("/[.]/", "S6397", 0),
            ("/[ ]/", "S6397", 1),
            ("/(?:a)/", "S6395", 1),
            ("/(?:a|b)/", "S6395", 0),
            ("/(?:a)*/", "S6395", 0),
            ("/a{1}/", "S6396", 1),
            ("/a{0}/", "S6396", 1),
            ("/a{2}/", "S6396", 0),
            ("/[0-9]/", "S6353", 1),
            ("/a{1,}/", "S6353", 1),
            ("/a{3,3}/", "S6353", 1),
            ("/[\\w\\W]/", "S6353", 1),
            ("/\\1(a)/", "S6001", 1),
            ("/(a)\\1/", "S6001", 0),
            ("/(a)|\\1/", "S6001", 1),
            ("/\\g{-1}/", "S6001", 1),
            ("/(a|b)/", "S6035", 1),
            ("/(a|bc)/", "S6035", 0),
            ("/a   b  c/", "S6326", 2),
            ("/a   b/x", "S6326", 0),
            ("/[aba]/", "S5869", 1),
            ("/[a-zA-Z]/i", "S5869", 1),
            ("/[a-z]/", "S5869", 0),
            ("/(a*)*/", "S5842", 1),
            ("/(a*)?/", "S5842", 1),
            ("/^*/", "S5842", 1),
            ("/(a)*/", "S5842", 0),
            ("/^a|b$/", "S5850", 1),
            ("/^\\s+|\\s+$/", "S5850", 1),
            ("/^a$|^b$/", "S5850", 0),
            ("/.|a/", "S5855", 1),
            ("/\\d|5/", "S5855", 1),
            ("/a|b/", "S5855", 0),
            ("/a++a/", "S5994", 1),
            ("/a++b/", "S5994", 0),
            ("/a^b/", "S5996", 1),
            ("/^ab$/", "S5996", 0),
            ("/a$b/", "S5996", 1),
            ("/(?=a)b/", "S6002", 1),
            ("/(?!a)a/", "S6002", 1),
            ("/(?=a)a/", "S6002", 0),
            ("/a.*?/", "S6019", 1),
            ("/a.*?$/", "S6019", 1),
            ("/a.*?b/", "S6019", 0),
            ("/<.+?>/", "S5857", 1),
            ("/\\d+?a/", "S5857", 0),
            ("/[a-z]/", "S5867", 1),
            ("/[a-zA-Z]/", "S5867", 1),
            ("/\\w/", "S5867", 1),
            ("/\\w/u", "S5867", 0),
            ("/\\d/", "S5867", 0),
            ("/(?U)\\w/", "S5867", 0),
        ] {
            assert_eq!(
                count(pattern, rule),
                n,
                "{rule} on {pattern}: {:?}",
                keys(pattern)
            );
        }
    }

    #[test]
    fn graphemes_need_written_marks() {
        assert_eq!(count("/[e\u{301}a]/u", "S5868"), 1);
        assert_eq!(count("/[ea]/u", "S5868"), 0);
    }

    #[test]
    fn complexity_weighs_nesting() {
        assert_eq!(count("/((a+b+)+c+)+((d+e+)+f+)+/", "S5843"), 1);
        assert_eq!(count("/(a|b)(c|d)/", "S5843"), 0);
    }

    #[test]
    fn replacement_references() {
        assert!(references_missing_group("'$2'", &[1]));
        assert!(!references_missing_group("'$1'", &[1]));
        assert!(!references_missing_group("'$01'", &[]));
        assert!(!references_missing_group("'$0'", &[]));
        assert!(references_missing_group("'${3}'", &[1]));
        assert!(references_missing_group(r"'\\2'", &[1]));
    }

    #[test]
    fn delimiters_are_checked_like_sonarqube() {
        assert!(matches!(delimiters("abc"), Delimiters::NoOpening));
        assert!(matches!(delimiters("/abc"), Delimiters::NoClosing));
        assert!(matches!(delimiters("(abc)i"), Delimiters::Valid));
        assert!(matches!(delimiters(r"\\d+"), Delimiters::Valid));
        assert!(matches!(delimiters("a"), Delimiters::Short));
    }
}
