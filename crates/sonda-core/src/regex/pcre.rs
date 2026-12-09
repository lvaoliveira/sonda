//! PHP's regular expressions as SonarQube's PHP analyzer reads them
//! (ADR-0040). A pattern's string literal is decoded the way PHP decodes
//! it, then lexed and parsed with the grammar of the parser SonarQube
//! shares across languages, set up for PCRE: recursion, conditionals,
//! POSIX classes, the Perl, Python and .NET group-name syntaxes, atomic
//! groups, possessive quantifiers, a literal `{` and `\0`.
//!
//! `crate::regex` models each engine's own errors; this follows that
//! parser instead, whose errors are what PHP's S5856 reports, and keeps
//! what the PHP rules look at: sequences, flag-only groups, quantifiers,
//! and the source text of each element.

pub(crate) mod automaton;
pub(crate) mod charset;

use std::collections::VecDeque;

/// Nesting past this depth, or more trees than `MAX_TREES`, isn't analyzed.
const MAX_DEPTH: usize = 200;
const MAX_TREES: usize = 20_000;

pub(crate) type Id = usize;

/// The flags a part of the pattern is read with.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct Flags(u8);

impl Flags {
    pub(crate) const CASE_INSENSITIVE: u8 = 1;
    pub(crate) const MULTILINE: u8 = 2;
    pub(crate) const DOTALL: u8 = 4;
    pub(crate) const COMMENTS: u8 = 8;
    pub(crate) const UNICODE_CASE: u8 = 16;
    pub(crate) const UNICODE_CLASS: u8 = 32;
    pub(crate) const UNIX_LINES: u8 = 64;

    pub(crate) fn has(self, flag: u8) -> bool {
        self.0 & flag != 0
    }

    fn with(self, flag: u8) -> Flags {
        Flags(self.0 | flag)
    }
}

/// The flags PHP's modifiers after the closing delimiter set: `imsux`; the
/// others don't change how the pattern reads.
pub(crate) fn modifier_flags(modifiers: &str) -> Flags {
    modifiers.chars().fold(Flags::default(), |f, c| match c {
        'i' => f.with(Flags::CASE_INSENSITIVE),
        'm' => f.with(Flags::MULTILINE),
        's' => f.with(Flags::DOTALL),
        'u' => f.with(Flags::UNICODE_CLASS),
        'x' => f.with(Flags::COMMENTS),
        _ => f,
    })
}

/// A flag letter in `(?...)`.
fn inline_flag(c: char) -> Option<u8> {
    Some(match c {
        'i' => Flags::CASE_INSENSITIVE,
        'd' => Flags::UNIX_LINES,
        'm' => Flags::MULTILINE,
        's' => Flags::DOTALL,
        'u' => Flags::UNICODE_CASE,
        'x' => Flags::COMMENTS,
        'U' => Flags::UNICODE_CLASS,
        _ => return None,
    })
}

/// Byte offsets in the pattern's source text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Span {
    pub(crate) start: usize,
    pub(crate) end: usize,
}

impl Span {
    fn to(self, end: usize) -> Span {
        Span {
            start: self.start,
            end,
        }
    }

    /// Whether `other` lies within this span.
    pub(crate) fn contains(self, other: Span) -> bool {
        self.start <= other.start && other.end <= self.end
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Boundary {
    LineStart,
    LineEnd,
    Word,
    Grapheme,
    NonWord,
    InputStart,
    PreviousMatchEnd,
    InputEndFinal,
    InputEnd,
}

impl Boundary {
    fn of(c: char) -> Boundary {
        match c {
            'b' => Boundary::Word,
            'B' => Boundary::NonWord,
            'A' => Boundary::InputStart,
            'G' => Boundary::PreviousMatchEnd,
            'Z' => Boundary::InputEndFinal,
            _ => Boundary::InputEnd,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Modifier {
    Greedy,
    Reluctant,
    Possessive,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Quantifier {
    pub(crate) min: u32,
    pub(crate) max: Option<u32>,
    pub(crate) modifier: Modifier,
    pub(crate) span: Span,
    /// `{n}`, without a comma.
    pub(crate) fixed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Character {
        code: u32,
        escape: bool,
    },
    Dot,
    /// `\d`, `\s`, `\w`, `\h`, `\v` and their negations; `\p{...}`.
    Escaped {
        kind: char,
        property: Option<String>,
    },
    Boundary(Boundary),
    Backref {
        name: String,
    },
    /// `\R`, `\X`, `\N{...}`.
    Misc,
    Class {
        negated: bool,
        contents: Id,
    },
    Range {
        lo: Id,
        hi: Id,
    },
    Union(Vec<Id>),
    Intersection(Vec<Id>),
    Posix,
    Sequence(Vec<Id>),
    Disjunction {
        alternatives: Vec<Id>,
        ors: Vec<Span>,
    },
    Repetition {
        element: Id,
        quantifier: Quantifier,
    },
    Capturing {
        name: Option<String>,
        number: usize,
        element: Id,
    },
    /// `(?:...)`; with no element, `(?i)` or `(?R)`.
    NonCapturing {
        element: Option<Id>,
        sets_flags: bool,
    },
    Atomic(Id),
    Look {
        element: Id,
        negative: bool,
        behind: bool,
    },
    Conditional {
        condition: Id,
        yes: Id,
        no: Option<Id>,
    },
    /// A conditional's `(1)` or `(<name>)`.
    Reference,
}

#[derive(Clone, Debug)]
pub(crate) struct Tree {
    pub(crate) kind: Kind,
    pub(crate) span: Span,
    pub(crate) flags: Flags,
}

/// A parsed pattern.
#[derive(Debug)]
pub(crate) struct Regex {
    pub(crate) trees: Vec<Tree>,
    pub(crate) root: Id,
    /// The flags its modifiers set.
    pub(crate) flags: Flags,
    pub(crate) source: String,
}

impl Regex {
    pub(crate) fn kind(&self, id: Id) -> &Kind {
        &self.trees[id].kind
    }

    /// An element's source text, as written in the string literal.
    pub(crate) fn text(&self, id: Id) -> &str {
        self.slice(self.trees[id].span)
    }

    pub(crate) fn slice(&self, span: Span) -> &str {
        self.source.get(span.start..span.end).unwrap_or("")
    }

    /// Whether the tree stands for a character class element: a character,
    /// `\d` and the like, a class, or `\R`.
    pub(crate) fn is_class_element(&self, id: Id) -> bool {
        matches!(
            self.kind(id),
            Kind::Character { .. } | Kind::Escaped { .. } | Kind::Class { .. } | Kind::Misc
        )
    }
}

#[derive(Debug)]
pub(crate) enum Outcome {
    Parsed(Regex),
    /// The parser reports a syntax error, about where it stopped: a byte
    /// offset in the source.
    Invalid(usize),
    /// Too large or nested too deeply to analyze.
    TooComplex,
}

/// Parses the source text between a pattern's delimiters, as written in a
/// single-quoted or a double-quoted PHP string.
pub(crate) fn parse(source: &str, double_quoted: bool, flags: Flags) -> Outcome {
    let chars = decode(source, double_quoted);
    let mut lexer = Lexer::new(chars, source.len());
    lexer.set_free_spacing(flags.has(Flags::COMMENTS));
    let mut p = Parser {
        lx: lexer,
        flags,
        trees: Vec::new(),
        groups: 1,
        depth: 0,
    };
    match p.parse() {
        Ok(root) => Outcome::Parsed(Regex {
            trees: p.trees,
            root,
            flags,
            source: source.to_string(),
        }),
        Err(Stop::Syntax) => Outcome::Invalid(p.lx.start_index().min(source.len())),
        Err(Stop::TooComplex) => Outcome::TooComplex,
    }
}

// ------------------------------------------------------------ PHP strings

/// A character of the pattern, after PHP's string escapes.
#[derive(Clone, Copy, Debug)]
struct SrcChar {
    ch: char,
    start: usize,
    end: usize,
    /// It came from a PHP escape sequence.
    escape: bool,
    index: usize,
}

/// The characters PHP reads from a string's text: in single quotes only
/// `\\` and `\'` are escapes; in double quotes `\n` and the like, `\$`,
/// `\u{...}`, `\x..` and octal ones.
fn decode(source: &str, double_quoted: bool) -> Vec<SrcChar> {
    let bytes: Vec<(usize, char)> = source.char_indices().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let (start, c) = bytes[i];
        let (ch, len) = if c == '\\' && i + 1 < bytes.len() {
            if double_quoted {
                double_escape(&bytes[i + 1..])
            } else {
                single_escape(bytes[i + 1].1)
            }
        } else {
            (c, 1)
        };
        let end = bytes.get(i + len).map_or(source.len(), |b| b.0);
        out.push(SrcChar {
            ch,
            start,
            end,
            escape: len > 1,
            index: out.len(),
        });
        i += len;
    }
    out
}

fn single_escape(next: char) -> (char, usize) {
    match next {
        '\'' => ('\'', 2),
        '\\' => ('\\', 2),
        _ => ('\\', 1),
    }
}

/// A double-quoted string's escape, after its backslash: the character
/// and how many characters it takes, backslash included.
fn double_escape(rest: &[(usize, char)]) -> (char, usize) {
    let simple = match rest[0].1 {
        '\\' => Some('\\'),
        '"' => Some('"'),
        'n' => Some('\n'),
        'r' => Some('\r'),
        't' => Some('\t'),
        'f' => Some('\u{c}'),
        'e' => Some('\u{1b}'),
        'v' => Some('\u{b}'),
        '$' => Some('$'),
        _ => None,
    };
    if let Some(c) = simple {
        return (c, 2);
    }
    let digits = |from: usize, max: usize, radix: u32| -> String {
        rest.iter()
            .skip(from)
            .take(max)
            .map(|c| c.1)
            .take_while(|c| c.is_digit(radix))
            .collect()
    };
    match rest[0].1 {
        'u' if rest.get(1).is_some_and(|c| c.1 == '{') => {
            let hex = digits(2, usize::MAX, 16);
            if hex.is_empty() || rest.get(2 + hex.len()).is_none_or(|c| c.1 != '}') {
                return ('\\', 1);
            }
            // Java keeps the code unit: the low 16 bits.
            let v = u32::from_str_radix(&hex, 16).unwrap_or(u32::MAX) & 0xffff;
            (char::from_u32(v).unwrap_or('\u{fffd}'), hex.len() + 4)
        }
        'x' => {
            let hex = digits(1, 2, 16);
            if hex.is_empty() {
                return ('\\', 1);
            }
            let v = u32::from_str_radix(&hex, 16).unwrap_or(0);
            (char::from_u32(v).unwrap_or('\0'), hex.len() + 2)
        }
        _ => {
            let oct = digits(0, 3, 8);
            if oct.is_empty() {
                return ('\\', 1);
            }
            let v = u32::from_str_radix(&oct, 8).unwrap_or(0);
            (char::from_u32(v).unwrap_or('\0'), oct.len() + 1)
        }
    }
}

/// Java's `Character.isWhitespace`.
fn java_whitespace(c: char) -> bool {
    matches!(c, '\t'..='\r' | '\u{1c}'..='\u{1f}')
        || (c.is_whitespace() && !matches!(c, '\u{a0}' | '\u{2007}' | '\u{202f}' | '\u{85}'))
}

// ------------------------------------------------------------ lexer

/// The parser's view of the characters: in free-spacing mode it skips
/// whitespace and `#` comments, and it reads `\Q...\E` literally.
struct Lexer {
    chars: Vec<SrcChar>,
    at: usize,
    buffer: VecDeque<SrcChar>,
    free_spacing: bool,
    escaped: bool,
    quoting: bool,
    len: usize,
}

impl Lexer {
    fn new(chars: Vec<SrcChar>, len: usize) -> Lexer {
        let mut l = Lexer {
            chars,
            at: 0,
            buffer: VecDeque::new(),
            free_spacing: false,
            escaped: false,
            quoting: false,
            len,
        };
        l.move_next();
        l
    }

    fn set_free_spacing(&mut self, on: bool) {
        if self.free_spacing != on {
            self.free_spacing = on;
            if let Some(first) = self.buffer.front() {
                self.at = first.index;
                self.buffer.clear();
            }
        }
    }

    fn move_next(&mut self) {
        self.buffer.pop_front();
        if self.buffer.is_empty() {
            self.fill(1);
        }
    }

    fn skip(&mut self, n: usize) {
        for _ in 0..n {
            self.move_next();
        }
    }

    fn current(&mut self) -> Option<SrcChar> {
        self.fill(1);
        self.buffer.front().copied()
    }

    fn current_char(&mut self) -> Option<char> {
        self.current().map(|c| c.ch)
    }

    fn at_end(&mut self) -> bool {
        self.fill(1);
        self.buffer.is_empty() && self.at >= self.chars.len()
    }

    fn start_index(&mut self) -> usize {
        self.current().map_or(self.len, |c| c.start)
    }

    fn is(&mut self, c: char) -> bool {
        self.current_char() == Some(c)
    }

    fn is_str(&mut self, s: &str) -> bool {
        let n = s.chars().count();
        self.fill(n);
        self.buffer.len() >= n && s.chars().zip(self.buffer.iter()).all(|(a, b)| a == b.ch)
    }

    fn look_ahead(&mut self, offset: usize) -> Option<char> {
        self.fill(offset + 1);
        self.buffer.get(offset).map(|c| c.ch)
    }

    fn fill(&mut self, size: usize) {
        self.skip_comments();
        while self.buffer.len() < size && self.at < self.chars.len() {
            let c = self.chars[self.at];
            self.at += 1;
            if !self.escaped && c.ch == '\\' {
                if self.read_quoting_delimiter() {
                    self.skip_comments();
                    continue;
                }
                self.escaped = !self.quoting;
            } else {
                self.escaped = false;
            }
            self.buffer.push_back(c);
            self.skip_comments();
        }
    }

    fn read_quoting_delimiter(&mut self) -> bool {
        let Some(c) = self.chars.get(self.at) else {
            return false;
        };
        if (!self.quoting && c.ch == 'Q') || (self.quoting && c.ch == 'E') {
            self.quoting = !self.quoting;
            self.at += 1;
            true
        } else {
            false
        }
    }

    fn skip_comments(&mut self) {
        if !self.free_spacing {
            return;
        }
        while let Some(c) = self.chars.get(self.at).map(|c| c.ch) {
            if self.quoting || self.escaped || !(java_whitespace(c) || c == '#') {
                break;
            }
            if c == '#' {
                while self.chars.get(self.at).is_some_and(|c| c.ch != '\n') {
                    self.at += 1;
                }
            } else {
                self.at += 1;
            }
        }
    }
}

// ------------------------------------------------------------ parser

enum Stop {
    Syntax,
    TooComplex,
}

type Parse<T> = Result<T, Stop>;

fn syntax<T>() -> Parse<T> {
    Err(Stop::Syntax)
}

struct Parser {
    lx: Lexer,
    flags: Flags,
    trees: Vec<Tree>,
    /// The number the next capturing group gets.
    groups: usize,
    depth: usize,
}

const POSIX_CLASSES: &[&str] = &[
    "alnum", "alpha", "ascii", "blank", "cntrl", "digit", "graph", "lower", "print", "punct",
    "space", "upper", "word", "xdigit", "<", ">",
];

impl Parser {
    fn add(&mut self, kind: Kind, span: Span) -> Parse<Id> {
        self.add_with(kind, span, self.flags)
    }

    fn add_with(&mut self, kind: Kind, span: Span, flags: Flags) -> Parse<Id> {
        if self.trees.len() >= MAX_TREES {
            return Err(Stop::TooComplex);
        }
        self.trees.push(Tree { kind, span, flags });
        Ok(self.trees.len() - 1)
    }

    fn span(&self, id: Id) -> Span {
        self.trees[id].span
    }

    fn current(&mut self) -> Parse<SrcChar> {
        match self.lx.current() {
            Some(c) => Ok(c),
            None => syntax(),
        }
    }

    fn parse(&mut self) -> Parse<Id> {
        let root = self.disjunction()?;
        if !self.lx.at_end() || self.lx.quoting {
            return syntax();
        }
        Ok(root)
    }

    fn disjunction(&mut self) -> Parse<Id> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(Stop::TooComplex);
        }
        let flags = self.flags;
        let mut alternatives = vec![self.sequence()?];
        let mut ors = Vec::new();
        while self.lx.is('|') {
            let c = self.current()?;
            ors.push(Span {
                start: c.start,
                end: c.end,
            });
            self.lx.move_next();
            alternatives.push(self.sequence()?);
        }
        self.depth -= 1;
        if alternatives.len() == 1 {
            return Ok(alternatives[0]);
        }
        let span = self
            .span(alternatives[0])
            .to(self.span(alternatives[alternatives.len() - 1]).end);
        self.add_with(Kind::Disjunction { alternatives, ors }, span, flags)
    }

    fn sequence(&mut self) -> Parse<Id> {
        let flags = self.flags;
        let mut items = Vec::new();
        while let Some(item) = self.repetition()? {
            items.push(item);
        }
        match items.len() {
            0 => {
                let at = self.lx.start_index();
                self.add_with(Kind::Sequence(items), Span { start: at, end: at }, flags)
            }
            1 => Ok(items[0]),
            n => {
                let span = self.span(items[0]).to(self.span(items[n - 1]).end);
                self.add_with(Kind::Sequence(items), span, flags)
            }
        }
    }

    fn repetition(&mut self) -> Parse<Option<Id>> {
        let flags = self.flags;
        let element = self.primary()?;
        if self.lx.quoting {
            return Ok(element);
        }
        let quantifier = self.quantifier()?;
        match (element, quantifier) {
            (None, Some(_)) => syntax(),
            (None, None) => Ok(None),
            (Some(e), None) => Ok(Some(e)),
            (Some(element), Some(quantifier)) => {
                let span = self.span(element).to(quantifier.span.end);
                let kind = Kind::Repetition {
                    element,
                    quantifier,
                };
                self.add_with(kind, span, flags).map(Some)
            }
        }
    }

    fn quantifier(&mut self) -> Parse<Option<Quantifier>> {
        let (min, max) = match self.lx.current_char() {
            Some('*') => (0, None),
            Some('+') => (1, None),
            Some('?') => (0, Some(1)),
            Some('{') => return self.curly_quantifier(),
            _ => return Ok(None),
        };
        let start = self.current()?.start;
        self.lx.move_next();
        let modifier = self.modifier();
        Ok(Some(Quantifier {
            min,
            max,
            modifier,
            span: Span {
                start,
                end: self.lx.start_index(),
            },
            fixed: false,
        }))
    }

    /// `{n}`, `{n,}` or `{n,m}`; any other `{` is a literal.
    fn curly_quantifier(&mut self) -> Parse<Option<Quantifier>> {
        if !self.is_curly_quantifier() {
            return Ok(None);
        }
        let start = self.current()?.start;
        self.lx.move_next();
        let min = self.integer();
        let (max, fixed) = if self.lx.is(',') {
            self.lx.move_next();
            let digits = self.lx.current_char().is_some_and(|c| c.is_ascii_digit());
            (digits.then(|| self.integer()), false)
        } else {
            (Some(min), true)
        };
        // is_curly_quantifier saw the closing brace.
        self.lx.move_next();
        let modifier = self.modifier();
        Ok(Some(Quantifier {
            min,
            max,
            modifier,
            span: Span {
                start,
                end: self.lx.start_index(),
            },
            fixed,
        }))
    }

    fn is_curly_quantifier(&mut self) -> bool {
        let digit = |c: Option<char>| c.is_some_and(|c| c.is_ascii_digit());
        if !digit(self.lx.look_ahead(1)) {
            return false;
        }
        let mut i = 2;
        while digit(self.lx.look_ahead(i)) {
            i += 1;
        }
        match self.lx.look_ahead(i) {
            Some('}') => true,
            Some(',') => {
                i += 1;
                while digit(self.lx.look_ahead(i)) {
                    i += 1;
                }
                self.lx.look_ahead(i) == Some('}')
            }
            _ => false,
        }
    }

    fn modifier(&mut self) -> Modifier {
        if self.lx.is('?') {
            self.lx.move_next();
            Modifier::Reluctant
        } else if self.lx.is('+') {
            self.lx.move_next();
            Modifier::Possessive
        } else {
            Modifier::Greedy
        }
    }

    /// The digits here, read as a number; 0 when there are none.
    fn integer(&mut self) -> u32 {
        let mut v: u32 = 0;
        while let Some(d) = self.lx.current_char().and_then(|c| c.to_digit(10)) {
            v = v.saturating_mul(10).saturating_add(d);
            self.lx.move_next();
        }
        v
    }

    fn primary(&mut self) -> Parse<Option<Id>> {
        if self.lx.quoting && !self.lx.at_end() {
            return self.read_character().map(Some);
        }
        let Some(c) = self.lx.current_char() else {
            return Ok(None);
        };
        let id = match c {
            '(' if self.lx.is_str("(?P=") => self.python_backref()?,
            '(' => self.group()?,
            '\\' => self.escape()?,
            '[' => self.class()?,
            '.' => self.single(Kind::Dot)?,
            '^' => self.single(Kind::Boundary(Boundary::LineStart))?,
            '$' => self.single(Kind::Boundary(Boundary::LineEnd))?,
            ')' | '*' | '+' | '?' | '|' => return Ok(None),
            _ => self.read_character()?,
        };
        Ok(Some(id))
    }

    /// A one-character tree, such as `.`.
    fn single(&mut self, kind: Kind) -> Parse<Id> {
        let c = self.current()?;
        self.lx.move_next();
        self.add(
            kind,
            Span {
                start: c.start,
                end: c.end,
            },
        )
    }

    fn read_character(&mut self) -> Parse<Id> {
        let c = self.current()?;
        self.lx.move_next();
        self.character(c)
    }

    fn character(&mut self, c: SrcChar) -> Parse<Id> {
        // Java reads a character outside the BMP as a surrogate pair, which
        // it marks as an escape sequence.
        self.add(
            Kind::Character {
                code: c.ch as u32,
                escape: c.escape || c.ch as u32 > 0xffff,
            },
            Span {
                start: c.start,
                end: c.end,
            },
        )
    }

    fn python_backref(&mut self) -> Parse<Id> {
        let open = self.current()?.start;
        self.lx.skip(2);
        let (_, opener, closer) = self.escaped_sequence('=', ')')?;
        self.backref(open, opener.end, closer.start, closer.end)
    }

    fn backref(
        &mut self,
        start: usize,
        name_start: usize,
        name_end: usize,
        end: usize,
    ) -> Parse<Id> {
        let name = self.lx_slice(name_start, name_end);
        self.add(Kind::Backref { name }, Span { start, end })
    }

    fn lx_slice(&self, start: usize, end: usize) -> String {
        self.lx
            .chars
            .iter()
            .filter(|c| c.start >= start && c.end <= end)
            .map(|c| c.ch)
            .collect()
    }

    // ---- groups

    fn group(&mut self) -> Parse<Id> {
        let open = self.current()?.start;
        self.lx.move_next();
        for (prefix, negative, behind) in [
            ("?=", false, false),
            ("?<=", false, true),
            ("?!", true, false),
            ("?<!", true, true),
        ] {
            if self.lx.is_str(prefix) {
                self.lx.skip(prefix.len());
                return self.look(open, negative, behind);
            }
        }
        if self.lx.is_str("?>") {
            self.lx.skip(2);
            let fs = self.lx.free_spacing;
            let (element, span) = self.finish_group(fs, open)?;
            return self.add(Kind::Atomic(element), span);
        }
        for (prefix, delimiter) in [("?<", '>'), ("?'", '\''), ("?P<", '>')] {
            if self.lx.is_str(prefix) {
                self.lx.skip(prefix.len());
                return self.named_group(open, delimiter);
            }
        }
        if self.lx.is('?') {
            return self.non_capturing(open);
        }
        self.capturing(open, None)
    }

    fn look(&mut self, open: usize, negative: bool, behind: bool) -> Parse<Id> {
        let fs = self.lx.free_spacing;
        let (element, span) = self.finish_group(fs, open)?;
        self.add(
            Kind::Look {
                element,
                negative,
                behind,
            },
            span,
        )
    }

    fn named_group(&mut self, open: usize, delimiter: char) -> Parse<Id> {
        let mut name = String::new();
        while !self.lx.at_end() && !self.lx.is(delimiter) {
            name.push(self.current()?.ch);
            self.lx.move_next();
        }
        if name.is_empty() || !self.lx.is(delimiter) {
            return syntax();
        }
        self.lx.move_next();
        self.capturing(open, Some(name))
    }

    fn capturing(&mut self, open: usize, name: Option<String>) -> Parse<Id> {
        let number = self.groups;
        self.groups += 1;
        let fs = self.lx.free_spacing;
        let (element, span) = self.finish_group(fs, open)?;
        self.add(
            Kind::Capturing {
                name,
                number,
                element,
            },
            span,
        )
    }

    /// The group's contents and its closing parenthesis: its element, and
    /// its span from `open`.
    fn finish_group(&mut self, free_spacing: bool, open: usize) -> Parse<(Id, Span)> {
        let flags = self.flags;
        let inner = self.disjunction()?;
        self.flags = flags;
        self.lx.set_free_spacing(free_spacing);
        if !self.lx.is(')') {
            return syntax();
        }
        self.lx.move_next();
        Ok((
            inner,
            Span {
                start: open,
                end: self.lx.start_index(),
            },
        ))
    }

    /// After `(`: `(?R)`, a conditional, or a group that sets flags.
    fn non_capturing(&mut self, open: usize) -> Parse<Id> {
        self.lx.move_next();
        if self.lx.is_str("R)") {
            self.lx.move_next();
            let end = self.current()?.end;
            self.lx.move_next();
            return self.add(
                Kind::NonCapturing {
                    element: None,
                    sets_flags: false,
                },
                Span { start: open, end },
            );
        }
        if self.lx.is('(') {
            return self.conditional(open);
        }
        let enabled = self.read_flags();
        let disabled = if self.lx.is('-') {
            self.lx.move_next();
            self.read_flags()
        } else {
            0
        };
        let fs = self.lx.free_spacing;
        if disabled & Flags::COMMENTS != 0 {
            self.lx.set_free_spacing(false);
        } else if enabled & Flags::COMMENTS != 0 {
            self.lx.set_free_spacing(true);
        }
        let previous = self.flags;
        self.flags = Flags((self.flags.0 | enabled) & !disabled);
        let sets_flags = enabled != 0 || disabled != 0;
        if self.lx.is(')') {
            let end = self.current()?.end;
            self.lx.move_next();
            let kind = Kind::NonCapturing {
                element: None,
                sets_flags,
            };
            return self.add(kind, Span { start: open, end });
        }
        if !self.lx.is(':') {
            return syntax();
        }
        self.lx.move_next();
        let (element, span) = self.finish_group(fs, open)?;
        let id = self.add(
            Kind::NonCapturing {
                element: Some(element),
                sets_flags,
            },
            span,
        )?;
        self.flags = previous;
        Ok(id)
    }

    fn read_flags(&mut self) -> u8 {
        let mut flags = 0;
        while let Some(f) = self.lx.current_char().and_then(inline_flag) {
            flags |= f;
            self.lx.move_next();
        }
        flags
    }

    fn conditional(&mut self, open: usize) -> Parse<Id> {
        let condition = self.condition()?;
        let pattern = self.disjunction()?;
        let end = self.current()?.end;
        self.lx.move_next();
        let (yes, no) = match self.kind_of(pattern) {
            Kind::Disjunction { alternatives, .. } if alternatives.len() > 2 => return syntax(),
            Kind::Disjunction { alternatives, .. } => (alternatives[0], Some(alternatives[1])),
            _ => (pattern, None),
        };
        self.add(
            Kind::Conditional { condition, yes, no },
            Span { start: open, end },
        )
    }

    fn kind_of(&self, id: Id) -> Kind {
        self.trees[id].kind.clone()
    }

    fn condition(&mut self) -> Parse<Id> {
        let open = self.current()?.start;
        self.lx.move_next();
        for (prefix, negative, behind) in [
            ("?=", false, false),
            ("?<=", false, true),
            ("?!", true, false),
            ("?<!", true, true),
        ] {
            if self.lx.is_str(prefix) {
                self.lx.skip(prefix.len());
                return self.look(open, negative, behind);
            }
        }
        if self.lx.is('+') {
            self.read_character()?;
        }
        let fs = self.lx.free_spacing;
        let (inner, span) = self.finish_group(fs, open)?;
        if !matches!(
            self.kind_of(inner),
            Kind::Character { .. } | Kind::Sequence(_)
        ) {
            return syntax();
        }
        self.add(Kind::Reference, span)
    }

    // ---- escapes

    fn escape(&mut self) -> Parse<Id> {
        let backslash = self.current()?.start;
        self.lx.move_next();
        let c = self.current()?;
        match c.ch {
            'p' | 'P' => {
                let (marker, opener, closer) = self.escaped_sequence('{', '}')?;
                let property = self.lx_slice(opener.end, closer.start);
                let kind = Kind::Escaped {
                    kind: marker.ch,
                    property: Some(property),
                };
                self.add(
                    kind,
                    Span {
                        start: backslash,
                        end: closer.end,
                    },
                )
            }
            'k' | 'g' => self.named_backref(backslash),
            '0' => self.zero(backslash),
            '1'..='9' => self.numeric_backref(backslash),
            'b' | 'B' | 'A' | 'G' | 'Z' | 'z' => self.boundary(backslash),
            'w' | 'W' | 'd' | 'D' | 'S' | 's' | 'h' | 'H' | 'v' | 'V' => {
                self.lx.move_next();
                let kind = Kind::Escaped {
                    kind: c.ch,
                    property: None,
                };
                self.add(
                    kind,
                    Span {
                        start: backslash,
                        end: c.end,
                    },
                )
            }
            'u' => {
                self.lx.move_next();
                let code = self.hex_digits(4)?;
                self.escaped_char(backslash, code)
            }
            'x' => self.hex_escape(backslash),
            't' | 'n' | 'r' | 'f' | 'a' | 'e' => {
                self.lx.move_next();
                let code = match c.ch {
                    't' => 9,
                    'n' => 10,
                    'r' => 13,
                    'f' => 12,
                    'a' => 7,
                    _ => 27,
                };
                self.escaped_char(backslash, code)
            }
            'c' => self.control(backslash),
            'N' => {
                let (_, _, closer) = self.escaped_sequence('{', '}')?;
                self.add(
                    Kind::Misc,
                    Span {
                        start: backslash,
                        end: closer.end,
                    },
                )
            }
            'R' | 'X' => {
                self.lx.move_next();
                self.add(
                    Kind::Misc,
                    Span {
                        start: backslash,
                        end: c.end,
                    },
                )
            }
            'E' => syntax(),
            _ => {
                self.lx.move_next();
                let kind = Kind::Character {
                    code: c.ch as u32,
                    escape: c.escape,
                };
                self.add(
                    kind,
                    Span {
                        start: backslash,
                        end: c.end,
                    },
                )
            }
        }
    }

    /// A character an escape sequence stands for, up to here.
    fn escaped_char(&mut self, backslash: usize, code: u32) -> Parse<Id> {
        let end = self.lx.start_index();
        self.add(
            Kind::Character { code, escape: true },
            Span {
                start: backslash,
                end,
            },
        )
    }

    /// `x{...}` after a marker: the marker, opener and closer.
    fn escaped_sequence(
        &mut self,
        opener: char,
        closer: char,
    ) -> Parse<(SrcChar, SrcChar, SrcChar)> {
        let marker = self.current()?;
        self.lx.move_next();
        if !self.lx.is(opener) {
            return syntax();
        }
        let open = self.current()?;
        let mut any = false;
        loop {
            self.lx.move_next();
            if self.lx.at_end() || (!any && self.lx.is(closer)) {
                return syntax();
            }
            any = true;
            if self.lx.is(closer) {
                break;
            }
        }
        let close = self.current()?;
        self.lx.move_next();
        Ok((marker, open, close))
    }

    fn named_backref(&mut self, backslash: usize) -> Parse<Id> {
        for (prefix, opener, closer) in [
            ("k<", '<', '>'),
            ("k'", '\'', '\''),
            ("k{", '{', '}'),
            ("g{", '{', '}'),
        ] {
            if self.lx.is_str(prefix) {
                let (_, open, close) = self.escaped_sequence(opener, closer)?;
                return self.backref(backslash, open.end, close.start, close.end);
            }
        }
        syntax()
    }

    /// `\0`: a NUL before a backslash or at the end; else an octal escape,
    /// whose digits follow the 0.
    fn zero(&mut self, backslash: usize) -> Parse<Id> {
        if matches!(self.lx.look_ahead(1), Some('\\') | None) {
            self.lx.move_next();
            return self.escaped_char(backslash, 0);
        }
        self.lx.move_next();
        let mut v: u32 = 0;
        let mut digits = 0;
        while digits < 3 {
            let Some(d) = self.lx.current_char().and_then(|c| c.to_digit(8)) else {
                break;
            };
            if v * 8 + d > 0xff {
                break;
            }
            v = v * 8 + d;
            self.lx.move_next();
            digits += 1;
        }
        if digits == 0 {
            return syntax();
        }
        self.escaped_char(backslash, v)
    }

    /// `\1`, and as many more digits as name a group opened before it.
    fn numeric_backref(&mut self, backslash: usize) -> Parse<Id> {
        let first = self.current()?;
        let mut last = first;
        let mut n = first.ch.to_digit(10).unwrap_or(0) as usize;
        loop {
            self.lx.move_next();
            let Some(c) = self.lx.current() else { break };
            let Some(d) = c.ch.to_digit(10) else { break };
            let next = n.saturating_mul(10).saturating_add(d as usize);
            if next >= self.groups {
                break;
            }
            n = next;
            last = c;
        }
        self.backref(backslash, first.start, last.end, last.end)
    }

    fn boundary(&mut self, backslash: usize) -> Parse<Id> {
        if self.lx.is_str("b{") {
            let (_, _, closer) = self.escaped_sequence('{', '}')?;
            return self.add(
                Kind::Boundary(Boundary::Grapheme),
                Span {
                    start: backslash,
                    end: closer.end,
                },
            );
        }
        let c = self.current()?;
        self.lx.move_next();
        self.add(
            Kind::Boundary(Boundary::of(c.ch)),
            Span {
                start: backslash,
                end: c.end,
            },
        )
    }

    fn hex_digits(&mut self, n: usize) -> Parse<u32> {
        let mut v = 0;
        for _ in 0..n {
            let Some(d) = self.lx.current_char().and_then(|c| c.to_digit(16)) else {
                return syntax();
            };
            v = v * 16 + d;
            self.lx.move_next();
        }
        Ok(v)
    }

    fn hex_escape(&mut self, backslash: usize) -> Parse<Id> {
        self.lx.move_next();
        if !self.lx.is('{') {
            let code = self.hex_digits(2)?;
            return self.escaped_char(backslash, code);
        }
        self.lx.move_next();
        let mut v: u64 = 0;
        let mut any = false;
        while let Some(d) = self.lx.current_char().and_then(|c| c.to_digit(16)) {
            v = v.saturating_mul(16).saturating_add(u64::from(d));
            any = true;
            self.lx.move_next();
        }
        if !any || !self.lx.is('}') || v > 0x10ffff {
            return syntax();
        }
        self.lx.move_next();
        self.escaped_char(backslash, v as u32)
    }

    fn control(&mut self, backslash: usize) -> Parse<Id> {
        self.lx.move_next();
        let Some(c) = self.lx.current_char() else {
            return syntax();
        };
        self.lx.move_next();
        self.escaped_char(backslash, 0x40 ^ (c as u32))
    }

    // ---- classes

    fn class(&mut self) -> Parse<Id> {
        let free_spacing = self.lx.free_spacing;
        self.lx.set_free_spacing(false);
        let open = self.current()?.start;
        self.lx.move_next();
        let negated = self.lx.is('^');
        if negated {
            self.lx.move_next();
        }
        let contents = self.class_intersection()?;
        if !self.lx.is(']') {
            return syntax();
        }
        self.lx.move_next();
        self.lx.set_free_spacing(free_spacing);
        let end = self.lx.start_index();
        self.add(Kind::Class { negated, contents }, Span { start: open, end })
    }

    fn class_intersection(&mut self) -> Parse<Id> {
        let flags = self.flags;
        let mut parts = vec![self.class_union(true)?];
        while self.lx.is_str("&&") {
            self.lx.skip(2);
            parts.push(self.class_union(false)?);
        }
        if parts.len() == 1 {
            return Ok(parts[0]);
        }
        let span = self
            .span(parts[0])
            .to(self.span(parts[parts.len() - 1]).end);
        self.add_with(Kind::Intersection(parts), span, flags)
    }

    fn class_union(&mut self, at_beginning: bool) -> Parse<Id> {
        let flags = self.flags;
        let mut items = Vec::new();
        let mut first = at_beginning;
        while let Some(item) = self.class_element(first)? {
            items.push(item);
            first = false;
        }
        match items.len() {
            0 => {
                let at = self.lx.start_index();
                self.add_with(Kind::Union(items), Span { start: at, end: at }, flags)
            }
            1 => Ok(items[0]),
            n => {
                let span = self.span(items[0]).to(self.span(items[n - 1]).end);
                self.add_with(Kind::Union(items), span, flags)
            }
        }
    }

    fn class_element(&mut self, at_beginning: bool) -> Parse<Option<Id>> {
        if self.lx.is_str("[:")
            && let Some(posix) = self.posix()?
        {
            return Ok(Some(posix));
        }
        if self.lx.quoting && !self.lx.at_end() {
            return self.read_character().map(Some);
        }
        if self.lx.at_end() || self.lx.is_str("&&") {
            return Ok(None);
        }
        let start = self.current()?;
        match start.ch {
            '\\' => {
                let escape = self.escape()?;
                match self.kind_of(escape) {
                    Kind::Character { .. } => self.class_range(escape).map(Some),
                    Kind::Escaped { .. } | Kind::Misc => Ok(Some(escape)),
                    _ => syntax(),
                }
            }
            ']' if !at_beginning => Ok(None),
            _ => {
                self.lx.move_next();
                let c = self.character(start)?;
                self.class_range(c).map(Some)
            }
        }
    }

    fn posix(&mut self) -> Parse<Option<Id>> {
        let open = self.current()?.start;
        let negated = self.lx.look_ahead(2) == Some('^');
        for name in POSIX_CLASSES {
            let pattern = format!("[:{}{name}:]", if negated { "^" } else { "" });
            if self.lx.is_str(&pattern) {
                self.lx.skip(pattern.chars().count());
                let end = self.current()?.start;
                return self.add(Kind::Posix, Span { start: open, end }).map(Some);
            }
        }
        Ok(None)
    }

    /// The character `lo`, or the range it starts.
    fn class_range(&mut self, lo: Id) -> Parse<Id> {
        if !self.lx.is('-') || self.lx.quoting {
            return Ok(lo);
        }
        let hi = match self.lx.look_ahead(1) {
            None | Some(']') => return Ok(lo),
            Some('\\') => {
                self.lx.move_next();
                let escape = self.escape()?;
                if !matches!(self.kind_of(escape), Kind::Character { .. }) {
                    return syntax();
                }
                escape
            }
            Some(_) => {
                self.lx.move_next();
                let c = self.current()?;
                self.lx.move_next();
                self.character(c)?
            }
        };
        let code = |p: &Parser, id: Id| match p.trees[id].kind {
            Kind::Character { code, .. } => code,
            _ => 0,
        };
        if code(self, lo) > code(self, hi) {
            return syntax();
        }
        let span = self.span(lo).to(self.span(hi).end);
        self.add(Kind::Range { lo, hi }, span)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid(p: &str) -> bool {
        !matches!(parse(p, false, Flags::default()), Outcome::Invalid(_))
    }

    #[test]
    fn errors_follow_the_shared_parser() {
        for ok in [
            "a{2}{3}",
            "^*a",
            r"\((?:[^()]|(?R))*\)",
            "(?i)a",
            "(?U)a",
            "(?d)a",
            r"\p{L}",
            r"\X\R",
            r"a\Kb",
            r"\h\v\H\V",
            r"(a)\g{1}",
            r"(?<n>a)\k<n>",
            r"(?<n>a)\k{n}",
            "(?P<n>a)(?P=n)",
            "(?'n'a)b",
            r"\x41",
            r"\x{41}",
            r"\cA",
            r"\N{U+41}",
            r"\0",
            r"\012",
            r"\01",
            r"[\R]",
            "[]a]",
            "[^]]",
            "[[:alpha:]]",
            "[[:foo:]]",
            "[a&&b]",
            r"\Qa.b\E",
            "a{,3}",
            "a{3,2}",
            "a{",
            "{",
            "x{1a",
            "a{1,2",
            "(a)?(?(1)b|c)",
            "(?(?=a)ab|c)",
            "(?<n>a)?(?(<n>)b|c)",
            r"\y",
            "(?<n>a)(?<n>b)",
            "a*+",
            "(?>a)",
            "(?=a)*",
            r"\b+",
            r"\b{wb}",
            "[a-]",
            "[-a]",
            r"[\d-z]",
        ] {
            assert!(valid(ok), "{ok}");
        }
        for bad in [
            "a(",
            "a)",
            "*a",
            "a**",
            "(a)(?1)",
            "(?<n>a)(?&n)",
            "(?|(a)|(b))",
            "a(?#comment)b",
            "(*UTF8)a",
            "(?J)a",
            "(?^)a",
            r"\pL",
            r"(a)\g1",
            r"(a)\k",
            r"\x4",
            r"\xZZ",
            r"\u41",
            r"a\N",
            r"\0a",
            r"[\0-\x1f]",
            r"(a)[\1]",
            r"[\b]",
            r"[a-\d]",
            "[z-a]",
            "[]",
            r"a\E",
            r"\Qa.b",
            "(a)?(?(1)b|c|d)",
            "(?<>a)",
            "a\\",
            "a+?+",
            "a|*",
            "(?:a",
            "a[",
            r"\x{110000}",
            r"[a-\w]",
        ] {
            assert!(!valid(bad), "{bad}");
        }
    }

    #[test]
    fn php_string_escapes_come_first() {
        // "\x28" is a parenthesis to PHP, before the pattern is read.
        assert!(matches!(
            parse(r"a\x28", true, Flags::default()),
            Outcome::Invalid(_)
        ));
        assert!(!matches!(
            parse(r"a\x28", false, Flags::default()),
            Outcome::Invalid(_)
        ));
        // '\\\\(' is an escaped backslash, then a parenthesis.
        assert!(matches!(
            parse(r"a\\\\(", false, Flags::default()),
            Outcome::Invalid(6)
        ));
    }

    #[test]
    fn free_spacing_skips_whitespace_and_comments() {
        let Outcome::Parsed(r) = parse("a b # c(", false, modifier_flags("x")) else {
            panic!("free-spacing pattern should parse");
        };
        assert!(matches!(r.kind(r.root), Kind::Sequence(items) if items.len() == 2));
    }

    #[test]
    fn deep_nesting_is_not_analyzed() {
        let p = format!("{}a{}", "(".repeat(1000), ")".repeat(1000));
        assert!(matches!(
            parse(&p, false, Flags::default()),
            Outcome::TooComplex
        ));
    }
}
