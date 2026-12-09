# ADR-0040: SonarQube parity for PHP, fourth batch: regular expressions

- Status: **accepted**
- Date: 2026-12-09

## Context

[ADR-0039](0039-php-parity-3.md) brought PHP to 119 of SonarQube 26.7's 232
PHP rules. Next come its 25 rules on regular expressions: the patterns of
`preg_match()`, `preg_replace()` and the other `preg_*` functions. Python,
Java and JavaScript have similar rules in sonda, built on `crate::regex`
and the shared analyses of `regex_checks` (ADR-0013). Those analyses are
sonda's own, written against each language's SonarQube findings. Measured on
PHP probes, SonarQube's PHP analyzer differs from them on many details:
which elements count as matching the empty string, when a group is
"useless", how duplicates in a class are counted, what a reluctant
quantifier may be followed by. Its PHP checks run on the regex parser,
automaton and checks that SonarSource shares across its analyzers, set up
for PCRE.

## Decision

Port what those PHP checks rely on, and build the rules on the port rather
than on `regex_checks`.

### Reading the pattern

`crate::regex::pcre` reads a pattern the way SonarQube's PHP analyzer does:

- The pattern is the call's first argument, or its `pattern:` argument. It
  must be a single-quoted string, a double-quoted one without
  interpolation, or a variable assigned exactly once in its function (or
  the file, outside functions), to one of those. `.=` counts as an
  assignment, so a pattern built that way isn't read; neither is a heredoc,
  a nowdoc, a constant or a concatenation.
- The literal is trimmed. Its first character is the delimiter unless it's
  a letter, a digit or a line break, and the matching closing delimiter
  (`)`, `]`, `}` and `>` for brackets) must appear later. The source is
  what lies between the first character and the last closing delimiter.
  The modifiers after it set flags: `i`, `m`, `s`, `x`, and `u` makes `\w`,
  `\d` and `\s` Unicode-aware.
- PHP's string escapes are decoded first: `\\` and `\'` in single quotes;
  `\n`, `\x41`, `\101`, `\u{41}` and the like in double quotes.
- The parser follows SonarSource's in its PCRE setting. `(?R)` is the only
  recursion; `(?1)` and `(?&name)` are syntax errors to it, and so are
  `\pL` (it wants `\p{L}`), `\g1` and `(*UTF8)`. Conditionals, atomic
  groups, possessive quantifiers, POSIX classes, `\Q...\E`, `\K`, `\R`,
  `\X` and the Perl, Python and .NET group syntaxes all parse. A `{` that
  doesn't start a quantifier is a literal. The parse stops at the first
  error; S5856 reports that one, where it happened.
- A pattern nested more than 200 deep, or with more than 20,000 elements,
  isn't analyzed.

### The automaton

`pcre::automaton` turns the parsed pattern into SonarSource's automaton:
each element is a state linked to what follows it, with states for the
ends of repetitions, groups, conditionals and lookarounds. On it are the
checks several rules share: whether one part of the pattern matches
everything another does (S5855, S5994, S6002), whether two parts can match
the same input (S6002), and what can be reached with or without consuming
input (S5996, S6019). `pcre::charset` is their model of the characters an
element matches: exact for characters, ranges, `.` and ASCII `\d \w \s`;
anything else, such as `\h` or `\p{L}`, marks the set as holding unknown
characters, and each check gives its default answer for those. The checks
keep SonarSource's caches of 5,000 entries, and past 2,000 recursive steps
give their neutral answer.

### Measuring

As in ADR-0039: probe files with every PHP rule active, then Slim 4.14.0,
Monolog 3.9.0, Composer 2.8.4 and WordPress 6.7.1. What SonarQube does that
its rules' descriptions don't say:

- An issue about part of a pattern is reported once per file, however
  many calls use the pattern (through a variable, say). Issues about a
  call (S5867's missing `u`, S5361, S6328, S6393) and S5843 and S6326 are
  reported per call.
- Issues are reported where the element is in the literal, on its own
  line in a multi-line pattern. S5843 is reported on the opening quote,
  S5361 on the function name, S6328 on the replacement.
- S5842 reports any repeated element that can match the empty string,
  whatever the quantifier: `(a*)?`, `^*`, `\b+`, `(?=a)*`. It doesn't look
  inside repetitions.
- S5850 needs the anchored alternatives to be sequences: `^a|b$` is
  reported, `^|a` isn't. Flag groups like `(?i)` are skipped.
- S5867 reports an `a-z` or `A-Z` range even with the `u` modifier: one
  range on itself, several on the whole pattern. `\w`, `\s`, their
  negations and `\p{Alpha}` and the like are reported on the call, unless
  the pattern has the `u` modifier or a `(?U)` group. `\d` and `[0-9]`
  never are.
- S5868 reports a class holding a character written as such followed by a
  combining mark. A mark written as an escape doesn't count, and neither
  does a character outside the Basic Multilingual Plane, which Java sees
  as an escape.
- S5869 reports a class once, `[a-zA-Z]` with the `i` modifier too.
- S6001 reports a reference to a group that doesn't exist (`\g{-1}`), that
  comes later, or that is in another alternative. A repetition that holds
  no such reference makes the walk forget the ones found before it, as
  SonarSource's does.
- S6323 reports an empty alternative unless it's the first or last one in
  a group that isn't quantified; a group whose first and last alternatives
  are both empty is reported once more.
- S6328 reads `$n`, `${n}` and `\n` in `preg_replace()`'s replacement, a
  literal or a variable assigned once; `$0` and `$01` aren't references.
- S6331 reports any empty group, `(?i:)` too. S6395 reports a
  non-capturing group that isn't quantified and doesn't hold an
  alternation, `(?i:a)` included.
- S6353 reports `[0-9a-zA-Z_]` (written in any order), `[0-9]`, `[\w\W]`,
  `[\d\D]` and, under `s`, `[\s\S]`; and the quantifiers `{0,1}`, `{0,}`,
  `{1,}` and `{n,n}`.
- S6393 reports a pattern without delimiters, or without the closing one,
  on each call; `'\\d+'` has a backslash for delimiter and isn't.
- S6397 reports `[ ]`, `[-]`, `[\/]` and `[é]`, but not a class of `\`,
  `^`, `$`, `*`, `+`, `?`, `.`, `|`, `(`, `{` or `[`.
- S5361 reports `preg_replace()` with a pattern of literal characters,
  whatever its modifiers, unless a `limit` other than a negative number is
  given.
- S5856 and S5867 aren't in SonarQube's default PHP profile, so their
  rules (`php/regex-invalid`, `php/regex-unicode-unaware`) are off by
  default.

### Building

The rules are `php_regex.rs`. One pass over the file finds every call,
parses each pattern literal once and runs all the checks; each rule's
filter picks its findings from that pass. Findings inside a pattern are
byte ranges of the file, not nodes, so the query engine gained
`Filter::FindRanges`: an issue on a range, which also keeps two findings
on one literal apart.

## Results

144 of SonarQube's 232 PHP rules exactly, 1 related, from 119; PHP has 171
rules. On the probes the 25 rules agree with SonarQube on all 254 of its
findings and add none. On Slim, Monolog, Composer and WordPress they agree
on every finding.

## Consequences

- Java's, Python's and JavaScript's regex rules could move to the same
  port where their analyzers use SonarSource's shared checks; those rules
  would then follow SonarQube more closely than `regex_checks` does now.
- SonarQube's S5852 and S8786 (catastrophic and polynomial backtracking)
  for PHP would need the rest of the shared checks, its ReDoS analysis.
- What remains of PHP's default profile is mostly security, PHPUnit and
  WordPress rules, and rules about other files' classes.
- The fifth batch, the security rules, is
  [ADR-0041](0041-php-parity-5.md).
