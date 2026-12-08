# ADR-0036: SonarQube parity for Go and Ruby

- Status: **accepted**
- Date: 2026-12-08

## Context

Go, PHP and Ruby shipped in 0.4.0 without a SonarQube rule list to measure
against ([ADR-0031](0031-go.md), [ADR-0032](0032-php.md),
[ADR-0033](0033-ruby.md)), so their rules carried no SonarQube key. The
SonarQube 26.7 server the other languages are measured on
([ADR-0007](0007-sonarqube-rule-parity.md)) has all three analyzers:
36 Go rules, 232 PHP and 42 Ruby, none of them taint analysis. With
`scripts/sonar_parity.py` given the three languages, sonda covered 7 of
Go's, 13 of PHP's and 8 of Ruby's, all through the `common/` rules.

Go's and Ruby's analyzers are built on one SonarSource library, SLang, so
the two lists are nearly the same rules under the same keys: empty blocks,
nesting depth, duplicated strings and branches, identical functions,
naming, and so on. PHP's analyzer is its own, and five times larger.

## Decision

Go and Ruby first, as one batch; PHP in batches of its own after.

### Measuring

Every behavior comes from SonarQube, not from the rules' descriptions. A
quality profile with every Go and Ruby rule active (`sonda-calibrate-all`)
scans probe files that vary each rule's pattern, in four rounds, and then
four projects (cobra, gin, rack and sinatra, 377 files) are compared with
`scripts/sonar_compare.py` rule by rule. A rule is `exact` once it agrees
with SonarQube on every probe line and every line of the four projects;
otherwise `related`, with the difference said in its description.

What the probes settled that no description says, among others:

- S108 (empty block) leaves out a loop that waits (`for x < 10 {}`, Ruby's
  `while` and `until`), a Ruby block, and an empty `rescue` ending a method
  rather than an explicit `begin`.
- S126 (`else if` without `else`) leaves out a chain whose branches all end
  with a jump: what follows it is its `else`.
- S1151 counts a case's lines from its label, at most 6 in Go and 15 in
  Ruby; S134 nests at most 4 in Go and 3 in Ruby, a Go function literal not
  starting the count over.
- S1192 (duplicated string) skips strings of five characters or fewer,
  single words, and in Go a `printf`-style call's format; it counts a Ruby
  regular expression, whose `\/` is one character.
- S1314 (octal) spares a single digit and three (a file mode, `0644`).
- S1871 skips branches of one statement; S3923 needs a final `else`.
- S4144 compares parameters too, and leaves out a Ruby method defined under
  a condition.
- S1172 (unused parameter) only looks at Ruby's private methods, and counts
  `_`-prefixed parameters too; S1481 counts a reassignment as a use.
- S2757 (`=+`) in Ruby is only `=!`: `=+ 1` is the number `+1` there.

### Building

Each rule is written once, over both grammars (`rules/catalog/slang_rules.rs`),
and declared once per language with that language's SonarQube defaults
(`slang.rs`, generated from a short table so the two stay alike). Rules off
in SonarQube's default profile for a language are off here.

`Node::parent()` searches down from the root, so a rule asking every node
for its ancestors costs the square of the file's depth: the first version
ran past the per-file timeout at 2,000 nested levels. The rules that need a
node's context (its parent, its depth, the switch or function around it)
now get it from one walk of the file with a tree cursor, shared through
`js_index::memo` (opened for Go and Ruby files as it is for JavaScript's),
and branches are compared by a hash of their code built once per node, not
by their tokens again at every level. A test analyzes 2,000 nested levels
of each language within the deadline.

### Existing rules

The rules from ADR-0031 and ADR-0033 get the key they correspond to.
`exact` where they agree with SonarQube; `related` where they differ on
purpose, kept as they are:

- `go/identical-operands` allows `x != x`, Go's NaN test (S1764).
- `go/empty-function` leaves out `init`, `main`, methods and function
  literals (S1186).
- `go/unreachable-code` and `ruby/unreachable-code` report the dead code,
  where SonarQube reports the jump before it (S1763).
- `go/duplicate-case` reports one value of a case list repeated
  (`case 2, 1:` after `case 1:`), which SonarQube doesn't (S1862).
- `ruby/hardcoded-credentials` also reports hash keys and constants (S2068).

Three change their results: `ruby/empty-method` is on by default, as
SonarQube's profile has S1186; `ruby/method-name-camelcase` follows
SonarQube's format whole (`def Integer`, `def self.Setup` are reported too);
`ruby/collapsible-if` merges an `unless`, a modifier `if` and an `elsif`
too.

S1451 (license header) and Ruby's parser failure are `related`: SonarQube
reports every file against a header format it's given, and its parser
recovers from an error at another line than tree-sitter's.

## Results

Go: 32 of 36 exact, 4 related. Ruby: 38 of 42 exact, 4 related. On the
four projects, every finding of an `exact` rule is one of SonarQube's, and
SonarQube has none they miss; rack's 199 findings of rules sonda has are
all matched, sinatra's 269 of 270 (the one left is S1451's header format).

Cost: 2.8% of the analysis of the four projects' Go and Ruby files, from
9% before the whole-file rules shared one walk.

## Consequences

- Go and Ruby are measured, with rows in `docs/sonar-parity/`; PHP is
  measured too (13 of 232) and comes next ([ADR-0037](0037-php-parity.md)).
- What remains different on the four projects is in the `common/` rules,
  which this doesn't change: `common/function-length` uses one threshold
  (80 lines) where SonarQube's S138 is 120 in Go and 100 in Ruby, and is on
  by default where SonarQube's profile has it off; `common/line-length` the
  same for S103; and `common/cognitive-complexity` doesn't count a Go
  function literal into the function around it as SonarQube does. A
  common rule's threshold and default per language would need settings per
  language that sonda doesn't have yet.
- The Ruby taint rules ([ADR-0027](0027-taint-analysis.md)) run past the
  per-file timeout on code nested 600 levels deep, as measured for this
  ADR; that is theirs to fix, not changed here.
