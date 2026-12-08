# ADR-0037: SonarQube parity for PHP, first batch

- Status: **accepted**
- Date: 2026-12-08

## Context

[ADR-0036](0036-go-ruby-parity.md) measured Go and Ruby against SonarQube
26.7 and left PHP for after: 13 of the 232 rules of SonarQube's PHP analyzer
covered, all through `common/` rules. PHP's analyzer isn't SLang, but many
of its rules are SLang's under the same keys (empty blocks, nesting, long
cases, duplicated strings and branches, identical functions), and the rest
of its everyday list is naming, unused parameters and locals, and small
syntax rules. Its security rules, regular expression rules, PHPUnit,
WordPress and `php.ini` rules are for later batches.

## Decision

### Measuring

The same way as ADR-0036: a profile with every PHP rule active scans probe
files, five rounds of them, and then three projects, Slim 4.14.0, Monolog
3.9.0 and Composer 2.8.4 (473 files), are compared rule by rule with
`scripts/sonar_compare.py`. Where the probes and the projects didn't settle
a behavior, SonarPHP's source did (its checks are source-available).

What SonarQube does that its rules' descriptions don't say:

- S1192 (duplicated string) counts strings of five characters and more,
  but not a word with `.:,|-` in it (`'a.b.c'`, `'user-id'`, starting with
  a letter), HTML (`'</table>'`, `'<br/>x'`, the start or end of a tag),
  an array's key or index, a translation function's arguments (`__()`,
  `esc_html__()`...), or any string in a PHPUnit test class. SonarPHP's
  pattern for the allowed strings is used as is, which is why sonda-core
  now depends on the `regex` crate directly (it was in the tree already,
  through tree-sitter).
- S1172 (unused parameter) checks functions, methods and closures, not
  arrow functions; not a magic method (a constructor is checked), a
  Magento plugin method, a non-private method of an abstract class, or a
  method that overrides one. SonarQube resolves overriding across the
  project; sonda within the file, and treats a parent it can't see as one
  that may declare the method, so it reports less: 9 of SonarQube's 35 on
  the three projects are missed this way, and 2 are SonarQube's false
  positives (a parameter named `$http_response_header`, which it takes for
  PHP's predefined variable).
- S1481 (unused local) reports a variable written and never read, at its
  first write (`+=` writes; `$$name` reads `$name`), but not a `foreach`
  value when there is a key, nor a variable a closure captures by
  reference (`use (&$x)`), which is the caller's.
- S4144 (identical functions) compares methods within their class and
  functions within the file, by the number of parameters, the return type
  and the body, not the parameters' names or types; an accessor (`getX`,
  `isX`, `setX`) of one statement counts.
- S1871 (duplicated branch) drops a case's final `break`, and needs more
  than one line of code; but when every branch is the same and none surely
  runs (no `else` or `default`, or a case that falls through), it reports
  them all.
- S1151 counts a case's lines of code, at most 10; S126 exempts a chain
  whose branches each hold a `return`, `break`, `continue` or `throw`,
  looking into loops and switches but not into an `if` that may not take
  it; S122 counts a closure's statements apart from the line around it.
- S1313 (hardcoded IP) reports an address a string starts with, or a URL's
  host (`'1.0.0.0-dev'`, `'https://8.8.8.8/x'`), not one in the middle of
  text.
- S1488 (variable returned right after it's assigned) leaves out
  `$x = trim($x); return $x;`, a destructuring, and code outside functions.
- S1186 (empty function) reports constructors too, not a method with a
  comment above it, nor an abstract class's.
- S1763 (unreachable code) doesn't treat `exit` as a jump, but does an
  `if`/`else` or a `switch` with a `default` whose every path jumps.

### Building

The rules PHP shares with Go and Ruby are the same filters
(`slang_rules.rs`), each language's differences under a `Flavor`, declared
for PHP in `slang.rs` (still generated from one table). PHP's own rules are
in `php_parity.rs`, and the existing ones in `php.rs` get their keys. The
file-wide walk and its memo (`js_index::memo_scope`) are opened for PHP
files as for Go's and Ruby's. A test analyzes 2,000 nested `if`s and 500
nested closures in time: it caught S1488 asking each block for its
ancestors, which cost the cube of the depth, and climbing ancestors is now
left to the rare node that needs it.

### Existing rules

They keep their ids. Their results change where SonarQube's do:
`php/unreachable-code`, `php/collapsible-if` (it now reports the inner
`if`), `php/redundant-bool-literal` (also `!true` and `$a || false`),
`php/empty-function` and `php/method-name-underscore` (SonarQube's format,
`^[a-z][a-zA-Z0-9]*$`, on functions and methods). That last one stays off by
default, though SonarQube's profile has S100: WordPress and CodeIgniter name
methods in snake_case on purpose ([ADR-0032](0032-php.md)). For the same
reason the new `php/class-name` (S101) and `php/field-name` (S116) are off
by default: on WordPress 6.7.1 they gave 506 and 1,256 findings, all of them
its convention (`Core_Upgrader`, `$post_type`). Local, parameter and
constant names stay on; there they find names like `$URI` and `$A` in the
libraries WordPress bundles. The whole batch adds nothing measurable to a
WordPress scan: 6.1 s, as before.

`php/parse-failure` (S2260) and `php/missing-license-header` (S1451,
`related`: SonarQube checks a header format it's given) join the
structural rules, off by default, as for Go and Ruby.

## Results

54 of SonarQube's 232 PHP rules exactly, 1 related, from 13. On the
probes every rule agrees on every line. On the three projects the PHP
rules with SonarQube keys agree on 1,030 findings, with no finding of
sonda's that SonarQube doesn't have; the misses are the 11 S1172 above.

## Consequences

- PHP's everyday code smells are measured against SonarQube; what remains
  of its list is security (some of which the taint rules cover without a
  key), regular expressions, PHPUnit, WordPress, `php.ini`, and rules that
  need types.
- S1172 would need the project's classes to resolve overriding across
  files, as the taint analysis already lists them for its project pass.
- The second batch, declarations, control flow and PSR's formatting, is
  [ADR-0038](0038-php-parity-2.md).
