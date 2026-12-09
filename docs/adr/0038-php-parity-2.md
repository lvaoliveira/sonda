# ADR-0038: SonarQube parity for PHP, second batch

- Status: **accepted**
- Date: 2026-12-08

## Context

[ADR-0037](0037-php-parity.md) brought PHP to 54 of SonarQube 26.7's 232 PHP
rules. Of the rest, the default profile's syntactic rules that need nothing
beyond the file come next: declarations (modifiers, visibility, PHP 4
constructors, exceptions' names), control flow (fall-through, redundant
jumps, loops that run once, nested ternaries), constructs PHP deprecated or
removed, and PSR's tags and keyword case. Security, regular expressions,
PHPUnit, WordPress and `php.ini` rules stay for later batches, as do the
rules that need a project's types (S4833, S5632, S5708).

## Decision

### Measuring

The same way as ADR-0037: probe files, scanned with every PHP rule active,
then Slim 4.14.0, Monolog 3.9.0 and Composer 2.8.4. SonarPHP's checks
settled what the probes left open.

What SonarQube does that its rules' descriptions don't say:

- S128 (fall-through) counts a case as ended by any `break`, `continue`,
  `return`, `throw`, `goto` or `exit` anywhere in it, not only on every
  path, and by any comment before the next case, whatever it says. A case
  of only `;` falls through.
- S3626 (redundant jump) reports a `return;`, `continue` or `goto` whose
  target is where control would go without it: the end of the function
  (the last `return;` too), the end of the loop's body, the next statement.
  `continue 2` from a `switch` is the loop's. A `return` with a value, one
  directly in a `case`, and any jump in a `try` are left alone.
- S1751 (loop that runs once) needs a jump of the loop's own (no other
  loop or `switch` closer to it), and no path back to the condition. `for
  (;;)` counts, `while (true)` and `foreach` don't, and `exit` isn't a
  jump.
- S3358 (nested ternary) reports once per outermost ternary, not inside
  closures, and not `$a ?: $b ?: $c`.
- S1155 (`count()` for emptiness) checks `== 0`, `> 0`, `< 1`, `>= 1` and
  their mirror images, of an array: a superglobal, an `array` or `?array`
  parameter, or a variable the function indexes. A condition that tests
  `empty()` of it as well is left alone.
- S1781 (keyword case) reports `TRUE`, `NULL` and keywords anywhere,
  `define('X', TRUE)` included, and a keyword used as a function's name
  (`ISSET($a)`).
- S6600 (parentheses around a construct) covers `echo`, `print`,
  `include`, `require`, `clone`, `return`, `throw`, `yield`, `break`,
  `continue` and `case`, not `exit`. For the first five, `echo ($a) && $b`
  counts, but not with arithmetic or `.`.
- S112 (generic exception) is about the global `Exception`,
  `RuntimeException` and `ErrorException`: `\Exception`, `Exception`
  outside a namespace or imported with `use`. S3984 (exception created
  and dropped) knows only `Exception` and `RuntimeException` among PHP's
  classes, and the file's classes extending them.
- S2166 (class named like an exception) reports only a class whose parents
  are all known and none is an exception: one extending nothing, or
  extending the file's classes that extend nothing.
- S1448 (too many methods) leaves out a class of getters and setters only,
  and a Doctrine entity; S2004 (nested functions) doesn't count closures;
  S1142 (returns) counts each closure apart; S2014 (`$this` in a static
  method) is fine in a closure that isn't static.
- S4824 (`foreach` reference) reports the reference when the variable is
  used after the loop before any `unset()` of it, another loop's `as &$v`
  included.
- S1185 (method only calling its parent's) needs the parent's method to
  have the same visibility and parameters. SonarQube looks the parent up
  in the project; sonda only in the file, so it reports only when the file
  shows the parent's method: a parent it can't see may differ (Composer's
  alias packages narrow their constructor's parameter types), and
  SonarQube reports such a method only when it can't see the parent either.
  On the three projects this leaves out 1 finding of SonarQube's, in
  Monolog.

### Building

The batch is `php_parity2.rs`: 37 rules, each a tree-sitter query and a
filter, like batch 1's. Flow-sensitive rules (S3626, S1751, the `for`
update S1763 finds dead) follow the code's structure without a control
flow graph: where a statement goes after it, and whether a body runs to its
end. Their walks use explicit stacks, and a loop's body is scanned for
jumps only when it never runs to its end, so deep nesting stays linear; a
test checks it on 1,000 nested loops and ternaries.

### Existing rules

Their results move closer to SonarQube's:

- `php/unreachable-code` (S1763) reports every dead block, not only the
  first: after a jump inside dead code, the next statement starts another.
  Code after a label is reachable again (a `goto` can get there), and a
  `for`'s update or a `do`'s condition is dead when the body never gets to
  its end. It now looks into `case`s and the alternative `:` syntax too.
- `php/unused-local-variable` (S1481) no longer gives up on a function
  that `include`s a file: SonarQube doesn't (S1172 still does for
  parameters).
- `php/missing-braces` (S121) leaves `while ($busy);` to
  `php/empty-statement` (S1116), and `php/statements-on-one-line` (S122)
  doesn't count empty statements, nor a closure's statements past its
  first line.

## Results

91 of SonarQube's 232 PHP rules exactly, 1 related, from 54; PHP has 118
rules. On the probes every rule agrees on every line. On the three projects
the new rules agree with SonarQube on every finding but S1185's above.
WordPress 6.7.1 scans in 5.9 s, as before.

## Consequences

- What remains of PHP's default profile is mostly security, regular
  expressions, PHPUnit and WordPress, and rules that need the project's
  classes.
- S1172, S1185, S2166 and S3984 would all gain from the project's classes,
  as the taint analysis already lists them for its project pass.
- The third batch, liveness, class members, exception hierarchies, calls
  to the file's functions and the layout of braces, is
  [ADR-0039](0039-php-parity-3.md).
