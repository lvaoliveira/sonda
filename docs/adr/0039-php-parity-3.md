# ADR-0039: SonarQube parity for PHP, third batch

- Status: **accepted**
- Date: 2026-12-09

## Context

[ADR-0038](0038-php-parity-2.md) brought PHP to 91 of SonarQube 26.7's 232
PHP rules. Of the default profile's syntactic rules, the next ones need
more than a node and its neighbours: a variable's liveness (dead stores,
parameters overwritten before they're read), a class's members (unused
private fields and methods), a type hierarchy (unreachable `catch`es,
throwing or catching what isn't `Throwable`, too deep inheritance), or the
file's own functions (calls with the wrong number of arguments, swapped
ones, the result of a function that returns nothing). Around them come
rules on statements that do nothing, results ignored, constant conditions,
and the layout of braces and unbraced bodies. Security, regular
expressions, PHPUnit, WordPress and `php.ini` rules stay for later batches.

## Decision

### Measuring

As in ADR-0037 and ADR-0038: probe files with every PHP rule active, then
Slim 4.14.0, Monolog 3.9.0 and Composer 2.8.4, and this time WordPress
6.7.1 too: most of the batch fires rarely on the first three. SonarPHP's
checks settled what the probes left open, and where the server (26.7)
disagreed with SonarPHP's current code, the server won.

What SonarQube does that its rules' descriptions don't say:

- S1854 (dead store) runs per function, closure and method, and skips one
  with a `try` anywhere in it, or a `compact()` of anything but string
  literals. It reports a write no path reads afterwards, of a variable
  read somewhere: not a parameter, a closure's captured variable, a
  `static`, a `global`, a superglobal, or a variable bound by reference
  (`$a = &$b`, `foreach ($a as &$v)`). A closure's `use (&$x)` doesn't
  make `$x` a reference: it only reads it. A variable in a call's argument
  counts as read, so `f($a = g())` is never dead. A `foreach`'s key and
  value are read as well as written. `list($a, $b) = ...` writes, and is
  reported once per dead variable. An initial `null`, `true`, `false`, `0`,
  `1`, `-1`, `0.0`, `''`, `""`, `[]` or `array()` is left alone, and so is
  code after a `return` only in that nothing after it reads.
- S1226 (parameter overwritten) reports the first assignment to a
  parameter (not by reference) that isn't live where the function starts,
  in closures too but not arrow functions; `list()` overwrites it without
  being reported itself.
- S1068 (unused private field) counts any `->name` or `::$name` in the
  class as a use of the property, whatever the object, and `::NAME` of the
  constant; `$this->$name` and `$this->{'name'}` aren't. Promoted
  constructor properties count, Doctrine's mapping annotations don't save
  a field, and traits, enums and anonymous classes aren't checked.
- S1144 (unused private method) counts any `->m()` in the class, and
  `X::m()` but not the first-class callable `self::m(...)`; a method named
  in any string literal of the class, or in an `@uses` tag, is used. A
  class whose `__call` calls `call_user_func`, or whose parents or traits
  declare a `__call`, is left alone. In an enum, protected methods count
  too.
- S1045, S5713, S5708, S5632 and S110 know the file's classes and
  interfaces, and of PHP's own only that `RuntimeException` extends
  `Exception`, which implements `Throwable`: not that
  `InvalidArgumentException` extends `LogicException`. A class declared
  elsewhere is unknown: never reported, and it ends a count of parents.
  An unknown class caught twice is a duplicate all the same.
- S930 and S2234 check calls to the file's functions (and, for S2234, the
  static methods of its classes), not PHP's; S3699 also knows PHP's
  functions that return nothing, and the file's methods called on
  `$this`, `self` or the class. SonarQube resolves functions across the
  project, sonda within the file: on WordPress that leaves out 7 of its
  findings, calls into other files.
- S905 (statement doing nothing) reports comparisons, arithmetic,
  concatenation, literals, closures, `-`, `+`, `!` and interpolated
  strings as statements, but not a bare constant or variable, nor
  anything in a file with inline HTML.
- S2201 knows 186 of PHP's functions that only return a result, `isset`
  and `empty` among them, and `array(...)`, as statements and in a `for`'s
  initialization or update.
- S6344 compares the `define()`s of one statement list (the file's, or a
  function's or method's body), not those in nested blocks.
- S4143 resets what it knows at any statement that reads the array, and
  at any jump; `$a['k']` and `$a["k"]` are different keys to it.
- S1109 takes inline HTML (`?> ... <?php`) as one token, on the line
  where it starts. S2681 and S3973 follow SonarPHP's column arithmetic,
  S3972 the order SonarPHP visits `if`s, `elseif`s and `else`s in.

### Building

The batch is `php_parity3.rs`: 28 rules, tree-sitter queries and filters
like the earlier batches. S1854 and S1226 need a variable's liveness, so
`php_liveness.rs` builds a control-flow graph of a function's own body:
statements and conditions as elements, each with the variables it reads
and writes, blocks for `if`, loops, `switch` (falling through), `break n`
and `continue n`, `return` and `throw`, and `try` with an edge to each
`catch` from the start and the end of its body. It gives up on `goto` and
past 200 levels of nesting, and then the two rules say nothing. Liveness
is the usual backward fixed point. A file's classes, functions and their
methods are computed once per file; the walks use a cursor over named
nodes, so WordPress scans in 6.4 s, 0.3 s more than before. A test checks
1,000 nested `if`s and `for`s.

## Results

119 of SonarQube's 232 PHP rules exactly, 1 related, from 91; PHP has 146
rules. On the probes every rule agrees on every line. On Slim, Monolog,
Composer and WordPress the new rules agree with SonarQube on every finding
but the 7 calls into other files above.

## Consequences

- What remains of PHP's default profile is mostly security, regular
  expressions, PHPUnit and WordPress, and rules about other files'
  classes.
- S930, S2234, S3699 and the hierarchy rules would gain from the
  project's functions and classes, like S1172, S1185, S2166 and S3984.
- The control-flow graph can serve other flow rules of PHP's, such as
  SonarQube's S2259 or S3516.
- The fourth batch, the regular expression rules, is
  [ADR-0040](0040-php-parity-4.md).
