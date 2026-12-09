- 28 more PHP rules match SonarQube's, 119 of its 232 in all
  ([ADR-0039](docs/adr/0039-php-parity-3.md)): unused private fields and
  methods, dead stores, parameters overwritten before they're read, a
  `for` counter changed in the loop, functions mixing `return $x;` and
  `return;`, constant conditions, `define()` of a constant already defined,
  `count($a) < 0`, `$a == null && $a->b`, an array key stored twice, too
  deep inheritance; `catch`es a previous one already covers, a class and
  its subclass in one `catch`, catching or throwing what isn't
  `Throwable`; calls to the file's functions with the wrong number of
  arguments or swapped ones, `&$a` passed at the call, the unused result
  of `strlen()` and the like, the used result of `var_dump()` and the
  file's functions that return nothing, statements that do nothing,
  hardcoded URIs, reflection past visibility; a `}` after the last
  statement, an `if` on the line of the previous `}`, and unbraced bodies
  indented misleadingly. Each was settled on SonarQube's own findings, on
  probe files and on Slim, Monolog, Composer and WordPress.
