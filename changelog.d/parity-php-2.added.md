- 37 more PHP rules match SonarQube's, 91 of its 232 in all
  ([ADR-0038](docs/adr/0038-php-parity-2.md)): modifiers out of order,
  methods without a visibility, `var`, several properties in one
  statement, PHP 4 constructors and calls to them, parameters with a
  default before those without, classes named like exceptions that aren't,
  too many methods, returns or nested functions; cases falling through, a
  `default` in the middle, redundant `return;`, `continue` and `goto`,
  loops that run once at most, `for` loops moving the wrong way or written
  as `while`s, nested ternaries, `if`/`else` returning `true` and `false`,
  `count($a) == 0`, `catch`es that only rethrow, generic exceptions thrown,
  exceptions and other objects created and dropped, `$i = $i++`, `$this` in
  a static method, a `foreach` reference not unset; empty statements,
  `$$name`, `$HTTP_GET_VARS`, `goto`, `require` instead of `require_once`,
  parentheses around `echo` and `return`'s operand, upper case keywords,
  `<?` and a closing `?>`. Each was settled on SonarQube's own findings, on
  probe files and on Slim, Monolog and Composer.
