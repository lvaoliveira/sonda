- `php/unreachable-code` reports every dead block after a jump, not only
  the first, no longer reports code after a label, and also reports a
  `for`'s update or a `do`'s condition that the body never gets to, as
  SonarQube does. It now looks into `case`s and the `:` syntax too.
- `php/unused-local-variable` no longer skips a function that `include`s
  a file, as SonarQube doesn't.
- `php/missing-braces` no longer reports `while ($busy);`, which
  `php/empty-statement` now does, and `php/statements-on-one-line` doesn't
  count empty statements, nor a closure's statements past its first line.
