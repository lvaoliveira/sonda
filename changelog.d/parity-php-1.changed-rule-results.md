- `php/unreachable-code` no longer reports code after `exit` or `die`, as
  SonarQube doesn't, and now reports code after an `if`/`else` or a
  `switch` with a `default` whose every path returns or throws.
- `php/collapsible-if` reports the inner `if`, as SonarQube does, and no
  longer misses an outer `if` with a comment in it.
- `php/redundant-bool-literal` also reports `!true` and a boolean literal
  in `&&`, `||`, `and` and `or`.
- `php/empty-function` reports empty constructors too, but not a method
  with a comment above it or a method of an abstract class.
- `php/method-name-underscore` (off by default) follows SonarQube's name
  format on functions and methods: a PascalCase name is reported too, and
  `test_` names are no longer left alone.
