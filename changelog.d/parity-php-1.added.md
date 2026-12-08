- PHP is measured against SonarQube's everyday rules: 54 of its 232 PHP
  rules now have a sonda rule that matches exactly, from 13, and one more
  partly ([ADR-0037](docs/adr/0037-php-parity.md)). New rules: the ones
  Go and Ruby share with it (empty blocks, `elseif` without `else`,
  switches without a default, deep nesting, complex conditions, redundant
  parentheses, `if (true)`, long cases, strings repeated three times,
  octal numbers, too many cases, nested switches, branches and functions
  with the same code, `!($a == $b)`, `$x =+ 1`, hardcoded IP addresses);
  class, interface, constant, property and local names; unused parameters
  and locals; control structures without braces, statements sharing a
  line, small switches, a variable returned right after it's assigned,
  `else if`, `and`/`or`, and `!!$a`; parser failures and license headers.
  Each was settled on SonarQube's own findings, on probe files and on
  Slim, Monolog and Composer. Those SonarQube's default profile leaves out
  are off by default, and so are class and property names, which
  WordPress-style code writes in snake_case on purpose.
