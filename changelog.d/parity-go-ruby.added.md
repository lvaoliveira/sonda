- Go and Ruby are measured against SonarQube, and each of its rules for them
  has a sonda rule: 32 of Go's 36 exactly and 38 of Ruby's 42, the rest
  partly ([ADR-0036](docs/adr/0036-go-ruby-parity.md)). New rules, the same
  in both languages: empty blocks and comments, statements sharing a line,
  `else if` without `else`, switches without a default, deep nesting,
  complex conditions, redundant parentheses, `if true`, long cases, strings
  repeated three times, octal numbers, too many cases, nested switches,
  branches and functions with the same code, `!(a == b)`, `x =+ 1`, local
  names; in Go, boolean literals in conditions; in Ruby, class names,
  unused locals and private methods' unused parameters, and hardcoded IP
  addresses. Each was settled on SonarQube's own findings, on probe files
  and on cobra, gin, rack and sinatra, where they agree on every line. Those
  SonarQube's default profile leaves out are off by default.
- `docs/sonar-parity/` has Go, PHP and Ruby rows.
