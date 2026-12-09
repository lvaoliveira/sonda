- 25 more PHP rules match SonarQube's, 144 of its 232 in all
  ([ADR-0040](docs/adr/0040-php-parity-4.md)): the patterns of `preg_*`
  calls, read as SonarQube's PHP analyzer reads them. Invalid patterns and
  delimiters, empty groups and alternatives, single-character classes and
  alternations, useless groups and braces, verbose syntax, duplicates in
  a class, grapheme clusters in a class, repetitions of what can match
  nothing, anchors in alternations, redundant alternatives, possessive
  quantifiers and lookaheads that can never match, boundaries that can't,
  references to groups that can't have matched, missing groups in
  `preg_replace()`'s replacement, reluctant quantifiers at the end or
  instead of a class, runs of spaces, too complex patterns, ASCII-only
  classes, and `preg_replace()` where `str_replace()` would do. Each is
  reported where the element is in the pattern. The query engine can now
  report a byte range inside a token.
