- `js/self-compare` (SonarQube S6679): a value compared to itself, `x === x`
  or `a.b < a.b`, which is a typo for another name or a NaN check that
  `Number.isNaN()` says plainly. On by default.
- `js/parse-failure` (SonarQube S2260): a JavaScript or TypeScript file the
  parser could not read completely, as an issue, like the Python, Java and
  Rust rules of the same name. Off by default.
- `docs/sonar-parity/js-remaining.md` plans the 43 JavaScript keys left
  for full parity, in five batches.
