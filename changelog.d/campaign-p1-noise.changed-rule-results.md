- `js/sort-without-compare` reports a `sort()` or `toSorted()` without a
  compare function only on an array known to hold numbers: a literal with a
  number in it, or a `.map()` whose callback yields one (`x => x.length`,
  `Number`, arithmetic). `Object.keys(o).sort()`, `[...ids].sort()` and other
  arrays of unknown or string contents are no longer reported: on twenty
  open-source repositories every one of 1,100 such reports was a string
  array, which the default order sorts correctly. SonarQube's S2871 leaves
  string arrays alone too, using the types this rule doesn't have.
- `go/hardcoded-credentials`, `php/hardcoded-credentials`,
  `ruby/hardcoded-credentials`, `py/hardcoded-credential` and
  `js/hardcoded-password` no longer report a value that is a name rather
  than a secret: letters joined by `_`, `-`, `:`, `.` or `/` with no digit
  (`"password_reset_email"`, `"X-CSRF-Token"`, `"clientSecret"`,
  `"standard"`, `"REDACTED"`, `"/etc/secrets"`). A lowercase word used as a
  password (`"letmein"`) is no longer reported either; one with a digit or a
  symbol (`"hunter2"`) still is. Names about a credential's handling
  (`...Reset...`, `...Scope...`, `...Mismatch...`, `...Prefix...`,
  `...Mask...`, `...Tokens`, `INVALID_...`, `...Status`, `...Limit`) are not
  credential names in any language's rule.
