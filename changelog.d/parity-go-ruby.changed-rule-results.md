- `ruby/empty-method` is on by default, as SonarQube's profile has its key.
- `ruby/method-name-camelcase` follows SonarQube's method name format whole:
  a capitalized name (`def Integer`, `def self.Setup`) is reported too.
- `ruby/collapsible-if` also reports an `if` holding only an `unless` or a
  modifier `if`, and an `elsif` holding only an `if`.
