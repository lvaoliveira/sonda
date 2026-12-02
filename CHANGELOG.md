# Changelog

All notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The project uses
[Semantic Versioning](https://semver.org/) for the CLI, the configuration
file, the report formats and the public library API.

## [Unreleased]

New entries go in [changelog.d/](changelog.d/README.md), one file per change; a release gathers them here.

## [0.4.1] - 2026-12-01

Sonda ran over twenty open-source repositories (190,000 to 2 million lines;
TypeScript, Python, Go, PHP, Rust, Vue) and the results were reviewed by
hand; this release is what that found. TypeScript and Go syntax the grammars
reject (type arguments on a tagged template, `typeof import("x")`, Go 1.26's
`new` with a value) left 1 to 5% of real projects' files misparsed, with the
rules running on the rest; it is now rewritten for the parser as newer Python
syntax already was, and the syntax-error warning says where the parser lost
the thread. `sonda upload` no longer refuses Vue components, files with lone
carriage returns or Python using `lazy import` as "changed since the scan",
the server stores a source with a NUL byte, and terminal output saved as a
fixture no longer counts as 2,000 bugs. Four rules stop reporting what was
never a defect: `pathlib`'s `/`, a Vue template's uses of its script's
imports, `sort()` on arrays of strings, and credential rules on values that
are names (`"X-CSRF-Token"`). Together, the bugs Sonda reports on those
twenty repositories fall by 47%: see **Changed rule results**. Also: the last
nine Rust rules, so each of SonarQube's 85 Rust keys has one; eight
JavaScript rules made exact equivalents of theirs and the JSX accessibility
rules reading one WAI-ARIA model; the Issues page filters by rule; and the
web app's pages take milliseconds, not seconds, on a project with 200,000
issues. **Upgrading:** rerun `scripts/setup-server.sh` (or pull the new
image). Migrations 0030 and 0031 run as the server starts; 0031 fills in a
column on every issue, a one-off that takes a moment on a large database.
A scan reports fewer issues than 0.4.0 did on the same code; that is
expected.

### Added

- The Issues page filters by rule, such as `common/cognitive-complexity`: its Filters panel
  lists the rules with issues by name, most issues first, and a link can name them
  (`/issues?rule=js/eqeqeq`). `GET /api/issues` and `GET /api/issues/prompt` take `rule=`
  (comma-separated ids), and the list has a `rule` facet with `ruleNames`.
- `js/self-compare` (SonarQube S6679): a value compared to itself, `x === x`
  or `a.b < a.b`, which is a typo for another name or a NaN check that
  `Number.isNaN()` says plainly. On by default.
- `js/parse-failure` (SonarQube S2260): a JavaScript or TypeScript file the
  parser could not read completely, as an issue, like the Python, Java and
  Rust rules of the same name. Off by default.
- `docs/sonar-parity/js-remaining.md` plans the 43 JavaScript keys left
  for full parity, in five batches.
- Nine more Rust rules, the last of SonarQube's Rust set, so each of its 85
  keys now has one: regular expressions the `regex` crate can't parse,
  checked with its own parser; code every branch of an `if`, or every arm
  of a `match`, starts or ends with; closures that only call a method of
  their argument; `to_string()` on a `String`; offsets of pointers to
  zero-sized types; async blocks whose value is a future nobody awaits;
  floats and `char`s transmuted into pointers; collections transmuted to
  elements of another size or alignment; and raw slice pointers cast to
  elements of another size. The shared-branch and closure rules are off by
  default, as in SonarQube's profile. Each was checked against Clippy on
  probe files that vary its pattern
  ([ADR-0026](docs/adr/0026-rust.md), "Batch 6").

### Changed

- The "contains syntax errors" warning says on which line the parser first
  lost the thread.
- Eight JavaScript rules are now exact equivalents of their SonarQube keys
  (S878, S1121, S2486, S7718, S4084, S5254, S5264, S5256), each measured
  case by case on SonarQube 26.7: JavaScript parity goes from 420 to 428 of
  461 keys, TypeScript from 440 to 448 of 481.
- The JSX accessibility rules read one WAI-ARIA 1.2 model (roles and their
  superclasses, `aria-*` properties and the values they take, each HTML
  element's implicit role by its attributes, the elements that take no ARIA)
  instead of a short list each. `js/invalid-role` now rejects abstract roles
  and any invalid token; `js/redundant-role` knows `<input type="checkbox"
  role="checkbox">`, `<img alt="" role="presentation">` and the other
  elements whose role depends on an attribute, and leaves `<nav
  role="navigation">` alone; `js/aria-invalid-value` checks every property,
  by type; `js/noninteractive-tabindex`, `js/role-needs-focus` and
  `js/activedescendant-focus` decide what is interactive from the model,
  and `js/role-needs-focus` asks for a handler before it reports, as
  SonarQube's rule does; `js/aria-on-unsupported-element` covers every
  element the specification reserves.

### Fixed

- A report's `sha256` for a file is now the hash of its decoded text, the
  same thing `sonda upload` hashes again, so a Vue component (analyzed as
  its `<script>` block), a file with lone carriage returns and Python using
  `lazy import` or type parameter defaults no longer stop an upload with
  "changed since the scan". A Latin-1 Python file uploads too.
- The server stores a source file that contains a NUL byte, shown as U+FFFD,
  instead of failing the whole upload with "internal error": PostgreSQL's
  `text` cannot hold the byte, a source file can.
- Terminal output saved under a source extension (ANSI escape sequences on
  most lines, as in a syntax highlighter's expected output) is skipped with
  a warning, as a file that isn't UTF-8 is: such fixtures made a clean Rust
  project show 2,344 "bugs". A source file with a few escapes in its
  strings is still analyzed.
- TypeScript the grammar (tree-sitter-typescript 0.23) rejects is rewritten
  in place for the parser, as newer Python syntax already was: type arguments
  on a tagged template (``styled.div<Props>`…` ``, ``prisma.$queryRaw<Row[]>`…` ``),
  `typeof import("./x")` and `import("./x").Type`, `abstract override`, and
  `export type * from`. Likewise Go 1.26's `new` with a value (`new("x")`,
  `new(time.Date(...))`) and generic methods. Each left a syntax error in 1 to
  5% of the files of real projects, with the rules running on the misparsed
  rest of the file.
- The web app's pages took seconds on a server with a project of 20,000
  issues (the project page and the projects list, Overview, Components and
  Rules). The server asked whether each issue's rule is off one issue at a
  time, through a SQL function PostgreSQL can't inline; it now joins a view
  of the rules that are off (`project_off_rules`, migration 0030). The
  project and component pages also no longer sort an analysis's files in the
  database, where a 40,000-file project spent 400 ms on the locale.
- `caddy/Caddyfile` (`scripts/setup-server.sh --https`) compresses responses:
  the rules catalog is 1.6 MB uncompressed.
- The Issues page took ten seconds on 200,000 open issues: each issue's
  language was looked up in its analysis's files for every list, count and
  facet, and the six facets each scanned the issues again. Issues now store
  their file's language (migration 0031 fills it in), and the facets without
  a selection come from one scan with the total.
- Every page of the web app asked for a one-issue page of all open issues
  for the counts beside Issues and Security in its navigation; it asks
  `GET /api/issues/counts`, which only counts.

### Changed rule results

- `py/incompatible-operands` no longer reports `/` with one literal operand:
  `pathlib` joins paths with it (`Path(__file__).parent / "data"`,
  `tmp_path / "x"`), and nothing in a file says which names are paths. Two
  literal operands (`"a" / 2`) are still reported. On twenty open-source
  repositories this removed about 3,000 reports, every sampled one a path.
- In a Vue single-file component, `js/unused-import`, `js/unused-variable`
  and the other rules that count a binding's uses now count the template's
  uses too: a component imported as `VListItem` and used as
  `<v-list-item>`, or a `const` the template interpolates, is no longer
  reported. Only the `<script>` is parsed, so every template-only import was
  reported before (3,000 times on one repository).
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
- `js/empty-catch` reports a caught exception the handler never reads, whether
  the block is empty, has only a comment, or does something else; `catch {}`
  without a binding is accepted as ignoring on purpose. It reported empty
  blocks only, and `catch {}` among them.
- `js/assignment-in-condition` reports an assignment inside any expression (a
  call's argument, a calculation, a ternary, a `return`, a class field's
  chain), not only an `if` condition; chains, sequences, arrow bodies,
  `while` conditions, `a || (a = 0)` and a comparison of the assigned value
  are left alone.
- `js/comma-operator` tolerates a comma expression wrapped in parentheses of
  its own, and reports one in an `if`, `while` or `switch` head or an arrow
  body without a second pair.
- `js/catch-parameter-name` accepts a name ending in `error` (`myerror`) and
  trailing underscores (`error_`), and reports the handler parameter of
  `.catch()` and the second of `.then()`.
- `js/media-captions`, `js/html-lang`, `js/object-alternative-content` and
  `js/table-without-headers` no longer stand down on spread props, require a
  direct `<track kind="captions">` child, a valid language tag, children
  rather than a label, and a full row or column of `<th>`.

## [0.4.0] - 2026-11-30

Go ([ADR-0031](docs/adr/0031-go.md)), PHP ([ADR-0032](docs/adr/0032-php.md))
and Ruby ([ADR-0033](docs/adr/0033-ruby.md)) are analyzed: parsed, measured
and checked by rules of their own, each with taint analysis that follows a
request's value across the project's files. Taint analysis also comes to
Java, Rust, C and C++, so every analyzed language has it now. Code an
operator runs rather than a request reaches (migrations, seeds, Rake tasks,
scripts) skips the vulnerability rules that read a file's shape, in every
language but C and C++, and `[[rules.ignore]]` in `sonda.toml`
([ADR-0034](docs/adr/0034-rules-ignore.md)) says where else a rule doesn't
report, shown on the server's Rules pages. `sonda scan --cache`
([ADR-0030](docs/adr/0030-scan-cache.md)) reuses each unchanged file's
analysis, and the web app says when a newer release is out. **Upgrading:**
rerun `scripts/setup-server.sh` (or pull the new image); there are no new
migrations. The server now asks GitHub for the latest release once a day
([ADR-0035](docs/adr/0035-update-check.md)); set `SONDA_UPDATE_CHECK=false`
if it mustn't connect out. A scan that reports a different number
of issues than 0.3.0 did on the same code is expected: see **Changed rule
results**.

### Added

- `java/xss` (ADR-0027): a request's value reaching what a servlet writes to its response, a
  `ResponseEntity`'s text body, or the text a `@ResponseBody` method or `@RestController`
  builds and returns, within a file and across files. A response typed as JSON or text and
  `HtmlUtils.htmlEscape`/`Encode.forHtml` aren't sinks.
- `cs/xss` (ADR-0027): a request's value reaching `Content(x, "text/html")`,
  `Results.Content`/`Results.Text` with an HTML type, or `Response.WriteAsync(x)`, within a
  file and across files. `Content(x)` (text), JSON and views aren't sinks.
- `py/xss` (ADR-0027): a request's value reaching what a Flask view returns, or Django's
  `HttpResponse`, FastAPI's and Starlette's `HTMLResponse` and Flask's `Response`, as HTML,
  within a file and across files. A response typed as JSON or text, `jsonify` and templates
  aren't sinks.
- `js/xss` (ADR-0027): a request's value reaching what an Express, Fastify or Koa response
  sends as HTML (`res.send`, `write`, `end`), within a file and across files. A response typed
  as JSON or text, `res.json` and `res.render` aren't sinks.
- The web app says when a newer sonda is out, with links to its release notes and the
  upgrade steps; dismissed, it stays hidden until a later release. The server asks
  GitHub for the latest release at startup and daily ([ADR-0035](docs/adr/0035-update-check.md)),
  sending nothing but the request and its version; `SONDA_UPDATE_CHECK=false` turns this
  off. `GET /api/session` has the newer version as `latestVersion`.
- The Rules page says in how many projects a `[[rules.ignore]]` entry names each rule
  (`ignoredIn` in `GET /api/rules`): it still runs there, but not in some paths.
- Java and C# have path conventions for operators' code too (ADR-0033): Java `liquibase`
  and `flyway`; C# `Migrator`, `Seeder` and directories ending in `Migrations`. Their
  vulnerability rules that read a file's shape skip them. On Keycloak, Bitwarden, Jenkins,
  nopCommerce and Jellyfin that is 37 findings, all migrations and seed data.
- The server shows `[[rules.ignore]]` ([ADR-0034](docs/adr/0034-rules-ignore.md)): the JSON
  report's `rule_settings` lists the entries as `ignore`, the project's Rules tab shows them
  and when they changed, and a finding an entry leaves out is set aside, not counted as
  fixed, as when its rule didn't run.
- The path conventions for code an operator runs (migrations, seeds, scripts) now cover
  every language but C and C++ (ADR-0033), not only Ruby: its vulnerability rules that read a
  file's shape skip them, taint analysis doesn't. `php/hardcoded-credentials` skips translation
  files (`lang/es/auth.php`).
- `[[rules.ignore]]` in `sonda.toml` ([ADR-0034](docs/adr/0034-rules-ignore.md)): `paths`
  (gitignore-style) and `rules` (ids, or a prefix and `*`) say where a rule doesn't report;
  the files are still analyzed and measured, unlike `scan.exclude`, and the other rules still
  report there.
- Ruby migrations, seeds, Rake tasks and `script/` and `bin/` files (ADR-0033) skip the
  vulnerability rules that read a file's shape (`ruby/sql-interpolation`,
  `ruby/command-execution`, `ruby/hardcoded-credentials`, ...), as test files do; taint
  analysis still reports a request's value reaching a sink there.
- Ruby's taint analysis and rules read a heredoc (`find_by_sql(<<~SQL)`, `q = <<-SQL.strip`)
  as the string it is, with the `#{}` in its body.
- Ruby's taint analysis (ADR-0033) and PHP's share the code that gives the reads
  after a reassignment that always runs a version of the variable, so `ip = params[:ip]`
  followed by `ip = octets.join('.')` no longer taints the second. `ruby/sql-interpolation`,
  `ruby/command-execution` and `ruby/html-safe` leave alone a string built from the
  program's own values (a constant, a number, a table's name, a value quoted or escaped),
  and `ruby/eval` a block.
- Taint analysis for Ruby ([ADR-0027](docs/adr/0027-taint-analysis.md),
  [ADR-0033](docs/adr/0033-ruby.md)): seven rules, `ruby/sql-injection`,
  `ruby/command-injection`, `ruby/path-injection`, `ruby/open-redirect`,
  `ruby/ssrf`, `ruby/code-injection` and `ruby/xss`, follow a value from `params`,
  `cookies` or `request` through assignments, interpolation, blocks, instance
  variables and the methods of the file (a method returns its last expression), into
  the queries, commands, paths, redirects, outgoing requests, `eval`, `send`,
  `constantize` and `raw`/`html_safe` they reach. A Ruby binder reads the language's
  scoping (a `def` sees no outside locals, a block sees its surroundings). The
  analysis follows a call to a method of another file, by its class: `Users.find`,
  `Users.new` (its `initialize`), a call in a class to what it inherits from a
  superclass or an included module, and `u.find` for `u = Users.new`.
- Ruby ([ADR-0033](docs/adr/0033-ruby.md)): `.rb`, `.rake`, `.gemspec` and `.ru` files
  are parsed, measured (functions, complexity, comments, duplication) and checked by
  32 rules: seven bugs, nine code smells (`ruby/empty-method` is off by default) and
  sixteen vulnerabilities with CWE and OWASP, among them SQL built in a string,
  commands, `eval`, `Marshal.load`, weak hashes and ciphers, hard-coded credentials,
  `params` reaching `send`, `File.read` or `redirect_to`, `permit!`, `html_safe` and
  a skipped CSRF check.

- PHP taint analysis ([ADR-0032](docs/adr/0032-php.md)) follows a value past a
  reassignment that always runs (`$ip = $_GET['ip']; $ip = $octets[0]`), through a
  property one method sets and another reads (`$this->q`), and into a method a
  class inherits from a parent class or a trait, in the file and across files.

- Taint analysis for PHP ([ADR-0027](docs/adr/0027-taint-analysis.md)): seven rules,
  `php/sql-injection`, `php/command-injection`, `php/path-injection`,
  `php/open-redirect`, `php/ssrf`, `php/code-injection` and `php/xss`, follow a
  client's value from `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_FILES`,
  `php://input`, the headers or a Laravel, Symfony or PSR-7 request through
  concatenation, interpolation, the functions that change text and the
  functions and methods of the file, and across files, into the queries,
  commands, files and `include`s, redirects, outgoing requests, `eval` and
  printed output they reach, and report the path it took. A PHP binder
  reads the language's scoping (a function's variables, `global`, a
  closure's `use`). A value passed through `htmlspecialchars`, `intval`,
  `escapeshellarg`, a test such as `is_numeric` or `in_array`, or back into
  itself through an escape function or a numeric cast, is validated.

- PHP ([ADR-0032](docs/adr/0032-php.md)): `.php` files are parsed (PHP in HTML), measured
  (functions, complexity, comments, duplication) and checked by 28 rules, with
  `php` as their language: bugs (`php/unreachable-code`, `php/hash-loose-comparison`,
  `php/removed-mysql-api`, ...), smells (`php/error-suppression`,
  `php/collapsible-if`, ...) and vulnerabilities with CWE and OWASP (`php/eval`,
  `php/include-from-request`, `php/command-execution`, `php/sql-concatenation`,
  `php/unserialize`, `php/weak-hash`, ...). `php/method-name-underscore` is off
  by default. No binder yet, so no taint analysis or name-based rules; not yet
  compared with SonarQube.

- Go's taint rules follow a value across files: into a function or a method of
  another file of the package, and through `pkg.F(x)` into the directory of the
  project that ends the import path, and back out of a function whose result
  reaches a sink. A method is found by its receiver's type, including a variable
  made by `&Store{}` or `NewStore()`. A prepared statement's `Query` and `Exec`
  are no longer sinks (their arguments are bound), and a function named
  `safeQuery` or `unsafeQuery` no longer counts as a check on its arguments;
  only names that read as checks (`isValid`, `checkPath`, `validateInput`, ...)
  do. `strings.Trim(x, "/")` and `path.Clean(x)` clear a value for a redirect.

- Taint analysis for Go ([ADR-0027](docs/adr/0027-taint-analysis.md)): five rules,
  `go/sql-injection`, `go/command-injection`, `go/path-injection`,
  `go/open-redirect` and `go/ssrf`, follow a request's value from `net/http`'s
  `*http.Request`, gin's and echo's `Context`, fiber's `Ctx`, chi's `URLParam`
  or gorilla/mux's `Vars` through strings, `fmt.Sprintf`, `filepath.Join`,
  decoders and the functions and methods of the file into `database/sql`'s
  queries, `os/exec`, `os.Open` and the like, `http.Redirect` and outgoing
  requests, and report the path it took. A value tested by `strings.HasPrefix`,
  `filepath.IsLocal`, a regexp or `==` is validated; a number can't inject; a
  redirect to `https://` + the `Host` header isn't one. Within a file only:
  another file of the same package isn't followed yet.

- Go ([ADR-0031](docs/adr/0031-go.md)): `.go` files are parsed, measured
  (functions, complexity, comments, duplication) and checked by 24 rules, with
  `go` as their language: bugs (`go/self-assignment`, `go/defer-in-loop`,
  `go/unreachable-code`, `go/ignored-result`, ...), smells (`go/collapsible-if`,
  `go/context-not-first`, ...) and vulnerabilities with CWE and OWASP
  (`go/hardcoded-credentials`, `go/weak-hash`, `go/tls-unverified`,
  `go/sql-concatenation`, `go/shell-command`, ...). A Go parameter list counts
  every name (`a, b int` is two), and a file with Go's `// Code generated ... DO
  NOT EDIT.` line before the package clause is skipped as generated, however
  long the license above it. A binder for Go's scopes (`go/shadowed-variable`
  is the first rule to read it) is in; taint analysis isn't yet, and the rules
  aren't compared with SonarQube.

- `sonda scan --cache[=DIR]` keeps each file's analysis (default `.sonda/cache`)
  and reuses it on a later scan for every file whose bytes, path, configuration
  and sonda version are the same ([ADR-0030](docs/adr/0030-scan-cache.md)). The
  report is the same with and without it; what crosses files is worked out again
  each scan. A warm scan of redis takes 0.2 s, not 2.2 s. Off by default; the
  cache ignores itself in git. `ScanOptions` has a new `cache` field.

- Taint analysis for C and C++ ([ADR-0027](docs/adr/0027-taint-analysis.md)): six
  rules, `c/sql-injection`, `c/command-injection`, `c/path-injection`,
  `c/open-redirect`, `c/ssrf` and `c/format-string`, follow a request's value
  from a cpp-httplib, Crow, Drogon or Pistache request, a socket's `recv` or a
  CGI variable (`getenv("QUERY_STRING")`) through `std::string` operations,
  `snprintf`, `strcat` and `memcpy` (which write into an argument) and the
  functions of the file into `sqlite3_exec`, `mysql_query`, `PQexec`,
  `QSqlQuery`, `system`, `popen`, `exec*`, `fopen`, `std::ifstream`,
  `std::filesystem`, a redirect, `CURLOPT_URL` and the format of `printf` and
  `syslog`, and report the path it took. The command line, standard input and
  the environment are the program's own, so `argv` and `getenv("HOME")` aren't
  sources. A number can't inject and a value that is checked (`strstr`,
  `find`, `realpath`, `starts_with`) is validated. A value crosses files too:
  into a function another file defines, and out of one whose result reaches a
  sink, found by the name as written and its number of arguments in the file a
  quoted `#include` leads to (`db.h` and `db.cpp`); an overload, a `static`
  function or a call no included header leads to isn't followed.
- Taint analysis for Rust ([ADR-0027](docs/adr/0027-taint-analysis.md)): five
  rules, `rs/sql-injection`, `rs/command-injection`, `rs/path-injection`,
  `rs/open-redirect` and `rs/ssrf`, follow a request's value from an axum or
  actix-web handler (`Query`, `Path`, `Json`, `Form`, a routed function's
  parameters, `req.query_string()`) through `format!`, `String` operations,
  builders and the functions of the file into `sqlx`, `rusqlite` and
  `tokio-postgres` queries, `Command`, `File`/`fs`, `Redirect` and HTTP
  clients, and report the path it took. A number (`page: u32`, `parse::<u64>()`)
  can't inject, an address only starts where its start says, and a value that is
  checked (`starts_with`, `contains`, `path_is_valid(..)`) is validated.
  Rust gets a binder (scopes and symbols, ADR-0008 S1) for it, which is
  order-sensitive as `let` shadowing is. A value passed to a function of
  another module (`db::find(x)`, `use crate::db::find`, `super::db::find`,
  a workspace crate's) or to a method of a type another file declares
  (`repo.find(x)`, `self.repo.find(x)`) is followed into it, each step of the
  path in its file. A function of another module that returns a request's
  value, or a parameter's, to a sink in the caller's file is followed too
  (`let n = text::wrap(&p.name);` into a query). `fs::write(path, contents)`
  takes only its first argument as the path. A glob import (`use crate::db::*;`)
  names the functions and types of its module when the file has just one.
- Reporting a false positive: a form on GitHub that asks for the rule's id,
  the version, the smallest code that shows it and whether SonarQube reports
  it, and a link to it, with the rule and version filled in, on an issue
  marked a false positive in the server. Nothing is sent unless the reporter
  posts it.

- Taint analysis for Java ([ADR-0027](docs/adr/0027-taint-analysis.md)):
  eight rules, `java/sql-injection` (S3649), `java/command-injection`
  (S2076), `java/path-injection` (S2083), `java/open-redirect` (S5146),
  `java/ssrf` (S5144), `java/code-injection` (S5334),
  `java/xpath-injection` (S2091) and `java/ldap-injection` (S2078), follow a
  request's value from a servlet's, Spring's or JAX-RS's request into the
  sink, through variables, string operations, builders and collections,
  through the methods of its file and across the project's other files (a
  method of another class, through its interface or base class too), in
  both directions: a value passed to a method that reaches a sink, and a
  method's result that reaches one, and report the path it took, each step
  in its file. A value that is checked
  (`matches`, `startsWith`, a canonical path, an allow-list's `contains`)
  is taken as validated. Java gets a binder (scopes and symbols, ADR-0008
  S1) for it. Overloads of one name and arity are not followed, as a call
  can't tell them apart.

### Fixed

- Scanning JavaScript or TypeScript no longer overflows the stack on a file
  whose exported name is declared in terms of itself, such as
  `export const f = f;` or `const a = b; const b = a; export { a };`. Found
  by the fuzzer.

### Changed rule results

- C# taint (`cs/path-injection`, `cs/open-redirect`, `cs/ssrf` and the rest):
  a value tested with a collection's `Contains` (`ValidExtensions.Contains(
  extension)`) is taken as validated, and a request or a redirect whose
  address starts with a field or a property of the class
  (`$"{_urlBase}{path}"`) is left alone, since what follows can't change the
  host. On Prowlarr it removed six reports SonarCloud's analysis doesn't make.
- `py/async-without-await` leaves a method of a class that extends one
  imported from another module, and `py/suppression-comment-format` takes
  an explanation after the last code of a `noqa` list (`# noqa: BLE001 -
  why`), both as SonarQube 26.7 does.
- `js/invariant-return` leaves a function that can run off its end: that
  returns `undefined`, a value its `return`s don't give (measured on
  SonarQube 26.7). `js/implicit-global` leaves webpack's own
  (`__webpack_public_path__`). `js/array-for-existence` reports an array only
  when it's checked twice or in a callback or another function, as 26.7 does,
  not for one `includes` in the function that declares it (a loop counts as
  repeated).

- `py/unused-parameter` leaves alone a method of a class that extends one
  imported from another module (of the project or a library), and a method
  that the file hands over as a callback (`add_done_callback(self._done)`):
  their signatures belong to the base or the caller. On CPython's `Lib` it
  removed 11 of the 14 reports SonarQube doesn't make, with none of its own
  lost.
- `py/regex-reluctant-instead-of-class` (and Java's) reports a lazy dot only
  before a character that ends the pattern's sequence (`".*?"`), not before
  a longer end such as `.*?\?=`, where a negated class would match less.

## [0.3.0] - 2026-11-17

Taint analysis now follows a request's value to the query, command or path
it ends up in, in C#, JavaScript, TypeScript and Python, within a file and
across a project's files, and reports the path it took
([ADR-0027](docs/adr/0027-taint-analysis.md)). Rust has many more rules,
checked against Clippy, C++ has 19 and more, and Java, C#, Python and
JavaScript were compared with SonarQube on real projects, which changed
many rules' results (see **Changed rule results**). Coverage reads JaCoCo's
and Cobertura's XML beside LCOV, and a **baseline file**
([ADR-0029](docs/adr/0029-baseline-file.md)) accepts today's issues for
CLI-only use. A pull request whose CI can't reach the server, or has no
token (a fork's), is scanned on GitHub's runner and uploaded apart, then
decorated like any other ([ADR-0028](docs/adr/0028-scan-then-upload-apart.md)),
and a decoration follows triage without a new scan. The server sends
security headers and has a written threat model, and its administration is
split into tabs. **Upgrading:** back up first, then rerun
`scripts/setup-server.sh` (or pull the new image); migrations 0028 and
0029 run when the server starts, and 0029 builds three indexes on the
issues table, which takes longer on a very large database. A scan that
reports a different number of issues than 0.2.1 did on the same code is
expected: see **Changed rule results**.

### Added

- C and C++'s `cpp/shadowed-variable` (S1117): a local in an inner block
  under the name of an outer local or a parameter, or a parameter under a
  field's of its class. On qutepart-cpp and roo_display it raises 11 of
  SonarCloud's 24 issues, and 2 it doesn't.

- A baseline file ([ADR-0029](docs/adr/0029-baseline-file.md)): `sonda scan
  --write-baseline sonda-baseline.json` accepts every issue found, and later
  scans leave those out of the issue list, the counts, the gate and SARIF.
  `sonda-baseline.json` in the project is read by itself; `--baseline`,
  `scan.baseline` and `--no-baseline` choose otherwise. Matching is by the
  issue's fingerprint, so an edited line is reported again. The report says
  how many issues it hid and how many entries match nothing. For CLI-only
  use: an uploading scan ignores it.

- Coverage import of JaCoCo's and Cobertura's XML reports, beside LCOV:
  `--coverage jacoco.xml` or `coverage.xml`, the format told from the
  file's content. JaCoCo's files are matched to scanned ones by their
  package path, Cobertura's through its `<source>` directories; both fill
  the same line, branch and function coverage as LCOV. Checked against
  coverage.py's own Cobertura output (the same numbers as its LCOV) and a
  real `jacoco.xml` (its line and branch totals, exactly).

- C++'s `cpp/constructor-body-assignment` (S3230's other half): a
  constructor that assigns a member a parameter or a constant in its body
  (`cacheDirty_ = true;`), where the initializer list would set it once.
  Not when the value needs `this`, a local or another member. On
  qutepart-cpp it raises SonarCloud's 4 issues, and none it doesn't.

- Two more Rust rules, Clippy's correctness lints: lint attributes on
  imports, which apply to nothing, and comparisons with a type's minimum or
  maximum, always true, always false or an equality
  ([ADR-0026](docs/adr/0026-rust.md), "Batch 5").

- More Rust rules from SonarQube's Rust set, Clippy's correctness lints:
  inconsistent open options, bad and ineffective bit masks, `Hash` beside
  `Borrow<str>` and `Borrow<[u8]>`, recursive formatting, key closures
  returning `()`, C-style overflow checks, eagerly evaluated transmutes, and
  byte counts passed as element counts. Each was checked against Clippy on
  probe files that vary its pattern
  ([ADR-0026](docs/adr/0026-rust.md), "Probing Clippy").

- Pull requests whose CI can't upload are decorated too: a fork's or
  Dependabot's, which have no token, and any whose server GitHub's
  runners can't reach, on a LAN or a tailnet
  ([ADR-0028](docs/adr/0028-scan-then-upload-apart.md)). Two workflows
  split the work. The scan runs on GitHub's runner without secrets, and
  `sonda scan --save-upload FILE` writes what `--upload` would send, kept
  as an artifact. The upload runs on `workflow_run`, as the default branch
  has it, with the token and a runner that reaches the server, and sends
  the artifact with `sonda upload --saved FILE`. The pull request and its
  head commit come from GitHub's event, through the new
  `--pull-request-head-sha` and `--repository`, never from the file. Both
  ship as reusable workflows, `scan-pull-request.yml` and
  `upload-pull-request.yml`, and sonda's own pull requests use them.

- Java's `@SuppressWarnings` silences issues as SonarQube honors it:
  `"java:S1186"` (or `"squid:S1186"`) the rules covering that key over the
  annotated declaration, `"all"` every rule, in the project-level rules
  too. The compiler's own names (`"unchecked"`) silence nothing.

- Java rules that need another file's declarations read a project index
  (ADR-0020, extended to Java): each file summarizes its types, members and
  calls passing an array, and names resolve through nested types, imports,
  the package and on-demand imports. Seven rules use it, each measured on
  SonarQube 26.7 with the parent or the callee in another file:
  `java/useless-override` (S1185) knows the overridden method's
  visibility, `java/serializable-field-type` (S1948) whether a class or a
  field's type is serializable through its supertypes,
  `java/subclass-adds-fields-not-equals` (S2160) an `equals` at any
  distance, `java/varargs-array` (S3878) any constructor or method taking
  varargs, `java/abstract-method-redeclared` (S3038) the interfaces
  implemented, `java/override-drops-synchronized` (S3551) the overridden
  method, and `java/inheritance-too-deep` (S110) the depth from `Object`.

- Java rules follow the Java version a project targets: `[java] version`
  in `sonda.toml`, or, unset, what the root `pom.xml`
  (`maven.compiler.release`, `<release>`, `maven.compiler.source`,
  `java.version`) or `build.gradle` (toolchain, `jvmToolchain`,
  `sourceCompatibility`) says, as SonarQube's scanners pass it. A rule
  whose suggestion needs a newer Java is skipped on older code:
  `@Deprecated(since, forRemoval)` (9), comma-separated case labels and
  switch expressions (14), pattern matching and `Stream.toList()` (16),
  unnamed variables (22). Unknown, every rule runs, as before.

- C# taint analysis follows a value returned from another file's method:
  a query built from the request's value by a helper class in another file
  and run in the controller is a finding there, with its path through the
  helper ("returned by `ById`"). A request's own value next to another
  file's result is still followed in the same expression.

- Python taint analysis follows a request's value into the project's
  other modules (ADR-0027, T4): a view passing it to a data-access module,
  a service's class method, or a helper module that runs the command, and
  back out of one that builds the query. Modules resolve by path, relative
  or absolute. DVPWA's SQL injection is now found; planted in another
  module of seven open-source applications, every injection was; scans
  take 1.6 s longer at most.

- C# taint analysis follows a request's value into the project's other
  files (ADR-0027, T4): a controller's value through a service, injected
  by its interface, to a repository's query or file. Calls resolve with
  the cross-file declarations of ADR-0020, and an interface or a base
  class reaches each implementation. On seven open-source applications
  every injection planted in another file was found; scans take 2.2 s
  longer at most. A return URL checked by a helper named like
  `IsLocalUrl` (`CheckIsLocalUrl`) now counts as checked.

- Taint analysis for Python (ADR-0027), eight rules with the path each
  value took: `py/sql-injection` (S3649), `py/command-injection` (S2076),
  `py/path-injection` (S2083), `py/open-redirect` (S5146), `py/ssrf`
  (S5144), `py/code-injection` (S5334), `py/xpath-injection` (S2091) and
  `py/ldap-injection` (S2078). Sources are a request's members and the
  parameters Flask, Django, FastAPI and aiohttp fill from it; sinks resolve
  through the file's imports; the file's functions, and a class's methods
  through `self`, are followed. On OWASP PyGoat and Vulnerable-Flask-App
  they find the deliberate injections; on seven open-source applications
  they report none; planted in each, they found every injection.

- Scopes and symbols for Python (ADR-0008, S1): which binding each name
  refers to, with Python's rules (a name bound anywhere in a function is
  the function's, class bodies aren't visible in their methods, `global`,
  `nonlocal`, `:=` and comprehensions' scopes). It's the base of Python's
  taint analysis; no rule uses it yet.

- The server stores each step's file in a path that crosses files, and the
  issue page shows it (`routes.js:3`, the whole path on hover), with the
  step's line of code from that file. An upload whose path names a file
  the report doesn't have is refused.

- JavaScript and TypeScript taint analysis follows a request's value into
  the project's other files (ADR-0027, T4): a handler passing it to a
  service that builds the query, a helper module that runs the command, a
  NestJS service injected into the controller, and back out of one that
  returns it. The issue is at the sink, in its file, and each step of its
  path names its own file: `path` in the JSON report's flow steps, its own
  location in SARIF's code flows. Helpers of the same file are followed
  too. Planted in eight open-source applications, every cross-file
  injection was found, with no new false positive in nine; scans take
  0.6 s longer at most.

- Taint analysis for JavaScript and TypeScript (ADR-0027, T2), six rules
  with the path each value took: `js/sql-injection` (S3649),
  `js/command-injection` (S2076), `js/path-injection` (S2083),
  `js/open-redirect` (S5146), `js/ssrf` (S5144) and `js/code-injection`
  (S5334: `eval`, `new Function`, `vm`). Sources are a request's members
  in Express, Koa, Fastify, Next.js and NestJS handlers, including
  controllers defined apart from their routes; sinks resolve through the
  file's imports (`child_process`, `fs`, axios, `got`, `fetch`). A
  callback sees its handler's variables. On OWASP Juice Shop and NodeGoat
  they find the deliberate injections; on seven open-source applications
  they report nine issues, none exploitable on review; planted in eight of
  them, they found every injection. Scans take 2% longer at most.

- Taint analysis follows a request's value through the functions of the
  same file (ADR-0027, T3): into a helper that builds the query or runs the
  command, and out of one that returns it. The path names each call
  ("passed to `Find`", "`Find`'s parameter `key`", "returned by `Build`").
  A helper that checks its parameter, such as one calling
  `IsPathWithinDirectory`, covers its callers. All seven C# taint rules
  gain it; scan times are unchanged.

- Six more taint rules for C# (ADR-0027, T1), each with the path its value
  took: `cs/command-injection` (S2076: `Process.Start`,
  `ProcessStartInfo`), `cs/path-injection` (S2083: `File`, `Directory`,
  file streams and readers, `PhysicalFile`), `cs/open-redirect` (S5146:
  `Redirect`, `Response.Redirect`, `Results.Redirect`, `RedirectResult`),
  `cs/ssrf` (S5144: `HttpClient`, `HttpRequestMessage`, `WebRequest`),
  `cs/xpath-injection` (S2091) and `cs/ldap-injection` (S2078). Each knows
  what makes a value safe for it: `Path.GetFileName` for paths, a fixed
  host or a local path for URLs, and checks such as `Url.IsLocalUrl` or a
  `StartsWith` on the full path. A controller's own `Request.Query` is now
  a source, for `cs/sql-injection` too. On seven open-source applications
  they report four issues, all real, and WebGoat.NET's open redirect;
  planted in each application, they found every injection.

- `cs/sql-injection` (SonarQube's S3649): a value from an ASP.NET Core
  request, an action's or a minimal API handler's parameter, or the
  request's `Query`, `Form`, `Headers`, `Cookies`, `Path` or `RouteValues`,
  that reaches the text of a SQL query within one method: an ADO.NET
  command, `CommandText`, EF Core's `ExecuteSqlRaw`/`FromSqlRaw`, or
  Dapper. It follows assignments, concatenation, interpolation,
  `string.Format`, `StringBuilder` and branches and loops, and a number,
  `Guid`, date or enum clears it. Taint analysis's first phase
  ([ADR-0027](docs/adr/0027-taint-analysis.md), T1); through helpers and
  across files comes later. On WebGoat.NET and seven open-source
  applications it reported nothing; planted in a real controller of each, it
  found every injection.
- A taint finding's path: `flow` on the issue in the JSON report (each step
  a `message` and a span, from the source to the sink), and `codeFlows` in
  SARIF, which GitHub code scanning shows step by step. Other issues have
  no `flow`.
- The server stores a taint finding's path with the issue (migration 0028),
  replaced by each analysis, and the issue page shows it under **How the
  value gets here**: each step, its line, and that line's code. `GET
  /api/issues/{id}` returns it as `flow`.

- Pull request decorations follow triage without a new scan: accepting an
  issue on a pull request, marking it a false positive, or reopening it,
  posts the `sonda` check and the comment again, with the gate judged
  again and the issue's annotation gone or back. A decision on a vulnerable
  dependency does the same for each pull request whose gate it changes.
  Confirming or assigning an issue posts nothing (ADR-0021).

- `--ca-cert FILE` (or `SONDA_CA_CERT`) on `sonda upload` and
  `sonda scan --upload`: trust the certificate authorities in a PEM file
  instead of the public ones, so a server behind a private authority, such
  as the Caddy root `scripts/setup-server.sh --https` creates, takes uploads
  from other machines. Only those authorities are trusted for the upload. A
  file with a private key, or a certificate that isn't a valid authority,
  is refused before anything is scanned. Without it, a certificate from an
  unknown authority now says to pass `--ca-cert`.
- Adding a user can generate their initial password: four dashed groups of
  characters that can't be mistaken for one another. A generated password
  is shown once more after the user is added, to copy and share.

### Changed

- Administration is split into tabs, each its own address: Users, Tokens,
  GitHub and Deleted projects, as a project's pages are. Old links to its
  sections (`/admin#github`) land on their tab.
- Creating something opens a drawer: adding a user, generating a token
  (under Administration and Account), a new quality gate (and editing one)
  and a new quality profile.
- The web app no longer flashes a placeholder on every page and filter.
  A loading placeholder appears only when loading takes more than 200 ms,
  so a fast server's pages show their content directly. Changing a filter
  or a page on Analyses, the Security review queue and the Overview keeps
  the current results on screen, dimmed after the same moment and marked
  busy, until the new ones arrive, as the Issues list already did.
- When the install directory isn't on `PATH`, `install.sh` prints the two
  commands that add it for the user's shell (zsh, bash, fish or another,
  from `$SHELL`): one for new terminals, one for this one. It still never
  edits startup files itself.
- The guides clone a release with `--depth 1` (a few megabytes instead of
  hundreds), and upgrade with `git fetch origin tag v<next>`, which works
  in such a clone and fetches only the new release.
- The install command is now `curl -fsSL https://sonda.sh/install | sh`.
  It redirects to the latest release's `install.sh` on GitHub, which still
  works directly, and lets the project count installs: the site records
  the kind of client and the country, never an IP address
  (docs/install.md).

### Fixed

- Scanning without git, as in a container, is explained instead of failing
  cryptically. A `--new-code` or `scan.new_code` ref without git used to
  stop with "failed to run git: No such file or directory"; it now says
  which setting needs git and that `--new-code none` scans without it. When
  git refuses a repository another user owns (`safe.directory`, common with
  a mounted one), the report's reason for counting the whole project as new
  code says so and gives git's command to allow it, instead of "not a git
  repository with commits, or git is not installed". [Installing
  sonda](docs/install.md#in-a-container) has a section on containers.

- C++ classes with Qt's macros (`Q_OBJECT`, `Q_PROPERTY(...)`,
  `public slots:`, `signals:`, a statement's `emit`) parse: the macros are
  blanked for the parser, positions unchanged, as moc's headers turn them
  into ordinary C++. Every rule used to miss the class around them. On
  qutepart-cpp, sonda raises 6 more of SonarCloud's issues and 7 fewer it
  doesn't.

- The Issues page fits its panel to the window, and follows the window as
  it grows or shrinks; the list, the filters and the issue each scroll
  inside it. The panel used to grow with its
  longest pane, so an issue picked far down the list opened above the
  fold, and Previous and Next sat below it, past the end of the list's own
  scrolling. A new issue starts at its top, and `j`/`k` scroll the list to
  the row they select. On a phone, an issue opens at the top of the page,
  and going back returns to where the list was.

- Duplication detection needs less than half the memory: a scan of VS
  Code (4 million lines) peaked at 4.4 GB in its main process, now 1.7 GB,
  and CPython's (1.7 million) at 1.4 GB, now 550 MB. Both scans are about
  15% faster, with the same results.
- The issue list answers about three times faster on a large project
  (0.26 s instead of 0.85 s for 20,000 issues): whether each issue's rule
  is turned off was asked once per issue, in each of the list's eight
  queries, and is now asked once per rule.

- The server's Overview, Security and analysis pages no longer slow down
  as analyses accumulate, and deleting old analyses no longer scans every
  issue. With 2,800 analyses and 1.26 million issues, Overview took 1.6 s
  (now 0.18 s), an analysis 0.9 s (now 0.18 s), and deleting one analysis
  340 ms (now 2 ms). Issues are indexed by the analyses they point at, and
  each branch's first analysis is found once, not once per issue.

- A new database migration is built into the server even when nothing
  else in it changed: an incremental build, such as the Docker image's
  cached one, could leave it out.

- Concurrent uploads to a project's main branch no longer fail with a
  server error. Recomputing new code after an upload updated the branch's
  issues without the lock uploads take, so it deadlocked with the next
  upload: with 8 uploads at a time, about half failed. It now takes that
  lock, as recounting a branch's issues does.

- Large JavaScript and TypeScript files no longer overrun the per-file
  timeout and lose their findings. Rules that looked a declaration up
  across the whole file did so once per match, and taint analysis read a
  class's fields once per call through one: both are now read once per
  file. On VS Code's source, 12 files of 300-900 KB timed out and lost
  3,648 findings; none do now, and the scan takes 37 s instead of 100 s.

- Python's lazy imports (`lazy import json`, Python 3.15) and type
  parameter defaults (`def f[T = int]`, 3.13) no longer make a file a
  syntax error, which tree-sitter-python's grammar doesn't know yet: they
  are rewritten in place for the parser, positions unchanged. `lazy` was
  also reported as an undefined name. On CPython's own source, Python files
  with syntax errors went from 93 to 4. `frozendict` (3.15) is a builtin.

- On an issue, Copy as prompt no longer sits alone at the right edge when
  the triage buttons wrap: it goes to the start of the next line, under
  them. When everything fits on one line, it stays on the right.

### Changed rule results

- C++'s `cpp/operator-hidden-friend` reports every binary operator
  defined outside its class (`operator<<` for a stream, `operator|`), not
  only comparisons, and no longer `!=`, which C++20 derives from `==`. It
  runs on the project's index: a parameter must be one of the project's
  classes, not an enumeration declared in a header. On roo_display it
  raises all 38 of SonarCloud's issues, where it raised 15, and none it
  doesn't, where it raised 3.

- C++'s `cpp/mutable-global` reports a global under an `#if` at file
  scope, and leaves an object of a class the file defines with a
  constructor, a base or a virtual function (a test's emulator, a
  do-nothing device). On qutepart-cpp and roo_display, sonda raises 4 more
  of SonarCloud's issues and 7 fewer it doesn't.

- C++'s `cpp/using-enum` reads a nested scope (`Box::ClipResult::kEmpty`),
  which it used to skip, and tells enumerations of one name apart by
  their qualifiers (`arc::AreaType`, `round_rect::AreaType`). On
  qutepart-cpp and roo_display, sonda raises 12 more of SonarCloud's
  issues; it also raises 14 more SonarCloud doesn't, where SonarCloud
  picks a smaller block, or the scope is a struct of constants.

- C++'s `cpp/initializer-list-constant` leaves a constructor whose
  signature doesn't parse (`const byte* data PROGMEM`): SonarCloud's build,
  without the macro, doesn't compile it either.

- Seven Rust rules report what Clippy does, rewritten against its output
  on probe files: `possible-missing-comma`, `while-immutable-condition`,
  `enum-clike-unportable`, `inverted-saturating-sub`, `unused-io-amount`,
  `unit-cmp` and `unit-hash`. On the probes they now agree with Clippy on
  98 lines, where they agreed on 40 and reported 5 it doesn't;
  `unit-cmp` no longer reports `assert_eq!(x, ())`, which asserts that
  something returns unit ([ADR-0026](docs/adr/0026-rust.md), "Batch 5").

- C++'s `cpp/initializer-list-constant` looks at every constructor of the
  class: a member another constructor sets from its parameters is reported
  only when two constructors share the constant, and a class template
  whose constructors delegate is left alone. `A::B::B()` is no longer
  taken for a constructor of `A`. On roo_display, 46 fewer issues
  SonarCloud doesn't report, one fewer it does.

- Eleven Rust rules follow Clippy's output on probe files of their pattern:
  `redundant-comparison`, `impossible-comparison`, `panicking-unwrap`,
  `match-str-case-mismatch`, `while-float`, `mut-from-ref`,
  `to-string-shadows-display`, `serde-visit-string-only`,
  `infinite-iterator`, `non-octal-permissions` and `unsafe-pointer-deref`.
  They no longer report an or-pattern arm, `x == 5 && x == 6`, `||`,
  `repeat_with` or `repeat_n`, an `unwrap` after the value is shadowed, or
  a function without `unsafe` code returning `&mut`. They now find raw
  pointer arguments passed to unsafe functions or methods, hexadecimal
  permissions, float loops on typed locals, and unwraps under `!`, `&&`
  and `while` ([ADR-0026](docs/adr/0026-rust.md), "Probing Clippy").

- C and C++'s `common/commented-out-code` judges a comment as a whole: one
  that is mostly prose with a line or two of code in it (an explanation,
  a licence, a usage note with an example) is documentation, not code. A
  line ending a statement or a block with code before it
  (`//   int bar() {`) reads as code, a comment closing the line
  (`// free(p); // no longer used`) aside, and a Python header
  (`// if self.x:`) doesn't. On qutepart-cpp and roo_display, sonda
  raises 5 more of SonarCloud's issues and 25 fewer it doesn't.

- `js/deprecated-api` names what replaces the API it found
  ("document.execCommand is deprecated: use navigator.clipboard to copy
  and paste.") in place of "Use the replacement.", and no longer reports
  an assignment to a deprecated member, such as a test putting a double in
  `document.execCommand`'s place: that doesn't use it. Calls and other
  references are reported as before.

- Java, compared with SonarQube 26.7 on Apache Commons Lang (`5d2715b`,
  Java 8): sonda raises 889 of SonarQube's 918 issues, where it raised
  762, and 2 SonarQube doesn't, where it raised 683.
  - `common/todo-comment` reports a TODO in a block comment (a Javadoc)
    on the tag's line, in every language.
  - `java/wrapper-constructor` reports `new String()` and `new
    String("x")`, not a conversion such as `new String(chars, 0, n)`.
  - `java/concrete-collection-type` leaves locals; `java/wildcard-return-type`
    leaves `Class<?>`; `java/thread-group` reports declarations, not a type
    argument or an override's parameter; `java/stream-for-each` reports a
    collection's `stream()`, not a static `stream(x)`.
  - `java/switch-too-few-cases` counts `default` as a clause.
    `java/static-init-uses-subclass` reports a subclass's static member
    used during initialization, not a subclass created.
  - `java/legacy-date-time` reports a file once, as SonarQube does.
    `java/empty-string-comparison` reports a `String`'s length only, since
    `CharSequence.isEmpty()` needs Java 15.
  - `java/duplicated-string` leaves an exception's message out of the
    count. `java/commented-out-code` reports a block of lines once, and a
    one-line `/* ... */`; `common/commented-out-code` leaves Java to it.
  - `java/deprecated-code` also reports an element deprecated by its
    Javadoc tag alone, and leaves one whose tag says what to use instead or
    when it goes ("use ... instead", "will be removed in").
  - `java/brain-method` needs all four of SonarQube's measures: 65 lines of
    code, a cyclomatic complexity of 15, control structures nested 3 deep
    and 7 variables. It used lines and branches only.
  - `java/class-coupling` counts the project's own types, not the JDK's,
    the class's nested types or its type parameters, and is reported past
    20 of them.
  - `java/loop-bound-changes` reports each write, in a `for` loop's body,
    to a counter its header declares, and no longer a variable declared
    before the loop. `java/future-keyword-name` reports `var` too, and
    fields, catch and for-each variables named `var`, `yield` or `record`.
  - `java/multiplication-overflow` also reports int arithmetic returned as
    a long, passed as one (to a method of the file, `Math.min`/`max` beside
    a long, `TimeUnit`), and a division that becomes a `double`; operands
    include `Calendar.get`, the file's int methods, `Integer.MAX_VALUE`
    and nested arithmetic. A compound `+=` isn't reported.
  - Narrower, as SonarQube is: `java/utility-class-constructor` leaves a
    private nested class and a class with a nested enum or interface;
    `java/wildcard-return-type` leaves private methods and `Collector`;
    `java/concrete-collection-type` reports public fields and methods only;
    `java/names-differ-by-case` leaves a field's getter of the same name,
    and a field less visible than the method; `java/local-variable-name`
    leaves a final variable named like a constant; `java/field-name` leaves
    static fields; `java/return-after-assignment` leaves an annotated
    local; `java/wrapper-constructor` reports a `BigInteger` or
    `BigDecimal` from a string literal only; `java/assignment-in-subexpression`
    leaves an assignment compared in parentheses; `java/legacy-date-time`
    leaves `SimpleDateFormat` and counts an import.
  - `java/unused-private-field` no longer reports a field read into a
    local (`String result = cached;`).
  - `java/commented-out-code` judges a line as SonarQube does for Java: a
    closing or opening brace, `if(`, `for(` or the like, or a `;` after a
    keyword, `&&` or a camelCase word; `buffer.append(x);` isn't code, a
    line of prose ending in `;` after "long" is. Once per block.
  - `common/todo-comment` reports each line with a tag in a block comment,
    not only the first.
  - Narrower: `java/instanceof-in-catch` is the catch's first statement,
    reported at the `if`; `java/append-concatenation` is in a loop, on a
    qualified `append`; `java/identical-methods` leaves single-statement
    methods; `java/superfluous-throws` leaves unchecked exceptions;
    `java/double-brace-initialization` is an anonymous class that is only
    an initializer; `java/private-method-for-inner-class` is used by one
    inner class, and is reported for each method; `java/varargs-called-with-null`
    leaves a call a non-varargs overload takes; `java/iterator-next-exception`
    leaves a `next()` that calls another iterator's.
  - Broader: `java/generic-exception-thrown` reports `throws Exception` on
    a method with nothing to pass it on from; `java/system-out` any use of
    `System.out` or `System.err`; `java/clone-without-cloneable` a `clone()`
    not calling `super.clone()` itself; `java/lambda-to-method-reference`
    `() -> x.run()`; `java/thread-group` a return type; `java/nested-ternary`
    a ternary inside a call in a branch; `java/specialised-functional-interface`
    a boxed primitive in or out of a `Function`; `java/set-accessible` a
    field written through reflection; `java/iterator-next-exception`
    anonymous iterators; `java/thread-local-never-removed` a ThreadLocal
    whose own `remove()` is never called; `java/unused-type-parameter` a
    parameter a nested class declares again.
- Java, compared on eGovFrame's common components, a Korean government
  framework (Spring, Java 17, about 100,000 lines with its submodule):
  sonda raises 3,650 of SonarCloud's 4,878 Java issues, and 912 it
  doesn't. Each change was measured on SonarQube 26.7 first.
  - On the project index: `java/generic-exception-thrown` excuses `throws
    Exception` when a call in the body reaches a method of another file
    declaring it, and leaves implementations of a supertype's method;
    `java/wildcard-return-type` reports each wildcard, at the interface
    rather than its implementations, and leaves nested ones.
  - A new rule, `java/logger-format` (S3457): a logger's message built by
    concatenation, a `toString()` argument, or placeholders that don't
    match the arguments, a last exception aside. It was part of
    `java/format-arguments`, which counted it under S2275 too.
  - Issues on a method call are reported at the method's name, each call
    of a chain on its own line.
  - Broader: `java/bean-method-name` reports a stereotype's bean name
    (`@Service("FooService")`) at its string; `java/return-boolean-if`
    without an `else` and with the same value twice;
    `java/boxed-boolean-condition` a negated `Boolean`;
    `java/string-concatenation-in-loop` `s = s + x`;
    `java/commented-out-code` a `/* */` comment over several lines, at its
    first line of code; `java/redundant-jump` from the end of an `if`
    branch, a `try` or a `catch`; `java/replace-all-literal` an escaped
    metacharacter or a Unicode escape; `java/missing-override` a
    `toString()` overriding a project class's.
  - Narrower: `java/log-argument-concatenation` leaves getters and
    `getMessage()`, and reports a costly call passed as an argument;
    `java/dangling-javadoc` is a run of Javadocs before a declaration, not
    a Javadoc among statements; `java/invariant-return` is boolean methods;
    `java/constant-name` leaves arrays; `java/close-in-finally` is a
    resource created with `new`; `java/redundant-jump` leaves labeled jumps.
- C#, compared on Prowlarr (`d2d1fc0`, SonarCloud's analysis of its CI
  build), each change measured on SonarQube 26.7: sonda raises 1,361 of
  SonarCloud's 1,787 C# issues, where it raised 959, and 94 it doesn't,
  where it raised 214.
  - `cs/duplicated-string` reports each literal of five characters or more
    used four times in a class, at its first use, not one per file from
    three uses; attribute arguments and parameter names are left out.
  - `cs/unused-private-member` reports each unused member, a private
    nested type's members and constructors, and a setter nothing assigns
    through; `cs/overloads-not-adjacent` every split group, at its first
    declaration; `cs/log-exception-not-passed` a catch without a variable,
    a catch that rethrows, and a log call passing only the message.
  - Broader: `cs/regex-without-timeout` a target-typed `new(...)`;
    `cs/hardcoded-uri` localhost, constants, an argument to a location
    parameter declared in the file or `new Uri`, a `"/"` joined into a
    location; `cs/public-field` and `cs/public-readonly-mutable` static
    fields; `cs/empty-block`, `cs/empty-method` and
    `cs/accessor-ignores-value` an empty `set`; `cs/unused-local-variable`
    an unused `out var`; `cs/string-concat-in-loop` `var s = ""` and
    `s = x + s`, each append; `cs/cleartext-url` a placeholder host;
    `cs/log-and-rethrow` NLog's `Warn`.
  - Narrower: the mutable-collection rules leave arrays;
    `cs/ambiguous-params-overload` leaves an array given for `params`;
    `cs/could-be-static` leaves empty methods and methods with an object
    initializer, and counts `MemberwiseClone()` as using the instance;
    `cs/log-and-rethrow` counts only a log call of the catch itself passing
    the exception, not NLog's `InternalLogger`.
  - Positions: `cs/loop-could-be-where` at the `foreach`,
    `cs/duplicate-cast` at the type check, `cs/equals-without-iequatable`
    at the type, `cs/method-returns-constant` at the method's name.
  - `cs/could-be-static` takes an unresolved base type named like an
    interface (`IParser`) for one, and checks its implementers.
- C and C++, compared with SonarCloud on qutepart-cpp and roo_display (our
  SonarQube 26.7 has no C/C++ analyzer, so each rule follows what SonarCloud
  reported): sonda raises 365 of qutepart-cpp's 746 C and C++ issues, where
  it raised 62, and 2,231 of roo_display's 2,958, where it raised 152.
  - 19 C++ rules, `cpp/*`: C-style arrays, implicit converting
    constructors, nesting depth, mergeable ifs, several declarations per
    statement, nested conditionals, assignments in expressions, redundant
    `static`, mutable globals, `typedef`, unscoped enums, `inline
    constexpr`, redundant `virtual`, deprecated code, `= default`, empty
    functions, redundant types, `std::make_unique`, and the init-statement
    (off by default).
  - 9 more: members initialized to a constant in the initializer list,
    unused parameters, `new` and `delete`, `void*`, switch fall-through,
    old-style parameter declarations, a string literal cast to a non-const
    pointer, comparison operators defined outside their class, and
    protected data members.
  - 5 more: default captures in lambdas passed on, a loop counter
    declared outside its only loop, `using enum` for a block that repeats
    an enumeration, template arguments the constructor deduces, and a
    pointer with its count where a `std::span` fits.
  - C++ files summarize the classes they define, and rules can compare a
    class with its bases in other files (ADR-0020):
    `cpp/hidden-inherited-function` reports a member function hiding a
    base's, and `cpp/std-byte` a bitwise operation on an 8-bit integer,
    its type found in another file when it's a field or member function.
    `cpp/const-member-function` (off by default) reports a member function
    that changes nothing of its object, judged with the class's fields and
    const functions from the index. `cpp/const-reference-variable`
    reports a range-for reference only used through `->`.
  - A `.h` written in C++ is read as C++ in a project with C++ sources.
  - Cognitive complexity's threshold is each language's default unless
    `thresholds.cognitive_complexity` sets it: 25 in C and C++, 15
    elsewhere. In C and C++ a lambda counts in its function, `else { if }`
    is an else-if, and a `TEST(...)` body or an old-style definition isn't
    scored.
  - Commented-out C and C++ is one issue per block, at its first line; a
    commented directive or a lone brace is code. TODO and FIXME match in
    any case, once per comment. An `override` isn't counted against
    `common/too-many-parameters`.
- JavaScript and TypeScript, Prowlarr's React frontend (`d2d1fc0`, against
  SonarCloud), each change measured on SonarQube 26.7: sonda raises 563 of
  SonarCloud's 588 JavaScript issues, where it raised 209, and 8 it
  doesn't, where it raised 175; TypeScript 137 of 150, where it raised 126,
  and 3, where it raised 15.
  - Each one, not one per file or component: `js/reexport-by-hand` (each
    re-exported import, `export const A = a` too), `js/default-prop-is-required`
    (each default, at the default, and defaults no propTypes declare),
    `js/proptypes-unused` and `js/props-unused` (class components through
    `this.props`, TypeScript components through a `props` parameter),
    `js/unused-component-method` (arrow-function properties and unread
    `this._x` fields too).
  - `js/lodash-native` needs an argument known to be an array, and reports
    `uniq`; `js/deprecated-api` reports `substr` on a known string;
    `js/ternary-simplifiable` a name's ternary only.
  - Narrower: `js/parameter-reassigned` (overwritten before it's read),
    `js/empty-function` (declarations and class methods),
    `js/has-own-property` (`Object.prototype.hasOwnProperty.call`),
    `js/optional-chaining-preferred` (not where the chain would change the
    result), `js/hardcoded-secret` (placeholders), `js/hardcoded-password`
    (a value naming itself), `js/selector-parameter` (else-if chains),
    `js/state-setter-same-value` (shadowed state).
  - Broader: `js/redundant-jump` (ending an if that ends the function or
    loop), `js/optional-chaining-preferred` (`f && f().x`, `!a || a.b !==
    x`), `js/set-state-from-state` (copies of `this.state`),
    `js/index-of-existence` (`some((v) => v === x)`), `js/structured-clone`
    (`_.cloneDeep`).
  - `common/too-many-parameters` reports an arrow function at its `=>`.
- C#, the rest of Prowlarr's differences, each measured on SonarQube 26.7:
  sonda raises 1,433 of SonarCloud's 1,787 C# issues, where it raised
  1,361, and 29 it doesn't, where it raised 94.
  - A new rule, `cs/hardcoded-secret` (S6418): an API key, auth value,
    credential, secret or token whose value looks generated.
    `cs/hardcoded-credential` is now S2068 alone: a password, unless the
    value holds the word itself.
  - Each one, not the first per class: `cs/field-could-be-readonly`,
    `cs/redundant-field-initializer`, `cs/modelstate-not-checked`,
    `cs/nested-ternary`, `cs/produces-response-type-missing`;
    `cs/too-many-log-calls` per level (four debug, two information, one
    warning or error), across loggers, at the first call.
  - Broader: `cs/unused-private-member` (a method no call reaches with its
    number of arguments, a field used only as another type's, a generic
    nested class's constructor), `cs/override-changes-default` (an
    interface's default left out), `cs/hardcoded-uri` (`Redirect`,
    HttpClient's URLs), `cs/redundant-boolean-literal` (`?? false`),
    `cs/string-concat-in-loop` (string parameters, `string.Format`),
    `cs/empty-class` (deriving from a concrete class),
    `cs/sql-built-dynamically` (Dapper), `cs/unused-type-parameter`
    (interfaces), `cs/instance-writes-static` (in a lambda),
    `cs/generic-null-comparison` (locals), `cs/duplicate-cast` (`as`, and
    after `is T v`), `cs/redundant-jump` (ending an if that ends the method
    or loop), `cs/array-for-params` (`Split`, `Trim*`, `Path.Combine`),
    `cs/argument-exception-param-name` (no argument),
    `cs/attribute-usage-missing` (a derived attribute),
    `cs/iequatable-not-sealed` (an own `Equals(T)`), `cs/cleartext-url`
    (`xmlns.` hosts), `cs/logger-field-name` (NLog), and
    `cs/overloads-not-adjacent` (constructors).
  - Narrower: `common/too-many-parameters` leaves a C# constructor calling
    `base(...)`; `cs/deep-inheritance` counts only the project's classes;
    `cs/public-field` and `cs/public-readonly-mutable` leave private nested
    classes, the latter protected and internal fields too;
    `cs/assignment-in-subexpression` leaves loop conditions;
    `cs/unused-parameter` empty methods; `cs/float-equality` zero;
    `cs/too-many-switch-cases` needs a case doing more than one thing;
    `cs/redundant-cast` a string's or non-generic collection's
    `OfType`/`Cast`; `cs/inverted-comparison` floating point;
    `cs/could-be-static` members using the type's type parameters;
    `cs/property-getter-throws` throw expressions; `cs/xxe` needs a
    resolver; `cs/field-could-be-readonly` leaves static and locked
    fields; `cs/generic-null-comparison` class constraints;
    `cs/class-equality-operator` `IEquatable<T>` types;
    `cs/array-for-params` object arrays; `cs/debugger-display-unknown-member`
    `GetType()`; `cs/datetime-now-benchmark` needs a local that was `Now`;
    `cs/route-backslash` leaves regex constraints; `cs/new-httpclient` is
    in controllers; `cs/produces-response-type-missing` needs
    `Ok(value)`; `cs/overloads-not-adjacent` groups by accessibility and
    being static; `cs/action-route-leading-slash` is reported at a
    controller whose routes are all absolute; `cs/controller-route-missing`
    is a relative route without one, not an abstract controller.
  - Commented-out C# is judged as SonarQube does: a run of `//` lines that
    parses, or a line ending with `;` or a brace; not the file's header.
- The SonarQube comparison script fetches security hotspots, which the
  issue search leaves out, and skips issues imported from other analyzers
  (`external_roslyn:IDE0028`).
- `java/public-tmp` (S5443) also reports `Files.createTempDirectory("x")`
  and `Files.createTempFile("a", ".b")`: a temporary file or directory
  without a directory or permissions (measured on SonarQube 26.7).
- Java, the rest of eGovFrame's differences, each measured on SonarQube
  26.7: sonda raises 3,726 of SonarCloud's 4,878 Java issues, where it
  raised 3,650, and 868 it doesn't, where it raised 912; every difference
  is classified.
  - Rules SonarQube runs only from a Java version, by key (`java9` to
    `java22`), are skipped on older code: `java/reverse-index-loop`,
    `java/clamp` and `java/if-chain-to-switch` need 21,
    `java/string-builder-empty` 15.
  - A new rule, `java/empty-block` (S108): an empty loop, branch,
    `synchronized` or `try` block.
  - `java/nullable-injection` (S6816) reports a `@Nullable` field or
    parameter injected by `@Value("${name}")` without a default, as
    SonarQube's rule does; it reported `@Autowired(required = false)`.
  - `java/field-shadows-parent` finds the parent class in any file.
  - `@SuppressWarnings("unused")` silences the unused-code rules.
  - An annotated field is reported at its name.
  - Broader: `java/unused-local-variable` a local assigned but never read;
    `java/field-named-like-class` in any case;
    `java/final-field-should-be-static` `null` or a constant expression;
    `java/serializable-field-type` a `List<?>`;
    `java/synchronize-on-public-field` a parameter;
    `java/field-injection` `@Autowired(required = false)`;
    `java/bean-method-name` `@Bean("egov.x")`; `java/string-builder-empty`
    `!= 0` and `> 0`; `java/random-per-call` a `SecureRandom` kept in a
    local; `java/interrupt-swallowed` an InterruptedException wrapped in
    another; `java/boxing-roundtrip` `int i = Integer.valueOf(c)`;
    `java/nested-ternary` each nested one, in a condition too;
    `java/hardcoded-path` a `"/"` joined into `new File`;
    `java/local-shadows-field` a for-each variable;
    `java/utility-class-constructor` a class with a Lombok logger;
    `java/jump-in-finally` a `throw`; `java/nested-try` a `try` in a catch
    an outer `try` holds; `java/class-compared-by-name`
    `getSimpleName()`; `java/static-member-via-instance` and
    `java/instance-writes-static` `this.field`;
    `java/control-character-in-literal` a no-break space;
    `java/log-argument-concatenation` a call with arguments as the
    message; `java/read-result-ignored` `readLine() != null`;
    `java/logger-class` `LogFactory.getLog`; `java/identical-methods`
    bodies differing only in comments; `java/return-boolean-if` with a
    comment before the second `return`; `java/regex-single-character-class`
    `[-]` and `[\\]`; `java/regex-polynomial-backtracking` `.*[a-z].*`;
    `java/concrete-collection-type` `ConcurrentHashMap`;
    `java/generic-exception-thrown` `java.lang.Exception` written out, and
    `throws Exception` when only a reader's `close()` is called.
  - Narrower: `java/string-concatenation-in-loop` leaves a string declared
    inside the loop; `java/identical-branches-in-chain` an `if`/`else`
    alike; `java/switch-case-falls-through` a case ending in an `if`/`else`
    or a `try` that returns every way; `java/synchronize-on-public-field` a
    field nothing reassigns; `java/return-value-ignored` `parseInt` in a
    `try` that catches, and `hashCode()`; `java/random-float-as-int` a
    SecureRandom; `java/index-of-positive` `lastIndexOf`;
    `java/double-checked-publication` anything but a field behind two null
    checks; `java/map-get-then-put` an `if` doing more than the put;
    `java/select-star` a query not passed to a call; `java/jdbc-update-in-loop`
    an `execute` that isn't JDBC's; `java/concrete-collection-type`
    `Vector`; `java/hardcoded-credential` a URL or a word in capitals.
  - `java/unused-import` reports each unused import, not only a file's
    first.
  - Positions: `java/double-checked-locking` at the `synchronized`,
    `java/map-get-then-put` at the `get`, `java/catch-only-rethrows` at
    the `throw`, `java/session-attributes-not-completed` at the
    `@SessionAttributes`.
- JavaScript, compared on eGovFrame's browser scripts (`var`, globals,
  DOM calls, regexes): sonda raises 450 of SonarCloud's 454 JavaScript
  issues; the 279 it doesn't are `var`, which SonarQube 26.7 reports and
  SonarCloud's newer analyzer mostly leaves. Each change was measured on
  SonarQube 26.7 first.
  - A file whose lines end with a carriage return alone, as old Mac files
    do, is read line by line: every issue was on line 1.
  - A method call in a chain over several lines is reported on its
    method's line, in every JavaScript and TypeScript rule.
  - `js/global-isnan` carries SonarQube key S7773, not S6679, which is
    another rule.
  - `js/identical-functions` reports every copy, compares nested functions
    and functions given to a variable, and leaves bodies under three lines;
    `js/var-outside-block` is reported at the declaration, once.
  - Broader: `js/unused-assignment` reports the last value given to a local
    that nothing reads after; `js/unnecessary-escape` checks regexes;
    `js/prefer-starts-ends-with` reports `/^abc/.test(s)`; `js/replace-all`
    reports `split(a).join(b)`, and any receiver of `replace` in
    JavaScript; `js/regex-polynomial-backtracking` an unanchored pattern
    starting with a repetition, and repetitions separated by characters
    both match; `js/regex-single-character-class` `[\.]`; `js/this-alias`
    `self = this`; `js/lonely-if` an `if` after a comment;
    `js/for-to-for-of` a loop over a property, or with the index's name in
    a string; `js/multiline-without-braces` a body on the `if`'s line with
    the next line indented under it; `js/return-boolean-if` without an
    `else` and with the same value twice; `js/unused-variable` names
    starting with `_`; `js/deprecated-api` `document.write`, `writeln` and
    `all`; `js/escaped-backslashes` one escaped backslash, or with an
    escaped quote.
  - Narrower: `js/window-open-opener` is a URL written as a string;
    `js/function-can-move-up` leaves functions inside an IIFE;
    `js/legacy-dom-insert` is `insertBefore` or `replaceChild` on plain
    names, and not `appendChild`; `js/regex-anchor-alternation` leaves
    `^a|b$`; `js/escaped-backslashes` leaves a string ending in a
    backslash; `js/unused-variable` leaves a `var` declared again in
    another branch; `js/implicit-global` reports a name once.
- Java, compared on a Spring Boot application, apigen.springboot
  (`ef13838`, Java 21, SonarCloud's built-in profile): sonda raises 121 of
  its 171 issues, where it raised 100, and 11 it doesn't, where it raised
  54. Each change was measured on SonarQube 26.7 first.
  - Issues about an annotated class, method or constructor are reported at
    its name, below the annotations, in every Java rule.
  - New on the project index: `java/missing-override` reports an override
    of a method with a body (a parent's, an interface's default) without
    `@Override`, not `Object`'s methods it reported before;
    `java/static-via-subclass` a static method reached through a subclass
    in another file; `java/class-coupling` counts the project's types only,
    not a library's, and not one only created with `new`.
  - Narrower: `java/generic-exception-thrown` leaves wrapping the caught
    exception, and `throws Exception` is excused only by a call that can
    throw one; `java/utility-class-constructor` leaves a protected or
    package-private constructor; `java/redundant-parentheses` is doubled
    parentheses; `java/empty-string-comparison` leaves `equals("")`;
    `java/ignored-status-return` is a file's `delete()`, not `mkdirs()`;
    `java/log-and-rethrow` rethrows the same exception;
    `java/catch-only-rethrows` leaves a rethrow before a broader catch;
    `java/private-field-used-locally` leaves Lombok classes;
    `java/collection-never-read` is a list or set the method creates, each;
    `java/wildcard-return-type` leaves overrides; `java/empty-method`
    leaves an abstract class's hooks and constructors with parameters;
    `java/duplicated-string` leaves constants' values;
    `java/unused-method-parameter` leaves serialization hooks;
    `java/incomplete-assertion` runs on test code only;
    `java/assertion-in-production` reports an assertion called, not a test
    library imported; `java/hardcoded-path` is a path assigned to a name
    like `path` or `filename`, or passed to `new File`, of three parts or a
    URI.
  - Each one, not one per class: `java/exception-field-not-final`,
    `java/abstract-class-public-constructor`; `java/ends-with-else-switch-labels`
    once per group of labels, at its last one; `java/method-returns-constant`
    at the `return`; regex rules judge a constant passed to `matches`, at
    the constant; `java/null-instead-of-empty` knows `java.util.List`
    written out.


Compared with SonarQube's issues on the same commit of a JavaScript
project (`scripts/sonar_compare.py`): sonda now raises 145 of its 150,
where it raised 142, and 4 issues SonarQube doesn't, where it raised 14.

- Python, a third round: sonda now raises 471 of SonarQube's 510 issues on
  the CPython packages, where it raised 456, and 37 SonarQube doesn't,
  where it raised 75. Each change measured on SonarQube 26.7.
  - Cognitive complexity matches SonarQube's on every file (87 of 87, and
    238 calibration files): a try's `else` costs 1 and nests; code outside
    functions counts for the file; a class defined in a function restarts
    at no nesting and stays part of the function; only a function that
    defines one function and returns it is a wrapper.
  - `common/commented-out-code` judges a block of Python comment lines as
    a whole, as SonarQube does: code under a line of prose, or a lone call,
    isn't reported; a statement (an assignment, a return, an assert...)
    is, after code on its line too, and a docstring that parses as code.
  - `py/unused-parameter` no longer takes the parameter's name in the
    docstring for a use. `py/duplicated-branch` reports every repeated
    branch. `py/loop-variable-reused` sees names in a loop's tuple.
    `py/exception-base-class` reports a class deriving `BaseException`.
  - Fixed: `py/assert-tuple` reported `assert x, (a, b)`, whose tuple is
    the message; `py/invariant-return` reported a function that also falls
    off the end (returning None).
  - Left alone, as SonarQube does: a lone call in a try body
    (`py/ignored-pure-call`), `seq[i]` assigned in an enumerate loop, a
    jump in a branch another branch follows, an empty override of a
    method of a base in the file, and names such as `dummy`.
    `py/hostname-unverified` reports where the context is made.
- Python, a second round on the same CPython packages: 134 issues
  SonarQube doesn't raise down to 75, with as many of its issues raised
  (456 of 510).
  - Names are reported once, where an assignment first binds them, as
    SonarQube does: `py/local-name`, `py/field-name` (per class),
    `py/builtin-shadowed`, `py/unused-local`. A name declared `global`
    isn't a local; `file` isn't a builtin in Python 3.
  - `py/unused-local` leaves class attributes (a class in a function too)
    and a parenthesized tuple, `(a, b) = t`.
  - `py/duplicated-string` counts the first part of an implicit
    concatenation only, and not bytes.
  - `py/set-discard` reports a known set only; `py/type-comparison`
    reports `==` and `!=`, not `is`; `py/self-assignment` leaves
    `X = X` at module level (an alias); `py/mergeable-if` leaves two ifs
    with a comment between them; `py/needless-pass` leaves a function's
    docstring and `pass`; `py/duplicated-branch` leaves one-line branches
    in a chain with an else (SonarQube's stated exception).
  - `py/default-parameter-modified` no longer takes `del self[name]` for
    a change to the default `name`: it matched the name anywhere in the
    statement.
- Python, compared on seven standard-library packages of CPython and on a
  Home Assistant integration, and measured on SonarQube 26.7 one case at a
  time: sonda raises 456 of SonarQube's 510 issues on the 87 files
  SonarQube could parse, where it raised 438, and 134 that SonarQube
  doesn't, where it raised 579. What changed:
  - Cognitive complexity counts a nested function in the one around it,
    one level deeper unless that one only wraps it, and the rule reports
    the outermost function only. A loop's `else` costs 1, `match` nothing.
  - `common/too-many-parameters` allows 13 in Python by default, as
    SonarQube, and doesn't count `self` or `cls`; `thresholds.parameters`,
    when set, still applies to every language. `common/todo-comment` no
    longer takes `XXX` for a task, in any language.
  - Methods and fields of a class with a base (`py/method-name`,
    `py/field-name`) may be named by the base and aren't reported;
    CONSTANT_CASE locals and parameters assigned again aren't
    `py/local-name`'s; the halves of a loop's tuple aren't unused locals.
  - `py/empty-nested-block` leaves an `except: pass` to the exception
    rules; `py/needless-pass` leaves a class's docstring and `pass`;
    `py/fstring-without-fields` leaves a part of a concatenation with a
    field; `py/async-timeout-parameter` is about `timeout` itself.
  - `py/bare-except` reports `except SystemExit` that doesn't re-raise,
    and not a catch-all after a clause that re-raises SystemExit.
    `py/cancellation-swallowed` reports in coroutines only, a `return`
    included.
  - `py/mergeable-if` reports the inner `if`. `py/redundant-parentheses`
    reports doubled parentheses (`((x))`), which is what S1110 is in
    Python, not one pair around a condition.
  - `py/logging-error-in-except` reports `error(..., exc_info=True)`, not
    every `error()`. `py/dict-keys-iteration` reports `k in d.keys()`
    where d is known to be a dictionary. `py/default-parameter-modified`
    leaves `xs += [...]` and `n -= 1`, and `py/mutable-default` leaves the
    defaults that rule reports. `py/duplicated-string` takes hyphenated
    words for identifiers, as SonarQube.
  - New: `py/dict-unpacked-without-items` (S7517), `for k, v in d` over a
    dictionary's keys. `py/dict-lookup-in-loop` was labelled S7517 but
    isn't that rule: it is now opt-in, with no SonarQube key.
- Cognitive complexity in JavaScript and TypeScript counts as SonarQube's
  analyzer does, measured on SonarQube 26.7 one construct at a time: `||`
  sequences add nothing (`&&` still adds 1), and a file's total counts a
  callback one level deeper than where it is, unless the function around
  it has no structure of its own. Each function's own score, which
  `common/cognitive-complexity` checks, stays flat. On a 65-file project,
  every file's total now equals SonarQube's, where 36 did; functions with
  `||` in their conditions score lower and may no longer be reported.
  Other languages are unchanged.

- On sonda's own TypeScript and Rust (`f5a07dd`), sonda raises all 44 of
  SonarQube's issues, where it raised 35, and none it doesn't. The
  accessibility and key rules below were measured on SonarQube 26.7 one
  case at a time.
- `js/prefer-semantic-tag` knows more roles with a native tag (`img`,
  `status`, `option`, `listbox`, `textbox`, `progressbar`, `separator`,
  `dialog`, `group`, `row`), looks at `svg` as well as `div` and `span`,
  and takes a role chosen by a ternary as written. It leaves alone, as
  SonarQube does, `role="img"` on an element with content or a named
  `svg`, `role="status"` with `aria-live`, an option inside a listbox, a
  row inside a table, and those containers written with them. It reports
  at the element, not its `role`.
- `js/jsx-missing-key` and `js/jsx-index-key` look at the elements a
  `map` callback returns through a ternary or `&&`, not only directly.
  `js/jsx-index-key` reports a key that is only the index anywhere in them:
  `i`, `` `row-${i}` ``, `i.toString()`, also on a nested element. Mixed
  with the item's data (`` `${x.id}-${i}` ``), it isn't.
- `js/deprecated-api` reports a deprecated member of a module or global
  object wherever it's used (`typeof document.execCommand`), not only when
  called.
- `js/multiline-without-braces` (and `java/`) no longer takes a comment
  after a one-line body for a second statement: `if (c) await c.read(); //
  fresh` was reported.
- `js/type-error-after-check` reports a `throw new Error` that is the only
  statement of the `if`'s block, as SonarQube does, and a negated type check
  (`|| !Number.isFinite(x)`) counts. Without braces (`if (!Array.isArray(x))
  throw ...`) or next to other statements, it's left alone.
- `js/replace-all` asks for `replaceAll()` only when the global regex
  matches one fixed string (`/"/g`, `/\./g`), not for a class like `/[ab]/g`.
- `js/array-for-existence` no longer counts comments and property names
  that mention the array as uses of it.
- `js/regex-control-characters` leaves alone a control character that bounds
  a range in a class: `[^\x00-\xFF]`.
- `js/unused-assignment` ignores a trivial starting value (`null`, `0`,
  `false`, `''`, `[]`, `{}` and the like, and such a default in a
  destructuring), and reports a variable written but never read at its
  first real write: `let x = null; ... x = y;` at `x = y`.
- `js/unused-variable` leaves a local that is written again but never read
  to `js/unused-assignment`, instead of both reporting it.

### Security

- The server sends a Content Security Policy and framing, sniffing and
  referrer headers with every response: scripts only from the server, no
  `eval`, no framing, and forms posted only to the server or GitHub's App
  creation page.
- sonda edits only a pull request comment its own GitHub App wrote. It
  matched its earlier comment by a hidden marker alone, so a comment
  someone else wrote with the marker would have been edited instead.
- A wrong current password when changing one's own password is throttled
  with sign-in's failures, so a session left open no longer allows
  unlimited guesses.
- SECURITY.md's server section is a threat model: what the server
  protects, who it trusts, each boundary, and the accepted risks.

## [0.2.1] - 2026-11-06

The CLI now comes as a binary for macOS and Windows too, an install script
puts it in place on Linux and macOS, and
[docs/install.md](docs/install.md) is one guide to installing it and the
server. The CLI and the server are unchanged from 0.2.0: there's nothing
to upgrade on a server, and `scripts/setup-server.sh` now refuses to take
over another install on the same machine.

### Added

- Release binaries for macOS (Apple Silicon) and Windows (x86_64), beside
  Linux's: built natively with the same Rust, each checked to parse every
  language (macOS's in its sandbox), attested, and with an SBOM. They aren't
  signed by Apple or Microsoft yet.
- An install script for Linux and macOS, attached to each release:
  `curl -fsSL https://github.com/lvaoliveira/sonda/releases/latest/download/install.sh | sh`.
  It picks the binary for the system, installs it only when it matches
  `SHA256SUMS` (and its attestation, when `gh` is signed in), and never
  uses `sudo` or edits shell startup files.
- [docs/install.md](docs/install.md): a quick start to a first scan on each
  platform, checking a download, building from source, CI, the server, and
  upgrading. `docs/server.md` says how to run a second server on one
  machine.

### Fixed

- `scripts/setup-server.sh` refuses to start a clone whose Compose project
  name another install on the same machine already uses. It took over that
  install's containers and database, then restarted forever, unable to open
  a database created with the other install's password. It also refuses a
  database volume that exists without the `secrets/db_password` it was
  created with, and says how to get past each.

## [0.2.0] - 2026-11-05

sonda reads Rust: lines, functions, complexity and duplication, and 35
rules from SonarQube's Rust set, checked against Clippy. **Copy as
prompt** hands issues to an AI assistant to fix, with their code and
rules. Connecting GitHub no longer takes a hand-made App: Administration
creates it with GitHub's App manifest flow, its key stored encrypted under
the new `SONDA_SECRET_KEY`. Releases now publish the server image to
`ghcr.io/lvaoliveira/sonda`, with build provenance and an SBOM for every
artifact. Old branch analyses are thinned, CI holds each server to the
last release's CLI and data, and [docs/stability.md](docs/stability.md)
says what 1.0 will promise. **Upgrading:** rerun
`scripts/setup-server.sh`, which creates `secrets/secret_key`.

### Added

- Rust: `.rs` files are parsed, with lines, functions, complexity and
  duplication measured, and `common/cognitive-complexity` and
  `common/too-many-parameters` run on them, as SonarQube's Rust rules
  include their keys. On sonda's own code the measures agree with
  SonarQube's to within 0.1% (lines, functions, cognitive complexity) and
  0.3% (cyclomatic). [ADR-0026](docs/adr/0026-rust.md) has the
  plan for the rest of SonarQube's 85 Rust rules.
- Rust rules, from SonarQube's Rust set, which is Clippy's lints under
  its own keys: self-assignment, identical operands, a condition repeated in
  an `if`/`else if` chain, `skip(0)`, `step_by(0)`, `splitn` with a limit of
  0 or 1, `% 1`, `resize(0, ..)`, `option_env!(..).unwrap()`,
  `MaybeUninit::uninit().assume_init()`, `mem::replace` with an
  uninitialized value, `0 as *const T`, a redundant field name, let-and-
  return, and, off by default as in SonarQube, a `match` on a bool and an
  `else if` chain without an `else`. `#[allow(clippy::lint)]`,
  `#[expect(...)]` and `#![allow(...)]` silence them, groups included, as
  they do there; `// NOSONAR` silences them here too.
  Checked against Clippy on 66 crates, in a container
  (`tools/clippy-oracle/`): 74% to 100% precision where the pattern occurs.
- Rust rules now see inside the arguments of the standard macros that take
  expressions (`assert!`, `println!`, `format!`, `write!`, `panic!`, ...),
  which Clippy lints and tree-sitter leaves as tokens. `identical-operands`
  recall on 51 crates went from 25% to 75% and `reversed-empty-range` from
  44% to 78%, at the same precision. Test code is exempt from
  `identical-operands`, as in Clippy.
- 19 more Rust rules: wildcard imports, an unnecessary `;`, invisible
  characters, an approximated math constant, a loop that never loops, a
  statement with no effect, `vec![]` written as pushes, a misnamed getter,
  an almost-swap, `for x in it.next()`, `#[inline]` on a bodiless trait
  method, a mistyped literal suffix, a reversed range, an erasing operation,
  a derived `Ord`/`Hash` beside a hand-written `PartialOrd`/`PartialEq`,
  `set_len` on a fresh `Vec`, and, off by default as in SonarQube, an
  unreadable literal and `print!`/`println!`. Measured against Clippy: 82% to
  100% precision on the ones that occur in 51 crates. Test code and test
  files are exempt from the wildcard and print rules, as in Clippy.
- A project's **Analyses** tab lists its analyses, newest first, with the
  gate filter and paging of the global list. A link to `/analyses?project=`
  goes there. The project page's Settings button is gone: Settings is a tab.
- Generated files are skipped (`scan.skip_generated`, on by default): a
  comment among the first lines with `@generated`, `<auto-generated`, or
  "DO NOT EDIT" beside a word for generated, as code generators write it.
  Their issues are fixed in what generates them, and a prompt for an AI
  assistant shouldn't ask to edit them. A warning names each one.
- **Copy as prompt**, on an issue and on the Issues list (the selected
  issues, or the first 50 matching): Markdown for an AI assistant such as
  Claude Code, with each issue's code and each rule's description and
  examples, and what to do and not do. The server writes it, at `GET
  /api/issues/prompt` ([ADR-0025](docs/adr/0025-fixing-with-an-ai-assistant.md)).
  `GET /api/issues` takes `ids`.
- The server takes an upload with files in a language it doesn't read,
  as a newer CLI sends, instead of refusing the whole analysis. The files
  and their issues are stored, their code is shown without highlighting,
  and the analysis gets a warning to upgrade the server.
- Releases attest where each binary and the server image were built (build
  provenance) and carry an SBOM for each, attested too and attached to the
  release. [SECURITY.md](SECURITY.md#verifying-a-release) says how to verify
  them.
- The server image is published to `ghcr.io/lvaoliveira/sonda` with each
  release, for linux/amd64 and linux/arm64, and the release notes give its
  digest. `scripts/setup-server.sh --image ghcr.io/...@sha256:...` runs it
  instead of building the checkout (`--build` goes back).
- Creating the GitHub App from Administration, with GitHub's App manifest
  flow, instead of by hand: GitHub's own page opens filled in, sends the
  browser back, and the App decorates pull requests without a restart
  ([ADR-0024](docs/adr/0024-creating-the-github-app.md)). Its private key
  is stored encrypted under the new `SONDA_SECRET_KEY`, which
  `scripts/setup-server.sh` creates as `secrets/secret_key`. **Upgrading
  with `docker compose` alone needs that file first**: rerun the script,
  or create it (docs/server.md). A configured App still works, and wins.
  Administration shows where the App is installed, asked of GitHub, and
  GitHub sends the admin back to the address they started from, so a
  server reached on a LAN and a tailnet works from either.
- Retention: branch analyses older than 90 days are thinned to one a day
  (`SONDA_THIN_ANALYSES_AFTER_DAYS`, `0` keeps every analysis), always
  keeping each branch's first and latest, the analysis the new code period
  starts from, and every issue with its triage. See
  [Retention and storage](docs/server.md#retention-and-storage), which also
  says how much an analysis costs.
- An `upgrade` CI job: the last release's server fills a database, the
  server built from each pull request takes it over, and what was stored is
  still served.
- A test that a failing migration leaves the database as it was, and the
  upgrade steps in [docs/server.md](docs/server.md#upgrading).
- [docs/stability.md](docs/stability.md): what 1.0 promises (the CLI, its
  exit codes, `sonda.toml`, the reports, the upload protocol, the
  `sonda-core` library) and what it doesn't, the compatibility window, and
  the deprecation rule. A `compat` CI job uploads with the last release's
  CLI to the server built from each pull request.

- The web app shows the server's version beside the wordmark, and the
  server logs it at startup. `GET /api/session` reports it to whoever can
  read.

### Changed

- C#: rules see types from the platform's declarations: conversions and
  overload resolution ([ADR-0022](docs/adr/0022-platform-types.md)), so
  more rules match SonarQube exactly, among them unnecessary usings,
  ignored results and localizable literals.
- Java: many rules aligned with SonarQube on real code (commons-lang among
  it): constructors, interfaces and enum constants covered where SonarQube
  covers them, and write-only private fields and unused type parameters
  found. Three rules no longer rescan the file on each call, which timed
  out on large test files.
- Python: rule fixes from real code (branches, unpacking targets, slices,
  TLS contexts, `dict()` literals); commented-out code is found by parsing
  the comment, once per block; and a file declaring a Latin-1 coding is
  analyzed instead of skipped.

### Fixed

- `sonda sbom`'s CycloneDX BOM has a `serialNumber`, derived from its
  content as the SPDX document's namespace is: GitHub's SBOM attestations
  refuse a BOM without one.
- On an analysis, the Introduced, Resolved and Warnings links in the
  summary scrolled nowhere: a section had no id to land on. They land on
  the section now, and outline it briefly.

### Changed rule results

- `js/nested-ternary` reports a ternary anywhere inside another, as
  SonarQube does: in a call's argument, an operand or a template literal
  (`` x ? `${n} ${n === 1 ? 'rule' : 'rules'}` : '' ``), not only directly
  in it. A function, an object literal or a JSX container of its own still
  separates them. On two TypeScript projects it now matches SonarQube's 50
  findings exactly, where it found 37.
- `js/void-operator` leaves `void` on a call alone, as `void save()` marks
  a floating promise as intended. SonarQube knows from the types that it's
  a promise; without them, the call is the sign of one.
- `js/find-for-existence` no longer takes `key && items.find(...)` for a
  test of whether something was found: the right of `&&` is its value,
  tested only when the whole expression is.
- `js/handler-on-plain-element` and `js/click-without-keyboard` leave
  alone an `aria-hidden` element (a backdrop that closes a menu) and a
  table row, whose role is interactive, as SonarQube does.

## [0.1.0] - 2026-11-02

The first release. sonda analyzes JavaScript and TypeScript, Python, Java,
C# and C/C++ for bugs, vulnerabilities and code smells, with SonarQube's
rules as its reference, and measures complexity, duplication, coverage and
technical debt, judged by a quality gate. It runs as a CLI, locally or in
CI, and as a server that keeps analyses, tracks and triages issues across
them, and decorates GitHub pull requests. `scripts/setup-server.sh` starts
the server with Docker Compose; the CLI for Linux is attached to this
release. Before 1.0, minor versions may change what
[docs/release-1.0.md](https://github.com/lvaoliveira/sonda/blob/main/docs/release-1.0.md) will make stable.

### Added

- `sonda scan` analyzes JavaScript/TypeScript, Python, Java, C/C++ and C#
  ([ADR-0015](docs/adr/0015-csharp.md)) for bugs, vulnerabilities and code
  smells. [docs/rules.md](docs/rules.md) lists every rule, with
  noncompliant and compliant examples.
- Metrics: lines of code, comment lines, functions, cyclomatic and cognitive
  complexity, technical debt, and cross-file duplication.
- LCOV coverage import (`--coverage`).
- New-code detection against a git reference (`--new-code`), with every
  metric reported both overall and on new code.
- A configurable quality gate (`[[gate.conditions]]`). Exit codes: 0 when the
  gate passes, 1 when it fails, 2 on errors.
- Text, JSON and SARIF 2.1.0 reports; `--only-new` lists only new issues.
- Suppression comments: `NOSONAR`, `sonda-ignore` and
  `sonda-ignore: rule-id, ...`.
- `sonda rules` and `sonda init` commands.
- `-v`/`-vv`/`-vvv` (or `RUST_LOG`) for structured logs on stderr: phase
  timings, counts, and skipped files.
- A library API in the `sonda-core` crate: `sonda_core::run`,
  `sonda_core::load_config`, and `sonda_core::Error`. The `sonda` crate is
  the CLI.
- Files are parsed in worker processes (ADR-0003), so a crash in a
  tree-sitter grammar costs only that file. `--no-isolation` parses
  in-process; `--jobs N` limits parallelism. Overhead measured at +6% on
  29k lines and +1% on 1M lines.
- Analysis workers sandbox themselves (ADR-0004): a seccomp allow-list on
  Linux and Seatbelt on macOS, plus no core dumps and no new file
  descriptors. `--sandbox best-effort|require|off`.
- Rule queries are compiled per language on first use, which made scans of
  a 29k-line JavaScript/C project 40% faster.
- Web app preview (`web/`): Overview, Issues and Rules screens from the
  design handoff, on a typed API contract with mock data. Supply chain: no
  package version younger than 14 days, and `pnpm audit` runs in CI.
- Fuzz targets for analysis in every grammar and for config parsing, run
  weekly in CI with the C grammars instrumented by AddressSanitizer.
- Report fields for tracking issues across scans (ADR-0005): each issue has
  a `fingerprint`, each file a `sha256` of the bytes analyzed, and the JSON
  report has a `report_version` (1). SARIF results carry the fingerprint as
  `partialFingerprints`, so GitHub code scanning follows an issue when its
  line moves.
- `sonda upload` sends a JSON report and the source of every analyzed file
  to a sonda server, gzip-compressed (ADR-0005).
  - Refused before connecting: unsafe paths, files changed since the scan,
    and plain HTTP except to localhost.
  - The token comes from `SONDA_TOKEN` or `--token-file`.
- `sonda-server`, the foundation (ADR-0005):
  - A PostgreSQL schema with migrations.
  - `/api/health`, and serving the web app.
  - Secrets from environment variables or files.
  - A Docker image (distroless, non-root, 69 MB) and a `compose.yaml` that
    runs it with PostgreSQL. See [docs/server.md](docs/server.md).
- `sonda-server` stores uploads (`POST /api/analyses`) and tracks issues
  across a branch's analyses by fingerprint:
  - Issues are new, kept, fixed or reopened.
  - A human status survives moves, fixes and reopening.
  - `sonda upload` prints the counts the server returns.
- `sonda-server` browser sessions and read authorization:
  - `POST /api/session` exchanges the token for an `HttpOnly` session
    cookie.
  - Reads need the token or a session when the server isn't listening on
    loopback only.
  - `GET /api/rules` serves the rule catalog with live open-issue counts
    per rule on each project's main branch.
- `sonda-server` issues API:
  - `GET /api/issues` filters (severity, category, status, component,
    file, assignee, new code), paginates, and counts facets.
  - `GET /api/issues/{id}` adds the rule, the triage history, and the
    surrounding code with syntax highlighting.
  - `PATCH /api/issues/{id}` changes status or assignee and records it.
- `sonda_core::highlight`: a dependency-free syntax highlighter for showing
  code.
- The web app shows real data from `sonda-server`:
  - **Sign-in:** a session cookie the page cannot read.
  - **Issues:** filters, facets and paging done by the server; code,
    history and triage per issue.
  - **Rules:** read-only.

  The Overview stays on sample data under `pnpm dev`, and says it comes
  next when running against the server. The production build no longer
  contains any sample data.
- The Overview is built from real history (`GET /api/overview`):
  - KPIs with trends.
  - Ratings per ADR-0005.
  - Where to focus, issue flow, open issues by severity, and project
    health.
  - Gate history and recent analyses.

  A project's first analysis counts as its baseline. What the server
  doesn't know (teams, coverage when not uploaded, commit messages) is
  shown as such, never invented.
- Users and roles (ADR-0006):
  - **Sign-in:** username and password, with Argon2id hashes.
  - **First admin:** created from `secrets/admin_password` while no users
    exist.
  - **Administration page:** create users, change roles, disable or enable
    them, reset passwords. The last admin is protected.
  - **Account page:** change your own password.
  - **Audit:** triage history records who made each change.

  The API token now serves only machines: uploads and scripts.
- Sign-in throttling: after 5 failed sign-ins for a username in 15 minutes,
  each attempt waits longer, up to 15 minutes (`429` with `Retry-After`).
  Unknown usernames are throttled alike, and refused before hashing.
- Overview drill-downs from real data (`GET /api/drill/{metric}`): each
  metric opens what's behind it, by directory and file, with each file's
  most severe issue. A file opens its issues. Owners and per-file coverage
  are left out rather than invented.
- Owners from CODEOWNERS:
  - `sonda upload` sends the repository's CODEOWNERS file, read
    symlink-safe from GitHub's three locations.
  - Drill-downs show each directory's majority owner, matched with
    GitHub's rules: gitignore patterns, last match wins.
- Compatibility with SonarQube rules, groundwork (ADR-0007, ADR-0008):
  - **Keys:** rules record the SonarQube rule keys they're equivalent to
    (`sonar`), and `docs/rules.md` and `sonda rules --format json` show them.
  - **Compatibility table:** `docs/sonar-parity/` tracks which keys sonda
    covers, kept up to date by `scripts/sonar_parity.py`.
  - **Catalog:** the rule catalog is split per language.
  - **Semantic layer:** ADR-0008 plans scopes, control flow and data flow
    for the rules that need them.
- JavaScript/TypeScript: 28 rules equivalent to SonarQube's default-profile
  bugs and vulnerabilities, such as jumps out of `finally`, repeated
  conditions, comparisons with `NaN`, impossible `typeof` results, `.only`
  tests, disabled TLS verification and weak hashes. Each was reviewed for
  false positives on real projects and about 120 MB of third-party
  JavaScript.
- JavaScript/TypeScript: 34 rules equivalent to SonarQube's default-profile
  code smells, such as switch fall-through, empty functions and blocks,
  nested ternaries, labels, legacy octal, `isNaN()`, and bare
  `eslint-disable` comments. The JSX loading/empty/list idiom
  (`{a ? <X/> : b ? <Y/> : <Z/>}`) is not reported as a nested ternary.
- JavaScript/TypeScript: 42 rules equivalent to SonarQube's default-profile
  React, accessibility and test-framework rules: list keys, hook and state
  misuse, legacy React APIs, alt text and link/heading content, assertions
  that can't fail or check the wrong thing, and test-suite structure. JSX
  rules run on `.js`, `.jsx` and `.tsx` files.
- JavaScript/TypeScript: 34 more rules equivalent to SonarQube's
  default-profile bugs and vulnerabilities: unreachable code, infinite
  loops, unsafe optional chaining, misplaced `super()`, recursive accessors,
  weak TLS versions, ciphers, modes and keys, `jwt` with `none`,
  world-writable files, hard-coded passwords and secrets, insecure cookies,
  CORS for every origin, and disabled helmet protections.
- A semantic layer for JavaScript/TypeScript ([ADR-0008](docs/adr/0008-semantic-layer.md),
  phase S1): scopes, declarations and references per file, with hoisting,
  destructuring, imports and TypeScript types. Six rules use it: unused
  local variables and functions, unused imports, reassigned constants and
  imports, redeclared names, and assignments to undeclared names.
  Declaration files (`.d.ts`) are skipped. A file whose model can't be built
  within the per-file timeout keeps its other findings, with a warning.
- JavaScript/TypeScript: six more rules on the semantic layer: a `var` used
  outside the block that declares it, collections that are only added to,
  unused private class fields, and, off by default, unused trailing
  parameters, shadowed variables, and `let` that could be `const`.
- Dependencies (ADR-0009, phase 1): `sonda scan` reads `package-lock.json`
  and `npm-shrinkwrap.json` (v2/v3), `Cargo.lock`, `poetry.lock` (with
  `pyproject.toml` for direct dependencies), `uv.lock` and pinned
  `requirements*.txt`, and lists each pinned package in the JSON report's
  `dependencies` with its package URL, lockfile, whether it's direct, and
  its license where recorded. `sonda sbom` exports them as CycloneDX 1.6
  or SPDX 2.3 JSON, honoring `SOURCE_DATE_EPOCH`. Lockfiles are read
  offline, never by running a package manager; ones sonda recognizes but
  doesn't read yet (pnpm, Yarn, Bun, Go, Gradle) are named in a warning.
- A new code period on the server (ADR-0011): on each project's main
  branch, issues first seen after the period's starting analysis (the
  first, unless an admin moved it) are new, and nothing ages out. The
  server recomputes `is_new`, the new-issue measures, `new_lines` (from
  stored sources) and the gate on each main-branch upload; coverage and
  duplication on new code keep the scan's values. Admins move the start
  from the project page (`PUT /api/projects/{key}/new-code`), audited.
- "Previous version" for the server's new code period:
  `sonda upload --project-version` records the project's version, and on
  the main branch each new version starts a new period at its first
  analysis, unless an admin set the start. `sonda_core::upload::Meta` gains
  a `version` field.
- Per-file coverage: with `--coverage`, each file in the JSON report has
  `coverage` (`covered` and `uncovered` line numbers). The server uses it
  to compute coverage on its main-branch new code period, instead of
  keeping the scan's value, and the Overview's coverage drill-down lists
  each project's least covered files.
- The default gate also fails on `new_severe_vulnerable_dependencies > 0`:
  dependencies a change added or upgraded into with a blocker or critical
  known vulnerability. Without advisory data, dependency conditions are
  `ignored` ("no advisory data") rather than "no data", so projects that
  don't use advisories keep a passing gate, not a partial one. Ignored
  conditions now carry a `reason`. Projects last scanned with an older CLI
  show under a custom gate on the Quality gates page until their next scan.
- Yarn v1's `yarn.lock` is read for the SBOM and vulnerability checks:
  each entry's resolved version, `npm:` aliases as the real package, and
  which packages are direct from the `package.json` next to it. Yarn 2+
  (Berry) lockfiles, which are YAML, are named in a warning.
- Security review of issues, as in SonarQube (ADR-0014, instead of
  hotspots):
  - **Statuses and reasons:** a new "false positive" status for code
    issues; accepting an issue or marking it a false positive needs a
    reason, kept in its history.
  - **Decided issues leave the counts:** accepted and false-positive issues
    no longer count in the server's issue measures, ratings, open counts or
    gate, so reviewing the last new vulnerability makes the gate pass.
  - **Review queue:** the Security screen's **To review** lists open
    vulnerabilities, most severe and new code first, with their CWE and
    OWASP categories, progress counts, filters, and Confirm, Accept, False
    positive and Assign to me in place. `GET /api/security/review` serves
    it.
  - **CI follows the server's gate when it uploads:** `sonda upload` and
    `sonda scan --upload` print the server's gate, reviews included, and
    exit with it (`--no-gate` still exits 0). An older server that sends no
    gate leaves the local one deciding.
- The server treats an empty secret variable (`SONDA_TOKEN_FILE: ""`) as
  unset, so a git-ignored `compose.override.yaml` turns the shared token off
  once pipelines use their own tokens (docs/server.md).
- User and analysis tokens, as in SonarQube (ADR-0012): users generate
  user tokens (`sonda_u_`, acting as them), project analysis tokens
  (`sonda_p_`, uploading one project) and global analysis tokens
  (`sonda_a_`, uploading any project) under Account, expiring in 30, 60 or
  90 days or not at all. Secrets are shown once and stored as SHA-256;
  tokens stop when revoked, expired or their owner is disabled; admins see
  and revoke everyone's. Uploads record their token, and actions by token
  are audited as `ada (token ci-shop)`. `SONDA_TOKEN` keeps working and is
  now optional.
- A finding missing because the scan didn't run its rule (turned off by a
  profile or `sonda.toml`) is no longer counted as fixed: reports list
  their `active_rules`, and the server sets such findings aside, out of
  the open issues but also out of every fixed count, list, trend and
  time-to-fix, and brings them back without a "reopened" when the rule
  runs again. The upload's summary says how many were set aside.
- `sonda scan --upload` applies the server's rule settings (ADR-0018):
  before scanning it fetches the project's rule profile and adjustments,
  and where the server sets a rule (on, off, severity) the server wins over
  `sonda.toml`. Rules this sonda doesn't know are skipped with a warning.
  The scan stops before it starts if the settings can't be fetched; a
  server without profiles leaves `sonda.toml` deciding. The report records
  the profile it applied (`rule_profile`) beside `sonda.toml`'s own
  `rule_settings`.
- Rule profiles on the server (ADR-0018): named sets of rules, on or off
  with an optional severity, managed by admins (`/api/rule-profiles`). The
  built-in "sonda way" holds the catalog's defaults; one profile is the
  default, and each project uses it or one an admin chooses
  (`PUT /api/projects/{key}/rule-profile`), with its own adjustments on top.
  `GET /api/projects/{key}/rule-profile` gives what a scan of the project
  applies, readable by analysis tokens for their project; reports record
  the profile they applied. ADR-0016's global settings become a "Server
  settings" profile, made the default.
- Web app: a project's **Rules** page, linked from a Rules section on its
  page (after Dependencies: rules on, off and by what, and the profile), with the
  Rules page's structure (search, language, type and state filters, list
  and detail) and only the rules for the project's languages: each with
  its state there, what set it (default, `sonda.toml`, its profile, the
  project), who, when and why, its findings here and those left out, and
  conflicts. Admins enable or disable each rule for the project, or let it
  follow the profile, and choose the project's rule profile. The page also
  shows the repository's `sonda.toml` settings and when they changed. The
  catalog's **Rules** page says where each rule is off and which profiles
  set it, and admins turn a rule off in the default profile, or back on.
- **Connect a repository** (ADR-0023): from the empty Overview or
  Projects, an admin enters a GitHub repository and sonda creates the
  project, links it for pull request decoration and generates its upload
  token, then opens GitHub's new-secret page and its new-file editor with
  the workflow filled in. sonda gets no access to the repository.
  `POST /api/projects` creates a project ahead of its first upload, and
  `GET /api/projects` lists such projects as `waiting`.
- `scripts/setup-server.sh` starts the server in one command: it creates
  the secrets, builds this checkout and starts it with Docker Compose, and
  reruns safely to upgrade. `--port` moves it off 9000 (or `SONDA_PORT`),
  and `--github-app ID KEY.pem` sets up pull request decoration. Settings
  are kept in `.env`.
- `scripts/setup-server.sh --lan` serves the web app over plain HTTP on the
  machine's LAN address, for a trusted network, with nothing to install on
  devices. It sets `SONDA_PLAIN_HTTP=true`, which lets browsers sign in
  over plain HTTP: the session cookie is then `sonda_session`, without
  `Secure`. Off by default, and the server warns when it's on.
- `scripts/setup-server.sh --https` serves the web app over HTTPS on the
  machine's LAN address, through Caddy with its own local certificate authority, whose
  root certificate devices install once. Sign-in needs HTTPS anywhere but
  `localhost`.
- `scripts/install-cli.sh` installs the CLI on a Linux host without Rust:
  it builds a static binary in Docker (the image's new `cli` target).
- Pull request decoration on GitHub (ADR-0021): with a GitHub App
  configured (`SONDA_GITHUB_APP_ID` and its private key) and a project
  linked to its repository in Settings, each pull request gets a `sonda`
  check run following the gate, annotations on its new issues, and one
  summary comment edited in place. A background task posts them and
  retries for a day, so GitHub being down never fails an upload; the
  analysis page says whether it was posted, and if not, why.
- Pull request analyses (ADR-0021): in a GitHub Actions `pull_request` job,
  `sonda scan --upload` and `sonda upload` say which pull request the
  analysis belongs to (or `--pull-request` and `--pull-request-base`
  elsewhere). The server keeps them apart from branches, under
  `pr:<number>`, lists them on the project page, names them on analyses,
  and removes them 30 days after their last analysis. A fork's pull
  request is scanned but not uploaded. Branch names like `pr:12` are kept
  for pull requests.
- Quality gates on the server (ADR-0017): admins create, edit and delete
  gates on the Quality gates page, with sonda.toml's metrics and
  operators, and choose one in a project's Settings. It wins over the
  repository's sonda.toml: the server judges the latest analyses by it at
  once and every upload after, so `sonda scan --upload` passes or fails on
  it. Project and analysis pages say which gate judged a result. A gate a
  project uses can't be deleted (`/api/quality-gates`).
- Deleting a project (ADR-0017): admins delete one in its Settings page's
  Danger zone by typing its key. Its analyses, issues, sources it alone
  had, dependencies, reviews and settings go, and its project analysis
  tokens are revoked. Its key is then refused, so a forgotten pipeline
  can't bring it back: uploads get a `403` saying who deleted it, and
  `sonda scan --upload` fails before scanning. The Administration page
  lists deleted projects, and admins allow a key again there
  (`DELETE /api/projects/{key}`, `/api/deleted-projects`).
- Project settings (ADR-0017): each project has a **Settings** page, linked
  from its page, where admins give it a display name (screens show it with
  the key under it; the key never changes) and choose its main branch among
  the branches with analyses, which every screen then counts and where new
  code starts over. Members read them, and each change is recorded with who
  made it (`GET`/`PATCH /api/projects/{key}/settings`).
- Web app: a **Quality profiles** page, under Configure (ADR-0018): each
  profile, the default, built in, and the projects using it, with its rules
  in the Rules page's structure (search, language, type, and whether the
  profile sets them, those it sets listed first). Admins create a profile,
  empty or as a copy, rename it, make it the default and delete it, and turn
  each rule on or off in it with a severity and a note, or leave it at its
  default. "sonda way" stays read-only, and members read.
- Rule settings on the server (ADR-0016): admins turn a rule off for every
  project or for one (`PUT /api/rule-settings`,
  `PUT /api/projects/{key}/rule-settings`), and a project can turn back on
  a rule that's off globally. Its findings stay stored but leave issue
  lists, measures, ratings, counts and the gate, which CI follows; changes
  recount the latest analyses. `GET /api/projects/{key}/rule-settings`
  shows every rule's state for a project with what set it, the
  repository's `sonda.toml` included, conflicts and changes over time, and
  `GET /api/rules` says where each rule is off.
- The JSON report carries `rule_settings`, the `[rules]` settings of
  `sonda.toml` the scan ran with, and the server stores them with each
  analysis (`ruleSettings` in `GET /api/analyses/{id}`), the first step of
  ADR-0016: showing on the web app why a rule reports nothing.
- Admins generate tokens for other users on the Admin page (choose the
  owner), so CI tokens can belong to a `ci` service user instead of a
  person whose account may be disabled. `POST /api/tokens` with a `user`;
  the token lists show which admin generated each one (`createdBy`).
- Web app on phones and narrow windows: below 900px the navigation becomes a
  menu opened from the header, pages use the full width, and the Issues
  screen shows the list, then the chosen issue with a way back. Every
  screen was checked to fit without sideways scrolling at 320, 390, 768
  and 1280 pixels.
- Service users: an admin adds a user without a password (Add a user →
  Service user), such as `ci`. It can't sign in, only owns tokens, and must
  be a member; setting a password later makes it an ordinary user.
- `sonda scan --upload` scans and uploads in one step, with the same
  options as `sonda upload` (checked before the scan starts), and sends
  how long the scan took, which Recent analyses, the analyses list and the
  analysis page show. The report itself doesn't carry it, so it stays the
  same for the same inputs.
- `sonda upload` sends the commit's subject line, read from git's objects
  when `--root` has the commit, and the server shows it in Recent
  analyses, the analyses list and the analysis page (`message`).
- Bun's text `bun.lock` and pipenv's `Pipfile.lock` are read: registry
  packages, aliases resolved, and direct ones from Bun's workspaces or the
  `Pipfile`. Bun's binary `bun.lockb` gets a warning naming
  `bun install --save-text-lockfile`, which writes `bun.lock`.
- `pnpm-lock.yaml` (lockfile versions 5 to 9, pnpm 6 and later) and Yarn
  2+'s `yarn.lock` are read too: registry packages with their versions,
  peer suffixes and aliases resolved, and direct ones from pnpm's
  importers or Yarn's workspaces. Local, git and tarball packages are left
  out with a note. YAML is parsed with `yaml-rust2`'s event parser only:
  aliases are refused, so a hostile lockfile can't expand ("billion
  laughs"), and nesting is capped.
- `new_vulnerable_dependencies` and `new_severe_vulnerable_dependencies`
  gate metrics: vulnerable packages the change brought, compared with the
  lockfiles at the new-code reference (the same advisory on the same
  package at another version isn't new). Each finding in the JSON report's
  `vulnerabilities` has `is_new`. On the server's main branch they're
  computed against the new code period's start.
- Branch and function coverage: `sonda scan --coverage` reads LCOV's
  `BRDA`, `FN` and `FNDA` records into each file's `branch_coverage` and
  `function_coverage` in the JSON report, and the coverage report shows
  Branches and Functions columns and totals, like Istanbul's, and marks the
  lines that left a branch untaken and the functions never called.
- A coverage report in the web app, like an LCOV HTML report: line
  coverage by directory and file, and each file's source with uncovered
  lines in red and a way to step through them. The project page's
  Coverage tile opens it. `GET /api/projects/{key}/coverage` and
  `.../coverage/file?path=` serve it.
- A default for new code (ADR-0010): without `--new-code`, `auto` judges
  what the run changed. In a GitHub Actions pull request, that's against
  its base branch; in a push, the commits it pushed; on a branch with
  commits its default branch lacks, their merge base; otherwise
  uncommitted changes. `scan.new_code` sets it (`auto`, `none` or a ref);
  reports add `new_code_basis` and `new_code_description`. Gates on
  existing projects now judge changes instead of all their debt.
- `sonda upload` reads the token file from `SONDA_TOKEN_FILE` as well as
  `--token-file`, as the server reads its secrets and as docs/server.md
  already said; setting a token file and `SONDA_TOKEN` together is an
  error.
- Gate conditions on vulnerable dependencies: `vulnerable_dependencies`
  and `severe_vulnerable_dependencies` (packages with a blocker or critical
  finding). `sonda scan --advisories DIR` checks dependencies against the
  OSV records in DIR, fills these metrics, and lists the vulnerabilities
  in the report (JSON `vulnerabilities`, a text section); without it they
  have no data. A server with advisories evaluates them itself, reviews
  included, on upload, on advisory import or sync, and on review, and
  stores the result with the analysis.
- Triage of vulnerable dependencies: confirm a finding, or accept it with
  a reason (required), from the Dependencies page or
  `PATCH /api/projects/{key}/dependencies/reviews`. Reviews are per
  project, package and advisory, so they last through rescans; accepted
  findings stay listed but don't count; every change is audited. The
  Security screen adds open vulnerable dependencies across projects, by
  severity, with the most severe and the version that fixes each.
- Opt-in advisory sync: with `SONDA_ADVISORY_SYNC=true` the server fetches
  what changed in OSV daily (OSV's `modified_id.csv`, then only changed
  records from the allowed databases; HTTPS only, no redirects, capped
  sizes; a failed run is retried from where the last complete one ended).
  `sonda-server advisories sync` runs it once, for cron.
  `SONDA_ADVISORY_SYNC_URL` points it at a mirror.
- Known vulnerabilities in dependencies (ADR-0009, phase 3):
  `sonda-server advisories import PATH...` imports OSV records (GitHub,
  RustSec, PyPA and Go advisories; others skipped by license), and each
  dependency is matched against them when read, with each ecosystem's own
  version order (SemVer, PEP 440), so new advisories flag existing
  analyses. Severity comes from the CVSS v3 base score; aliased records
  count once; unparseable versions are reported as unchecked. The
  Dependencies page lists vulnerabilities most severe first with the
  version that fixes each, and filters vulnerable packages; the project
  page counts them. A new `advisory` fuzz target covers the parser and
  version ordering.
- Server and web app (ADR-0009, phase 2): uploads store each analysis's
  dependencies. `GET /api/projects/{key}/dependencies` lists them with
  counts by ecosystem, lockfile and license, and what changed since the
  branch's previous analysis; a project's page summarizes them and links to
  a Dependencies page with search and ecosystem and direct-only filters.
- Security standards: each vulnerability rule (and any other with one)
  records the CWE ids and OWASP Top 10 categories it relates to, in both
  the 2025 and 2021 editions. 2021 categories are as SonarQube reports
  them; 2025 categories follow from the rule's CWE ids and OWASP's list of
  the CWEs each 2025 category covers. `sonda rules` shows them (JSON `cwe`,
  `owasp_2025` and `owasp_2021`); SARIF reports carry them as CWE and OWASP
  Top 10 (2025 and 2021) taxonomies with rule relationships, plus
  `external/cwe/cwe-NNN` tags for GitHub code scanning. In the web app,
  rules are searchable by `cwe-89`, `owasp-a05` (2025) or `owasp2021-a03`
  and show their standards, the Security screen groups open
  vulnerabilities by OWASP category (2025 by default, 2021 on request),
  and each finding to fix first shows its CWE ids.
  `scripts/sonar_parity.py` reports where they differ from SonarQube's.
- Rules can be off by default, like rules outside SonarQube's default
  profile: `rules.enabled` in sonda.toml turns them on. `sonda rules`, the
  JSON catalog (`on_by_default`), docs/rules.md and the web app's Rules page
  mark them.
- Vulnerability rules skip test files (`*.test.*`, `*.spec.*`, `test_*.py`,
  `*_test.*`, and `test`, `tests`, `__tests__`, `spec` or `__mocks__`
  directories), where credentials and weak settings are fixtures.
- Web app: the Projects screen lists every project with its gate, score,
  ratings, coverage, duplication, issues and size, filtered by gate,
  language and name (kept in the URL). A project's page shows its gate
  conditions, measures overall and on new code, its last 12 analyses, and
  its components with owners, per branch. `GET /api/projects` and
  `GET /api/projects/{key}` serve them, and `GET /api/issues` takes
  `project=` and `branch=`.
- Web app: the Quality gates screen shows the gates projects use, read-only:
  projects with the same `sonda.toml` conditions share one, and sonda's
  default is recognized. Each gate shows its conditions with how many
  projects fail each now, its projects, its last 40 evaluations and its
  most common failure, and the `sonda.toml` that sets it. `GET /api/gates`
  serves it. Every screen in the design is now built; unknown addresses
  show "Page not found".
- Web app: the Security screen shows open vulnerabilities by severity, the
  ten to fix first, a twelve-week risk trend, affected projects, the
  riskiest components, the most common rules, and time to fix.
  `GET /api/security` serves it. The roadmap now plans CWE/OWASP mapping,
  hotspots and reachability.
- Web app: the Components screen lists every project's top-level directories
  with owners, files, lines, issues and debt, filtered by project, owner
  and search. A component's page shows its open issues, an eight-week trend,
  its CODEOWNERS owners and its files, next to the project's other
  components. `GET /api/components` and
  `GET /api/projects/{key}/components/{component}` serve them.
- Web app: the Analyses screen lists every analysis, newest first, filtered
  by gate and project. An analysis's page shows its gate result, what it
  introduced and resolved, its warnings, its measures, and links to the
  previous and next analyses on the branch. `GET /api/analyses` and
  `GET /api/analyses/{id}` serve them. The Overview's recent analyses and a
  project's history link to them.
- Rules with the same query share one compiled pattern, so the tree is
  matched against it once.
- Rules can report a node inside the one their query captures, so rules
  that match a container (a switch, an object) point at the offending case
  or member.
- JavaScript/TypeScript files that look minified (an average line longer than
  200 characters, as SonarQube decides) are skipped with a warning, like
  `*.min.js` already was by name. `scan.skip_minified = false` analyzes them.
- Each language's rule queries are matched in a single pass over the file
  instead of one pass per rule. With the 28 new rules, a scan of 120 MB of
  JavaScript is 30% faster than before them, and a 20,000-term expression
  that took 6 s now takes 0.4 s.
- `sonda-server` request ids and request logs
  ([ADR-0019](docs/adr/0019-observability.md)): every response carries an
  `x-request-id` (a reverse proxy's own is kept when well formed), and each
  API request logs one line with its id, method, route template, status and
  duration. Error lines written while handling a request carry its id.
  Paths, query strings and headers are never logged.
  `SONDA_LOG_FORMAT=json` writes one JSON object per line.
- `sonda-server` Prometheus metrics on a listener of their own
  (`SONDA_METRICS_LISTEN`, off by default, never the API's port):
  `sonda_http_requests_total` and `sonda_http_request_duration_seconds` by
  method and route template ([ADR-0019](docs/adr/0019-observability.md)).
- `sonda-server` metrics for uploads (`sonda_uploads_total` by result,
  including uploads cut off by the timeout or the client, and
  `sonda_upload_duration_seconds`), the database pool's idle, in-use and
  maximum connections, and the daily advisory sync's runs, last success and
  imported advisories.

### Security

- The analyzed repository is treated as untrusted. sonda never runs `git diff`
  or other commands that can start programs configured in the repository.
  git is limited to object reads.
- `--new-code` references are validated and passed after `--end-of-options`.
- Deeply nested files can no longer overflow the stack. Each file has a size
  cap and a time budget for parsing and rule matching.
- Control characters and bidi overrides from the repository are escaped in
  text reports, errors and logs.
- Duplication detection was quadratic on repetitive input. A 160 KB file
  that repeated one token took 75 s, and the per-file time budget didn't
  apply. It is now linear: the same file takes 5 ms.

- A file or parent directory swapped for a symlink or FIFO during a scan is
  detected by device and inode and skipped, instead of being followed outside
  the root or hanging the scan (Unix).
- Every git process is killed after `scan.git_timeout_secs` (default 120),
  so a pathological repository can no longer hang `--new-code`.

### Fixed

- The static Linux CLI (`scripts/install-cli.sh`'s musl build) skipped
  every JavaScript, TypeScript, Python, Java and C# file on x86_64: "the
  parser was killed by the sandbox". musl opens files there with `open`,
  not `openat`, and the worker's sandbox refused only `openat`, so std's
  probe of `/proc/self/cgroup` (for the regex crate's CPU count) killed the
  worker instead of failing. `open` is now refused like `openat`.
- Coverage from tests run in a subdirectory attached to no file: vitest in
  `node/` writes `SF:src/a.js` for `node/src/a.js`, which a scan from the
  repository root didn't match. A relative path is now tried under the
  report's directory and each of its parents, then the root, and the first
  that names a scanned file is the one.
- Deeply nested code took time that grew with the square of its depth in
  two places every language goes through: resolving each name climbed the
  whole scope chain, and cognitive complexity asked each `&&`/`||` for its
  parent. Name lookups are now cached per scope and the parent's operator
  is passed down, with byte-identical reports. A JavaScript function 20,000
  levels deep with `if (a && hit)` at every level timed out (15 s) and was
  skipped; it now takes about 1.5 s.
- Deeply nested JavaScript and TypeScript took far longer since the last
  JavaScript rules: `js/unused-assignment` asked every reference to a
  local for its ancestors, which in tree-sitter means a search from the
  root each time, and suppression comments were re-read from the whole
  line for every issue on it. A function nested 20,000 levels deep that
  reads one local at every level timed out (15 s) and now takes 5 s; the
  existing 20,000-level test went from 24 s to 3 s.
- On the server, `new_vulnerable_dependencies` and its severe variant
  counted every vulnerable dependency as new when the main branch's new
  code period started at an analysis from a CLI that didn't upload
  dependencies yet, so projects older than that failed the default gate.
  The base is now the first analysis of the period that recorded
  dependencies.

- Moving the main branch's new code start on a project page reloaded the
  page into a skeleton and back to the Overall measures, so the admin
  lost the New code view they were acting on. Reloads now keep showing
  the page until the new data arrives. This also fixes an intermittently
  failing web test.

- An issue's details showed only its file name as Location, cut off when
  long. Location now has its own full-width row with the whole path,
  wrapping at slashes, and the line range.

- "Where to focus" called issues first detected in the range "new", which
  disagreed with the gate when a rule added to sonda found them in old
  code. They now read "Detected · 6h ago" and "1 blocker issue detected
  in arandu".

- "Where to focus" on the Overview opened the drawer of every blocker and
  critical issue for an item about specific new issues. It now opens the
  Issues page filtered to them (project, branch, severity, and file when
  they share one), with the first one open. The Issues page reads `sev=`
  and `issue=` from its URL for this.

- Gates with fewer than 20 new lines no longer fail, or stay "partial",
  on coverage and duplication of new code: those conditions are
  `ignored`, as in SonarQube, in the CLI and on the server, and the report,
  the project page and `sonda scan`'s text say so. A two-line change with
  one uncovered line used to fail at 50% coverage; a main branch with no
  new lines showed "partial" for lack of coverage on new code.

- The Overview's key metrics were colored by their trend only, so with no
  change every tile was green, even a 0% gate pass rate. Each tile is now
  colored by how its value stands (`tone` in `GET /api/overview`), and the
  delta keeps the trend's color, gray when unchanged.

- On the server's main-branch new code period, an issue first seen after
  the start no longer counts as new unless its line changed since then.
  Rules added in a sonda release made old, untouched code fail the gate
  with "new" issues.

- When `git cat-file` exited early, its empty answer was read as "blob
  missing", which silently marked files as entirely new code. It is now an
  error.

- A node ending in a line break, such as an unterminated string at the end
  of a file or a C `#include` line, counted the following line as code. In
  a real project this added one line of code to every C file that had a
  blank line after its includes. Found by the new fuzz property test.
