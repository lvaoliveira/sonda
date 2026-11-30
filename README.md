# sonda

Open-source static analysis and quality gates, in the spirit of SonarQube, as a single fast binary.

sonda scans JavaScript/TypeScript, Python, Java, C/C++, C#, Rust, Go, PHP and Ruby code for bugs, vulnerabilities and code smells. It measures size, complexity, duplication and coverage, and fails your CI build when **new code** does not meet your quality gate.

```
$ sonda scan . --new-code origin/main --coverage coverage/lcov.info

src/payments/refund.js
*   42:9    MAJOR     Bug            js/eqeqeq                        Use '===' or '!==' instead.
*   88:3    CRITICAL  Code smell     common/cognitive-complexity      Refactor 'applyRefund' to reduce its cognitive complexity from 23 to the 15 allowed.

Summary (new code = changes since origin/main, marked *)
  Files 170 · Lines of code 29123 · Functions 3836 · Complexity 6756
  Bugs 3 (1 new) · Vulnerabilities 0 (0 new) · Code smells 307 (12 new)
  Duplication 1.6% · Coverage 71.3% (new code 84.0%) · Debt 8d 4h

Quality gate: FAILED
  ✗ fails if new_bugs > 0 (actual: 1)
  ✓ fails if new_vulnerabilities > 0 (actual: 0)
  ✓ fails if new_coverage < 80 (actual: 84)
  ✓ fails if new_duplicated_lines_density > 3 (actual: 0.4)
  – fails if new_severe_vulnerable_dependencies > 0 (actual: no data, ignored: no advisory data)
```

## Features

- **Rules** for bugs, vulnerabilities and code smells. See [docs/rules.md](docs/rules.md).
- **Metrics**: lines of code, comment lines, functions, cyclomatic and cognitive complexity, and technical debt.
- **Duplication**: token-based copy-paste detection across files.
- **Coverage**: imported from LCOV (istanbul/c8/vitest, coverage.py, gcov/lcov, llvm-cov), JaCoCo XML (Maven and Gradle, for Java and Kotlin) or Cobertura XML (coverage.py's `coverage xml`, coverlet, istanbul's `cobertura` reporter), told apart by the file's content. Relative paths are matched from the report's directory up to the scan root, so a report written where tests ran in a subdirectory (`node/coverage/lcov.info`) finds its files.
- **New code**: everything changed since the merge base with a branch (committed or not), plus untracked files. Each issue and metric is reported both overall and for new code, the "clean as you code" approach.
- **Quality gate**: configurable conditions on any metric. Exit code 1 when it fails.
- **Output**: human-readable text, JSON, or SARIF 2.1.0 for GitHub code scanning, GitLab and IDEs. Security rules carry their CWE ids and OWASP Top 10 categories.
- **Dependencies (SBOM)**: the packages a project's lockfiles pin (`package-lock.json`, `yarn.lock` (Yarn 1 to 4), `pnpm-lock.yaml`, `bun.lock`, `Cargo.lock`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, pinned `requirements*.txt`), in the JSON report and exportable as CycloneDX 1.6 or SPDX 2.3 with `sonda sbom`. Read offline; no package manager runs. With `--advisories DIR` (an unzipped OSV export), they're checked against known vulnerabilities, listed in the report, and counted in the `vulnerable_dependencies` and `severe_vulnerable_dependencies` gate metrics, and in their `new_` variants for the ones the change brought, compared with the lockfiles at the new-code reference; a sonda server checks them continuously ([ADR-0009](docs/adr/0009-dependencies-and-advisories.md)).
- **Suppression**: put `// NOSONAR` or `// sonda-ignore` on a line to suppress every issue on it. Put `// sonda-ignore: js/no-var, js/eqeqeq` to suppress only the listed rules. In C#, `#pragma warning disable S2190` silences the rules that cover SonarQube key S2190 (exactly or not) until `#pragma warning restore S2190`, as Roslyn applies it to SonarQube's own rules; a bare `#pragma warning disable` silences every rule. `[SuppressMessage("...", "S2190")]` on a declaration silences the key over that declaration, and `[assembly: SuppressMessage(...)]` entries silence the member, type or namespace their `Target` names, in whichever file it is declared. In Java, `@SuppressWarnings("java:S1186")` on a declaration silences the rules covering that key over it, and `@SuppressWarnings("all")` every rule; the compiler's own names (`"unchecked"`) silence nothing.
- **Wrong findings**: suppress one that is a false positive for you as above, or accept it in the server, which keeps it out of the gate; and [report it](https://github.com/lvaoliveira/sonda/issues/new?template=false-positive.yml), with the rule's id and the smallest code that shows it, so the rule gets fixed for everyone. Nothing is sent unless you post it: a scan never uploads code on its own.
- **Fast**: files are analyzed in parallel, and `.gitignore` is respected. VS Code's 4 million lines scan in 30 seconds on 12 cores ([performance and limits](docs/performance.md)).
- **Deterministic**: the same code and config produce byte-identical reports, whatever the thread count or filesystem order. The one exception is a file that hits its time budget, which is reported as a warning.

## Install

Each [release](https://github.com/lvaoliveira/sonda/releases/latest) has a CLI binary for Linux (x86_64, arm64), macOS (Apple Silicon) and Windows (x86_64). On Linux and macOS, the install script picks yours, checks it against the release's checksums and installs it in `~/.local/bin`:

```sh
curl -fsSL https://sonda.sh/install | sh
```

`sonda.sh/install` redirects to the latest release's `install.sh` on GitHub, which you can also fetch directly.

[docs/install.md](docs/install.md) covers the rest: Windows, installing by hand, building from source, CI, the server, verifying a release, upgrading and uninstalling.

## Usage

```sh
sonda scan [PATH]                         # analyze, print a report, exit 1 if the gate fails
sonda scan . --new-code origin/main       # judge only what changed since main
sonda scan . --coverage lcov.info         # import coverage: LCOV, JaCoCo or Cobertura (repeatable)
sonda scan . --write-baseline sonda-baseline.json   # accept today's issues; later scans leave them out
sonda scan . --format sarif -o sonda.sarif
sonda scan . --format json --only-new     # list only issues on new code
sonda scan . --advisories osv/            # also check dependencies against OSV records in osv/
sonda sbom . -o sbom.cdx.json             # SBOM of the lockfiles' dependencies (CycloneDX)
sonda sbom . --format spdx                # the same as SPDX 2.3 JSON
sonda rules                               # list rules
sonda init                                # write a default sonda.toml
sonda -v scan .                           # log progress to stderr (-vv, -vvv for more)
sonda scan . --jobs 4                     # limit parallelism (default: every CPU)
sonda scan . --sandbox require            # refuse to scan if workers cannot be sandboxed
sonda scan . --no-isolation               # parse in-process (debugging); see SECURITY.md
sonda scan . --cache                      # keep each file's analysis in .sonda/cache; unchanged files are skipped next time
sonda upload report.json --server https://sonda.example.com \
  --project payments --branch main --commit "$GITHUB_SHA"   # a project analysis token, from SONDA_TOKEN or SONDA_TOKEN_FILE
                                          # --project-version 2.3.0: a new version starts a new code period
sonda scan . --upload --server https://sonda.example.com \
  --project payments --branch main --commit "$GITHUB_SHA"   # both at once, recording the scan's duration
sonda scan . --save-upload sonda-upload.json.gz \
  --project payments --branch fix/login --commit "$GITHUB_SHA"   # what --upload would send, to a file: no server or token
sonda upload --saved sonda-upload.json.gz --server https://sonda.example.com \
  --project payments --branch fix/login --commit "$HEAD_SHA" \
  --pull-request 12 --pull-request-base main \
  --pull-request-head-sha "$HEAD_SHA" --repository acme/payments   # send it later, as these flags say, not the file
```

`sonda scan --upload` first fetches the project's rule settings from the server, its rule profile and the project's own adjustments ([ADR-0018](docs/adr/0018-rule-profiles.md)): where the server sets a rule (on, off, severity), the server wins, and `sonda.toml` decides the rest. If the server can't be reached, the scan stops before it starts; a server without rule profiles leaves `sonda.toml` deciding, and the scan says so. `sonda upload` of a report made earlier, `--save-upload`, and scans without `--upload`, use `sonda.toml` alone.

In a GitHub Actions `pull_request` job, an upload belongs to the pull request ([ADR-0021](docs/adr/0021-pull-request-decoration.md)): sonda reads its number, base and head branches, head commit and repository from the event, and the server keeps its analyses apart from branches, removing them 30 days after the last one. Pass the head branch as `--branch` (`${{ github.head_ref }}`). Elsewhere, `--pull-request 12 --pull-request-base main` say the same. A pull request from a fork isn't uploaded, since its CI has no secrets to upload with: the scan runs and says so. For forks, Dependabot, or a server GitHub's runners can't reach, scan and upload in separate workflows instead ([ADR-0028](docs/adr/0028-scan-then-upload-apart.md)): sonda ships both as reusable workflows, and [docs/server.md](docs/server.md#pull-requests-ci-cant-upload-scan-then-upload-apart) shows how to call them. Branch names like `pr:12` are kept for pull requests. A server older than this answers that it doesn't know the field, and sonda uploads to the branch instead.

Without `--new-code`, sonda picks what new code is compared with ([ADR-0010](docs/adr/0010-default-new-code.md)): in a GitHub Actions pull request, its base branch; in a push, the commits it pushed; on a branch with commits its default branch lacks, their merge base; otherwise (a local run on `main`, say) uncommitted changes. The report says which it used. `--new-code none` (or `scan.new_code = "none"`) counts the whole project as new code.

A baseline file ([ADR-0029](docs/adr/0029-baseline-file.md)) lists issues to accept without suppressing them line by line: `sonda scan --write-baseline sonda-baseline.json` writes every issue found (and exits 0), and scans then leave those issues out of the list, the counts, the gate and SARIF. `sonda-baseline.json` in the project is read by itself; `--baseline FILE` or `scan.baseline` names another, `--no-baseline` ignores it. An issue whose line was edited, or whose file moved, is reported again, and the report says how many issues were left out and how many entries match nothing now. It is for CLI-only use: an uploading scan ignores it, since the server would then see those issues as fixed; accept issues there instead.

Each issue in a JSON or SARIF report has a `fingerprint` that stays the same across scans while the flagged line's text does not change, even if the line moves or is re-indented. Each file in a JSON report has the `sha256` of the bytes analyzed and, with `--coverage`, its `coverage` as `covered` and `uncovered` line numbers, its `branch_coverage` (`line`, `taken`, `total`) and its `function_coverage` (`name`, `line`, `calls`) when the LCOV report has branch and function records. The JSON format is versioned by `report_version`. Its `dependencies` list each package's ecosystem, name, version, package URL, lockfile, whether it's direct where the lockfile says, and its license where recorded. Its `rule_settings` are the `[rules]` settings of `sonda.toml` the scan ran with (`disabled`, `enabled`, `severity` and, when there are any, `ignore`: the `[[rules.ignore]]` entries), so a sonda server can show why a rule reports nothing ([ADR-0016](docs/adr/0016-rule-settings-on-the-server.md)), and, from `sonda scan --upload`, its `rule_profile`, the server's rule profile it applied (`name`, `revision`). Its `active_rules` are the ids of the rules the scan ran, so a server can tell a fixed finding from one whose rule didn't run. A taint finding (ADR-0027) has a `flow`: the path its value took, each step a `message`, a span (`line`, `column`, `end_line`, `end_column`) and, when the step is in another file than the issue, that file's `path`, from the source to the sink; other issues have none. SARIF has the same path as the result's `codeFlows`. `sonda sbom` stamps the SBOM with the current time, or with `SOURCE_DATE_EPOCH` when set, for reproducible output.

Exit codes: `0` means the gate passed, `1` means it failed, and `2` means an error (bad config, unknown rule id, git failure, and so on). Use `--no-gate` to always exit 0. With an upload, the server's gate decides, so findings accepted or marked false positive on the server no longer fail the build (see [docs/server.md](docs/server.md#uploading-analyses)).

### Server

`sonda-server` keeps analyses over time and serves the web app:
- the Overview and its drill-downs;
- issues with triage;
- the rule catalog;
- users with roles.

It runs with Docker Compose, as a `sonda` container plus PostgreSQL. See
[docs/install.md](docs/install.md#adding-the-server) to install it and
[docs/server.md](docs/server.md) for the rest.

### GitHub Actions

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0            # sonda needs the base branch or the pushed range
- run: cargo install --git <this repo> sonda
- run: sonda scan . --format sarif -o sonda.sarif   # new code: the PR's or the push's changes
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: sonda.sarif
```

## Configuration

`sonda.toml` in the project root (or `--config FILE`). Run `sonda init` for a commented default. Unknown keys, rule ids and metrics are errors, not ignored.

```toml
[scan]
exclude = ["**/node_modules/**", "**/dist/**", "**/*.min.js"]
# `exclude` replaces the defaults (node_modules, dist, build, vendor, *.min.js),
# so repeat the ones you want. Test fixtures that are deliberately wrong
# ("**/fixtures/**", a linter's "**/resources/test/**") belong here too.
max_file_size_kb = 1024    # larger files are skipped with a warning
skip_minified = true       # skip JS/TS that looks minified (average line > 200 chars)
skip_generated = true      # skip files whose first lines say they're generated
file_timeout_secs = 10     # per-file parse + rule-matching budget
git_timeout_secs = 120     # each git process used for new code
new_code = "auto"          # or "none", or a git ref such as "origin/main" (needs git; ADR-0010)
# baseline = "sonda-baseline.json"   # issues to leave out; read from the project by default (ADR-0029)

[rules]
enabled = ["js/prefer-const"]   # rules that are off by default (`sonda rules` marks them)
disabled = ["js/no-console"]

[rules.severity]
"common/function-length" = "minor"

# Rules that don't report in some paths; the files are still analyzed and measured (ADR-0034).
[[rules.ignore]]
paths = ["db/legacy/**", "**/*_generated.rb"]   # gitignore-style, from the scan root
rules = ["ruby/sql-interpolation", "common/*"]  # rule ids, or a prefix and `*`

[thresholds]
cognitive_complexity = 15  # default: 15, and 25 for C and C++, as SonarQube
function_lines = 80
parameters = 7             # default: 7, and 13 for Python, as SonarQube

[java]
version = 17               # the Java version targeted; unset, read from pom.xml or build.gradle

[duplication]
min_tokens = 100
min_lines = 10

[[gate.conditions]]
metric = "new_bugs"        # fail when new_bugs > 0
op = "gt"
threshold = 0

# Optional: fail on any dependency with a known blocker or critical
# vulnerability, not only the ones a change brought (the default gate's
# new_severe_vulnerable_dependencies). Needs advisory data: `--advisories DIR`,
# or a server with advisories.
[[gate.conditions]]
metric = "severe_vulnerable_dependencies"
op = "gt"
threshold = 0
```

Gate metrics: `files`, `lines`, `ncloc`, `functions`, `complexity`, `cognitive_complexity`, `issues`, `bugs`, `vulnerabilities`, `code_smells`, `blocker_issues`, `critical_issues`, `major_issues`, `debt_minutes`, `duplicated_lines`, `duplicated_lines_density`, `coverage`. Most also have a `new_` variant for new code only: `new_lines`, `new_issues`, `new_bugs`, `new_vulnerabilities`, `new_code_smells`, `new_blocker_issues`, `new_critical_issues`, `new_major_issues`, `new_debt_minutes`, `new_duplicated_lines`, `new_duplicated_lines_density` and `new_coverage`. For dependencies: `vulnerable_dependencies` and `severe_vulnerable_dependencies` (packages with a blocker or critical known vulnerability), and `new_vulnerable_dependencies` and `new_severe_vulnerable_dependencies` (those whose finding wasn't there at the new-code reference: added, or moved into an affected version), which have data only when checked against advisories. Each finding in the report's `vulnerabilities` says whether it's new (`is_new`). A condition on a metric with no data, such as coverage without a report, is shown as "no data" and does not fail the gate. Some conditions are "ignored" instead, with the reason, and don't fail it either: as in SonarQube, with fewer than 20 new lines, those on `new_coverage`, `new_duplicated_lines` and `new_duplicated_lines_density` (one uncovered line in a two-line change is 50% coverage); and without advisory data, those on dependencies. The default gate fails on new bugs, new vulnerabilities, coverage of new code below 80%, duplication of new code above 3%, and new dependencies with a blocker or critical known vulnerability.

## Web app

[`web/`](web/) is sonda's web app, served by the server: the Overview,
projects and their analyses, issues with triage, security, quality gates and
profiles, rules, and administration. It's built from the design handoff in
[`docs/designs/`](docs/designs/), and also runs against mock data for
development. See [web/README.md](web/README.md).

## How it works

Each file is parsed with [tree-sitter](https://tree-sitter.github.io/). sonda
runs the rules' queries and structural checks on it and collects metrics and
tokens. For JavaScript/TypeScript and C#, a semantic layer adds the scopes
and symbols the deeper rules need, and for C# each function's control flow
and the types of its expressions
([ADR-0008](docs/adr/0008-semantic-layer.md)). Duplication is then
detected across all files, new code is computed from git, and everything is
combined into measures and a quality gate.
[ARCHITECTURE.md](ARCHITECTURE.md) describes the pipeline and the layers.

## Security

sonda treats the repository it analyzes as untrusted input:
- It never runs code from the repository, and it only asks git to read
  objects.
- One file can't crash or stall a scan.
- Symlinks are not followed.
- Control characters from the repository are escaped before they reach your
  terminal.

In CI, load `sonda.toml` from a trusted place so a pull request can't weaken
its own gate. [SECURITY.md](SECURITY.md) has the threat model, the known
limitations, and how to report a vulnerability.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md), including [how to add a rule](CONTRIBUTING.md#adding-a-rule). Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## Compared with SonarQube

sonda covers SonarQube's core loop: analyze, measure, judge new code, and
gate the build, with a server that keeps the history, tracks triage and
decorates pull requests on GitHub. Its more than 2,000 rules cover most of
SonarQube's rules for JavaScript, TypeScript, Python, Java and C#; Rust is
earlier
([progress](docs/sonar-parity/README.md)). It does not (yet) have:

- **Taint analysis for C/C++.** Seven C# rules
  follow a value from an ASP.NET Core request into a SQL query, an OS
  command, a file path, a redirect, an outgoing request, an XPath expression
  or an LDAP filter within a file, through the functions it calls, and six
  JavaScript and TypeScript rules follow one from an Express, Koa, Fastify,
  Next.js or NestJS request into a query, a command, a path, a redirect, an
  outgoing request or `eval`, and eight Python rules follow one from a
  Flask, Django, FastAPI or aiohttp request, all through the project's
  other files too, and eight Java rules follow one from a servlet, Spring
  or JAX-RS request into the same kinds of sink, through the methods of
  the same file and into and out of the project's other files, and five
  Rust rules follow one from an axum or actix-web handler's extractors
  (`Query`, `Path`, `Json`, `Form`), a routed function's parameters or a
  request's accessors into the same kinds of sink, through the functions
  of the same file and the modules the handler calls into, and the rules
  for C and C++, Go, PHP and Ruby do the same from those languages' own
  request sources; each shows its path
  ([ADR-0027](docs/adr/0027-taint-analysis.md), phases T1 to T4). Java's
  can't tell apart overloads of one name and arity, so it follows none of
  them. For injection
  elsewhere, sonda has narrower rules that
  flag the risky shape itself, such as a query built from strings
  (`sql-built-dynamically` in Java, JavaScript, Python and C#). SonarQube's
  taint analysis is part of its commercial editions: the free Community
  Build doesn't have it either, and the rule counts above are against the
  Community Build.
- Pull request decoration on GitLab and Bitbucket, single sign-on, and some
  of the server's screens ([roadmap](docs/roadmap.md)).

## Roadmap

What 1.0 still needs is in [docs/release-1.0.md](docs/release-1.0.md):
weeks of real use, findings compared with SonarQube's, performance limits,
and Safari and Firefox. What comes after it is below, each in a 1.x
release; [docs/roadmap.md](docs/roadmap.md) says why each waits and where
it plugs in.

- [x] Server: store analyses, track trends, web dashboard, users and roles
- [x] Pull request decoration on GitHub ([ADR-0021](docs/adr/0021-pull-request-decoration.md))
- [x] Dependencies: SBOMs and known vulnerabilities ([ADR-0009](docs/adr/0009-dependencies-and-advisories.md))
- [ ] An equivalent for every SonarQube rule key in the supported languages ([ADR-0007](docs/adr/0007-sonarqube-rule-parity.md); progress in [docs/sonar-parity/](docs/sonar-parity/README.md))
- [ ] Taint analysis for injection-style vulnerabilities: built for C#, JavaScript/TypeScript, Python, Java, Rust, C/C++, Go, PHP and Ruby (across files for all but C#) ([ADR-0027](docs/adr/0027-taint-analysis.md))
- [ ] Reachability: rank findings by whether a public entry point reaches them ([docs/roadmap.md](docs/roadmap.md#security-cweowasp-mapping-hotspots-reachability))
- [ ] Pull request decoration on GitLab and Bitbucket ([docs/roadmap.md](docs/roadmap.md#pull-request-decoration-github-gitlab-and-bitbucket))
- [ ] Single sign-on (OpenID Connect): designed, deferred ([docs/roadmap.md](docs/roadmap.md#single-sign-on-openid-connect))
- [ ] AI auto-fix: the server opens a pull request with a fix, which a person reviews; Copy as prompt covers fixing with an assistant today ([docs/roadmap.md](docs/roadmap.md#ai-auto-fix-issues-bugs-and-coverage-gaps-as-pull-requests))
- [ ] More lockfile formats: Go, Gradle, Bun's binary `bun.lockb` ([docs/roadmap.md](docs/roadmap.md#dependencies-sbom-and-known-vulnerabilities))
- [x] JaCoCo and Cobertura coverage import
- [ ] Caching, to skip re-analyzing unchanged files
- [x] Baseline file to accept existing issues without suppressing them line by line
- [ ] More languages (Go, PHP and Ruby are built; Kotlin)

The last two are in [docs/roadmap.md](docs/roadmap.md#scanner-additions)
too, with the smaller deferred items.

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.

