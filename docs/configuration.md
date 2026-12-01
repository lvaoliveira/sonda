# Configuration and quality gates

sonda reads `sonda.toml` in the project root (or `--config FILE`). Run
`sonda init` for a commented default. Without one, the defaults below
apply. Unknown keys, rule ids and metrics are errors, not ignored.

In CI, load `sonda.toml` from a trusted place so a pull request can't
weaken its own gate ([SECURITY.md](../SECURITY.md)).

With `sonda scan --upload`, a server's rule profile can override the
`[rules]` settings ([usage.md](usage.md#uploading-to-a-server)).

## sonda.toml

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

`[[rules.ignore]]` ([ADR-0034](adr/0034-rules-ignore.md)) differs from
`scan.exclude`: the files are still analyzed and measured, and the other
rules still report there. For one line, use a suppression comment instead
([usage.md](usage.md#suppressing-findings)).

## Quality gates

The default gate fails on new bugs, new vulnerabilities, coverage of new
code below 80%, duplication of new code above 3%, and new dependencies with
a blocker or critical known vulnerability. `[[gate.conditions]]` sets your
own. When the gate fails, `sonda scan` exits with 1
([usage.md](usage.md#exit-codes)).

Gate metrics: `files`, `lines`, `ncloc`, `functions`, `complexity`,
`cognitive_complexity`, `issues`, `bugs`, `vulnerabilities`, `code_smells`,
`blocker_issues`, `critical_issues`, `major_issues`, `debt_minutes`,
`duplicated_lines`, `duplicated_lines_density`, `coverage`. Most also have a
`new_` variant for new code only: `new_lines`, `new_issues`, `new_bugs`,
`new_vulnerabilities`, `new_code_smells`, `new_blocker_issues`,
`new_critical_issues`, `new_major_issues`, `new_debt_minutes`,
`new_duplicated_lines`, `new_duplicated_lines_density` and `new_coverage`.
For dependencies: `vulnerable_dependencies` and
`severe_vulnerable_dependencies` (packages with a blocker or critical known
vulnerability), and `new_vulnerable_dependencies` and
`new_severe_vulnerable_dependencies` (those whose finding wasn't there at the
new-code reference: added, or moved into an affected version), which have
data only when checked against advisories. Each finding in the report's
`vulnerabilities` says whether it's new (`is_new`).

A condition on a metric with no data, such as coverage without a report, is
shown as "no data" and does not fail the gate. Some conditions are "ignored"
instead, with the reason, and don't fail it either: as in SonarQube, with
fewer than 20 new lines, those on `new_coverage`, `new_duplicated_lines` and
`new_duplicated_lines_density` (one uncovered line in a two-line change is
50% coverage); and without advisory data, those on dependencies.

On a server, quality gates are managed in the web app, and the server's gate
decides an uploaded analysis ([server.md](server.md#quality-gates)).
