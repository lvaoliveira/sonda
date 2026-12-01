# sonda

**Static analysis and quality gates in a single binary. No server required.**

[![Latest release](https://img.shields.io/github/v/release/lvaoliveira/sonda)](https://github.com/lvaoliveira/sonda/releases/latest)
[![CI](https://github.com/lvaoliveira/sonda/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/lvaoliveira/sonda/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)
[![Platforms: Linux, macOS, Windows](https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey)](docs/install.md)

sonda is an open-source static analyzer for JavaScript/TypeScript, Python,
Java, C#, C/C++, Rust, Go, PHP and Ruby. It finds bugs, vulnerabilities and
code smells, measures complexity, duplication and coverage, and fails your
build when **new code** doesn't meet your quality gate.

It runs as one binary, locally or in CI: no server, no account, and your
code never leaves the machine. When a team wants history, triage and pull
request decoration, add the optional self-hosted server.

## Quick start

```sh
curl -fsSL https://sonda.sh/install | sh   # Linux and macOS (Apple Silicon)
cd your-project
sonda scan .
```

That's it: no config file needed. To judge only what your branch changed:

```sh
sonda scan . --new-code origin/main
```

The script checks the binary against the release's checksums and installs it
in `~/.local/bin`; if that isn't on your `PATH`, it prints the commands to
add it. Windows, manual downloads, containers and building from source are
in [docs/install.md](docs/install.md).

## sonda in action

A branch adds a search endpoint to a small Express app. sonda compares it
with `main` and fails the gate on what the branch introduced:

```text
$ sonda scan . --new-code main
src/orders.js
*   15:22   BLOCKER   Vulnerability  js/sql-built-dynamically         Use a parameterized query.
*   15:22   BLOCKER   Vulnerability  js/sql-injection                 Don't build this query from the request's values; pass them as parameters.
*   16:19   MAJOR     Bug            js/eqeqeq                        Use '===' or '!==' instead.

Summary (new code = changes since main, marked *)
  Files 1 · Lines of code 16 · Functions 2 · Complexity 3
  Bugs 1 (1 new) · Vulnerabilities 2 (2 new) · Code smells 0 (0 new)
  Duplication 0.0% · Coverage n/a (new code n/a) · Debt 50min

Quality gate: FAILED
  ✗ fails if new_bugs > 0 (actual: 1)
  ✗ fails if new_vulnerabilities > 0 (actual: 2)
  – fails if new_coverage < 80 (actual: no data, ignored: fewer than 20 new lines)
  – fails if new_duplicated_lines_density > 3 (actual: 0, ignored: fewer than 20 new lines)
  – fails if new_severe_vulnerable_dependencies > 0 (actual: no data, ignored: no advisory data)
```

The exit code is 1, so the same command is a CI check. `js/sql-injection` is
taint analysis: it followed `req.query.status` into the query. In JSON and
SARIF reports, each step of that path is listed.

<!-- TODO: add a real screenshot of the server's project Overview (Overview
page of a project with a few analyses: gate status, new-code issues, coverage
and duplication trends), captured from a running sonda-server, saved under
docs/images/ and linked here. Don't use the docs/designs/ mock-ups. -->

**CLI or server?** The CLI is the whole analyzer and needs nothing else. The
server is optional:

| | CLI (`sonda`) | Server (optional) |
|---|---|---|
| Runs | On your machine or a CI runner | Docker Compose, with PostgreSQL |
| Gives you | A report, a gate verdict as the exit code, JSON, SARIF, SBOMs | History and trends, issue triage, quality gates and rule profiles managed in a web app, pull request decoration on GitHub, users and roles |
| Code leaves the machine | Never | Only what you upload to your own server |

## Why sonda?

- **Simple by default.** One binary with sensible defaults. There's no
  server, database or account to set up before the first scan.
- **The same check everywhere.** `sonda scan .` gives the same result on a
  laptop and in CI. People read the text report, tools read JSON or SARIF,
  and the exit code is the gate.
- **New code first.** The gate judges the changes on your branch, so a
  legacy codebase can adopt it today and improve as it changes ("clean as
  you code"). A baseline file accepts existing issues explicitly.
- **Central visibility when you need it.** Add the server later for history,
  triage and pull request decoration. The CLI doesn't change.
- **Safe on untrusted code.** sonda never runs code from the repository it
  analyzes and parses files in separate worker processes, sandboxed on Linux
  and macOS, so one hostile file can't crash or stall a scan
  ([SECURITY.md](SECURITY.md) has the threat model and limits).
- **Open source.** MIT or Apache-2.0. Rules ship with examples of what they
  should and shouldn't report, run as tests.

## Features

| Capability | What you get | Docs |
|---|---|---|
| Rules | More than 2,000 rules for bugs, vulnerabilities and code smells | [Rules](docs/rules.md) |
| Taint analysis | Follows a request's value into queries, commands, paths, redirects and other sinks, across files, and shows the path | [Languages](docs/languages.md#taint-analysis) |
| Security standards | CWE ids and OWASP Top 10 categories on security rules | [Rules](docs/rules.md) |
| Metrics | Lines of code, cyclomatic and cognitive complexity, duplication, technical debt | [Configuration](docs/configuration.md) |
| New code and quality gates | Every issue and metric reported overall and for new code; configurable gate conditions | [Quality gates](docs/configuration.md#quality-gates) |
| Coverage | Imports LCOV, JaCoCo XML and Cobertura XML | [Coverage](docs/usage.md#coverage) |
| Dependencies | Reads lockfiles offline, exports CycloneDX 1.6 or SPDX 2.3 SBOMs, checks against OSV advisories | [Dependencies](docs/usage.md#dependencies-and-sboms) |
| Reports | Text, JSON, and SARIF 2.1.0 for GitHub code scanning and IDEs | [Reports](docs/usage.md#reports) |
| Suppressions and baseline | `// sonda-ignore` comments, per-path rule settings, a baseline file | [Suppressing findings](docs/usage.md#suppressing-findings) |
| Speed | Parallel analysis and a cache for unchanged files; VS Code's 4 million lines in 30 s on 12 cores | [Performance](docs/performance.md) |
| Deterministic | The same code and config produce a byte-identical report | [CLI guide](docs/usage.md) |
| Server and web app | Optional: history, triage, rule profiles, pull request decoration | [Server](docs/server.md) |

## Supported languages

Every language is parsed, measured and checked by rules, with taint
analysis. The depth of the rule set differs:

| Depth | Languages |
|---|---|
| **Broad**: most of SonarQube's rules for the language have an equivalent | Java, JavaScript, TypeScript, C#, Python |
| **Growing**: 38 of SonarQube's 85 Rust rules covered exactly, 38 partly | Rust |
| **Focused**: a smaller rule set, not yet compared with SonarQube's (Go, PHP and Ruby are new in 0.4.0) | C, C++, Go, PHP, Ruby |

[docs/languages.md](docs/languages.md) has the file extensions, rule counts
and how each compares with SonarQube.

## CI/CD integration

sonda works in any CI that runs a shell: install it, run `sonda scan .`, and
the exit code is the check (`0` passed, `1` the gate failed, `2` an error).

### GitHub Actions

The official action, [lvaoliveira/sonda-action](https://github.com/lvaoliveira/sonda-action)
([on the Marketplace](https://github.com/marketplace/actions/sonda-static-analysis)),
installs a release binary, scans, uploads the SARIF report to GitHub code
scanning and fails the job when the gate fails:

```yaml
name: sonda
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
  security-events: write   # for the SARIF upload
jobs:
  sonda:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0   # sonda needs the base branch or the pushed range
      - uses: lvaoliveira/sonda-action@v1
        with:
          version: 0.4.0
```

- It downloads the pinned release binary, checked against the release's
  checksums and build attestation; nothing is compiled.
- New code is detected by itself: a pull request's changes against its base
  branch, or a push's commits. The job fails when the gate does; the job
  summary has the gate's conditions and the new issues.
- The findings show up in the repository's Security tab and on the pull
  request through GitHub code scanning. That needs code scanning available
  on the repository (public repositories, or GitHub Advanced Security);
  without it, set `upload-sarif: false`.
- Pull requests from forks are scanned and gated too; their read-only
  token can't upload SARIF, so that step is skipped for them.
- Load `sonda.toml` from a trusted place (the `config` input), so a pull
  request can't weaken its own gate.

The action's [README](https://github.com/lvaoliveira/sonda-action#readme)
has every input and output, a pull request workflow, monorepos, version
pinning and troubleshooting. To install the binary by hand instead, decorate
pull requests from a server, or handle forks and Dependabot through a
server, see [installing in GitHub Actions](docs/install.md#in-github-actions)
and [pull requests](docs/server.md#pull-requests).

## Optional server

`sonda-server` keeps every analysis and serves the web app: the Overview and
its drill-downs, issues with triage, security review, quality gates and rule
profiles, the rule catalog, and users with roles. On GitHub, it reports each
pull request's gate as a check run, with annotations on new issues and a
summary comment. It runs with Docker Compose, as a `sonda`
container plus PostgreSQL:

```sh
git clone --depth 1 --branch v0.4.0 https://github.com/lvaoliveira/sonda.git && cd sonda
scripts/setup-server.sh   # then open http://127.0.0.1:9000
```

Then send it analyses with `sonda scan . --upload`. See [adding the
server](docs/install.md#adding-the-server) for the first sign-in and upload,
and [docs/server.md](docs/server.md) for everything else.

## Documentation

| | |
|---|---|
| [Installation](docs/install.md) | All platforms, CI, containers, upgrading, uninstalling |
| [CLI guide](docs/usage.md) | Commands, new code, reports, suppressions, baseline, uploads, exit codes |
| [Configuration and quality gates](docs/configuration.md) | `sonda.toml` and every gate metric |
| [Supported languages](docs/languages.md) | Depth per language, taint analysis, comparison with SonarQube |
| [Rules](docs/rules.md) | The full rule catalog |
| [Server](docs/server.md) | Running the server, pull requests, users, tokens, backups |
| [Performance and limits](docs/performance.md) | Measured scan times and limits |
| [Stability](docs/stability.md) | What each release promises not to break |
| [Architecture](ARCHITECTURE.md) and [ADRs](docs/adr/) | How sonda is built and why |
| [Security](SECURITY.md) | Threat model, known limitations, reporting a vulnerability |
| [Roadmap](docs/roadmap.md) and [1.0 plan](docs/release-1.0.md) | What's next |
| [Changelog](CHANGELOG.md) | Every release's changes |

## Community and contributing

sonda is young, and real-world use is what improves it most:

- **Try it on your project** and share how it went in
  [Show and tell](https://github.com/lvaoliveira/sonda/discussions/categories/show-and-tell).
- **Report a false positive** with the
  [false-positive template](https://github.com/lvaoliveira/sonda/issues/new?template=false-positive.yml):
  the rule's id and the smallest code that shows it.
- **Suggest a rule or a feature** in
  [Ideas](https://github.com/lvaoliveira/sonda/discussions/categories/ideas).
- **Report a bug** in [Issues](https://github.com/lvaoliveira/sonda/issues);
  security vulnerabilities go privately, as [SECURITY.md](SECURITY.md) says.
- **Contribute**: [CONTRIBUTING.md](CONTRIBUTING.md) covers the setup, the
  checks, and [adding a rule](CONTRIBUTING.md#adding-a-rule).
- If sonda is useful to you, **star the repository**: it helps others find it.

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
