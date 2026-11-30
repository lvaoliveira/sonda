# Contributing

Thanks for helping! Start with [ARCHITECTURE.md](ARCHITECTURE.md) for the
layout and [docs/engineering-standards.md](docs/engineering-standards.md) for
the bar every change must meet. Report security issues privately: see
[SECURITY.md](SECURITY.md).

## Setup

Install Rust with [rustup](https://rustup.rs). The minimum supported version
is 1.90 (see `rust-version` in the root `Cargo.toml`).

```sh
cargo build
cargo run -p sonda -- scan path/to/project
cargo install cargo-deny cargo-audit cargo-llvm-cov   # optional, CI runs them too
```

## Before you open a pull request

All of these must pass. CI runs them too, with the tests on Linux and
Windows, and on macOS in a workflow of its own (`macos.yml`) that doesn't
block a merge: GitHub's macOS runners are often short of capacity. On a
pull request, CI runs only the jobs that test what it changes
(`scripts/ci-changes.sh`): a change to the docs runs none, one to the web
app the web, Docker and `lint` jobs (`lint` checks its complexity). Pushes
to `main` and changes to the workflows run everything.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --all-features
cargo test --workspace --doc
cargo doc --workspace --lib --no-deps
cargo run -q -p sonda -- rules --format markdown | diff - docs/rules.md
cargo run -q -p sonda -- scan . --no-gate -f json -o /tmp/self.json && scripts/check-complexity.sh /tmp/self.json
cargo deny check && cargo audit
```

Please make sure your change also follows these:

- **Tests for every change.**
  - A bug fix includes a test that fails without the fix.
  - Changes that touch untrusted input (file contents, names, git) include a
    test with hostile input.
- **Property tests** (`proptest`) use a fixed seed, so CI is deterministic.
  When changing a parser or the analysis, also run a few other seeds, for
  example `PROPTEST_RNG_SEED=7 cargo test`. A failure prints a minimal input;
  turn it into a named regression test.
- **The domain stays pure.** Don't add I/O outside `scanner.rs`, `git.rs`,
  `lib.rs` and the interface layer; the `architecture` tests will fail.
- **Output stays deterministic.** Never let `HashMap` order or thread timing
  reach a report.
- **No `unwrap`/`expect`/`panic!` on production paths** unless a comment
  states why it can't fail.
- **No function over the complexity thresholds**, in any language:
  cognitive complexity 15, as SonarQube's, and Python's function
  complexity. `scripts/check-complexity.sh` lists any, and CI's `lint`
  job fails on them, so a function is split when it's written rather
  than refactored later. Split by what the code does: a helper per case
  of a `match`, per kind of node, per step of a walk.
- **Dependencies are rare.** Say in the PR why the standard library or an
  existing dependency isn't enough, and check its license against
  `deny.toml`.
- **Docs move with the code.** Update README, ARCHITECTURE and the ADRs
  when behavior changes, and add a changelog fragment: a file in
  [`changelog.d/`](changelog.d/README.md), not an edit to `CHANGELOG.md`,
  so pull requests don't conflict there.

## A rule that reports what it shouldn't

A false positive is a bug in a rule, and a good one to fix. Reports come
through the [false positive form](https://github.com/lvaoliveira/sonda/issues/new?template=false-positive.yml)
(the `false-positive` label): the rule's id, the version, the smallest code
that shows it, and whether SonarQube reports it too.

1. Reproduce it: add the code to the rule's tests, as a case it must leave
   alone, and see the test fail.
2. Decide which kind it is. If SonarQube reports the same thing, sonda is
   at parity and the question is whether the rule should differ (say why in
   its description, as `js/sort-without-compare` does for strings). If
   SonarQube doesn't, sonda is wrong: fix the rule, and when a
   [comparison](#rules-equivalent-to-sonarqubes) already covers the
   language, rerun it.
3. Fix the rule's query or its filter, never the example alone, and keep
   what it still has to flag in the test beside the new case.

## Adding a rule

Most rules are a tree-sitter query that captures the offending node as
`@match`, plus an optional filter function. Add the rule to its language's
file in `crates/sonda-core/src/rules/catalog/` (`js.rs`, `py.rs`, `java.rs`,
`c.rs`; `common.rs` holds structural rules):

```rust
Rule {
    id: "js/no-eval",
    name: "eval() should not be used",
    description: "eval() executes arbitrary strings as code and is a common injection vector.",
    message: "Remove this use of eval().",
    category: Vulnerability,
    severity: Critical,
    effort_minutes: 30,
    sonar: &[related("S1523")],
    check: Check::Query {
        langs: JS_TS,
        query: r#"(call_expression function: (identifier) @f (#eq? @f "eval")) @match"#,
        filter: None,
    },
    example: Some(Example {
        lang: Lang::JavaScript,
        bad: "eval(userInput);",
        good: "JSON.parse(userInput);",
    }),
},
```

- The `example` is mandatory. Tests check that the rule flags `bad`, ignores
  `good`, and compiles for every language in `langs`. Make `good` cover the
  false positive you most expect, as `js/eqeqeq` does with `x == null`.
- Node kinds differ between grammars and grammar versions. To see the tree
  for a snippet, parse it in a test and print `root_node().to_sexp()`.
- Match named nodes, not keyword tokens: the keyword `function` shares its
  text with a node kind.
- Regenerate the docs with
  `cargo run -q -p sonda -- rules --format markdown > docs/rules.md`.
- A new catalog module is registered with one line in `catalog/mod.rs`'s
  `MODULES`: `(name::RULES, name::OFF_BY_DEFAULT)`, or `&[]` when all its
  rules are on.
- **Off by default:** a rule outside SonarQube's default profile that
  reports a style choice many codebases make on purpose goes in its own
  module's `OFF_BY_DEFAULT`, just above `RULES`, with a comment saying why.
  There is no shared list, so rule PRs don't collide; a test checks that a
  module lists only its own rules.
- **No rule counts in the changelog.** `docs/rules.md` has the number,
  and a count in an entry is wrong after the next rule PR.

Rules run on every file, including generated and minified ones, so keep
them linear in the file's size:

- **Look down, not up.** `Node::parent()` and sibling lookups walk from the
  root, so calling them for a common node (every `if`, every object member)
  is quadratic on deep or wide code. Capture the container instead (the
  object, the switch body, the `finally` block) and walk its children.
- **Prefer patterns without later child steps on deep nodes.** A pattern
  like `(binary_expression right: ...)` or `operator: ...` stays in progress
  while the left operand's subtree is matched, which is quadratic on long
  `a + b + ...` chains. Match `(binary_expression) @match` and check the
  operator in the filter.
- **Watch for unanchored child steps.** `(statement_block (statement_block))`
  stays open over the whole outer block, so it's quadratic on deep
  nesting. Capture the outer node and find the child with a `Find` filter,
  which can report a node other than the captured one.
- **Compare text in the filter, lengths first**, rather than `#eq?` on
  captures that can be large.
- `large_and_deep_code_stays_fast` in `catalog/js.rs` guards these shapes.

### Rules equivalent to SonarQube's

sonda is working towards an equivalent for each SonarQube rule key
([ADR-0007](docs/adr/0007-sonarqube-rule-parity.md)). What's covered and
what's left is in [docs/sonar-parity/](docs/sonar-parity/), one CSV per
language.

- **Write your own.** Name, description, message, examples and check are
  all sonda's own. **Never copy SonarSource's text, code or test cases.**
- **Record the key** in `sonar`:
  - `exact("S3504")` when the rule has the same intent and scope.
  - `related("S1523")` when it overlaps but differs, for example a
    syntactic check for what SonarQube does with taint analysis.

  A JavaScript rule also covers the TypeScript key with the same number.
- **Record its standards** in `rules/catalog/standards.rs`: the CWE ids
  and OWASP Top 10 2021 categories the rule relates to. Every
  vulnerability rule needs at least one CWE id (a test checks), and for an
  exact key they should match SonarQube's, which the refresh below reports.
  The 2025 categories follow from the CWE ids; a test checks that every
  rule with a 2021 category gets one.
- **Check it on real code.** Scan the reference projects and review every
  finding. A rule that misfires doesn't ship.
- **Refresh the compatibility table:**
  `python3 scripts/sonar_parity.py --server URL --token-file FILE`.
- **Compare findings on real code** with SonarQube's, on the same commit,
  as [docs/sonar-parity/comparing.md](docs/sonar-parity/comparing.md)
  describes; the results are in
  [differences.md](docs/sonar-parity/differences.md).

## Fuzzing

`fuzz/` has [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets:
- `analyze` runs arbitrary input through every grammar. The first byte
  picks the language.
- `config` parses arbitrary `sonda.toml` contents.

They need nightly Rust:

```sh
rustup toolchain install nightly && cargo install cargo-fuzz
CFLAGS="-fsanitize-coverage=inline-8bit-counters,pc-table" \
  cargo +nightly fuzz run analyze fuzz/corpus/analyze fuzz/seeds/analyze -- -max_total_time=300
```

`CFLAGS` instruments the C grammars as well, so the fuzzer can explore them.
On Linux, add `-fsanitize=address` to it, and set `CC=clang`, to also catch
memory errors in the C code. That flag doesn't work with Apple clang.

The `Fuzz` workflow runs both targets weekly with AddressSanitizer, and for
60 seconds on pull requests that touch `crates/sonda-core/` or `fuzz/`. A crash is saved
as a workflow artifact. Reproduce it with `cargo +nightly fuzz run <target>
<file>`, then turn it into a regression test.

## The worker sandbox

The warning "killed by the sandbox" means a worker made a system call
outside the Linux allow-list (`crates/sonda-core/src/sandbox/linux.rs`). This usually follows
a dependency or std update. To find the call:
1. Reproduce with `--jobs 1`.
2. Compare against `--sandbox off`.
3. Trace the worker with
   `strace -f -o trace sonda scan <dir> --sandbox off`, looking at what the
   `__worker` process does after it writes its ready frame.

Add a call to the allow-list only if it cannot reach files, the network or
other processes, and say why in a comment.

## Releasing

1. In a pull request: set `version` in `Cargo.toml` (the workspace's, which
   every crate shares, and the `sonda-core` requirement beside it, which a
   new minor version no longer satisfies), update both lockfiles (`cargo update -w`, and
   `cargo update --manifest-path fuzz/Cargo.toml -p sonda-core` for the
   fuzz crate's own), and run `scripts/changelog.sh release x.y.z`: it moves
   the fragments in `changelog.d/` and `CHANGELOG.md`'s `Unreleased` entries
   under `## [x.y.z] - date` and deletes the fragments. Add a short summary
   above its headings. Point the install commands at the new tag
   (`git grep -n 'v<previous version>' docs`) and the false-positive form's
   version placeholder (`.github/ISSUE_TEMPLATE/false-positive.yml`). Merge it.
2. Optionally, try it first: tag the merge commit `vx.y.z-rc.1` and push
   that. It runs everything a release does, for real, and publishes a
   pre-release, with the image tagged `x.y.z-rc.1`: try those on a server.
   CI's "last release" (the `compat` and `upgrade` jobs) skips pre-releases.
   Another candidate is `-rc.2`, and so on.
3. Tag the merge commit and push the tag: `git tag vx.y.z && git push origin
   vx.y.z`.

The tag runs `.github/workflows/release.yml`: it checks the tag matches
`Cargo.toml` and has changelog notes, builds the static Linux CLI on x86_64
and arm64, checks each parses every language in its sandbox
(`scripts/check-languages.sh`) and reports the version, and publishes the
release with the binaries, their checksums and the changelog section as
notes. It also publishes the server image to
`ghcr.io/<owner>/sonda:<version>` (built on an amd64 and an arm64 runner,
each checked to report the version, then merged into one tag) and adds its
digest to the notes. Each binary and the image get a build provenance
attestation and an SBOM (CycloneDX, from `sonda sbom` on the lockfiles they
were built from), attested and attached to the release. The first push creates the package private: make it
public once, under the repository's Packages settings. Until every binary is attached it stays a draft; if a job fails,
fix it on `main`, delete the draft and the tag, and tag again. A macOS job
that never gets a runner (GitHub's are often short) needs no fix: rerun it
with `gh run rerun <run> --failed`.

## Self-analysis

sonda and SonarQube both analyze sonda's own code, so their results on the
same commit can be compared (`.github/workflows/self-analysis.yml`). It
runs after CI passes on `main`, or by hand from the Actions tab, on a
self-hosted runner where both servers are: sonda on `localhost:9300`, and
SonarQube at `SONAR_HOST_URL`. Both analyze the web app, the scripts and
the Rust crates (`sonar-project.properties`), with the coverage CI's
`coverage` job measured. The web app's coverage is `pnpm test:coverage`.
`sonda.toml` sets the function-length threshold to SonarQube's, so the two
flag the same functions.

**This repository is public, so the runner needs one setting first.** A
pull request from a fork runs its own copy of the workflows, and could aim
one at the self-hosted runner. Under Settings → Actions → General, set
"Approval for running fork pull request workflows from contributors" to
**Require approval for all external contributors**, and read a fork's
workflow changes before approving its run. The self-analysis itself never
runs on a pull request.

Setting it up on the server:

1. Register a runner for this repository, in a directory of its own,
   following Settings → Actions → Runners → New self-hosted runner, with
   the label `sonda`:
   `./config.sh --url https://github.com/<owner>/sonda --token <token> --labels sonda`,
   then `sudo ./svc.sh install && sudo ./svc.sh start`. It needs Docker, to
   build the CLI (`scripts/install-cli.sh`); Node and Rust are installed by
   the workflow.
2. In sonda, an admin creates the project `sonda` (Projects → Connect a
   repository, choosing "This machine") and keeps its upload token. The
   workflow Connect offers isn't needed: this one replaces it.
3. In SonarQube, create the project `sonda` and a token for it.
4. Add the repository secrets `SONDA_TOKEN`, `SONAR_TOKEN` and
   `SONAR_HOST_URL` (such as `http://localhost:9000`).

**Pull requests are analyzed too, apart**
([ADR-0028](docs/adr/0028-scan-then-upload-apart.md)):
`.github/workflows/pr-scan.yml` scans each one on GitHub's runner, without
secrets, and `.github/workflows/pr-upload.yml`, which runs as `main` has
it, sends the scan to sonda on the same runner, with the CLI built from
`main`. sonda then decorates the pull request, with the project linked to
the repository and the GitHub App installed on it (docs/server.md). For
Dependabot's pull requests, add `SONDA_TOKEN` as a Dependabot secret too.

## Commits and pull requests

- Keep each change small and focused, with a message that explains *why*.
- Mention breaking changes (CLI flags, config keys, report formats, the
  public library API) in the PR and in a changelog fragment; what
  [docs/stability.md](docs/stability.md) promises needs a deprecation first.
- A change that makes a rule report something new or stop reporting
  something has a `changed-rule-results` fragment, naming the rule, since a
  new finding can fail someone's gate.
- Contributions are licensed under MIT OR Apache-2.0, the project's license.

### Cleaning up after merges

Parallel work leaves worktrees, local branches and `target/` folders
behind, and on macOS a busy worktree's `target/` grows by tens of GB in
days. `scripts/clean-merged.sh` prints what it would clean, and `--yes`
cleans it:
- worktrees whose work is merged, with no uncommitted changes and nothing
  changed in them for 12 hours (never the main one);
- local branches whose work is merged, into `main` or as a merged pull
  request (so squash merges count);
- in the worktrees left, build files unused for 3 days, then the oldest
  until each `target/` is under 20 GB (needs `cargo install cargo-sweep`).

Run it by hand or nightly, when no work is in flight; a worktree in use is
kept by the 12-hour rule, but its next build after a sweep is slower.

## AI-assisted contributions

These are welcome, under the same bar. [CLAUDE.md](CLAUDE.md) summarizes the
non-negotiables for coding agents. You are responsible for reviewing and
testing everything you submit.
