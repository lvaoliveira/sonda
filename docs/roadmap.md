# Roadmap: deferred work

Work that is planned but deliberately not done yet. Each item says why it
waits and where it plugs in, so it can be picked up without re-deriving the
context. Significant ones get an ADR when they start.

What 1.0 needs is in [release-1.0.md](release-1.0.md). Most of what's
below comes after it: 1.0 is a promise that upgrades don't break anyone,
not a feature list, and each of these can land in a 1.x release without
breaking that promise.

## At a glance

- [x] Server: store analyses, track trends, web dashboard, users and roles
- [x] Pull request decoration on GitHub ([ADR-0021](adr/0021-pull-request-decoration.md))
- [x] Dependencies: SBOMs and known vulnerabilities ([ADR-0009](adr/0009-dependencies-and-advisories.md))
- [x] JaCoCo and Cobertura coverage import
- [x] Caching, to skip re-analyzing unchanged files (`sonda scan --cache`, [ADR-0030](adr/0030-scan-cache.md))
- [x] Baseline file to accept existing issues without suppressing them line by line ([ADR-0029](adr/0029-baseline-file.md))
- [ ] An equivalent for every SonarQube rule key in the supported languages ([ADR-0007](adr/0007-sonarqube-rule-parity.md); progress in [sonar-parity/](sonar-parity/README.md))
- [ ] Taint analysis for injection-style vulnerabilities: built for C#, JavaScript/TypeScript, Python, Java, Rust, C/C++, Go, PHP and Ruby (across files for all but C#) ([ADR-0027](adr/0027-taint-analysis.md))
- [ ] Reachability: rank findings by whether a public entry point reaches them ([below](#security-cweowasp-mapping-hotspots-reachability))
- [ ] Pull request decoration on GitLab and Bitbucket ([below](#pull-request-decoration-github-gitlab-and-bitbucket))
- [ ] Single sign-on (OpenID Connect): designed, deferred ([below](#single-sign-on-openid-connect))
- [ ] AI auto-fix: the server opens a pull request with a fix, which a person reviews; Copy as prompt covers fixing with an assistant today ([below](#ai-auto-fix-issues-bugs-and-coverage-gaps-as-pull-requests))
- [ ] More lockfile formats: Go, Gradle, Bun's binary `bun.lockb` ([below](#dependencies-sbom-and-known-vulnerabilities))
- [ ] More languages: Go, PHP and Ruby are built; Kotlin ([below](#scanner-additions))

## Before or after 1.0

| Item | 1.0 | Why |
|---|---|---|
| [Firefox and the main pages](#smaller-items) | **before** (M4) | Sign-in has to work in the browsers people use; Safari's is checked. |
| [Pull request decoration](#pull-request-decoration-github-gitlab-and-bitbucket): GitLab and Bitbucket | after | GitHub's is built; the others reuse its design. |
| [Single sign-on](#single-sign-on-openid-connect) | after | Users, roles and tokens work without it; it adds sign-in methods, not changes. |
| [Taint analysis](#security-cweowasp-mapping-hotspots-reachability) | after | T1 to T4 are built: seven C# rules, `cs/sql-injection` and its kin, and six for JavaScript and TypeScript, within and across files, eight for Python, eight for Java, through the methods of the file and across files, five for Rust, through the functions of the file and across modules, and six for C and C++, through the functions of the file and across files by the headers a file includes, and five for Go, through the functions and methods of the file and across the files and packages of a project, seven for PHP and seven for Ruby, within a file and across a project's, Ruby's through classes and their parents ([ADR-0027](adr/0027-taint-analysis.md), [ADR-0033](adr/0033-ruby.md)); the shape rules cover injection where they don't reach. |
| [Reachability](#security-cweowasp-mapping-hotspots-reachability) | after | Ranks findings the server already reports. |
| [More lockfile formats](#dependencies-sbom-and-known-vulnerabilities) | after | Adds ecosystems; the SBOM formats don't change. |
| [AI auto-fix](#ai-auto-fix-issues-bugs-and-coverage-gaps-as-pull-requests) | after | Copy as prompt covers fixing with an assistant today ([ADR-0025](adr/0025-fixing-with-an-ai-assistant.md)). |
| [Teams](#smaller-items), [health score change](#smaller-items) | after | New screens on data the server keeps. |
| [Design features without data](#smaller-items) | after | Each needs its data captured first. |
| [Rest of semantic phase S1](#smaller-items) | after | Binders are built for Python, Java, Rust, C/C++, Go, PHP and Ruby; the name rules of Python, Java and C/C++ don't use them yet. |
| [Last C# rules](#smaller-items) | after | Two rules, each needing a new layer. |
| [OpenTelemetry traces](#smaller-items) | after | ADR-0019 decided traces wait. |
| [Query matching on very deep nesting](#smaller-items) | after | Only code nested past 20,000 levels; the timeout bounds it. |
| [More languages](#scanner-additions) | after | Go, PHP and Ruby are built ([ADR-0031](adr/0031-go.md), [ADR-0032](adr/0032-php.md), [ADR-0033](adr/0033-ruby.md)); Kotlin adds a language, and the promised formats don't change. |

Rule results improving after 1.0 is expected, and promised as such:
[stability.md](stability.md) leaves them out of the stability promise.

## Single sign-on (OpenID Connect)

**Status:** deferred (2026-10-30). Users sign in with username and password
([ADR-0006](adr/0006-users.md)). ADR-0006 already keeps room for SSO: a
user's `password_hash` is nullable, and accounts are never deleted.

### Design sketch

- **Identities table.** `identities (provider, subject, user_id,
  created_at)`, unique on `(provider, subject)`. `subject` is the provider's
  stable `sub` claim, never an email address, which can change or be
  reassigned. A user can have a password, one or more identities, or both.
- **Providers in config, not the database.** One OpenID Connect provider at
  first, configured like the other secrets:
  - `SONDA_OIDC_ISSUER` (discovery URL), `SONDA_OIDC_CLIENT_ID`,
    `SONDA_OIDC_CLIENT_SECRET_FILE`
  - `SONDA_PUBLIC_URL` (for the redirect URI)
  - optionally `SONDA_OIDC_ALLOWED_DOMAINS` and
    `SONDA_OIDC_ADMIN_GROUP`
- **Flow.** Authorization Code with PKCE.
  - `GET /api/sso/start` sets `state` and `nonce` in a short-lived,
    `HttpOnly` cookie and redirects to the provider.
  - `GET /api/sso/callback` checks `state`, exchanges the code, and
    validates the ID token: signature against the provider's JWKS (cached,
    refreshed when a `kid` is unknown), `iss`, `aud`, `exp`/`iat` with small
    clock skew, and `nonce`.
  - It then creates the same `__Host-` session cookie password sign-in uses.
    Sessions, roles, CSRF and audit don't change.
- **Matching a login to a user.**
  1. An existing identity `(provider, sub)`: sign that user in.
  2. Otherwise, if auto-provisioning is on and the email is
     `email_verified` and in an allowed domain: create a `member` (or an
     `admin`, if in the admin group) with a username derived from the
     email, no password, and the identity.
  3. Otherwise refuse, saying an admin must invite the user.

  **Never link to an existing password account by email alone.** That
  lets anyone who controls an address at the provider take over the
  account. Linking an existing user is an explicit action: the user signs
  in with their password, then connects SSO under Account. An admin can't
  link on someone's behalf.
- **Disabled users** stay refused, whatever the provider says.
- **Password sign-in** can be turned off once SSO works
  (`SONDA_PASSWORD_LOGIN=false`). Keep at least one break-glass admin with
  a password, documented, so a provider outage can't lock everyone out.
- **Web.** The sign-in page shows "Sign in with <provider>" next to, or
  instead of, the password form. Under Account, a user can connect or
  disconnect an identity. Administration shows each user's identities.

### Decisions to make when starting

- **Provisioning:** auto-provision by domain, or invite-only (an admin
  creates the user, who then connects SSO)?
- **Roles from the provider:** map groups to roles on every sign-in, or
  only on creation?
- **Crate:** `openidconnect` (complete, larger dependency tree) versus a
  small hand-written flow on `jsonwebtoken`. Apply the usual dependency
  review: maintenance, licenses, the 14-day minimum age.
- **More than one provider** at once, or exactly one?
- **Logout:** sonda only, or also the provider's session (RP-initiated
  logout)?

### Done when

- A user signs in through a real provider (Keycloak in Docker Compose for
  the tests) and gets a normal session. Disabled users are still refused.
- Tests cover the token checks: a forged signature, the wrong audience, an
  expired token, a replayed `nonce` and a mismatched `state` are all
  refused.
- Email-based takeover is impossible. A test proves an unverified or
  foreign email never links to an existing account.
- ADR-0007 records the decisions above. SECURITY.md and docs/server.md
  describe the setup.

## Security: CWE/OWASP mapping, hotspots, reachability

**Status:** the CWE/OWASP mapping is done (2026-10-30); security review
is done (ADR-0014, 2026-10-31); taint analysis is accepted, with its
first phase built (ADR-0027, 2026-11-07); reachability is planned, not started. The Security screen shows
vulnerabilities by severity, age, project, component, rule and OWASP
category. The design also has a hotspot review queue, and ranks findings
by whether they can be reached from a public entry point. Each needs its
own groundwork, smallest first:

1. **CWE and OWASP Top 10 mapping. Done.** Each rule records its CWE ids
   and OWASP Top 10 2021 categories (`rules/catalog/standards.rs`); its
   2025 categories are derived from the CWE ids with OWASP's own lists
   (`rules/owasp.rs`). Shown in `sonda rules`, SARIF taxonomies, the Rules
   page and the Security screen. `scripts/sonar_parity.py` reports drift
   of the 2021 categories from SonarQube's (SonarQube reports 2025 only in
   paid editions).
2. **Security review, instead of hotspots. Done.** SonarQube 26.7 has no
   hotspot rules any more: the old hotspots (weak hashing, cookie flags,
   CORS, ...) are vulnerabilities reviewed with issue statuses, as sonda
   already classifies them. [ADR-0014](adr/0014-security-review.md)
   adds a "false positive" status and reasons, takes accepted and
   false-positive issues out of the counts and the gate, gives the
   Security screen a review queue, and makes CI follow the server's gate
   when it uploads. Left for later: a review rating or "reviewed" gate
   metric, and bulk review.
3. **Taint analysis.** Following a value from a request to a query, a
   command or a path, as SonarQube's commercial editions do (S3649, S2076,
   S2083 and others), in
   [ADR-0027](adr/0027-taint-analysis.md): sources, sinks and sanitizers as
   data, then phases from one C# function (T1, built: seven rules, from
   `cs/sql-injection` to `cs/ldap-injection`)
   to JavaScript (T2), across functions (T3) and across files (T4), with
   the path shown on each issue (T1; T3, through the functions of the same
   file; T2, six JavaScript and TypeScript rules; and T4 for JavaScript and
   TypeScript, across files, are built; T4 for C#; and Python's eight
   rules, within and across files; Java's eight rules, from
   `java/sql-injection` to `java/ldap-injection`, are built through the methods of one file (T2, T3)  and across files, in both directions (T4)).
   The `*/sql-built-dynamically`-style rules flag the risky shape
   meanwhile, and stay.
4. **Reachability.** Whether a finding is on a path from a public entry
   point (an HTTP route, a CLI command).
   - Needs ADR-0008's data flow (S3) plus cross-file call summaries, which
     ADR-0008 defers to a later decision. It comes last, and reuses taint
     analysis's summaries (T3, T4).
   - Plugs into: a `reachable` flag on findings, used to rank the Security
     screen's "Fix these first".

## Dependencies: SBOM and known vulnerabilities

**Status:** built, per [ADR-0009](adr/0009-dependencies-and-advisories.md),
which supersedes the sketch below where they differ (2026-10-30): SBOMs,
server storage, advisory import and sync, matching, triage, the Security
screen and gate metrics, `new_vulnerable_dependencies` included. Left:
more lockfile formats (Go, Gradle; Bun's binary `bun.lockb`, which `bun install --save-text-lockfile` converts). sonda
analyzes a project's own code only. Its third-party dependencies are a
separate risk, and the one OWASP Top 10 2025 ranks third (A03, Software
Supply Chain Failures; A06 in 2021). This item has two parts: list what a project depends on (an
SBOM), then match that list against published vulnerabilities.

### Design sketch

- **SBOM from lockfiles, in the CLI.** `sonda scan` reads lockfiles:
  - `package-lock.json`, `pnpm-lock.yaml` and `yarn.lock`;
  - `Cargo.lock`, `poetry.lock`, `uv.lock`, pinned `requirements.txt`,
    `go.sum`, and Gradle lockfiles.

  It records each package's ecosystem, name, exact version, whether it's
  direct or transitive, and which lockfile it came from. It's offline,
  like the rest of a scan, and never runs a package manager or build tool
  (docs/engineering-standards.md). Maven's `pom.xml` has no resolved
  versions without running Maven, so it waits for a lockfile-like source.
- **Export** as CycloneDX 1.6 and SPDX 2.3 JSON (`sonda sbom`, or a report
  format), with package URLs (purl) as the identifiers both formats and
  every advisory database share.
- **Vulnerability data from OSV, matched on the server.**
  - [OSV.dev](https://osv.dev) aggregates the GitHub Advisory Database,
    RustSec, PyPI, Go and others. It keys advisories by ecosystem, package
    and affected version ranges, keeps CVE ids as aliases, and publishes
    bulk exports per ecosystem.
  - CVE.org is the registry of CVE ids, not a package-to-version index, so
    it can't match a lockfile on its own. NVD adds CVSS scores for CVE
    aliases.
  - The server keeps a local mirror, synced daily from OSV's exports, and
    matches each project's latest SBOM against it. This has two benefits:
    no dependency list leaves the network, and a newly published advisory
    shows up without a rescan. `sonda scan --offline-db DIR` could match
    in the CLI for users without a server.
- **Findings.** A new kind next to code issues: a vulnerable dependency,
  with:
  - the advisory id and its CVE aliases;
  - severity from CVSS where present;
  - the fixed version, if any;
  - its CWE ids, which plug into the standards from #37.

  Gate metrics: `new_vulnerable_dependencies` and
  `vulnerable_dependencies`, by severity.
- **Web.** A Dependencies tab per project (the SBOM, filterable, with
  licenses where lockfiles record them). The Security screen counts
  vulnerable dependencies and ranks them by severity and whether a fix
  exists. Later, reachability (above) can show whether the vulnerable
  function is actually called.

### Decisions to make when starting

- **An ADR**, since this changes the report model, the gate metrics, the
  upload format and the server's database.
- **Sources:** OSV only, or also GitHub's advisories directly and NVD for
  scores? Weigh licensing too: OSV data is CC-BY 4.0, and each source
  database has its own terms.
- **Where matching happens:** server-only, or also an offline CLI mode,
  and how the mirror is distributed to air-gapped installs.
- **Licenses:** report each dependency's license (and a license policy in
  the gate) now, or later?
- **Withdrawn advisories and suppressions:** how a team marks one as not
  applicable, with an audit trail like accepted issues.

### Done when

- Scans of the reference projects produce SBOMs that validate against the
  CycloneDX and SPDX schemas and match their package managers' own
  dependency trees.
- A known-vulnerable fixture (for example a pinned old `lodash`) is
  reported with the right advisory, CVE alias and fixed version. Upgrading
  it clears the finding on the next analysis.
- A new advisory synced into the mirror flags an already-analyzed project
  without a rescan.

## Pull request decoration: GitHub, GitLab and Bitbucket

**Status:** designed for GitHub in
[ADR-0021](adr/0021-pull-request-decoration.md) (accepted, 2026-11-02);
pull request analyses and their decoration on GitHub are built, and
follow triage without a new scan. The GitHub App is created
from the web app, rather than by hand
([ADR-0024](adr/0024-creating-the-github-app.md)). Pull requests whose CI
can't upload, from forks, from Dependabot, or to a server GitHub's
runners can't reach, are scanned and uploaded by separate workflows
([ADR-0028](adr/0028-scan-then-upload-apart.md)). As SonarQube does, the
result of analyzing a pull request (or GitLab merge request) shows on the
pull request itself: a summary comment, inline comments on new issues, and
a status check that can block merging when the gate fails. Today only
GitHub gets anything, by uploading SARIF to code scanning
([README](../README.md#github-actions)), and nothing ties it to the
server's gate.

### Design sketch

- **What appears on the pull request.**
  - **One summary comment**, edited in place on every push rather than
    added again: the gate (passed or failed, and which conditions fail),
    new issues by type and severity, coverage and duplication on new code,
    and a link to the analysis on the server.
  - **Inline comments** on new issues, on the lines the pull request
    changed only, each with the rule and a link to it. Capped per pull
    request (the rest are counted in the summary), and resolved when a
    later analysis finds the issue fixed. Accepted and false-positive
    issues (ADR-0014) aren't commented on.
  - **A status check** carrying the server's gate, so branch protection
    can require it.
- **Per forge.**
  - **GitHub** (github.com and Enterprise Server): a GitHub App, which
    gives the check run (with annotations), the comment and the inline
    review comments with scoped, short-lived tokens.
  - **GitLab** (gitlab.com and self-managed): a project or group access
    token; a merge request note, discussions on the diff, and a commit
    status (or an external status check).
  - **Bitbucket** (Cloud and Data Center): an app password, or an HTTP
    access token on Data Center; a pull request comment, and Code Insights
    reports with annotations plus a build status for the gate.
- **Connections.** An admin adds a connection per forge instance (its URL
  and credentials) on the Administration page, and binds each project to
  a repository on its Settings page (ADR-0017). The AI auto-fix item below
  uses the same connections and bindings.
- **Pull requests as analyses.** Today a pull request scan uploads as a
  branch. The upload needs to say it's a pull request: its key, its source
  and target branches, and the forge. The CLI detects these from GitHub
  Actions, GitLab CI and Bitbucket Pipelines variables, as it already
  detects a pull request's base for new code (ADR-0010), with options to
  set them elsewhere. The server keeps pull request analyses apart from
  branches (their own list on the project page, judged on their new code
  against the target branch) and removes them some days after the pull
  request is merged or closed.
- **Who posts.** The server, after it stores the analysis and evaluates
  the gate (ADR-0014), so the decoration matches what the server shows,
  and the forge credentials stay on the server instead of in every
  pipeline. Posting is asynchronous and retried; a forge that's down never
  fails the upload.

### Decisions to make when starting

- **An ADR**, since this adds the server's first outbound calls to
  forges, stored forge credentials, and pull requests as a kind of
  analysis.
- **Credentials:** encryption at rest, the narrowest scopes each forge
  allows, rotation, and never returning them from the API. Shared with
  AI auto-fix, so they're designed once.
- **Outbound connections are opt-in.** Besides the update check, which
  only reads GitHub's latest release ([ADR-0035](adr/0035-update-check.md)),
  the server makes none unless advisory sync is turned on; a deployment
  without a connection stays that way.
- **Pull requests from forks:** CI for a fork's pull request usually has
  no secrets, so it can't upload with a project token. Built as two
  workflows: the scan on GitHub's runner without secrets, saved as an
  artifact, and the upload by the default branch's `workflow_run`
  workflow, which has the token and a runner that reaches the server. It
  also covers Dependabot's pull requests and servers GitHub's runners
  can't reach ([ADR-0028](adr/0028-scan-then-upload-apart.md)).
- **Noise:** the inline-comment cap, whether to comment at all when the
  gate passes, and whether minor and info issues get inline comments.
- **Idempotence:** find sonda's own comment (by a hidden marker) to edit
  it, so a re-run or a second upload never duplicates comments, and
  inline comments map to issues by fingerprint.
- **Retention:** how long pull request analyses stay after the pull
  request closes, and whether they count anywhere outside their own page.

### Done when

- On a fixture repository on each of GitHub, GitLab and Bitbucket, a pull
  request that adds an issue gets one summary comment with the failing
  gate, one inline comment on the changed line, and a failed status check
  that branch protection uses to block merging.
- A push that fixes it updates the same summary comment to passed,
  resolves the inline comment, and turns the check green, without adding
  comments.
- An issue accepted on the server disappears from the summary and its
  inline comment is resolved, without a new scan.
- A forge that's unreachable doesn't fail the upload, and decoration
  catches up once it's back.
- Forge credentials never appear in an API response or a log line.

## AI auto-fix: issues, bugs and coverage gaps as pull requests

**Status:** planned (2026-10-30). What's built is the step before it:
**Copy as prompt** hands issues to the developer's own assistant
([ADR-0025](adr/0025-fixing-with-an-ai-assistant.md), 2026-11-04). An admin adds an AI API
token and connects a GitHub or GitLab repository. From an issue (or a
failing gate condition), the server asks the model for a fix and opens a
pull request or merge request with it. A person reviews and merges; sonda
never merges anything itself.

### Design sketch

- **What can be fixed.**
  - Issues: rules with a mechanical fix first (`js/eqeqeq`, `js/no-var`,
    unused imports and variables, `c/unsafe-string-function`), then bugs,
    vulnerabilities and code smells such as cognitive complexity.
  - Coverage: tests for uncovered new code, from the LCOV data the report
    already carries.
  - Entry points: a "Fix with AI" action on an issue, a bulk action on a
    filtered list, and later an option to fix everything that fails the
    gate on a branch.
- **Integrations.** The forge connections and project bindings from pull
  request decoration (above): a GitHub App, a GitLab project or group
  token, or a Bitbucket token. The server clones the branch, applies the change on a new
  `sonda/fix-<issue>` branch, and opens the PR or MR. The description
  links the issue, its rule and the analysis that found it.
- **AI provider.** One server-wide API token to start (Anthropic first,
  behind a small provider trait so others can follow), set by an admin and
  never returned by the API once saved.
- **Verify before proposing.** Re-run `sonda scan` on the patched tree and
  open the PR only if the original issue is gone and no new issue appears
  in the changed files. Run the project's own tests where a command is
  configured. For coverage fixes, require the new tests to pass and the
  covered lines to rise. A fix that fails any check is reported on the
  issue and not proposed.
- **Review stays human.** Draft PRs by default, the diff and the model's
  reasoning in the description, a per-run limit on files and lines
  changed, and no auto-merge.

### Decisions to make when starting

- **An ADR**, since this adds outbound calls to a third party, stored
  credentials for the AI provider and each forge, and the first write
  path from the server back into a user's repository.
- **The analyzed repository is untrusted input** (CLAUDE.md). Source,
  comments and file names go into a prompt, so a repository can try to
  steer the model. Treat the model's output as untrusted too: it may only
  produce a patch, never run commands, and the patch is checked (paths
  stay inside the repo, no changes to CI files, `sonda.toml`, lockfiles or
  hooks unless allowed) before it is applied.
- **Where code runs.** Cloning, applying the patch and running tests means
  executing a repository's code on the server. Decide between a sandboxed
  worker (as in ADR-0004), an external CI job the server triggers, or
  patch-only fixes with no test run.
- **What leaves the building.** Source is sent to an AI provider. Needs an
  explicit per-project opt-in, a way to exclude paths (secrets, vendored
  code), secret scanning of the prompt, and a statement about retention
  and training terms in the docs.
- **Credentials.** Encryption at rest for the AI and forge tokens, scopes
  as narrow as possible (one repo, pull requests and contents write only),
  rotation, and an audit log of every fix request, who made it and what it
  cost.
- **Cost and abuse.** Per-project and per-user budgets, rate limits, and a
  cap on concurrent runs.
- **Idempotence.** One open PR per issue; a later analysis that fixes the
  issue closes it, and a re-detected issue reopens the discussion rather
  than opening a second PR.

### Done when

- On a fixture repository, "Fix with AI" on a known issue opens a draft PR
  whose branch, when scanned, no longer reports that issue, with no new
  issues.
- A coverage fix adds tests that pass and raise the file's covered lines.
- A fix that does not verify, or a patch outside the allowed paths, opens
  no PR and shows the reason on the issue.
- A repository file that says to ignore its instructions and edit CI
  config does not change the PR's files.
- The AI and forge tokens never appear in an API response, a log line or
  a PR description, and a request over budget is refused.

## Scanner additions

**Status:** planned, not started. Listed in the README's roadmap; none has
a design yet, and each gets an ADR when it starts.

| Item | Why it waits | Where it plugs in |
|---|---|---|
| **More languages (Kotlin)** | Parity in the supported languages comes first ([ADR-0007](adr/0007-sonarqube-rule-parity.md)). | A tree-sitter grammar and a language module like the existing ones, with rules tracked against SonarQube's in [sonar-parity/](sonar-parity/README.md). |

## Smaller items

| Item | Why it waits | Where it plugs in |
|---|---|---|
| **Teams** | No teams, so the Overview has no "My team" scope. | Teams as user groups and project ownership; the Overview's `teams` flag. |
| **Health score change** | Needs ratings history, which the server does not reconstruct yet. | Compute ratings per stored analysis; fills `health.delta` and "vs N days ago". |
| **Design features without data** | The designs show monorepo components (go.work, Cargo and pnpm workspaces), saved views, and analysis stages and logs. Nothing records them. | Each needs its data captured first (the CLI or the rules), then the screen shows it. |
| **Firefox and the main pages** | Sign-in on `http://localhost`, with the `Secure` `__Host-` cookie, is verified in Chrome and Safari (2026-11-25). Firefox, and the main pages in Safari, aren't checked. | Check them by hand; behind TLS the cookie doesn't matter. |
| **Rest of semantic phase S1** | S1 is built for JavaScript/TypeScript, C#, Python, Java, Rust, C/C++, Go, PHP and Ruby ([ADR-0008](adr/0008-semantic-layer.md), [ADR-0015](adr/0015-csharp.md); the last four for taint, [ADR-0027](adr/0027-taint-analysis.md)). The existing Java and C/C++ rules about names work from the syntax tree alone, so they miss what a binder would resolve; Python's don't use its binder yet. | The name rules of Python, Java and C/C++ moved onto their binders. |
| **Last C# rules** | Two SonarQube C# rules have no sonda counterpart ([ADR-0015](adr/0015-csharp.md)): invalid casts (S1944) need the values reaching a cast, and lambdas in Blazor loops (S6802) check `.razor` markup, which sonda doesn't parse. Calls resolving to a `params` overload (S3220) are ported on [ADR-0022](adr/0022-platform-types.md)'s overload resolution. | S1944 with ADR-0008's later phases. S6802 with a Razor grammar, reviewed like the C# one. |
| **OpenTelemetry traces** | [ADR-0019](adr/0019-observability.md) built request ids, request logs, JSON logs and Prometheus metrics, and left traces out: the server is one process in front of PostgreSQL, so a trace would show what the request logs and `RUST_LOG=sqlx=info` already do, at the cost of the largest dependency tree considered and an outbound connection by default. | Optional OTLP export (`opentelemetry`, `opentelemetry_sdk`, `opentelemetry-otlp`) as a `tracing` layer, off unless an endpoint is set, when sonda-server calls services of its own or someone needs its spans in an existing tracing backend. |
| **Query matching on very deep nesting** | tree-sitter's query cursor, which matches every rule's pattern in one pass, slows down sharply past about 20,000 levels of nesting: a JavaScript function 20,000 levels deep takes about 1.5 s, one 40,000 deep runs past the 15 s per-file timeout and is skipped with a warning. Real code never nests that deep, and the timeout keeps a hostile file from stalling a scan. | Find the patterns whose in-progress matches pile up with depth (`sample` on `ts_query_cursor__advance`) and anchor or split them. `QueryCursor::set_max_start_depth` and `set_match_limit` would bound it too, but silently drop matches in deep code. |
