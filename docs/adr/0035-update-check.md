# ADR-0035: Saying when a newer release is out

- Status: **accepted**
- Date: 2026-11-30

## Context

A self-hosted server stays on the version it was installed with until
someone upgrades it, and nothing tells anyone a newer one exists: the people
who use it see its version beside the wordmark, but not that it's behind. New
rules, fixes and security fixes only reach a team whose operator happens to
watch the repository's releases.

Until now the server made no outbound connection it wasn't asked to make:
GitHub's API once an App is connected ([ADR-0021](0021-pull-request-decoration.md)),
and OSV with `SONDA_ADVISORY_SYNC` ([ADR-0009](0009-dependencies-and-advisories.md)),
which is opt-in because it was the first. SECURITY.md promised as much.

## Decision

- **The server checks, daily.** At startup and then every 24 hours it asks
  `https://api.github.com/repos/lvaoliveira/sonda/releases/latest`, which
  never names a draft or a pre-release. One request per server, whatever
  the number of users.
- **On by default.** A notice nobody turns on doesn't tell anyone anything,
  which is the problem. `SONDA_UPDATE_CHECK=false` turns it off for a server
  that mustn't connect out; `SONDA_UPDATE_CHECK_URL` points it elsewhere (a
  mirror, or a test's server). A failed check logs a warning, keeps what the
  last one found and retries the next day; it never stops the server.
- **Nothing about the installation leaves it.** The request is a plain GET
  without credentials. GitHub sees the server's address and, in the
  User-Agent every request the server makes carries, its version.
- **Only a version comes back.** The tag must be `x.y.z` (a `v` before it
  optional), and only one newer than this server counts. The web app builds
  the release's link from those three numbers: nothing else in the response
  reaches a browser. The client follows no redirects, waits at most a
  minute and reads at most a megabyte, as advisory sync's does.
- **Everyone who can read sees it.** `GET /api/session` has `latestVersion`
  next to `version`, under the same rule (null until the caller can read),
  and the web app shows a notice on every page with the release's notes and
  the upgrade steps. Dismissing it hides it, in that browser, until a later
  release. Most users can't upgrade the server, but they can tell whoever
  does.
- **In memory only.** The newer version isn't stored: a restarted server
  checks again as it starts.

## Alternatives considered

- **Each browser asks GitHub.** The server would stay offline, but the
  page's Content-Security-Policy would have to allow `api.github.com`, and
  every user's browser would tell GitHub it uses this installation, from
  their own address.
- **Opt-in, like advisory sync.** It keeps "no outbound connections unless
  asked" literally true, but the operators who'd benefit most, the ones not
  watching releases, are the ones who wouldn't turn it on.
- **Only admins see it.** Admins are often not who looks at the web app
  daily; anyone who sees it can pass it on.

## Consequences

- SECURITY.md's promise is now "few and named": the update check, GitHub
  with an App, OSV with advisory sync. An air-gapped server sets
  `SONDA_UPDATE_CHECK=false`, or logs one warning a day.
- A test that starts a server from the default configuration points
  `update_check` at a local address, so CI never calls GitHub.
- A server only learns of releases after its own: a server from before this
  ADR never shows the notice.
