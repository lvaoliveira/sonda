- The web app says when a newer sonda is out, with links to its release notes and the
  upgrade steps; dismissed, it stays hidden until a later release. The server asks
  GitHub for the latest release at startup and daily ([ADR-0035](docs/adr/0035-update-check.md)),
  sending nothing but the request and its version; `SONDA_UPDATE_CHECK=false` turns this
  off. `GET /api/session` has the newer version as `latestVersion`.
