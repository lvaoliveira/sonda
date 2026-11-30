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
