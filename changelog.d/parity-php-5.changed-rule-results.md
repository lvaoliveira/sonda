- `php/eval`, `php/sql-concatenation`, `php/weak-hash`, `php/weak-cipher`,
  `php/weak-random`, `php/tls-unverified`, `php/hardcoded-credentials`,
  `php/permissive-file-mode` and `php/xxe` now report what SonarQube's
  S1523, S2077, S4790, S5547, S2245, S4830, S2068, S2612 and S2755 report,
  and carry those keys. ECB mode is now `php/insecure-cipher-mode`'s, and
  turning off `CURLOPT_SSL_VERIFYHOST` is now
  `php/tls-hostname-unverified`'s. `php/hardcoded-credentials` looks only
  for the words password, passwd and pwd, and no longer skips translation
  catalogs.
- Their severities follow SonarQube's: `php/eval` is now critical,
  `php/sql-concatenation` and `php/hardcoded-credentials` major (both were
  blocker), `php/weak-random` major (was critical) and `php/xxe` blocker
  (was critical).
