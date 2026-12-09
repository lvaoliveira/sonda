- 17 more PHP rules match SonarQube's security rules, and 9 existing ones
  now carry SonarQube's keys: 170 of its 232 PHP rules in all
  ([ADR-0041](docs/adr/0041-php-parity-5.md)). New: static salts with
  `password_hash()`, cookies without `secure` or `httponly`, empty database
  passwords, weak TLS versions and key sizes, anonymous LDAP binds, CSRF
  protection and session fixation defenses turned off in Symfony, Laravel
  and CakePHP, debug mode on, CORS for any origin, session ids taken from
  the request, clear-text URLs and `ftp_connect()`, unverified TLS host
  names, ECB and other insecure cipher modes, unlimited upload sizes, and
  Symfony voters and Laravel gates that always grant. SonarQube's S6418
  (hard-coded secrets) and S6437 (credentials passed to functions) are not
  covered yet.
