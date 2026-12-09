# ADR-0041: SonarQube parity for PHP, fifth batch: security rules

- Status: **accepted**
- Date: 2026-12-09

## Context

[ADR-0040](0040-php-parity-4.md) brought PHP to 144 of SonarQube 26.7's 232
PHP rules. Most of what remains in its default profile are security rules:
vulnerabilities and hotspots found from a file's syntax, such as weak hashes,
cookies without flags, TLS checks turned off, and framework settings that
disable CSRF protection or session fixation defenses. 28 of them need no data
flow. sonda had 9 PHP rules in the same area (`php/eval`, `php/weak-hash`,
`php/hardcoded-credentials` and others) without a SonarQube key. They were
sonda's own, and each differed from SonarQube's corresponding rule in scope
and detail.

SonarQube 26.7 ships SonarPHP 3.58.0.16263, not the current SonarPHP. For
three of these rules the current sources behave differently from 3.58: S2068,
S3330 and S5332. Measured on probes, SonarQube matched 3.58.

## Decision

Port 26 of the 28 rules from SonarPHP 3.58's checks. The 9 existing rules are
rewritten to match them and keep their ids. 17 rules are new.

| Key | Rule | | Key | Rule |
|---|---|---|---|---|
| S1523 | `php/eval` | | S4502 | `php/csrf-disabled` |
| S2053 | `php/static-salt` | | S4507 | `php/debug-enabled` |
| S2068 | `php/hardcoded-credentials` | | S4790 | `php/weak-hash` |
| S2077 | `php/sql-concatenation` | | S4830 | `php/tls-unverified` |
| S2092 | `php/cookie-not-secure` | | S5122 | `php/cors-any-origin` |
| S2115 | `php/empty-db-password` | | S5328 | `php/session-id-from-input` |
| S2245 | `php/weak-random` | | S5332 | `php/cleartext-url` |
| S2612 | `php/permissive-file-mode` | | S5527 | `php/tls-hostname-unverified` |
| S2755 | `php/xxe` | | S5542 | `php/insecure-cipher-mode` |
| S3330 | `php/cookie-not-httponly` | | S5547 | `php/weak-cipher` |
| S4423 | `php/weak-tls-version` | | S5693 | `php/upload-size-unlimited` |
| S4426 | `php/weak-key-size` | | S5808 | `php/voter-always-grants` |
| S4433 | `php/ldap-anonymous-bind` | | S5876 | `php/session-fixation-disabled` |

### Deferred

- **S6418** (hard-coded secrets) decides what a secret is with three
  classifiers SonarSource shares across its analyzers: a Shannon-entropy
  threshold, a model of how much a string reads like human language, and an
  IP-address classifier. Porting them faithfully is a batch of its own.
- **S6437** (credentials passed to functions) is driven by a generated list
  of 2,079 functions and the positions of their credential arguments. The
  list is part of SonarPHP's sources, which are under SonarSource's
  Source-Available License, so sonda doesn't copy it. An independent list
  would have to be built from PHP's and the frameworks' documentation.

### Reading calls

The checks name things as SonarPHP does, and the port reads them the same
way (`php_hotspots_read.rs`):

- A function's name is its qualified name without the leading `\`. A static
  call is `A::b`, `$this->m()` is `Class::m`, and `new X(...)` is `X`.
  Other method calls only have the method's name.
- An argument is found by name, case-insensitively, or else by position if
  the argument at that position is unnamed.
- A variable stands for its value when it is assigned exactly once, one step
  through.
- Class names are resolved through the file's `use` imports and namespace.
  Whether a class extends another is decided from its direct supertypes and
  from the classes declared in the same file. SonarQube also uses the
  project's other files, so sonda can miss a subclass declared elsewhere.
- Some rules read only one kind of file, by its path: `wp-config.php` for
  WordPress's debug and SSL settings, `cors.php` for Laravel's CORS
  settings, `config/mail.php` for Laravel's mailers, and `config/packages/`
  for Symfony's CSRF and session settings.

### What 3.58 does

These are the behaviors measured on the probes, where 3.58 differs from the
rules' descriptions or from current SonarPHP:

- S2068 reports a literal holding `password=`, `passwd=` or `pwd=`
  (case-insensitive) followed by two characters on the same line, unless the
  first is `?`, `:` or `'`, or they are `%s`. It doesn't classify the value.
  It reports a URI whose user info has a user and a different password,
  except `user:password` and `username:password`. It also reports a name
  holding one of the words, assigned a non-empty plain string that doesn't
  itself contain the word. Translation catalogs aren't exempt, so sonda's
  former exemption for them is gone.
- S3330 reports `setcookie()` without `httponly` when the cookie's value
  is neither `null` nor a plain string and the call doesn't have exactly
  three arguments. It reports `httponly: false` whatever the value. It doesn't exempt
  flag-like values such as `'1'`, as newer SonarPHP does.
- S5332 reports `http://`, `ftp://` and `telnet://` only. `ws://`, `smtp://`
  and `ldap://` are left out.
  - A bare `'http://'` is reported only when it is part of a concatenation.
  - A URL that Java's URI parser rejects, such as one holding `{id}`, is
    reported.
  - A URL is exempt when it has no host, or when its host is `localhost`, a
    loopback address, an XML namespace host such as `www.w3.org`, or a
    subdomain of `example.com`, `example.org` or `test.com`.
  - sonda includes a port of Java's URI parser for these exemptions
    (`php_hotspots_text.rs`).
- S2053 reports a salt only after `password_hash()` has been seen. In
  SonarQube that flag is never reset, so once any file calls
  `password_hash()`, salts in the files analyzed after it are reported too.
  sonda resets the flag for each file: a salt is reported only in a file
  that calls `password_hash()` itself.

### Building

`php_hotspots.rs` makes one pass over the file. The pass visits every node
once, dispatches calls by their resolved name, and collects the findings of
all 26 rules. Each rule's filter then picks its own findings, through the
`Filter::FindRanges` of ADR-0040.

## Results

170 of SonarQube's 232 PHP rules are now matched exactly (from 144), and 1
is related. PHP has 188 rules.

- **Probes:** the 26 rules agree with SonarQube on all 232 of its findings
  and add none.
- **Real projects:** on Slim 4.14.0, Monolog 3.9.0, Composer 2.8.4 and
  WordPress 6.7.1, they agree on every finding. These rules report 264
  findings across the four, 242 of them on WordPress.

## Consequences

- S6418 needs ports of SonarSource's entropy, human-language and
  IP-address classifiers. Other languages' secret rules could use the same
  ports.
- S6437 needs an independent list of credential-taking functions.
- Reading other files' classes would let the subtype checks see the whole
  project, as for the hierarchy rules of ADR-0039.
- What remains of PHP's default profile is mostly PHPUnit and WordPress
  rules, and rules about other files' classes.
- The sixth batch, the PHPUnit and WordPress rules, is
  [ADR-0042](0042-php-parity-6.md).
