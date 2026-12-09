# ADR-0042: SonarQube parity for PHP, sixth batch: PHPUnit and WordPress

- Status: **accepted**
- Date: 2026-12-09

## Context

[ADR-0041](0041-php-parity-5.md) brought PHP to 170 of SonarQube 26.7's 232
PHP rules. Most of what remains in the default profile is two families:

- PHPUnit rules about tests: tests without assertions, assertions that can't
  fail, and test classes without tests.
- WordPress rules about `wp-config.php`.

One more rule asks for `use` instead of `include` for files that declare a
class.

The PHPUnit rules depend on whether a class is a `TestCase`, and that is
often decided by a base class in another file. S4833 depends on what the
included file declares. Neither can be answered one file at a time.

## Decision

Port 16 rules from SonarPHP 3.58's checks, the version SonarQube 26.7 ships.

| Key | Rule | | Key | Rule |
|---|---|---|---|---|
| S1607 | `php/test-skipped-without-reason` | | S4833 | `php/include-instead-of-use` |
| S2187 | `php/test-class-without-tests` | | S6341 | `php/wordpress-file-editor` |
| S2699 | `php/test-without-assertion` | | S6343 | `php/wordpress-auto-update-disabled` |
| S3360 | `php/test-class-name` | | S6345 | `php/wordpress-external-requests` |
| S3415 | `php/assertion-argument-order` | | S6346 | `php/wordpress-db-repair` |
| S5779 | `php/assertion-in-try-catch` | | S6347 | `php/wordpress-late-config` |
| S5785 | `php/assert-true-comparison` | | S6348 | `php/wordpress-unfiltered-html` |
| S5863 | `php/assertion-compares-to-self` | | S6349 | `php/wordpress-option-typo` |

### Deferred

- **S2701, S5783, S5899, S5915 and S5935** are PHPUnit rules that are off in
  SonarQube's default profile. They can use the same project pass in a
  follow-up.
- **S836** (variables used before they're set) needs data flow.
- **S5911** needs the members of classes in other files, which the project
  pass doesn't collect yet.
- **S6418 and S6437** stay deferred, for the reasons in ADR-0041.

### A PHP project pass

The 8 PHPUnit rules and S4833 run as a project pass (`php_project.rs`), like
Java's (ADR-0020):

- Each file contributes facts: its classes and their direct supertypes, the
  findings each PHPUnit rule would make if their class is a test case, and
  its includes of literal paths.
- The pass then decides with the whole project:
  - A class is a test case if it reaches `PHPUnit\Framework\TestCase` or
    `PHPUnit_Framework_TestCase` through the project's classes. A class
    outside the project ends the search at its name.
  - An include is reported if the path, resolved from the including file,
    is a project file that declares a class, interface, trait or enum.

Findings go through the same suppressions as the file's own.

The WordPress rules read one file, `wp-config.php`, and stay per-file
(`php_wordpress.rs`).

### Main and test code

SonarQube runs the PHPUnit rules on main and test code alike. On the probes
it reported all of them, and S3360, in files under `src/` as well as
`tests/`. S4833 reads main code only. sonda does the same.

### What 3.58 does

- A test method is public, and either its name starts with `test`
  (case-sensitive) or it has the `PHPUnit\Framework\Attributes\Test`
  attribute, or its doc comment holds `@test` (case-insensitive, so
  `@testdox` counts). Methods of anonymous classes are never tests.
- S2699 counts as an assertion:
  - a call in PHPUnit's assertion list;
  - a call named like `assert…`, `verify…`, `fail…`, `expect…` and a few
    other prefixes, or holding `test`;
  - a dynamic call;
  - a call of a method of the same class, or of a parent declared earlier
    in the same file, that asserts.
  A test with `@expectedException`, `@doesNotPerformAssertions` or
  `@expectedDeprecation` is skipped.
- S5785 reports `==`, `===`, `!=` and `!==` in `assertTrue()` and
  `assertFalse()`, but not `<>`.
- S5863 ignores PHP's built-in variables, such as `$this` and `$GLOBALS`.
- S5779 reports an assertion in a `try` whose `catch` takes `Exception`,
  `ExpectationFailedException` or `AssertionFailedError` and doesn't use
  the caught variable.
- S4833's autoloader exemption is textual: `require 'vendor/autoload.php'`
  is exempt, but `require("vendor/autoload.php")` isn't. Both scanners skip
  `vendor/` by default, so this rarely matters. Files named `autoload.php`
  or `ScriptHandler.php`, includes of non-PHP files, and files that
  SonarPHP detects as Laravel or WordPress code are exempt too.
- The WordPress rules read `define()` calls in a file named exactly
  `wp-config.php`. A missing setting is reported on the file, without a
  line; sonda puts it on the file's first statement.

## Results

186 of SonarQube's 232 PHP rules are now matched exactly (from 170), and 1
is related. PHP has 204 rules.

- **Probes:** the 16 rules agree with SonarQube on all 130 of its findings
  and add none.
- **Real projects:** Slim 4.14.0, Monolog 3.9.0 and Composer 2.8.4 were
  scanned again with their tests, which the earlier scans had excluded. The
  rules agree with SonarQube on all 39 of its findings there.
- The WordPress rules are verified on the probes only. WordPress's own
  sources ship `wp-config-sample.php`, not `wp-config.php`.

## Consequences

- The project pass can take the 5 off-by-default PHPUnit rules, and S5911
  once it collects class members.
- What remains of PHP's default profile is S836, S5911, S6418 and S6437.
