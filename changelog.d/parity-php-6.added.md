- 16 more PHP rules match SonarQube's: 186 of its 232 PHP rules in all
  ([ADR-0042](docs/adr/0042-php-parity-6.md)). PHPUnit: tests skipped
  without a reason, test classes without tests or not named `…Test`, tests
  without assertions, assertion arguments in the wrong order, assertions
  inside a `try` that swallows their failure, `assertTrue()` on a
  comparison, and assertions comparing a value with itself. They read
  test and main code, and decide whether a class is a test case through
  the project's other files. WordPress, in `wp-config.php`: the file editor
  left on, automatic updates turned off, external requests not restricted,
  database repair open without logging in, unfiltered HTML allowed,
  settings defined after `wp-settings.php` is loaded, and misspelled
  settings. And `include` or `require` of a file that declares a class,
  instead of a `use`.
