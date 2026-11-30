- Nine more Rust rules, the last of SonarQube's Rust set, so each of its 85
  keys now has one: regular expressions the `regex` crate can't parse,
  checked with its own parser; code every branch of an `if`, or every arm
  of a `match`, starts or ends with; closures that only call a method of
  their argument; `to_string()` on a `String`; offsets of pointers to
  zero-sized types; async blocks whose value is a future nobody awaits;
  floats and `char`s transmuted into pointers; collections transmuted to
  elements of another size or alignment; and raw slice pointers cast to
  elements of another size. The shared-branch and closure rules are off by
  default, as in SonarQube's profile. Each was checked against Clippy on
  probe files that vary its pattern
  ([ADR-0026](docs/adr/0026-rust.md), "Batch 6").
