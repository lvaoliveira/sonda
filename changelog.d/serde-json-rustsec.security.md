- serde_json 1.0.157, for RUSTSEC-2026-0649 (a `RawValue` read from a `Map`
  skipped JSON validation) and RUSTSEC-2026-0650 (a crafted `RawValue` could
  nest past the depth limit and overflow the stack).
- serde_json 1.0.157 also fixes RUSTSEC-2026-0659 (a `bool` map key could
  produce an error message that isn't UTF-8).
- pin-project-lite 0.2.19: earlier versions accepted code that breaks the
  pin drop guarantee, and were all yanked.
