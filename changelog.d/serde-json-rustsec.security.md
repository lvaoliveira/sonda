- serde_json 1.0.157, for RUSTSEC-2026-0649 (a `RawValue` read from a `Map`
  skipped JSON validation) and RUSTSEC-2026-0650 (a crafted `RawValue` could
  nest past the depth limit and overflow the stack).
