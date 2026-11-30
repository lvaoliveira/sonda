- A report's `sha256` for a file is now the hash of its decoded text, the
  same thing `sonda upload` hashes again, so a Vue component (analyzed as
  its `<script>` block), a file with lone carriage returns and Python using
  `lazy import` or type parameter defaults no longer stop an upload with
  "changed since the scan". A Latin-1 Python file uploads too.
- The server stores a source file that contains a NUL byte, shown as U+FFFD,
  instead of failing the whole upload with "internal error": PostgreSQL's
  `text` cannot hold the byte, a source file can.
- Terminal output saved under a source extension (ANSI escape sequences on
  most lines, as in a syntax highlighter's expected output) is skipped with
  a warning, as a file that isn't UTF-8 is: such fixtures made a clean Rust
  project show 2,344 "bugs". A source file with a few escapes in its
  strings is still analyzed.
- TypeScript the grammar (tree-sitter-typescript 0.23) rejects is rewritten
  in place for the parser, as newer Python syntax already was: type arguments
  on a tagged template (``styled.div<Props>`…` ``, ``prisma.$queryRaw<Row[]>`…` ``),
  `typeof import("./x")` and `import("./x").Type`, `abstract override`, and
  `export type * from`. Likewise Go 1.26's `new` with a value (`new("x")`,
  `new(time.Date(...))`) and generic methods. Each left a syntax error in 1 to
  5% of the files of real projects, with the rules running on the misparsed
  rest of the file.
