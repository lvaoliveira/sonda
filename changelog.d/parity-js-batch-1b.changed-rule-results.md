- `js/empty-catch` reports a caught exception the handler never reads, whether
  the block is empty, has only a comment, or does something else; `catch {}`
  without a binding is accepted as ignoring on purpose. It reported empty
  blocks only, and `catch {}` among them.
- `js/assignment-in-condition` reports an assignment inside any expression (a
  call's argument, a calculation, a ternary, a `return`, a class field's
  chain), not only an `if` condition; chains, sequences, arrow bodies,
  `while` conditions, `a || (a = 0)` and a comparison of the assigned value
  are left alone.
- `js/comma-operator` tolerates a comma expression wrapped in parentheses of
  its own, and reports one in an `if`, `while` or `switch` head or an arrow
  body without a second pair.
- `js/catch-parameter-name` accepts a name ending in `error` (`myerror`) and
  trailing underscores (`error_`), and reports the handler parameter of
  `.catch()` and the second of `.then()`.
- `js/media-captions`, `js/html-lang`, `js/object-alternative-content` and
  `js/table-without-headers` no longer stand down on spread props, require a
  direct `<track kind="captions">` child, a valid language tag, children
  rather than a label, and a full row or column of `<th>`.
