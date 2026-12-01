# JavaScript and TypeScript: the rules left for full parity

Every non-deprecated SonarQube JavaScript key has a sonda rule but two. The
43 keys that don't count as **done** in [`js.csv`](js.csv) (and the same
keys in [`ts.csv`](ts.csv), since a JavaScript rule covers the TypeScript
key with the same number) are 41 rules marked `related` rather than
`exact`, plus 2 with no rule. This is the plan to close them, in batches,
each under [ADR-0007](../adr/0007-sonarqube-rule-parity.md)'s gate: a
rule becomes `exact` only once it is measured against SonarQube 26.7 on
the comparison server and reviewed for false positives on real projects
([comparing.md](comparing.md)), never from reading the rule's text.

None of the 41 recorded why it was `related` when it shipped; the groups
below come from reading each sonda rule against what SonarQube's does, and
are confirmed or corrected as each batch is measured.

## Where it ends

About 457 of 461 keys. Three or four need a type checker SonarQube has and
sonda does not want ([ADR-0001](../adr/0001-architecture.md)); they go in
the README's **Known gaps** table with their reason, like the C# ones, when
their batch confirms it.

## Batches

### 1. Cheap and self-contained (target: 418 → ~428)

| Key | Sonda rule | What's missing |
|---|---|---|
| `S2260` | `js/parse-failure` (new) | A file the parser can't read, as an issue: the Python, Java and Rust rules exist already. Off by default, as in Sonar way. |
| `S6679` | `js/self-compare` (new) | `x === x`, `a.b !== a.b`: a comparison whose operands read the same, token for token (ESLint's `no-self-compare`, which SonarQube runs). |
| `S878` | `js/comma-operator` | Done: a sequence in parentheses of its own is tolerated, not an `if`/`while` condition's or an arrow body's. |
| `S1121` | `js/assignment-in-condition` | Done: any sub-expression, with the measured idioms exempt. |
| `S2486` | `js/empty-catch` | Done: the rule is "the caught exception is never read", not "empty block"; `catch {}` is accepted. |
| `S7718` | `js/catch-parameter-name` | Done: names ending in `error`, trailing underscores, `.catch()` and `.then()` handlers. |
| `S4084` | `js/media-captions` | Done: a direct `<track kind="captions">` child or `muted` as written; nothing else exempts. |
| `S5254` | `js/html-lang` | Done: a valid language tag, trimmed; an expression or a bare `lang` is left alone. Known count difference: SonarQube reports `lang=""` twice. |
| `S5264` | `js/object-alternative-content` | Done: children only; labels, spread props and comments don't count. |
| `S5256` | `js/table-without-headers` | Done: a full row or column of `<th>`; rows from expressions get the benefit of the doubt. |

### 2. ARIA from the specification's tables (10 rules, target: ~438)

`S6747`, `S6793`, `S6819`, `S6821`, `S6822`, `S6823`, `S6824`, `S6845`,
`S6848`, `S6852` (`js/unknown-dom-property`, `js/aria-invalid-value`,
`js/prefer-semantic-tag`, `js/invalid-role`, `js/redundant-role`,
`js/activedescendant-focus`, `js/aria-on-unsupported-element`,
`js/noninteractive-tabindex`, `js/handler-on-plain-element`,
`js/role-needs-focus`). SonarQube's rules read the full WAI-ARIA 1.2 role
and property model (roles, their properties and allowed values, which
elements take which roles). Sonda's carried hand-built subsets. Now one
shared module, `catalog/aria.rs`, written from WAI-ARIA 1.2, DPUB-ARIA 1.0
and HTML-AAM: every role with its superclasses (so "interactive" is
"descends from `widget`", as `aria-query` has it), every `aria-*` property
with the values it takes, each HTML element's implicit role by the
attributes that decide it (`input` by `type`, `a` by `href`, `img` by
`alt`), and the elements that take no ARIA. Seven rules read it
(`S6793`, `S6821`, `S6822`, `S6823`, `S6824`, `S6845`, `S6852`).
[differences.md](differences.md) already has what was measured for
`S6819`.

Still to measure before any of the seven is relabelled `exact`:

- `S6821`: whether a `role` on a component (not a DOM element) counts
  (`ignoreNonDOM`); sonda checks DOM elements only.
- `S6845`: whether `role="tabpanel"` is exempt, as the plugin's recommended
  configuration has it, and what a `role` from an expression does.
- `S6852`: the exact handler list, and that `disabled` and
  `aria-hidden="true"` elements are left alone.
- `S6823`: that any `tabIndex` counts, -1 included.
- All: what props spread into the element do (sonda stands down).
- `S6747` (`js/unknown-dom-property`) and `S6848` are not on the model:
  the first needs React's DOM property list, the second shares
  `js/handler-on-plain-element` with `S6847`, which is `exact` already and
  must not regress.

### 3. React semantics (5 rules, target: ~443)

`S6440` (hooks after an early return and in nested functions), `S6441`
(what counts as a read of a method), `S6478` (what is a component), `S6481`
(a memoized provider value), `S6638` (which comparisons SonarQube calls
constant without types). Heuristics, each measured; `S6638` may end in
group 5.

### 4. Values across statements (10 rules, target: ~453)

`S1523`, `S2077`, `S2598`, `S2612`, `S4502`, `S5332`, `S5689`, `S5693`,
`S6437`, `S7790`. SonarQube follows a configuration object or a string from
where it is built to the call that uses it; sonda's rules read the call
site. The same-file tracking from [ADR-0027](../adr/0027-taint-xss.md)'s
taint analysis is the base: a value built in the same file, through
constants, object literals and their properties. Cross-file values stay
out, and are the documented remainder for these keys.

### 5. Control flow (3 rules, target: ~456)

`S1763` (code after branches that all return), `S2189` (a loop whose
condition nothing in the body changes), `S3854` (`super()` on every path,
once). These need a control-flow graph for JavaScript, which sonda doesn't
have. Its own design, with an ADR, after the batches above.

### Known gaps, to confirm when their batch is measured

- `S1125` (`js/boolean-literal-comparison`) and `S7755`
  (`js/negative-index`) decide on the operand's type, which SonarQube reads
  from TypeScript's checker. Likely permanent gaps.
- `S2245` (`js/math-random-secret`): SonarQube asks for a review of every
  `Math.random()`; sonda reports it only where the value becomes a secret,
  on purpose ([differences.md](differences.md)). Stays `related` unless
  that decision changes.

## Progress

| Date | Batch | Done (JS) | Notes |
|---|---|---|---|
| 2026-11-30 | — | 418 of 461 | Starting point, SonarQube 26.7. |
| 2026-12-01 | 1, done | 428 of 461 | The eight `related` rules measured on SonarQube 26.7 (161 cases, two rounds, `sonda-calibrate-js-batch1` and `-1b`) and relabelled `exact`; what each measurement found is in [differences.md](differences.md). |
| 2026-12-01 | 2, part | 420 of 461 | The ARIA model (`catalog/aria.rs`) and seven rules on it, pending measurement; see the batch's list. |
| 2026-12-01 | 1, part | 420 of 461 | `js/parse-failure` and `js/self-compare` shipped. Reviewed on cal.com, dub, formbricks and directus: 5 `js/self-compare` findings, all genuine (four `12 === 12` placeholders, one `a ?? 0 > 0` precedence bug). The eight `related` rules of the batch wait for the comparison server. |
