- `py/incompatible-operands` no longer reports `/` with one literal operand:
  `pathlib` joins paths with it (`Path(__file__).parent / "data"`,
  `tmp_path / "x"`), and nothing in a file says which names are paths. Two
  literal operands (`"a" / 2`) are still reported. On twenty open-source
  repositories this removed about 3,000 reports, every sampled one a path.
- In a Vue single-file component, `js/unused-import`, `js/unused-variable`
  and the other rules that count a binding's uses now count the template's
  uses too: a component imported as `VListItem` and used as
  `<v-list-item>`, or a `const` the template interpolates, is no longer
  reported. Only the `<script>` is parsed, so every template-only import was
  reported before (3,000 times on one repository).
