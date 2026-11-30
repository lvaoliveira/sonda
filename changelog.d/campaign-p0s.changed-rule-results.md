- `py/incompatible-operands` no longer reports `/` with one literal operand:
  `pathlib` joins paths with it (`Path(__file__).parent / "data"`,
  `tmp_path / "x"`), and nothing in a file says which names are paths. Two
  literal operands (`"a" / 2`) are still reported. On twenty open-source
  repositories this removed about 3,000 reports, every sampled one a path.
