- The Issues page filters by rule, such as `common/cognitive-complexity`: its Filters panel
  lists the rules with issues by name, most issues first, and a link can name them
  (`/issues?rule=js/eqeqeq`). `GET /api/issues` and `GET /api/issues/prompt` take `rule=`
  (comma-separated ids), and the list has a `rule` facet with `ruleNames`.
