- The JSX accessibility rules read one WAI-ARIA 1.2 model (roles and their
  superclasses, `aria-*` properties and the values they take, each HTML
  element's implicit role by its attributes, the elements that take no ARIA)
  instead of a short list each. `js/invalid-role` now rejects abstract roles
  and any invalid token; `js/redundant-role` knows `<input type="checkbox"
  role="checkbox">`, `<img alt="" role="presentation">` and the other
  elements whose role depends on an attribute, and leaves `<nav
  role="navigation">` alone; `js/aria-invalid-value` checks every property,
  by type; `js/noninteractive-tabindex`, `js/role-needs-focus` and
  `js/activedescendant-focus` decide what is interactive from the model,
  and `js/role-needs-focus` asks for a handler before it reports, as
  SonarQube's rule does; `js/aria-on-unsupported-element` covers every
  element the specification reserves.
