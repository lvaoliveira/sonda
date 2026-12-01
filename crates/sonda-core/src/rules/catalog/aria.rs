//! The WAI-ARIA 1.2 role and property model, with DPUB-ARIA 1.0's roles
//! and HTML-AAM's implicit roles of HTML elements, written from the
//! specifications for the JSX accessibility rules (ADR-0007, batch 2 of
//! `docs/sonar-parity/js-remaining.md`). SonarQube's rules read the same
//! model through `aria-query`; one table here, and every rule reads it,
//! rather than a hand-built subset per rule.
//!
//! Interactivity follows the model's superclass chains: a role is
//! interactive when it descends from `widget` (plus `toolbar`, which takes
//! `aria-activedescendant`, and minus `progressbar`, read-only in practice),
//! and an element is interactive when its implicit role is, or it is a
//! control with its own behavior (`input`, `select`, media with controls).

/// A role: its name and direct superclasses in the specification.
pub(super) struct Role {
    pub name: &'static str,
    pub superclasses: &'static [&'static str],
}

/// Every role, abstract ones included (those exist to be inherited from
/// and are invalid in markup).
pub(super) const ROLES: &[Role] = &[
    // Abstract.
    Role {
        name: "command",
        superclasses: &["widget"],
    },
    Role {
        name: "composite",
        superclasses: &["widget"],
    },
    Role {
        name: "input",
        superclasses: &["widget"],
    },
    Role {
        name: "landmark",
        superclasses: &["section"],
    },
    Role {
        name: "range",
        superclasses: &["structure"],
    },
    Role {
        name: "roletype",
        superclasses: &[],
    },
    Role {
        name: "section",
        superclasses: &["structure"],
    },
    Role {
        name: "sectionhead",
        superclasses: &["structure"],
    },
    Role {
        name: "select",
        superclasses: &["composite", "group"],
    },
    Role {
        name: "structure",
        superclasses: &["roletype"],
    },
    Role {
        name: "widget",
        superclasses: &["roletype"],
    },
    Role {
        name: "window",
        superclasses: &["roletype"],
    },
    // WAI-ARIA 1.2.
    Role {
        name: "alert",
        superclasses: &["section"],
    },
    Role {
        name: "alertdialog",
        superclasses: &["alert", "dialog"],
    },
    Role {
        name: "application",
        superclasses: &["structure"],
    },
    Role {
        name: "article",
        superclasses: &["document"],
    },
    Role {
        name: "banner",
        superclasses: &["landmark"],
    },
    Role {
        name: "blockquote",
        superclasses: &["section"],
    },
    Role {
        name: "button",
        superclasses: &["command"],
    },
    Role {
        name: "caption",
        superclasses: &["section"],
    },
    Role {
        name: "cell",
        superclasses: &["section"],
    },
    Role {
        name: "checkbox",
        superclasses: &["input"],
    },
    Role {
        name: "code",
        superclasses: &["section"],
    },
    Role {
        name: "columnheader",
        superclasses: &["cell", "gridcell", "sectionhead"],
    },
    Role {
        name: "combobox",
        superclasses: &["input"],
    },
    Role {
        name: "complementary",
        superclasses: &["landmark"],
    },
    Role {
        name: "contentinfo",
        superclasses: &["landmark"],
    },
    Role {
        name: "definition",
        superclasses: &["section"],
    },
    Role {
        name: "deletion",
        superclasses: &["section"],
    },
    Role {
        name: "dialog",
        superclasses: &["window"],
    },
    Role {
        name: "directory",
        superclasses: &["list"],
    },
    Role {
        name: "document",
        superclasses: &["structure"],
    },
    Role {
        name: "emphasis",
        superclasses: &["section"],
    },
    Role {
        name: "feed",
        superclasses: &["list"],
    },
    Role {
        name: "figure",
        superclasses: &["section"],
    },
    Role {
        name: "form",
        superclasses: &["landmark"],
    },
    Role {
        name: "generic",
        superclasses: &["structure"],
    },
    Role {
        name: "grid",
        superclasses: &["composite", "table"],
    },
    Role {
        name: "gridcell",
        superclasses: &["cell", "widget"],
    },
    Role {
        name: "group",
        superclasses: &["section"],
    },
    Role {
        name: "heading",
        superclasses: &["sectionhead"],
    },
    Role {
        name: "img",
        superclasses: &["section"],
    },
    Role {
        name: "insertion",
        superclasses: &["section"],
    },
    Role {
        name: "link",
        superclasses: &["command"],
    },
    Role {
        name: "list",
        superclasses: &["section"],
    },
    Role {
        name: "listbox",
        superclasses: &["select"],
    },
    Role {
        name: "listitem",
        superclasses: &["section"],
    },
    Role {
        name: "log",
        superclasses: &["section"],
    },
    Role {
        name: "main",
        superclasses: &["landmark"],
    },
    Role {
        name: "marquee",
        superclasses: &["section"],
    },
    Role {
        name: "math",
        superclasses: &["section"],
    },
    Role {
        name: "menu",
        superclasses: &["select"],
    },
    Role {
        name: "menubar",
        superclasses: &["menu"],
    },
    Role {
        name: "menuitem",
        superclasses: &["command"],
    },
    Role {
        name: "menuitemcheckbox",
        superclasses: &["checkbox", "menuitem"],
    },
    Role {
        name: "menuitemradio",
        superclasses: &["menuitemcheckbox", "radio"],
    },
    Role {
        name: "meter",
        superclasses: &["range"],
    },
    Role {
        name: "navigation",
        superclasses: &["landmark"],
    },
    Role {
        name: "none",
        superclasses: &["structure"],
    },
    Role {
        name: "note",
        superclasses: &["section"],
    },
    Role {
        name: "option",
        superclasses: &["input"],
    },
    Role {
        name: "paragraph",
        superclasses: &["section"],
    },
    Role {
        name: "presentation",
        superclasses: &["structure"],
    },
    Role {
        name: "progressbar",
        superclasses: &["range", "widget"],
    },
    Role {
        name: "radio",
        superclasses: &["input"],
    },
    Role {
        name: "radiogroup",
        superclasses: &["select"],
    },
    Role {
        name: "region",
        superclasses: &["landmark"],
    },
    Role {
        name: "row",
        superclasses: &["group", "widget"],
    },
    Role {
        name: "rowgroup",
        superclasses: &["structure"],
    },
    Role {
        name: "rowheader",
        superclasses: &["cell", "gridcell", "sectionhead"],
    },
    Role {
        name: "scrollbar",
        superclasses: &["range", "widget"],
    },
    Role {
        name: "search",
        superclasses: &["landmark"],
    },
    Role {
        name: "searchbox",
        superclasses: &["textbox"],
    },
    Role {
        name: "separator",
        superclasses: &["structure"],
    },
    Role {
        name: "slider",
        superclasses: &["input", "range"],
    },
    Role {
        name: "spinbutton",
        superclasses: &["composite", "input", "range"],
    },
    Role {
        name: "status",
        superclasses: &["section"],
    },
    Role {
        name: "strong",
        superclasses: &["section"],
    },
    Role {
        name: "subscript",
        superclasses: &["section"],
    },
    Role {
        name: "superscript",
        superclasses: &["section"],
    },
    Role {
        name: "switch",
        superclasses: &["checkbox"],
    },
    Role {
        name: "tab",
        superclasses: &["sectionhead", "widget"],
    },
    Role {
        name: "table",
        superclasses: &["section"],
    },
    Role {
        name: "tablist",
        superclasses: &["composite"],
    },
    Role {
        name: "tabpanel",
        superclasses: &["section"],
    },
    Role {
        name: "term",
        superclasses: &["section"],
    },
    Role {
        name: "textbox",
        superclasses: &["input"],
    },
    Role {
        name: "time",
        superclasses: &["section"],
    },
    Role {
        name: "timer",
        superclasses: &["status"],
    },
    Role {
        name: "toolbar",
        superclasses: &["group"],
    },
    Role {
        name: "tooltip",
        superclasses: &["section"],
    },
    Role {
        name: "tree",
        superclasses: &["select"],
    },
    Role {
        name: "treegrid",
        superclasses: &["grid", "tree"],
    },
    Role {
        name: "treeitem",
        superclasses: &["listitem", "option"],
    },
    // Graphics-ARIA 1.0.
    Role {
        name: "graphics-document",
        superclasses: &["document"],
    },
    Role {
        name: "graphics-object",
        superclasses: &["group"],
    },
    Role {
        name: "graphics-symbol",
        superclasses: &["img"],
    },
    // DPUB-ARIA 1.0.
    Role {
        name: "doc-abstract",
        superclasses: &["section"],
    },
    Role {
        name: "doc-acknowledgments",
        superclasses: &["landmark"],
    },
    Role {
        name: "doc-afterword",
        superclasses: &["landmark"],
    },
    Role {
        name: "doc-appendix",
        superclasses: &["landmark"],
    },
    Role {
        name: "doc-backlink",
        superclasses: &["link"],
    },
    Role {
        name: "doc-biblioentry",
        superclasses: &["listitem"],
    },
    Role {
        name: "doc-bibliography",
        superclasses: &["landmark"],
    },
    Role {
        name: "doc-biblioref",
        superclasses: &["link"],
    },
    Role {
        name: "doc-chapter",
        superclasses: &["landmark"],
    },
    Role {
        name: "doc-colophon",
        superclasses: &["section"],
    },
    Role {
        name: "doc-conclusion",
        superclasses: &["landmark"],
    },
    Role {
        name: "doc-cover",
        superclasses: &["img"],
    },
    Role {
        name: "doc-credit",
        superclasses: &["section"],
    },
    Role {
        name: "doc-credits",
        superclasses: &["landmark"],
    },
    Role {
        name: "doc-dedication",
        superclasses: &["section"],
    },
    Role {
        name: "doc-endnote",
        superclasses: &["listitem"],
    },
    Role {
        name: "doc-endnotes",
        superclasses: &["landmark"],
    },
    Role {
        name: "doc-epigraph",
        superclasses: &["section"],
    },
    Role {
        name: "doc-epilogue",
        superclasses: &["landmark"],
    },
    Role {
        name: "doc-errata",
        superclasses: &["landmark"],
    },
    Role {
        name: "doc-example",
        superclasses: &["section"],
    },
    Role {
        name: "doc-footnote",
        superclasses: &["section"],
    },
    Role {
        name: "doc-foreword",
        superclasses: &["landmark"],
    },
    Role {
        name: "doc-glossary",
        superclasses: &["landmark"],
    },
    Role {
        name: "doc-glossref",
        superclasses: &["link"],
    },
    Role {
        name: "doc-index",
        superclasses: &["navigation"],
    },
    Role {
        name: "doc-introduction",
        superclasses: &["landmark"],
    },
    Role {
        name: "doc-noteref",
        superclasses: &["link"],
    },
    Role {
        name: "doc-notice",
        superclasses: &["note"],
    },
    Role {
        name: "doc-pagebreak",
        superclasses: &["separator"],
    },
    Role {
        name: "doc-pagelist",
        superclasses: &["navigation"],
    },
    Role {
        name: "doc-part",
        superclasses: &["landmark"],
    },
    Role {
        name: "doc-preface",
        superclasses: &["landmark"],
    },
    Role {
        name: "doc-prologue",
        superclasses: &["landmark"],
    },
    Role {
        name: "doc-pullquote",
        superclasses: &["none"],
    },
    Role {
        name: "doc-qna",
        superclasses: &["section"],
    },
    Role {
        name: "doc-subtitle",
        superclasses: &["sectionhead"],
    },
    Role {
        name: "doc-tip",
        superclasses: &["note"],
    },
    Role {
        name: "doc-toc",
        superclasses: &["navigation"],
    },
];

/// Roles that exist only to be inherited from.
pub(super) const ABSTRACT_ROLES: &[&str] = &[
    "command",
    "composite",
    "input",
    "landmark",
    "range",
    "roletype",
    "section",
    "sectionhead",
    "select",
    "structure",
    "widget",
    "window",
];

pub(super) fn role(name: &[u8]) -> Option<&'static Role> {
    ROLES.iter().find(|r| r.name.as_bytes() == name)
}

/// A role markup may use: in the model and not abstract.
pub(super) fn is_valid_role(name: &[u8]) -> bool {
    role(name).is_some_and(|r| !ABSTRACT_ROLES.contains(&r.name))
}

/// Whether the role is, or descends from, `ancestor`.
pub(super) fn descends_from(name: &str, ancestor: &str) -> bool {
    let mut stack = vec![name];
    let mut seen = 0;
    while let Some(n) = stack.pop() {
        if n == ancestor {
            return true;
        }
        // The graph is small and acyclic; the bound guards a table mistake.
        seen += 1;
        if seen > 64 {
            return false;
        }
        if let Some(r) = role(n.as_bytes()) {
            stack.extend(r.superclasses);
        }
    }
    false
}

/// A role a user operates: a widget. `toolbar` manages focus with
/// `aria-activedescendant`, so it counts; `progressbar` is a widget the user
/// only reads, so it doesn't.
pub(super) fn is_interactive_role(name: &[u8]) -> bool {
    let Ok(name) = std::str::from_utf8(name) else {
        return false;
    };
    if !is_valid_role(name.as_bytes()) || name == "progressbar" {
        return false;
    }
    name == "toolbar" || descends_from(name, "widget")
}

/// What a property's value may be.
pub(super) enum ValueType {
    /// `true` or `false`.
    Boolean,
    /// `true`, `false` or `undefined`.
    BooleanOrUndefined,
    /// `true`, `false` or `mixed`.
    Tristate,
    /// One of these, case-insensitively.
    Token(&'static [&'static str]),
    /// Space-separated, each one of these.
    TokenList(&'static [&'static str]),
    /// An element id, or a list of them.
    Id,
    IdList,
    Integer,
    Number,
    String,
}

/// Every `aria-*` property and what it accepts.
pub(super) const PROPERTIES: &[(&str, ValueType)] = &[
    ("aria-activedescendant", ValueType::Id),
    ("aria-atomic", ValueType::Boolean),
    (
        "aria-autocomplete",
        ValueType::Token(&["inline", "list", "both", "none"]),
    ),
    ("aria-braillelabel", ValueType::String),
    ("aria-brailleroledescription", ValueType::String),
    ("aria-busy", ValueType::Boolean),
    ("aria-checked", ValueType::Tristate),
    ("aria-colcount", ValueType::Integer),
    ("aria-colindex", ValueType::Integer),
    ("aria-colindextext", ValueType::String),
    ("aria-colspan", ValueType::Integer),
    ("aria-controls", ValueType::IdList),
    (
        "aria-current",
        ValueType::Token(&["page", "step", "location", "date", "time", "true", "false"]),
    ),
    ("aria-describedby", ValueType::IdList),
    ("aria-description", ValueType::String),
    ("aria-details", ValueType::IdList),
    ("aria-disabled", ValueType::Boolean),
    (
        "aria-dropeffect",
        ValueType::TokenList(&["copy", "execute", "link", "move", "none", "popup"]),
    ),
    ("aria-errormessage", ValueType::Id),
    ("aria-expanded", ValueType::BooleanOrUndefined),
    ("aria-flowto", ValueType::IdList),
    ("aria-grabbed", ValueType::BooleanOrUndefined),
    (
        "aria-haspopup",
        ValueType::Token(&["false", "true", "menu", "listbox", "tree", "grid", "dialog"]),
    ),
    ("aria-hidden", ValueType::BooleanOrUndefined),
    (
        "aria-invalid",
        ValueType::Token(&["grammar", "false", "spelling", "true"]),
    ),
    ("aria-keyshortcuts", ValueType::String),
    ("aria-label", ValueType::String),
    ("aria-labelledby", ValueType::IdList),
    ("aria-level", ValueType::Integer),
    (
        "aria-live",
        ValueType::Token(&["assertive", "off", "polite"]),
    ),
    ("aria-modal", ValueType::Boolean),
    ("aria-multiline", ValueType::Boolean),
    ("aria-multiselectable", ValueType::Boolean),
    (
        "aria-orientation",
        ValueType::Token(&["vertical", "undefined", "horizontal"]),
    ),
    ("aria-owns", ValueType::IdList),
    ("aria-placeholder", ValueType::String),
    ("aria-posinset", ValueType::Integer),
    ("aria-pressed", ValueType::Tristate),
    ("aria-readonly", ValueType::Boolean),
    (
        "aria-relevant",
        ValueType::TokenList(&["additions", "all", "removals", "text"]),
    ),
    ("aria-required", ValueType::Boolean),
    ("aria-roledescription", ValueType::String),
    ("aria-rowcount", ValueType::Integer),
    ("aria-rowindex", ValueType::Integer),
    ("aria-rowindextext", ValueType::String),
    ("aria-rowspan", ValueType::Integer),
    ("aria-selected", ValueType::BooleanOrUndefined),
    ("aria-setsize", ValueType::Integer),
    (
        "aria-sort",
        ValueType::Token(&["ascending", "descending", "none", "other"]),
    ),
    ("aria-valuemax", ValueType::Number),
    ("aria-valuemin", ValueType::Number),
    ("aria-valuenow", ValueType::Number),
    ("aria-valuetext", ValueType::String),
];

pub(super) fn property(name: &[u8]) -> Option<&'static ValueType> {
    PROPERTIES
        .iter()
        .find(|(n, _)| n.as_bytes() == name)
        .map(|(_, t)| t)
}

/// Whether a literal value fits the property. Tokens are matched
/// case-insensitively, as `aria-query` does; an empty value never fits.
pub(super) fn value_fits(kind: &ValueType, value: &str) -> bool {
    let value = value.trim();
    if value.is_empty() {
        return matches!(kind, ValueType::Id | ValueType::IdList | ValueType::String);
    }
    let lower = value.to_ascii_lowercase();
    match kind {
        ValueType::Boolean => matches!(lower.as_str(), "true" | "false"),
        ValueType::BooleanOrUndefined => matches!(lower.as_str(), "true" | "false" | "undefined"),
        ValueType::Tristate => matches!(lower.as_str(), "true" | "false" | "mixed"),
        ValueType::Token(allowed) => allowed.contains(&lower.as_str()),
        ValueType::TokenList(allowed) => lower.split_whitespace().all(|t| allowed.contains(&t)),
        ValueType::Id | ValueType::IdList | ValueType::String => true,
        ValueType::Integer => value.parse::<i64>().is_ok(),
        ValueType::Number => value.parse::<f64>().is_ok(),
    }
}

/// HTML elements that take no ARIA attribute at all: nothing of theirs is
/// rendered for a user to perceive.
pub(super) const RESERVED_ELEMENTS: &[&[u8]] = &[
    b"base",
    b"col",
    b"colgroup",
    b"head",
    b"html",
    b"link",
    b"meta",
    b"noembed",
    b"noscript",
    b"param",
    b"picture",
    b"script",
    b"source",
    b"style",
    b"template",
    b"title",
    b"track",
];

/// An attribute of a JSX element, as the implicit-role lookup needs it: its
/// name and its literal value, or None for an expression.
pub(super) type Attr<'a> = (&'a [u8], Option<&'a [u8]>);

fn attr<'a>(attrs: &[Attr<'a>], name: &[u8]) -> Option<Option<&'a [u8]>> {
    attrs.iter().find(|(n, _)| *n == name).map(|(_, v)| *v)
}

/// The role an HTML element has without a `role` attribute (HTML-AAM), from
/// its tag and the attributes that decide it; None when it has none (`div`,
/// `span`, an `a` without `href`) or when an attribute that decides is an
/// expression.
pub(super) fn implicit_role(tag: &[u8], attrs: &[Attr<'_>]) -> Option<&'static str> {
    let has = |name: &[u8]| attr(attrs, name).is_some();
    let literal = |name: &[u8]| attr(attrs, name).flatten();
    Some(match tag {
        b"a" | b"area" => {
            if has(b"href") {
                "link"
            } else {
                return None;
            }
        }
        b"article" => "article",
        b"aside" => "complementary",
        b"blockquote" => "blockquote",
        b"body" | b"html" => "document",
        b"button" => "button",
        b"caption" => "caption",
        b"code" => "code",
        b"datalist" => "listbox",
        b"dd" => "definition",
        b"del" => "deletion",
        b"details" | b"fieldset" | b"optgroup" => "group",
        b"dfn" | b"dt" => "term",
        b"dialog" => "dialog",
        b"em" => "emphasis",
        b"figure" => "figure",
        b"footer" => "contentinfo",
        b"form" => "form",
        b"h1" | b"h2" | b"h3" | b"h4" | b"h5" | b"h6" => "heading",
        b"header" => "banner",
        b"hr" => "separator",
        b"img" => {
            if literal(b"alt") == Some(b"") {
                "presentation"
            } else {
                "img"
            }
        }
        b"input" => return input_role(attrs),
        b"ins" => "insertion",
        b"li" => "listitem",
        b"main" => "main",
        b"math" => "math",
        b"menu" | b"ol" | b"ul" => "list",
        b"meter" => "meter",
        b"nav" => "navigation",
        b"option" => "option",
        b"output" => "status",
        b"p" => "paragraph",
        b"progress" => "progressbar",
        b"search" => "search",
        b"section" => "region",
        b"select" => select_role(attrs),
        b"strong" => "strong",
        b"sub" => "subscript",
        b"sup" => "superscript",
        b"table" => "table",
        b"tbody" | b"tfoot" | b"thead" => "rowgroup",
        b"td" => "cell",
        b"textarea" => "textbox",
        b"th" => {
            if literal(b"scope") == Some(b"row") {
                "rowheader"
            } else {
                "columnheader"
            }
        }
        b"time" => "time",
        b"tr" => "row",
        _ => return None,
    })
}

/// An `input`'s role, by its `type` (text when absent) and whether a `list`
/// makes it a combobox; None for a type with no role (`hidden`, `file`,
/// `color`, dates) or a `type` from an expression.
fn input_role(attrs: &[Attr<'_>]) -> Option<&'static str> {
    let kind = match attr(attrs, b"type") {
        None => b"text".as_slice(),
        Some(Some(k)) => k,
        Some(None) => return None,
    };
    let listed = attr(attrs, b"list").is_some();
    Some(match kind {
        b"button" | b"image" | b"reset" | b"submit" => "button",
        b"checkbox" => "checkbox",
        b"radio" => "radio",
        b"range" => "slider",
        b"number" => "spinbutton",
        b"search" if !listed => "searchbox",
        b"email" | b"tel" | b"text" | b"url" if !listed => "textbox",
        b"email" | b"tel" | b"text" | b"url" | b"search" => "combobox",
        _ => return None,
    })
}

/// A `select` is a listbox when it shows several options at once, else a
/// combobox.
fn select_role(attrs: &[Attr<'_>]) -> &'static str {
    let size_over_one = attr(attrs, b"size")
        .flatten()
        .and_then(|s| std::str::from_utf8(s).ok()?.trim().parse::<i64>().ok())
        .is_some_and(|n| n > 1);
    if attr(attrs, b"multiple").is_some() || size_over_one {
        "listbox"
    } else {
        "combobox"
    }
}

/// An element a user operates by itself, before any `role`: one whose
/// implicit role is interactive, or a control with behavior of its own
/// (`input` of any type but `hidden`, `select`, `textarea`, `summary`,
/// media with `controls`, an embedded object).
pub(super) fn is_interactive_element(tag: &[u8], attrs: &[Attr<'_>]) -> bool {
    match tag {
        b"input" => attr(attrs, b"type").flatten() != Some(b"hidden"),
        b"select" | b"textarea" | b"summary" | b"embed" => true,
        b"audio" | b"video" => attr(attrs, b"controls").is_some(),
        _ => implicit_role(tag, attrs).is_some_and(|r| is_interactive_role(r.as_bytes())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_descend_from_their_ancestors() {
        assert!(descends_from("menuitemradio", "widget"));
        assert!(descends_from("doc-backlink", "command"));
        assert!(descends_from("heading", "structure"));
        assert!(!descends_from("heading", "widget"));
        assert!(!descends_from("nope", "roletype"));
        // Every superclass is itself a role.
        for r in ROLES {
            for s in r.superclasses {
                assert!(role(s.as_bytes()).is_some(), "{}: {s}", r.name);
            }
        }
    }

    #[test]
    fn interactive_roles_are_the_widgets() {
        for r in [
            "button", "link", "textbox", "tab", "row", "gridcell", "toolbar", "treeitem",
        ] {
            assert!(is_interactive_role(r.as_bytes()), "{r}");
        }
        for r in [
            "heading",
            "list",
            "img",
            "progressbar",
            "separator",
            "dialog",
            "widget",
            "x",
        ] {
            assert!(!is_interactive_role(r.as_bytes()), "{r}");
        }
        assert!(
            is_valid_role(b"doc-chapter") && !is_valid_role(b"widget") && !is_valid_role(b"buton")
        );
    }

    #[test]
    fn values_fit_their_property() {
        let fits = |p: &str, v: &str| value_fits(property(p.as_bytes()).unwrap(), v);
        assert!(fits("aria-hidden", "true") && fits("aria-hidden", "undefined"));
        assert!(!fits("aria-hidden", "yes") && !fits("aria-busy", "undefined"));
        assert!(fits("aria-checked", "mixed") && !fits("aria-expanded", "mixed"));
        assert!(fits("aria-live", "Polite") && !fits("aria-live", "loud"));
        assert!(
            fits("aria-relevant", "additions text") && !fits("aria-relevant", "additions loud")
        );
        assert!(fits("aria-level", "2") && !fits("aria-level", "2.5"));
        assert!(fits("aria-valuenow", "2.5") && !fits("aria-valuenow", "lots"));
        assert!(fits("aria-label", "anything") && fits("aria-label", ""));
        assert!(!fits("aria-hidden", "") && !fits("aria-level", ""));
        assert!(property(b"aria-made-up").is_none());
    }

    #[test]
    fn implicit_roles_follow_the_attributes_that_decide_them() {
        let none: &[Attr] = &[];
        assert_eq!(implicit_role(b"a", none), None);
        assert_eq!(implicit_role(b"a", &[(b"href", Some(b"/"))]), Some("link"));
        assert_eq!(implicit_role(b"a", &[(b"href", None)]), Some("link"));
        assert_eq!(implicit_role(b"input", none), Some("textbox"));
        assert_eq!(
            implicit_role(b"input", &[(b"type", Some(b"checkbox"))]),
            Some("checkbox")
        );
        assert_eq!(
            implicit_role(
                b"input",
                &[(b"type", Some(b"search")), (b"list", Some(b"l"))]
            ),
            Some("combobox")
        );
        assert_eq!(implicit_role(b"input", &[(b"type", None)]), None);
        assert_eq!(
            implicit_role(b"img", &[(b"alt", Some(b""))]),
            Some("presentation")
        );
        assert_eq!(
            implicit_role(b"select", &[(b"multiple", Some(b"true"))]),
            Some("listbox")
        );
        assert_eq!(
            implicit_role(b"th", &[(b"scope", Some(b"row"))]),
            Some("rowheader")
        );
        assert_eq!(implicit_role(b"div", none), None);
        assert!(is_interactive_element(b"button", none) && is_interactive_element(b"select", none));
        assert!(!is_interactive_element(
            b"input",
            &[(b"type", Some(b"hidden"))]
        ));
        assert!(is_interactive_element(
            b"video",
            &[(b"controls", Some(b"true"))]
        ));
        assert!(!is_interactive_element(b"video", none) && !is_interactive_element(b"div", none));
    }
}
