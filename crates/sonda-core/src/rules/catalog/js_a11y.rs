//! JSX accessibility and React rules (ADR-0007, batch 3). See the notes in
//! `js_modern.rs` about keeping queries cheap on deep trees.

use super::aria;
use super::js::{
    attribute, attributes, has_content, has_spread, has_token, is_dom_tag, on_dom_element,
    opening_tag, static_value, tag_name, text,
};
use super::js_modern::collect_below;
use super::prelude::*;

pub(super) static RULES: &[Rule] = &[
    Rule {
        id: "js/html-lang",
        name: "HTML elements should have a valid language attribute",
        description: "Screen readers pick their pronunciation rules from the page language, so the \
                      <html> element needs a `lang` that is a language tag: `en`, `pt-BR`, not a word \
                      or nothing.",
        message: "Give this <html> element a valid 'lang', such as \"en\" or \"pt-BR\".",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 2,
        sonar: &[exact("S5254")],
        check: Check::Query {
            langs: JSX,
            query: r#"(jsx_element open_tag: (jsx_opening_element name: (identifier) @n (#any-of? @n "html"))) @match
(jsx_self_closing_element name: (identifier) @n (#any-of? @n "html")) @match"#,
            filter: Some(Keep(html_lacks_lang)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "const p = <html><body /></html>;\nconst q = <html lang=\"english\"><body /></html>;",
            good: "const p = <html lang=\"en\"><body /></html>;",
        }),
    },
    Rule {
        id: "js/media-captions",
        name: "Media elements should have captions",
        description: "Without a <track kind=\"captions\"> of its own, people who can't hear the audio \
                      get nothing. A `muted` element is exempt.",
        message: "Add a <track kind=\"captions\"> to this media element.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 5,
        sonar: &[exact("S4084")],
        check: Check::Query {
            langs: JSX,
            query: r#"(jsx_element open_tag: (jsx_opening_element name: (identifier) @n (#any-of? @n "video" "audio"))) @match
(jsx_self_closing_element name: (identifier) @n (#any-of? @n "video" "audio")) @match"#,
            filter: Some(Keep(media_lacks_track)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "const v = <video src={url} />;",
            good: "const v = <video src={url}><track kind=\"captions\" src={vtt} /></video>;",
        }),
    },
    Rule {
        id: "js/object-alternative-content",
        name: "<object> tags should provide an alternative content",
        description: "Assistive technology can't render an <object>; what it announces is the content \
                      inside it, so an empty <object> says nothing. Only its children count, not a \
                      label attribute.",
        message: "Put alternative content inside this <object>: text, or an <img> with alt.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 2,
        sonar: &[exact("S5264")],
        check: Check::Query {
            langs: JSX,
            query: r#"(jsx_element open_tag: (jsx_opening_element name: (identifier) @n (#any-of? @n "object"))) @match
(jsx_self_closing_element name: (identifier) @n (#any-of? @n "object")) @match"#,
            filter: Some(Keep(object_lacks_alternative)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "const o = <object data={url} />;",
            good: "const o = <object data={url}>The quarterly chart, as a table below.</object>;",
        }),
    },
    Rule {
        id: "js/redundant-role",
        name: "ARIA roles that repeat the element's own role should be removed",
        description: "<button role=\"button\"> adds noise without changing what assistive technology announces.",
        message: "Remove this redundant role.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 2,
        sonar: &[related("S6822")],
        check: Check::Query {
            langs: JSX,
            query: r#"(jsx_attribute (property_identifier) @a (#eq? @a "role")) @match"#,
            filter: Some(Keep(role_repeats_element)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "const b = <button role=\"button\">Go</button>;",
            good: "const b = <button>Go</button>;",
        }),
    },
    Rule {
        id: "js/invalid-role",
        name: "DOM elements with ARIA roles should have a valid, non-abstract role",
        description: "An unknown role is ignored by assistive technology, so the element is announced as nothing in particular.",
        message: "Use a valid WAI-ARIA role.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 2,
        sonar: &[related("S6821")],
        check: Check::Query {
            langs: JSX,
            query: r#"(jsx_attribute (property_identifier) @a (#eq? @a "role")) @match"#,
            filter: Some(Keep(role_is_unknown)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "const d = <div role=\"buton\" />;",
            good: "const d = <div role=\"button\" tabIndex={0} />;",
        }),
    },
    Rule {
        id: "js/unknown-dom-property",
        name: "JSX elements should not use unknown properties and attributes",
        description: "React expects className, htmlFor and camelCase event names; the HTML spellings are ignored or warn.",
        message: "Use the React spelling of this attribute.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 2,
        sonar: &[related("S6747")],
        check: Check::Query {
            langs: JSX,
            query: r#"(jsx_attribute (property_identifier) @a (#any-of? @a "class" "for" "tabindex" "maxlength" "readonly" "colspan" "rowspan" "autofocus" "contenteditable" "onclick" "onchange" "onkeydown" "onkeyup" "onsubmit" "onfocus" "onblur")) @match"#,
            filter: Some(Keep(on_dom_element)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "const d = <div onclick={go} />;",
            good: "const d = <div onClick={go} />;",
        }),
    },
    Rule {
        id: "js/context-provider-value",
        name: "React Context Provider values should have stable identities",
        description: "A new object on every render makes every consumer re-render.",
        message: "Memoize this value with useMemo or useCallback, or hoist it.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 10,
        sonar: &[related("S6481")],
        check: Check::Query {
            langs: JSX,
            query: r#"(jsx_attribute (property_identifier) @a (#eq? @a "value") (jsx_expression [(object) (array) (arrow_function) (function_expression)])) @match"#,
            filter: Some(Keep(on_context_provider)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "const t = <ThemeContext.Provider value={{ dark }}><App /></ThemeContext.Provider>;",
            good: "const t = <ThemeContext.Provider value={theme}><App /></ThemeContext.Provider>;",
        }),
    },
    Rule {
        id: "js/nested-component",
        name: "React components should not be nested",
        description: "A component defined inside another is a new component on every render, so its state is lost and the DOM is rebuilt.",
        message: "Move this component out of its parent.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 15,
        sonar: &[related("S6478")],
        check: Check::Query {
            langs: JSX,
            query: r#"(function_declaration name: (identifier) @n (#match? @n "^[A-Z]")) @match"#,
            filter: Some(Find(nested_component)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "function Page() { function Row() { return <li />; } return <ul><Row /></ul>; }",
            good: "function Row() { return <li />; }\nfunction Page() { return <ul><Row /></ul>; }",
        }),
    },
    Rule {
        id: "js/unused-component-method",
        name: "Unused methods of React components should be removed",
        description: "A method, property or field nothing reads is dead code that readers still have to \
                      understand.",
        message: "Remove this unused method, property or field.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 5,
        sonar: &[related("S6441")],
        check: Check::Query {
            langs: JSX,
            query: r#"(class_declaration (class_heritage) @h) @match"#,
            filter: Some(FindAll(unused_component_members)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "class A extends React.Component { helper() { return 1; } render() { return <p />; } }",
            good: "class A extends React.Component { helper() { return 1; } render() { return <p>{this.helper()}</p>; } }",
        }),
    },
    Rule {
        id: "js/noninteractive-tabindex",
        name: "Non-interactive DOM elements should not have the tabIndex property",
        description: "Putting a plain element in the tab order makes keyboard users stop on something they can't use.",
        message: "Remove tabIndex, or give the element an interactive role.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 2,
        sonar: &[related("S6845")],
        check: Check::Query {
            langs: JSX,
            query: r#"(jsx_attribute (property_identifier) @a (#eq? @a "tabIndex")) @match"#,
            filter: Some(Keep(tabindex_on_plain_element)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "const d = <div tabIndex={0}>text</div>;",
            good: "const d = <div tabIndex={-1}>text</div>;",
        }),
    },
    Rule {
        id: "js/activedescendant-focus",
        name: "DOM elements with aria-activedescendant should be reachable by keyboard",
        description: "aria-activedescendant only works on an element that can take focus.",
        message: "Add tabIndex to this element.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 2,
        sonar: &[related("S6823")],
        check: Check::Query {
            langs: JSX,
            query: r#"(jsx_attribute (property_identifier) @a (#eq? @a "aria-activedescendant")) @match"#,
            filter: Some(Keep(activedescendant_not_focusable)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "const l = <div aria-activedescendant={id} />;",
            good: "const l = <div aria-activedescendant={id} tabIndex={0} />;",
        }),
    },
    Rule {
        id: "js/prefer-semantic-tag",
        name: "Native HTML tags should be preferred over ARIA roles",
        description: "<button> brings keyboard handling and focus for free; role=\"button\" on a div brings none.",
        message: "Use the native element instead of the role.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 5,
        sonar: &[related("S6819")],
        check: Check::Query {
            langs: JSX,
            query: r#"(jsx_attribute (property_identifier) @a (#eq? @a "role")) @match"#,
            filter: Some(Find(element_with_native_tag_role)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "const b = <div role=\"button\" tabIndex={0} />;",
            good: "const b = <button />;",
        }),
    },
    Rule {
        id: "js/role-needs-focus",
        name: "Elements with an interactive role should support focus",
        description: "A div that acts as a button, with a click handler, but can't be focused can't \
                      be used from the keyboard. Roles reached by tabbing (button, link, checkbox, \
                      textbox and the like) need a tabIndex of 0 or more.",
        message: "Add tabIndex to this element, so a keyboard can reach it.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 2,
        sonar: &[related("S6852")],
        check: Check::Query {
            langs: JSX,
            query: r#"(jsx_attribute (property_identifier) @a (#eq? @a "role")) @match"#,
            filter: Some(Keep(interactive_role_not_focusable)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "const b = <div role=\"button\" onClick={go} />;",
            good: "const b = <div role=\"button\" tabIndex={0} onClick={go} />;",
        }),
    },
    Rule {
        id: "js/aria-on-unsupported-element",
        name: "ARIA roles and properties should not be used on elements that do not support them",
        description: "<meta>, <script> and similar elements aren't rendered for users, so ARIA attributes on them do nothing.",
        message: "Remove this ARIA attribute.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 2,
        sonar: &[related("S6824")],
        check: Check::Query {
            langs: JSX,
            query: r#"(jsx_attribute (property_identifier) @a (#match? @a "^(role$|aria-)")) @match"#,
            filter: Some(Keep(on_non_rendered_element)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "const m = <meta role=\"note\" />;",
            good: "const m = <meta name=\"x\" />;",
        }),
    },
    Rule {
        id: "js/aria-invalid-value",
        name: "ARIA properties in DOM elements should have valid values",
        description: "aria-hidden=\"yes\" isn't a value the specification defines, so it's ignored.",
        message: "Use one of the values the property accepts.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 2,
        sonar: &[related("S6793")],
        check: Check::Query {
            langs: JSX,
            query: r#"(jsx_attribute (property_identifier) @a (#match? @a "^aria-")) @match"#,
            filter: Some(Keep(aria_value_not_allowed)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "const d = <div aria-hidden=\"yes\" />;",
            good: "const d = <div aria-hidden=\"true\" />;",
        }),
    },
];

// ---------------------------------------------------- filters

fn element_of_attribute(attr: Node) -> Option<Node> {
    attr.parent()
}

fn opening_name<'s>(opening: Node, src: &'s [u8]) -> &'s [u8] {
    tag_name(opening, src).unwrap_or(b"")
}

/// `<html>` without a `lang`, or with one that isn't a language tag
/// (measured on SonarQube 26.7: `lang=""`, `lang="english"`, `lang="en_US"`
/// and the legacy `lang="iw"` are reported; `lang={expr}`, a bare `lang`
/// and `lang=" en "` aren't, and spread props don't exempt).
fn html_lacks_lang(element: Node, src: &[u8]) -> bool {
    let Some(opening) = opening_tag(element) else {
        return false;
    };
    match attribute(opening, "lang", src) {
        None => true,
        // A bare `lang`, like an expression, is left alone.
        Some(lang) => match (lang.named_child(1), static_value(lang, src)) {
            (Some(_), Some(value)) => !is_language_tag(value.trim_ascii()),
            _ => false,
        },
    }
}

/// ISO 639-1's two-letter language codes. The legacy ones (`iw`, `in`,
/// `ji`, `jw`, `mo`) are out: SonarQube 26.7 reports them.
const LANGUAGE_CODES: &str = "aa ab ae af ak am an ar as av ay az ba be bg bh bi bm bn bo br bs ca ce \
ch co cr cs cu cv cy da de dv dz ee el en eo es et eu fa ff fi fj fo fr fy ga gd gl gn gu gv ha he hi \
ho hr ht hu hy hz ia id ie ig ii ik io is it iu ja jv ka kg ki kj kk kl km kn ko kr ks ku \
kv kw ky la lb lg li ln lo lt lu lv mg mh mi mk ml mn mr ms mt my na nb nd ne ng nl nn no nr nv ny \
oc oj om or os pa pi pl ps pt qu rm rn ro ru rw sa sc sd se sg si sk sl sm sn so sq sr ss st su sv sw \
ta te tg th ti tk tl tn to tr ts tt tw ty ug uk ur uz ve vi vo wa wo xh yi yo za zh zu";

/// A BCP 47 language tag, as far as one file can tell: a two-letter ISO
/// 639-1 code or a three-letter one, then script, region, variant,
/// extension and private-use subtags of the right shapes. `english` isn't
/// one, nor `xx`.
fn is_language_tag(value: &[u8]) -> bool {
    let Ok(value) = std::str::from_utf8(value) else {
        return false;
    };
    let mut parts = value.split('-');
    let Some(primary) = parts.next() else {
        return false;
    };
    let primary_ok = match primary.len() {
        2 => LANGUAGE_CODES
            .split_whitespace()
            .any(|c| c.eq_ignore_ascii_case(primary)),
        3 => primary.bytes().all(|b| b.is_ascii_alphabetic()),
        1 => primary.eq_ignore_ascii_case("x"),
        _ => false,
    };
    primary_ok
        && parts.all(|p| (1..=8).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// The element's own children, apart from its tags.
fn jsx_children(element: Node) -> Vec<Node> {
    if element.kind() != "jsx_element" {
        return Vec::new();
    }
    let open = element.child_by_field_name("open_tag");
    let close = element.child_by_field_name("close_tag");
    let mut cursor = element.walk();
    element
        .named_children(&mut cursor)
        .filter(|c| Some(*c) != open && Some(*c) != close)
        .collect()
}

/// No `<track kind="captions">` (any case) among the element's own
/// children, and no `muted` written as true (measured on SonarQube 26.7:
/// `muted={m}`, `muted={false}`, a `<Track>` component and spread props
/// don't exempt).
fn media_lacks_track(element: Node, src: &[u8]) -> bool {
    let Some(opening) = opening_tag(element) else {
        return false;
    };
    let muted =
        attribute(opening, "muted", src).and_then(|m| static_value(m, src)) == Some(b"true");
    if muted {
        return false;
    }
    !jsx_children(element).into_iter().any(|c| {
        opening_tag(c).is_some_and(|o| {
            opening_name(o, src) == b"track"
                && attribute(o, "kind", src)
                    .and_then(|k| static_value(k, src))
                    .is_some_and(|k| k.eq_ignore_ascii_case(b"captions"))
        })
    })
}

/// An `<object>` with nothing inside it but whitespace or a comment
/// (measured on SonarQube 26.7: `aria-label`, `title` and spread props
/// don't count).
fn object_lacks_alternative(element: Node, src: &[u8]) -> bool {
    !jsx_children(element).into_iter().any(|c| match c.kind() {
        "jsx_text" => !text(c, src).iter().all(u8::is_ascii_whitespace),
        "jsx_expression" => {
            let mut cursor = c.walk();
            c.named_children(&mut cursor).any(|n| n.kind() != "comment")
        }
        _ => true,
    })
}

/// The opening element's attributes as the ARIA model reads them: each
/// name with its literal value, or None for an expression.
fn model_attrs<'s>(opening: Node, src: &'s [u8]) -> Vec<aria::Attr<'s>> {
    attributes(opening)
        .into_iter()
        .filter(|a| a.kind() == "jsx_attribute")
        .filter_map(|a| Some((text(a.named_child(0)?, src), static_value(a, src))))
        .collect()
}

/// The DOM element an attribute is on: its opening tag, name and
/// attributes. None for a component, or when props are spread into the
/// element, which could add or change anything the rules below read.
fn dom_element<'t, 's>(
    attr: Node<'t>,
    src: &'s [u8],
) -> Option<(Node<'t>, &'s [u8], Vec<aria::Attr<'s>>)> {
    let opening = attr.parent()?;
    let tag = tag_name(opening, src).filter(|t| is_dom_tag(t))?;
    if has_spread(opening) {
        return None;
    }
    Some((opening, tag, model_attrs(opening, src)))
}

fn as_int(value: &[u8]) -> Option<i64> {
    std::str::from_utf8(value).ok()?.trim().parse().ok()
}

/// Whether any token of a `role` value is an interactive role.
fn has_interactive_role(role: &[u8]) -> bool {
    role.split(|b| b.is_ascii_whitespace())
        .any(aria::is_interactive_role)
}

/// The role the element has anyway (HTML-AAM), written out: `<button
/// role="button">`, `<input type="checkbox" role="checkbox">`. `<nav
/// role="navigation">` is left alone, as SonarQube leaves it: older
/// assistive technology needed it.
fn role_repeats_element(attr: Node, src: &[u8]) -> bool {
    let Some((_, tag, attrs)) = dom_element(attr, src) else {
        return false;
    };
    let Some(role) = static_value(attr, src) else {
        return false;
    };
    if tag == b"nav" && role == b"navigation" {
        return false;
    }
    aria::implicit_role(tag, &attrs).is_some_and(|r| r.as_bytes() == role)
}

/// A `role` with a token the specifications don't define, or an abstract
/// one (`widget`, `landmark`), which exists only to be inherited from. Every
/// token must be a role: `role="button link"` is fine, `role="button foo"`
/// isn't.
fn role_is_unknown(attr: Node, src: &[u8]) -> bool {
    if !on_dom_element(attr, src) {
        return false;
    }
    let Some(value) = static_value(attr, src) else {
        return false;
    };
    let mut tokens = value
        .split(|b| b.is_ascii_whitespace())
        .filter(|t| !t.is_empty())
        .peekable();
    tokens.peek().is_some() && !tokens.all(aria::is_valid_role)
}

fn on_context_provider(attr: Node, src: &[u8]) -> bool {
    element_of_attribute(attr)
        .and_then(|o| o.child_by_field_name("name"))
        .is_some_and(|n| {
            text(n, src).ends_with(b".Provider") || text(n, src).ends_with(b"Provider")
        })
}

fn contains_jsx(node: Node) -> bool {
    !collect_below(node, |n| {
        matches!(
            n.kind(),
            "jsx_element" | "jsx_self_closing_element" | "jsx_fragment"
        )
    })
    .is_empty()
}

fn nested_component<'t>(component: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let body = component.child_by_field_name("body")?;
    if !contains_jsx(body) {
        return None;
    }
    collect_below(body, |n| {
        let named_function = n.kind() == "function_declaration"
            && n.child_by_field_name("name")
                .is_some_and(|name| text(name, src).first().is_some_and(u8::is_ascii_uppercase));
        let named_arrow = n.kind() == "variable_declarator"
            && n.child_by_field_name("name")
                .is_some_and(|name| text(name, src).first().is_some_and(u8::is_ascii_uppercase))
            && n.child_by_field_name("value")
                .is_some_and(|v| matches!(v.kind(), "arrow_function" | "function_expression"));
        (named_function || named_arrow) && contains_jsx(n)
    })
    .into_iter()
    .next()
}

const LIFECYCLE: &[&str] = &[
    "render",
    "constructor",
    "shouldComponentUpdate",
    "getSnapshotBeforeUpdate",
    "getDerivedStateFromProps",
    "getDerivedStateFromError",
    "getChildContext",
];

/// Each member of a React class component nothing reads: a method, an
/// arrow-function property, and each assignment to a `this._x` field that is
/// never read (measured on SonarQube 26.7). A dynamic `this[name]` lookup
/// doesn't count as a read.
fn unused_component_members<'t>(class: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let Some(heritage) = class
        .named_children(&mut class.walk())
        .find(|c| c.kind() == "class_heritage")
    else {
        return Vec::new();
    };
    let Some(body) = class.child_by_field_name("body") else {
        return Vec::new();
    };
    if !text(heritage, src).windows(9).any(|w| w == b"Component") {
        return Vec::new();
    }
    let class_text = text(class, src);
    let mut found = Vec::new();
    let mut members: Vec<&[u8]> = Vec::new();
    for m in body.named_children(&mut body.walk()) {
        let Some(name_node) = component_member_name(m) else {
            continue;
        };
        let name = text(name_node, src);
        members.push(name);
        if !is_lifecycle_or_reserved(name) && word_uses(class_text, name) <= 1 {
            found.push(m);
        }
    }
    found.extend(unread_instance_writes(body, &members, src));
    found.sort_by_key(|n| n.start_byte());
    found
}

/// The name of a component's method, or of a field holding a function:
/// not static ones, getters or setters.
fn component_member_name(m: Node) -> Option<Node> {
    match m.kind() {
        "method_definition"
            if !has_token(m, "static") && !has_token(m, "get") && !has_token(m, "set") =>
        {
            m.child_by_field_name("name")
        }
        "field_definition" if !has_token(m, "static") => {
            m.child_by_field_name("property").filter(|_| {
                m.child_by_field_name("value")
                    .is_some_and(|v| matches!(v.kind(), "arrow_function" | "function_expression"))
            })
        }
        _ => None,
    }
}

/// React calls these itself: lifecycle methods, `state`, the constructor.
fn is_lifecycle_or_reserved(name: &[u8]) -> bool {
    LIFECYCLE.iter().any(|l| l.as_bytes() == name)
        || name.starts_with(b"component")
        || name.starts_with(b"UNSAFE_")
        || matches!(name, b"state" | b"constructor")
}

/// How many times `name` appears in `text` as a whole JavaScript word.
fn word_uses(text: &[u8], name: &[u8]) -> usize {
    let word_byte = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$');
    text.windows(name.len())
        .enumerate()
        .filter(|(i, w)| {
            *w == name
                && !text.get(i.wrapping_sub(1)).is_some_and(word_byte)
                && !text.get(i + name.len()).is_some_and(word_byte)
        })
        .count()
}

/// `this._node = x` with `_node` never read, nor a member, nor one of
/// React's own fields.
fn unread_instance_writes<'t>(body: Node<'t>, members: &[&[u8]], src: &[u8]) -> Vec<Node<'t>> {
    let mut writes: Vec<(&[u8], Node<'t>)> = Vec::new();
    let mut reads: Vec<&[u8]> = Vec::new();
    super::js_syntax::walk(body, &mut |n| {
        if n.kind() == "member_expression"
            && n.child_by_field_name("object")
                .is_some_and(|o| o.kind() == "this")
            && let Some(p) = n
                .child_by_field_name("property")
                .filter(|p| p.kind() == "property_identifier")
        {
            let name = text(p, src);
            match n.parent() {
                Some(a)
                    if a.kind() == "assignment_expression"
                        && a.child_by_field_name("left") == Some(n) =>
                {
                    writes.push((name, a));
                }
                _ => reads.push(name),
            }
        }
        true
    });
    writes
        .into_iter()
        .filter(|(name, _)| {
            !reads.contains(name)
                && !members.contains(name)
                && !matches!(*name, b"state" | b"props" | b"context" | b"refs")
        })
        .map(|(_, assignment)| assignment)
        .collect()
}

/// `tabIndex` of 0 or more on something a user can't operate: not an
/// interactive element, and no interactive role (a role from an expression
/// gets the benefit of the doubt).
fn tabindex_on_plain_element(attr: Node, src: &[u8]) -> bool {
    let Some((_, tag, attrs)) = dom_element(attr, src) else {
        return false;
    };
    let Some(index) = static_value(attr, src).and_then(as_int) else {
        return false;
    };
    if index < 0 || aria::is_interactive_element(tag, &attrs) {
        return false;
    }
    match attrs.iter().find(|(n, _)| *n == b"role") {
        None => true,
        Some((_, None)) => false,
        Some((_, Some(role))) => !has_interactive_role(role),
    }
}

/// `aria-activedescendant` on an element that can't take focus itself: not
/// an interactive element, and no `tabIndex` (any value makes it focusable,
/// by tabbing or by script).
fn activedescendant_not_focusable(attr: Node, src: &[u8]) -> bool {
    let Some((_, tag, attrs)) = dom_element(attr, src) else {
        return false;
    };
    !aria::is_interactive_element(tag, &attrs) && !attrs.iter().any(|(n, _)| *n == b"tabIndex")
}

const NATIVE_TAG_FOR_ROLE: &[(&[u8], &str)] = &[
    (b"button", "button"),
    (b"checkbox", "input"),
    (b"link", "a"),
    (b"heading", "h1"),
    (b"list", "ul"),
    (b"listitem", "li"),
    (b"navigation", "nav"),
    (b"main", "main"),
    (b"table", "table"),
    (b"banner", "header"),
    (b"contentinfo", "footer"),
    (b"form", "form"),
    (b"article", "article"),
    (b"complementary", "aside"),
    (b"region", "section"),
    (b"img", "img"),
    (b"status", "output"),
    (b"option", "option"),
    (b"listbox", "select"),
    (b"textbox", "input"),
    (b"progressbar", "progress"),
    (b"separator", "hr"),
    (b"dialog", "dialog"),
    (b"group", "fieldset"),
    (b"row", "tr"),
];

/// The element, reported where it starts, as SonarQube does.
fn element_with_native_tag_role<'t>(attr: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    role_has_native_tag(attr, src)
        .then(|| element_of_attribute(attr))
        .flatten()
}

/// A role a native tag has, on a generic element (`div`, `span`, `svg`), as
/// SonarQube 26.7 reports it, measured one case at a time: not `role="img"`
/// on an element with content or an inline `svg` with a name (a labelled
/// icon or chart), nor `role="status"` with `aria-live`, nor an `option`
/// inside a `listbox` or a `row` inside a `table`, nor those containers
/// written with them. A role chosen by a ternary counts as written
/// (`role={label ? 'img' : undefined}`).
fn role_has_native_tag(attr: Node, src: &[u8]) -> bool {
    let Some(opening) = element_of_attribute(attr) else {
        return false;
    };
    let tag = opening_name(opening, src);
    if !matches!(tag, b"div" | b"span" | b"svg") {
        return false;
    }
    let Some((role, literal)) = role_value(attr, src) else {
        return false;
    };
    if !NATIVE_TAG_FOR_ROLE.iter().any(|(r, _)| *r == role) {
        return false;
    }
    let element = if opening.kind() == "jsx_opening_element" {
        opening.parent().unwrap_or(opening)
    } else {
        opening
    };
    let named = || {
        ["aria-label", "aria-labelledby"]
            .iter()
            .any(|a| attribute(opening, a, src).is_some())
    };
    match role {
        b"img" => !(literal && (has_content(element, src) || tag == b"svg" && named())),
        b"status" => attribute(opening, "aria-live", src).is_none(),
        b"option" => !inside_role(element, b"listbox", src),
        b"row" => !inside_role(element, b"table", src),
        b"listbox" => !has_child_with_role(element, b"option", src),
        b"table" => !has_child_with_role(element, b"row", src),
        _ => true,
    }
}

/// Whether one of the element's own JSX children has `role`: a listbox
/// written with its options, a table with its rows, which SonarQube leaves
/// alone (a list with its items it still reports).
fn has_child_with_role(element: Node, role: &[u8], src: &[u8]) -> bool {
    let mut cursor = element.walk();
    element.named_children(&mut cursor).any(|c| {
        let open = match c.kind() {
            "jsx_element" => c.child_by_field_name("open_tag"),
            "jsx_self_closing_element" => Some(c),
            _ => None,
        };
        open.and_then(|o| attribute(o, "role", src))
            .is_some_and(|a| static_value(a, src) == Some(role))
    })
}

/// Whether an enclosing JSX element, in the same expression, has `role`.
fn inside_role(element: Node, role: &[u8], src: &[u8]) -> bool {
    let mut n = element.parent();
    while let Some(p) = n {
        if p.kind() == "jsx_element"
            && let Some(open) = p.child_by_field_name("open_tag")
            && attribute(open, "role", src).is_some_and(|a| static_value(a, src) == Some(role))
        {
            return true;
        }
        if matches!(p.kind(), "program" | "class_body") {
            return false;
        }
        n = p.parent();
    }
    false
}

/// A role attribute's value, and whether it is written as is: `"img"`, or
/// from either branch of a ternary, `{cond ? 'img' : undefined}`.
fn role_value<'s>(attr: Node, src: &'s [u8]) -> Option<(&'s [u8], bool)> {
    if let Some(role) = static_value(attr, src) {
        return Some((role, true));
    }
    let ternary = attr
        .named_child(1)
        .filter(|v| v.kind() == "jsx_expression")?
        .named_child(0)
        .filter(|t| t.kind() == "ternary_expression")?;
    ["consequence", "alternative"].iter().find_map(|f| {
        let branch = ternary
            .child_by_field_name(f)
            .filter(|b| b.kind() == "string")?;
        let t = text(branch, src);
        Some((t.get(1..t.len().checked_sub(1)?)?, false))
    })
}

/// The handlers that make an element something a user operates.
const INTERACTION_HANDLERS: &[&[u8]] = &[
    b"onClick",
    b"onMouseDown",
    b"onMouseUp",
    b"onKeyPress",
    b"onKeyDown",
    b"onKeyUp",
];

/// Roles a keyboard user reaches by tabbing, so their `tabIndex` must be 0
/// or more. Other interactive roles may manage focus themselves, with -1
/// and a script.
const TABBABLE_ROLES: &[&[u8]] = &[
    b"button",
    b"checkbox",
    b"link",
    b"searchbox",
    b"spinbutton",
    b"switch",
    b"textbox",
];

/// An interactive role and a handler on an element that can't be focused:
/// not interactive by itself, not hidden or disabled, and without the
/// `tabIndex` the role needs.
fn interactive_role_not_focusable(attr: Node, src: &[u8]) -> bool {
    let Some((_, tag, attrs)) = dom_element(attr, src) else {
        return false;
    };
    let Some(role) = static_value(attr, src) else {
        return false;
    };
    if !has_interactive_role(role) || aria::is_interactive_element(tag, &attrs) {
        return false;
    }
    let has = |name: &[u8]| attrs.iter().any(|(n, _)| *n == name);
    let literal = |name: &[u8]| attrs.iter().find(|(n, _)| *n == name).and_then(|(_, v)| *v);
    if !INTERACTION_HANDLERS.iter().any(|h| has(h))
        || literal(b"aria-hidden") == Some(b"true")
        || has(b"disabled")
        || literal(b"aria-disabled") == Some(b"true")
    {
        return false;
    }
    match attrs.iter().find(|(n, _)| *n == b"tabIndex") {
        None => true,
        Some((_, Some(v))) => TABBABLE_ROLES.contains(&role) && as_int(v).is_some_and(|i| i < 0),
        Some((_, None)) => false,
    }
}

/// `role` or `aria-*` on an element nothing of which is rendered.
fn on_non_rendered_element(attr: Node, src: &[u8]) -> bool {
    element_of_attribute(attr)
        .is_some_and(|o| aria::RESERVED_ELEMENTS.contains(&opening_name(o, src)))
}

/// An `aria-*` property with a literal value it doesn't take:
/// `aria-hidden="yes"`, `aria-live="loud"`, `aria-level="2.5"`. An
/// expression is unknowable, and a name the specification doesn't have is
/// another rule's.
fn aria_value_not_allowed(attr: Node, src: &[u8]) -> bool {
    if !on_dom_element(attr, src) {
        return false;
    }
    let Some(kind) = attr
        .named_child(0)
        .and_then(|n| aria::property(text(n, src)))
    else {
        return false;
    };
    let Some(value_node) = attr.named_child(1) else {
        return false;
    };
    // `{-1}` is a literal; `{!open}` is an expression, however it reads.
    let negated = value_node
        .named_child(0)
        .filter(|v| v.kind() == "unary_expression")
        .and_then(|u| u.child_by_field_name("argument"))
        .is_some_and(|a| a.kind() != "number");
    if negated {
        return false;
    }
    let Some(value) = static_value(attr, src) else {
        return false;
    };
    std::str::from_utf8(value).is_ok_and(|v| !aria::value_fits(kind, v))
}

#[cfg(test)]
mod tests {
    use crate::analysis::analyze;
    use crate::analysis::tests::far_deadline;
    use crate::config::Config;
    use crate::lang::Lang;
    use crate::rules::RuleSet;

    fn flagged(rule: &str, src: &str) -> Vec<usize> {
        let cfg = Config::default();
        let rules = RuleSet::new(&cfg.rules).unwrap();
        let file = analyze("t", Lang::Tsx, src, None, &rules, &cfg, far_deadline()).unwrap();
        file.issues
            .iter()
            .filter(|i| i.rule == rule)
            .map(|i| i.line)
            .collect()
    }

    /// Each case as SonarQube 26.7 reports S4084: spread props, `muted`
    /// from an expression or false, a track of another kind or none, and a
    /// `<Track>` component don't count; `muted` as written and a
    /// `<track kind="captions">` (any case) do.
    #[test]
    fn media_with_tracks_or_muted_is_fine() {
        let src = "const a = <video src={u} />;\nconst b = <video src={u}><track kind=\"captions\" /></video>;\nconst c = <video muted src={u} />;\nconst d = <audio {...p} />;\nconst e = <video muted={m} src={u} />;\nconst f = <video muted={false} src={u} />;\nconst g = <video src={u}><track src={t} /></video>;\nconst h = <video src={u}><track kind=\"subtitles\" /></video>;\nconst i = <video src={u}><Track kind=\"captions\" /></video>;\nconst j = <video src={u}><track kind=\"Captions\" /></video>;\nconst k = <audio {...p}><track kind=\"captions\" /></audio>;";
        assert_eq!(flagged("js/media-captions", src), [1, 4, 5, 6, 7, 8, 9]);
    }

    /// Each case as SonarQube 26.7 reports S5264: only children count, not
    /// `aria-label`, `title` or spread props; whitespace is nothing.
    #[test]
    fn object_content() {
        let src = "const a = <object data={u} />;\nconst b = <object data={u}>fallback</object>;\nconst c = <object data={u} title=\"t\" />;\nconst d = <object data={u} aria-label=\"x\" />;\nconst e = <object {...p} />;\nconst f = <object data={u}>{text}</object>;\nconst g = <object data={u}><img src=\"a.png\" alt=\"A\" /></object>;\nconst h = (\n  <object data={u}>\n  </object>\n);";
        assert_eq!(
            flagged("js/object-alternative-content", src),
            [1, 3, 4, 5, 9]
        );
    }

    /// Each case as SonarQube 26.7 reports S5254: no `lang`, an empty one,
    /// a word, spread props; not an expression or a tag with region, script
    /// or private-use subtags.
    #[test]
    fn html_lang_values() {
        let src = "const a = <html><body /></html>;\nconst b = <html lang=\"en\"><body /></html>;\nconst c = <html lang=\"xx-invalid-123\"><body /></html>;\nconst d = <html lang={lang}><body /></html>;\nconst e = <html lang=\"\"><body /></html>;\nconst f = <html {...props}><body /></html>;\nconst g = <html lang=\"pt-BR\"><body /></html>;\nconst h = <html lang=\"english\"><body /></html>;\nconst i = <html lang=\"en-US-x-custom\"><body /></html>;";
        assert_eq!(flagged("js/html-lang", src), [1, 3, 5, 6, 8]);
    }

    #[test]
    fn roles() {
        let src = "const a = <button role=\"button\" />;\nconst b = <div role=\"buton\" />;\nconst c = <div role=\"button link\" tabIndex={0} />;\nconst d = <Foo role=\"buton\" />;\nconst e = <div role=\"doc-chapter\" />;\nconst f = <div role={r} />;";
        assert_eq!(flagged("js/redundant-role", src), [1]);
        assert_eq!(flagged("js/invalid-role", src), [2]);
    }

    #[test]
    fn focus_rules() {
        let src = "const a = <div tabIndex={0}>x</div>;\nconst b = <div tabIndex={-1}>x</div>;\nconst c = <div tabIndex={0} role=\"tab\">x</div>;\nconst d = <div role=\"button\" onClick={go} />;\nconst e = <div role=\"button\" tabIndex={0} onClick={go} />;\nconst f = <div aria-activedescendant={i} />;\nconst g = <input aria-activedescendant={i} />;";
        assert_eq!(flagged("js/noninteractive-tabindex", src), [1]);
        assert_eq!(flagged("js/role-needs-focus", src), [4]);
        assert_eq!(flagged("js/activedescendant-focus", src), [6]);
    }

    #[test]
    fn aria_values_and_unknown_props() {
        let src = "const a = <div aria-hidden=\"yes\" />;\nconst b = <div aria-hidden={flag} />;\nconst c = <div aria-checked=\"mixed\" />;\nconst d = <div aria-hidden=\"true\" />;\nconst e = <div class=\"x\" />;\nconst f = <Foo class=\"x\" />;";
        assert_eq!(flagged("js/aria-invalid-value", src), [1]);
        assert_eq!(flagged("js/unknown-dom-property", src), [5]);
    }

    #[test]
    fn components() {
        let src = "function Page() { const Row = () => <li />; return <ul />; }\nfunction Plain() { function helper() { return 1; } return <p />; }\nconst a = <Ctx.Provider value={{ x }} />;\nconst b = <Ctx.Provider value={v} />;\nconst c = <div value={{ x }} />;";
        assert_eq!(flagged("js/nested-component", src), [1]);
        assert_eq!(flagged("js/context-provider-value", src), [3]);
        let class = "class A extends React.Component {\n  used() { return 1; }\n  unused() { return 2; }\n  componentDidMount() {}\n  render() { return <p>{this.used()}</p>; }\n}\nclass B { unusedToo() {} }";
        assert_eq!(flagged("js/unused-component-method", class), [3]);
    }

    #[test]
    fn html_and_semantics() {
        let src = "const a = <html><body /></html>;\nconst b = <html lang=\"en\"><body /></html>;\nconst c = <meta aria-label=\"x\" />;\nconst d = <div role=\"navigation\" />;\nconst e = <span role=\"img\" aria-label=\"ok\">★</span>;\nconst f = <p role=\"option\" />;";
        assert_eq!(flagged("js/html-lang", src), [1]);
        assert_eq!(flagged("js/aria-on-unsupported-element", src), [3]);
        assert_eq!(flagged("js/prefer-semantic-tag", src), [4]);
        assert!(flagged("js/role-needs-focus", src).is_empty());
    }

    /// Roles from the model: what an element has anyway (by its attributes),
    /// abstract roles, every token of a value.
    #[test]
    fn roles_from_the_model() {
        let src = "const a = <input type=\"checkbox\" role=\"checkbox\" />;\nconst b = <nav role=\"navigation\" />;\nconst c = <img alt=\"\" role=\"presentation\" />;\nconst d = <a role=\"link\">x</a>;\nconst e = <div role=\"widget\" />;\nconst f = <div role=\"button foo\" />;\nconst g = <div role=\"doc-chapter\" />;\nconst h = <section role=\"region\" />;\nconst i = <input type={t} role=\"textbox\" />;";
        assert_eq!(flagged("js/redundant-role", src), [1, 3, 8]);
        assert_eq!(flagged("js/invalid-role", src), [5, 6]);
    }

    /// Every `aria-*` property, by the type of value it takes.
    #[test]
    fn aria_values_of_every_type() {
        let src = "const a = <div aria-live=\"loud\" />;\nconst b = <div aria-live=\"Polite\" />;\nconst c = <div aria-level=\"2.5\" />;\nconst d = <div aria-level={2} />;\nconst e = <div aria-relevant=\"additions text\" />;\nconst f = <div aria-expanded=\"mixed\" />;\nconst g = <div aria-hidden={flag} />;\nconst h = <div aria-made-up=\"x\" />;\nconst i = <div aria-valuenow=\"lots\" />;\nconst j = <div aria-expanded=\"undefined\" />;\nconst k = <div aria-label=\"\" />;\nconst l = <div aria-hidden={!open} aria-level={-1} />;";
        assert_eq!(flagged("js/aria-invalid-value", src), [1, 3, 6, 9]);
    }

    /// Focus rules follow what the model calls interactive: the element
    /// itself, its role, and the handlers that make it operable.
    #[test]
    fn focus_follows_interactivity() {
        let src = "const a = <li tabIndex={0}>x</li>;\nconst b = <div role=\"button\" tabIndex={0}>x</div>;\nconst c = <input type=\"hidden\" tabIndex={0} />;\nconst d = <div role={r} tabIndex={0} />;\nconst e = <span role=\"link\" onClick={go} tabIndex={-1} />;\nconst f = <span role=\"menuitem\" onClick={go} tabIndex={-1} />;\nconst g = <span role=\"button\" onClick={go} aria-hidden=\"true\" />;\nconst h = <button role=\"button\" onClick={go} />;\nconst i = <video aria-activedescendant={x} controls />;\nconst j = <video aria-activedescendant={x} />;\nconst k = <template aria-label=\"x\" />;\nconst l = <span role=\"button\" {...p} onClick={go} />;";
        assert_eq!(flagged("js/noninteractive-tabindex", src), [1, 3]);
        assert_eq!(flagged("js/role-needs-focus", src), [5]);
        assert_eq!(flagged("js/activedescendant-focus", src), [10]);
        assert_eq!(flagged("js/aria-on-unsupported-element", src), [11]);
    }

    /// Each case as SonarQube 26.7 reports S6819 on it.
    #[test]
    fn native_tag_roles_as_sonarqube_reports_them() {
        let cases = [
            ("<div role=\"status\"><p>{x}</p></div>", true),
            (
                "<div role=\"status\" aria-live=\"polite\"><p>{x}</p></div>",
                false,
            ),
            ("<span role=\"img\" aria-label=\"ok\" />", true),
            ("<span role=\"img\" aria-label=\"ok\">★</span>", false),
            ("<svg role=\"img\" aria-label=\"chart\" />", false),
            (
                "<svg role={label ? 'img' : undefined} aria-label={label}><path /></svg>",
                true,
            ),
            ("<div role=\"option\" aria-selected={on}>{x}</div>", true),
            (
                "<div role=\"listbox\" aria-label=\"L\">{xs.map((y) => <p key={y}>{y}</p>)}</div>",
                true,
            ),
            ("<div role=\"progressbar\" aria-valuenow={1} />", true),
            ("<div role=\"separator\" />", true),
            ("<div role=\"alert\">{x}</div>", false),
            ("<p role=\"status\">{x}</p>", false),
        ];
        for (jsx, reported) in cases {
            let src = format!("const e = (\n  {jsx}\n);");
            let expected: &[usize] = if reported { &[2] } else { &[] };
            assert_eq!(flagged("js/prefer-semantic-tag", &src), expected, "{jsx}");
        }
    }

    /// An option inside a listbox, a row inside a table, and those containers
    /// written with them aren't reported; a list with its items is. Reported
    /// where the element starts, not at its role.
    #[test]
    fn composite_roles_with_their_items() {
        let src = "const a = (\n  <div role=\"listbox\">\n    {xs.map((x) => (\n      <div\n        key={x}\n        role=\"option\"\n      >\n        {x}\n      </div>\n    ))}\n  </div>\n);\nconst b = <div role=\"table\"><div role=\"row\">a</div></div>;\nconst c = <div role=\"list\"><div role=\"listitem\">a</div></div>;\nconst d = (\n  <div\n    role=\"option\"\n  />\n);";
        assert_eq!(flagged("js/prefer-semantic-tag", src), [2, 14, 14, 16]);
    }
}
