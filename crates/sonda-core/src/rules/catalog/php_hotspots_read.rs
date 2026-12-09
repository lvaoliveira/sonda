//! How SonarQube's PHP analyzer reads the code its security rules look at
//! ([ADR-0041](../../../../../docs/adr/0041-php-parity-5.md)): what a call
//! is named, which of its arguments is which, what a value is when a
//! variable holds it, and what a class name refers to.

use std::collections::HashMap;
use std::rc::Rc;

use tree_sitter::Node;

use super::php_regex::{is_plain_string, unique_value};
use super::{js_index, text_of};

/// The kinds of a call: a function's, a method's, a static method's, and a
/// `new` (whose class SonarQube reads as the name it calls).
pub(super) const CALLS: &[&str] = &[
    "function_call_expression",
    "member_call_expression",
    "nullsafe_member_call_expression",
    "scoped_call_expression",
    "object_creation_expression",
];

pub(super) fn is_call(n: Node) -> bool {
    CALLS.contains(&n.kind())
}

/// A call on an object (`$a->f()`, `$a?->f()`).
pub(super) fn is_object_call(n: Node) -> bool {
    matches!(
        n.kind(),
        "member_call_expression" | "nullsafe_member_call_expression"
    )
}

/// A name as code writes it: `PDO`, `\PDO`, `Foo\Bar`.
pub(super) fn is_name(n: Node) -> bool {
    matches!(n.kind(), "name" | "qualified_name")
}

/// SonarQube's name of a tree: a name without its leading `\`, `A::B` for
/// a member of a named class or of `$this` (named after the class), and
/// none for anything else.
pub(super) fn name_of(n: Node, src: &[u8]) -> Option<String> {
    match n.kind() {
        "name" => Some(text_of(n, src).to_string()),
        "qualified_name" => Some(text_of(n, src).trim_start_matches('\\').to_string()),
        "variable_name" if text_of(n, src) == "$this" => enclosing_class_name(n, src),
        "member_access_expression"
        | "class_constant_access_expression"
        | "scoped_property_access_expression" => {
            let mut c = n.walk();
            let parts: Vec<Node> = n.named_children(&mut c).collect();
            let (object, member) = (parts.first()?, parts.last()?);
            Some(format!(
                "{}::{}",
                name_of(*object, src)?,
                member_name_text(*member, src)?
            ))
        }
        _ => None,
    }
}

fn member_name_text(member: Node, src: &[u8]) -> Option<String> {
    match member.kind() {
        "name" => Some(text_of(member, src).to_string()),
        "variable_name" => Some(text_of(member, src).to_string()),
        _ => None,
    }
}

fn enclosing_class_name(n: Node, src: &[u8]) -> Option<String> {
    let class = std::iter::successors(n.parent(), Node::parent)
        .find(|p| matches!(p.kind(), "class_declaration" | "trait_declaration"))?;
    Some(text_of(class.child_by_field_name("name")?, src).to_string())
}

/// The name a value matcher compares: a literal's text, else the tree's name.
pub(super) fn value_name(n: Node, src: &[u8]) -> Option<String> {
    if is_literal(n) {
        return Some(text_of(n, src).to_string());
    }
    name_of(n, src)
}

/// What SonarQube calls a call's function, in lower case: `md5`,
/// `foo\md5`, `configure::write`, the class of a `new`, and for a method
/// called on `$this`, `class::method`.
pub(super) fn called_name(call: Node, src: &[u8]) -> Option<String> {
    let name = match call.kind() {
        "function_call_expression" => name_of(call.child_by_field_name("function")?, src)?,
        "object_creation_expression" => name_of(created_class(call)?, src)?,
        "scoped_call_expression" => format!(
            "{}::{}",
            name_of(call.child_by_field_name("scope")?, src)?,
            text_of(call.child_by_field_name("name")?, src)
        ),
        "member_call_expression" | "nullsafe_member_call_expression" => format!(
            "{}::{}",
            name_of(call.child_by_field_name("object")?, src)?,
            text_of(call.child_by_field_name("name")?, src)
        ),
        _ => return None,
    };
    Some(name.to_lowercase())
}

/// The function a call calls, in lower case: a method's own name, else
/// [`called_name`].
pub(super) fn function_name(call: Node, src: &[u8]) -> Option<String> {
    match call.kind() {
        "scoped_call_expression" | "member_call_expression" | "nullsafe_member_call_expression" => {
            let name = call.child_by_field_name("name")?;
            (name.kind() == "name").then(|| text_of(name, src).to_lowercase())
        }
        _ => called_name(call, src),
    }
}

/// The callee as SonarQube reports it: the function's name, the class of
/// a `new`, or the method's object and name.
pub(super) fn callee(call: Node) -> Node {
    match call.kind() {
        "function_call_expression" => call.child_by_field_name("function").unwrap_or(call),
        "object_creation_expression" => created_class(call).unwrap_or(call),
        _ => call,
    }
}

/// The class a `new` names.
pub(super) fn created_class(new: Node) -> Option<Node> {
    let mut c = new.walk();
    new.named_children(&mut c).find(|k| is_name(*k))
}

/// A call's `argument` nodes.
pub(super) fn call_arguments(call: Node) -> Vec<Node> {
    let list = call.child_by_field_name("arguments").or_else(|| {
        let mut c = call.walk();
        call.named_children(&mut c)
            .find(|k| k.kind() == "arguments")
    });
    let Some(list) = list else {
        return Vec::new();
    };
    let mut c = list.walk();
    list.named_children(&mut c)
        .filter(|a| a.kind() == "argument")
        .collect()
}

/// An `argument` node's value.
pub(super) fn argument_value(argument: Node) -> Option<Node> {
    let n = argument.named_child_count().checked_sub(1)?;
    argument.named_child(u32::try_from(n).ok()?)
}

/// A call's argument by its name, or else at its position when that one
/// has no name: the `argument` node.
pub(super) fn argument_node<'t>(
    call: Node<'t>,
    name: &str,
    position: usize,
    src: &[u8],
) -> Option<Node<'t>> {
    let args = call_arguments(call);
    let named = args.iter().find(|a| {
        a.child_by_field_name("name")
            .is_some_and(|n| text_of(n, src).eq_ignore_ascii_case(name))
    });
    if let Some(&a) = named {
        return Some(a);
    }
    let a = *args.get(position)?;
    a.child_by_field_name("name").is_none().then_some(a)
}

/// [`argument_node`]'s value.
pub(super) fn argument<'t>(
    call: Node<'t>,
    name: &str,
    position: usize,
    src: &[u8],
) -> Option<Node<'t>> {
    argument_value(argument_node(call, name, position, src)?)
}

/// A variable's only assigned value, else the tree itself (one step).
pub(super) fn assigned<'t>(n: Node<'t>, src: &[u8]) -> Node<'t> {
    if n.kind() == "variable_name" {
        return unique_value(n, src).unwrap_or(n);
    }
    n
}

/// Without parentheses.
pub(super) fn unparenthesized(mut n: Node) -> Node {
    while n.kind() == "parenthesized_expression" {
        let Some(inner) = n.named_child(0) else {
            break;
        };
        n = inner;
    }
    n
}

/// SonarQube's regular string literal: single-quoted, or double-quoted
/// without interpolation.
pub(super) fn is_string(n: Node) -> bool {
    is_plain_string(n)
}

pub(super) fn is_number(n: Node) -> bool {
    matches!(n.kind(), "integer" | "float")
}

pub(super) fn is_literal(n: Node) -> bool {
    is_string(n) || is_number(n) || matches!(n.kind(), "boolean" | "null")
}

/// A quoted text without its quotes.
pub(super) fn trim_quotes(s: &str) -> &str {
    if s.len() > 1 && (s.starts_with('\'') || s.starts_with('"')) {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

/// A string literal's text, without its quotes.
pub(super) fn string_value<'s>(n: Node, src: &'s [u8]) -> Option<&'s str> {
    is_string(n).then(|| trim_quotes(text_of(n, src)))
}

pub(super) fn is_string_with_value(n: Node, src: &[u8], value: &str) -> bool {
    string_value(n, src).is_some_and(|v| v.eq_ignore_ascii_case(value))
}

/// `false`, `0`, `0.0`, `''`, `'0'` or `null`.
pub(super) fn is_false_value(n: Node, src: &[u8]) -> bool {
    let text = text_of(n, src);
    match n.kind() {
        "boolean" | "integer" | "float" => {
            text.eq_ignore_ascii_case("false") || text == "0" || text == "0.0"
        }
        "null" => true,
        _ => string_value(n, src).is_some_and(|v| v.is_empty() || v == "0"),
    }
}

/// A literal that isn't [`is_false_value`].
pub(super) fn is_true_value(n: Node, src: &[u8]) -> bool {
    is_literal(n) && !is_false_value(n, src)
}

/// `null`, or a string of nothing but spaces.
pub(super) fn is_null_or_blank(n: Node, src: &[u8]) -> bool {
    n.kind() == "null" || string_value(n, src).is_some_and(|v| v.trim().is_empty())
}

/// An array literal, `[...]` or `array(...)`.
pub(super) fn is_array(n: Node) -> bool {
    n.kind() == "array_creation_expression"
}

/// An array literal's `key => value` pairs: (key, value).
pub(super) fn array_pairs<'t>(array: Node<'t>) -> Vec<(Option<Node<'t>>, Node<'t>)> {
    let mut c = array.walk();
    array
        .named_children(&mut c)
        .filter(|e| e.kind() == "array_element_initializer")
        .filter_map(|e| {
            let mut c = e.walk();
            let parts: Vec<Node> = e.named_children(&mut c).collect();
            match parts.as_slice() {
                [value] => Some((None, *value)),
                [key, value] => Some((Some(*key), *value)),
                _ => None,
            }
        })
        .collect()
}

/// The value of an array's pair whose key is the string `key`.
pub(super) fn array_value<'t>(array: Node<'t>, key: &str, src: &[u8]) -> Option<Node<'t>> {
    array_pairs(array)
        .into_iter()
        .find(|(k, _)| k.is_some_and(|k| string_value(k, src) == Some(key)))
        .map(|(_, v)| v)
}

/// The two sides of a binary expression with `operator`.
pub(super) fn operands<'t>(
    n: Node<'t>,
    operator: &str,
    src: &[u8],
) -> Option<(Node<'t>, Node<'t>)> {
    if n.kind() != "binary_expression"
        || n.child_by_field_name("operator").map(|o| text_of(o, src)) != Some(operator)
    {
        return None;
    }
    Some((
        n.child_by_field_name("left")?,
        n.child_by_field_name("right")?,
    ))
}

/// A concatenation's operands, left to right.
pub(super) fn concatenated<'t>(n: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let mut out = Vec::new();
    let mut stack = vec![n];
    while let Some(n) = stack.pop() {
        match operands(n, ".", src) {
            Some((l, r)) => {
                stack.push(r);
                stack.push(l);
            }
            None => out.push(n),
        }
    }
    out
}

// ------------------------------------------------------------- names

/// The file's namespace and its `use` imports of classes (alias to name,
/// in lower case).
pub(super) struct Names {
    pub(super) namespace: Option<String>,
    imports: HashMap<String, String>,
}

pub(super) fn file_names(root: Node, src: &[u8]) -> Rc<Names> {
    js_index::memo(src, ("php_hotspot_names", b""), || {
        let mut names = Names {
            namespace: None,
            imports: HashMap::new(),
        };
        let mut c = root.walk();
        for s in root.named_children(&mut c) {
            match s.kind() {
                "namespace_definition" if names.namespace.is_none() => {
                    names.namespace = s
                        .child_by_field_name("name")
                        .map(|n| text_of(n, src).to_lowercase());
                }
                "namespace_use_declaration" => add_imports(s, src, &mut names.imports),
                _ => {}
            }
        }
        names
    })
}

fn add_imports(declaration: Node, src: &[u8], imports: &mut HashMap<String, String>) {
    let mut c = declaration.walk();
    let parts: Vec<Node> = declaration.children(&mut c).collect();
    if parts
        .iter()
        .any(|p| matches!(text_of(*p, src), "function" | "const"))
    {
        return;
    }
    let prefix = parts
        .iter()
        .find(|p| p.kind() == "namespace_name")
        .map(|p| {
            format!(
                "{}\\",
                text_of(*p, src).trim_start_matches('\\').to_lowercase()
            )
        });
    let clauses: Vec<Node> = match declaration.child_by_field_name("body") {
        Some(group) => {
            let mut c = group.walk();
            group.named_children(&mut c).collect()
        }
        None => parts,
    };
    for clause in clauses
        .iter()
        .filter(|c| c.kind() == "namespace_use_clause")
    {
        let mut c = clause.walk();
        let Some(imported) = clause.named_children(&mut c).find(|k| is_name(*k)) else {
            continue;
        };
        let full = format!(
            "{}{}",
            prefix.as_deref().unwrap_or(""),
            text_of(imported, src)
                .trim_start_matches('\\')
                .to_lowercase()
        );
        let alias = clause.child_by_field_name("alias").map_or_else(
            || full.rsplit('\\').next().unwrap_or(&full).to_string(),
            |a| text_of(a, src).to_lowercase(),
        );
        imports.insert(alias, full);
    }
}

/// The fully qualified name a class name refers to, in lower case.
pub(super) fn qualified(name: Node, root: Node, src: &[u8]) -> String {
    let text = text_of(name, src).to_lowercase();
    if let Some(global) = text.strip_prefix('\\') {
        return global.to_string();
    }
    let names = file_names(root, src);
    let in_namespace = |rest: &str| match &names.namespace {
        Some(ns) => format!("{ns}\\{rest}"),
        None => rest.to_string(),
    };
    if let Some(rest) = text.strip_prefix("namespace\\") {
        return in_namespace(rest);
    }
    let (first, rest) = match text.split_once('\\') {
        Some((first, rest)) => (first, Some(rest)),
        None => (text.as_str(), None),
    };
    match (names.imports.get(first), rest) {
        (Some(full), Some(rest)) => format!("{full}\\{rest}"),
        (Some(full), None) => full.clone(),
        _ => in_namespace(&text),
    }
}

/// Whether a class extends or implements one of `types` (lower case,
/// fully qualified), directly or through the classes the file declares.
pub(super) fn is_subtype(class: Node, types: &[&str], root: Node, src: &[u8]) -> bool {
    let mut seen = Vec::new();
    let mut todo = vec![class];
    while let Some(class) = todo.pop() {
        if seen.contains(&class.id()) {
            continue;
        }
        seen.push(class.id());
        for parent in supertypes(class) {
            let name = qualified(parent, root, src);
            if types.contains(&name.as_str()) {
                return true;
            }
            todo.extend(declared_class(root, &name, src));
        }
    }
    false
}

fn supertypes(class: Node) -> Vec<Node> {
    let mut c = class.walk();
    class
        .named_children(&mut c)
        .filter(|k| matches!(k.kind(), "base_clause" | "class_interface_clause"))
        .flat_map(|clause| {
            let mut c = clause.walk();
            clause
                .named_children(&mut c)
                .filter(|k| is_name(*k))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// The class the file declares with this qualified name.
fn declared_class<'t>(root: Node<'t>, qualified_name: &str, src: &[u8]) -> Option<Node<'t>> {
    let names = file_names(root, src);
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if n.kind() == "class_declaration"
            && let Some(name) = n.child_by_field_name("name")
        {
            let own = text_of(name, src).to_lowercase();
            let full = match &names.namespace {
                Some(ns) => format!("{ns}\\{own}"),
                None => own,
            };
            if full == qualified_name {
                return Some(n);
            }
        }
        let mut c = n.walk();
        stack.extend(n.named_children(&mut c).filter(|k| {
            matches!(
                k.kind(),
                "namespace_definition" | "compound_statement" | "class_declaration"
            )
        }));
    }
    None
}

/// The class a node is in.
pub(super) fn enclosing_class(n: Node) -> Option<Node> {
    std::iter::successors(n.parent(), Node::parent).find(|p| p.kind() == "class_declaration")
}
