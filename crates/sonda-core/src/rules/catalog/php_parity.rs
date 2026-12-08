//! PHP rules of SonarQube's PHP analyzer, batch 1
//! ([ADR-0037](../../../../../docs/adr/0037-php-parity.md)): naming, unused
//! parameters and locals, and a few shapes of syntax. The rules PHP shares
//! with Go and Ruby are in `slang.rs`. Each behavior was settled on
//! SonarQube 26.7, on probe files and on real projects.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use super::prelude::*;
use super::slang_rules::{statements, unparen, walk};
use super::{js_index, text_of};
use crate::lang::PHP;

/// Rules that are off unless `rules.enabled` lists them (see
/// `catalog::OFF_BY_DEFAULT`): S122, which SonarQube's default PHP profile
/// leaves out; and class and property names, which it has, but WordPress
/// and older PEAR-style code write as `WP_Query` and `$post_type` on
/// purpose (1,256 and 506 findings in WordPress), as with method names
/// (`php/method-name-underscore`, ADR-0032).
pub(super) static OFF_BY_DEFAULT: &[&str] = &[
    "php/statements-on-one-line",
    "php/class-name",
    "php/field-name",
];

pub(super) static RULES: &[Rule] = &[
    Rule {
        id: "php/class-name",
        name: "Class names should comply with a naming convention",
        description: "PHP class names are PascalCase (PSR-1): `user_repository` or `userRepository` should be \
                      `UserRepository`. SonarQube's default format, `^[A-Z][a-zA-Z0-9]*$`.",
        message: "Rename this class in PascalCase.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 5,
        sonar: &[exact("S101")],
        check: Check::Query {
            langs: PHP,
            query: "(class_declaration name: (name) @match)",
            filter: Some(Keep(is_bad_type_name)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nclass user_repository {\n}\n",
            good: "<?php\nclass UserRepository {\n}\n",
        }),
    },
    Rule {
        id: "php/interface-name",
        name: "Interface names should comply with a naming convention",
        description: "PHP interface names are PascalCase (PSR-1): `cache_store` should be `CacheStore`. \
                      SonarQube's default format, `^[A-Z][a-zA-Z0-9]*$`.",
        message: "Rename this interface in PascalCase.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 5,
        sonar: &[exact("S114")],
        check: Check::Query {
            langs: PHP,
            query: "(interface_declaration name: (name) @match)",
            filter: Some(Keep(is_bad_type_name)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\ninterface cache_store {\n}\n",
            good: "<?php\ninterface CacheStore {\n}\n",
        }),
    },
    Rule {
        id: "php/constant-name",
        name: "Constant names should comply with a naming convention",
        description: "PHP constants are upper case with underscores (PSR-1): `maxRetries` should be \
                      `MAX_RETRIES`. SonarQube's default format, `^[A-Z][A-Z0-9]*(_[A-Z0-9]+)*$`.",
        message: "Rename this constant in upper case, with underscores between words.",
        category: CodeSmell,
        severity: Critical,
        effort_minutes: 5,
        sonar: &[exact("S115")],
        check: Check::Query {
            langs: PHP,
            query: "(const_element (name) @match)",
            filter: Some(Keep(is_bad_constant_name)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nclass A {\n    const maxRetries = 3;\n}\n",
            good: "<?php\nclass A {\n    const MAX_RETRIES = 3;\n}\n",
        }),
    },
    Rule {
        id: "php/field-name",
        name: "Field names should comply with a naming convention",
        description: "PHP properties are camelCase: `$user_id` should be `$userId`. SonarQube's default format, \
                      `^[a-z][a-zA-Z0-9]*$`.",
        message: "Rename this property in camelCase.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 5,
        sonar: &[exact("S116")],
        check: Check::Query {
            langs: PHP,
            query: "(property_element name: (variable_name (name) @match))",
            filter: Some(Keep(is_bad_field_name)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nclass A {\n    private $user_id;\n}\n",
            good: "<?php\nclass A {\n    private $userId;\n}\n",
        }),
    },
    Rule {
        id: "php/local-variable-name",
        name: "Local variable and function parameter names should comply with a naming convention",
        description: "A parameter or local named `$UserId` reads as a constant or a class: SonarQube's default \
                      format, `^[a-z_][a-zA-Z0-9_]*$`. A `foreach` variable is left alone.",
        message: "Rename this variable to start with a lower case letter or `_`.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 2,
        sonar: &[exact("S117")],
        check: Check::Query {
            langs: PHP,
            query: FUNCTIONS,
            filter: Some(FindAll(bad_local_names)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($Count) {\n    return $Count;\n}\n",
            good: "<?php\nfunction f($count) {\n    return $count;\n}\n",
        }),
    },
    Rule {
        id: "php/unused-parameter",
        name: "Unused function parameters should be removed",
        description: "A parameter the function never reads is noise its callers still have to pass. A method \
                      that overrides one, or may (its parent isn't in the file), is left alone, as it keeps the \
                      signature it overrides; so are magic methods, the non-private methods of an abstract \
                      class, and functions using `func_get_args()`, `$$name` or `include`.",
        message: "Remove this unused parameter.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 5,
        sonar: &[exact("S1172")],
        check: Check::Query {
            langs: PHP,
            query: "[(function_definition) (method_declaration) (anonymous_function)] @match",
            filter: Some(FindAll(unused_parameters)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($a, $unused) {\n    return $a;\n}\n",
            good: "<?php\nfunction f($a) {\n    return $a;\n}\n",
        }),
    },
    Rule {
        id: "php/unused-local-variable",
        name: "Unused local variables should be removed",
        description: "A local the function writes and never reads is dead code, or a sign that something meant \
                      to read it doesn't. `+=` and the like write it; a `foreach` key, a `static` or a \
                      reference count too.",
        message: "Remove this unused local variable, or use it.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 5,
        sonar: &[exact("S1481")],
        check: Check::Query {
            langs: PHP,
            query: "[(function_definition) (method_declaration) (anonymous_function)] @match",
            filter: Some(FindAll(unused_locals)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($a) {\n    $result = $a * 2;\n    return $a;\n}\n",
            good: "<?php\nfunction f($a) {\n    $result = $a * 2;\n    return $result;\n}\n",
        }),
    },
    Rule {
        id: "php/missing-braces",
        name: "Control structures should use curly braces",
        description: "An `if`, `else`, loop or `elseif` whose body has no braces runs one statement: a second one \
                      added at the same indentation runs whatever the condition.",
        message: "Add curly braces around this body.",
        category: CodeSmell,
        severity: Critical,
        effort_minutes: 2,
        sonar: &[exact("S121")],
        check: Check::Query {
            langs: PHP,
            query: "[(if_statement) (else_clause) (else_if_clause) (for_statement) (foreach_statement) \
                    (while_statement) (do_statement)] @match",
            filter: Some(Keep(has_unbraced_body)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($a) {\n    if ($a) echo 1;\n}\n",
            good: "<?php\nfunction f($a) {\n    if ($a) {\n        echo 1;\n    }\n}\n",
        }),
    },
    Rule {
        id: "php/statements-on-one-line",
        name: "Statements should be on separate lines",
        description: "A line that starts two statements hides the second: `if ($a) { return 1; }` reads as one. \
                      One issue per line, however many statements it starts.",
        message: "Put this statement on a line of its own.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 1,
        sonar: &[exact("S122")],
        check: Check::Query {
            langs: PHP,
            query: "(program) @match",
            filter: Some(FindAll(statements_sharing_a_line)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($a) {\n    $a++; $a++;\n    return $a;\n}\n",
            good: "<?php\nfunction f($a) {\n    $a++;\n    $a++;\n    return $a;\n}\n",
        }),
    },
    Rule {
        id: "php/small-switch",
        name: "\"switch\" statements should have at least 3 \"case\" clauses",
        description: "A `switch` of one or two cases (its `default` counted) is an `if` written longer.",
        message: "Replace this `switch` with an `if`.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 5,
        sonar: &[exact("S1301")],
        check: Check::Query {
            langs: PHP,
            query: "(switch_statement) @match",
            filter: Some(Keep(has_few_cases)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($a) {\n    switch ($a) {\n        case 1:\n            return 1;\n        default:\n            return 0;\n    }\n}\n",
            good: "<?php\nfunction f($a) {\n    return $a === 1 ? 1 : 0;\n}\n",
        }),
    },
    Rule {
        id: "php/immediately-returned-variable",
        name: "Local variables should not be declared and then immediately returned or thrown",
        description: "`$x = compute(); return $x;` names a value only to hand it back: return it directly. \
                      `$x = trim($x); return $x;` is left alone, as SonarQube does.",
        message: "Return this value directly instead of assigning it first.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 2,
        sonar: &[exact("S1488")],
        check: Check::Query {
            langs: PHP,
            query: "[(compound_statement) (case_statement) (default_statement)] @match",
            filter: Some(FindAll(immediately_returned)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($a) {\n    $result = $a * 2;\n    return $result;\n}\n",
            good: "<?php\nfunction f($a) {\n    return $a * 2;\n}\n",
        }),
    },
    Rule {
        id: "php/else-if-keyword",
        name: "\"elseif\" keyword should be used in place of \"else if\" keywords",
        description: "`else if` is an `if` nested in an `else`; PSR-12 writes the one keyword, `elseif`.",
        message: "Replace `else if` with `elseif`.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 1,
        sonar: &[exact("S1793")],
        check: Check::Query {
            langs: PHP,
            query: "(else_clause body: (if_statement)) @match",
            filter: None,
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($a) {\n    if ($a > 1) {\n        echo 1;\n    } else if ($a > 0) {\n        echo 2;\n    }\n}\n",
            good: "<?php\nfunction f($a) {\n    if ($a > 1) {\n        echo 1;\n    } elseif ($a > 0) {\n        echo 2;\n    }\n}\n",
        }),
    },
    Rule {
        id: "php/logical-keyword-operator",
        name: "\"&&\" and \"||\" should be used",
        description: "`and` and `or` bind more loosely than `=`: `$ok = $a and $b;` assigns `$a`, then tests the \
                      result with `$b`.",
        message: "Replace this operator with `&&` or `||`.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 2,
        sonar: &[exact("S2010")],
        check: Check::Query {
            langs: PHP,
            query: "(binary_expression) @match",
            filter: Some(Find(logical_keyword)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($a, $b) {\n    return $a and $b;\n}\n",
            good: "<?php\nfunction f($a, $b) {\n    return $a && $b;\n}\n",
        }),
    },
    Rule {
        id: "php/repeated-unary-operator",
        name: "Unary prefix operators should not be repeated",
        description: "`!!$a`, `- -$a` and `~~$a` undo themselves: the operator twice is a typo, or a cast \
                      written obscurely (`(bool) $a`).",
        message: "Remove the repeated operator, or use a cast.",
        category: Bug,
        severity: Major,
        effort_minutes: 1,
        sonar: &[exact("S2761")],
        check: Check::Query {
            langs: PHP,
            query: "(unary_op_expression) @match",
            filter: Some(Keep(is_repeated_unary)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($a) {\n    return !!$a;\n}\n",
            good: "<?php\nfunction f($a) {\n    return (bool) $a;\n}\n",
        }),
    },
];

/// Every kind of function, for the rules about their parameters.
const FUNCTIONS: &str =
    "[(function_definition) (method_declaration) (anonymous_function) (arrow_function)] @match";

// ---------------------------------------------------------------- names

/// `^[A-Z][a-zA-Z0-9]*$`, classes' and interfaces' format.
fn is_bad_type_name(name: Node, src: &[u8]) -> bool {
    let t = text_of(name, src);
    !(t.starts_with(|c: char| c.is_ascii_uppercase())
        && t.chars().all(|c| c.is_ascii_alphanumeric()))
}

/// `^[A-Z][A-Z0-9]*(_[A-Z0-9]+)*$`.
fn is_bad_constant_name(name: Node, src: &[u8]) -> bool {
    let t = text_of(name, src);
    let ok = t.starts_with(|c: char| c.is_ascii_uppercase())
        && t.split('_').all(|part| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        });
    !ok
}

/// `^[a-z][a-zA-Z0-9]*$`, properties' format.
fn is_bad_field_name(name: Node, src: &[u8]) -> bool {
    let t = text_of(name, src);
    !(t.starts_with(|c: char| c.is_ascii_lowercase())
        && t.chars().all(|c| c.is_ascii_alphanumeric()))
}

/// `^[a-z_][a-zA-Z0-9_]*$`, parameters' and locals' format.
fn is_bad_local_name(t: &str) -> bool {
    !(t.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
        && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
}

/// A variable's name, without its `$`.
fn variable<'a>(v: Node, src: &'a [u8]) -> Option<&'a str> {
    (v.kind() == "variable_name").then(|| text_of(v, src).trim_start_matches('$'))
}

/// A function's parameters' name nodes (`variable_name`), with their own
/// node: `$p` and the parameter declaring it.
pub(super) fn parameters<'t>(f: Node<'t>) -> Vec<(Node<'t>, Node<'t>)> {
    let Some(list) = f.child_by_field_name("parameters") else {
        return Vec::new();
    };
    statements(list)
        .into_iter()
        .filter_map(|p| Some((p.child_by_field_name("name")?, p)))
        .collect()
}

/// The nodes of a function's own body, each with its parent: not those of
/// the functions and classes inside it, which have their own scope.
/// (`Node::parent` searches down from the root: asking it for every node
/// would cost the square of the nesting.)
fn own_body<'t>(f: Node<'t>) -> Vec<(Node<'t>, Node<'t>)> {
    let Some(body) = f.child_by_field_name("body") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut stack = vec![(body, f)];
    while let Some((n, parent)) = stack.pop() {
        out.push((n, parent));
        if n != body
            && matches!(
                n.kind(),
                "function_definition"
                    | "method_declaration"
                    | "anonymous_function"
                    | "class_declaration"
            )
        {
            continue;
        }
        let mut c = n.walk();
        let children: Vec<Node> = n.named_children(&mut c).collect();
        stack.extend(children.into_iter().rev().map(|k| (k, n)));
    }
    out
}

/// S117: the parameters, and the first assignment to each local, whose
/// names don't follow the format.
fn bad_local_names<'t>(f: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let mut out: Vec<Node> = parameters(f)
        .into_iter()
        .filter(|(name, _)| variable(*name, src).is_some_and(is_bad_local_name))
        .map(|(name, _)| name)
        .collect();
    let mut seen = HashSet::new();
    for (n, _) in own_body(f) {
        if n.kind() != "assignment_expression" {
            continue;
        }
        let Some(name) = n.child_by_field_name("left").and_then(|l| variable(l, src)) else {
            continue;
        };
        if seen.insert(name) && name != "this" && is_bad_local_name(name) {
            out.extend(n.child_by_field_name("left"));
        }
    }
    out
}

// ---------------------------------------------------------------- unused

/// Whether a function's code reads its variables in ways not written as
/// variables: `compact('a')`, `func_get_args()`, `extract()`, and, with
/// `includes`, an `include` (the file it includes sees them; SonarQube
/// counts that for parameters, not locals). `$$name` reads `$name`.
fn reads_dynamically(nodes: &[Node], src: &[u8], includes: bool) -> bool {
    nodes.iter().any(|n| match n.kind() {
        "function_call_expression" => n.child_by_field_name("function").is_some_and(|f| {
            matches!(
                text_of(f, src)
                    .trim_start_matches('\\')
                    .to_ascii_lowercase()
                    .as_str(),
                "compact"
                    | "func_get_args"
                    | "func_get_arg"
                    | "get_defined_vars"
                    | "extract"
                    | "eval"
            )
        }),
        "include_expression"
        | "include_once_expression"
        | "require_expression"
        | "require_once_expression" => includes,
        _ => false,
    })
}

/// What a file declares about its classes, interfaces and traits, by
/// lower-case name: their methods' names and the types they extend or
/// implement.
type Types = HashMap<String, (HashSet<String>, Vec<String>)>;

/// A type's name as declared or referred to: without its namespace, in
/// lower case, as PHP's names aren't case-sensitive.
pub(super) fn type_key(name: &str) -> String {
    name.rsplit('\\')
        .next()
        .unwrap_or(name)
        .to_ascii_lowercase()
}

/// The types a class-like node extends or implements.
fn supertypes(owner: Node, src: &[u8]) -> Vec<String> {
    statements(owner)
        .iter()
        .filter(|c| matches!(c.kind(), "base_clause" | "class_interface_clause"))
        .flat_map(|c| statements(*c))
        .map(|t| type_key(text_of(t, src)))
        .collect()
}

/// The file's types, computed once per file.
fn file_types(n: Node, src: &[u8]) -> Rc<Types> {
    js_index::memo(src, ("php_types", b""), || {
        let root = std::iter::successors(Some(n), Node::parent)
            .last()
            .unwrap_or(n);
        let mut types = Types::new();
        for t in walk(root).into_iter().filter(|t| {
            matches!(
                t.kind(),
                "class_declaration"
                    | "interface_declaration"
                    | "trait_declaration"
                    | "enum_declaration"
            )
        }) {
            let Some(name) = t.child_by_field_name("name") else {
                continue;
            };
            let methods = t
                .child_by_field_name("body")
                .map(|b| {
                    statements(b)
                        .into_iter()
                        .filter(|m| m.kind() == "method_declaration")
                        .filter_map(|m| m.child_by_field_name("name"))
                        .map(|m| text_of(m, src).to_ascii_lowercase())
                        .collect()
                })
                .unwrap_or_default();
            types.insert(type_key(text_of(name, src)), (methods, supertypes(t, src)));
        }
        types
    })
}

/// Whether a method named `name` of a type with these supertypes overrides
/// one, or may: a supertype the file doesn't declare may have it.
fn may_override(name: &str, supers: Vec<String>, types: &Types) -> bool {
    let mut seen = HashSet::new();
    let mut todo = supers;
    while let Some(t) = todo.pop() {
        if !seen.insert(t.clone()) {
            continue;
        }
        let Some((methods, more)) = types.get(&t) else {
            return true;
        };
        if methods.contains(name) {
            return true;
        }
        todo.extend(more.iter().cloned());
    }
    false
}

/// PHP's magic methods, whose parameters the language sets.
const MAGIC_METHODS: &[&str] = &[
    "__destruct",
    "__call",
    "__callstatic",
    "__get",
    "__set",
    "__isset",
    "__unset",
    "__sleep",
    "__wakeup",
    "__serialize",
    "__unserialize",
    "__tostring",
    "__invoke",
    "__set_state",
    "__clone",
    "__debuginfo",
];

/// Whether S1172 leaves a method alone: a magic method, a Magento plugin's
/// (`beforeX`, `aroundX`, `afterX`), a non-private one of an abstract class,
/// or one that may override another.
fn method_left_alone(m: Node, src: &[u8]) -> bool {
    let Some(owner) = m.parent().and_then(|list| list.parent()) else {
        return false;
    };
    let name = m
        .child_by_field_name("name")
        .map(|n| text_of(n, src).to_ascii_lowercase())
        .unwrap_or_default();
    let params = parameters(m).len();
    let magento = (name.starts_with("before") && params >= 3)
        || (name.starts_with("around") && params >= 4)
        || (name.starts_with("after") && params >= 2);
    let mut c = m.walk();
    let private = m.children(&mut c).any(|k| {
        k.kind() == "visibility_modifier" && text_of(k, src).eq_ignore_ascii_case("private")
    });
    if MAGIC_METHODS.contains(&name.as_str()) || magento {
        return true;
    }
    if private {
        return false;
    }
    let mut c = owner.walk();
    let abstract_class = owner
        .children(&mut c)
        .any(|k| k.kind() == "abstract_modifier");
    // A constructor overrides nothing: each class has its own.
    abstract_class
        || (name != "__construct"
            && may_override(&name, supertypes(owner, src), &file_types(m, src)))
}

/// S1172: the parameters a function never reads.
fn unused_parameters<'t>(f: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let Some(body) = f.child_by_field_name("body") else {
        return Vec::new();
    };
    if f.kind() == "method_declaration" && method_left_alone(f, src) {
        return Vec::new();
    }
    let nodes = walk(body);
    let indirect = nodes.iter().any(|n| n.kind() == "dynamic_variable_name");
    if indirect || reads_dynamically(&nodes, src, true) {
        return Vec::new();
    }
    let used: HashSet<&str> = nodes.iter().filter_map(|n| variable(*n, src)).collect();
    let unused = |name: Node| variable(name, src).is_some_and(|v| !used.contains(v));
    parameters(f)
        .iter()
        // A promoted constructor parameter is a property; `$_` says it's
        // unused on purpose.
        .filter(|(name, p)| {
            p.kind() != "property_promotion_parameter"
                && !variable(*name, src).is_some_and(|v| v.chars().all(|c| c == '_'))
                && unused(*name)
        })
        .map(|(name, _)| *name)
        .collect()
}

/// Superglobals, which no function declares.
pub(super) const SUPERGLOBALS: &[&str] = &[
    "GLOBALS", "_SERVER", "_GET", "_POST", "_FILES", "_COOKIE", "_SESSION", "_REQUEST", "_ENV",
    "this",
];

/// How a variable occurrence is used: written (an assignment's target, a
/// `foreach` variable, a `static`) or read.
fn writes(n: Node, parent: Node) -> bool {
    match parent.kind() {
        "assignment_expression"
        | "augmented_assignment_expression"
        | "reference_assignment_expression" => parent.child_by_field_name("left") == Some(n),
        // `list($a, $b) = ...`, `[$a, $b] = ...`.
        "list_literal" => true,
        "static_variable_declaration" => parent.child_by_field_name("name") == Some(n),
        // `foreach ($items as $k => $v)`: the key. SonarQube doesn't report
        // the value, which can't be left out when the key is needed.
        "pair" => {
            parent
                .parent()
                .is_some_and(|f| f.kind() == "foreach_statement")
                && parent.named_child(0) == Some(n)
        }
        "foreach_statement" => statements(parent).first() != Some(&n),
        _ => false,
    }
}

/// S1481: the locals a function writes and never reads, at their first
/// write.
fn unused_locals<'t>(f: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let body = own_body(f);
    let nodes: Vec<Node> = body.iter().map(|(n, _)| *n).collect();
    if reads_dynamically(&nodes, src, false) {
        return Vec::new();
    }
    // A closure's variables captured by reference (`use (&$x)`) are its
    // caller's: writing them is the closure's job.
    let mut params: HashSet<&str> = parameters(f)
        .iter()
        .filter_map(|(n, _)| variable(*n, src))
        .collect();
    for clause in statements(f)
        .into_iter()
        .filter(|c| c.kind() == "anonymous_function_use_clause")
    {
        params.extend(
            statements(clause)
                .into_iter()
                .filter(|c| c.kind() == "by_ref")
                .flat_map(statements)
                .filter_map(|v| variable(v, src)),
        );
    }
    let mut globals: HashSet<&str> = SUPERGLOBALS.iter().copied().collect();
    let mut first_write: HashMap<&str, Node> = HashMap::new();
    let mut order = Vec::new();
    let mut read: HashSet<&str> = HashSet::new();
    for (n, parent) in &body {
        match n.kind() {
            "global_declaration" => {
                globals.extend(statements(*n).iter().filter_map(|v| variable(*v, src)))
            }
            // A closure's `use` reads the variables it captures; an arrow
            // function captures what it names.
            "anonymous_function" if *n != f => {
                for u in walk(*n)
                    .into_iter()
                    .filter(|u| u.kind() == "anonymous_function_use_clause")
                {
                    read.extend(walk(u).into_iter().filter_map(|v| variable(v, src)));
                }
            }
            "arrow_function" => read.extend(walk(*n).into_iter().filter_map(|v| variable(v, src))),
            _ => {}
        }
        let Some(name) = variable(*n, src) else {
            continue;
        };
        if writes(*n, *parent) {
            if !first_write.contains_key(name) {
                order.push(name);
                first_write.insert(name, *n);
            }
        } else {
            read.insert(name);
        }
    }
    order
        .into_iter()
        .filter(|v| !read.contains(v) && !params.contains(v) && !globals.contains(v))
        .filter_map(|v| first_write.get(v).copied())
        .collect()
}

// ---------------------------------------------------------------- syntax

/// S121: a control structure whose body isn't in braces: not `else if`,
/// an `if` in an `else`, nor the alternative `:` syntax.
fn has_unbraced_body(n: Node, _src: &[u8]) -> bool {
    let Some(body) = n.child_by_field_name("body") else {
        return false;
    };
    // `while ($busy);` is S1116's.
    let exempt = (n.kind() == "else_clause" && body.kind() == "if_statement")
        || body.kind() == "empty_statement";
    !exempt && !matches!(body.kind(), "compound_statement" | "colon_block")
}

/// Whether a node is a statement: a block and a `switch`'s clauses hold
/// statements, they aren't one.
fn is_statement(n: Node) -> bool {
    let kind = n.kind();
    (kind.ends_with("_statement")
        && !matches!(
            kind,
            "compound_statement" | "case_statement" | "default_statement" | "empty_statement"
        ))
        || matches!(
            kind,
            "function_definition"
                | "class_declaration"
                | "interface_declaration"
                | "trait_declaration"
                | "enum_declaration"
                | "const_declaration"
                | "namespace_use_declaration"
        )
}

/// S122: the second statement starting on a line, once per line. A
/// function's statements count apart from those around it: a one-line
/// closure passed as an argument is fine.
fn statements_sharing_a_line<'t>(root: Node<'t>, _src: &[u8]) -> Vec<Node<'t>> {
    let mut out = Vec::new();
    // By line and function (its start), whether reported already.
    let mut first_on: HashMap<(usize, usize), bool> = HashMap::new();
    // Each node with its function's start and, in a closure, the closure's
    // first line: SonarQube counts a closure's statements on that line
    // only.
    let mut stack = vec![(root, 0, None)];
    while let Some((n, scope, closure_row)) = stack.pop() {
        let (inner, inner_row) = match n.kind() {
            "anonymous_function" | "arrow_function" => {
                (n.start_byte(), Some(n.start_position().row))
            }
            "function_definition" | "method_declaration" => (n.start_byte(), None),
            _ => (scope, closure_row),
        };
        let mut c = n.walk();
        let children: Vec<Node> = n.named_children(&mut c).collect();
        stack.extend(children.into_iter().rev().map(|k| (k, inner, inner_row)));
        let row = n.start_position().row;
        if !is_statement(n) || closure_row.is_some_and(|r| r != row) {
            continue;
        }
        let key = (row, scope);
        match first_on.get_mut(&key) {
            None => {
                first_on.insert(key, false);
            }
            Some(reported) if !*reported => {
                *reported = true;
                out.push(n);
            }
            Some(_) => {}
        }
    }
    out
}

/// S1301: a switch with fewer than three clauses, its default included.
fn has_few_cases(n: Node, _src: &[u8]) -> bool {
    let Some(block) = n.child_by_field_name("body") else {
        return false;
    };
    statements(block)
        .iter()
        .filter(|k| matches!(k.kind(), "case_statement" | "default_statement"))
        .count()
        < 3
}

/// S1488: the variable of an assignment, inside a function, that the next
/// statement only returns or throws, unless the value assigned reads it.
fn immediately_returned<'t>(block: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let found: Vec<Node> = statements(block)
        .windows(2)
        .flat_map(|pair| {
            let returned = returned_variable(pair[1], src);
            assigned_variables(pair[0])
                .into_iter()
                .filter(move |(v, value)| {
                    returned == Some(text_of(*v, src))
                        && !walk(*value).iter().any(|u| {
                            u.kind() == "variable_name" && text_of(*u, src) == text_of(*v, src)
                        })
                })
                .map(|(v, _)| v)
        })
        .collect();
    // Only in a function. Asked only of a block that has one, as climbing
    // from every block would cost the cube of the nesting.
    let in_function = !found.is_empty()
        && std::iter::successors(block.parent(), Node::parent).any(|p| {
            matches!(
                p.kind(),
                "function_definition" | "method_declaration" | "anonymous_function"
            )
        });
    if in_function { found } else { Vec::new() }
}

/// The variable a `return $x;` or `throw $x;` hands back.
fn returned_variable<'a>(s: Node, src: &'a [u8]) -> Option<&'a str> {
    let value = match s.kind() {
        "return_statement" => s.named_child(0)?,
        "expression_statement" => s
            .named_child(0)
            .filter(|t| t.kind() == "throw_expression")?
            .named_child(0)?,
        _ => return None,
    };
    (value.kind() == "variable_name").then(|| text_of(value, src))
}

/// The variable an assignment statement (`=` or `=&`) writes, with the
/// value assigned. (SonarQube doesn't report a destructuring.)
fn assigned_variables(s: Node) -> Option<(Node, Node)> {
    let a = s.named_child(0).filter(|a| {
        s.kind() == "expression_statement"
            && matches!(
                a.kind(),
                "assignment_expression" | "reference_assignment_expression"
            )
    })?;
    let left = a
        .child_by_field_name("left")
        .filter(|l| l.kind() == "variable_name")?;
    Some((left, a.child_by_field_name("right")?))
}

/// S2010: the `and` or `or` of an expression: its operator, as a chain's
/// expressions all start at the same place.
fn logical_keyword<'t>(n: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    n.child_by_field_name("operator")
        .filter(|o| matches!(text_of(*o, src).to_ascii_lowercase().as_str(), "and" | "or"))
}

/// S2761: a prefix operator applied to the same one: `!!`, `- -`, `~~`.
fn is_repeated_unary(n: Node, src: &[u8]) -> bool {
    let op = |u: Node| {
        u.child_by_field_name("operator")
            .map(|o| text_of(o, src))
            .filter(|_| u.kind() == "unary_op_expression")
    };
    let Some(outer) = op(n) else {
        return false;
    };
    n.child_by_field_name("argument")
        .map(unparen)
        .and_then(op)
        .is_some_and(|inner| inner == outer)
}

#[cfg(test)]
mod tests {
    use crate::analysis::analyze;
    use crate::config::Config;
    use crate::lang::Lang;
    use crate::rules::RuleSet;
    use std::time::{Duration, Instant};

    /// Every rule on (the off-by-default ones too), over `src`.
    fn analyze_all(src: &str) -> crate::analysis::FileAnalysis {
        let mut cfg = Config::default();
        cfg.rules.enabled = super::super::OFF_BY_DEFAULT
            .iter()
            .map(|&id| id.into())
            .collect();
        let set = RuleSet::new(&cfg.rules).unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        analyze("a.php", Lang::Php, src, None, &set, &cfg, deadline).unwrap()
    }

    /// Deep nesting of `if`s and closures, each reading and writing locals,
    /// stays well inside the deadline: no rule walks a function's body once
    /// per level above it.
    #[test]
    fn deep_nesting_stays_cheap() {
        let depth = 2_000;
        let ifs = format!(
            "<?php\nfunction f($a) {{\n{}{}return $a;\n}}\n",
            "if ($a) {\n$b = $a;\n".repeat(depth),
            "}\n".repeat(depth)
        );
        let closures = format!(
            "<?php\nfunction g($a) {{\n{}return $a;\n{}}}\n",
            "$f = function ($x) use ($a) {\n".repeat(depth / 4),
            "};\n".repeat(depth / 4)
        );
        for src in [ifs, closures] {
            let started = Instant::now();
            let a = analyze_all(&src);
            assert!(!a.semantic_incomplete);
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "{:?}",
                started.elapsed()
            );
        }
    }
}
