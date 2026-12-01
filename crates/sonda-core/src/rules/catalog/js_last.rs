//! JavaScript and TypeScript rules, part 9 (ADR-0007, batch 27): the last
//! checks that can be approximated from one file: local data flow (unused
//! assignments, null checks), tests, React props, ARIA roles and a few
//! TypeScript type checks. A rule only reports what the file itself shows.

use super::js::{
    attribute, attributes, has_token, opening_tag, static_value, string_content, tag_name, text,
};
use super::js_checks::literal_kind;
use super::js_extra::{named, operator_text};
use super::js_index;
use super::js_syntax::{is_function_kind, root_node, strip_parens, walk, walk_with_ancestors};
use super::prelude::*;

/// This module's rules that are off unless `rules.enabled` lists them
/// (see `catalog::OFF_BY_DEFAULT`).
pub(super) static OFF_BY_DEFAULT: &[&str] = &[
    "js/arrow-function-style",
    "js/undeclared-variable",
    "js/props-without-prop-types",
    "js/default-type-argument-redundant",
    "js/redundant-cast",
];

pub(super) static RULES: &[Rule] = &[
    Rule {
        id: "js/find-for-existence",
        name: "Prefer .some() over .find() when only checking existence",
        description: "find() returns the element; if only its presence matters, some() says so.",
        message: "Use .some().",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 1,
        sonar: &[exact("S7754")],
        check: Check::Query {
            langs: JS_TS,
            query: r#"(call_expression function: (member_expression property: (property_identifier) @p (#eq? @p "find"))) @match"#,
            filter: Some(Keep(find_result_only_tested)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "function f(items) { const hit = items.find((i) => i.ok); if (hit) { return 1; } return 0; }",
            good: "function f(items) { if (items.some((i) => i.ok)) { return 1; } return 0; }",
        }),
    },
    Rule {
        id: "js/unused-assignment",
        name: "Unused assignments should be removed",
        description: "A value that is overwritten or never read was computed for nothing.",
        message: "Remove this assignment, or use its value.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 3,
        sonar: &[exact("S1854")],
        check: Check::Query {
            langs: JS_TS,
            query: r#"[(function_declaration) (function_expression) (arrow_function) (method_definition) (generator_function) (generator_function_declaration)] @match"#,
            filter: Some(Find(unused_assignment)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "function f() { let x = g(); x = 2; return x; }",
            good: "function f() { let x = g(); return x; }",
        }),
    },
    Rule {
        id: "js/deprecated-api",
        name: "Deprecated APIs should not be used",
        description: "Deprecated APIs are on their way out.",
        message: "Use the replacement.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 10,
        sonar: &[exact("S1874")],
        check: Check::Query {
            langs: JS_TS,
            query: r#"[(call_expression) (member_expression)] @match"#,
            filter: Some(FindSaying(uses_deprecated_api)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "const s = 'abc'.substr(1, 2);",
            good: "const s = 'abc'.slice(1, 3);",
        }),
    },
    Rule {
        id: "js/deprecated-buffer-constructor",
        name: "Deprecated APIs should not be used",
        description: "new Buffer() can expose uninitialized memory and is deprecated.",
        message: "Use Buffer.from or Buffer.alloc.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 5,
        sonar: &[exact("S1874")],
        check: Check::Query {
            langs: JS_TS,
            query: r#"(new_expression) @match"#,
            filter: Some(Keep(buffer_constructor)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "const b = new Buffer(10);",
            good: "const b = Buffer.alloc(10);",
        }),
    },
    Rule {
        id: "js/null-dereference",
        name: "Properties of variables with \"null\" or \"undefined\" values should not be accessed",
        description: "The branch that just checked for null reads a property of it.",
        message: "Handle the null case.",
        category: Bug,
        severity: Major,
        effort_minutes: 5,
        sonar: &[exact("S2259")],
        check: Check::Query {
            langs: JS_TS,
            query: r#"(if_statement) @match"#,
            filter: Some(Find(dereferences_a_null_value)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "function f(x) { if (x === null) { return x.name; } return 1; }",
            good: "function f(x) { if (x !== null) { return x.name; } return 1; }",
        }),
    },
    Rule {
        id: "js/gratuitous-condition",
        name: "Boolean expressions should not be gratuitous",
        description: "A condition that is always true or false, or repeats one already known, never decides anything.",
        message: "Remove the condition.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 3,
        sonar: &[exact("S2589")],
        check: Check::Query {
            langs: JS_TS,
            query: r#"[(if_statement) (ternary_expression) (binary_expression)] @match"#,
            filter: Some(Find(gratuitous_condition)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "function f(a) { if (a) { if (a) { g(); } } }",
            good: "function f(a) { if (a) { g(); } }",
        }),
    },
    Rule {
        id: "js/arrow-function-style",
        name: "Braces and parentheses should be used consistently with arrow functions",
        description: "(x) => { return x; } says it the long way.",
        message: "Use x => x.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 1,
        sonar: &[exact("S3524")],
        check: Check::Query {
            langs: JS_TS,
            query: r#"(arrow_function) @match"#,
            filter: Some(Keep(arrow_style_is_inconsistent)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "const f = (x) => x * 2;",
            good: "const f = x => x * 2;",
        }),
    },
    Rule {
        id: "js/array-index-not-a-count",
        name: "Array indexes should be numeric",
        description: "Writing arr['name'] adds a property that array methods ignore.",
        message: "Use an object, or a numeric index.",
        category: Bug,
        severity: Major,
        effort_minutes: 3,
        sonar: &[exact("S3579")],
        check: Check::Query {
            langs: JS_TS,
            query: r#"(subscript_expression) @match"#,
            filter: Some(Keep(array_index_is_not_a_count)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "const a = []; a['name'] = 1;",
            good: "const a = []; a[0] = 1;",
        }),
    },
    Rule {
        id: "js/builtin-argument-type",
        name: "Arguments to built-in functions should match documented types",
        description: "Math.max('abc') is NaN.",
        message: "Pass a number.",
        category: Bug,
        severity: Major,
        effort_minutes: 3,
        sonar: &[exact("S3782")],
        check: Check::Query {
            langs: JS_TS,
            query: r#"(call_expression) @match"#,
            filter: Some(Find(builtin_gets_the_wrong_type)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "const m = Math.max('abc', 1);",
            good: "const m = Math.max(2, 1);",
        }),
    },
    Rule {
        id: "js/undeclared-variable",
        name: "Variables should be defined before being used",
        description: "An identifier that nothing declares is a ReferenceError, or a global created by accident.",
        message: "Declare the variable.",
        category: Bug,
        severity: Blocker,
        effort_minutes: 5,
        sonar: &[exact("S3827")],
        check: Check::Query {
            langs: &[Lang::JavaScript],
            query: r#"(program) @match"#,
            filter: Some(Find(undeclared_variable)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "function f() { return total + 1; }",
            good: "function f(total) { return total + 1; }",
        }),
    },
    Rule {
        id: "js/promise-rejection-in-try",
        name: "Promise rejections should not be caught by \"try\" blocks",
        description: "A catch block cannot see the rejection of a promise that is neither awaited nor returned.",
        message: "Await the promise, or add .catch.",
        category: Bug,
        severity: Major,
        effort_minutes: 3,
        sonar: &[exact("S4822")],
        check: Check::Query {
            langs: JS_TS,
            query: r#"(try_statement) @match"#,
            filter: Some(Find(promise_chain_in_try)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "async function f() { try { g().then(h); } catch (e) { log(e); } }",
            good: "async function f() { try { await g().then(h); } catch (e) { log(e); } }",
        }),
    },
    Rule {
        id: "js/test-with-sleep",
        name: "Tests should be stable",
        description: "A fixed delay makes a test slow and flaky.",
        message: "Wait for the condition instead.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 5,
        sonar: &[exact("S5973")],
        check: Check::Query {
            langs: JS_TS,
            query: r#"(call_expression function: (identifier) @f (#any-of? @f "it" "test" "specify")) @match"#,
            filter: Some(Find(sleeps_in_a_test)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "it('waits', () => { setTimeout(done, 500); });",
            good: "it('waits', async () => { await ready(); });",
        }),
    },
    Rule {
        id: "js/similar-tests",
        name: "Similar tests should be grouped in a single Parameterized test",
        description: "Three tests that differ only in literals are one test with three rows.",
        message: "Use it.each or test.each.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 15,
        sonar: &[exact("S5976")],
        check: Check::Query {
            langs: JS_TS,
            query: r#"[(program) (statement_block)] @match"#,
            filter: Some(Find(similar_tests)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "it('a', () => { expect(f(1)).toBe(2); }); it('b', () => { expect(f(2)).toBe(3); }); it('c', () => { expect(f(3)).toBe(4); });",
            good: "it.each([[1, 2], [2, 3], [3, 4]])('f(%i)', (a, b) => { expect(f(a)).toBe(b); });",
        }),
    },
    Rule {
        id: "js/chai-two-reasons",
        name: "Chai assertions should have only one reason to succeed",
        description: "not.throw(Error) passes when anything else is thrown too.",
        message: "Assert one thing.",
        category: Bug,
        severity: Major,
        effort_minutes: 3,
        sonar: &[exact("S6092")],
        check: Check::Query {
            langs: JS_TS,
            query: r#"(call_expression function: (member_expression)) @match"#,
            filter: Some(Keep(chai_assertion_has_two_reasons)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "expect(fn).to.not.throw(TypeError);",
            good: "expect(fn).to.not.throw();",
        }),
    },
    Rule {
        id: "js/missing-to-string",
        name: "Objects and classes converted or coerced to strings should define a \"toString()\" method",
        description: "`${obj}` prints [object Object].",
        message: "Define toString, or print a property.",
        category: Bug,
        severity: Major,
        effort_minutes: 3,
        sonar: &[exact("S6551")],
        check: Check::Query {
            langs: JS_TS,
            query: r#"[(template_substitution) (binary_expression)] @match"#,
            filter: Some(Keep(to_string_is_missing)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "const s = `value: ${{ a: 1 }}`;",
            good: "const s = `value: ${JSON.stringify({ a: 1 })}`;",
        }),
    },
    Rule {
        id: "js/wallet-phrase-hardcoded",
        name: "Wallet phrases should not be hard-coded",
        description: "A recovery phrase in source code hands over the wallet.",
        message: "Load the phrase from a secret store.",
        category: Vulnerability,
        severity: Blocker,
        effort_minutes: 15,
        sonar: &[exact("S7639")],
        check: Check::Query {
            langs: JS_TS,
            query: r#"(string) @match"#,
            filter: Some(Keep(wallet_phrase_is_hardcoded)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "const mnemonic = 'abandon ability able about above absent absorb abstract absurd abuse access accident';",
            good: "const mnemonic = process.env.MNEMONIC;",
        }),
    },
    Rule {
        id: "js/function-can-move-up",
        name: "Functions should be moved to the highest possible scope",
        description: "A function that uses nothing from the function around it is recreated on every call.",
        message: "Move it out of the enclosing function.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 5,
        sonar: &[exact("S7721")],
        check: Check::Query {
            langs: JS_TS,
            query: r#"(function_declaration) @match"#,
            filter: Some(Keep(function_captures_nothing)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "function outer(a) { function helper(x) { return x * 2; } return helper(a); }",
            good: "function helper(x) { return x * 2; } function outer(a) { return helper(a); }",
        }),
    },
    Rule {
        id: "js/assertion-outside-test",
        name: "Assertions should be placed inside test cases or hooks",
        description: "An assertion in a describe body runs while the tests are being collected.",
        message: "Move it into a test.",
        category: Bug,
        severity: Major,
        effort_minutes: 5,
        sonar: &[exact("S8784")],
        check: Check::Query {
            langs: JS_TS,
            query: r#"(call_expression function: (identifier) @f (#eq? @f "expect")) @match"#,
            filter: Some(Keep(assertion_outside_a_test)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "describe('a', () => { expect(1).toBe(1); it('b', () => {}); });",
            good: "describe('a', () => { it('b', () => { expect(1).toBe(1); }); });",
        }),
    },
    Rule {
        id: "js/props-without-prop-types",
        name: "React components should validate prop types",
        description: "A prop nobody declared can be anything.",
        message: "Add propTypes, or use TypeScript.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 5,
        sonar: &[exact("S6774")],
        check: Check::Query {
            langs: &[Lang::JavaScript],
            query: r#"[(function_declaration) (variable_declarator)] @match"#,
            filter: Some(Keep(props_without_prop_types)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "function Hello(props) { return <p>{props.name}</p>; }",
            good: "function Hello(props) { return <p>{props.name}</p>; } Hello.propTypes = {};",
        }),
    },
    Rule {
        id: "js/default-prop-is-required",
        name: "All \"defaultProps\" should have non-required PropTypes",
        description: "A required prop never uses its default.",
        message: "Drop this default, or make its prop optional and declare it in propTypes.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 3,
        sonar: &[exact("S6775")],
        check: Check::Query {
            langs: JSX,
            query: r#"(program) @match"#,
            filter: Some(FindAll(defaults_of_required_props)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "function A() { return <p />; } A.propTypes = { a: PropTypes.string.isRequired }; A.defaultProps = { a: 'x' };",
            good: "function A() { return <p />; } A.propTypes = { a: PropTypes.string }; A.defaultProps = { a: 'x' };",
        }),
    },
    Rule {
        id: "js/headers-reference-missing-cell",
        name: "Table cells should reference their headers",
        description: "headers must name ids that exist.",
        message: "Fix the id, or add the header.",
        category: Bug,
        severity: Major,
        effort_minutes: 3,
        sonar: &[exact("S5260")],
        check: Check::Query {
            langs: JSX,
            query: r#"[(jsx_element) (jsx_self_closing_element)] @match"#,
            filter: Some(Keep(cell_references_a_missing_header)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "const a = <table><tr><th id=\"a\">A</th></tr><tr><td headers=\"b\">1</td></tr></table>;",
            good: "const a = <table><tr><th id=\"a\">A</th></tr><tr><td headers=\"a\">1</td></tr></table>;",
        }),
    },
    Rule {
        id: "js/aria-attribute-role-mismatch",
        name: "DOM elements with ARIA role should only have supported properties",
        description: "aria-checked on a button is ignored by assistive technology.",
        message: "Remove the attribute, or change the role.",
        category: Bug,
        severity: Major,
        effort_minutes: 3,
        sonar: &[exact("S6811")],
        check: Check::Query {
            langs: JSX,
            query: r#"(jsx_attribute (property_identifier) @a (#eq? @a "role")) @match"#,
            filter: Some(Keep(is_aria_role_misuse)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "const a = <div role=\"button\" aria-checked=\"true\" />;",
            good: "const a = <div role=\"button\" aria-pressed=\"true\" />;",
        }),
    },
    Rule {
        id: "js/default-type-argument-redundant",
        name: "Default type parameters should be omitted",
        description: "Repeating the default adds nothing.",
        message: "Remove the type argument.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 1,
        sonar: &[exact("S4157")],
        check: Check::Query {
            langs: TS,
            query: r#"(generic_type) @match"#,
            filter: Some(Keep(default_type_argument_is_redundant)),
        },
        example: Some(Example {
            lang: Lang::TypeScript,
            bad: "interface Box<T = string> { v: T } let b: Box<string>;",
            good: "interface Box<T = string> { v: T } let b: Box;",
        }),
    },
    Rule {
        id: "js/union-alias",
        name: "Type aliases should be used",
        description: "The same union written three times belongs in a type alias.",
        message: "Define a type alias.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 3,
        sonar: &[exact("S4323")],
        check: Check::Query {
            langs: TS,
            query: r#"(union_type) @match"#,
            filter: Some(Keep(union_alias_is_repeated)),
        },
        example: Some(Example {
            lang: Lang::TypeScript,
            bad: "let a: 'x' | 'y' | 'z'; let b: 'x' | 'y' | 'z';",
            good: "type T = 'x' | 'y' | 'z'; let a: T; let b: T;",
        }),
    },
    Rule {
        id: "js/redundant-cast",
        name: "Redundant casts and non-null assertions should be avoided",
        description: "The compiler already knows the type.",
        message: "Remove the cast.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 1,
        sonar: &[exact("S4325")],
        check: Check::Query {
            langs: TS,
            query: r#"[(as_expression) (non_null_expression)] @match"#,
            filter: Some(Keep(cast_changes_nothing)),
        },
        example: Some(Example {
            lang: Lang::TypeScript,
            bad: "const a = 'x' as string;",
            good: "const a = 'x';",
        }),
    },
    Rule {
        id: "js/props-not-readonly",
        name: "React props should be read-only",
        description: "Props are never written to; readonly says so.",
        message: "Mark the props readonly.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 3,
        sonar: &[exact("S6759")],
        check: Check::Query {
            langs: &[Lang::Tsx],
            query: r#"[(function_declaration) (variable_declarator)] @match"#,
            filter: Some(Find(props_are_writable)),
        },
        example: Some(Example {
            lang: Lang::Tsx,
            bad: "interface P { name: string } function Hello(props: P) { return <p>{props.name}</p>; }",
            good: "interface P { readonly name: string } function Hello(props: P) { return <p>{props.name}</p>; }",
        }),
    },
    Rule {
        id: "js/props-unused",
        name: "Unused React typed props should be removed",
        description: "A declared prop that the component never reads is dead weight.",
        message: "Remove the prop from the type.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 3,
        sonar: &[exact("S6767")],
        check: Check::Query {
            langs: &[Lang::Tsx],
            query: r#"[(function_declaration) (variable_declarator)] @match"#,
            filter: Some(FindAll(declares_unused_props)),
        },
        example: Some(Example {
            lang: Lang::Tsx,
            bad: "interface P { a: string; b: string } function Hello({ a }: P) { return <p>{a}</p>; }",
            good: "interface P { a: string } function Hello({ a }: P) { return <p>{a}</p>; }",
        }),
    },
    Rule {
        id: "js/self-compare",
        name: "Values should not be compared to themselves",
        description: "`x === x` is always true and `x < x` always false, unless `x` is NaN: a typo \
                      for another name, or a NaN check that `Number.isNaN(x)` says plainly.",
        message: "Compare this value to something else, or use Number.isNaN() to test for NaN.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 5,
        sonar: &[exact("S6679")],
        check: Check::Query {
            langs: JS_TS,
            query: "(binary_expression) @match",
            filter: Some(Keep(compares_to_itself)),
        },
        example: Some(Example {
            lang: Lang::JavaScript,
            bad: "if (count === count) { reset(); }",
            good: "if (count === limit) { reset(); }\nif (Number.isNaN(count)) { reset(); }",
        }),
    },
];

/// A comparison whose two operands read the same, token for token
/// (ESLint's `no-self-compare`, which SonarQube's S6679 runs): `x === x`,
/// `a.b < a.b`, `f() == f()`; comments between tokens don't count.
fn compares_to_itself(expr: Node, src: &[u8]) -> bool {
    let (Some(op), Some(left), Some(right)) = (
        expr.child_by_field_name("operator"),
        expr.child_by_field_name("left"),
        expr.child_by_field_name("right"),
    ) else {
        return false;
    };
    matches!(
        op.kind(),
        "==" | "!=" | "===" | "!==" | "<" | ">" | "<=" | ">="
    ) && leaf_tokens(left, src) == leaf_tokens(right, src)
}

/// The node's tokens in order, comments left out.
fn leaf_tokens<'s>(node: Node, src: &'s [u8]) -> Vec<&'s [u8]> {
    let mut tokens = Vec::new();
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        if n.kind() == "comment" {
            continue;
        }
        if n.child_count() == 0 {
            tokens.push(text(n, src));
            continue;
        }
        let mut c = n.walk();
        let kids: Vec<Node> = n.children(&mut c).collect();
        stack.extend(kids.into_iter().rev());
    }
    tokens
}

// ------------------------------------------------------------- scope helpers

const GLOBALS: &[&str] = &[
    "undefined",
    "NaN",
    "Infinity",
    "globalThis",
    "window",
    "self",
    "global",
    "document",
    "navigator",
    "location",
    "history",
    "console",
    "process",
    "module",
    "exports",
    "require",
    "__dirname",
    "__filename",
    "Buffer",
    "setTimeout",
    "clearTimeout",
    "setInterval",
    "clearInterval",
    "setImmediate",
    "clearImmediate",
    "queueMicrotask",
    "structuredClone",
    "fetch",
    "Request",
    "Response",
    "Headers",
    "URL",
    "URLSearchParams",
    "FormData",
    "Blob",
    "File",
    "FileReader",
    "AbortController",
    "AbortSignal",
    "Event",
    "EventTarget",
    "CustomEvent",
    "MessageChannel",
    "TextEncoder",
    "TextDecoder",
    "WebSocket",
    "Worker",
    "XMLHttpRequest",
    "localStorage",
    "sessionStorage",
    "alert",
    "confirm",
    "prompt",
    "requestAnimationFrame",
    "cancelAnimationFrame",
    "performance",
    "crypto",
    "atob",
    "btoa",
    "Object",
    "Function",
    "Array",
    "String",
    "Number",
    "Boolean",
    "Symbol",
    "BigInt",
    "Math",
    "Date",
    "RegExp",
    "Error",
    "TypeError",
    "RangeError",
    "SyntaxError",
    "ReferenceError",
    "EvalError",
    "URIError",
    "AggregateError",
    "JSON",
    "Promise",
    "Map",
    "Set",
    "WeakMap",
    "WeakSet",
    "WeakRef",
    "FinalizationRegistry",
    "Proxy",
    "Reflect",
    "Intl",
    "ArrayBuffer",
    "SharedArrayBuffer",
    "DataView",
    "Atomics",
    "Int8Array",
    "Uint8Array",
    "Uint8ClampedArray",
    "Int16Array",
    "Uint16Array",
    "Int32Array",
    "Uint32Array",
    "Float32Array",
    "Float64Array",
    "BigInt64Array",
    "BigUint64Array",
    "parseInt",
    "parseFloat",
    "isNaN",
    "isFinite",
    "encodeURIComponent",
    "decodeURIComponent",
    "encodeURI",
    "decodeURI",
    "escape",
    "unescape",
    "eval",
    "arguments",
    "describe",
    "it",
    "test",
    "expect",
    "beforeEach",
    "afterEach",
    "beforeAll",
    "afterAll",
    "jest",
    "vi",
    "before",
    "after",
    "context",
    "suite",
    "specify",
    "xit",
    "xdescribe",
    "fit",
    "fdescribe",
    "cy",
    "Cypress",
    "$",
    "jQuery",
    "define",
    "Image",
    "Audio",
    "HTMLElement",
    "Element",
    "Node",
    "NodeList",
    "MutationObserver",
    "IntersectionObserver",
    "ResizeObserver",
    "getComputedStyle",
    "matchMedia",
    "screen",
    "innerWidth",
    "innerHeight",
    "scrollTo",
    "open",
    "close",
    "print",
    "postMessage",
    "SuppressedError",
    "DisposableStack",
    "AsyncDisposableStack",
    "ReadableStream",
    "WritableStream",
    "TransformStream",
    "BroadcastChannel",
    "indexedDB",
    "caches",
    "Notification",
    "DOMParser",
    "XMLSerializer",
    "WebAssembly",
    "Iterator",
];

/// The names a binding pattern declares, skipping default-value expressions.
fn pattern_names<'a>(pattern: Node<'_>, src: &'a [u8], out: &mut Vec<&'a [u8]>) {
    match pattern.kind() {
        "identifier" | "shorthand_property_identifier_pattern" | "type_identifier" => {
            out.push(text(pattern, src));
        }
        "pair_pattern" => {
            if let Some(v) = pattern.child_by_field_name("value") {
                pattern_names(v, src, out);
            }
        }
        "assignment_pattern" | "object_assignment_pattern" => {
            if let Some(l) = pattern.child_by_field_name("left") {
                pattern_names(l, src, out);
            }
        }
        "required_parameter" | "optional_parameter" => {
            if let Some(p) = pattern.child_by_field_name("pattern") {
                pattern_names(p, src, out);
            }
        }
        "object_pattern" | "array_pattern" | "rest_pattern" => {
            for c in named(pattern) {
                pattern_names(c, src, out);
            }
        }
        _ => {}
    }
}

/// Every name declared anywhere under `root`, found once per node: a
/// function inside another asks for the outermost one's.
fn declared_names<'a>(root: Node<'_>, src: &'a [u8]) -> Vec<&'a [u8]> {
    let ranges = js_index::memo(src, ("declared_names", &root.id().to_le_bytes()), || {
        declared_names_in(root, src)
            .into_iter()
            .map(|n| {
                let start = n.as_ptr() as usize - src.as_ptr() as usize;
                (start, start + n.len())
            })
            .collect::<Vec<_>>()
    });
    ranges.iter().map(|&(s, e)| &src[s..e]).collect()
}

fn declared_names_in<'a>(root: Node<'_>, src: &'a [u8]) -> Vec<&'a [u8]> {
    let mut out: Vec<&[u8]> = Vec::new();
    let mut visit = |n: Node<'_>| {
        names_declared_by(n, src, &mut out);
        true
    };
    visit(root);
    walk(root, &mut visit);
    out
}

/// The declarations whose `name` field is the one name they declare.
const NAMED_DECLARATIONS: &[&str] = &[
    "function_declaration",
    "generator_function_declaration",
    "class_declaration",
    "function_expression",
    "function",
    "generator_function",
    "class",
    "abstract_class_declaration",
    "enum_declaration",
    "internal_module",
    "module",
    "function_signature",
    "index_signature",
];

/// The names `n` itself declares, added to `out`.
fn names_declared_by<'a>(n: Node<'_>, src: &'a [u8], out: &mut Vec<&'a [u8]>) {
    match n.kind() {
        "variable_declarator" => pattern_field(n, "name", src, out),
        k if NAMED_DECLARATIONS.contains(&k) => {
            out.extend(n.child_by_field_name("name").map(|p| text(p, src)));
        }
        "formal_parameters" => {
            for c in named(n) {
                pattern_names(c, src, out);
            }
        }
        "arrow_function" | "catch_clause" => pattern_field(n, "parameter", src, out),
        "import_specifier" => out.extend(
            n.child_by_field_name("alias")
                .or_else(|| n.child_by_field_name("name"))
                .map(|p| text(p, src)),
        ),
        "namespace_import" | "import_clause" | "import_require_clause" => out.extend(
            named(n)
                .into_iter()
                .filter(|c| c.kind() == "identifier")
                .map(|c| text(c, src)),
        ),
        "for_in_statement" if n.child_by_field_name("kind").is_some() => {
            pattern_field(n, "left", src, out);
        }
        _ => {}
    }
}

/// The names the pattern in `n`'s `field` binds, added to `out`.
fn pattern_field<'a>(n: Node<'_>, field: &str, src: &'a [u8], out: &mut Vec<&'a [u8]>) {
    if let Some(p) = n.child_by_field_name(field) {
        pattern_names(p, src, out);
    }
}

/// An identifier that reads or writes a variable, with its parent and
/// grandparent as the walk found them: `parent()` searches down from the
/// root, so asking each reference for it is quadratic in deeply nested code.
#[derive(Clone, Copy)]
struct Ref<'t> {
    node: Node<'t>,
    parent: Option<Node<'t>>,
    grandparent: Option<Node<'t>>,
    /// Kept as the walk passes it: `Node::parent` costs the tree's depth.
    great_grandparent: Option<Node<'t>>,
}

/// The identifiers under `node` that read or write a variable, with the
/// ones that only name something excluded.
fn references<'t>(node: Node<'t>) -> Vec<Ref<'t>> {
    let mut out = Vec::new();
    // Above `node`: asked for at most once, and only if a reference needs it.
    let mut above: Option<Option<Node<'t>>> = None;
    let mut above_above: Option<Option<Node<'t>>> = None;
    let mut above = |levels: usize| match levels {
        1 => *above.get_or_insert_with(|| node.parent()),
        _ => *above_above.get_or_insert_with(|| {
            above
                .get_or_insert_with(|| node.parent())
                .and_then(|p| p.parent())
        }),
    };
    let mut consider = |n: Node<'t>,
                        parent: Option<Node<'t>>,
                        grandparent: Option<Node<'t>>,
                        great_grandparent: Option<Node<'t>>| {
        if !matches!(n.kind(), "identifier" | "shorthand_property_identifier") {
            return;
        }
        let names_only = parent.is_some_and(|p| match p.kind() {
            "export_specifier" => p.child_by_field_name("alias") == Some(n),
            "import_specifier" | "labeled_statement" => true,
            _ => false,
        });
        if !names_only {
            out.push(Ref {
                node: n,
                parent,
                grandparent,
                great_grandparent,
            });
        }
    };
    if matches!(node.kind(), "identifier" | "shorthand_property_identifier") {
        let (parent, grandparent) = (above(1), above(2));
        consider(
            node,
            parent,
            grandparent,
            grandparent.and_then(|g| g.parent()),
        );
    }
    walk_with_ancestors(node, &mut |n, ancestors| {
        let k = ancestors.len();
        let up = |levels: usize| k.checked_sub(levels).map(|i| ancestors[i]);
        let grandparent = up(2).or_else(|| above(1));
        let great_grandparent = up(3).or_else(|| above(if k == 2 { 1 } else { 2 }));
        consider(n, ancestors.last().copied(), grandparent, great_grandparent);
        true
    });
    out
}

fn is_declaration_name(id: Ref) -> bool {
    let Some(p) = id.parent else {
        return false;
    };
    let id = id.node;
    match p.kind() {
        "variable_declarator" => p.child_by_field_name("name") == Some(id),
        "function_declaration"
        | "class_declaration"
        | "function_expression"
        | "function"
        | "generator_function_declaration"
        | "generator_function"
        | "class" => p.child_by_field_name("name") == Some(id),
        "formal_parameters"
        | "catch_clause"
        | "import_clause"
        | "namespace_import"
        | "required_parameter"
        | "optional_parameter"
        | "rest_pattern"
        | "array_pattern"
        | "object_pattern"
        | "pair_pattern"
        | "assignment_pattern"
        | "object_assignment_pattern" => true,
        "arrow_function" => p.child_by_field_name("parameter") == Some(id),
        _ => false,
    }
}

fn is_assignment_target(id: Ref) -> bool {
    id.parent.is_some_and(|p| {
        (matches!(
            p.kind(),
            "assignment_expression" | "augmented_assignment_expression"
        ) && p.child_by_field_name("left") == Some(id.node))
            || (p.kind() == "update_expression")
    })
}

// ------------------------------------------------------------- S1854

fn unused_assignment<'t>(function: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let body = function.child_by_field_name("body")?;
    if body.kind() != "statement_block" {
        return None;
    }
    overwritten_before_read(body, src)
        .or_else(|| written_never_read(function, body, src))
        .or_else(|| last_write_never_read(body, src))
}

/// A use of a local, for [`last_write_never_read`]: where, the assignment
/// if it's a statement's, and whether in a loop or a nested function.
struct LocalUse<'s, 't> {
    name: &'s [u8],
    at: usize,
    write: Option<Node<'t>>,
    in_loop: bool,
    nested: bool,
}

/// (c) A local's value given by a statement of its own that nothing after
/// it reads, though earlier ones were: `d = '';` before the function returns
/// (measured on SonarQube 26.7, an empty string included). Left alone in a
/// loop, where the next iteration may read it, and for a name a nested
/// function uses.
fn last_write_never_read<'t>(body: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let locals = declared_locals(body, src);
    if locals.is_empty() {
        return None;
    }
    let local = |name: &[u8]| !name.starts_with(b"_") && locals.iter().any(|(l, ..)| *l == name);
    let mut uses = local_uses(body, &local, src);
    uses.sort_by_key(|u| u.at);
    last_unread_write(&uses)
}

/// Each read and statement write of a local in `body`, with whether it's in
/// a loop or in a nested function.
fn local_uses<'s, 't>(
    body: Node<'t>,
    local: &dyn Fn(&[u8]) -> bool,
    src: &'s [u8],
) -> Vec<LocalUse<'s, 't>> {
    let mut uses: Vec<LocalUse> = Vec::new();
    let mut stack = vec![(body, false, false)];
    while let Some((n, in_loop, nested)) = stack.pop() {
        if matches!(n.kind(), "identifier" | "shorthand_property_identifier") {
            let name = text(n, src);
            if local(name) {
                uses.push(LocalUse {
                    name,
                    at: n.start_byte(),
                    write: None,
                    in_loop,
                    nested,
                });
            }
            continue;
        }
        let in_loop = in_loop
            || matches!(
                n.kind(),
                "for_statement" | "for_in_statement" | "while_statement" | "do_statement"
            );
        let nested = nested || (n.id() != body.id() && is_function_kind(n.kind()));
        let next = local_use_children(n, in_loop, nested, local, &mut uses, src);
        stack.extend(next.into_iter().map(|c| (c, in_loop, nested)));
    }
    uses
}

/// What to look at below `n`, recording a statement's write to a local: a
/// declaration's value only, its name being neither a read nor a write; an
/// assignment statement's value; else every child.
fn local_use_children<'s, 't>(
    n: Node<'t>,
    in_loop: bool,
    nested: bool,
    local: &dyn Fn(&[u8]) -> bool,
    uses: &mut Vec<LocalUse<'s, 't>>,
    src: &'s [u8],
) -> Vec<Node<'t>> {
    if n.kind() == "variable_declarator" {
        return n.child_by_field_name("value").into_iter().collect();
    }
    let assignment = (n.kind() == "expression_statement")
        .then(|| n.named_child(0))
        .flatten()
        .filter(|a| a.kind() == "assignment_expression");
    if let Some(a) = assignment
        && let Some(left) = a
            .child_by_field_name("left")
            .filter(|l| l.kind() == "identifier" && local(text(*l, src)))
    {
        uses.push(LocalUse {
            name: text(left, src),
            at: left.start_byte(),
            write: Some(a),
            in_loop,
            nested,
        });
        return a.child_by_field_name("right").into_iter().collect();
    }
    let mut cursor = n.walk();
    n.named_children(&mut cursor).collect()
}

/// The first write that is a name's last use, read before, outside a loop,
/// and not used by a nested function. Only a name's last use can be a
/// write nothing reads after.
fn last_unread_write<'t>(uses: &[LocalUse<'_, 't>]) -> Option<Node<'t>> {
    // Per name: its last use, whether it was read before, and whether a
    // nested function uses it.
    let mut by_name: Vec<(&[u8], usize, bool, bool)> = Vec::new();
    for (i, u) in uses.iter().enumerate() {
        let name = u.name;
        let entry = match by_name.iter_mut().find(|e| e.0 == name) {
            Some(e) => e,
            None => {
                by_name.push((name, i, false, false));
                by_name.last_mut().expect("just pushed")
            }
        };
        if entry.1 != i && uses[entry.1].write.is_none() {
            entry.2 = true; // the previous last use was a read
        }
        entry.1 = i;
        entry.3 |= u.nested;
    }
    by_name
        .iter()
        .filter(|&&(_, last, read_before, captured)| {
            read_before && !captured && !uses[last].in_loop
        })
        .filter_map(|&(_, last, ..)| uses[last].write)
        .min_by_key(|w| w.start_byte())
}

/// (a) A value overwritten by the next statement before anyone reads it.
fn overwritten_before_read<'t>(body: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let mut blocks = vec![body];
    walk(body, &mut |n| {
        if is_function_kind(n.kind()) {
            return false;
        }
        if n.kind() == "statement_block" {
            blocks.push(n);
        }
        true
    });
    blocks.into_iter().find_map(|block| {
        named(block).windows(2).find_map(|w| {
            let name = assigned_name(w[0], src)?;
            overwrites_unread(w[1], name, src).then_some(w[0])
        })
    })
}

/// The variable a statement gives a value: `a = ...`, or `let a = ...` alone.
fn assigned_name<'s>(statement: Node, src: &'s [u8]) -> Option<&'s [u8]> {
    match statement.kind() {
        "expression_statement" => {
            let a = statement
                .named_child(0)
                .filter(|a| a.kind() == "assignment_expression")?;
            let l = a
                .child_by_field_name("left")
                .filter(|l| l.kind() == "identifier")?;
            Some(text(l, src))
        }
        "lexical_declaration" | "variable_declaration" => {
            let decls = named(statement);
            let [d] = decls.as_slice() else { return None };
            // `let x = null;` then `x = ...` only says where x starts.
            if is_trivial_value(d.child_by_field_name("value")?, src) {
                return None;
            }
            let n = d
                .child_by_field_name("name")
                .filter(|n| n.kind() == "identifier")?;
            Some(text(n, src))
        }
        _ => None,
    }
}

/// Whether `statement` assigns `name` again without reading it.
fn overwrites_unread(statement: Node, name: &[u8], src: &[u8]) -> bool {
    if statement.kind() != "expression_statement" {
        return false;
    }
    let Some(next) = statement
        .named_child(0)
        .filter(|a| a.kind() == "assignment_expression")
    else {
        return false;
    };
    let overwrites = next
        .child_by_field_name("left")
        .is_some_and(|l| l.kind() == "identifier" && text(l, src) == name);
    let reads = next
        .child_by_field_name("right")
        .is_some_and(|r| references(r).iter().any(|i| text(i.node, src) == name));
    overwrites && !reads
}

/// (b) A local that is written and never read, reported at its first write
/// that isn't a trivial starting value (`null`, `0`, `false`, `''`, `[]`,
/// `{}` and the like, as SonarQube ignores them): `let x = null; ... x = y;`
/// at `x = y`.
fn written_never_read<'t>(function: Node<'t>, body: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let refs = references(body);
    declared_locals(body, src)
        .into_iter()
        .find_map(|(name, binding, declarator)| {
            if name.starts_with(b"_") {
                return None;
            }
            let same = |r: &&Ref| text(r.node, src) == name;
            let read = refs.iter().filter(same).any(|r| {
                !(is_declaration_name(*r)
                    || is_assignment_target(*r)
                        && r.parent.is_some_and(|p| p.kind() != "update_expression"))
            });
            // A closure may read it later: the name directly under a nested
            // function, as an arrow function's body.
            let captured = refs.iter().filter(same).any(|r| {
                r.node.start_byte() > body.start_byte()
                    && r.parent
                        .is_some_and(|p| is_function_kind(p.kind()) && p.id() != function.id())
            });
            if read || captured {
                return None;
            }
            if !starts_trivially(binding, declarator, src) {
                return Some(declarator);
            }
            refs.iter()
                .filter(same)
                .filter_map(|r| r.parent.filter(|p| p.kind() == "assignment_expression"))
                .find(|p| {
                    p.child_by_field_name("left")
                        .is_some_and(|l| text(l, src) == name)
                })
        })
}

/// Whether a declared name starts out with nothing worth reporting: no value
/// (`let x;`), a trivial one (`let x = null`), or a trivial default in a
/// destructuring (`const { a = false } = o`).
fn starts_trivially(binding: Node, declarator: Node, src: &[u8]) -> bool {
    if let Some(p) = binding.parent()
        && matches!(p.kind(), "assignment_pattern" | "object_assignment_pattern")
        && p.child_by_field_name("left") == Some(binding)
    {
        return p
            .child_by_field_name("right")
            .is_some_and(|v| is_trivial_value(v, src));
    }
    if declarator.child_by_field_name("name") != Some(binding) {
        return false; // destructured from the value
    }
    declarator
        .child_by_field_name("value")
        .is_none_or(|v| is_trivial_value(v, src))
}

/// `null`, `undefined`, `true`, `false`, `0`, `1`, `-1`, an empty string,
/// `[]` or `{}`: a variable's starting value rather than a computed one.
fn is_trivial_value(value: Node, src: &[u8]) -> bool {
    match value.kind() {
        "null" | "undefined" | "true" | "false" => true,
        "identifier" => text(value, src) == b"undefined",
        "number" => matches!(text(value, src), b"0" | b"1"),
        "unary_expression" => text(value, src) == b"-1",
        "string" | "template_string" => text(value, src).len() == 2,
        "array" | "object" => value.named_child_count() == 0,
        _ => false,
    }
}

/// The names a function body declares, outside nested functions, `for`
/// heads and exports, each with the node naming it and its declarator. A
/// destructuring is included only with a value, as it always has one.
fn declared_locals<'t, 's>(body: Node<'t>, src: &'s [u8]) -> Vec<(&'s [u8], Node<'t>, Node<'t>)> {
    let mut locals = Vec::new();
    walk(body, &mut |n| {
        if is_function_kind(n.kind()) {
            return false;
        }
        if n.kind() == "variable_declarator"
            && let Some(pattern) = n.child_by_field_name("name")
            && (n.child_by_field_name("value").is_some() || pattern.kind() == "identifier")
            && is_plain_declaration(n)
            && !has_rest(pattern)
        {
            let mut names = Vec::new();
            pattern_name_nodes(pattern, &mut names);
            locals.extend(names.into_iter().map(|name| (text(name, src), name, n)));
        }
        true
    });
    locals
}

/// The nodes naming each variable a pattern declares, as `pattern_names`
/// reads them.
fn pattern_name_nodes<'t>(pattern: Node<'t>, out: &mut Vec<Node<'t>>) {
    match pattern.kind() {
        "identifier" | "shorthand_property_identifier_pattern" => out.push(pattern),
        "pair_pattern" => {
            if let Some(v) = pattern.child_by_field_name("value") {
                pattern_name_nodes(v, out);
            }
        }
        "assignment_pattern" | "object_assignment_pattern" => {
            if let Some(l) = pattern.child_by_field_name("left") {
                pattern_name_nodes(l, out);
            }
        }
        "object_pattern" | "array_pattern" => {
            for c in named(pattern) {
                pattern_name_nodes(c, out);
            }
        }
        _ => {}
    }
}

/// A declarator of a `let`, `const` or `var` that isn't a `for` head or exported.
fn is_plain_declaration(declarator: Node) -> bool {
    let Some(d) = declarator.parent() else {
        return false;
    };
    matches!(d.kind(), "lexical_declaration" | "variable_declaration")
        && !d.parent().is_some_and(|g| {
            matches!(
                g.kind(),
                "for_statement" | "for_in_statement" | "export_statement"
            )
        })
}

/// `const { a, ...rest } = x` keeps its siblings of a rest on purpose.
fn has_rest(pattern: Node) -> bool {
    let mut found = false;
    walk(pattern, &mut |c| {
        found |= c.kind() == "rest_pattern";
        true
    });
    found
}

fn enclosing_function_of(node: Node) -> Option<Node> {
    let mut cur = node.parent();
    while let Some(p) = cur {
        if is_function_kind(p.kind()) {
            return Some(p);
        }
        cur = p.parent();
    }
    None
}

// ------------------------------------------------------------- S1874

/// What replaces a deprecated member of a module or global object
/// (`fs.exists`, `document.execCommand`), or None when it isn't one.
fn member_replacement(object: &[u8], member: &[u8]) -> Option<&'static str> {
    Some(match (object, member) {
        (b"util", b"isArray") => "Array.isArray",
        (b"util", m) if m.starts_with(b"is") && m != b"isDeepStrictEqual" => {
            "a typeof or instanceof check"
        }
        (b"fs", b"exists") => "fs.access or fs.stat",
        (b"crypto", b"createCipher") => "crypto.createCipheriv",
        (b"crypto", b"createDecipher") => "crypto.createDecipheriv",
        (b"url", b"parse") => "new URL()",
        (b"process", b"binding") => "a public Node.js API",
        (b"ReactDOM", b"render") => "createRoot from react-dom/client",
        (b"ReactDOM", b"hydrate") => "hydrateRoot from react-dom/client",
        (b"ReactDOM", b"findDOMNode") => "a ref",
        (b"ReactDOM", b"unmountComponentAtNode") => "the root's unmount()",
        (b"React", b"createClass") => "a class or function component",
        (b"document", b"execCommand") => "navigator.clipboard to copy and paste",
        // Marked deprecated in the DOM's type definitions (measured on
        // SonarQube 26.7).
        (b"document", b"write" | b"writeln") => "DOM methods such as append()",
        (b"document", b"all") => "document.getElementById or querySelector",
        _ => return None,
    })
}

/// An expression known to be a string: a literal, a template, `String(x)`,
/// a string method's or `toString()`'s result, `document.title`, or a name
/// declared as one in the file.
fn known_string(e: Node, src: &[u8], depth: usize) -> bool {
    if depth > 4 {
        return false;
    }
    match e.kind() {
        "string" | "template_string" => true,
        "parenthesized_expression" => e
            .named_child(0)
            .is_some_and(|x| known_string(x, src, depth + 1)),
        "member_expression" => text(e, src) == b"document.title",
        "call_expression" => e.child_by_field_name("function").is_some_and(|f| {
            text(f, src) == b"String"
                || f.kind() == "member_expression"
                    && f.child_by_field_name("property").is_some_and(|p| {
                        matches!(
                            text(p, src),
                            b"toString"
                                | b"join"
                                | b"toLowerCase"
                                | b"toUpperCase"
                                | b"trim"
                                | b"padStart"
                                | b"padEnd"
                        )
                    })
        }),
        "identifier" => {
            super::js_extra::declared_value(e, src).is_some_and(|v| known_string(v, src, depth + 1))
        }
        _ => false,
    }
}

/// What replaces a deprecated method of any object (`s.substr`), or None.
fn method_replacement(method: &[u8]) -> Option<&'static str> {
    Some(match method {
        b"substr" => "slice or substring",
        b"getYear" => "getFullYear",
        b"setYear" => "setFullYear",
        b"toGMTString" => "toUTCString",
        b"__defineGetter__" | b"__defineSetter__" => "Object.defineProperty",
        b"__lookupGetter__" | b"__lookupSetter__" => "Object.getOwnPropertyDescriptor",
        _ => return None,
    })
}

/// "NAME is deprecated: use REPLACEMENT.", the issue's message.
fn deprecated(name: &[u8], replacement: &str) -> String {
    format!(
        "{} is deprecated: use {replacement}.",
        String::from_utf8_lossy(name)
    )
}

/// A deprecated API, with what replaces it: called, or, for one of a module
/// or global object, also referred to without a call (`typeof
/// document.execCommand`), as SonarQube reports any use. Assigning to one,
/// as a test does to put a double in its place, doesn't use it.
fn uses_deprecated_api<'t>(node: Node<'t>, src: &[u8]) -> Option<(Node<'t>, String)> {
    if node.kind() == "member_expression" {
        let is = |kind, field| {
            node.parent()
                .is_some_and(|p| p.kind() == kind && p.child_by_field_name(field) == Some(node))
        };
        if is("call_expression", "function") || is("assignment_expression", "left") {
            return None;
        }
        let object = text(node.child_by_field_name("object")?, src);
        let member = text(node.child_by_field_name("property")?, src);
        let replacement = member_replacement(object, member)?;
        return Some((
            node,
            deprecated(&[object, b".", member].concat(), replacement),
        ));
    }
    let call = node;
    let function = call.child_by_field_name("function")?;
    let t = text(function, src);
    let member = function
        .child_by_field_name("property")
        .map(|p| text(p, src))
        .unwrap_or_default();
    let object = function
        .child_by_field_name("object")
        .map(|o| text(o, src))
        .unwrap_or_default();
    if let Some(replacement) = member_replacement(object, member) {
        return Some((
            call,
            deprecated(&[object, b".", member].concat(), replacement),
        ));
    }
    // `substr` on what is known to be a string; SonarQube reads the type, so
    // a parameter's `p.substr(1)` isn't reported (measured on 26.7).
    let string_receiver = || {
        function
            .child_by_field_name("object")
            .is_some_and(|o| known_string(o, src, 0))
    };
    if !matches!(object, b"Object" | b"Reflect")
        && let Some(replacement) = method_replacement(member)
        && (member != b"substr" || string_receiver())
    {
        return Some((call, deprecated(member, replacement)));
    }
    match t {
        b"escape" => return Some((call, deprecated(t, "encodeURIComponent"))),
        b"unescape" => return Some((call, deprecated(t, "decodeURIComponent"))),
        _ => {}
    }
    // Same-file functions marked @deprecated.
    if function.kind() == "identifier"
        && deprecated_functions(call, src)
            .iter()
            .any(|n| n.as_slice() == t)
    {
        let name = String::from_utf8_lossy(t);
        return Some((
            call,
            format!("{name} is marked @deprecated: use what its comment says replaces it."),
        ));
    }
    None
}

/// The names of this file's functions whose preceding comment says
/// @deprecated, found once per file.
fn deprecated_functions(node: Node, src: &[u8]) -> std::rc::Rc<Vec<Vec<u8>>> {
    use std::cell::RefCell;
    type Key = (usize, usize, Vec<u8>);
    type Names = std::rc::Rc<Vec<Vec<u8>>>;
    thread_local! {
        static CACHE: RefCell<Option<(Key, Names)>> = const { RefCell::new(None) };
    }
    let key: Key = (
        src.as_ptr() as usize,
        src.len(),
        [
            src.get(..32).unwrap_or(src),
            src.get(src.len().saturating_sub(32)..).unwrap_or(src),
        ]
        .concat(),
    );
    if let Some(hit) = CACHE.with(|c| {
        c.borrow()
            .as_ref()
            .filter(|(k, _)| *k == key)
            .map(|(_, v)| v.clone())
    }) {
        return hit;
    }
    let mut names: Vec<Vec<u8>> = Vec::new();
    if src.windows(11).any(|w| w == b"@deprecated") {
        walk(root_node(node), &mut |n| {
            if n.kind() == "function_declaration"
                && let Some(name) = n.child_by_field_name("name")
                && let Some(prev) = n.prev_sibling().or_else(|| {
                    n.parent()
                        .filter(|p| p.kind() == "export_statement")
                        .and_then(|p| p.prev_sibling())
                })
                && prev.kind() == "comment"
                && text(prev, src).windows(11).any(|w| w == b"@deprecated")
            {
                names.push(text(name, src).to_vec());
            }
            true
        });
    }
    let value = std::rc::Rc::new(names);
    CACHE.with(|c| *c.borrow_mut() = Some((key, value.clone())));
    value
}

fn buffer_constructor(new_expr: Node, src: &[u8]) -> bool {
    new_expr
        .child_by_field_name("constructor")
        .is_some_and(|c| text(c, src) == b"Buffer")
}

// ------------------------------------------------------------- S2259

fn tests_for_null(condition: Node, src: &[u8]) -> Option<Vec<u8>> {
    let expr = strip_parens(condition);
    if expr.kind() != "binary_expression" {
        return None;
    }
    if !matches!(operator_text(expr, src), b"===" | b"==") {
        return None;
    }
    let (l, r) = (
        expr.child_by_field_name("left")?,
        expr.child_by_field_name("right")?,
    );
    let nullish = |n: Node| matches!(n.kind(), "null" | "undefined") || text(n, src) == b"void 0";
    match (l.kind(), r.kind()) {
        ("identifier", _) if nullish(r) => Some(text(l, src).to_vec()),
        (_, "identifier") if nullish(l) => Some(text(r, src).to_vec()),
        _ => None,
    }
}

fn dereferences_a_null_value<'t>(if_: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let name = tests_for_null(if_.child_by_field_name("condition")?, src)?;
    let body = if_.child_by_field_name("consequence")?;
    let mut assigned = false;
    let mut access = None;
    walk(body, &mut |n| {
        if is_function_kind(n.kind()) {
            return false;
        }
        if matches!(
            n.kind(),
            "assignment_expression" | "augmented_assignment_expression" | "update_expression"
        ) {
            let target = n
                .child_by_field_name("left")
                .or_else(|| n.child_by_field_name("argument"));
            if target.is_some_and(|t| text(t, src) == name) {
                assigned = true;
            }
        }
        if access.is_none()
            && !assigned
            && matches!(n.kind(), "member_expression" | "subscript_expression")
            && n.child_by_field_name("object")
                .is_some_and(|o| o.kind() == "identifier" && text(o, src) == name)
            && !has_token(n, "?.")
            && n.child_by_field_name("optional_chain").is_none()
        {
            access = Some(n);
        }
        true
    });
    if assigned { None } else { access }
}

// ------------------------------------------------------------- S2589

fn gratuitous_condition<'t>(node: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    match node.kind() {
        "if_statement" | "ternary_expression" => constant_or_repeated_condition(node, src),
        "binary_expression" => {
            if !matches!(operator_text(node, src), b"&&" | b"||") {
                return None;
            }
            let (l, r) = (
                node.child_by_field_name("left")?,
                node.child_by_field_name("right")?,
            );
            (l.kind() == "identifier" && text(l, src) == text(r, src)).then_some(r)
        }
        _ => None,
    }
}

/// An `if`'s or a ternary's constant condition (`true`, `null`, `0`), or the
/// same condition tested again inside an `if`'s body before anything
/// writes the value it tests.
fn constant_or_repeated_condition<'t>(node: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let cond = strip_parens(node.child_by_field_name("condition")?);
    if matches!(cond.kind(), "true" | "false" | "null" | "undefined")
        || (cond.kind() == "number" && matches!(text(cond, src), b"0" | b"1"))
    {
        return Some(cond);
    }
    let simple = matches!(cond.kind(), "identifier" | "member_expression")
        && !text(cond, src).contains(&b'(');
    if node.kind() != "if_statement" || !simple {
        return None;
    }
    repeated_in_body(node.child_by_field_name("consequence")?, cond, src)
}

/// The first `if` in `body` testing `cond` again, unless a statement before
/// it writes the value `cond` reads.
fn repeated_in_body<'t>(body: Node<'t>, cond: Node, src: &[u8]) -> Option<Node<'t>> {
    let root_name = first_segment(text(cond, src));
    // Only the statements of the block itself: a walk of everything below
    // would be quadratic on deeply nested code.
    let statements = if body.kind() == "statement_block" {
        named(body)
    } else {
        vec![body]
    };
    for statement in statements {
        if statement.kind() == "if_statement"
            && statement
                .child_by_field_name("condition")
                .is_some_and(|c| text(strip_parens(c), src) == text(cond, src))
        {
            return statement.child_by_field_name("condition");
        }
        let mut written = writes_root(statement, root_name, src);
        if statement.kind() != "if_statement" {
            walk(statement, &mut |n| {
                written |= writes_root(n, root_name, src);
                !written
            });
        }
        if written {
            return None;
        }
    }
    None
}

/// `a` of `a.b.c`.
fn first_segment(t: &[u8]) -> &[u8] {
    t.split(|b| *b == b'.').next().unwrap_or_default()
}

/// Whether `n` assigns to, or increments, a variable named `root_name` or
/// one of its members.
fn writes_root(n: Node, root_name: &[u8], src: &[u8]) -> bool {
    matches!(
        n.kind(),
        "assignment_expression" | "augmented_assignment_expression" | "update_expression"
    ) && n
        .child_by_field_name("left")
        .or_else(|| n.child_by_field_name("argument"))
        .is_some_and(|t| first_segment(text(t, src)) == root_name)
}

// ------------------------------------------------------------- S3524

fn arrow_style_is_inconsistent(arrow: Node, src: &[u8]) -> bool {
    // (x) => ... with one plain parameter: the parentheses add nothing.
    if let Some(params) = arrow.child_by_field_name("parameters") {
        let kids = named(params);
        if let [only] = kids.as_slice()
            && only.kind() == "identifier"
            && text(params, src).starts_with(b"(")
        {
            return true;
        }
    }
    // { return x; } with nothing else: the braces add nothing.
    arrow
        .child_by_field_name("body")
        .filter(|b| b.kind() == "statement_block")
        .is_some_and(|b| {
            matches!(named(b).as_slice(), [only] if only.kind() == "return_statement" && only.named_child(0).is_some())
        })
}

// ------------------------------------------------------------- S3579, S3782

fn declared_array<'t>(root: Node<'t>, name: &[u8], src: &[u8]) -> bool {
    js_index::named(root, &["variable_declarator"], name, src)
        .iter()
        .any(|n| {
            n.child_by_field_name("value")
                .is_some_and(|v| v.kind() == "array")
        })
}

fn array_index_is_not_a_count(subscript: Node, src: &[u8]) -> bool {
    let (Some(object), Some(index)) = (
        subscript.child_by_field_name("object"),
        subscript.child_by_field_name("index"),
    ) else {
        return false;
    };
    if object.kind() != "identifier"
        || !declared_array(root_node(subscript), text(object, src), src)
    {
        return false;
    }
    let bad_index = match index.kind() {
        "string" => {
            let c = string_content(index, src);
            !c.is_empty() && !c.iter().all(u8::is_ascii_digit) && c != b"length"
        }
        "unary_expression" => literal_kind(index) == Some("number"),
        "number" => text(index, src).contains(&b'.'),
        _ => false,
    };
    // Methods and properties of arrays are read with a string key on purpose.
    bad_index
        && subscript.parent().is_some_and(|p| {
            p.kind() == "assignment_expression" && p.child_by_field_name("left") == Some(subscript)
        })
}

fn builtin_gets_the_wrong_type<'t>(call: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let function = call.child_by_field_name("function")?;
    let object = function.child_by_field_name("object")?;
    if text(object, src) != b"Math" {
        return None;
    }
    named(call.child_by_field_name("arguments")?)
        .into_iter()
        .find(|a| match literal_kind(*a) {
            Some("string") => {
                let t = text(*a, src);
                let inner = &t[1..t.len().saturating_sub(1)];
                std::str::from_utf8(inner)
                    .ok()
                    .and_then(|s| s.trim().parse::<f64>().ok())
                    .is_none()
            }
            Some("object" | "array" | "function" | "regex" | "undefined") => true,
            _ => false,
        })
}

// ------------------------------------------------------------- S3827

fn undeclared_variable<'t>(program: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let declared: std::collections::HashSet<&[u8]> =
        declared_names(program, src).into_iter().collect();
    let globals: std::collections::HashSet<&[u8]> = GLOBALS.iter().map(|g| g.as_bytes()).collect();
    let mut found = None;
    walk(program, &mut |n| {
        if found.is_some() {
            return false;
        }
        if !matches!(n.kind(), "identifier" | "shorthand_property_identifier") {
            return true;
        }
        let name = text(n, src);
        if declared.contains(name) || globals.contains(name) {
            return true;
        }
        let Some(parent) = n.parent() else {
            return true;
        };
        let skip = match parent.kind() {
            "export_specifier" => parent.child_by_field_name("alias") == Some(n),
            "import_specifier" | "labeled_statement" => true,
            "jsx_opening_element" | "jsx_self_closing_element" | "jsx_closing_element" => {
                name.first().is_some_and(u8::is_ascii_lowercase)
            }
            "unary_expression" => text(parent, src).starts_with(b"typeof"),
            _ => false,
        };
        if !skip {
            found = Some(n);
        }
        true
    });
    found
}

// ------------------------------------------------------------- S4822

fn promise_chain_in_try<'t>(try_: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let body = try_.child_by_field_name("body")?;
    try_.child_by_field_name("handler")?;
    let mut found = None;
    walk(body, &mut |n| {
        if found.is_some() || is_function_kind(n.kind()) {
            return false;
        }
        if is_then_call(n, src)
            && !n.parent().is_some_and(|p| handled_by(p, src))
            && takes_no_rejection_handler(n)
        {
            found = Some(n);
        }
        true
    });
    found
}

/// `x.then(...)`.
fn is_then_call(n: Node, src: &[u8]) -> bool {
    n.kind() == "call_expression"
        && n.child_by_field_name("function").is_some_and(|f| {
            f.kind() == "member_expression"
                && f.child_by_field_name("property")
                    .is_some_and(|p| text(p, src) == b"then")
        })
}

/// Whether the promise a `then` call returns, inside `p`, is still taken
/// care of: returned or awaited, or chained on (`.catch`, `.then`,
/// `.finally`).
fn handled_by(p: Node, src: &[u8]) -> bool {
    awaited_or_returned(p) || chained(p, src)
}

/// Whether a `return` or an `await` takes the expression `p` is in, before
/// its statement ends.
fn awaited_or_returned(p: Node) -> bool {
    let mut up = Some(p);
    while let Some(a) = up {
        if matches!(a.kind(), "return_statement" | "await_expression") {
            return true;
        }
        if matches!(a.kind(), "expression_statement" | "statement_block") {
            return false;
        }
        up = a.parent();
    }
    false
}

fn chained(p: Node, src: &[u8]) -> bool {
    p.kind() == "member_expression"
        && p.child_by_field_name("property")
            .is_some_and(|x| matches!(text(x, src), b"catch" | b"then" | b"finally"))
}

/// A `then` with fewer than two arguments: no rejection handler.
fn takes_no_rejection_handler(call: Node) -> bool {
    call.child_by_field_name("arguments")
        .is_some_and(|a| named(a).len() < 2)
}

// ------------------------------------------------------------- tests

fn is_test_call(call: Node, src: &[u8]) -> bool {
    call.child_by_field_name("function")
        .is_some_and(|f| matches!(text(f, src), b"it" | b"test" | b"specify"))
        && call.child_by_field_name("arguments").is_some_and(|a| {
            named(a)
                .iter()
                .any(|x| matches!(x.kind(), "arrow_function" | "function_expression"))
        })
}

fn test_callback<'t>(call: Node<'t>) -> Option<Node<'t>> {
    named(call.child_by_field_name("arguments")?)
        .into_iter()
        .find(|x| matches!(x.kind(), "arrow_function" | "function_expression"))
}

fn sleeps_in_a_test<'t>(call: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    if !is_test_call(call, src) {
        return None;
    }
    let body = test_callback(call)?.child_by_field_name("body")?;
    let mut found = None;
    walk(body, &mut |n| {
        if found.is_some() {
            return false;
        }
        if n.kind() == "call_expression"
            && n.child_by_field_name("function").is_some_and(|f| {
                matches!(text(f, src), b"setTimeout" | b"sleep" | b"delay" | b"wait")
            })
        {
            found = Some(n);
        }
        true
    });
    found
}

/// The text of `node` with every string and number replaced by a placeholder.
fn normalized(node: Node, src: &[u8]) -> Vec<u8> {
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    walk(node, &mut |n| {
        if matches!(n.kind(), "string" | "number" | "template_string") {
            ranges.push((n.start_byte(), n.end_byte()));
            return false;
        }
        true
    });
    let mut out = Vec::new();
    let mut at = node.start_byte();
    for (s, e) in ranges {
        out.extend_from_slice(&src[at..s]);
        out.push(b'#');
        at = e;
    }
    out.extend_from_slice(&src[at..node.end_byte()]);
    out.retain(|b| !b.is_ascii_whitespace());
    out
}

fn similar_tests<'t>(container: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let tests: Vec<Node> = named(container)
        .into_iter()
        .filter_map(|s| {
            s.named_child(0)
                .filter(|c| c.kind() == "call_expression" && is_test_call(*c, src))
        })
        .collect();
    let keys: Vec<Vec<u8>> = tests
        .iter()
        .map(|t| {
            test_callback(*t)
                .and_then(|c| c.child_by_field_name("body"))
                .map(|b| normalized(b, src))
                .unwrap_or_default()
        })
        .collect();
    (0..tests.len()).find_map(|i| {
        let same = keys.iter().filter(|k| **k == keys[i]).count();
        (keys[i].len() >= 20 && same >= 3 && !keys[..i].contains(&keys[i])).then_some(tests[i])
    })
}

fn chai_assertion_has_two_reasons(call: Node, src: &[u8]) -> bool {
    let Some(function) = call.child_by_field_name("function") else {
        return false;
    };
    let method = function
        .child_by_field_name("property")
        .map(|p| text(p, src))
        .unwrap_or_default();
    let arg_count = call
        .child_by_field_name("arguments")
        .map_or(0, |a| named(a).len());
    let two_reasons =
        (method == b"throw" && arg_count >= 1) || (method == b"property" && arg_count >= 2);
    if !two_reasons {
        return false;
    }
    let (mut negated, mut rooted_in_expect) = (false, false);
    let mut cur = function.child_by_field_name("object");
    while let Some(n) = cur {
        match n.kind() {
            "member_expression" => {
                if n.child_by_field_name("property")
                    .is_some_and(|p| text(p, src) == b"not")
                {
                    negated = true;
                }
                cur = n.child_by_field_name("object");
            }
            "call_expression" => {
                rooted_in_expect = n
                    .child_by_field_name("function")
                    .is_some_and(|f| text(f, src) == b"expect");
                break;
            }
            _ => break,
        }
    }
    negated && rooted_in_expect
}

fn assertion_outside_a_test(call: Node, src: &[u8]) -> bool {
    let root = root_node(call);
    let root_text = text(root, src);
    let looks_like_test_file = [&b"describe("[..], b"it(", b"test("]
        .iter()
        .any(|w| root_text.windows(w.len()).any(|x| x == *w));
    if !looks_like_test_file {
        return false;
    }
    // `expect` itself, at the start of `expect(x).toBe(y)`.
    if !call
        .parent()
        .is_some_and(|p| p.kind() == "member_expression")
    {
        return false;
    }
    let mut cur = call.parent();
    while let Some(p) = cur {
        if is_function_kind(p.kind()) {
            let describe_callback = p
                .parent()
                .filter(|a| a.kind() == "arguments")
                .and_then(|a| a.parent())
                .and_then(|c| c.child_by_field_name("function"))
                .is_some_and(|f| matches!(text(f, src), b"describe" | b"context" | b"suite"));
            if !describe_callback {
                return false;
            }
        }
        cur = p.parent();
    }
    true
}

// ------------------------------------------------------------- misc

fn to_string_is_missing(node: Node, src: &[u8]) -> bool {
    // `${obj}` and 'text' + obj with an object literal, or an instance of a
    // class in this file that defines no toString.
    let target = match node.kind() {
        "template_substitution" => node.named_child(0),
        "binary_expression" if operator_text(node, src) == b"+" => {
            let (l, r) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            );
            match (l, r) {
                (Some(l), Some(r)) if literal_kind(l) == Some("string") => Some(r),
                (Some(l), Some(r)) if literal_kind(r) == Some("string") => Some(l),
                _ => None,
            }
        }
        _ => None,
    };
    let Some(target) = target else {
        return false;
    };
    if literal_kind(target) == Some("object") {
        return true;
    }
    if target.kind() != "identifier" {
        return false;
    }
    let class_name = js_index::named(node, &["variable_declarator"], text(target, src), src)
        .into_iter()
        .find_map(|n| {
            n.child_by_field_name("value")
                .filter(|v| v.kind() == "new_expression")
                .and_then(|v| v.child_by_field_name("constructor"))
                .map(|c| text(c, src))
        });
    let Some(class_name) = class_name else {
        return false;
    };
    // The last class of that name decides, as a later one replaces it.
    let Some(class) = js_index::named(node, &["class_declaration"], class_name, src)
        .into_iter()
        .last()
    else {
        return false;
    };
    let has_to_string = class.child_by_field_name("body").is_some_and(|b| {
        named(b).iter().any(|m| {
            m.child_by_field_name("name")
                .is_some_and(|x| text(x, src) == b"toString")
        })
    }) || class.child_by_field_name("heritage").is_some()
        || has_token(class, "class_heritage");
    !has_to_string
}

fn wallet_phrase_is_hardcoded(string: Node, src: &[u8]) -> bool {
    let Some(parent) = string.parent() else {
        return false;
    };
    let name = match parent.kind() {
        "variable_declarator" => parent.child_by_field_name("name"),
        "pair" => parent.child_by_field_name("key"),
        _ => None,
    };
    let Some(name) = name else {
        return false;
    };
    let name = String::from_utf8_lossy(text(name, src)).to_ascii_lowercase();
    let named_like_a_phrase = [
        "mnemonic",
        "seedphrase",
        "seed_phrase",
        "recoveryphrase",
        "recovery_phrase",
        "walletphrase",
        "secretphrase",
        "secret_phrase",
    ]
    .iter()
    .any(|w| name.contains(w));
    if !named_like_a_phrase {
        return false;
    }
    let value = string_content(string, src);
    let words: Vec<&[u8]> = value
        .split(|b| *b == b' ')
        .filter(|w| !w.is_empty())
        .collect();
    [12, 15, 18, 21, 24].contains(&words.len())
        && words
            .iter()
            .all(|w| (3..=8).contains(&w.len()) && w.iter().all(u8::is_ascii_lowercase))
}

/// `(function () { ... })()`, `(() => { ... })()` or `(function () { ... }())`.
fn is_called_where_defined(function: Node) -> bool {
    if !matches!(
        function.kind(),
        "function_expression" | "function" | "arrow_function"
    ) {
        return false;
    }
    let mut callee = function;
    while let Some(p) = callee
        .parent()
        .filter(|p| p.kind() == "parenthesized_expression")
    {
        callee = p;
    }
    callee.parent().is_some_and(|c| {
        c.kind() == "call_expression" && c.child_by_field_name("function") == Some(callee)
    })
}

fn function_captures_nothing(function: Node, src: &[u8]) -> bool {
    // A named function or a const-bound arrow, declared inside another function.
    let (name_owner, func) = match function.kind() {
        "function_declaration" => (function, function),
        "variable_declarator" => {
            let Some(v) = function
                .child_by_field_name("value")
                .filter(|v| matches!(v.kind(), "arrow_function" | "function_expression"))
            else {
                return false;
            };
            (function, v)
        }
        _ => return false,
    };
    let Some(enclosing) = enclosing_function_of(name_owner) else {
        return false;
    };
    // An IIFE is there to keep its functions out of the outer scope
    // (measured on SonarQube 26.7).
    if is_called_where_defined(enclosing) {
        return false;
    }
    let uses_this = {
        let mut found = false;
        walk(func, &mut |n| {
            if matches!(n.kind(), "this" | "super")
                || (n.kind() == "identifier" && text(n, src) == b"arguments")
            {
                found = true;
            }
            !found && !(is_function_kind(n.kind()) && n.kind() != "arrow_function")
        });
        found
    };
    if uses_this {
        return false;
    }
    let own = declared_names(func, src);
    // Anything declared in any function around it counts: a function that
    // reads a component's state cannot leave the component.
    let outermost = {
        let mut top = enclosing;
        while let Some(up) = enclosing_function_of(top) {
            top = up;
        }
        top
    };
    let outer_scope: Vec<&[u8]> = {
        let all = declared_names(outermost, src);
        let inner = declared_names(func, src);
        all.into_iter().filter(|n| !inner.contains(n)).collect()
    };
    let mut free = references(func)
        .into_iter()
        .map(|r| r.node)
        .filter(|r| !own.contains(&text(*r, src)));
    let name = name_owner
        .child_by_field_name("name")
        .map(|n| text(n, src))
        .unwrap_or_default();
    !free.any(|r| {
        outer_scope.contains(&text(r, src))
            || (text(r, src) != name
                && is_declared_in_enclosing_params(enclosing, text(r, src), src))
    }) && !name.is_empty()
}

fn is_declared_in_enclosing_params(enclosing: Node, name: &[u8], src: &[u8]) -> bool {
    let mut names = Vec::new();
    if let Some(params) = enclosing.child_by_field_name("parameters") {
        for c in named(params) {
            pattern_names(c, src, &mut names);
        }
    }
    if let Some(p) = enclosing.child_by_field_name("parameter") {
        pattern_names(p, src, &mut names);
    }
    names.contains(&name)
}

// ------------------------------------------------------------- React and TypeScript

fn jsx_below(node: Node) -> bool {
    let mut found = false;
    walk(node, &mut |n| {
        if matches!(
            n.kind(),
            "jsx_element" | "jsx_self_closing_element" | "jsx_fragment"
        ) {
            found = true;
        }
        !found
    });
    found
}

fn component_name<'t, 's>(node: Node<'t>, src: &'s [u8]) -> Option<(&'s [u8], Node<'t>)> {
    let (name, func) = match node.kind() {
        "function_declaration" => (node.child_by_field_name("name")?, node),
        "variable_declarator" => (
            node.child_by_field_name("name")?,
            node.child_by_field_name("value")
                .filter(|v| matches!(v.kind(), "arrow_function" | "function_expression"))?,
        ),
        _ => return None,
    };
    let text_ = text(name, src);
    if !text_.first().is_some_and(u8::is_ascii_uppercase) || !jsx_below(func) {
        return None;
    }
    Some((text_, func))
}

fn first_parameter(func: Node) -> Option<Node> {
    func.child_by_field_name("parameters")
        .and_then(|p| named(p).into_iter().next())
        .or_else(|| func.child_by_field_name("parameter"))
}

fn props_without_prop_types(node: Node, src: &[u8]) -> bool {
    let Some((name, func)) = component_name(node, src) else {
        return false;
    };
    if first_parameter(func).is_none() {
        return false;
    }
    let root = text(root_node(node), src);
    let needle = [name, b".propTypes"].concat();
    !(root.windows(needle.len()).any(|w| w == needle.as_slice()))
        && !root.windows(11).any(|w| w == b"propTypes =")
}

fn type_members<'t>(type_node: Node<'t>) -> Vec<Node<'t>> {
    match type_node.kind() {
        "interface_declaration" => type_node
            .child_by_field_name("body")
            .map(named)
            .unwrap_or_default(),
        "type_alias_declaration" => type_node
            .child_by_field_name("value")
            .filter(|v| v.kind() == "object_type")
            .map(named)
            .unwrap_or_default(),
        "object_type" => named(type_node),
        _ => Vec::new(),
    }
}

fn props_type_in_file<'t>(root: Node<'t>, name: &[u8], src: &[u8]) -> Option<Node<'t>> {
    js_index::named(
        root,
        &["interface_declaration", "type_alias_declaration"],
        name,
        src,
    )
    .into_iter()
    .next()
}

fn props_are_writable<'t>(node: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let (_, func) = component_name(node, src)?;
    let param = first_parameter(func)?;
    let annotation = param.child_by_field_name("type")?;
    let ty = annotation.named_child(0)?;
    let members = match ty.kind() {
        "object_type" => type_members(ty),
        "type_identifier" => type_members(props_type_in_file(root_node(node), text(ty, src), src)?),
        _ => return None,
    };
    members
        .into_iter()
        .find(|m| m.kind() == "property_signature" && !has_token(*m, "readonly"))
        .map(|_| param)
}

/// Each member of a component's props type it never reads: destructured in
/// its parameter, or read from a `props` parameter in its body (measured on
/// SonarQube 26.7).
fn declares_unused_props<'t>(node: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let Some((_, func)) = component_name(node, src) else {
        return Vec::new();
    };
    let Some(param) = first_parameter(func) else {
        return Vec::new();
    };
    let Some(ty) = param
        .child_by_field_name("type")
        .and_then(|t| t.named_child(0))
        .filter(|t| t.kind() == "type_identifier")
    else {
        return Vec::new();
    };
    let Some(declaration) = props_type_in_file(root_node(node), text(ty, src), src) else {
        return Vec::new();
    };
    let Some(keys) = param
        .child_by_field_name("pattern")
        .and_then(|pattern| props_read(func, pattern, src))
    else {
        return Vec::new();
    };
    // A name the body destructures from something else counts as the prop's
    // use too (SonarCloud, on Prowlarr: `const { sortKey } = useSelector(...)`).
    let destructured = destructured_names(func, src);
    type_members(declaration)
        .into_iter()
        .filter(|m| {
            m.kind() == "property_signature"
                && m.child_by_field_name("name").is_some_and(|n| {
                    let n = text(n, src);
                    !keys.contains(&n) && !destructured.contains(&n)
                })
        })
        .collect()
}

/// The props a component's first parameter takes: destructured
/// (`{ a, b }`), or, for `props: P`, what the body reads of it. `None`
/// when it may use any of them: a rest element, the props object used
/// whole, or another pattern.
fn props_read<'s>(func: Node, pattern: Node, src: &'s [u8]) -> Option<Vec<&'s [u8]>> {
    let mut keys: Vec<&[u8]> = Vec::new();
    match pattern.kind() {
        "object_pattern" => collect_pattern_keys(pattern, src, &mut keys).then_some(keys),
        "identifier" => {
            let name = text(pattern, src);
            let body = func.child_by_field_name("body")?;
            let mut whole = false;
            walk(body, &mut |n| {
                if n.kind() == "identifier" && text(n, src) == name {
                    whole = !note_prop_read(n, src, &mut keys);
                }
                !whole
            });
            (!whole).then_some(keys)
        }
        _ => None,
    }
}

/// Notes what a use of the props parameter reads: `props.a`, or
/// `const { a } = props`. False when it may read any prop.
fn note_prop_read<'s>(n: Node, src: &'s [u8], keys: &mut Vec<&'s [u8]>) -> bool {
    match n.parent() {
        Some(p)
            if p.kind() == "member_expression" && p.child_by_field_name("object") == Some(n) =>
        {
            keys.extend(p.child_by_field_name("property").map(|k| text(k, src)));
            true
        }
        Some(p)
            if p.kind() == "variable_declarator"
                && p.child_by_field_name("value") == Some(n)
                && p.child_by_field_name("name")
                    .is_some_and(|x| x.kind() == "object_pattern") =>
        {
            p.child_by_field_name("name")
                .is_none_or(|x| collect_pattern_keys(x, src, keys))
        }
        _ => false,
    }
}

/// The keys an object pattern takes; false when a rest takes the others.
fn collect_pattern_keys<'s>(pattern: Node, src: &'s [u8], keys: &mut Vec<&'s [u8]>) -> bool {
    for c in named(pattern) {
        match c.kind() {
            "pair_pattern" => keys.extend(c.child_by_field_name("key").map(|k| text(k, src))),
            "shorthand_property_identifier_pattern" | "object_assignment_pattern" => {
                keys.push(text(c.child_by_field_name("left").unwrap_or(c), src));
            }
            "rest_pattern" => return false,
            _ => {}
        }
    }
    true
}

/// Every name the function's body destructures, from anything.
fn destructured_names<'s>(func: Node, src: &'s [u8]) -> Vec<&'s [u8]> {
    let mut destructured: Vec<&[u8]> = Vec::new();
    if let Some(body) = func.child_by_field_name("body") {
        walk(body, &mut |n| {
            if n.kind() == "shorthand_property_identifier_pattern" {
                destructured.push(text(n, src));
            }
            true
        });
    }
    destructured
}

/// Each default of a prop its propTypes mark required, at the default
/// (measured on SonarQube 26.7).
fn defaults_of_required_props<'t>(program: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let props = component_props(program, src);
    props
        .defaults
        .into_iter()
        .flat_map(|(component, pairs)| {
            let keys = keys_of(&props.required, &component);
            // A default no propTypes declares at all, when the component has
            // propTypes (measured on SonarQube 26.7).
            let known: Option<Vec<&[u8]>> = props
                .declared
                .iter()
                .any(|(c, _)| *c == component)
                .then(|| keys_of(&props.declared, &component));
            pairs.into_iter().filter(move |p| {
                p.child_by_field_name("key").is_some_and(|k| {
                    let k = text(k, src);
                    keys.contains(&k)
                        || known
                            .as_ref()
                            .is_some_and(|d| !d.contains(&k) && !d.contains(&&b"*"[..]))
                })
            })
        })
        .collect()
}

/// What `Component.propTypes = {...}` and `Component.defaultProps = {...}`
/// say, by component: the required keys, every key declared (`*` for a
/// spread, which may declare any), and the defaults' pairs.
struct ComponentProps<'t, 's> {
    required: Vec<(Vec<u8>, Vec<&'s [u8]>)>,
    declared: Vec<(Vec<u8>, Vec<&'s [u8]>)>,
    defaults: Vec<(Vec<u8>, Vec<Node<'t>>)>,
}

fn component_props<'t, 's>(program: Node<'t>, src: &'s [u8]) -> ComponentProps<'t, 's> {
    let mut props = ComponentProps {
        required: Vec::new(),
        declared: Vec::new(),
        defaults: Vec::new(),
    };
    walk(program, &mut |n| {
        let Some((obj, prop, right)) = component_object_assignment(n) else {
            return true;
        };
        let component = text(obj, src).to_vec();
        match text(prop, src) {
            b"propTypes" => {
                props
                    .declared
                    .push((component.clone(), declared_keys(right, src)));
                if named(right).iter().any(|p| p.kind() == "spread_element") {
                    props.declared.push((component.clone(), vec![b"*"]));
                }
                props.required.push((component, required_keys(right, src)));
            }
            b"defaultProps" => props.defaults.push((component, pairs_of(right))),
            _ => {}
        }
        true
    });
    props
}

/// `object.property = { ... }`: the object, the property and the literal.
fn component_object_assignment(n: Node) -> Option<(Node, Node, Node)> {
    if n.kind() != "assignment_expression" {
        return None;
    }
    let left = n.child_by_field_name("left")?;
    let right = n.child_by_field_name("right")?;
    if left.kind() != "member_expression" || right.kind() != "object" {
        return None;
    }
    Some((
        left.child_by_field_name("object")?,
        left.child_by_field_name("property")?,
        right,
    ))
}

fn pairs_of(object: Node) -> Vec<Node> {
    named(object)
        .into_iter()
        .filter(|p| p.kind() == "pair")
        .collect()
}

/// An object literal's keys: its pairs' and its shorthand properties.
fn declared_keys<'s>(object: Node, src: &'s [u8]) -> Vec<&'s [u8]> {
    named(object)
        .into_iter()
        .filter_map(|p| match p.kind() {
            "pair" => p.child_by_field_name("key").map(|k| text(k, src)),
            "shorthand_property_identifier" => Some(text(p, src)),
            _ => None,
        })
        .collect()
}

/// The keys whose propType ends in `.isRequired`.
fn required_keys<'s>(object: Node, src: &'s [u8]) -> Vec<&'s [u8]> {
    pairs_of(object)
        .iter()
        .filter(|p| {
            p.child_by_field_name("value")
                .is_some_and(|v| text(v, src).ends_with(b".isRequired"))
        })
        .filter_map(|p| p.child_by_field_name("key"))
        .map(|k| text(k, src))
        .collect()
}

/// Every key the list holds for `component`.
fn keys_of<'s>(list: &[(Vec<u8>, Vec<&'s [u8]>)], component: &[u8]) -> Vec<&'s [u8]> {
    list.iter()
        .filter(|(c, _)| c == component)
        .flat_map(|(_, k)| k.iter().copied())
        .collect()
}

fn jsx_attribute_text<'t>(opening: Node<'t>, name: &str, src: &'t [u8]) -> Option<&'t [u8]> {
    let attr = attribute(opening, name, src)?;
    static_value(attr, src)
}

fn cell_references_a_missing_header(element: Node, src: &[u8]) -> bool {
    let Some(opening) = opening_tag(element) else {
        return false;
    };
    if !matches!(tag_name(opening, src), Some(b"td" | b"th")) {
        return false;
    }
    let Some(headers) = jsx_attribute_text(opening, "headers", src) else {
        return false;
    };
    let ids: Vec<&[u8]> = headers
        .split(|b| b.is_ascii_whitespace())
        .filter(|w| !w.is_empty())
        .collect();
    let root = root_node(element);
    ids.iter().any(|id| {
        let mut found = false;
        walk(root, &mut |n| {
            if !found && n.kind() == "jsx_attribute" {
                let is_id = n.named_child(0).is_some_and(|k| text(k, src) == b"id");
                if is_id && static_value(n, src) == Some(*id) {
                    found = true;
                }
            }
            !found
        });
        !found
    })
}

const GLOBAL_ARIA: &[&str] = &[
    "atomic",
    "busy",
    "controls",
    "current",
    "describedby",
    "details",
    "disabled",
    "dropeffect",
    "errormessage",
    "flowto",
    "grabbed",
    "haspopup",
    "hidden",
    "invalid",
    "keyshortcuts",
    "label",
    "labelledby",
    "live",
    "owns",
    "relevant",
    "roledescription",
];

/// Role-specific attributes: (attribute, roles that support it).
const ARIA_SPECIFIC: &[(&str, &[&str])] = &[
    (
        "checked",
        &[
            "checkbox",
            "menuitemcheckbox",
            "menuitemradio",
            "option",
            "radio",
            "switch",
            "treeitem",
        ],
    ),
    ("pressed", &["button"]),
    (
        "selected",
        &[
            "gridcell",
            "option",
            "row",
            "tab",
            "columnheader",
            "rowheader",
            "treeitem",
            "cell",
        ],
    ),
    ("level", &["heading", "listitem", "row", "treeitem"]),
    ("modal", &["dialog", "alertdialog"]),
    ("multiline", &["textbox"]),
    (
        "multiselectable",
        &["grid", "listbox", "tablist", "tree", "treegrid"],
    ),
    ("placeholder", &["textbox", "searchbox"]),
    ("sort", &["columnheader", "rowheader"]),
    (
        "valuenow",
        &[
            "meter",
            "progressbar",
            "scrollbar",
            "separator",
            "slider",
            "spinbutton",
        ],
    ),
    (
        "valuemin",
        &[
            "meter",
            "progressbar",
            "scrollbar",
            "separator",
            "slider",
            "spinbutton",
        ],
    ),
    (
        "valuemax",
        &[
            "meter",
            "progressbar",
            "scrollbar",
            "separator",
            "slider",
            "spinbutton",
        ],
    ),
    (
        "valuetext",
        &[
            "meter",
            "progressbar",
            "scrollbar",
            "separator",
            "slider",
            "spinbutton",
        ],
    ),
];

fn aria_attribute_is_unsupported_by_role(opening: Node, src: &[u8]) -> bool {
    let Some(role) = jsx_attribute_text(opening, "role", src) else {
        return false;
    };
    let role = String::from_utf8_lossy(role).into_owned();
    if !ARIA_SPECIFIC
        .iter()
        .any(|(_, roles)| roles.contains(&role.as_str()))
        && ![
            "presentation",
            "none",
            "link",
            "img",
            "navigation",
            "main",
            "banner",
            "article",
            "region",
            "form",
            "search",
            "contentinfo",
            "complementary",
            "list",
            "listitem",
            "status",
            "alert",
            "tooltip",
            "menu",
            "menubar",
            "toolbar",
            "tabpanel",
            "group",
        ]
        .contains(&role.as_str())
    {
        return false;
    }
    attributes(opening).into_iter().any(|a| {
        let Some(name) = a
            .named_child(0)
            .filter(|n| n.kind() == "property_identifier")
        else {
            return false;
        };
        let name = String::from_utf8_lossy(text(name, src)).into_owned();
        let Some(short) = name.strip_prefix("aria-") else {
            return false;
        };
        if GLOBAL_ARIA.contains(&short) {
            return false;
        }
        ARIA_SPECIFIC
            .iter()
            .find(|(attr, _)| *attr == short)
            .is_some_and(|(_, roles)| !roles.contains(&role.as_str()))
    })
}

fn is_aria_role_misuse(attr: Node, src: &[u8]) -> bool {
    // Reported on the opening tag, found from its role attribute.
    attr.parent()
        .is_some_and(|opening| aria_attribute_is_unsupported_by_role(opening, src))
        && attr.named_child(0).is_some_and(|n| text(n, src) == b"role")
}

fn default_type_argument_is_redundant(generic: Node, src: &[u8]) -> bool {
    let (Some(name), Some(args)) = (
        generic.child_by_field_name("name"),
        generic.child_by_field_name("type_arguments"),
    ) else {
        return false;
    };
    let declaration = js_index::named(
        generic,
        &[
            "interface_declaration",
            "type_alias_declaration",
            "class_declaration",
        ],
        text(name, src),
        src,
    )
    .into_iter()
    .next();
    let Some(params) = declaration.and_then(|d| d.child_by_field_name("type_parameters")) else {
        return false;
    };
    let defaults: Vec<Option<Vec<u8>>> = named(params)
        .into_iter()
        .map(|p| {
            p.child_by_field_name("value").map(|v| {
                let t = text(v, src);
                String::from_utf8_lossy(t)
                    .trim_start_matches('=')
                    .trim()
                    .as_bytes()
                    .to_vec()
            })
        })
        .collect();
    let given = named(args);
    given.last().is_some_and(|last| {
        let i = given.len() - 1;
        defaults
            .get(i)
            .and_then(|d| d.as_ref())
            .is_some_and(|d| d.as_slice() == text(*last, src))
    })
}

fn union_alias_is_repeated(union: Node, src: &[u8]) -> bool {
    if union
        .parent()
        .is_some_and(|p| matches!(p.kind(), "union_type" | "type_alias_declaration"))
    {
        return false;
    }
    fn count(n: Node) -> usize {
        if n.kind() == "union_type" {
            named(n).into_iter().map(count).sum()
        } else {
            1
        }
    }
    if count(union) < 3 {
        return false;
    }
    let squeezed = |n: Node| -> Vec<u8> {
        text(n, src)
            .iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .collect()
    };
    // Every outermost union in the file, by its text without whitespace:
    // how many, and where the first starts. Found once per file.
    let unions = js_index::memo(src, ("outermost_unions", b""), || {
        let mut unions: std::collections::HashMap<Vec<u8>, (usize, usize)> =
            std::collections::HashMap::new();
        walk_with_ancestors(root_node(union), &mut |n, ancestors| {
            if n.kind() == "union_type"
                && !ancestors
                    .last()
                    .is_some_and(|p| matches!(p.kind(), "union_type" | "type_alias_declaration"))
            {
                unions.entry(squeezed(n)).or_insert((0, n.start_byte())).0 += 1;
            }
            true
        });
        unions
    });
    unions
        .get(&squeezed(union))
        .is_some_and(|&(seen, first)| seen >= 2 && first == union.start_byte())
}

fn cast_changes_nothing(node: Node, src: &[u8]) -> bool {
    match node.kind() {
        "as_expression" => {
            let (Some(value), Some(ty)) = (node.named_child(0), node.named_child(1)) else {
                return false;
            };
            matches!(
                (literal_kind(value), text(ty, src)),
                (Some("string"), b"string")
                    | (Some("number"), b"number")
                    | (Some("boolean"), b"boolean")
            )
        }
        "non_null_expression" => node.named_child(0).is_some_and(|e| {
            matches!(
                e.kind(),
                "this"
                    | "string"
                    | "number"
                    | "template_string"
                    | "array"
                    | "object"
                    | "new_expression"
                    | "true"
                    | "false"
            )
        }),
        _ => false,
    }
}

/// Whether `id` is only tested for truthiness, given its parent and
/// grandparent (from `references`, or asked for once).
fn is_truthiness_test(id: Ref) -> bool {
    let Some(p) = id.parent else {
        return false;
    };
    match p.kind() {
        "unary_expression" => text_starts_with_not(p),
        "parenthesized_expression" => id.grandparent.is_some_and(|g| {
            matches!(
                g.kind(),
                "if_statement" | "while_statement" | "do_statement"
            )
        }),
        "ternary_expression" => p.child_by_field_name("condition") == Some(id.node),
        // `a && b` tests `a`; it yields `b`, so `b` is tested only when the
        // whole expression is, as in `if (a && b)`.
        "binary_expression" => {
            p.child_by_field_name("operator")
                .is_some_and(|o| matches!(o.kind(), "&&" | "||"))
                && (p.child_by_field_name("left") == Some(id.node)
                    || is_truthiness_test(Ref {
                        node: p,
                        parent: id.grandparent,
                        grandparent: id.great_grandparent,
                        great_grandparent: None,
                    }))
        }
        _ => false,
    }
}

fn text_starts_with_not(unary: Node) -> bool {
    unary
        .child_by_field_name("operator")
        .is_some_and(|o| o.kind() == "!")
}

fn find_result_only_tested(call: Node, src: &[u8]) -> bool {
    let Some(parent) = call.parent() else {
        return false;
    };
    // `if (items.find(...))` and `!items.find(...)`.
    let grandparent = parent.parent();
    if is_truthiness_test(Ref {
        node: call,
        parent: Some(parent),
        grandparent,
        great_grandparent: grandparent.and_then(|g| g.parent()),
    }) {
        return true;
    }
    // `const hit = items.find(...)` where every later use asks only if it exists.
    if parent.kind() != "variable_declarator" || parent.child_by_field_name("value") != Some(call) {
        return false;
    }
    let Some(name) = parent
        .child_by_field_name("name")
        .filter(|n| n.kind() == "identifier")
    else {
        return false;
    };
    let Some(scope) = enclosing_function_of(parent) else {
        return false;
    };
    let uses: Vec<Ref> = references(scope)
        .into_iter()
        .filter(|r| text(r.node, src) == text(name, src) && r.node != name)
        .collect();
    !uses.is_empty() && uses.iter().all(|u| is_truthiness_test(*u))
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
        let file = analyze(
            "t",
            Lang::JavaScript,
            src,
            None,
            &rules,
            &cfg,
            far_deadline(),
        )
        .unwrap();
        file.issues
            .iter()
            .filter(|i| i.rule == rule)
            .map(|i| i.line)
            .collect()
    }

    #[test]
    fn a_value_compared_to_itself_token_for_token() {
        let src = "if (x === x) {}\nif (a.b !== a .b) {}\nif (x === y) {}\nif (f() == f()) {}\nif ('a b' === 'a  b') {}\nif (a[0] >= a[1]) {}\nif (x /* now */ < x) {}\nif (x + 1 === x + 1) {}";
        assert_eq!(flagged("js/self-compare", src), [1, 2, 4, 7, 8]);
        // Not a comparison: no report.
        assert!(flagged("js/self-compare", "const y = x + x;\nconst z = x && x;").is_empty());
    }

    #[test]
    fn find_on_the_right_of_and_is_its_value() {
        let src = "function f(key, items) {\n  const d = key && items.find((x) => x.key === key);\n  if (d) return d.name;\n  if (key && items.find((x) => x.ok)) return 1;\n  return ok || items.find((x) => x.ok);\n}";
        assert_eq!(flagged("js/find-for-existence", src), [4]);
    }

    /// A trivial starting value isn't a dead store; the first real write to
    /// a variable never read is, where it happens.
    #[test]
    fn unused_assignment_skips_trivial_starting_values() {
        let src = "function f(o, s) {\n  let a = null;\n  if (s) {\n    a = s.x;\n  }\n  const { b = false, c } = o;\n  let d = 0;\n  d = 1;\n  return c;\n}";
        assert_eq!(flagged("js/unused-assignment", src), [4]);
        let destructured = "function g(o) {\n  const { b, c } = o;\n  return c;\n}";
        assert_eq!(flagged("js/unused-assignment", destructured), [2]);
        let declared = "function h(s) {\n  let x;\n  x = s.y;\n}";
        assert_eq!(flagged("js/unused-assignment", declared), [3]);
    }

    /// A deprecated member of a module or global object is reported where
    /// it's used, not only where it's called.
    #[test]
    fn deprecated_members_referred_to() {
        let src = "function copy(t) {\n  if (typeof document.execCommand !== 'function') return false;\n  return document.execCommand('copy');\n}\nconst s = x.substr;";
        assert_eq!(flagged("js/deprecated-api", src), [2, 3]);
    }

    /// A test that puts a double in a deprecated API's place, to test the
    /// code that falls back to it, doesn't use it.
    #[test]
    fn deprecated_member_assigned_to_is_not_used() {
        let src = "document.execCommand = () => false;\nconst ok = document.execCommand('copy');";
        assert_eq!(flagged("js/deprecated-api", src), [2]);
    }

    /// Each issue names what replaces the API it found.
    #[test]
    fn deprecated_api_names_its_replacement() {
        let src = "typeof document.execCommand;\n\
            fs.exists(p, cb);\n\
            'abc'.substr(1, 2);\n\
            d.getYear();\n\
            escape(s);\n\
            /** @deprecated use g */\n\
            function f() {}\n\
            f();";
        let cfg = Config::default();
        let rules = RuleSet::new(&cfg.rules).unwrap();
        let file = analyze(
            "t",
            Lang::JavaScript,
            src,
            None,
            &rules,
            &cfg,
            far_deadline(),
        )
        .unwrap();
        let messages: Vec<_> = file
            .issues
            .iter()
            .filter(|i| i.rule == "js/deprecated-api")
            .map(|i| (i.line, i.message.as_str()))
            .collect();
        assert_eq!(
            messages,
            [
                (
                    1,
                    "document.execCommand is deprecated: use navigator.clipboard to copy and paste."
                ),
                (2, "fs.exists is deprecated: use fs.access or fs.stat."),
                (3, "substr is deprecated: use slice or substring."),
                (4, "getYear is deprecated: use getFullYear."),
                (5, "escape is deprecated: use encodeURIComponent."),
                (
                    8,
                    "f is marked @deprecated: use what its comment says replaces it."
                ),
            ]
        );
    }

    /// document.write, writeln and all are deprecated in the DOM's types
    /// (measured on SonarQube 26.7).
    #[test]
    fn deprecated_document_members() {
        let src = "document.write('x');\ndocument.writeln('y');\nconst a = document.all;";
        assert_eq!(flagged("js/deprecated-api", src), [1, 2, 3]);
    }

    /// An IIFE keeps its functions out of the outer scope (measured on
    /// SonarQube 26.7).
    #[test]
    fn functions_in_an_iife_stay() {
        let iife = "(function () {\n  window.go = function () { return ok(); };\n  function ok() {\n    return !!lib.get('w');\n  }\n})();";
        assert!(flagged("js/function-can-move-up", iife).is_empty());
        let named = "function setup() {\n  window.go = function () { return ok(); };\n  function ok() {\n    return !!lib.get('w');\n  }\n}";
        assert_eq!(flagged("js/function-can-move-up", named), [3]);
    }

    /// Measured on SonarQube 26.7: the last value given to a local that
    /// nothing reads after, an empty string too; not in a loop, and not
    /// for a name a closure uses.
    #[test]
    fn last_write_nothing_reads() {
        let src =
            "function g(f) {\n  var d = list();\n  var p = f(d[0]);\n  d = '';\n  return p;\n}";
        assert_eq!(flagged("js/unused-assignment", src), [4]);
        let looped = "function g(f) {\n  var d = list();\n  for (const x of f) {\n    use(d);\n    d = x;\n  }\n}";
        assert!(flagged("js/unused-assignment", looped).is_empty());
        let read = "function g(f) {\n  var d = list();\n  use(d);\n  d = f();\n  return d;\n}";
        assert!(flagged("js/unused-assignment", read).is_empty());
        let captured = "function g(f) {\n  var d = list();\n  use(d);\n  const h = () => d;\n  d = f();\n  return h;\n}";
        assert!(flagged("js/unused-assignment", captured).is_empty());
    }
}
