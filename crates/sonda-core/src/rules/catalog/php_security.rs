//! PHP security rules (ADR-0032): what the file's own text shows, with no
//! types and no flow. A function is matched by its name, which PHP reads
//! without regard to case; a rule that needs a value to be one a client
//! chose waits for taint analysis.

use super::php::{arguments, function_name, text_of, visit};
use super::prelude::*;
use crate::lang::PHP;

pub(super) static RULES: &[Rule] = &[
    Rule {
        id: "php/include-from-request",
        name: "Files to include should not be named by a request's values",
        description: "`include $_GET['page']` runs whatever file the client names, including one it uploaded, \
                      or a remote one when `allow_url_include` is on. Choose from a fixed list.",
        message: "Don't include a file named by the request.",
        category: Vulnerability,
        severity: Blocker,
        effort_minutes: 30,
        sonar: &[],
        check: Check::Query {
            langs: PHP,
            query: "[(include_expression) (include_once_expression) (require_expression) (require_once_expression)] @match",
            filter: Some(Keep(includes_a_request_value)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\ninclude $_GET['page'] . '.php';\n",
            good: "<?php\n$pages = ['home', 'about'];\n$page = in_array($_GET['page'], $pages, true) ? $_GET['page'] : 'home';\ninclude __DIR__ . '/' . $page . '.php';\n",
        }),
    },
    Rule {
        id: "php/command-execution",
        name: "OS commands should not be built from values",
        description: "`system`, `exec`, `shell_exec`, `passthru`, `popen`, `proc_open` and backticks run a \
                      command line, so any part of it that isn't fixed can add commands. Pass the value through \
                      `escapeshellarg`, or run the program with an argument array (`proc_open`).",
        message: "Don't build this command from values; use `escapeshellarg`.",
        category: Vulnerability,
        severity: Blocker,
        effort_minutes: 30,
        sonar: &[],
        check: Check::Query {
            langs: PHP,
            query: "[(function_call_expression function: (_)) (shell_command_expression)] @match",
            filter: Some(Keep(runs_a_built_command)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction ping($host) {\n    return shell_exec('ping -c 1 ' . $host);\n}\n",
            good: "<?php\nfunction ping($host) {\n    return shell_exec('ping -c 1 ' . escapeshellarg($host));\n}\n",
        }),
    },
    Rule {
        id: "php/unserialize",
        name: "\"unserialize\" should not be called on values the program doesn't control",
        description: "`unserialize` builds objects of any class the text names, and their magic methods run: \
                      a crafted string can run code. Use `json_decode`, or pass `['allowed_classes' => false]`.",
        message: "Use `json_decode`, or restrict `allowed_classes`.",
        category: Vulnerability,
        severity: Critical,
        effort_minutes: 20,
        sonar: &[],
        check: Check::Query {
            langs: PHP,
            query: "(function_call_expression function: (_)) @match",
            filter: Some(Keep(unserializes_freely)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction load($data) {\n    return unserialize($data);\n}\n",
            good: "<?php\nfunction load($data) {\n    return unserialize($data, ['allowed_classes' => false]);\n}\n",
        }),
    },
    Rule {
        id: "php/extract-request",
        name: "Request values should not become variables",
        description: "`extract($_POST)` and `parse_str($query)` with no result array turn every key a client \
                      sends into a variable, overwriting the program's own (`register_globals` by another name).",
        message: "Read the values you need by name; don't import them all.",
        category: Vulnerability,
        severity: Critical,
        effort_minutes: 20,
        sonar: &[],
        check: Check::Query {
            langs: PHP,
            query: "(function_call_expression function: (_)) @match",
            filter: Some(Keep(imports_request_variables)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction page() {\n    extract($_POST);\n}\n",
            good: "<?php\nfunction page() {\n    $name = $_POST['name'] ?? '';\n    return $name;\n}\n",
        }),
    },
    Rule {
        id: "php/phpinfo",
        name: "\"phpinfo\" should not be left in the code",
        description: "`phpinfo()` prints the PHP version, its modules, paths and environment variables: what an \
                      attacker needs to pick an exploit.",
        message: "Remove this call to `phpinfo`.",
        category: Vulnerability,
        severity: Major,
        effort_minutes: 2,
        sonar: &[],
        check: Check::Query {
            langs: PHP,
            query: "(function_call_expression function: (_)) @match",
            filter: Some(Keep(prints_the_configuration)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nphpinfo();\n",
            good: "<?php\necho 'ok';\n",
        }),
    },
];

// ---------------------------------------------------------------- helpers

fn is_literal(n: Node) -> bool {
    matches!(
        n.kind(),
        "string" | "integer" | "float" | "boolean" | "null"
    )
}

/// The superglobals a client fills.
const REQUEST_ARRAYS: &[&str] = &["$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_FILES"];

fn mentions_request(n: Node, src: &[u8]) -> bool {
    let mut found = false;
    visit(n, &mut |c| {
        found |= c.kind() == "variable_name" && REQUEST_ARRAYS.contains(&text_of(c, src));
    });
    found
}

/// Whether the value of `n` can differ from one run to the next: it reads a
/// variable or calls something, except what makes a value safe for where it
/// goes (`safe` names the functions that do) or a number.
fn is_dynamic(n: Node, src: &[u8], safe: &[&str]) -> bool {
    match n.kind() {
        // A property (`$wpdb->posts`, `$this->table`) is the program's own: a
        // table name, say. A variable and an element (`$_GET['id']`) can be a
        // client's.
        "variable_name" | "subscript_expression" => true,
        "member_access_expression" | "scoped_property_access_expression" => false,
        "function_call_expression" => {
            !function_name(n, src).is_some_and(|f| safe.contains(&f.as_str()))
        }
        "member_call_expression" | "scoped_call_expression" => {
            let name = n
                .child_by_field_name("name")
                .map_or("", |x| text_of(x, src))
                .to_ascii_lowercase();
            !safe.contains(&name.as_str())
        }
        "cast_expression" => !n.child_by_field_name("type").is_some_and(|t| {
            matches!(
                text_of(t, src),
                "int" | "integer" | "float" | "double" | "bool" | "boolean"
            )
        }),
        _ => {
            let mut c = n.walk();
            n.named_children(&mut c).any(|k| is_dynamic(k, src, safe))
        }
    }
}

// ---------------------------------------------------------------- filters

fn includes_a_request_value(n: Node, src: &[u8]) -> bool {
    mentions_request(n, src)
}

const SHELL_FUNCTIONS: &[&str] = &[
    "system",
    "exec",
    "shell_exec",
    "passthru",
    "popen",
    "proc_open",
    "pcntl_exec",
    "expect_popen",
];

const SHELL_SAFE: &[&str] = &["escapeshellarg", "escapeshellcmd", "intval", "floatval"];

fn runs_a_built_command(n: Node, src: &[u8]) -> bool {
    if n.kind() == "shell_command_expression" {
        return is_dynamic(n, src, SHELL_SAFE);
    }
    function_name(n, src).is_some_and(|f| SHELL_FUNCTIONS.contains(&f.as_str()))
        && arguments(n)
            .first()
            .is_some_and(|a| is_dynamic(*a, src, SHELL_SAFE))
}

fn unserializes_freely(call: Node, src: &[u8]) -> bool {
    function_name(call, src).is_some_and(|f| f == "unserialize")
        && arguments(call).first().is_some_and(|a| !is_literal(*a))
        && !text_of(call, src).contains("allowed_classes")
}

fn imports_request_variables(call: Node, src: &[u8]) -> bool {
    let Some(name) = function_name(call, src) else {
        return false;
    };
    let args = arguments(call);
    match name.as_str() {
        "extract" => args.first().is_some_and(|a| mentions_request(*a, src)),
        "parse_str" => args.len() == 1,
        "import_request_variables" => true,
        _ => false,
    }
}

fn prints_the_configuration(call: Node, src: &[u8]) -> bool {
    function_name(call, src).is_some_and(|f| matches!(f.as_str(), "phpinfo" | "phpcredits"))
}

#[cfg(test)]
mod tests {
    use crate::analysis::tests::flagged_php as flagged;

    #[test]
    fn a_command_is_built_unless_its_value_is_escaped() {
        let src = "function f($host) {\n    shell_exec('ping ' . $host);\n    shell_exec('ping ' . escapeshellarg($host));\n    system('uptime');\n    $x = `ls $host`;\n    $y = `ls`;\n}\n";
        assert_eq!(flagged("php/command-execution", src), [2, 5]);
    }

    #[test]
    fn unserialize_and_extract_and_parse_str() {
        let src = "function f($d, $q) {\n    unserialize($d);\n    unserialize($d, ['allowed_classes' => false]);\n    unserialize('a:0:{}');\n    extract($_POST);\n    extract($local);\n    parse_str($q);\n    parse_str($q, $out);\n}\n";
        assert_eq!(flagged("php/unserialize", src), [2]);
        assert_eq!(flagged("php/extract-request", src), [5, 7]);
    }
}
