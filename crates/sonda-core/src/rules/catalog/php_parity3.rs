//! PHP rules of SonarQube's PHP analyzer, batch 3
//! ([ADR-0039](../../../../../docs/adr/0039-php-parity-3.md)): unused
//! private members, dead stores, exceptions and their hierarchy, calls to
//! the file's own functions, and the layout of braces and indentation.
//! Each behavior was settled on SonarQube 26.7, on probe files and on real
//! projects.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use super::php::arguments;
use super::php_liveness::{Block, analyze, parameter_names, sequence};
use super::php_parity::SUPERGLOBALS;
use super::php_parity2::{
    children, file_names, global_class, lower_name, method_name, methods, modifiers, own_nodes,
    root_of,
};
use super::prelude::*;
use super::slang_rules::{plain_string, statements, tokens, unparen, visit_named, walk};
use super::{js_index, text_of};
use crate::lang::PHP;

pub(super) static RULES: &[Rule] = &[
    Rule {
        id: "php/catch-non-throwable",
        name: "Only \"Throwable\" types should be caught",
        description: "A `catch` of a class that doesn't implement `Throwable` catches nothing: only throwables are \
                      thrown. Known for the classes the file declares.",
        message: "Catch a class that implements `Throwable`.",
        category: Bug,
        severity: Blocker,
        effort_minutes: 5,
        sonar: &[exact("S5708")],
        check: Check::Query {
            langs: PHP,
            query: "(catch_clause) @match",
            filter: Some(FindAll(non_throwable_catches)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nclass Failure {}\nfunction f() {\n    try {\n        g();\n    } catch (Failure $e) {\n        h();\n    }\n}\n",
            good: "<?php\nclass Failure extends Exception {}\nfunction f() {\n    try {\n        g();\n    } catch (Failure $e) {\n        h();\n    }\n}\n",
        }),
    },
    Rule {
        id: "php/constant-condition",
        name: "Conditions should not be constant",
        description: "A literal, an array, a `new` or a closure tested as a condition is always true, or always \
                      false: the test, or the code it guards, is a mistake.",
        message: "This condition is always the same: replace it.",
        category: CodeSmell,
        severity: Critical,
        effort_minutes: 10,
        sonar: &[exact("S5797")],
        check: Check::Query {
            langs: PHP,
            query: "[(if_statement) (else_if_clause) (binary_expression) (unary_op_expression) \
                     (conditional_expression)] @match",
            filter: Some(FindAll(constant_conditions)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($a) {\n    if ($a && 1) {\n        g();\n    }\n}\n",
            good: "<?php\nfunction f($a) {\n    if ($a) {\n        g();\n    }\n}\n",
        }),
    },
    Rule {
        id: "php/constant-redefined",
        name: "Constants should not be redefined",
        description: "`define()` of a constant already defined in the same code fails with a warning, and the \
                      constant keeps its first value.",
        message: "This constant is already defined above: don't define it again.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 5,
        sonar: &[exact("S6344")],
        check: Check::Query {
            langs: PHP,
            query: "[(program) (function_definition) (method_declaration)] @match",
            filter: Some(FindAll(redefined_constants)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\ndefine('LIMIT', 10);\ndefine('LIMIT', 20);\n",
            good: "<?php\ndefine('LIMIT', 10);\ndefine('MAX', 20);\n",
        }),
    },
    Rule {
        id: "php/count-compared-to-zero",
        name: "Collection sizes comparisons should make sense",
        description: "`count()` is never negative: `count($a) < 0` is always false, and `count($a) >= 0` always \
                      true.",
        message: "A count is never negative: this comparison always gives the same result.",
        category: Bug,
        severity: Major,
        effort_minutes: 2,
        sonar: &[exact("S3981")],
        check: Check::Query {
            langs: PHP,
            query: "(binary_expression) @match",
            filter: Some(Keep(count_compared_to_zero)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($a) {\n    return count($a) >= 0;\n}\n",
            good: "<?php\nfunction f($a) {\n    return count($a) > 0;\n}\n",
        }),
    },
    Rule {
        id: "php/dead-store",
        name: "Unused assignments should be removed",
        description: "A value stored in a local variable and overwritten, or forgotten, before anything reads it \
                      is computed for nothing, or the read meant for it reads something else. Not an initial \
                      `null`, `0`, `''`, `[]` or boolean, and not in a function with a `try`.",
        message: "Remove this assignment: the value is never read.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 15,
        sonar: &[exact("S1854")],
        check: Check::Query {
            langs: PHP,
            query: "[(function_definition) (method_declaration) (anonymous_function)] @match",
            filter: Some(FindAll(dead_stores)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f() {\n    $a = load();\n    $a = load_again();\n    return $a;\n}\n",
            good: "<?php\nfunction f() {\n    $a = load_again();\n    return $a;\n}\n",
        }),
    },
    Rule {
        id: "php/deep-inheritance",
        name: "Inheritance tree of classes should not be too deep",
        description: "A class with more than 5 parents is hard to understand: every parent can change what it \
                      does. Counted through the parents the file declares.",
        message: "This class has more than 5 parents: prefer composition.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 240,
        sonar: &[exact("S110")],
        check: Check::Query {
            langs: PHP,
            query: "[(class_declaration) (anonymous_class)] @match",
            filter: Some(Find(too_deep_inheritance)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nclass A {}\nclass B extends A {}\nclass C extends B {}\nclass D extends C {}\nclass E extends D {}\nclass F extends E {}\nclass G extends F {}\n",
            good: "<?php\nclass A {}\nclass B extends A {}\nclass C extends B {}\n",
        }),
    },
    Rule {
        id: "php/for-counter-updated",
        name: "\"for\" loop stop conditions should be invariant",
        description: "A `for` loop's counter changed in its body makes the number of iterations hard to follow: \
                      the header should be the only place it moves.",
        message: "Don't update this loop counter in the loop's body.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 20,
        sonar: &[exact("S127")],
        check: Check::Query {
            langs: PHP,
            query: "(program) @match",
            filter: Some(FindAll(updated_loop_counters)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfor ($i = 0; $i < 10; $i++) {\n    $i += 2;\n}\n",
            good: "<?php\nfor ($i = 0; $i < 10; $i += 3) {\n    echo $i;\n}\n",
        }),
    },
    Rule {
        id: "php/hardcoded-uri",
        name: "URIs should not be hardcoded",
        description: "A URI written into the code, for a path or a file name, or passed to a file function, ties \
                      the code to one environment: it belongs in configuration.",
        message: "Read this URI from configuration instead of hardcoding it.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 20,
        sonar: &[exact("S1075")],
        check: Check::Query {
            langs: PHP,
            query: "[(assignment_expression) (property_element) (const_element) (static_variable_declaration) \
                     (function_call_expression)] @match",
            filter: Some(FindAll(hardcoded_uris)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f() {\n    $path = 'http://example.com/data';\n    return $path;\n}\n",
            good: "<?php\nfunction f($config) {\n    $path = $config['data_uri'];\n    return $path;\n}\n",
        }),
    },
    Rule {
        id: "php/if-on-closing-line",
        name: "Conditionals should start on new lines",
        description: "An `if` on the line that closes the previous `if`'s block reads like an `else if` that \
                      isn't: put it on a line of its own, or add the `else`.",
        message: "Put this `if` on a new line, or add the missing `else`.",
        category: CodeSmell,
        severity: Critical,
        effort_minutes: 5,
        sonar: &[exact("S3972")],
        check: Check::Query {
            langs: PHP,
            query: "(program) @match",
            filter: Some(FindAll(if_on_closing_line)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nif ($a) {\n    f();\n} if ($b) {\n    g();\n}\n",
            good: "<?php\nif ($a) {\n    f();\n}\nif ($b) {\n    g();\n}\n",
        }),
    },
    Rule {
        id: "php/ignored-return-value",
        name: "Return values from functions without side effects should not be ignored",
        description: "`strlen($s);`, `trim($s);` or `array_merge($a, $b);` as a statement does nothing: these \
                      functions only return a result.",
        message: "Use the result of this call, or remove the call.",
        category: Bug,
        severity: Major,
        effort_minutes: 10,
        sonar: &[exact("S2201")],
        check: Check::Query {
            langs: PHP,
            query: "[(expression_statement) (for_statement)] @match",
            filter: Some(FindAll(ignored_return_values)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($s) {\n    trim($s);\n    return $s;\n}\n",
            good: "<?php\nfunction f($s) {\n    return trim($s);\n}\n",
        }),
    },
    Rule {
        id: "php/inconsistent-returns",
        name: "Functions should use \"return\" consistently",
        description: "A function that returns a value on some paths and a bare `return;` on others makes its \
                      callers guess what `null` means.",
        message: "Return a value on every `return` of this function, or on none.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 10,
        sonar: &[exact("S3801")],
        check: Check::Query {
            langs: PHP,
            query: "[(function_definition) (method_declaration) (anonymous_function)] @match",
            filter: Some(Find(inconsistent_returns)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($a) {\n    if ($a) {\n        return 1;\n    }\n    return;\n}\n",
            good: "<?php\nfunction f($a) {\n    if ($a) {\n        return 1;\n    }\n    return 0;\n}\n",
        }),
    },
    Rule {
        id: "php/misleading-indentation",
        name: "Multiline blocks should be enclosed in curly braces",
        description: "Only the first statement after an `if` or a loop without braces is in it: the statements \
                      indented under it as if they were run only with it are not.",
        message: "This statement is indented as if it were in the block above, which it isn't: add braces.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 5,
        sonar: &[exact("S2681")],
        check: Check::Query {
            langs: PHP,
            query: "[(program) (compound_statement) (case_statement) (default_statement)] @match",
            filter: Some(FindAll(misleadingly_indented)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nif ($a)\n    f();\n    g();\n",
            good: "<?php\nif ($a) {\n    f();\n    g();\n}\n",
        }),
    },
    Rule {
        id: "php/null-dereference-in-condition",
        name: "Null pointers should not be dereferenced",
        description: "`$a == null && $a->b` reads `$a->b` exactly when `$a` is null: the test is inverted, or the \
                      operator is the wrong one.",
        message: "This is null where the condition goes on to use it: check the test or the operator.",
        category: Bug,
        severity: Major,
        effort_minutes: 2,
        sonar: &[exact("S1697")],
        check: Check::Query {
            langs: PHP,
            query: "(binary_expression) @match",
            filter: Some(Find(null_dereference_in_condition)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($a) {\n    return $a == null && $a->ready;\n}\n",
            good: "<?php\nfunction f($a) {\n    return $a != null && $a->ready;\n}\n",
        }),
    },
    Rule {
        id: "php/overwritten-array-element",
        name: "Array values should not be replaced unconditionally",
        description: "Storing a value at an array key that was just stored, and not read since, loses the first \
                      value: the key is likely the wrong one.",
        message: "This key was just stored and not read since: check it is the one meant.",
        category: Bug,
        severity: Major,
        effort_minutes: 5,
        sonar: &[exact("S4143")],
        check: Check::Query {
            langs: PHP,
            query: "[(program) (compound_statement)] @match",
            filter: Some(FindAll(overwritten_array_elements)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f() {\n    $a['x'] = 1;\n    $a['x'] = 2;\n    return $a;\n}\n",
            good: "<?php\nfunction f() {\n    $a['x'] = 1;\n    $a['y'] = 2;\n    return $a;\n}\n",
        }),
    },
    Rule {
        id: "php/parameter-reassigned",
        name: "Function parameters initial values should not be ignored",
        description: "A parameter overwritten before anything reads it ignores what the caller passed: the \
                      caller's value is lost, or the parameter isn't needed.",
        message: "This overwrites the parameter before its value is read: use a new variable.",
        category: Bug,
        severity: Minor,
        effort_minutes: 5,
        sonar: &[exact("S1226")],
        check: Check::Query {
            langs: PHP,
            query: "[(function_definition) (method_declaration) (anonymous_function)] @match",
            filter: Some(FindAll(reassigned_parameters)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($limit) {\n    $limit = 10;\n    return $limit;\n}\n",
            good: "<?php\nfunction f($limit = 10) {\n    return $limit;\n}\n",
        }),
    },
    Rule {
        id: "php/redundant-multi-catch",
        name: "A class and its subclass should not be caught by the same \"catch\"",
        description: "In `catch (A | B $e)`, a class listed twice, or a subclass of another class listed, adds \
                      nothing.",
        message: "Remove this class: the `catch` already catches it.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 1,
        sonar: &[exact("S5713")],
        check: Check::Query {
            langs: PHP,
            query: "(catch_clause) @match",
            filter: Some(FindAll(redundant_multi_catch)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f() {\n    try {\n        g();\n    } catch (Exception | RuntimeException $e) {\n        h();\n    }\n}\n",
            good: "<?php\nfunction f() {\n    try {\n        g();\n    } catch (Exception $e) {\n        h();\n    }\n}\n",
        }),
    },
    Rule {
        id: "php/reference-argument",
        name: "References should not be passed to function calls",
        description: "Passing `&$a` at the call is a fatal error since PHP 5.4: a parameter is a reference only \
                      if the function declares it so.",
        message: "Remove the `&`: pass the variable itself.",
        category: CodeSmell,
        severity: Critical,
        effort_minutes: 2,
        sonar: &[exact("S1998")],
        check: Check::Query {
            langs: PHP,
            query: "(argument (reference_modifier)) @match",
            filter: None,
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($a) {\n    g(&$a);\n}\n",
            good: "<?php\nfunction f($a) {\n    g($a);\n}\n",
        }),
    },
    Rule {
        id: "php/reflection-accessibility",
        name: "Reflection should not be used to increase accessibility",
        description: "Reflection that makes a private member accessible, or reads, writes or creates past the \
                      visibility a class declared, breaks its encapsulation: make sure it is safe there.",
        message: "Make sure this access past the member's visibility is safe here.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 15,
        sonar: &[exact("S3011")],
        check: Check::Query {
            langs: PHP,
            query: "(member_call_expression) @match",
            filter: Some(Keep(bypasses_visibility)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($o) {\n    $m = new ReflectionMethod($o, 'secret');\n    $m->setAccessible(true);\n    return $m->invoke($o);\n}\n",
            good: "<?php\nfunction f($o) {\n    return $o->published();\n}\n",
        }),
    },
    Rule {
        id: "php/right-brace-position",
        name: "A close curly brace should be located at the beginning of a line",
        description: "A `}` after the last statement of a multi-line block hides where the block ends (PSR-12).",
        message: "Move this closing brace to the next line.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 1,
        sonar: &[exact("S1109")],
        check: Check::Query {
            langs: PHP,
            query: "[(compound_statement) (switch_block) (declaration_list) (use_list)] @match",
            filter: Some(Find(misplaced_right_brace)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nif ($a) {\n    f(); }\n",
            good: "<?php\nif ($a) {\n    f();\n}\n",
        }),
    },
    Rule {
        id: "php/swapped-arguments",
        name: "Parameters should be passed in the correct order",
        description: "A call passing variables named after the function's parameters, in another order, very \
                      likely swapped them. For the functions and static methods the file declares.",
        message: "These arguments have the parameters' names in another order: check they're not swapped.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 5,
        sonar: &[exact("S2234")],
        check: Check::Query {
            langs: PHP,
            query: "[(function_call_expression) (scoped_call_expression)] @match",
            filter: Some(Keep(swapped_arguments)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction divide($a, $b) {\n    return $a / $b;\n}\nfunction f($a, $b) {\n    return divide($b, $a);\n}\n",
            good: "<?php\nfunction divide($a, $b) {\n    return $a / $b;\n}\nfunction f($a, $b) {\n    return divide($a, $b);\n}\n",
        }),
    },
    Rule {
        id: "php/throw-non-throwable",
        name: "Exceptions should derive from \"Throwable\"",
        description: "Throwing an object that doesn't implement `Throwable` is a fatal error. Known for the \
                      classes the file declares.",
        message: "Throw an object that implements `Throwable`.",
        category: Bug,
        severity: Blocker,
        effort_minutes: 5,
        sonar: &[exact("S5632")],
        check: Check::Query {
            langs: PHP,
            query: "(throw_expression) @match",
            filter: Some(Keep(throws_non_throwable)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nclass Failure {}\nfunction f() {\n    throw new Failure();\n}\n",
            good: "<?php\nclass Failure extends Exception {}\nfunction f() {\n    throw new Failure();\n}\n",
        }),
    },
    Rule {
        id: "php/unindented-conditional",
        name: "A conditionally executed single line should be denoted by indentation",
        description: "A statement run by an `if` or a loop, without braces, in the same column as the keyword \
                      reads as if it ran unconditionally.",
        message: "Indent this statement, or put it in braces.",
        category: CodeSmell,
        severity: Critical,
        effort_minutes: 5,
        sonar: &[exact("S3973")],
        check: Check::Query {
            langs: PHP,
            query: "[(if_statement) (else_if_clause) (else_clause) (while_statement) (for_statement) \
                     (foreach_statement)] @match",
            filter: Some(Find(unindented_conditional)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nif ($a)\nf();\n",
            good: "<?php\nif ($a) {\n    f();\n}\n",
        }),
    },
    Rule {
        id: "php/unreachable-catch",
        name: "All \"catch\" blocks should be able to catch exceptions",
        description: "A `catch` after one of the same class, or of a parent class, never runs: the first one \
                      catches everything it would.",
        message: "Remove this `catch`, or move it up: an earlier one catches all it would.",
        category: Bug,
        severity: Major,
        effort_minutes: 5,
        sonar: &[exact("S1045")],
        check: Check::Query {
            langs: PHP,
            query: "(try_statement) @match",
            filter: Some(FindAll(unreachable_catches)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f() {\n    try {\n        g();\n    } catch (Exception $e) {\n        h();\n    } catch (RuntimeException $e) {\n        i();\n    }\n}\n",
            good: "<?php\nfunction f() {\n    try {\n        g();\n    } catch (RuntimeException $e) {\n        i();\n    } catch (Exception $e) {\n        h();\n    }\n}\n",
        }),
    },
    Rule {
        id: "php/unused-private-field",
        name: "Unused \"private\" fields should be removed",
        description: "A private property or constant nothing in its class uses is dead code.",
        message: "Remove this unused private field.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 5,
        sonar: &[exact("S1068")],
        check: Check::Query {
            langs: PHP,
            query: "(class_declaration) @match",
            filter: Some(FindAll(unused_private_fields)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nclass A {\n    private $count = 0;\n    public function f() {\n        return 1;\n    }\n}\n",
            good: "<?php\nclass A {\n    public function f() {\n        return 1;\n    }\n}\n",
        }),
    },
    Rule {
        id: "php/unused-private-method",
        name: "Unused private methods should be removed",
        description: "A private method nothing in its class calls, names in a string or lists in `@uses` is dead \
                      code. Not in a class whose `__call` dispatches dynamically.",
        message: "Remove this unused private method.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 5,
        sonar: &[exact("S1144")],
        check: Check::Query {
            langs: PHP,
            query: "[(class_declaration) (enum_declaration) (anonymous_class)] @match",
            filter: Some(FindAll(unused_private_methods)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nclass A {\n    private function helper() {\n        return 1;\n    }\n    public function f() {\n        return 2;\n    }\n}\n",
            good: "<?php\nclass A {\n    public function f() {\n        return 2;\n    }\n}\n",
        }),
    },
    Rule {
        id: "php/useless-expression",
        name: "Non-empty statements should change control flow or have at least one side-effect",
        description: "A statement that only computes a value, `$a == $b;` or `'text';`, does nothing: an \
                      assignment or a call is missing. Not in files with inline HTML.",
        message: "This statement does nothing: remove it, or use its value.",
        category: Bug,
        severity: Major,
        effort_minutes: 2,
        sonar: &[exact("S905")],
        check: Check::Query {
            langs: PHP,
            query: "(program) @match",
            filter: Some(FindAll(useless_expressions)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($a, $b) {\n    $a == $b;\n}\n",
            good: "<?php\nfunction f($a, $b) {\n    return $a == $b;\n}\n",
        }),
    },
    Rule {
        id: "php/void-result-used",
        name: "The output of functions that don't return anything should not be used",
        description: "A function without a `return` value gives `null`: using what it returns is a mistake. For \
                      PHP's functions that return nothing and the file's own.",
        message: "This function returns nothing: don't use its result.",
        category: Bug,
        severity: Major,
        effort_minutes: 2,
        sonar: &[exact("S3699")],
        check: Check::Query {
            langs: PHP,
            query: "[(function_call_expression) (member_call_expression) (scoped_call_expression)] @match",
            filter: Some(Find(void_result_used)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($a) {\n    $out = var_dump($a);\n    return $out;\n}\n",
            good: "<?php\nfunction f($a) {\n    return var_export($a, true);\n}\n",
        }),
    },
    Rule {
        id: "php/wrong-argument-count",
        name: "The number of arguments passed to a function should match the number of parameters",
        description: "Too few arguments is a fatal error; too many are silently ignored. For the functions the \
                      file declares.",
        message: "This call doesn't pass as many arguments as the function's parameters take.",
        category: Bug,
        severity: Major,
        effort_minutes: 5,
        sonar: &[exact("S930")],
        check: Check::Query {
            langs: PHP,
            query: "(function_call_expression) @match",
            filter: Some(Find(wrong_argument_count)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction add($a, $b) {\n    return $a + $b;\n}\necho add(1);\n",
            good: "<?php\nfunction add($a, $b) {\n    return $a + $b;\n}\necho add(1, 2);\n",
        }),
    },
];

// ---------------------------------------------------------------- names

/// The name a call calls, in lower case, without a leading `\`: None for
/// a name in a namespace (`Foo\bar()`) or a computed one.
fn called_function(call: Node, src: &[u8]) -> Option<String> {
    let f = call.child_by_field_name("function")?;
    if !matches!(f.kind(), "name" | "qualified_name") {
        return None;
    }
    let name = lower_name(f, src);
    (!name.contains('\\')).then_some(name)
}

/// The named nodes under `root` (itself included) that `keep` keeps, in
/// document order: a cursor's walk, with no list of every token.
fn named_nodes<'t>(root: Node<'t>, keep: impl Fn(Node<'t>) -> bool) -> Vec<Node<'t>> {
    let mut out = Vec::new();
    visit_named(root, (), |n, _, ()| {
        if keep(n) {
            out.push(n);
        }
    });
    out
}

/// Whether a node is a string without interpolation.
fn is_plain_string(n: Node, src: &[u8]) -> bool {
    plain_string(n, src).is_some()
}

// ---------------------------------------------------------------- types

/// What the file declares about a type.
struct TypeDecl {
    interface: bool,
    /// The class it extends, qualified, in lower case.
    parent: Option<String>,
    /// The interfaces it implements (or, for an interface, extends).
    implements: Vec<String>,
    /// Its methods' names, in lower case.
    methods: Vec<String>,
    /// Its methods' parameters' names (with `$`), by method.
    parameters: HashMap<String, Vec<String>>,
    /// Its methods that return nothing (S3699): with a body, without a
    /// `return` value or a return type but `void`.
    void_methods: HashSet<String>,
}

/// The file's classes, interfaces, traits and enums, by qualified name in
/// lower case, and its namespace.
struct Types {
    namespace: String,
    decls: HashMap<String, TypeDecl>,
}

/// PHP's classes whose parents SonarQube knows: their parent and
/// interfaces.
fn builtin_supertypes(t: &str) -> Option<&'static [&'static str]> {
    match t {
        "exception" => Some(&["throwable"]),
        "runtimeexception" => Some(&["exception"]),
        _ => None,
    }
}

/// PHP's classes that implement `Throwable`.
const THROWABLES: &[&str] = &[
    "throwable",
    "exception",
    "error",
    "errorexception",
    "runtimeexception",
    "logicexception",
    "badfunctioncallexception",
    "badmethodcallexception",
    "domainexception",
    "invalidargumentexception",
    "lengthexception",
    "outofrangeexception",
    "outofboundsexception",
    "overflowexception",
    "rangeexception",
    "underflowexception",
    "unexpectedvalueexception",
    "jsonexception",
    "valueerror",
    "typeerror",
    "argumentcounterror",
    "arithmeticerror",
    "divisionbyzeroerror",
    "compileerror",
    "parseerror",
    "unhandledmatcherror",
];

/// The qualified name, in lower case, a class name in the code refers to:
/// through the file's namespace and its `use` imports.
fn resolve(name: Node, src: &[u8], namespace: &str) -> String {
    let text = text_of(name, src).to_ascii_lowercase();
    if let Some(global) = text.strip_prefix('\\') {
        return global.to_string();
    }
    let qualify = |rest: &str| {
        if namespace.is_empty() {
            rest.to_string()
        } else {
            format!("{namespace}\\{rest}")
        }
    };
    if let Some(rest) = text.strip_prefix("namespace\\") {
        return qualify(rest);
    }
    let (first, rest) = match text.split_once('\\') {
        Some((first, rest)) => (first, format!("\\{rest}")),
        None => (text.as_str(), String::new()),
    };
    match file_names(name, src).imports.get(first) {
        Some(imported) => format!("{imported}{rest}"),
        None => qualify(&text),
    }
}

/// The file's [`Types`], computed once per file.
fn file_types(n: Node, src: &[u8]) -> Rc<Types> {
    js_index::memo(src, ("php_hierarchy", b""), || {
        let root = root_of(n);
        let all = named_nodes(root, |d| {
            matches!(
                d.kind(),
                "namespace_definition"
                    | "class_declaration"
                    | "interface_declaration"
                    | "trait_declaration"
                    | "enum_declaration"
            )
        });
        let namespace = all
            .iter()
            .find(|d| d.kind() == "namespace_definition")
            .and_then(|d| d.child_by_field_name("name"))
            .map(|d| lower_name(d, src))
            .unwrap_or_default();
        let decls = all
            .iter()
            .filter(|d| {
                matches!(
                    d.kind(),
                    "class_declaration"
                        | "interface_declaration"
                        | "trait_declaration"
                        | "enum_declaration"
                )
            })
            .filter_map(|d| {
                let name = d.child_by_field_name("name")?;
                let qualified = resolve_declared(text_of(name, src), &namespace);
                Some((qualified, type_decl(*d, src, &namespace)))
            })
            .collect();
        Types { namespace, decls }
    })
}

/// A declared type's qualified name in lower case.
fn resolve_declared(name: &str, namespace: &str) -> String {
    let name = name.to_ascii_lowercase();
    if namespace.is_empty() {
        name
    } else {
        format!("{namespace}\\{name}")
    }
}

/// What a declaration says of its type.
fn type_decl(d: Node, src: &[u8], namespace: &str) -> TypeDecl {
    let interface = d.kind() == "interface_declaration";
    let names_in = |clause: &str| -> Vec<String> {
        statements(d)
            .into_iter()
            .filter(|c| c.kind() == clause)
            .flat_map(statements)
            .filter(|n| matches!(n.kind(), "name" | "qualified_name"))
            .map(|n| resolve(n, src, namespace))
            .collect()
    };
    let bases = names_in("base_clause");
    let (parent, mut implements) = if interface {
        (None, bases)
    } else {
        (bases.into_iter().next(), Vec::new())
    };
    implements.extend(names_in("class_interface_clause"));
    let declared = methods(d);
    let parameters = declared
        .iter()
        .map(|m| {
            let names = super::php_parity::parameters(*m)
                .into_iter()
                .map(|(n, _)| text_of(n, src).to_string())
                .collect();
            (method_name(*m, src), names)
        })
        .collect();
    let void_methods = declared
        .iter()
        .filter(|m| m.child_by_field_name("body").is_some())
        .filter(|m| function_info(**m, src).returns_nothing)
        .map(|m| method_name(*m, src))
        .collect();
    TypeDecl {
        interface,
        parent,
        implements,
        methods: declared.into_iter().map(|m| method_name(m, src)).collect(),
        parameters,
        void_methods,
    }
}

impl Types {
    /// A type's parent and interfaces, when known.
    fn supertypes(&self, t: &str) -> Option<Vec<String>> {
        if let Some(d) = self.decls.get(t) {
            return Some(d.parent.iter().chain(&d.implements).cloned().collect());
        }
        builtin_supertypes(t).map(|s| s.iter().map(|s| s.to_string()).collect())
    }

    /// Whether `t` is, or is known to extend or implement, `of`.
    fn is_subtype(&self, t: &str, of: &str) -> bool {
        let mut seen = HashSet::new();
        let mut stack = vec![t.to_string()];
        while let Some(x) = stack.pop() {
            if x == of {
                return true;
            }
            if seen.insert(x.clone()) {
                stack.extend(self.supertypes(&x).unwrap_or_default());
            }
        }
        false
    }

    /// Whether a type implements `Throwable`: None when the file doesn't
    /// say (a type declared elsewhere).
    fn throwable(&self, t: &str) -> Option<bool> {
        let mut seen = HashSet::new();
        let mut stack = vec![t.to_string()];
        let mut unknown = false;
        while let Some(x) = stack.pop() {
            if THROWABLES.contains(&x.as_str()) {
                return Some(true);
            }
            if !seen.insert(x.clone()) {
                continue;
            }
            match self.decls.get(&x) {
                Some(d) => stack.extend(d.parent.iter().chain(&d.implements).cloned()),
                None => unknown = true,
            }
        }
        (!unknown).then_some(false)
    }

    /// The number of a class's parents known, from the one it extends.
    fn depth_from(&self, parent: Option<String>) -> usize {
        let mut seen = HashSet::new();
        let mut current = parent;
        let mut depth = 0;
        while let Some(c) = current {
            let next = match self.decls.get(&c) {
                Some(d) => d.parent.clone(),
                None if THROWABLES.contains(&c.as_str()) => builtin_supertypes(&c)
                    .and_then(|s| s.iter().find(|s| **s != "throwable"))
                    .map(|s| s.to_string()),
                None => break,
            };
            if !seen.insert(c) {
                break;
            }
            depth += 1;
            current = next;
        }
        depth
    }
}

/// The types a `catch` names, each with its qualified name.
fn caught_types<'t>(clause: Node<'t>, src: &[u8], types: &Types) -> Vec<(String, Node<'t>)> {
    let Some(t) = clause.child_by_field_name("type") else {
        return Vec::new();
    };
    let named: Vec<Node> = if t.kind() == "type_list" {
        statements(t)
    } else {
        vec![t]
    };
    named
        .into_iter()
        .filter_map(|n| {
            let name = if n.kind() == "named_type" {
                statements(n).into_iter().next()?
            } else {
                n
            };
            Some((resolve(name, src, &types.namespace), n))
        })
        .collect()
}

// ---------------------------------------------------------------- exceptions

/// S1045: the types of a `catch` that all have an earlier `catch` of the
/// same class or a parent.
fn unreachable_catches<'t>(t: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let types = file_types(t, src);
    let mut out = Vec::new();
    let mut previous: Vec<String> = Vec::new();
    for clause in statements(t)
        .into_iter()
        .filter(|c| c.kind() == "catch_clause")
    {
        let mut caught = caught_types(clause, src, &types);
        let mut seen = HashSet::new();
        caught.retain(|(name, _)| seen.insert(name.clone()));
        let covered = !caught.is_empty()
            && caught
                .iter()
                .all(|(c, _)| previous.iter().any(|p| types.is_subtype(c, p)));
        if covered {
            out.extend(caught.iter().map(|(_, n)| *n));
        }
        previous.extend(caught.into_iter().map(|(c, _)| c));
    }
    out
}

/// S5713: in a `catch` of several types, one listed twice, or a subclass
/// of another listed.
fn redundant_multi_catch<'t>(clause: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let types = file_types(clause, src);
    let caught = caught_types(clause, src, &types);
    if caught.len() < 2 {
        return Vec::new();
    }
    let mut groups: Vec<(String, Vec<Node>)> = Vec::new();
    for (name, n) in caught {
        match groups.iter_mut().find(|(g, _)| *g == name) {
            Some((_, nodes)) => nodes.push(n),
            None => groups.push((name, vec![n])),
        }
    }
    let mut out = Vec::new();
    for (name, nodes) in &groups {
        if nodes.len() > 1 {
            out.push(nodes[0]);
        }
        if groups
            .iter()
            .any(|(other, _)| other != name && types.is_subtype(name, other))
        {
            out.push(nodes[0]);
        }
    }
    out
}

/// S5708: a caught class known not to implement `Throwable`.
fn non_throwable_catches<'t>(clause: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let types = file_types(clause, src);
    caught_types(clause, src, &types)
        .into_iter()
        .filter(|(name, _)| !types.decls.get(name).is_some_and(|d| d.interface))
        .filter(|(name, _)| types.throwable(name) == Some(false))
        .map(|(_, n)| n)
        .collect()
}

/// S5632: `throw new C()` of a class known not to implement `Throwable`.
fn throws_non_throwable(t: Node, src: &[u8]) -> bool {
    let Some(new) = statements(t)
        .into_iter()
        .find(|c| c.kind() == "object_creation_expression")
    else {
        return false;
    };
    let Some(class) = statements(new)
        .into_iter()
        .find(|k| matches!(k.kind(), "name" | "qualified_name"))
    else {
        return false;
    };
    if text_of(class, src)
        .to_ascii_lowercase()
        .starts_with("namespace\\")
    {
        return false;
    }
    let types = file_types(t, src);
    types.throwable(&resolve(class, src, &types.namespace)) == Some(false)
}

// ---------------------------------------------------------------- classes

/// S110: a class (its name) or an anonymous class (`class`) with more than
/// 5 known parents.
fn too_deep_inheritance<'t>(class: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let types = file_types(class, src);
    let parent = statements(class)
        .into_iter()
        .find(|c| c.kind() == "base_clause")
        .and_then(|b| statements(b).into_iter().next())
        .map(|p| resolve(p, src, &types.namespace));
    if types.depth_from(parent) <= 5 {
        return None;
    }
    match class.kind() {
        "anonymous_class" => class.child(0),
        _ => class.child_by_field_name("name"),
    }
}

/// Whether a property, constant or method is declared `private`.
fn is_private(n: Node, src: &[u8]) -> bool {
    has_modifier(n, src, "private")
}

fn has_modifier(n: Node, src: &[u8], modifier: &str) -> bool {
    modifiers(n)
        .iter()
        .any(|m| text_of(*m, src).eq_ignore_ascii_case(modifier))
}

/// The members a class's body names: properties (`->p`, `::$p`) and
/// constants (`::C`).
fn member_uses(body: Node, src: &[u8]) -> (HashSet<String>, HashSet<String>) {
    let mut properties = HashSet::new();
    let mut constants = HashSet::new();
    for n in named_nodes(body, |_| true) {
        match n.kind() {
            "member_access_expression" | "nullsafe_member_access_expression" => {
                if let Some(name) = n.child_by_field_name("name").filter(|m| m.kind() == "name") {
                    properties.insert(text_of(name, src).to_string());
                }
            }
            "scoped_property_access_expression" => {
                if let Some(name) = n.child_by_field_name("name") {
                    properties.insert(text_of(name, src).trim_start_matches('$').to_string());
                }
            }
            "class_constant_access_expression" => {
                if let Some(name) = statements(n).last().filter(|m| m.kind() == "name") {
                    constants.insert(text_of(*name, src).to_string());
                }
            }
            _ => {}
        }
    }
    (properties, constants)
}

/// S1068: a class's private properties (promoted ones too) and constants
/// that nothing in the class uses.
fn unused_private_fields<'t>(class: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let Some(body) = class.child_by_field_name("body") else {
        return Vec::new();
    };
    let (properties, constants) = member_uses(body, src);
    let mut out = Vec::new();
    for member in statements(body) {
        match member.kind() {
            "property_declaration" if is_private(member, src) => out.extend(
                statements(member)
                    .into_iter()
                    .filter(|p| p.kind() == "property_element")
                    .filter_map(|p| p.child_by_field_name("name"))
                    .filter(|name| {
                        !properties.contains(text_of(*name, src).trim_start_matches('$'))
                    }),
            ),
            "const_declaration" if is_private(member, src) => out.extend(
                statements(member)
                    .into_iter()
                    .filter(|c| c.kind() == "const_element")
                    .filter_map(|c| statements(c).into_iter().find(|n| n.kind() == "name"))
                    .filter(|name| !constants.contains(text_of(*name, src))),
            ),
            "method_declaration" if method_name(member, src) == "__construct" => out.extend(
                super::php_parity::parameters(member)
                    .into_iter()
                    .filter(|(_, p)| p.kind() == "property_promotion_parameter")
                    .filter(|(_, p)| {
                        p.child_by_field_name("visibility")
                            .is_some_and(|v| text_of(v, src).eq_ignore_ascii_case("private"))
                    })
                    .map(|(name, _)| name)
                    .filter(|name| {
                        !properties.contains(text_of(*name, src).trim_start_matches('$'))
                    }),
            ),
            _ => {}
        }
    }
    out
}

/// What a class's code says of the methods it calls: by name in lower
/// case, from calls, `@uses` tags and string literals.
struct MethodUses {
    called: HashSet<String>,
    strings: Vec<String>,
}

fn method_uses(body: Node, src: &[u8]) -> MethodUses {
    let mut uses = MethodUses {
        called: HashSet::new(),
        strings: Vec::new(),
    };
    for n in named_nodes(body, |_| true) {
        match n.kind() {
            "member_call_expression" | "nullsafe_member_call_expression" => {
                uses.called
                    .extend(n.child_by_field_name("name").map(|m| lower_name(m, src)));
            }
            // `self::m(...)` isn't counted (SonarQube 26.7).
            "scoped_call_expression" => {
                let callable = n.child_by_field_name("arguments").is_some_and(|a| {
                    statements(a)
                        .iter()
                        .any(|k| k.kind() == "variadic_placeholder")
                });
                if !callable {
                    uses.called
                        .extend(n.child_by_field_name("name").map(|m| lower_name(m, src)));
                }
            }
            "comment" => uses.called.extend(uses_tags(text_of(n, src))),
            "string" | "encapsed_string" if is_plain_string(n, src) => {
                uses.strings.push(text_of(n, src).to_ascii_lowercase())
            }
            _ => {}
        }
    }
    uses
}

/// The methods a doc comment's `@uses Class::method` tags name, in lower
/// case.
fn uses_tags(comment: &str) -> Vec<String> {
    let word = |s: &str| -> String {
        s.chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect()
    };
    comment
        .match_indices("@uses")
        .filter_map(|(i, _)| {
            let rest = comment[i + 5..].trim_start();
            let first = word(rest);
            let name = match rest[first.len()..].strip_prefix("::") {
                Some(after) => word(after),
                None => first,
            };
            (!name.is_empty()).then(|| name.to_ascii_lowercase())
        })
        .collect()
}

/// Whether calls to a class's missing methods go through a `__call` that
/// dispatches dynamically: its own (with `call_user_func`), one its
/// parents declare, or one of the traits it uses.
fn dispatches_dynamically(class: Node, body: Node, src: &[u8], types: &Types) -> bool {
    let own = methods(class)
        .into_iter()
        .filter(|m| method_name(*m, src) == "__call")
        .any(|m| {
            named_nodes(m, |c| c.kind() == "function_call_expression")
                .into_iter()
                .filter_map(|c| called_function(c, src))
                .any(|f| matches!(f.as_str(), "call_user_func" | "call_user_func_array"))
        });
    if own {
        return true;
    }
    let declares_call = |t: &str| {
        types
            .decls
            .get(t)
            .is_some_and(|d| d.methods.iter().any(|m| m.starts_with("__call")))
    };
    let mut seen = HashSet::new();
    let mut parent = statements(class)
        .into_iter()
        .find(|c| c.kind() == "base_clause")
        .and_then(|b| statements(b).into_iter().next())
        .map(|p| resolve(p, src, &types.namespace));
    while let Some(p) = parent {
        if declares_call(&p) {
            return true;
        }
        if !seen.insert(p.clone()) {
            break;
        }
        parent = types.decls.get(&p).and_then(|d| d.parent.clone());
    }
    statements(body)
        .into_iter()
        .filter(|u| u.kind() == "use_declaration")
        .flat_map(statements)
        .filter(|n| matches!(n.kind(), "name" | "qualified_name"))
        .any(|t| declares_call(&resolve(t, src, &types.namespace)))
}

/// S1144: the private methods (protected too, in an enum) nothing in the
/// class calls, names in a string or in `@uses`: not the constructor, nor
/// a magic method.
fn unused_private_methods<'t>(class: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let Some(body) = class.child_by_field_name("body") else {
        return Vec::new();
    };
    let types = file_types(class, src);
    if class.kind() == "class_declaration" && dispatches_dynamically(class, body, src, &types) {
        return Vec::new();
    }
    let class_name = class
        .child_by_field_name("name")
        .map(|n| lower_name(n, src))
        .unwrap_or_default();
    let uses = method_uses(body, src);
    let enum_like = class.kind() == "enum_declaration";
    statements(body)
        .into_iter()
        .filter(|m| m.kind() == "method_declaration")
        .filter(|m| is_private(*m, src) || (enum_like && has_modifier(*m, src, "protected")))
        .filter_map(|m| {
            let name = method_name(m, src);
            let unused = !name.starts_with("__")
                && name != class_name
                && !uses.called.contains(&name)
                && !uses.strings.iter().any(|s| s.contains(&name));
            unused.then(|| m.child_by_field_name("name")).flatten()
        })
        .collect()
}

// ---------------------------------------------------------------- reflection

/// What a value may be, from reflection: a class, a method, a property, or
/// a list of methods or properties.
const CLASS: u8 = 1;
const METHOD: u8 = 2;
const PROPERTY: u8 = 4;
const METHODS: u8 = 8;
const PROPERTIES: u8 = 16;

/// S3011: a call that makes a member accessible (`setAccessible`), or
/// reads, writes or creates past visibility (`getValue`, `getClosure`,
/// `newInstanceWithoutConstructor`...), on a reflection object.
fn bypasses_visibility(call: Node, src: &[u8]) -> bool {
    let Some(name) = call.child_by_field_name("name").map(|n| lower_name(n, src)) else {
        return false;
    };
    let wanted = match name.as_str() {
        "setaccessible" => METHOD | PROPERTY,
        "getclosure" => METHOD,
        "getvalue" | "setvalue" => PROPERTY,
        "getconstant"
        | "getconstants"
        | "getreflectionconstant"
        | "getreflectionconstants"
        | "getstaticproperties"
        | "newinstancewithoutconstructor" => CLASS,
        _ => return false,
    };
    call.child_by_field_name("object")
        .is_some_and(|o| reflection_kinds(o, src, 8) & wanted != 0)
}

/// What a value may be, from reflection ([`CLASS`]...), through the
/// variables it was assigned to.
fn reflection_kinds(e: Node, src: &[u8], depth: usize) -> u8 {
    if depth == 0 {
        return 0;
    }
    let e = unparen(e);
    match e.kind() {
        "object_creation_expression" => statements(e)
            .into_iter()
            .find(|k| matches!(k.kind(), "name" | "qualified_name"))
            .and_then(|n| global_class(n, src))
            .map_or(0, |c| match c.as_str() {
                "reflectionclass" | "reflectionobject" => CLASS,
                "reflectionmethod" => METHOD,
                "reflectionproperty" => PROPERTY,
                _ => 0,
            }),
        "member_call_expression" => {
            let object = e
                .child_by_field_name("object")
                .map_or(0, |o| reflection_kinds(o, src, depth - 1));
            if object & CLASS == 0 {
                return 0;
            }
            match e
                .child_by_field_name("name")
                .map(|n| lower_name(n, src))
                .as_deref()
            {
                Some("getproperty") => PROPERTY,
                Some("getmethod" | "getconstructor") => METHOD,
                Some("getproperties") => PROPERTIES,
                Some("getmethods") => METHODS,
                _ => 0,
            }
        }
        "subscript_expression" => {
            let object = statements(e)
                .first()
                .map_or(0, |o| reflection_kinds(*o, src, depth - 1));
            (if object & METHODS != 0 { METHOD } else { 0 })
                | (if object & PROPERTIES != 0 {
                    PROPERTY
                } else {
                    0
                })
        }
        "variable_name" => assigned_values(e, src)
            .into_iter()
            .fold(0, |k, v| k | reflection_kinds(v, src, depth - 1)),
        _ => 0,
    }
}

/// The values a variable is assigned in its function (or file).
fn assigned_values<'t>(var: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let name = text_of(var, src);
    let scope = std::iter::successors(var.parent(), Node::parent)
        .find(|p| {
            matches!(
                p.kind(),
                "function_definition" | "method_declaration" | "anonymous_function" | "program"
            )
        })
        .unwrap_or(var);
    own_nodes(scope)
        .into_iter()
        .filter(|a| a.kind() == "assignment_expression")
        .filter(|a| {
            a.child_by_field_name("left")
                .is_some_and(|l| l.kind() == "variable_name" && text_of(l, src) == name)
        })
        .filter_map(|a| a.child_by_field_name("right"))
        .collect()
}

// ---------------------------------------------------------------- flow

/// S1854: the statements that store a value in a local variable that is
/// read somewhere, but not after this store. Not a parameter, a `static`,
/// a `global` or a reference; not an initial `null`, `0`, `''`, `[]` or
/// boolean; not in a function with a `try` or a computed `compact()`.
fn dead_stores<'t>(f: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    if !named_nodes(f, |n| n.kind() == "try_statement").is_empty() {
        return Vec::new();
    }
    let Some(a) = analyze(f, src) else {
        return Vec::new();
    };
    if a.unresolved_compact {
        return Vec::new();
    }
    let mut parameters: HashSet<String> = parameter_names(f, src)
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    // A closure's captured variables come from its caller.
    parameters.extend(
        statements(f)
            .into_iter()
            .filter(|c| c.kind() == "anonymous_function_use_clause")
            .flat_map(walk)
            .filter(|v| v.kind() == "variable_name")
            .map(|v| text_of(v, src).trim_start_matches('$').to_string()),
    );
    let mut out = Vec::new();
    for (block, live) in a.blocks.iter().zip(&a.live_out) {
        let in_scope = |v: &String| {
            a.read.contains(v) && !parameters.contains(v) && !SUPERGLOBALS.contains(&v.as_str())
        };
        dead_stores_in(block, live.clone(), in_scope, &a.shared, src, &mut out);
    }
    out
}

/// The dead stores of one block, from the variables live at its end:
/// backwards, a write-only use of a variable no later element reads.
fn dead_stores_in<'t>(
    block: &Block<'t>,
    mut will_be_read: HashSet<String>,
    in_scope: impl Fn(&String) -> bool,
    shared: &HashSet<String>,
    src: &[u8],
    out: &mut Vec<Node<'t>>,
) {
    for e in block.elements.iter().rev() {
        for (v, u) in e.usages.iter().filter(|(v, _)| in_scope(v)) {
            if u.write && !u.read {
                let dead = !will_be_read.contains(v) && !shared.contains(v);
                if dead && !stores_basic_value(e.node, src) {
                    let at = e.writes.iter().find(|(w, _)| w == v).map(|(_, n)| *n);
                    out.push(at.unwrap_or(e.node));
                }
                will_be_read.remove(v);
            } else if u.read {
                will_be_read.insert(v.clone());
            }
        }
    }
}

/// Whether a statement assigns (through `$a = $b = ...`) a literal that
/// initializes: `null`, `true`, `false`, `0`, `1`, `-1`, `0.0`, `''`,
/// `""`, `[]`, `array()`.
fn stores_basic_value(statement: Node, src: &[u8]) -> bool {
    if statement.kind() != "expression_statement" {
        return false;
    }
    let Some(mut value) = statements(statement).into_iter().next() else {
        return false;
    };
    if value.kind() != "assignment_expression" {
        return false;
    }
    while value.kind() == "assignment_expression" {
        match value.child_by_field_name("right") {
            Some(right) => value = right,
            None => return false,
        }
    }
    matches!(
        text_of(value, src).to_ascii_lowercase().as_str(),
        "true" | "false" | "1" | "0" | "0.0" | "-1" | "null" | "''" | "array()" | "[]" | "\"\""
    )
}

/// S1226: the first assignment to each parameter not taken by reference
/// whose value no path reads before it is overwritten.
fn reassigned_parameters<'t>(f: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let mut investigated: Vec<String> = parameter_names(f, src)
        .into_iter()
        .filter(|(_, by_ref)| !by_ref)
        .map(|(n, _)| n)
        .collect();
    if investigated.is_empty() {
        return Vec::new();
    }
    let Some(a) = analyze(f, src) else {
        return Vec::new();
    };
    investigated.retain(|p| !a.live_at_start.contains(p));
    let mut out = Vec::new();
    for n in own_nodes(f) {
        if investigated.is_empty() {
            break;
        }
        if !matches!(
            n.kind(),
            "assignment_expression" | "augmented_assignment_expression"
        ) {
            continue;
        }
        let Some(left) = n
            .child_by_field_name("left")
            .filter(|l| l.kind() == "variable_name")
        else {
            continue;
        };
        let name = text_of(left, src).trim_start_matches('$');
        if let Some(i) = investigated.iter().position(|p| p == name) {
            investigated.remove(i);
            out.push(n);
        }
    }
    out
}

/// S127: an assignment, `++` or `--` in a `for`'s body (or a nested one's
/// header) to a counter its header initializes.
fn updated_loop_counters<'t>(root: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for f in named_nodes(root, |n| n.kind() == "for_statement") {
        let counters: HashSet<&str> = f
            .child_by_field_name("initialize")
            .map(sequence)
            .unwrap_or_default()
            .into_iter()
            .filter_map(changed_variable)
            .map(|v| text_of(v, src))
            .collect();
        let Some(body) = f.child_by_field_name("body") else {
            continue;
        };
        if counters.is_empty() {
            continue;
        }
        for target in named_nodes(body, |n| changed_variable(n).is_some())
            .into_iter()
            .filter_map(changed_variable)
        {
            if counters.contains(text_of(target, src)) && seen.insert(target.id()) {
                out.push(target);
            }
        }
    }
    out
}

/// What an assignment, `++` or `--` changes.
fn changed_variable(n: Node) -> Option<Node> {
    match n.kind() {
        "assignment_expression"
        | "augmented_assignment_expression"
        | "reference_assignment_expression" => n.child_by_field_name("left"),
        "update_expression" => n.child_by_field_name("argument"),
        _ => None,
    }
}

/// S3801: a function (its name, or `function`) with both `return expr;`
/// and a bare `return;`.
fn inconsistent_returns<'t>(f: Node<'t>, _src: &[u8]) -> Option<Node<'t>> {
    let (mut with, mut without) = (false, false);
    for r in own_nodes(f)
        .into_iter()
        .filter(|n| n.kind() == "return_statement")
    {
        if statements(r).is_empty() {
            without = true;
        } else {
            with = true;
        }
    }
    (with && without).then(|| f.child_by_field_name("name").unwrap_or(f))
}

/// S6344: in a file's statements, or a function's or method's, a
/// `define()` of a constant one of them already defined.
fn redefined_constants<'t>(n: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let list = match n.kind() {
        "program" => statements(n),
        _ => match n.child_by_field_name("body") {
            Some(body) if body.kind() == "compound_statement" => statements(body),
            _ => return Vec::new(),
        },
    };
    let mut defined = HashSet::new();
    let mut out = Vec::new();
    for s in list
        .into_iter()
        .filter(|s| s.kind() == "expression_statement")
    {
        let Some(call) = statements(s)
            .into_iter()
            .next()
            .filter(|c| c.kind() == "function_call_expression")
        else {
            continue;
        };
        if called_function(call, src).as_deref() != Some("define") {
            continue;
        }
        let Some(name) = arguments(call).first().and_then(|a| plain_string(*a, src)) else {
            continue;
        };
        if !defined.insert(name) {
            out.push(call);
        }
    }
    out
}

// ---------------------------------------------------------------- expressions

/// S3981: `count($a) < 0`, `count($a) >= 0`, and the same with `0` on the
/// left.
fn count_compared_to_zero(n: Node, src: &[u8]) -> bool {
    let op = super::slang_rules::operator(n, src);
    let (Some(left), Some(right)) = (
        n.child_by_field_name("left"),
        n.child_by_field_name("right"),
    ) else {
        return false;
    };
    let (left, right) = (unparen(left), unparen(right));
    let zero = |e: Node| e.kind() == "integer" && text_of(e, src) == "0";
    let count = |e: Node| {
        e.kind() == "function_call_expression"
            && e.child_by_field_name("function")
                .is_some_and(|f| text_of(f, src).eq_ignore_ascii_case("count"))
    };
    (zero(left) && count(right) && matches!(op, ">" | "<="))
        || (count(left) && zero(right) && matches!(op, "<" | ">="))
}

/// S1697: `$a == null && $a->b`, `$a != null || $a->b`, `is_null($a) &&
/// $a->b`, `!is_null($a) || $a->b`: the tested expression.
fn null_dereference_in_condition<'t>(n: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let and = match super::slang_rules::operator(n, src)
        .to_ascii_lowercase()
        .as_str()
    {
        "&&" | "and" => true,
        "||" | "or" => false,
        _ => return None,
    };
    let tested = null_tested(unparen(n.child_by_field_name("left")?), and, src)?;
    let wanted = tokens(tested, src);
    let right = n.child_by_field_name("right")?;
    let dereferenced = named_nodes(right, |_| true).into_iter().any(|d| {
        let object = match d.kind() {
            "member_access_expression"
            | "nullsafe_member_access_expression"
            | "member_call_expression"
            | "nullsafe_member_call_expression" => d.child_by_field_name("object"),
            "scoped_property_access_expression" | "scoped_call_expression" => {
                d.child_by_field_name("scope")
            }
            "class_constant_access_expression" => statements(d).into_iter().next(),
            _ => None,
        };
        object.is_some_and(|o| tokens(unparen(o), src) == wanted)
    });
    dereferenced.then_some(tested)
}

/// What a condition tests to be null, for `&&` (`== null`, `is_null()`)
/// or not null, for `||` (`!= null`, `!is_null()`).
fn null_tested<'t>(left: Node<'t>, and: bool, src: &[u8]) -> Option<Node<'t>> {
    let is_null_call = |e: Node<'t>| -> Option<Node<'t>> {
        (e.kind() == "function_call_expression"
            && called_function(e, src).as_deref() == Some("is_null"))
        .then(|| arguments(e).into_iter().next())
        .flatten()
        .map(unparen)
    };
    match left.kind() {
        "binary_expression" => {
            let op = super::slang_rules::operator(left, src);
            let wanted = if and {
                matches!(op, "==" | "===")
            } else {
                matches!(op, "!=" | "!==" | "<>")
            };
            if !wanted {
                return None;
            }
            let l = unparen(left.child_by_field_name("left")?);
            let r = unparen(left.child_by_field_name("right")?);
            match (l.kind() == "null", r.kind() == "null") {
                (true, false) => Some(r),
                (false, true) => Some(l),
                _ => None,
            }
        }
        "function_call_expression" if and => is_null_call(left),
        "unary_op_expression" if !and && super::slang_rules::operator(left, src) == "!" => {
            is_null_call(unparen(left.child_by_field_name("argument")?))
        }
        _ => None,
    }
}

/// Whether an expression is a literal: a boolean, a number, a string
/// without interpolation, `null`, a heredoc, a nowdoc or a magic
/// constant; or arithmetic on literals.
fn is_value_constant(e: Node, src: &[u8]) -> bool {
    let mut stack = vec![e];
    while let Some(x) = stack.pop() {
        let x = unparen(x);
        match x.kind() {
            "binary_expression" => {
                stack.extend(x.child_by_field_name("left"));
                stack.extend(x.child_by_field_name("right"));
                if x.child_by_field_name("left").is_none()
                    || x.child_by_field_name("right").is_none()
                {
                    return false;
                }
            }
            _ if is_literal(x, src) => {}
            _ => return false,
        }
    }
    true
}

fn is_literal(x: Node, src: &[u8]) -> bool {
    match x.kind() {
        "boolean" | "integer" | "float" | "null" | "heredoc" | "nowdoc" => true,
        "string" | "encapsed_string" => is_plain_string(x, src),
        "name" => matches!(
            text_of(x, src).to_ascii_uppercase().as_str(),
            "__LINE__"
                | "__FILE__"
                | "__DIR__"
                | "__FUNCTION__"
                | "__CLASS__"
                | "__TRAIT__"
                | "__METHOD__"
                | "__NAMESPACE__"
        ),
        _ => false,
    }
}

/// Whether a condition is always the same: a value constant, an array, a
/// `new` or a closure.
fn is_boolean_constant(e: Node, src: &[u8]) -> bool {
    let e = unparen(e);
    match e.kind() {
        "binary_expression" => is_value_constant(e, src),
        "array_creation_expression" | "object_creation_expression" | "anonymous_function" => true,
        _ => is_literal(e, src),
    }
}

/// S5797: a condition always the same: of an `if` (unless its block
/// declares a class), an `elseif`, a ternary, a `!`, or an operand of a
/// logical operator that isn't itself constant.
fn constant_conditions<'t>(n: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let candidates: Vec<Node> = match n.kind() {
        "if_statement" if declares_class(n) => Vec::new(),
        "if_statement" | "else_if_clause" => n
            .child_by_field_name("condition")
            .map(|c| statements(c).into_iter().take(1).collect())
            .unwrap_or_default(),
        "conditional_expression" => n.child_by_field_name("condition").into_iter().collect(),
        "unary_op_expression" if super::slang_rules::operator(n, src) == "!" => {
            n.child_by_field_name("argument").into_iter().collect()
        }
        "binary_expression" => {
            let logical = matches!(
                super::slang_rules::operator(n, src)
                    .to_ascii_lowercase()
                    .as_str(),
                "&&" | "||" | "and" | "or" | "xor"
            );
            if !logical || is_boolean_constant(n, src) {
                return Vec::new();
            }
            [
                n.child_by_field_name("left"),
                n.child_by_field_name("right"),
            ]
            .into_iter()
            .flatten()
            .collect()
        }
        _ => Vec::new(),
    };
    candidates
        .into_iter()
        .filter(|c| is_boolean_constant(*c, src))
        .collect()
}

/// Whether an `if`'s block declares a class or an interface.
fn declares_class(n: Node) -> bool {
    n.child_by_field_name("body")
        .filter(|b| b.kind() == "compound_statement")
        .is_some_and(|b| {
            statements(b)
                .iter()
                .any(|s| matches!(s.kind(), "class_declaration" | "interface_declaration"))
        })
}

/// The binary operators whose statement does nothing.
const USELESS_OPERATORS: &[&str] = &[
    "==",
    "===",
    "!=",
    "!==",
    "<",
    ">",
    "<=",
    ">=",
    "+",
    "-",
    "%",
    "*",
    "/",
    "<<",
    ">>",
    "instanceof",
    "<>",
    ".",
];

/// S905: the statements that only compute a value: a comparison,
/// arithmetic or concatenation, a literal, a closure, a negation. Not in a
/// file with inline HTML (a template).
fn useless_expressions<'t>(root: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let nodes = named_nodes(root, |n| {
        matches!(n.kind(), "text" | "expression_statement")
    });
    let html = nodes
        .iter()
        .any(|n| n.kind() == "text" && !text_of(*n, src).trim().is_empty());
    if html {
        return Vec::new();
    }
    nodes
        .into_iter()
        .filter(|s| s.kind() == "expression_statement" && !after_echo_tag(*s, src))
        .filter(|s| {
            statements(*s)
                .first()
                .is_some_and(|e| does_nothing(*e, src))
        })
        .collect()
}

/// Whether a statement is what `<?= ... ?>` echoes.
fn after_echo_tag(s: Node, src: &[u8]) -> bool {
    let tag = s.prev_sibling().and_then(|p| match p.kind() {
        "text_interpolation" => children(p).last().copied(),
        _ => Some(p),
    });
    tag.is_some_and(|t| t.kind() == "php_tag" && text_of(t, src) == "<?=")
}

fn does_nothing(e: Node, src: &[u8]) -> bool {
    match e.kind() {
        "arrow_function" | "anonymous_function" | "integer" | "float" | "null" | "boolean" => true,
        "unary_op_expression" => matches!(super::slang_rules::operator(e, src), "-" | "+" | "!"),
        "string" | "encapsed_string" => {
            !text_of(e, src).contains("@phan-var") || !is_plain_string(e, src)
        }
        "binary_expression" => USELESS_OPERATORS.contains(
            &super::slang_rules::operator(e, src)
                .to_ascii_lowercase()
                .as_str(),
        ),
        _ => false,
    }
}

/// PHP's functions that only return a result (S2201).
const PURE_FUNCTIONS: &[&str] = &[
    "addcslashes",
    "addslashes",
    "bin2hex",
    "chop",
    "chr",
    "chunk_split",
    "convert_cyr_string",
    "convert_uudecode",
    "convert_uuencode",
    "count_chars",
    "crc32",
    "crypt",
    "explode",
    "get_html_translation_table",
    "hebrev",
    "hebrevc",
    "hex2bin",
    "html_entity_decode",
    "htmlentities",
    "htmlspecialchars_decode",
    "htmlspecialchars",
    "implode",
    "join",
    "lcfirst",
    "levenshtein",
    "localeconv",
    "ltrim",
    "md5",
    "metaphone",
    "money_format",
    "nl_langinfo",
    "nl2br",
    "number_format",
    "ord",
    "quoted_printable_decode",
    "quoted_printable_encode",
    "quotemeta",
    "rtrim",
    "sha1",
    "soundex",
    "sprintf",
    "str_getcsv",
    "str_pad",
    "str_repeat",
    "str_rot13",
    "str_shuffle",
    "str_split",
    "str_word_count",
    "strcasecmp",
    "strchr",
    "strcmp",
    "strcoll",
    "strcspn",
    "strip_tags",
    "stripcslashes",
    "stripos",
    "stripslashes",
    "stristr",
    "strlen",
    "strnatcasecmp",
    "strnatcmp",
    "strncasecmp",
    "strncmp",
    "strpbrk",
    "strpos",
    "strrchr",
    "strrev",
    "strripos",
    "strrpos",
    "strspn",
    "strstr",
    "strtolower",
    "strtoupper",
    "strtr",
    "substr_compare",
    "substr_count",
    "substr_replace",
    "substr",
    "trim",
    "ucfirst",
    "ucwords",
    "wordwrap",
    "array_change_key_case",
    "array_chunk",
    "array_column",
    "array_combine",
    "array_count_values",
    "array_diff_assoc",
    "array_diff_key",
    "array_diff",
    "array_fill_keys",
    "array_fill",
    "array_flip",
    "array_intersect_assoc",
    "array_intersect_key",
    "array_intersect",
    "array_key_exists",
    "array_keys",
    "array_merge_recursive",
    "array_merge",
    "array_pad",
    "array_product",
    "array_rand",
    "array_reduce",
    "array_replace_recursive",
    "array_replace",
    "array_reverse",
    "array_search",
    "array_slice",
    "array_sum",
    "array_unique",
    "array_values",
    "array",
    "compact",
    "count",
    "current",
    "in_array",
    "key_exists",
    "key",
    "pos",
    "range",
    "sizeof",
    "boolval",
    "debug_zval_dump",
    "doubleval",
    "empty",
    "floatval",
    "get_defined_vars",
    "get_resource_type",
    "gettype",
    "intval",
    "is_array",
    "is_bool",
    "is_double",
    "is_float",
    "is_int",
    "is_integer",
    "is_iterable",
    "is_long",
    "is_null",
    "is_numeric",
    "is_object",
    "is_real",
    "is_resource",
    "is_scalar",
    "is_string",
    "isset",
    "serialize",
    "strval",
    "unserialize",
    "get_called_class",
    "get_class_methods",
    "get_class_vars",
    "get_class",
    "get_declared_classes",
    "get_declared_interfaces",
    "get_declared_traits",
    "get_object_vars",
    "get_parent_class",
    "is_a",
    "is_subclass_of",
    "method_exists",
    "property_exists",
    "ctype_alnum",
    "ctype_alpha",
    "ctype_cntrl",
    "ctype_digit",
    "ctype_graph",
    "ctype_lower",
    "ctype_print",
    "ctype_punct",
    "ctype_space",
    "ctype_upper",
    "ctype_xdigit",
    "filter_has_var",
    "filter_id",
    "filter_input_array",
    "filter_input",
    "filter_list",
    "filter_var_array",
    "filter_var",
    "func_get_arg",
    "func_get_args",
    "func_num_args",
    "function_exists",
    "get_defined_functions",
];

/// S2201: a call to a function that only returns a result, as a statement
/// or in a `for`'s initialization or update: the callee.
fn ignored_return_values<'t>(n: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let expressions: Vec<Node> = match n.kind() {
        "for_statement" => ["initialize", "update"]
            .into_iter()
            .filter_map(|f| n.child_by_field_name(f))
            .flat_map(sequence)
            .collect(),
        _ => statements(n).into_iter().take(1).collect(),
    };
    expressions
        .into_iter()
        .map(unparen)
        .filter_map(|e| match e.kind() {
            "function_call_expression" => {
                let name = e.child_by_field_name("function")?;
                let text = text_of(name, src);
                let text = text.strip_prefix('\\').unwrap_or(text).to_ascii_lowercase();
                PURE_FUNCTIONS.contains(&text.as_str()).then_some(name)
            }
            "array_creation_expression"
                if text_of(e, src)
                    .get(..5)
                    .is_some_and(|t| t.eq_ignore_ascii_case("array")) =>
            {
                e.child(0)
            }
            _ => None,
        })
        .collect()
}

/// PHP's functions that return nothing (S3699).
const VOID_FUNCTIONS: &[&str] = &[
    "__halt_compiler",
    "apd_clunk",
    "apd_croak",
    "apd_dump_function_table",
    "apd_set_session",
    "apd_set_session_trace",
    "clearstatcache",
    "closedir",
    "counter_bump",
    "counter_bump_value",
    "counter_reset",
    "counter_reset_value",
    "curl_close",
    "curl_multi_close",
    "curl_reset",
    "curl_share_close",
    "cyrus_authenticate",
    "dba_close",
    "debug_print_backtrace",
    "debug_zval_dump",
    "define_syslog_variables",
    "dio_close",
    "echo",
    "eio_cancel",
    "eio_grp_add",
    "eio_grp_cancel",
    "eio_grp_limit",
    "eio_init",
    "eio_set_max_idle",
    "eio_set_max_parallel",
    "eio_set_max_poll_reqs",
    "eio_set_max_poll_time",
    "eio_set_min_parallel",
    "enchant_dict_add_to_session",
    "error_clear_last",
    "event_base_free",
    "event_buffer_fd_set",
    "event_buffer_free",
    "event_buffer_timeout_set",
    "event_buffer_watermark_set",
    "event_free",
    "exit",
    "fam_close",
    "fann_print_error",
    "fann_reset_errno",
    "fann_reset_errstr",
    "fann_set_error_log",
    "fbsql_set_characterset",
    "fbsql_set_transaction",
    "fdf_close",
    "fdf_header",
    "flush",
    "gc_disable",
    "gc_enable",
    "geoip_setup_custom_directory",
    "gnupg_seterrormode",
    "gupnp_context_set_subscription_timeout",
    "header",
    "header_remove",
    "ibase_blob_add",
    "imagecolorset",
    "imagepalettecopy",
    "ini_restore",
    "libxml_clear_errors",
    "libxml_set_external_entity_loader",
    "libxml_set_streams_context",
    "m_destroyengine",
    "mailparse_msg_extract_part",
    "maxdb_debug",
    "maxdb_free_result",
    "maxdb_server_end",
    "maxdb_stmt_free_result",
    "ming_setcubicthreshold",
    "ming_setscale",
    "ming_setswfcompression",
    "ming_useconstants",
    "ming_useswfversion",
    "mqseries_back",
    "mqseries_begin",
    "mqseries_close",
    "mqseries_cmit",
    "mqseries_conn",
    "mqseries_connx",
    "mqseries_disc",
    "mqseries_get",
    "mqseries_inq",
    "mqseries_open",
    "mqseries_put",
    "mqseries_put1",
    "mqseries_set",
    "msession_disconnect",
    "msession_set_array",
    "mssql_min_error_severity",
    "mssql_min_message_severity",
    "mt_srand",
    "mysqli_embedded_server_end",
    "mysqli_free_result",
    "mysqli_set_local_infile_default",
    "mysqli_stmt_data_seek",
    "mysqli_stmt_free_result",
    "newt_bell",
    "ob_clean",
    "ob_flush",
    "ob_implicit_flush",
    "oci_internal_debug",
    "odbc_close",
    "odbc_close_all",
    "openssl_free_key",
    "openssl_pkey_free",
    "openssl_x509_free",
    "parse_str",
    "passthru",
    "readline_callback_read_char",
    "readline_on_new_line",
    "readline_redisplay",
    "register_shutdown_function",
    "restore_include_path",
    "rewinddir",
    "rrdc_disconnect",
    "session_abort",
    "session_register_shutdown",
    "session_reset",
    "session_set_cookie_params",
    "session_unset",
    "session_write_close",
    "setproctitle",
    "shmop_close",
    "snmp_set_oid_numeric_print",
    "socket_clear_error",
    "socket_close",
    "spl_autoload",
    "spl_autoload_call",
    "sqlite_busy_timeout",
    "sqlite_close",
    "sqlite_create_aggregate",
    "sqlite_create_function",
    "srand",
    "stats_rand_setall",
    "stomp_set_read_timeout",
    "stream_bucket_append",
    "stream_bucket_prepend",
    "svn_auth_set_parameter",
    "sybase_deadlock_retry_count",
    "sybase_min_client_severity",
    "sybase_min_error_severity",
    "sybase_min_message_severity",
    "sybase_min_server_severity",
    "tidy_load_config",
    "trader_set_compat",
    "trader_set_unstable_period",
    "unregister_tick_function",
    "unset",
    "usleep",
    "var_dump",
    "variant_set",
    "variant_set_type",
    "xhprof_enable",
    "xhprof_sample_enable",
    "zip_close",
];

/// The file's functions, by lower-case name: None for a name declared
/// twice (conditionally).
type Functions = HashMap<String, Option<FunctionInfo>>;

/// What a call needs to know of the function it calls.
struct FunctionInfo {
    /// Its parameters: name (with `$`), whether it has a default, whether
    /// it's variadic.
    parameters: Vec<(String, bool, bool)>,
    /// Whether it reads its arguments with `func_get_args()` and the like.
    reads_arguments: bool,
    /// Whether it returns nothing: no `return` (nor `yield`), no return
    /// type, or `void`.
    returns_nothing: bool,
}

/// The file's functions (not methods), once per file.
fn file_functions(n: Node, src: &[u8]) -> Rc<Functions> {
    js_index::memo(src, ("php_functions", b""), || {
        let mut out = Functions::new();
        for f in named_nodes(root_of(n), |f| f.kind() == "function_definition") {
            let Some(name) = f.child_by_field_name("name").map(|n| lower_name(n, src)) else {
                continue;
            };
            let info = function_info(f, src);
            out.entry(name)
                .and_modify(|e| *e = None)
                .or_insert(Some(info));
        }
        out
    })
}

fn function_info(f: Node, src: &[u8]) -> FunctionInfo {
    let parameters = super::php_parity::parameters(f)
        .into_iter()
        .map(|(name, p)| {
            (
                text_of(name, src).to_string(),
                p.child_by_field_name("default_value").is_some(),
                p.kind() == "variadic_parameter",
            )
        })
        .collect();
    let own = own_nodes(f);
    let reads_arguments = own.iter().any(|c| {
        c.kind() == "function_call_expression"
            && called_function(*c, src).is_some_and(|n| {
                matches!(
                    n.as_str(),
                    "func_get_args" | "func_get_arg" | "func_num_args"
                )
            })
    });
    let returns = own
        .iter()
        .any(|c| matches!(c.kind(), "return_statement" | "yield_expression"));
    let typed = f
        .child_by_field_name("return_type")
        .is_some_and(|t| !text_of(t, src).eq_ignore_ascii_case("void"));
    FunctionInfo {
        parameters,
        reads_arguments,
        returns_nothing: !returns && !typed,
    }
}

/// The function of the file a call calls, if the file declares it once.
fn called_in_file(call: Node, src: &[u8]) -> Option<(Rc<Functions>, String)> {
    let f = call.child_by_field_name("function")?;
    if f.kind() != "name" {
        return None;
    }
    let name = lower_name(f, src);
    let functions = file_functions(call, src);
    matches!(functions.get(&name), Some(Some(_))).then_some((functions, name))
}

/// S3699: the callee of a call whose result is used, to a function that
/// returns nothing: one of PHP's, or one the file declares; or to a method
/// of the file's classes, called on `$this`, `self`, `static` or the
/// class.
fn void_result_used<'t>(call: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    // `f(...)` makes a closure: it calls nothing.
    let callable = call.child_by_field_name("arguments").is_some_and(|a| {
        statements(a)
            .iter()
            .any(|k| k.kind() == "variadic_placeholder")
    });
    if callable {
        return None;
    }
    if call.kind() != "function_call_expression" {
        let name = call.child_by_field_name("name")?;
        return (calls_void_method(call, name, src) && value_used(call)).then_some(name);
    }
    let callee = call.child_by_field_name("function")?;
    let text = text_of(callee, src);
    let text = text.strip_prefix('\\').unwrap_or(text).to_ascii_lowercase();
    let void = VOID_FUNCTIONS.contains(&text.as_str())
        || called_in_file(call, src).is_some_and(|(functions, name)| {
            matches!(functions.get(&name), Some(Some(info)) if info.returns_nothing)
        });
    (void && value_used(call)).then_some(callee)
}

/// Whether a method call calls a method of the file's classes that
/// returns nothing.
fn calls_void_method(call: Node, name: Node, src: &[u8]) -> bool {
    let method = lower_name(name, src);
    let types = file_types(call, src);
    if !types
        .decls
        .values()
        .any(|d| d.void_methods.contains(&method))
    {
        return false;
    }
    let class = match call.kind() {
        "member_call_expression" => call
            .child_by_field_name("object")
            .filter(|o| o.kind() == "variable_name" && text_of(*o, src) == "$this")
            .and_then(|_| enclosing_class(call, src, &types)),
        _ => match call.child_by_field_name("scope") {
            Some(s) if s.kind() == "relative_scope" => match lower_name(s, src).as_str() {
                "self" | "static" => enclosing_class(call, src, &types),
                _ => None,
            },
            Some(s) if matches!(s.kind(), "name" | "qualified_name") => {
                Some(resolve(s, src, &types.namespace))
            }
            _ => None,
        },
    };
    class
        .and_then(|c| types.decls.get(&c))
        .is_some_and(|d| d.void_methods.contains(&method))
}

/// The qualified name of the class a node is in.
fn enclosing_class(n: Node, src: &[u8], types: &Types) -> Option<String> {
    let class = std::iter::successors(n.parent(), Node::parent)
        .find(|p| {
            matches!(
                p.kind(),
                "class_declaration" | "anonymous_class" | "trait_declaration"
            )
        })
        .filter(|p| p.kind() == "class_declaration")?;
    Some(resolve_declared(
        text_of(class.child_by_field_name("name")?, src),
        &types.namespace,
    ))
}

/// Whether the value of an expression is used: not as a statement, an
/// arrow function's body, `new`'s arguments, the right of `&&`/`||` or the
/// branches of a ternary in a statement, or a `for` clause but the last
/// condition.
fn value_used(e: Node) -> bool {
    let mut child = e;
    while let Some(parent) = child.parent() {
        match parent.kind() {
            "object_creation_expression" | "expression_statement" | "arrow_function" => {
                return false;
            }
            "parenthesized_expression"
            | "error_suppression_expression"
            | "match_conditional_expression"
            | "match_default_expression"
            | "match_block"
            | "match_expression" => {}
            "binary_expression" if is_logical(parent) => {
                if parent.child_by_field_name("left") == Some(child) {
                    return true;
                }
            }
            "conditional_expression" => {
                if parent.child_by_field_name("condition") == Some(child) {
                    return true;
                }
            }
            "sequence_expression" => {
                let top = std::iter::successors(Some(parent), Node::parent)
                    .take_while(|p| p.kind() == "sequence_expression")
                    .last()
                    .unwrap_or(parent);
                return match top.parent() {
                    Some(f) if f.kind() == "for_statement" => last_condition(f) == Some(child),
                    _ => true,
                };
            }
            "for_statement" => return last_condition(parent) == Some(child),
            _ => return true,
        }
        child = parent;
    }
    true
}

/// Whether a binary expression is `&&`, `||`, `and` or `or`.
fn is_logical(n: Node) -> bool {
    n.child_by_field_name("operator").is_some_and(|o| {
        matches!(
            o.kind().to_ascii_lowercase().as_str(),
            "&&" | "||" | "and" | "or"
        )
    })
}

/// A `for`'s last condition.
fn last_condition(f: Node) -> Option<Node> {
    f.child_by_field_name("condition")
        .and_then(|c| sequence(c).last().copied())
}

/// S930: the callee of a call to a function of the file with too many
/// arguments (unless it's variadic) or too few (unless a `...` spreads
/// some). Not for a function reading `func_get_args()`.
fn wrong_argument_count<'t>(call: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let (functions, name) = called_in_file(call, src)?;
    let Some(Some(info)) = functions.get(&name) else {
        return None;
    };
    if info.reads_arguments {
        return None;
    }
    let args = arguments(call);
    let variadic = info.parameters.last().is_some_and(|(_, _, v)| *v);
    let required = info.parameters.iter().filter(|(_, d, v)| !d && !v).count();
    let spread = args.iter().any(|a| a.kind() == "variadic_unpacking");
    let wrong =
        (!variadic && args.len() > info.parameters.len()) || (!spread && args.len() < required);
    wrong
        .then(|| call.child_by_field_name("function"))
        .flatten()
}

/// S2234: a call to a function, or static method, of the file, passing
/// variables named after its parameters, all of them, in another order.
fn swapped_arguments(call: Node, src: &[u8]) -> bool {
    let Some(list) = call.child_by_field_name("arguments") else {
        return false;
    };
    let args: Vec<Node> = statements(list)
        .into_iter()
        .filter(|a| a.kind() == "argument")
        .collect();
    if args.len() < 2 || args.iter().any(|a| a.child_by_field_name("name").is_some()) {
        return false;
    }
    let Some(parameters) = called_parameters(call, src) else {
        return false;
    };
    let passed: Vec<&str> = arguments(call)
        .into_iter()
        .filter(|a| a.kind() == "variable_name")
        .map(|a| text_of(a, src))
        .collect();
    passed.len() == parameters.len()
        && passed != parameters.iter().map(String::as_str).collect::<Vec<_>>()
        && passed.iter().copied().collect::<HashSet<_>>()
            == parameters
                .iter()
                .map(String::as_str)
                .collect::<HashSet<_>>()
}

/// The parameters' names (with `$`) of the function, or static method
/// (`C::m()`, `C` declared in the file), a call calls.
fn called_parameters(call: Node, src: &[u8]) -> Option<Vec<String>> {
    if call.kind() == "function_call_expression" {
        let (functions, name) = called_in_file(call, src)?;
        let info = functions.get(&name)?.as_ref()?;
        return Some(info.parameters.iter().map(|(p, _, _)| p.clone()).collect());
    }
    let scope = call
        .child_by_field_name("scope")
        .filter(|s| s.kind() == "name")?;
    let method = lower_name(call.child_by_field_name("name")?, src);
    let types = file_types(call, src);
    let class = types.decls.get(&resolve(scope, src, &types.namespace))?;
    class.parameters.get(&method).cloned()
}

/// PHP's file functions, whose arguments are paths (S1075).
const FILE_FUNCTIONS: &[&str] = &[
    "basename",
    "chgrp",
    "chmod",
    "chown",
    "clearstatcache",
    "copy",
    "delete",
    "dirname",
    "disk_free_space",
    "disk_total_space",
    "diskfreespace",
    "fclose",
    "feof",
    "fflush",
    "fgetc",
    "fgetcsv",
    "fgets",
    "fgetss",
    "file_exists",
    "file_get_contents",
    "file_put_contents",
    "file",
    "fileatime",
    "filectime",
    "filegroup",
    "fileinode",
    "filemtime",
    "fileowner",
    "fileperms",
    "filesize",
    "filetype",
    "flock",
    "fnmatch",
    "fopen",
    "fpassthru",
    "fputcsv",
    "fputs",
    "fread",
    "fscanf",
    "fseek",
    "fstat",
    "ftell",
    "ftruncate",
    "fwrite",
    "glob",
    "is_dir",
    "is_executable",
    "is_file",
    "is_link",
    "is_readable",
    "is_uploaded_file",
    "is_writable",
    "is_writeable",
    "lchgrp",
    "lchown",
    "link",
    "linkinfo",
    "lstat",
    "mkdir",
    "move_uploaded_file",
    "parse_ini_file",
    "parse_ini_string",
    "pathinfo",
    "pclose",
    "popen",
    "readfile",
    "readlink",
    "realpath_cache_get",
    "realpath_cache_size",
    "realpath",
    "rename",
    "rewind",
    "rmdir",
    "set_file_buffer",
    "stat",
    "symlink",
    "tempnam",
    "tmpfile",
    "touch",
    "umask",
    "unlink",
];

/// S1075: a URI (`scheme://...`, not about PHP) in a string, stored in a
/// variable, property or constant named for a path or a file name, or
/// passed to a file function or an `http_*` one.
fn hardcoded_uris<'t>(n: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let named_for_path = |name: Node| {
        let t = text_of(name, src).to_ascii_lowercase();
        t.contains("path") || t.contains("filename")
    };
    let values: Vec<Node> = match n.kind() {
        "assignment_expression" => n
            .child_by_field_name("left")
            .filter(|l| l.kind() == "variable_name" && named_for_path(*l))
            .and_then(|_| n.child_by_field_name("right"))
            .into_iter()
            .collect(),
        "property_element" => n
            .child_by_field_name("name")
            .filter(|name| named_for_path(*name))
            .and_then(|_| n.child_by_field_name("default_value"))
            .into_iter()
            .collect(),
        "static_variable_declaration" => n
            .child_by_field_name("name")
            .filter(|name| named_for_path(*name))
            .and_then(|_| n.child_by_field_name("value"))
            .into_iter()
            .collect(),
        "const_element" => {
            let parts = statements(n);
            match (parts.first(), parts.last()) {
                (Some(name), Some(value)) if name != value && named_for_path(*name) => vec![*value],
                _ => Vec::new(),
            }
        }
        _ => match called_function(n, src) {
            Some(f) if f.starts_with("http_") || FILE_FUNCTIONS.contains(&f.as_str()) => {
                arguments(n)
            }
            _ => Vec::new(),
        },
    };
    values
        .into_iter()
        .filter(|v| is_uri(unparen(*v), src))
        .collect()
}

/// Whether a string without interpolation starts with `scheme://` and
/// isn't about PHP.
fn is_uri(n: Node, src: &[u8]) -> bool {
    if !matches!(n.kind(), "string" | "encapsed_string") || !is_plain_string(n, src) {
        return false;
    }
    let text = text_of(n, src);
    let value = text.get(1..).unwrap_or_default();
    if value.lines().next().unwrap_or_default().contains("php") {
        return false;
    }
    let scheme_end = value
        .find(|c: char| !(c.is_ascii_alphabetic() || matches!(c, '+' | '.' | '-')))
        .unwrap_or(value.len());
    scheme_end > 0
        && value[scheme_end..]
            .strip_prefix("://")
            .and_then(|rest| rest.chars().next())
            .is_some_and(|c| c != '$')
}

/// S4143: in a block or the file, `$a[key] = value;` when the same key of
/// `$a` was stored by an earlier statement, and nothing read `$a` (or
/// jumped) in between, nor reads it in the value.
fn overwritten_array_elements<'t>(list: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let mut written: Vec<(String, String)> = Vec::new();
    let mut out = Vec::new();
    for s in statements(list) {
        match array_key_write(s, src) {
            Some((var, key, value)) => {
                let entry = (var.to_string(), key.to_string());
                if written.contains(&entry) && !reads(value, var, src) {
                    out.push(s);
                }
                if !written.contains(&entry) {
                    written.push(entry);
                }
            }
            None => written.retain(|(var, _)| !reads(s, var, src)),
        }
    }
    out
}

/// `$a[key] = value;`, with a literal key and `$a` not a superglobal: the
/// variable, the key as written, and the value.
fn array_key_write<'t, 'a>(s: Node<'t>, src: &'a [u8]) -> Option<(&'a str, &'a str, Node<'t>)> {
    if s.kind() != "expression_statement" {
        return None;
    }
    let assignment = statements(s)
        .into_iter()
        .next()
        .filter(|a| a.kind() == "assignment_expression")?;
    let target = assignment
        .child_by_field_name("left")
        .filter(|l| l.kind() == "subscript_expression")?;
    let parts = statements(target);
    let (var, key) = match parts.as_slice() {
        [var, key] => (*var, *key),
        _ => return None,
    };
    let name = text_of(var, src);
    let superglobal = SUPERGLOBALS.contains(&name.trim_start_matches('$'));
    let literal = matches!(key.kind(), "integer" | "float")
        || (matches!(key.kind(), "string" | "encapsed_string") && is_plain_string(key, src));
    if var.kind() != "variable_name" || superglobal || !literal {
        return None;
    }
    Some((
        name,
        text_of(key, src),
        assignment.child_by_field_name("right")?,
    ))
}

/// Whether code reads a variable, or jumps (`return`, `break`...).
fn reads(n: Node, var: &str, src: &[u8]) -> bool {
    named_nodes(n, |_| true)
        .into_iter()
        .any(|x| match x.kind() {
            "variable_name" => text_of(x, src) == var,
            "return_statement" | "break_statement" | "continue_statement" | "throw_expression" => {
                true
            }
            _ => false,
        })
}

// ---------------------------------------------------------------- layout

/// S1109: a block's `}` on the line of its last statement (or another
/// token), when the block spans lines: of a statement block, a `switch`,
/// a class or a trait's `use`.
fn misplaced_right_brace<'t>(block: Node<'t>, _src: &[u8]) -> Option<Node<'t>> {
    let kids = children(block);
    let (open, close) = (*kids.first()?, *kids.last()?);
    if open.kind() != "{" || close.kind() != "}" {
        return None;
    }
    if block.kind() == "declaration_list"
        && !block
            .parent()
            .is_some_and(|p| matches!(p.kind(), "class_declaration" | "anonymous_class"))
    {
        return None;
    }
    let before = kids[..kids.len() - 1]
        .iter()
        .rev()
        .find(|k| k.kind() != "comment")?;
    let row = close.start_position().row;
    (row != open.start_position().row && row == last_token_row(*before)).then_some(close)
}

/// The line of a node's last token. Inline HTML (`?> ... <?php`) is one
/// token, on the line where it starts.
fn last_token_row(n: Node) -> usize {
    let mut last = n;
    loop {
        if last.kind() == "text_interpolation" {
            return last.start_position().row;
        }
        match last.child(last.child_count().saturating_sub(1)) {
            Some(child) if last.child_count() > 0 => last = child,
            _ => return last.start_position().row,
        }
    }
}

/// The statements of a block, the file or a `switch` clause.
fn listed_statements(list: Node) -> Vec<Node> {
    let value = list.child_by_field_name("value");
    statements(list)
        .into_iter()
        .filter(|s| Some(*s) != value)
        .collect()
}

/// The statement an `if` runs last: its `else`'s, or its last
/// `elseif`'s, or its own, through `else if`.
fn last_statement_of_if(mut n: Node) -> Option<Node> {
    for _ in 0..200 {
        let mut c = n.walk();
        let alternatives: Vec<Node> = n.children_by_field_name("alternative", &mut c).collect();
        let body = match alternatives.last() {
            Some(alt) => alt.child_by_field_name("body")?,
            None => n.child_by_field_name("body")?,
        };
        if body.kind() == "if_statement"
            && alternatives
                .last()
                .is_some_and(|a| a.kind() == "else_clause")
        {
            n = body;
            continue;
        }
        return Some(body);
    }
    None
}

/// S2681: after an `if` or a loop whose body (unbraced) is one statement,
/// the first of the statements below indented as if they were in it too.
fn misleadingly_indented<'t>(list: Node<'t>, _src: &[u8]) -> Vec<Node<'t>> {
    let list = listed_statements(list);
    let mut out = Vec::new();
    for (i, s) in list.iter().enumerate() {
        let inner = match s.kind() {
            "if_statement" => last_statement_of_if(*s),
            "for_statement" | "foreach_statement" | "while_statement" => {
                s.child_by_field_name("body")
            }
            _ => None,
        };
        let Some(inner) =
            inner.filter(|b| !matches!(b.kind(), "compound_statement" | "colon_block"))
        else {
            continue;
        };
        let header_end = match s.kind() {
            "if_statement" | "while_statement" => s.child_by_field_name("condition"),
            _ => s.child_by_field_name("body").and_then(|b| b.prev_sibling()),
        };
        let Some(header_end) = header_end else {
            continue;
        };
        out.extend(first_misindented(s, header_end, inner, &list[i + 1..]));
    }
    out
}

/// The first of `following` indented as if it were in the block of
/// `parent` (a statement whose header ends at `header_end`, whose last
/// statement is `inner`).
fn first_misindented<'t>(
    parent: &Node,
    header_end: Node,
    inner: Node,
    following: &[Node<'t>],
) -> Option<Node<'t>> {
    let column = parent.start_position().column;
    let one_liner = inner.start_position().row == header_end.end_position().row;
    let mut last_line = inner.start_position().row;
    let mut last_column = inner.start_position().column;
    let mut first = None;
    for s in following {
        if matches!(s.kind(), "text_interpolation" | "text") {
            continue;
        }
        let (line, col) = (s.start_position().row, s.start_position().column);
        if col < column || line >= last_line + 4 {
            break;
        }
        if col == column && (one_liner || col != last_column || line != last_line + 1) {
            break;
        }
        first.get_or_insert(*s);
        last_line = line;
        last_column = col;
    }
    first
}

/// The first statement a control structure runs, when it isn't a block.
fn first_unbraced_statement(n: Node) -> Option<Node> {
    let body = n.child_by_field_name("body")?;
    match body.kind() {
        "compound_statement" => None,
        "colon_block" => statements(body).into_iter().next().or_else(|| {
            std::iter::successors(body.next_named_sibling(), |s| s.next_named_sibling())
                .find(|s| !matches!(s.kind(), "else_if_clause" | "else_clause" | "comment"))
        }),
        _ => Some(body),
    }
}

/// S3973: the keyword of an `if`, `elseif`, `else` or loop whose unbraced
/// statement starts in the keyword's column.
fn unindented_conditional<'t>(n: Node<'t>, _src: &[u8]) -> Option<Node<'t>> {
    let keyword = n.child(0)?;
    let first = first_unbraced_statement(n)?;
    if first.kind() == "compound_statement" {
        return None;
    }
    (keyword.start_position().column == first.start_position().column).then_some(keyword)
}

/// S3972: an `if` on the line of the `}` that closes the block an `if`,
/// `elseif` or `else` visited just before runs (in the file's order).
fn if_on_closing_line<'t>(root: Node<'t>, _src: &[u8]) -> Vec<Node<'t>> {
    let mut out = Vec::new();
    let mut previous_close: Option<usize> = None;
    for n in named_nodes(root, |n| {
        matches!(n.kind(), "if_statement" | "else_if_clause" | "else_clause")
    }) {
        if let (true, Some(close), Some(keyword)) =
            (n.kind() == "if_statement", previous_close, n.child(0))
            && keyword.start_position().row == close
        {
            out.push(keyword);
        }
        previous_close = n
            .child_by_field_name("body")
            .filter(|b| b.kind() == "compound_statement")
            .filter(|b| b.start_position().row != b.end_position().row)
            .map(|b| b.end_position().row);
    }
    out
}

#[cfg(test)]
mod tests {
    use crate::analysis::tests::flagged_php as flagged;

    #[test]
    fn unused_private_members_count_any_use_in_the_class() {
        let src = "class A {\n    private $used;\n    private $unused;\n    private static $s;\n    private const C = 1;\n    private const D = 2;\n    public function __construct(private $p, private $q) {}\n    public function f() {\n        echo $this->used, static::$s, self::C, $this->p;\n        $this->$name;\n    }\n}\n";
        assert_eq!(flagged("php/unused-private-field", src), [3, 6, 7]);
        let src = "class A {\n    private function used() {}\n    private function unused() {}\n    private function named() {}\n    private function __get($n) {}\n    private function rec() { $this->rec(); }\n    private function callable() {}\n    public function f() {\n        $this->used();\n        $g = [$this, 'named'];\n        $h = self::callable(...);\n    }\n}\nclass B {\n    private function hidden() {}\n    public function __call($n, $a) { return call_user_func_array([$this, $n], $a); }\n}\n";
        assert_eq!(flagged("php/unused-private-method", src), [3, 7]);
    }

    #[test]
    fn a_store_is_dead_when_overwritten_before_any_read() {
        let src = "function f($x) {\n    $a = load();\n    $a = load();\n    echo $a;\n    $b = load();\n    if ($x) {\n        $b = 2;\n    }\n    echo $b;\n    $c = null;\n    $c = load();\n    $d = load();\n    while ($x) {\n        echo $d;\n        $d = load();\n    }\n    $e = load();\n    $f = function () use ($e) { return $e; };\n    $e = load();\n    return [$c, $f];\n}\n";
        assert_eq!(flagged("php/dead-store", src), [2, 19]);
        // Not in a function with a `try`, nor for a reference.
        let src = "function f() {\n    $a = load();\n    $a = load();\n    try { echo $a; } finally {}\n}\nfunction g() {\n    $a = load();\n    $a = load();\n    $b = &$a;\n    return $b;\n}\n";
        assert!(flagged("php/dead-store", src).is_empty());
    }

    #[test]
    fn dead_stores_as_sonarqube_counts_them() {
        // One per variable of a `list()`; a write in a call's argument, a
        // superglobal and a variable a closure takes by reference aren't.
        let src = "function f($x) {\n    list($w, $h) = load();\n    $w = 1;\n    $h = 2;\n    g($c = load());\n    $c = load();\n    $_POST = load();\n    $k = load();\n    $f = function () use (&$k) { return $k; };\n    $k = load();\n    return [$w, $h, $c, $f];\n}\n";
        assert_eq!(flagged("php/dead-store", src), [2, 2, 10]);
    }

    #[test]
    fn a_void_method_of_the_class_called_on_this() {
        let src = "class A {\n    public function none() { echo 1; }\n    public function some() { return 1; }\n    public function f() {\n        $a = $this->none();\n        $b = self::none();\n        $c = $this->some();\n        $d = $other->none();\n        $e = $this->none(...);\n        return [$a, $b, $c, $d, $e];\n    }\n}\n";
        assert_eq!(flagged("php/void-result-used", src), [5, 6]);
    }

    #[test]
    fn a_brace_after_inline_html_starts_its_line() {
        let src = "if ($a) { ?>\n<b>x</b>\n<?php }\nif ($a) {\n    echo 1; }\n";
        assert_eq!(flagged("php/right-brace-position", src), [5]);
    }

    #[test]
    fn a_parameter_is_reassigned_when_no_path_reads_it_first() {
        let src = "function f($a, $b, &$c, $d) {\n    if ($d) {\n        $d = 1;\n    }\n    $a = 1;\n    $b .= 'x';\n    $c = 2;\n    return [$a, $b, $d];\n}\nfunction g($a) {\n    while (true) {\n        $a = 1;\n        echo $a;\n    }\n}\n";
        assert_eq!(flagged("php/parameter-reassigned", src), [5, 12]);
    }

    #[test]
    fn catches_follow_the_hierarchy_the_file_shows() {
        let src = "class A extends \\Exception {}\nclass B extends A {}\nclass N {}\nfunction f() {\n    try {\n        g();\n    } catch (\\Exception $e) {\n    } catch (B $e) {\n    } catch (\\LogicException $e) {\n    } catch (N | \\RuntimeException $e) {\n    }\n}\n";
        assert_eq!(flagged("php/unreachable-catch", src), [8]);
        assert_eq!(flagged("php/catch-non-throwable", src), [10]);
        let src = "class A extends \\Exception {}\nclass B extends A {}\nfunction f() {\n    try {\n        g();\n    } catch (A | B $e) {\n    } catch (Foo | Foo $e) {\n    }\n}\n";
        assert_eq!(flagged("php/redundant-multi-catch", src), [6, 7]);
    }

    #[test]
    fn layout_of_braces_and_unbraced_bodies() {
        let src = "function f($a) {\n    if ($a) {\n        echo 1; }\n    if ($a) { echo 1; }\n    if ($a)\n        echo 1;\n        echo 2;\n    if ($a)\n    echo 3;\n    if ($a) {\n        echo 1;\n    } if ($a) {\n        echo 2;\n    }\n}\n";
        assert_eq!(flagged("php/right-brace-position", src), [3]);
        assert_eq!(flagged("php/misleading-indentation", src), [7, 10]);
        assert_eq!(flagged("php/unindented-conditional", src), [8]);
        assert_eq!(flagged("php/if-on-closing-line", src), [12]);
    }

    #[test]
    fn calls_to_the_files_functions() {
        let src = "function two($a, $b) { return $a + $b; }\nfunction rest($a, ...$r) { return $a; }\nfunction dyn() { return func_get_args(); }\nfunction f($a, $b) {\n    two(1);\n    two(1, 2, 3);\n    rest(1, 2, 3);\n    dyn(1);\n    two(...$a);\n    two($b, $a);\n    strlen(1, 2);\n}\n";
        assert_eq!(flagged("php/wrong-argument-count", src), [5, 6]);
        assert_eq!(flagged("php/swapped-arguments", src), [10]);
    }

    #[test]
    fn useless_statements_and_ignored_results() {
        let src = "function f($a) {\n    $a == 1;\n    'x';\n    $a;\n    FOO;\n    -$a;\n    $a && g();\n    strlen($a);\n    \\trim($a);\n    str_replace('a', 'b', $a);\n    $x = var_dump($a);\n    var_dump($a);\n    return count($a) < 0;\n}\n";
        assert_eq!(flagged("php/useless-expression", src), [2, 3, 6]);
        assert_eq!(flagged("php/ignored-return-value", src), [8, 9]);
        assert_eq!(flagged("php/void-result-used", src), [11]);
        assert_eq!(flagged("php/count-compared-to-zero", src), [13]);
    }

    #[test]
    fn constant_conditions_and_null_dereferences() {
        let src = "function f($a) {\n    if (true) {}\n    if ($a && 1) {}\n    if (true && false) {}\n    $b = !1 ? 1 : 2;\n    if ($a == null && $a->b) {}\n    if (!is_null($a) || $a->b()) {}\n    if ($a == null || $a->b) {}\n}\n";
        assert_eq!(flagged("php/constant-condition", src), [2, 3, 4, 5]);
        assert_eq!(flagged("php/null-dereference-in-condition", src), [6, 7]);
    }

    /// The control-flow graph gives up past its depth: deep nesting stays
    /// cheap, and quiet.
    #[test]
    fn deep_nesting_stays_cheap() {
        use crate::analysis::analyze;
        use crate::config::Config;
        use crate::lang::Lang;
        use crate::rules::RuleSet;
        use std::time::{Duration, Instant};
        let depth = 1_000;
        let src = format!(
            "<?php\nfunction f($a) {{\n$a = 1;\n{}$b = g();\n$b = g();\necho $b;\n{}}}\n",
            "if ($a) {\nfor ($i = 0; $i < 1; $i++) {\n".repeat(depth),
            "}\n}\n".repeat(depth)
        );
        let cfg = Config::default();
        let set = RuleSet::new(&cfg.rules).unwrap();
        let started = Instant::now();
        let deadline = started + Duration::from_secs(60);
        let a = analyze("a.php", Lang::Php, &src, None, &set, &cfg, deadline).unwrap();
        assert!(!a.semantic_incomplete);
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "{:?}",
            started.elapsed()
        );
    }
}
