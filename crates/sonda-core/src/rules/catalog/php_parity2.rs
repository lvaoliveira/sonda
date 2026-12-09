//! PHP rules of SonarQube's PHP analyzer, batch 2
//! ([ADR-0038](../../../../../docs/adr/0038-php-parity-2.md)): declarations,
//! control flow, constructs PHP deprecated, and PSR's formatting of
//! keywords and tags. Each behavior was settled on SonarQube 26.7, on probe
//! files and on real projects.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use super::php_parity::{SUPERGLOBALS, parameters, type_key};
use super::prelude::*;
use super::slang_rules::{statements, tokens, unparen, visit_named, walk};
use super::{js_index, text_of};
use crate::lang::PHP;

pub(super) static RULES: &[Rule] = &[
    Rule {
        id: "php/catch-only-rethrows",
        name: "\"catch\" clauses should do more than rethrow",
        description: "A `try` whose every `catch` only rethrows what it caught does what no `try` would.",
        message: "Add logic to this `catch`, or remove the `try`.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 5,
        sonar: &[exact("S2737")],
        check: Check::Query {
            langs: PHP,
            query: "(try_statement) @match",
            filter: Some(FindAll(only_rethrows)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f() {\n    try {\n        g();\n    } catch (Exception $e) {\n        throw $e;\n    }\n}\n",
            good: "<?php\nfunction f() {\n    g();\n}\n",
        }),
    },
    Rule {
        id: "php/closing-tag",
        name: "Closing tag \"?>\" should be omitted on files containing only PHP",
        description: "In a file of PHP only, a closing `?>` followed by a stray newline sends output, and breaks headers \
                      sent after it (PSR-12).",
        message: "Remove this closing tag.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 1,
        sonar: &[exact("S1780")],
        check: Check::Query {
            langs: PHP,
            query: "(program) @match",
            filter: Some(Find(closing_tag)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\necho 1;\n?>\n",
            good: "<?php\necho 1;\n",
        }),
    },
    Rule {
        id: "php/construct-parentheses",
        name: "Unnecessary parentheses should not be used for constructs",
        description: "`echo`, `print`, `include`, `require`, `clone`, `return`, `throw`, `yield`, `break`, `continue` \
                      and `case` are language constructs, not functions: `echo('a') . 'b'` doesn't echo `'a'` alone.",
        message: "Remove the parentheses around this construct's operand.",
        category: CodeSmell,
        severity: Critical,
        effort_minutes: 1,
        sonar: &[exact("S6600")],
        check: Check::Query {
            langs: PHP,
            query: "[(echo_statement) (print_intrinsic) (clone_expression) (include_expression) (include_once_expression) \
                     (require_expression) (require_once_expression) (return_statement) (throw_expression) \
                     (yield_expression) (break_statement) (continue_statement) (case_statement)] @match",
            filter: Some(Keep(construct_in_parentheses)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($a) {\n    return ($a);\n}\n",
            good: "<?php\nfunction f($a) {\n    return $a;\n}\n",
        }),
    },
    Rule {
        id: "php/count-instead-of-empty",
        name: "\"empty()\" should be used to test for emptiness",
        description: "`count($items) == 0` counts what `empty($items)` only has to look at. For an array: a superglobal, an \
                      `array` parameter, or a variable the function indexes.",
        message: "Use `empty()` to test whether the array is empty.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 2,
        sonar: &[exact("S1155")],
        check: Check::Query {
            langs: PHP,
            query: "(binary_expression) @match",
            filter: Some(Keep(counts_for_emptiness)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f(array $items) {\n    return count($items) == 0;\n}\n",
            good: "<?php\nfunction f(array $items) {\n    return empty($items);\n}\n",
        }),
    },
    Rule {
        id: "php/default-not-first-or-last",
        name: "\"default\" clauses should be first or last",
        description: "A `default` between cases is easy to miss: first or last.",
        message: "Move this `default` to the start or the end of the `switch`.",
        category: CodeSmell,
        severity: Critical,
        effort_minutes: 5,
        sonar: &[exact("S4524")],
        check: Check::Query {
            langs: PHP,
            query: "(switch_block) @match",
            filter: Some(Find(default_in_the_middle)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($a) {\n    switch ($a) {\n        case 1:\n            return 1;\n        default:\n            return 0;\n        case 2:\n            return 2;\n    }\n}\n",
            good: "<?php\nfunction f($a) {\n    switch ($a) {\n        case 1:\n            return 1;\n        case 2:\n            return 2;\n        default:\n            return 0;\n    }\n}\n",
        }),
    },
    Rule {
        id: "php/default-param-not-last",
        name: "Method arguments with default values should be last",
        description: "A parameter with a default before one without can't be left out: the default is never used (and \
                      PHP 8 deprecates it).",
        message: "Move the parameters with a default value after those without.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 10,
        sonar: &[exact("S1788")],
        check: Check::Query {
            langs: PHP,
            query: "(formal_parameters) @match",
            filter: Some(Keep(default_before_required)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($a = 1, $b) {\n}\n",
            good: "<?php\nfunction f($b, $a = 1) {\n}\n",
        }),
    },
    Rule {
        id: "php/deprecated-predefined-variable",
        name: "Deprecated predefined variables should not be used",
        description: "`$HTTP_GET_VARS` and its kind were removed in PHP 5.4, and `$php_errormsg` in PHP 8: `$_GET`, \
                      `$_POST`... and `error_get_last()` replace them.",
        message: "Replace this removed variable.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 5,
        sonar: &[exact("S1600")],
        check: Check::Query {
            langs: PHP,
            query: "(variable_name) @match",
            filter: Some(FindSaying(deprecated_predefined_variable)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f() {\n    return $HTTP_GET_VARS['id'];\n}\n",
            good: "<?php\nfunction f() {\n    return $_GET['id'];\n}\n",
        }),
    },
    Rule {
        id: "php/empty-statement",
        name: "Empty statements should be removed",
        description: "A lone `;` does nothing: left over from an edit, or a loop or `if` whose body it is by mistake \
                      (`while ($busy);`).",
        message: "Remove this empty statement.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 2,
        sonar: &[exact("S1116")],
        check: Check::Query {
            langs: PHP,
            query: "[(empty_statement) (for_statement)] @match",
            filter: Some(Find(empty_statement)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($a) {\n    $a++;;\n}\n",
            good: "<?php\nfunction f($a) {\n    $a++;\n}\n",
        }),
    },
    Rule {
        id: "php/exception-class-name",
        name: "Classes named like \"Exception\" should extend \"Exception\" or a subclass",
        description: "A class named `...Exception` that extends nothing (or classes of the file that extend nothing) \
                      can't be thrown, though its name says it is.",
        message: "Rename this class, or make it extend an exception.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 5,
        sonar: &[exact("S2166")],
        check: Check::Query {
            langs: PHP,
            query: "(class_declaration) @match",
            filter: Some(Find(misnamed_exception)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nclass ParseException {\n}\n",
            good: "<?php\nclass ParseException extends \\RuntimeException {\n}\n",
        }),
    },
    Rule {
        id: "php/exception-not-thrown",
        name: "Exceptions should not be created without being thrown",
        description: "`new Exception('...');` alone creates an exception and drops it: a `throw` is missing.",
        message: "Throw this exception, or remove it.",
        category: Bug,
        severity: Major,
        effort_minutes: 2,
        sonar: &[exact("S3984")],
        check: Check::Query {
            langs: PHP,
            query: "(expression_statement (object_creation_expression) @match)",
            filter: Some(Keep(creates_exception)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($a) {\n    if ($a) {\n        new Exception('bad');\n    }\n}\n",
            good: "<?php\nfunction f($a) {\n    if ($a) {\n        throw new Exception('bad');\n    }\n}\n",
        }),
    },
    Rule {
        id: "php/for-as-while",
        name: "A \"while\" loop should be used instead of a \"for\" loop",
        description: "A `for` with no initialization and no update is a `while`, written less plainly.",
        message: "Replace this `for` loop with a `while` loop.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 5,
        sonar: &[exact("S1264")],
        check: Check::Query {
            langs: PHP,
            query: "(for_statement) @match",
            filter: Some(Keep(for_without_init_and_update)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($a) {\n    for (; $a < 10;) {\n        $a++;\n    }\n}\n",
            good: "<?php\nfunction f($a) {\n    while ($a < 10) {\n        $a++;\n    }\n}\n",
        }),
    },
    Rule {
        id: "php/for-wrong-direction",
        name: "A \"for\" loop update clause should move the counter in the right direction",
        description: "`for ($i = 0; $i < 10; $i--)` moves away from its stop condition: it never ends, or ends on an \
                      overflow.",
        message: "Move the counter towards the stop condition.",
        category: Bug,
        severity: Major,
        effort_minutes: 5,
        sonar: &[exact("S2251")],
        check: Check::Query {
            langs: PHP,
            query: "(for_statement) @match",
            filter: Some(FindAll(wrong_direction)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f() {\n    for ($i = 0; $i < 10; $i--) {\n    }\n}\n",
            good: "<?php\nfunction f() {\n    for ($i = 0; $i < 10; $i++) {\n    }\n}\n",
        }),
    },
    Rule {
        id: "php/foreach-reference-not-unset",
        name: "References used in \"foreach\" loops should be \"unset\"",
        description: "After `foreach ($items as &$item)`, `$item` still points at the last element: writing it, or \
                      another loop over it, changes the array. `unset($item)` after the loop ends that.",
        message: "Unset this reference after the loop.",
        category: Bug,
        severity: Critical,
        effort_minutes: 5,
        sonar: &[exact("S4824")],
        check: Check::Query {
            langs: PHP,
            query: "(foreach_statement) @match",
            filter: Some(Find(reference_left_set)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($items) {\n    foreach ($items as &$item) {\n        $item++;\n    }\n    $item = 0;\n    return $items;\n}\n",
            good: "<?php\nfunction f($items) {\n    foreach ($items as &$item) {\n        $item++;\n    }\n    unset($item);\n    $item = 0;\n    return $items;\n}\n",
        }),
    },
    Rule {
        id: "php/function-nesting",
        name: "Functions should not be nested too deeply",
        description: "A function declared inside a function, more than 3 levels deep, is hard to follow (closures aside).",
        message: "Move this function out: it's nested more than 3 levels deep.",
        category: CodeSmell,
        severity: Critical,
        effort_minutes: 10,
        sonar: &[exact("S2004")],
        check: Check::Query {
            langs: PHP,
            query: "(program) @match",
            filter: Some(FindAll(deeply_nested_functions)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction a() {\n    function b() {\n        function c() {\n            function d() {\n            }\n        }\n    }\n}\n",
            good: "<?php\nfunction a() {\n    function b() {\n        function c() {\n        }\n    }\n}\n",
        }),
    },
    Rule {
        id: "php/generic-exception-thrown",
        name: "Generic exceptions ErrorException, RuntimeException and Exception should not be thrown",
        description: "A caller can't catch a plain `Exception`, `RuntimeException` or `ErrorException` without catching \
                      everything else: a dedicated class (or an SPL one, `InvalidArgumentException`) can be.",
        message: "Throw a dedicated exception instead of this generic one.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 20,
        sonar: &[exact("S112")],
        check: Check::Query {
            langs: PHP,
            query: "(throw_expression) @match",
            filter: Some(Find(generic_exception)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f() {\n    throw new Exception('failed');\n}\n",
            good: "<?php\nfunction f() {\n    throw new InvalidArgumentException('failed');\n}\n",
        }),
    },
    Rule {
        id: "php/goto",
        name: "\"goto\" statement should not be used",
        description: "`goto` jumps where structured code (a loop, a `break`, a function) says why.",
        message: "Replace this `goto` with structured control flow.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 30,
        sonar: &[exact("S907")],
        check: Check::Query {
            langs: PHP,
            query: "(goto_statement) @match",
            filter: None,
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f() {\n    goto done;\n    done:\n    echo 1;\n}\n",
            good: "<?php\nfunction f() {\n    echo 1;\n}\n",
        }),
    },
    Rule {
        id: "php/keyword-case",
        name: "PHP keywords and constants \"true\", \"false\", \"null\" should be lower case",
        description: "PSR-12 writes keywords, `true`, `false` and `null` in lower case.",
        message: "Write this keyword in lower case.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 2,
        sonar: &[exact("S1781")],
        check: Check::Query {
            langs: PHP,
            query: "(program) @match",
            filter: Some(FindAll(upper_case_keywords)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f() {\n    return TRUE;\n}\n",
            good: "<?php\nfunction f() {\n    return true;\n}\n",
        }),
    },
    Rule {
        id: "php/missing-visibility",
        name: "Method visibility should be explicitly declared",
        description: "A method without `public`, `protected` or `private` is public: say so, or make it what was meant.",
        message: "Declare this method's visibility.",
        category: Bug,
        severity: Minor,
        effort_minutes: 1,
        sonar: &[exact("S1784")],
        check: Check::Query {
            langs: PHP,
            query: "[(class_declaration) (anonymous_class)] @match",
            filter: Some(FindAll(methods_without_visibility)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nclass A {\n    function f() {}\n}\n",
            good: "<?php\nclass A {\n    public function f() {}\n}\n",
        }),
    },
    Rule {
        id: "php/modifier-order",
        name: "Modifiers should be declared in the correct order",
        description: "PSR-2 orders a method's or property's modifiers `final`, `abstract`, then the visibility, then \
                      `readonly`, then `static`.",
        message: "Reorder these modifiers: final or abstract, visibility, readonly, static.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 2,
        sonar: &[exact("S1124")],
        check: Check::Query {
            langs: PHP,
            query: "[(method_declaration) (property_declaration)] @match",
            filter: Some(Find(modifiers_out_of_order)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nclass A {\n    static public function f() {}\n}\n",
            good: "<?php\nclass A {\n    public static function f() {}\n}\n",
        }),
    },
    Rule {
        id: "php/multiple-property-declaration",
        name: "More than one property should not be declared per statement",
        description: "`public $x, $y;` hides the second property from a quick read: one per statement (PSR-2).",
        message: "Declare one property per statement.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 2,
        sonar: &[exact("S1766")],
        check: Check::Query {
            langs: PHP,
            query: "(property_declaration) @match",
            filter: Some(Keep(declares_several_properties)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nclass A {\n    public $x, $y;\n}\n",
            good: "<?php\nclass A {\n    public $x;\n    public $y;\n}\n",
        }),
    },
    Rule {
        id: "php/nested-ternary",
        name: "Ternary operators should not be nested",
        description: "A ternary inside a ternary reads poorly (and PHP 8 rejects one unparenthesized): an `if` or a \
                      `match` is clearer. `$a ?: $b ?: $c` is fine.",
        message: "Extract this nested ternary into its own statement.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 5,
        sonar: &[exact("S3358")],
        check: Check::Query {
            langs: PHP,
            query: "(program) @match",
            filter: Some(FindAll(nested_ternaries)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($a, $b) {\n    return $a ? 1 : ($b ? 2 : 3);\n}\n",
            good: "<?php\nfunction f($a, $b) {\n    if ($a) {\n        return 1;\n    }\n    return $b ? 2 : 3;\n}\n",
        }),
    },
    Rule {
        id: "php/new-result-dropped",
        name: "Objects should not be created to be dropped immediately without being used",
        description: "`new Foo();` alone builds an object nobody keeps: the constructor does the work, which a method \
                      should, or a variable is missing. The only statement of a `try` is left alone.",
        message: "Use this new object, or remove it.",
        category: Bug,
        severity: Major,
        effort_minutes: 5,
        sonar: &[exact("S1848")],
        check: Check::Query {
            langs: PHP,
            query: "(expression_statement (object_creation_expression) @match)",
            filter: Some(Keep(dropped_outside_try)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f() {\n    new Logger();\n}\n",
            good: "<?php\nfunction f() {\n    $logger = new Logger();\n    $logger->start();\n}\n",
        }),
    },
    Rule {
        id: "php/php4-constructor",
        name: "Deprecated constructor declarations should not be used",
        description: "A method named after its class was PHP 4's constructor; PHP 8 no longer treats it as one. Outside a \
                      namespace it should be `__construct`.",
        message: "Rename this method `__construct`, or remove it if the class has one.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 5,
        sonar: &[exact("S1603")],
        check: Check::Query {
            langs: PHP,
            query: "(class_declaration) @match",
            filter: Some(FindAll(php4_constructors)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nclass Point {\n    public function Point() {}\n}\n",
            good: "<?php\nclass Point {\n    public function __construct() {}\n}\n",
        }),
    },
    Rule {
        id: "php/php4-parent-constructor-call",
        name: "\"__construct\" functions should not make PHP 4-style calls to parent constructors",
        description: "`parent::Base()` calls the parent's PHP 4 constructor by name: `parent::__construct()` calls it \
                      whatever it's named.",
        message: "Call `parent::__construct()` instead.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 5,
        sonar: &[exact("S1605")],
        check: Check::Query {
            langs: PHP,
            query: "[(class_declaration) (anonymous_class)] @match",
            filter: Some(FindAll(php4_parent_constructor_calls)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nclass B extends A {\n    public function __construct() {\n        parent::A();\n    }\n}\n",
            good: "<?php\nclass B extends A {\n    public function __construct() {\n        parent::__construct();\n    }\n}\n",
        }),
    },
    Rule {
        id: "php/redundant-jump",
        name: "Jump statements should not be redundant",
        description: "A `return;` at the end of a function, a `continue` at the end of a loop or a `goto` to the next \
                      line goes where the code would go anyway. A `return` with a value, one in a `case`, and jumps \
                      in a `try` are left alone.",
        message: "Remove this redundant jump.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 1,
        sonar: &[exact("S3626")],
        check: Check::Query {
            langs: PHP,
            query: "[(function_definition) (method_declaration) (anonymous_function)] @match",
            filter: Some(FindAll(redundant_jumps)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($a) {\n    echo $a;\n    return;\n}\n",
            good: "<?php\nfunction f($a) {\n    echo $a;\n}\n",
        }),
    },
    Rule {
        id: "php/require-once",
        name: "\"require_once\" and \"include_once\" should be used instead of \"require\" and \"include\"",
        description: "A file `require`d twice declares its functions and classes twice, which is fatal: `require_once` \
                      loads it once.",
        message: "Use `require_once` or `include_once`.",
        category: Bug,
        severity: Minor,
        effort_minutes: 2,
        sonar: &[exact("S2003")],
        check: Check::Query {
            langs: PHP,
            query: "[(require_expression) (include_expression)] @match",
            filter: None,
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nrequire 'config.php';\n",
            good: "<?php\nrequire_once 'config.php';\n",
        }),
    },
    Rule {
        id: "php/return-boolean-if",
        name: "Return of boolean expressions should not be wrapped into an \"if-then-else\" statement",
        description: "`if ($a) { return true; } else { return false; }` is `return $a;` (or `return (bool) $a;`).",
        message: "Return the condition itself.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 2,
        sonar: &[exact("S1126")],
        check: Check::Query {
            langs: PHP,
            query: "(if_statement) @match",
            filter: Some(Keep(returns_boolean_literals)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($a) {\n    if ($a > 1) {\n        return true;\n    } else {\n        return false;\n    }\n}\n",
            good: "<?php\nfunction f($a) {\n    return $a > 1;\n}\n",
        }),
    },
    Rule {
        id: "php/short-open-tag",
        name: "\"<?php\" and \"<?=\" tags should be used",
        description: "The short `<?` tag works only where `short_open_tag` is on (PSR-1).",
        message: "Open the file with `<?php` or `<?=`.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 2,
        sonar: &[exact("S1757")],
        check: Check::Query {
            langs: PHP,
            query: "(program) @match",
            filter: Some(Find(short_open_tag)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?\necho 1;\n",
            good: "<?php\necho 1;\n",
        }),
    },
    Rule {
        id: "php/single-iteration-loop",
        name: "Loops with at most one iteration should be refactored",
        description: "A `while`, `do` or `for` whose body always leaves it (a `break`, `return`, `throw` or `goto`) runs once \
                      at most: an `if` says so. `while (true)` and `foreach` are left alone.",
        message: "Make this loop iterate, or replace it with an `if`.",
        category: Bug,
        severity: Major,
        effort_minutes: 5,
        sonar: &[exact("S1751")],
        check: Check::Query {
            langs: PHP,
            query: "[(while_statement) (do_statement) (for_statement)] @match",
            filter: Some(Keep(iterates_once_at_most)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($a) {\n    while ($a) {\n        echo $a;\n        break;\n    }\n}\n",
            good: "<?php\nfunction f($a) {\n    if ($a) {\n        echo $a;\n    }\n}\n",
        }),
    },
    Rule {
        id: "php/switch-fallthrough",
        name: "Switch cases should end with an unconditional \"break\" statement",
        description: "A case that runs into the next one is often a forgotten `break`. A case ends with a `break`, or holds a \
                      `return`, `throw`, `continue`, `goto` or `exit`; a comment before the next case says the fall \
                      through is meant.",
        message: "End this case with a `break`, or say with a comment that it falls through.",
        category: CodeSmell,
        severity: Blocker,
        effort_minutes: 10,
        sonar: &[exact("S128")],
        check: Check::Query {
            langs: PHP,
            query: "(switch_block) @match",
            filter: Some(FindAll(falling_through_cases)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($a) {\n    switch ($a) {\n        case 1:\n            echo 1;\n        case 2:\n            echo 2;\n    }\n}\n",
            good: "<?php\nfunction f($a) {\n    switch ($a) {\n        case 1:\n            echo 1;\n            break;\n        case 2:\n            echo 2;\n    }\n}\n",
        }),
    },
    Rule {
        id: "php/this-in-static",
        name: "\"$this\" should not be used in a static context",
        description: "A static method, or a static closure, has no `$this`: using it fails.",
        message: "Remove this use of `$this`: there is none here.",
        category: Bug,
        severity: Blocker,
        effort_minutes: 5,
        sonar: &[exact("S2014")],
        check: Check::Query {
            langs: PHP,
            query: "(method_declaration (static_modifier)) @match",
            filter: Some(FindAll(this_in_static)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nclass A {\n    public static function f() {\n        return $this;\n    }\n}\n",
            good: "<?php\nclass A {\n    public static function f() {\n        return new static();\n    }\n}\n",
        }),
    },
    Rule {
        id: "php/too-many-methods",
        name: "Classes should not have too many methods",
        description: "A class or interface with more than 20 methods does too much. A class of getters and setters only, \
                      or a Doctrine entity, is left alone.",
        message: "Split this class: it has more than 20 methods.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 60,
        sonar: &[exact("S1448")],
        check: Check::Query {
            langs: PHP,
            query: "[(class_declaration) (interface_declaration) (anonymous_class)] @match",
            filter: Some(Find(too_many_methods)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nclass A {\n    public function m0() { return 0; }\n    public function m1() { return 1; }\n    public function m2() { return 2; }\n    public function m3() { return 3; }\n    public function m4() { return 4; }\n    public function m5() { return 5; }\n    public function m6() { return 6; }\n    public function m7() { return 7; }\n    public function m8() { return 8; }\n    public function m9() { return 9; }\n    public function m10() { return 10; }\n    public function m11() { return 11; }\n    public function m12() { return 12; }\n    public function m13() { return 13; }\n    public function m14() { return 14; }\n    public function m15() { return 15; }\n    public function m16() { return 16; }\n    public function m17() { return 17; }\n    public function m18() { return 18; }\n    public function m19() { return 19; }\n    public function m20() { return 20; }\n}\n",
            good: "<?php\nclass A {\n    public function m0() { return 0; }\n    public function m1() { return 1; }\n    public function m2() { return 2; }\n    public function m3() { return 3; }\n    public function m4() { return 4; }\n    public function m5() { return 5; }\n    public function m6() { return 6; }\n    public function m7() { return 7; }\n    public function m8() { return 8; }\n    public function m9() { return 9; }\n    public function m10() { return 10; }\n    public function m11() { return 11; }\n    public function m12() { return 12; }\n    public function m13() { return 13; }\n    public function m14() { return 14; }\n    public function m15() { return 15; }\n    public function m16() { return 16; }\n    public function m17() { return 17; }\n    public function m18() { return 18; }\n    public function m19() { return 19; }\n}\n",
        }),
    },
    Rule {
        id: "php/too-many-returns",
        name: "Functions should not contain too many return statements",
        description: "More than 3 `return`s in a function, method or closure make its exits hard to follow.",
        message: "Reduce the number of returns of this function to 3 at most.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 20,
        sonar: &[exact("S1142")],
        check: Check::Query {
            langs: PHP,
            query: "[(function_definition) (method_declaration) (anonymous_function)] @match",
            filter: Some(Find(too_many_returns)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($a) {\n    if ($a == 1) { return 1; }\n    if ($a == 2) { return 2; }\n    if ($a == 3) { return 3; }\n    return 4;\n}\n",
            good: "<?php\nfunction f($a) {\n    return $a <= 3 ? $a : 4;\n}\n",
        }),
    },
    Rule {
        id: "php/useless-increment",
        name: "Values should not be uselessly incremented",
        description: "`$i = $i++;` assigns `$i` its old value: the increment is lost. So is `return $i++;` of a local.",
        message: "Remove this increment, or increment before using the value.",
        category: Bug,
        severity: Major,
        effort_minutes: 1,
        sonar: &[exact("S2123")],
        check: Check::Query {
            langs: PHP,
            query: "[(assignment_expression) (return_statement)] @match",
            filter: Some(Find(lost_increment)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($i) {\n    $i = $i++;\n    return $i;\n}\n",
            good: "<?php\nfunction f($i) {\n    $i++;\n    return $i;\n}\n",
        }),
    },
    Rule {
        id: "php/useless-override",
        name: "Overriding methods should do more than simply call the same method in the super class",
        description: "A method that only calls its parent's, with the same arguments, changes nothing: it can be left out. \
                      The parent's method must be in the same file, with the same visibility and parameters.",
        message: "Remove this method: it only calls the parent's.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 5,
        sonar: &[exact("S1185")],
        check: Check::Query {
            langs: PHP,
            query: "[(class_declaration) (anonymous_class)] @match",
            filter: Some(FindAll(useless_overrides)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nclass A {\n    public function f($x) { return $x; }\n}\nclass B extends A {\n    public function f($x) {\n        return parent::f($x);\n    }\n}\n",
            good: "<?php\nclass A {\n    public function f($x) { return $x; }\n}\nclass B extends A {\n}\n",
        }),
    },
    Rule {
        id: "php/var-keyword",
        name: "The \"var\" keyword should not be used",
        description: "`var` is PHP 4's way to declare a property; it means `public`, which says so (PSR-2).",
        message: "Replace `var` with a visibility, such as `public`.",
        category: CodeSmell,
        severity: Minor,
        effort_minutes: 2,
        sonar: &[exact("S1765")],
        check: Check::Query {
            langs: PHP,
            query: "(property_declaration (var_modifier) @match)",
            filter: None,
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nclass A {\n    var $name;\n}\n",
            good: "<?php\nclass A {\n    public $name;\n}\n",
        }),
    },
    Rule {
        id: "php/variable-variable",
        name: "Variable variables should not be used",
        description: "`$$name` names a variable at run time: nothing can tell what it reads or writes. An array is the \
                      usual replacement.",
        message: "Replace this variable variable, with an array for instance.",
        category: CodeSmell,
        severity: Blocker,
        effort_minutes: 5,
        sonar: &[exact("S1599")],
        check: Check::Query {
            langs: PHP,
            query: "(dynamic_variable_name) @match",
            filter: Some(Keep(is_variable_variable)),
        },
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nfunction f($name) {\n    $$name = 1;\n}\n",
            good: "<?php\nfunction f($name) {\n    $values[$name] = 1;\n}\n",
        }),
    },
];

// ---------------------------------------------------------------- the tree

/// A node's children, its tokens included.
pub(super) fn children(n: Node) -> Vec<Node> {
    let mut c = n.walk();
    n.children(&mut c).collect()
}

/// A name in lower case, without a leading `\`.
pub(super) fn lower_name(n: Node, src: &[u8]) -> String {
    text_of(n, src)
        .trim_start_matches('\\')
        .to_ascii_lowercase()
}

/// The nodes under `n`, `n` included, without those inside the functions
/// and classes it holds: a function's own code, or a file's.
pub(super) fn own_nodes(n: Node) -> Vec<Node> {
    let mut out = Vec::new();
    let mut stack = vec![n];
    while let Some(x) = stack.pop() {
        out.push(x);
        if x != n && is_scope(x) {
            continue;
        }
        let mut c = x.walk();
        let kids: Vec<Node> = x.named_children(&mut c).collect();
        stack.extend(kids.into_iter().rev());
    }
    out
}

/// A function or class: a scope of its own.
fn is_scope(n: Node) -> bool {
    matches!(
        n.kind(),
        "function_definition"
            | "method_declaration"
            | "anonymous_function"
            | "arrow_function"
            | "class_declaration"
            | "anonymous_class"
            | "interface_declaration"
            | "trait_declaration"
            | "enum_declaration"
    )
}

/// The file's root, from any node (once per file: `Node::parent` is
/// slow).
pub(super) fn root_of(n: Node) -> Node {
    std::iter::successors(Some(n), Node::parent)
        .last()
        .unwrap_or(n)
}

/// What a file's names refer to: whether it declares a namespace, and its
/// `use` imports (alias to imported name, in lower case).
pub(super) struct Names {
    namespaced: bool,
    pub(super) imports: HashMap<String, String>,
}

/// The file's [`Names`], computed once per file.
pub(super) fn file_names(n: Node, src: &[u8]) -> Rc<Names> {
    js_index::memo(src, ("php_names", b""), || {
        let root = root_of(n);
        let mut names = Names {
            namespaced: false,
            imports: HashMap::new(),
        };
        for s in statements(root) {
            match s.kind() {
                "namespace_definition" => names.namespaced = true,
                "namespace_use_declaration" => {
                    for clause in statements(s)
                        .into_iter()
                        .filter(|c| c.kind() == "namespace_use_clause")
                    {
                        let Some(imported) = statements(clause)
                            .into_iter()
                            .find(|k| matches!(k.kind(), "name" | "qualified_name"))
                        else {
                            continue;
                        };
                        let full = lower_name(imported, src);
                        let alias = clause
                            .child_by_field_name("alias")
                            .map(|a| lower_name(a, src))
                            .unwrap_or_else(|| type_key(&full));
                        names.imports.insert(alias, full);
                    }
                }
                _ => {}
            }
        }
        names
    })
}

/// The global class a name in code refers to, in lower case: `\Exception`,
/// `Exception` outside a namespace, or a name imported with `use`. None
/// for a class of a namespace.
pub(super) fn global_class(name: Node, src: &[u8]) -> Option<String> {
    let text = text_of(name, src);
    if let Some(global) = text.strip_prefix('\\') {
        return (!global.contains('\\')).then(|| global.to_ascii_lowercase());
    }
    if text.contains('\\') {
        return None;
    }
    let names = file_names(name, src);
    match names.imports.get(&text.to_ascii_lowercase()) {
        Some(full) => (!full.contains('\\')).then(|| full.clone()),
        None => (!names.namespaced).then(|| text.to_ascii_lowercase()),
    }
}

/// The class an object creation names (`new Foo()`): its name node.
fn created_class(new: Node) -> Option<Node> {
    statements(new)
        .into_iter()
        .find(|k| matches!(k.kind(), "name" | "qualified_name"))
}

/// The classes the file declares, by lower-case name, with the one each
/// extends (if any).
fn file_parents(n: Node, src: &[u8]) -> Rc<HashMap<String, Option<String>>> {
    js_index::memo(src, ("php_parents", b""), || {
        walk(root_of(n))
            .into_iter()
            .filter(|c| c.kind() == "class_declaration")
            .filter_map(|c| {
                let name = type_key(text_of(c.child_by_field_name("name")?, src));
                Some((name, superclass(c, src)))
            })
            .collect()
    })
}

/// The class a class extends, in lower case, without its namespace.
fn superclass(class: Node, src: &[u8]) -> Option<String> {
    statements(class)
        .into_iter()
        .find(|c| c.kind() == "base_clause")
        .and_then(|b| statements(b).into_iter().next())
        .map(|b| type_key(text_of(b, src)))
}

/// Whether a class (by lower-case name) is an exception, as far as the
/// file tells: it is, or extends, one of `known`, through the classes the
/// file declares. None when the file doesn't say (a class declared
/// elsewhere).
fn extends_one_of(
    class: &str,
    known: &[&str],
    parents: &HashMap<String, Option<String>>,
) -> Option<bool> {
    let mut seen = HashSet::new();
    let mut current = class.to_string();
    loop {
        if known.contains(&current.as_str()) {
            return Some(true);
        }
        if !seen.insert(current.clone()) {
            return None;
        }
        match parents.get(&current)? {
            Some(parent) => current = parent.clone(),
            None => return Some(false),
        }
    }
}

/// A method's or property's modifiers.
pub(super) fn modifiers(n: Node) -> Vec<Node> {
    children(n)
        .into_iter()
        // `&` before a method's name returns by reference: not a modifier.
        .filter(|k| k.kind().ends_with("_modifier") && k.kind() != "reference_modifier")
        .collect()
}

// ---------------------------------------------------------------- declarations

/// S1116: an empty statement, or the `;` a `for` has for its body.
fn empty_statement<'t>(n: Node<'t>, _src: &[u8]) -> Option<Node<'t>> {
    match n.kind() {
        "for_statement" if n.child_by_field_name("body").is_none() => {
            children(n).into_iter().rev().find(|k| k.kind() == ";")
        }
        "for_statement" => None,
        _ => Some(n),
    }
}

/// S1124: the first modifier of a method or property, when they're out of
/// PSR-2's order.
fn modifiers_out_of_order<'t>(n: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    const ORDER: &[&str] = &[
        "final",
        "abstract",
        "public",
        "protected",
        "private",
        "public(set)",
        "protected(set)",
        "private(set)",
        "readonly",
        "static",
    ];
    let mods = modifiers(n);
    if mods.len() < 2 {
        return None;
    }
    let mut i = 0;
    for m in &mods {
        let text: String = text_of(*m, src)
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .to_ascii_lowercase();
        while i < ORDER.len() && ORDER[i] != text {
            i += 1;
        }
        if i == ORDER.len() {
            return mods.first().copied();
        }
    }
    None
}

/// S1766: a property declaration declaring more than one.
fn declares_several_properties(n: Node, _src: &[u8]) -> bool {
    statements(n)
        .iter()
        .filter(|p| p.kind() == "property_element")
        .count()
        > 1
}

/// The methods a class-like node declares.
pub(super) fn methods(class: Node) -> Vec<Node> {
    class
        .child_by_field_name("body")
        .or_else(|| {
            statements(class)
                .into_iter()
                .find(|k| k.kind() == "declaration_list")
        })
        .map(|b| {
            statements(b)
                .into_iter()
                .filter(|m| m.kind() == "method_declaration")
                .collect()
        })
        .unwrap_or_default()
}

/// A method's name in lower case.
pub(super) fn method_name(m: Node, src: &[u8]) -> String {
    m.child_by_field_name("name")
        .map(|n| text_of(n, src).to_ascii_lowercase())
        .unwrap_or_default()
}

/// S1448: the `class` (or `interface`) keyword of one with more than 20
/// methods, unless they're all getters and setters, or it's a Doctrine
/// entity.
fn too_many_methods<'t>(n: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let methods = methods(n);
    if methods.len() <= 20 {
        return None;
    }
    let accessors = methods.iter().all(|m| {
        let name = method_name(*m, src);
        name.starts_with("get") || name.starts_with("set")
    });
    let entity = statements(n).iter().any(|k| {
        k.kind() == "attribute_list" && {
            let t = text_of(*k, src);
            t.contains("Entity")
        }
    }) || doc_comment_before(n, src)
        .is_some_and(|d| d.contains("@Entity") || d.contains("@ORM\\Entity"));
    if accessors || entity {
        return None;
    }
    children(n)
        .into_iter()
        .find(|k| matches!(k.kind(), "class" | "interface"))
        .or(Some(n))
}

/// The comment right before a node, if any.
fn doc_comment_before<'a>(n: Node, src: &'a [u8]) -> Option<&'a str> {
    let prev = n.prev_sibling()?;
    (prev.kind() == "comment").then(|| text_of(prev, src))
}

/// S1603: the methods of a class outside a namespace named after it.
fn php4_constructors<'t>(class: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    if file_names(class, src).namespaced {
        return Vec::new();
    }
    let Some(name) = class.child_by_field_name("name") else {
        return Vec::new();
    };
    let name = text_of(name, src).to_ascii_lowercase();
    methods(class)
        .into_iter()
        .filter(|m| method_name(*m, src) == name)
        .filter_map(|m| m.child_by_field_name("name"))
        .collect()
}

/// S1605: the calls of a `__construct` to its parent's constructor by the
/// parent's name (`parent::Base()`).
fn php4_parent_constructor_calls<'t>(class: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let Some(parent) = superclass(class, src) else {
        return Vec::new();
    };
    let Some(constructor) = methods(class)
        .into_iter()
        .find(|m| method_name(*m, src) == "__construct")
    else {
        return Vec::new();
    };
    own_nodes(constructor)
        .into_iter()
        .filter(|c| c.kind() == "scoped_call_expression")
        .filter(|c| {
            c.child_by_field_name("scope")
                .is_some_and(|s| lower_name(s, src) == "parent")
                && c.child_by_field_name("name")
                    .is_some_and(|n| lower_name(n, src) == parent)
        })
        .collect()
}

/// S1784: the methods of a class that declare no visibility.
fn methods_without_visibility<'t>(class: Node<'t>, _src: &[u8]) -> Vec<Node<'t>> {
    methods(class)
        .into_iter()
        .filter(|m| {
            !children(*m)
                .iter()
                .any(|k| k.kind() == "visibility_modifier")
        })
        .filter_map(|m| m.child_by_field_name("name"))
        .collect()
}

/// S1788: a parameter list where one with a default value comes before
/// one without (unless the last is variadic).
fn default_before_required(list: Node, _src: &[u8]) -> bool {
    let params = statements(list);
    if params
        .last()
        .is_some_and(|p| p.kind() == "variadic_parameter")
    {
        return false;
    }
    let mut seen_default = false;
    for p in params {
        if p.child_by_field_name("default_value").is_some() {
            seen_default = true;
        } else if seen_default && p.kind() != "variadic_parameter" {
            return true;
        }
    }
    false
}

/// S2004: the functions and methods declared inside three others
/// (closures don't count), at their `function` keyword.
fn deeply_nested_functions<'t>(root: Node<'t>, _src: &[u8]) -> Vec<Node<'t>> {
    let mut out = Vec::new();
    visit_named(root, 0usize, |n, _, depth| {
        if !matches!(n.kind(), "function_definition" | "method_declaration") {
            return depth;
        }
        if depth == 3 {
            out.push(
                children(n)
                    .into_iter()
                    .find(|k| k.kind() == "function")
                    .unwrap_or(n),
            );
        }
        depth + 1
    });
    out
}

/// The global exceptions a class can extend that are `Exception`s.
const EXCEPTIONS: &[&str] = &[
    "exception",
    "errorexception",
    "runtimeexception",
    "logicexception",
    "invalidargumentexception",
    "domainexception",
    "lengthexception",
    "outofrangeexception",
    "outofboundsexception",
    "rangeexception",
    "overflowexception",
    "underflowexception",
    "unexpectedvalueexception",
    "badfunctioncallexception",
    "badmethodcallexception",
    "jsonexception",
];

/// S2166: the name of a class named `...Exception` that the file shows
/// isn't one: it extends nothing, or classes of the file that extend
/// nothing.
fn misnamed_exception<'t>(class: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let name = class.child_by_field_name("name")?;
    let key = type_key(text_of(name, src));
    if !key.ends_with("exception") {
        return None;
    }
    let parents = file_parents(class, src);
    let mut seen = HashSet::new();
    let mut current = superclass(class, src);
    loop {
        let Some(parent) = current else {
            return Some(name);
        };
        if EXCEPTIONS.contains(&parent.as_str()) || !seen.insert(parent.clone()) {
            return None;
        }
        current = parents.get(&parent)?.clone();
    }
}

/// S1185: the methods of a class that only call the parent's method of the
/// same name with the same arguments, when the file shows the parent's
/// (same visibility and parameters). SonarQube also reports a method whose
/// parent it can't see; sonda can't tell that one from a parent declared
/// in another file of the project, which often differs (a constructor
/// narrowing a parameter's type).
fn useless_overrides<'t>(class: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let Some(parent) = superclass(class, src) else {
        return Vec::new();
    };
    let root = root_of(class);
    methods(class)
        .into_iter()
        .filter(|m| only_calls_parent(*m, &parent, src))
        .filter(|m| parent_declares_alike(*m, &parent, root, src))
        .filter_map(|m| m.child_by_field_name("name"))
        .collect()
}

/// A method's visibility, `public` by default.
fn visibility(m: Node, src: &[u8]) -> String {
    children(m)
        .into_iter()
        .find(|k| k.kind() == "visibility_modifier")
        .map(|v| text_of(v, src).to_ascii_lowercase())
        .unwrap_or_else(|| "public".into())
}

/// Whether a method's body is only `parent::same($a, $b)` (or a return of
/// it), passing its parameters in order, none of which has a default.
fn only_calls_parent(m: Node, parent: &str, src: &[u8]) -> bool {
    if m.child_by_field_name("attributes").is_some()
        || children(m).iter().any(|k| k.kind() == "attribute_list")
    {
        return false;
    }
    let Some(body) = m.child_by_field_name("body") else {
        return false;
    };
    let [stmt] = statements(body)[..] else {
        return false;
    };
    let call = match stmt.kind() {
        "expression_statement" | "return_statement" => statements(stmt).into_iter().next(),
        _ => None,
    };
    let Some(call) = call.filter(|c| c.kind() == "scoped_call_expression") else {
        return false;
    };
    let scope_ok = call.child_by_field_name("scope").is_some_and(|s| {
        let s = lower_name(s, src);
        s == "parent" || type_key(&s) == parent
    });
    let name_ok = call
        .child_by_field_name("name")
        .is_some_and(|n| lower_name(n, src) == method_name(m, src));
    if !scope_ok || !name_ok {
        return false;
    }
    let params = parameters(m);
    if params.iter().any(|(_, p)| {
        p.kind() != "simple_parameter" || p.child_by_field_name("default_value").is_some()
    }) {
        return false;
    }
    let args: Vec<Node> = call
        .child_by_field_name("arguments")
        .map(statements)
        .unwrap_or_default();
    args.len() == params.len()
        && args.iter().zip(&params).all(|(a, (p, _))| {
            let value = statements(*a);
            a.kind() == "argument"
                && a.child_by_field_name("name").is_none()
                && value.len() == 1
                && value[0].kind() == "variable_name"
                && text_of(value[0], src) == text_of(*p, src)
        })
}

/// Whether the parent of a class, or one of its own, declares a method like
/// `m` (same name, visibility and parameters), as far as the file shows.
fn parent_declares_alike(m: Node, parent: &str, root: Node, src: &[u8]) -> bool {
    let name = method_name(m, src);
    let classes: HashMap<String, Node> = walk(root)
        .into_iter()
        .filter(|c| c.kind() == "class_declaration")
        .filter_map(|c| Some((type_key(text_of(c.child_by_field_name("name")?, src)), c)))
        .collect();
    let mut seen = HashSet::new();
    let mut current = parent.to_string();
    loop {
        if !seen.insert(current.clone()) {
            return false;
        }
        let Some(class) = classes.get(&current) else {
            return false;
        };
        if let Some(theirs) = methods(*class)
            .into_iter()
            .find(|t| method_name(*t, src) == name)
        {
            let params = |f: Node| {
                f.child_by_field_name("parameters")
                    .map(|p| tokens(p, src).concat())
            };
            return visibility(theirs, src) == visibility(m, src) && params(theirs) == params(m);
        }
        match superclass(*class, src) {
            Some(next) => current = next,
            None => return false,
        }
    }
}

// ---------------------------------------------------------------- statements

/// The statements of a body: a block's, or the one statement it is.
fn body_statements(n: Node) -> Vec<Node> {
    match n.kind() {
        "compound_statement" | "colon_block" => statements(n),
        _ => vec![n],
    }
}

/// S1126: an `if`/`else` (no `elseif`) each of whose branches is only
/// `return true;` or `return false;`.
fn returns_boolean_literals(n: Node, _src: &[u8]) -> bool {
    let returns_literal = |body: Option<Node>| {
        body.is_some_and(|b| match body_statements(b)[..] {
            [r] => {
                r.kind() == "return_statement"
                    && statements(r).first().is_some_and(|v| v.kind() == "boolean")
            }
            _ => false,
        })
    };
    let alternatives = statements(n);
    if alternatives.iter().any(|a| a.kind() == "else_if_clause") {
        return false;
    }
    let Some(otherwise) = alternatives.iter().find(|a| a.kind() == "else_clause") else {
        return false;
    };
    returns_literal(n.child_by_field_name("body"))
        && returns_literal(otherwise.child_by_field_name("body"))
}

/// S1142: a function with more than 3 `return`s, at its name (a
/// closure's `function` keyword).
fn too_many_returns<'t>(f: Node<'t>, _src: &[u8]) -> Option<Node<'t>> {
    let body = f.child_by_field_name("body")?;
    let returns = own_nodes(body)
        .iter()
        .filter(|n| n.kind() == "return_statement")
        .count();
    if returns <= 3 {
        return None;
    }
    f.child_by_field_name("name")
        .or_else(|| children(f).into_iter().find(|k| k.kind() == "function"))
}

/// S1264: a `for` with neither initialization nor update.
fn for_without_init_and_update(n: Node, _src: &[u8]) -> bool {
    n.child_by_field_name("initialize").is_none() && n.child_by_field_name("update").is_none()
}

/// S4524: a `default` that is neither the first nor the last of more than
/// two clauses.
fn default_in_the_middle<'t>(block: Node<'t>, _src: &[u8]) -> Option<Node<'t>> {
    let clauses: Vec<Node> = statements(block)
        .into_iter()
        .filter(|c| matches!(c.kind(), "case_statement" | "default_statement"))
        .collect();
    if clauses.len() <= 2 {
        return None;
    }
    clauses[1..clauses.len() - 1]
        .iter()
        .find(|c| c.kind() == "default_statement")
        .copied()
}

/// Whether a call is `exit()` or `die()`.
fn is_exit(n: Node, src: &[u8]) -> bool {
    match n.kind() {
        "exit_statement" => true,
        "function_call_expression" => n
            .child_by_field_name("function")
            .is_some_and(|f| matches!(lower_name(f, src).as_str(), "exit" | "die")),
        "name" => matches!(lower_name(n, src).as_str(), "exit" | "die"),
        _ => false,
    }
}

/// S128: the cases of a `switch` that run into the next: not empty, with
/// no jump anywhere in them (a `break`, `continue`, `return`, `throw`,
/// `goto` or `exit`), and no comment before the next case.
fn falling_through_cases<'t>(block: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let kids = children(block);
    let mut out = Vec::new();
    for (i, clause) in kids.iter().enumerate() {
        if !matches!(clause.kind(), "case_statement" | "default_statement") {
            continue;
        }
        let Some(next) = kids[i + 1..]
            .iter()
            .position(|k| matches!(k.kind(), "case_statement" | "default_statement"))
            .map(|p| i + 1 + p)
        else {
            continue;
        };
        let body: Vec<Node> = clause_statements(*clause);
        if body.is_empty() {
            continue;
        }
        // A comment ending this case, or between it and the next.
        let commented = kids[i + 1..next].iter().any(|k| k.kind() == "comment")
            || children(*clause)
                .iter()
                .rev()
                .take_while(|k| k.kind() == "comment")
                .count()
                > 0;
        if commented {
            continue;
        }
        let jumps = body.iter().any(|s| {
            own_nodes(*s).into_iter().any(|n| {
                matches!(
                    n.kind(),
                    "break_statement"
                        | "continue_statement"
                        | "return_statement"
                        | "throw_expression"
                        | "goto_statement"
                ) || is_exit(n, src)
            })
        });
        if !jumps {
            out.push(*clause);
        }
    }
    out
}

/// A `case`'s statements, without its value.
fn clause_statements(clause: Node) -> Vec<Node> {
    let value = clause.child_by_field_name("value");
    statements(clause)
        .into_iter()
        .filter(|s| Some(*s) != value)
        .collect()
}

/// S2737: the `throw`s of a `try` each of whose `catch`es only rethrows
/// what it caught.
fn only_rethrows<'t>(t: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let mut throws = Vec::new();
    for clause in statements(t)
        .into_iter()
        .filter(|c| c.kind() == "catch_clause")
    {
        let Some(var) = clause.child_by_field_name("name") else {
            return Vec::new();
        };
        let Some(body) = clause.child_by_field_name("body") else {
            return Vec::new();
        };
        let [stmt] = statements(body)[..] else {
            return Vec::new();
        };
        let thrown = statements(stmt)
            .into_iter()
            .next()
            .filter(|e| e.kind() == "throw_expression")
            .and_then(|e| statements(e).into_iter().next())
            .map(unparen);
        if !thrown
            .is_some_and(|e| e.kind() == "variable_name" && text_of(e, src) == text_of(var, src))
        {
            return Vec::new();
        }
        throws.push(stmt);
    }
    throws
}

/// S3358: per ternary outside any other, the first ternary nested in it:
/// not into closures and classes, and not a `?:` in a `?:`.
fn nested_ternaries<'t>(root: Node<'t>, _src: &[u8]) -> Vec<Node<'t>> {
    let mut out = Vec::new();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if n.kind() == "conditional_expression" {
            out.extend(first_nested_ternary(n));
            continue;
        }
        let mut c = n.walk();
        let kids: Vec<Node> = n.named_children(&mut c).collect();
        stack.extend(kids.into_iter().rev());
    }
    out
}

/// A ternary without its middle operand: `$a ?: $b`.
fn is_short_ternary(n: Node) -> bool {
    n.child_by_field_name("body").is_none()
}

/// The first ternary nested in `outer`, looking in its alternative, then
/// its middle operand, then its condition.
fn first_nested_ternary(outer: Node) -> Option<Node> {
    let short = is_short_ternary(outer);
    ["alternative", "body", "condition"]
        .into_iter()
        .filter_map(|f| outer.child_by_field_name(f))
        .find_map(|branch| {
            let mut stack = vec![branch];
            while let Some(n) = stack.pop() {
                if is_scope(n) {
                    continue;
                }
                if n.kind() == "conditional_expression" && !(short && is_short_ternary(n)) {
                    return Some(n);
                }
                let mut c = n.walk();
                let kids: Vec<Node> = n.named_children(&mut c).collect();
                stack.extend(kids.into_iter().rev());
            }
            None
        })
}

/// S6600: a construct whose operand is in parentheses: `echo('a')`,
/// `return ($a)`. For `echo`, `print`, `include`, `require` and `clone`,
/// also `echo ($a) && $b`, which reads as a call.
fn construct_in_parentheses(n: Node, _src: &[u8]) -> bool {
    let operands: Vec<Node> = match n.kind() {
        "case_statement" => n.child_by_field_name("value").into_iter().collect(),
        "yield_expression" => statements(n)
            .into_iter()
            .flat_map(|e| {
                if e.kind() == "array_element_initializer" {
                    statements(e)
                } else {
                    vec![e]
                }
            })
            .take(1)
            .collect(),
        _ => statements(n),
    };
    let [operand] = operands[..] else {
        return false;
    };
    let call_like = matches!(
        n.kind(),
        "echo_statement"
            | "print_intrinsic"
            | "clone_expression"
            | "include_expression"
            | "include_once_expression"
            | "require_expression"
            | "require_once_expression"
    );
    operand.kind() == "parenthesized_expression" || (call_like && left_parenthesized(operand))
}

/// Whether a binary expression's left operand is in parentheses (through
/// nested ones), but not for the arithmetic and concatenation operators,
/// whose result the parentheses don't hide.
fn left_parenthesized(n: Node) -> bool {
    let mut n = n;
    loop {
        if n.kind() == "parenthesized_expression" {
            return true;
        }
        if n.kind() != "binary_expression" {
            return false;
        }
        let arithmetic = n.child_by_field_name("operator").is_some_and(|o| {
            matches!(
                o.kind(),
                "." | "**" | "*" | "/" | "%" | "+" | "-" | "<<" | ">>"
            )
        });
        if arithmetic {
            return false;
        }
        let Some(left) = n.child_by_field_name("left") else {
            return false;
        };
        n = left;
    }
}

/// S1848: a `new` whose object nobody keeps, unless it's a `try`'s only
/// statement (to see whether the constructor throws).
fn dropped_outside_try(new: Node, _src: &[u8]) -> bool {
    let Some(stmt) = new.parent() else {
        return false;
    };
    let only_in_try = stmt.parent().is_some_and(|block| {
        statements(block).len() == 1 && block.parent().is_some_and(|t| t.kind() == "try_statement")
    });
    !only_in_try
}

/// S3984: a `new` of an exception, dropped: `Exception` or
/// `RuntimeException` (the PHP classes SonarQube knows to be exceptions),
/// or a class of the file extending one.
fn creates_exception(new: Node, src: &[u8]) -> bool {
    const KNOWN: &[&str] = &["exception", "runtimeexception"];
    let Some(class) = created_class(new) else {
        return false;
    };
    match global_class(class, src) {
        Some(global) if KNOWN.contains(&global.as_str()) => true,
        _ => {
            let text = text_of(class, src);
            !text.contains('\\')
                && extends_one_of(&type_key(text), KNOWN, &file_parents(new, src)) == Some(true)
                && file_parents(new, src).contains_key(&type_key(text))
        }
    }
}

/// S112: the class of `throw new Exception(...)`: `Exception`,
/// `RuntimeException` or `ErrorException`, the global ones.
fn generic_exception<'t>(t: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let new = statements(t)
        .into_iter()
        .next()
        .map(unparen)
        .filter(|e| e.kind() == "object_creation_expression")?;
    let class = created_class(new)?;
    let global = global_class(class, src)?;
    matches!(
        global.as_str(),
        "exception" | "runtimeexception" | "errorexception"
    )
    .then_some(class)
}

// ---------------------------------------------------------------- variables

/// S1599: `$$name`, the outermost of `$$$name`: not `${expr}`.
fn is_variable_variable(n: Node, src: &[u8]) -> bool {
    text_of(n, src).starts_with("$$")
        && n.parent()
            .is_none_or(|p| p.kind() != "dynamic_variable_name")
}

/// S1600: a variable PHP no longer sets, and what replaces it.
fn deprecated_predefined_variable<'t>(n: Node<'t>, src: &[u8]) -> Option<(Node<'t>, String)> {
    let name = text_of(n, src).trim_start_matches('$');
    let replacement = match name {
        "HTTP_SERVER_VARS" => "$_SERVER",
        "HTTP_GET_VARS" => "$_GET",
        "HTTP_POST_VARS" => "$_POST",
        "HTTP_POST_FILES" => "$_FILES",
        "HTTP_SESSION_VARS" => "$_SESSION",
        "HTTP_ENV_VARS" => "$_ENV",
        "HTTP_COOKIE_VARS" => "$_COOKIE",
        "php_errormsg" => "error_get_last()",
        _ => return None,
    };
    // `$o->$HTTP_GET_VARS` names a property.
    let member = n.parent().is_some_and(|p| {
        matches!(
            p.kind(),
            "member_access_expression" | "nullsafe_member_access_expression"
        ) && p.child_by_field_name("name") == Some(n)
    });
    (!member).then(|| {
        (
            n,
            format!("Replace `${name}`, which PHP no longer sets, with `{replacement}`."),
        )
    })
}

/// S2014: the `$this` of a static method, outside a closure that isn't
/// static (which has its object).
fn this_in_static<'t>(m: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let Some(body) = m.child_by_field_name("body") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    // Each node with whether `$this` is missing there.
    let mut stack = vec![(body, true)];
    while let Some((n, static_here)) = stack.pop() {
        let here = match n.kind() {
            "function_definition"
            | "method_declaration"
            | "class_declaration"
            | "anonymous_class" => continue,
            "anonymous_function" | "arrow_function" => {
                children(n).iter().any(|k| k.kind() == "static_modifier")
            }
            "variable_name" => {
                if static_here && text_of(n, src) == "$this" {
                    out.push(n);
                }
                static_here
            }
            _ => static_here,
        };
        let mut c = n.walk();
        let kids: Vec<Node> = n.named_children(&mut c).collect();
        stack.extend(kids.into_iter().rev().map(|k| (k, here)));
    }
    out
}

/// A postfix `++` or `--`: its operand.
fn postfix_operand<'t>(n: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    if n.kind() != "update_expression" {
        return None;
    }
    let operand = n.child_by_field_name("argument")?;
    let t = text_of(n, src);
    ((t.ends_with("++") || t.ends_with("--")) && operand.start_byte() == n.start_byte())
        .then_some(operand)
}

/// S2123: `$i = $i++;`, and `return $i++;` of a local (not a parameter, a
/// `static` or a `global`): the increment is lost. Not in closures.
fn lost_increment<'t>(n: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let tokens = |x: Node| tokens(x, src);
    let (update, local_only) = match n.kind() {
        "assignment_expression" => {
            let right = n.child_by_field_name("right")?;
            let operand = postfix_operand(right, src)?;
            let left = n.child_by_field_name("left")?;
            (tokens(left) == tokens(operand)).then_some((right, false))?
        }
        _ => {
            let value = statements(n).into_iter().next()?;
            let operand = postfix_operand(value, src)?;
            (operand.kind() == "variable_name").then_some((value, true))?
        }
    };
    let function = std::iter::successors(n.parent(), Node::parent).find(|p| is_scope(*p));
    if function.is_some_and(|f| matches!(f.kind(), "anonymous_function" | "arrow_function")) {
        return None;
    }
    if local_only {
        let f = function?;
        let name = text_of(update.child_by_field_name("argument")?, src);
        let declared_elsewhere = parameters(f).iter().any(|(p, _)| text_of(*p, src) == name)
            || f.child_by_field_name("body").is_some_and(|b| {
                own_nodes(b).into_iter().any(|d| {
                    matches!(
                        d.kind(),
                        "static_variable_declaration" | "global_declaration"
                    ) && walk(d)
                        .into_iter()
                        .any(|v| v.kind() == "variable_name" && text_of(v, src) == name)
                })
            });
        if declared_elsewhere {
            return None;
        }
    }
    Some(update)
}

/// S4824: the `&$v` of a `foreach` used after the loop before any
/// `unset($v)`.
fn reference_left_set<'t>(f: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let by_ref = statements(f)
        .into_iter()
        .flat_map(|k| {
            if k.kind() == "pair" {
                statements(k)
            } else {
                vec![k]
            }
        })
        .find(|k| k.kind() == "by_ref")?;
    let var = statements(by_ref)
        .into_iter()
        .find(|v| v.kind() == "variable_name")?;
    let name = text_of(var, src);
    let scope = std::iter::successors(f.parent(), Node::parent)
        .find(|p| is_scope(*p) || p.kind() == "program")?;
    let code = scope.child_by_field_name("body").unwrap_or(scope);
    for (n, parent) in own_nodes_with_parents(code) {
        if n.start_byte() < f.end_byte() || n.kind() != "variable_name" || text_of(n, src) != name {
            continue;
        }
        return (parent.kind() != "unset_statement").then_some(var);
    }
    None
}

/// [`own_nodes`], each with its parent.
fn own_nodes_with_parents(n: Node) -> Vec<(Node, Node)> {
    let mut out = Vec::new();
    let mut stack = vec![(n, n)];
    while let Some((x, parent)) = stack.pop() {
        out.push((x, parent));
        if x != n && is_scope(x) {
            continue;
        }
        let mut c = x.walk();
        let kids: Vec<Node> = x.named_children(&mut c).collect();
        stack.extend(kids.into_iter().rev().map(|k| (k, x)));
    }
    out
}

/// S1155: `count($a) == 0` and its kind (`> 0`, `< 1`, `>= 1`...), of an
/// array (a superglobal, an `array` parameter, or a variable indexed in
/// its function), unless the condition tests `empty($a)` too.
fn counts_for_emptiness<'t>(n: Node<'t>, src: &[u8]) -> bool {
    let Some(op) = n.child_by_field_name("operator") else {
        return false;
    };
    let (Some(left), Some(right)) = (
        n.child_by_field_name("left"),
        n.child_by_field_name("right"),
    ) else {
        return false;
    };
    let lit = |x: Node, v: &str| x.kind() == "integer" && text_of(x, src) == v;
    let counted = |x: Node<'t>| -> Option<Node<'t>> {
        if x.kind() != "function_call_expression" {
            return None;
        }
        let f = x.child_by_field_name("function")?;
        if !matches!(lower_name(f, src).as_str(), "count" | "sizeof") {
            return None;
        }
        let [arg] = statements(x.child_by_field_name("arguments")?)[..] else {
            return None;
        };
        let [v] = statements(arg)[..] else {
            return None;
        };
        (v.kind() == "variable_name").then_some(v)
    };
    let var = match op.kind() {
        "==" | "!=" | "<>" | "===" | "!==" => match (counted(left), counted(right)) {
            (Some(v), _) if lit(right, "0") => v,
            (_, Some(v)) if lit(left, "0") => v,
            _ => return false,
        },
        ">" | "<=" => match (counted(left), counted(right)) {
            (Some(v), _) if lit(right, "0") => v,
            (_, Some(v)) if lit(left, "1") => v,
            _ => return false,
        },
        ">=" | "<" => match (counted(left), counted(right)) {
            (Some(v), _) if lit(right, "1") => v,
            (_, Some(v)) if lit(left, "0") => v,
            _ => return false,
        },
        _ => return false,
    };
    let name = text_of(var, src);
    is_array(var, name, src) && !tests_empty_too(n, name, src)
}

/// Whether a variable holds an array, as far as its function shows: a
/// superglobal, an `array` parameter, or one the function indexes.
fn is_array(var: Node, name: &str, src: &[u8]) -> bool {
    if SUPERGLOBALS.contains(&name.trim_start_matches('$')) && name != "$this" {
        return true;
    }
    let scope = std::iter::successors(var.parent(), Node::parent)
        .find(|p| is_scope(*p) || p.kind() == "program");
    let Some(scope) = scope else {
        return false;
    };
    let typed = parameters(scope).iter().any(|(p, decl)| {
        text_of(*p, src) == name
            && decl.child_by_field_name("type").is_some_and(|t| {
                text_of(t, src)
                    .trim_start_matches('?')
                    .eq_ignore_ascii_case("array")
            })
    });
    typed
        || own_nodes(scope.child_by_field_name("body").unwrap_or(scope))
            .into_iter()
            .any(|s| {
                s.kind() == "subscript_expression"
                    && s.named_child(0)
                        .is_some_and(|o| o.kind() == "variable_name" && text_of(o, src) == name)
            })
}

/// Whether the condition around a comparison also tests `empty($name)`.
fn tests_empty_too(n: Node, name: &str, src: &[u8]) -> bool {
    let mut top = n;
    while let Some(p) = top.parent() {
        if !matches!(
            p.kind(),
            "binary_expression" | "parenthesized_expression" | "conditional_expression"
        ) {
            break;
        }
        top = p;
    }
    walk(top).into_iter().any(|c| {
        c.kind() == "function_call_expression"
            && c.child_by_field_name("function")
                .is_some_and(|f| lower_name(f, src) == "empty")
            && c.child_by_field_name("arguments").is_some_and(|a| {
                walk(a)
                    .into_iter()
                    .any(|v| v.kind() == "variable_name" && text_of(v, src) == name)
            })
    })
}

// ---------------------------------------------------------------- loops

/// The counter an update moves, and whether up: `$i++`, `--$i`, `$i += 2`,
/// `$i -= 2`.
fn counter_move<'t>(u: Node<'t>, src: &[u8]) -> Option<(Node<'t>, bool)> {
    match u.kind() {
        "update_expression" => {
            let v = u.child_by_field_name("argument")?;
            Some((v, text_of(u, src).contains("++")))
        }
        "augmented_assignment_expression" => {
            let op = u.child_by_field_name("operator")?;
            let up = match op.kind() {
                "+=" => true,
                "-=" => false,
                _ => return None,
            };
            let right = u.child_by_field_name("right")?;
            let (negative, number) = match right.kind() {
                "unary_op_expression" => {
                    let sign = text_of(right, src).trim_start();
                    let arg = right.child_by_field_name("argument")?;
                    (sign.starts_with('-'), arg)
                }
                _ => (false, right),
            };
            matches!(number.kind(), "integer" | "float")
                .then(|| (u.child_by_field_name("left"), up != negative))
                .and_then(|(v, up)| Some((v?, up)))
        }
        _ => None,
    }
}

/// S2251: the updates of a `for` that move its counter away from the stop
/// condition.
fn wrong_direction<'t>(f: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let (Some(update), Some(condition)) = (
        f.child_by_field_name("update"),
        f.child_by_field_name("condition"),
    ) else {
        return Vec::new();
    };
    let updates = if update.kind() == "sequence_expression" {
        statements(update)
    } else {
        vec![update]
    };
    let mut comparisons = Vec::new();
    let mut todo = vec![condition];
    while let Some(c) = todo.pop() {
        let c = unparen(c);
        if c.kind() != "binary_expression" {
            continue;
        }
        match c.child_by_field_name("operator").map(|o| o.kind()) {
            Some("||" | "or") => {
                todo.extend(c.child_by_field_name("left"));
                todo.extend(c.child_by_field_name("right"));
            }
            Some(op @ ("<" | "<=" | ">" | ">=")) => comparisons.push((c, op.starts_with('<'))),
            _ => {}
        }
    }
    let tokens = |x: Node| tokens(x, src);
    updates
        .into_iter()
        .filter(|u| {
            let Some((counter, up)) = counter_move(*u, src) else {
                return false;
            };
            comparisons.iter().any(|(c, less)| {
                // `$i < $n` with `$i--`: the counter on the side it moves
                // away from.
                let side = if up == *less { "right" } else { "left" };
                c.child_by_field_name(side)
                    .is_some_and(|s| tokens(s) == tokens(counter))
            })
        })
        .collect()
}

/// S1751: a `while`, `do` or `for` (not `while (true)`) whose body leaves
/// it on every path, with a `break`, `return`, `throw` or `goto` of its
/// own: it never iterates twice.
fn iterates_once_at_most(l: Node, src: &[u8]) -> bool {
    if l.kind() == "while_statement"
        && l.child_by_field_name("condition")
            .map(unparen)
            .is_some_and(|c| c.kind() == "boolean" && text_of(c, src).eq_ignore_ascii_case("true"))
    {
        return false;
    }
    let Some(body) = l.child_by_field_name("body") else {
        return false;
    };
    if !never_repeats(l, src) {
        return false;
    }
    // A jump is the loop's when no other loop or `switch` is closer to it.
    let mut has_exit = false;
    scan_jumps(body, src, &mut |kind, depth| {
        if matches!(kind, Jump::Break | Jump::Leaves) && depth == 0 {
            has_exit = true;
        }
    });
    has_exit
}

/// Whether a loop's body never gets back to its condition: it never runs
/// to its end, nor `continue`s it.
pub(super) fn never_repeats(l: Node, src: &[u8]) -> bool {
    let Some(body) = l.child_by_field_name("body") else {
        return false;
    };
    if completes(body, 0) {
        return false;
    }
    let mut loops_back = false;
    scan_jumps(body, src, &mut |kind, depth| {
        if let Jump::Continue(levels) = kind {
            loops_back |= levels > depth;
        }
    });
    !loops_back
}

/// A jump, for [`scan_jumps`].
enum Jump {
    /// `break`.
    Break,
    /// `continue n`.
    Continue(usize),
    /// `return`, `throw`, `goto`: out of every loop.
    Leaves,
}

/// The level a `break n` or `continue n` names (1 by default).
pub(super) fn jump_levels(n: Node, src: &[u8]) -> usize {
    statements(n)
        .first()
        .map(|l| text_of(unparen(*l), src).parse().unwrap_or(1))
        .unwrap_or(1)
}

/// Every jump under `n` (not in functions or classes), with the number of
/// loops and `switch`es between it and `n` (which a `break` or `continue`
/// counts in its levels).
fn scan_jumps(n: Node, src: &[u8], f: &mut impl FnMut(Jump, usize)) {
    let mut stack = vec![(n, 0)];
    while let Some((x, d)) = stack.pop() {
        if is_scope(x) {
            continue;
        }
        let inner = match x.kind() {
            "break_statement" => {
                f(Jump::Break, d);
                d
            }
            "continue_statement" => {
                f(Jump::Continue(jump_levels(x, src)), d);
                d
            }
            "return_statement" | "throw_expression" | "goto_statement" => {
                f(Jump::Leaves, d);
                d
            }
            "while_statement" | "do_statement" | "for_statement" | "foreach_statement"
            | "switch_statement" => d + 1,
            _ => d,
        };
        let mut c = x.walk();
        let kids: Vec<Node> = x.named_children(&mut c).collect();
        stack.extend(kids.into_iter().map(|k| (k, inner)));
    }
}

/// Whether running a statement can end at its end, and so reach the next
/// one: not after an unconditional `break`, `continue`, `return`, `throw`
/// or `goto`. Deeply nested code is taken to complete.
fn completes(n: Node, depth: usize) -> bool {
    if depth > 200 {
        return true;
    }
    match n.kind() {
        "compound_statement" | "colon_block" => {
            statements(n).iter().all(|s| completes(*s, depth + 1))
        }
        "break_statement" | "continue_statement" | "return_statement" | "goto_statement" => false,
        "expression_statement" => !statements(n)
            .first()
            .is_some_and(|e| e.kind() == "throw_expression"),
        "if_statement" => {
            let alternatives = statements(n);
            let Some(otherwise) = alternatives.iter().find(|a| a.kind() == "else_clause") else {
                return true;
            };
            n.child_by_field_name("body")
                .is_none_or(|b| completes(b, depth + 1))
                || alternatives
                    .iter()
                    .filter(|a| a.kind() == "else_if_clause")
                    .any(|a| {
                        a.child_by_field_name("body")
                            .is_none_or(|b| completes(b, depth + 1))
                    })
                || otherwise
                    .child_by_field_name("body")
                    .is_none_or(|b| completes(b, depth + 1))
        }
        "try_statement" => {
            let finally_completes = statements(n)
                .iter()
                .filter(|c| c.kind() == "finally_clause")
                .all(|c| {
                    c.child_by_field_name("body")
                        .is_none_or(|b| completes(b, depth + 1))
                });
            finally_completes
                && (n
                    .child_by_field_name("body")
                    .is_none_or(|b| completes(b, depth + 1))
                    || statements(n)
                        .iter()
                        .filter(|c| c.kind() == "catch_clause")
                        .any(|c| {
                            c.child_by_field_name("body")
                                .is_none_or(|b| completes(b, depth + 1))
                        }))
        }
        _ => true,
    }
}

/// Where control goes, for [`redundant_jumps`]: the function's end, a
/// loop's next iteration, or a statement (by its node's id).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    End,
    Loop(usize),
    Statement(usize),
}

/// A loop or `switch` around a jump, for `continue n`: where its
/// `continue` goes (a `switch`'s is a `break`: after it).
#[derive(Clone, Copy)]
struct Frame {
    continues_to: Target,
    outer: Option<usize>,
}

/// Where a statement is, for [`redundant_jumps`]: where control goes after
/// it, the innermost loop or `switch` around it, whether it's in a `try`,
/// and whether it's directly in a `case`.
#[derive(Clone, Copy)]
struct At {
    next: Target,
    frame: Option<usize>,
    in_try: bool,
    in_case: bool,
}

/// The statements of a list, each with where control goes after it: the
/// next one, or `last` after the last. Labels are noted by id.
fn in_sequence<'t, 'a>(
    list: &[Node<'t>],
    last: Target,
    labels: &mut HashMap<usize, &'a str>,
    src: &'a [u8],
) -> Vec<(Node<'t>, Target)> {
    for s in list.iter().filter(|s| s.kind() == "named_label_statement") {
        if let Some(name) = statements(*s).first() {
            labels.insert(s.id(), text_of(*name, src));
        }
    }
    list.iter()
        .enumerate()
        .map(|(i, s)| {
            let next = list.get(i + 1).map_or(last, |n| Target::Statement(n.id()));
            (*s, next)
        })
        .collect()
}

/// S3626: the jumps of a function that go where the code goes without
/// them: a `return;` that falls off the end anyway, a `continue` at the end
/// of its loop's body, a `goto` to the next statement. Not a `return` with
/// a value or directly in a `case`, nor any jump in a `try`.
fn redundant_jumps<'t>(f: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let Some(body) = f.child_by_field_name("body") else {
        return Vec::new();
    };
    let mut walk = JumpWalk {
        src,
        frames: Vec::new(),
        labels: HashMap::new(),
        stack: Vec::new(),
        out: Vec::new(),
    };
    let top = At {
        next: Target::End,
        frame: None,
        in_try: false,
        in_case: false,
    };
    walk.stack.push((body, top));
    while let Some((n, at)) = walk.stack.pop() {
        walk.visit(n, at);
    }
    walk.out
}

/// The walk of [`redundant_jumps`] through a function's statements.
struct JumpWalk<'t, 'a> {
    src: &'a [u8],
    /// The loops and `switch`es met, each with the one around it.
    frames: Vec<Frame>,
    /// The labels met, by their statement's id.
    labels: HashMap<usize, &'a str>,
    /// The statements still to visit, with where they are.
    stack: Vec<(Node<'t>, At)>,
    out: Vec<Node<'t>>,
}

impl<'t> JumpWalk<'t, '_> {
    fn visit(&mut self, n: Node<'t>, at: At) {
        let inside = At {
            in_case: false,
            ..at
        };
        match n.kind() {
            "compound_statement" | "colon_block" => {
                for (s, next) in in_sequence(&statements(n), at.next, &mut self.labels, self.src) {
                    self.stack.push((s, At { next, ..inside }));
                }
            }
            "if_statement" | "else_if_clause" | "else_clause" => {
                let condition = n.child_by_field_name("condition");
                for k in statements(n).into_iter().filter(|k| Some(*k) != condition) {
                    self.stack.push((k, inside));
                }
            }
            "while_statement" | "do_statement" | "for_statement" | "foreach_statement" => {
                let frame = self.frame(Target::Loop(n.id()), at.frame);
                let here = At {
                    next: Target::Loop(n.id()),
                    frame,
                    ..inside
                };
                self.stack
                    .extend(n.child_by_field_name("body").map(|b| (b, here)));
            }
            "switch_statement" => self.visit_switch(n, at),
            "try_statement" | "catch_clause" | "finally_clause" => {
                let in_try = At {
                    in_try: true,
                    ..inside
                };
                for k in statements(n).into_iter().filter(|k| {
                    matches!(
                        k.kind(),
                        "compound_statement" | "catch_clause" | "finally_clause"
                    )
                }) {
                    self.stack.push((k, in_try));
                }
            }
            "return_statement" | "continue_statement" | "goto_statement"
                if !at.in_try && self.redundant(n, at) =>
            {
                self.out.push(n);
            }
            _ => {}
        }
    }

    /// Notes a loop or `switch` whose `continue` goes to `continues_to`.
    fn frame(&mut self, continues_to: Target, outer: Option<usize>) -> Option<usize> {
        self.frames.push(Frame {
            continues_to,
            outer,
        });
        Some(self.frames.len() - 1)
    }

    /// A `switch`'s cases: each case's code runs into the next case's.
    fn visit_switch(&mut self, n: Node<'t>, at: At) {
        let frame = self.frame(at.next, at.frame);
        let clauses: Vec<Node> = n
            .child_by_field_name("body")
            .map(statements)
            .unwrap_or_default()
            .into_iter()
            .filter(|c| matches!(c.kind(), "case_statement" | "default_statement"))
            .collect();
        let mut after = at.next;
        for clause in clauses.iter().rev() {
            let list = clause_statements(*clause);
            for (s, next) in in_sequence(&list, after, &mut self.labels, self.src) {
                let here = At {
                    next,
                    frame,
                    in_case: true,
                    ..at
                };
                self.stack.push((s, here));
            }
            if let Some(first) = list.first() {
                after = Target::Statement(first.id());
            }
        }
    }

    /// Whether a jump, out of a `try`, goes where control goes after it.
    fn redundant(&self, n: Node, at: At) -> bool {
        match n.kind() {
            "return_statement" => !at.in_case && statements(n).is_empty() && at.next == Target::End,
            "continue_statement" => {
                let mut target = at.frame;
                for _ in 1..jump_levels(n, self.src) {
                    target = target.and_then(|t| self.frames[t].outer);
                }
                target.is_some_and(|t| self.frames[t].continues_to == at.next)
            }
            _ => {
                let label = statements(n).first().map(|l| text_of(*l, self.src));
                let next_label = match at.next {
                    Target::Statement(id) => self.labels.get(&id).copied(),
                    _ => None,
                };
                label.is_some() && label == next_label
            }
        }
    }
}

// ---------------------------------------------------------------- the file

/// S1757: the file's opening tag, when it's the short `<?`.
fn short_open_tag<'t>(root: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let tag = children(root).into_iter().find(|k| k.kind() == "php_tag")?;
    let t = text_of(tag, src);
    (!t.ends_with("<?php") && !t.ends_with("<?=") && t.ends_with("<?")).then_some(tag)
}

/// S1780: the closing `?>` of a file whose only text outside PHP is the
/// newline after it.
fn closing_tag<'t>(root: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let mut html = walk(root)
        .into_iter()
        .filter(|n| n.kind() == "text_interpolation");
    let only = html.next()?;
    if html.next().is_some() || text_of(only, src).trim() != "?>" {
        return None;
    }
    Some(only)
}

/// PHP's keywords, which PSR-12 writes in lower case.
const KEYWORDS: &[&str] = &[
    "__halt_compiler",
    "abstract",
    "and",
    "array",
    "as",
    "break",
    "callable",
    "case",
    "catch",
    "class",
    "clone",
    "const",
    "continue",
    "declare",
    "default",
    "die",
    "do",
    "echo",
    "else",
    "elseif",
    "empty",
    "enddeclare",
    "endfor",
    "endforeach",
    "endif",
    "endswitch",
    "endwhile",
    "enum",
    "eval",
    "exit",
    "extends",
    "final",
    "finally",
    "fn",
    "for",
    "foreach",
    "function",
    "global",
    "goto",
    "if",
    "implements",
    "include",
    "include_once",
    "instanceof",
    "insteadof",
    "interface",
    "isset",
    "list",
    "match",
    "namespace",
    "new",
    "or",
    "print",
    "private",
    "protected",
    "public",
    "readonly",
    "require",
    "require_once",
    "return",
    "static",
    "switch",
    "throw",
    "trait",
    "try",
    "unset",
    "use",
    "var",
    "while",
    "xor",
    "yield",
];

/// S1781: the keywords, `true`, `false` and `null` not in lower case.
fn upper_case_keywords<'t>(root: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let not_lower = |t: &str| {
        KEYWORDS.contains(&t.to_ascii_lowercase().as_str())
            && t.chars().any(|c| c.is_ascii_uppercase())
    };
    let mut out = Vec::new();
    let mut cursor = root.walk();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        let t = text_of(n, src);
        match n.kind() {
            "boolean" | "null" => {
                if !t.chars().all(|c| c.is_ascii_lowercase() || c == '_') {
                    out.push(n);
                }
            }
            // `DIE()`, `ISSET($a)`: a keyword as a function's name.
            "function_call_expression" => out.extend(
                n.child_by_field_name("function")
                    .filter(|f| f.kind() == "name" && not_lower(text_of(*f, src))),
            ),
            k if n.child_count() == 0
                && (!n.is_named() || k.ends_with("_modifier"))
                && not_lower(t) =>
            {
                out.push(n);
            }
            _ => {}
        }
        stack.extend(
            n.children(&mut cursor)
                .collect::<Vec<_>>()
                .into_iter()
                .rev(),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use crate::analysis::tests::flagged_php as flagged;

    #[test]
    fn a_case_falls_through_unless_it_jumps_or_a_comment_says_so() {
        let src = "function f($a) {\n    switch ($a) {\n        case 1:\n            echo 1;\n        case 2:\n            echo 2;\n            // no break\n        case 3:\n            if ($a) {\n                return 3;\n            }\n        case 4:\n        case 5:\n            ;\n        default:\n            exit(1);\n        case 6:\n            echo 6;\n    }\n}\n";
        assert_eq!(flagged("php/switch-fallthrough", src), [3, 13]);
    }

    #[test]
    fn a_jump_is_redundant_where_control_goes_anyway() {
        // The `return` falls off the end, unlike the one before more code;
        // the `continue` ends its loop's body; `continue 2` from a switch
        // goes to the loop's next iteration; the `goto` is to the next line.
        let src = "function f($a) {\n    if ($a) {\n        echo 1;\n        return;\n    }\n    foreach ($a as $b) {\n        echo $b;\n        continue;\n    }\n    foreach ($a as $b) {\n        switch ($b) {\n            case 1:\n                echo 1;\n                continue 2;\n        }\n    }\n    goto end;\n    end:\n    echo 2;\n    if ($a) {\n        echo 3;\n        return;\n    }\n}\n";
        assert_eq!(flagged("php/redundant-jump", src), [8, 14, 17, 22]);
        // Not in a `try`, not directly in a `case`, not with a value, not a
        // `continue 2` of the inner loop.
        let src = "function g($a) {\n    try {\n        return;\n    } finally {\n        echo 1;\n    }\n}\nfunction h($a) {\n    switch ($a) {\n        case 1:\n            return;\n    }\n}\nfunction i($a) {\n    foreach ($a as $b) {\n        foreach ($b as $c) {\n            echo $c;\n            continue 2;\n        }\n    }\n    return 1;\n}\n";
        assert!(flagged("php/redundant-jump", src).is_empty());
    }

    #[test]
    fn a_ternary_in_a_ternary_once_per_outer_one() {
        let src = "function f($a, $b, $c) {\n    $x = $a ? ($b ? 1 : 2) : ($c ? 3 : 4);\n    $y = $a ?: ($b ?: $c);\n    $z = $a ?: ($b ? 1 : 2);\n    $w = $a ? function () use ($b) { return $b ? 1 : 2; } : 3;\n}\n";
        assert_eq!(flagged("php/nested-ternary", src), [2, 4]);
    }

    #[test]
    fn a_loop_iterates_once_when_no_path_gets_back_to_its_condition() {
        let src = "function f($a) {\n    while ($a) {\n        echo 1;\n        break;\n    }\n    for (;;) {\n        break;\n    }\n    while (true) {\n        break;\n    }\n    while ($a) {\n        if ($a) {\n            continue;\n        }\n        break;\n    }\n    do {\n        if ($a) {\n            return 1;\n        } else {\n            throw new E();\n        }\n    } while ($a);\n    foreach ($a as $b) {\n        return $b;\n    }\n    while ($a) {\n        foreach ($a as $b) {\n            break;\n        }\n    }\n}\n";
        assert_eq!(flagged("php/single-iteration-loop", src), [2, 6, 18]);
    }

    #[test]
    fn an_override_is_useless_only_when_the_file_shows_the_parents() {
        let src = "class A {\n    public function f($x) { return $x; }\n    protected function g($x) { return $x; }\n    public function h(int $x) { return $x; }\n}\nclass B extends A {\n    public function f($x) {\n        return parent::f($x);\n    }\n    public function g($x) {\n        return parent::g($x);\n    }\n    public function h(string $x) {\n        return parent::h($x);\n    }\n}\nclass C extends Elsewhere {\n    public function f($x) {\n        return parent::f($x);\n    }\n}\n";
        assert_eq!(flagged("php/useless-override", src), [7]);
    }

    #[test]
    fn a_reference_of_foreach_is_reported_when_used_before_it_is_unset() {
        let src = "function f($a) {\n    foreach ($a as &$v) {\n        $v++;\n    }\n    foreach ($a as &$v) {\n        $v++;\n    }\n    unset($v);\n    foreach ($a as $k => &$w) {\n        $w++;\n    }\n    foreach ($a as &$u) {\n        $u++;\n    }\n    $w = 1;\n}\n";
        assert_eq!(flagged("php/foreach-reference-not-unset", src), [2, 9]);
    }

    #[test]
    fn generic_exceptions_are_the_global_ones() {
        let src = "function f($a) {\n    if ($a) throw new Exception('x');\n    throw new \\RuntimeException('x');\n}\n";
        assert_eq!(flagged("php/generic-exception-thrown", src), [2, 3]);
        // In a namespace, `Exception` is the namespace's unless imported.
        let src = "namespace App;\nuse RuntimeException as Failure;\nfunction f($a) {\n    if ($a) throw new Exception('x');\n    throw new Failure('x');\n}\n";
        assert_eq!(flagged("php/generic-exception-thrown", src), [5]);
    }

    #[test]
    fn keywords_and_literals_in_upper_case() {
        let src = "function f($a) {\n    IF ($a) { ECHO 1; }\n    $b = NULL ?? False;\n    return ISSET($a) && $a instanceof Foo;\n}\n";
        assert_eq!(flagged("php/keyword-case", src), [2, 2, 3, 3, 4]);
    }

    #[test]
    fn a_count_compared_to_zero_or_one_of_an_array() {
        let src = "function f(array $a, ?array $b, $c, $d) {\n    $d[] = 1;\n    return count($a) == 0 || count($b) > 0 || sizeof($c) >= 1 || 1 <= count($d)\n        || count($_POST) < 1;\n}\n";
        assert_eq!(flagged("php/count-instead-of-empty", src), [3, 3, 3, 4]);
        // The condition tests `empty()` already.
        let src = "function f(array $a) {\n    return $a && (empty($a) || count($a) === 0);\n}\n";
        assert!(flagged("php/count-instead-of-empty", src).is_empty());
    }

    /// Deep nesting of loops, `switch`es and ternaries stays well inside the
    /// deadline, every rule on: the loop rules look at a loop's body only
    /// when it never runs to its end.
    #[test]
    fn deep_loops_and_ternaries_stay_cheap() {
        use crate::analysis::analyze;
        use crate::config::Config;
        use crate::lang::Lang;
        use crate::rules::RuleSet;
        use std::time::{Duration, Instant};
        let depth = 1_000;
        let loops = format!(
            "<?php\nfunction f($a) {{\n{}{}}}\n",
            "while ($a) {\nif ($a) { break; }\nswitch ($a) { case 1:\n".repeat(depth),
            "}\n}\n".repeat(depth)
        );
        let ternaries = format!(
            "<?php\nfunction g($a) {{\nreturn {}1{};\n}}\n",
            "$a ? (".repeat(depth),
            ") : 0".repeat(depth)
        );
        let cfg = Config::default();
        let set = RuleSet::new(&cfg.rules).unwrap();
        for src in [loops, ternaries] {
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
}
