//! PHP's rules that need the project's other files
//! ([ADR-0042](../../../../../docs/adr/0042-php-parity-6.md)): SonarQube's
//! PHPUnit rules, which apply to the classes that extend PHPUnit's
//! `TestCase` through the project's classes, and S4833, which reports an
//! `include` of a file that declares a class.
//!
//! Each file records its classes and what the rules would report in it
//! (`facts`); the project pass (`run`) keeps what applies once every
//! file's classes are known.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use super::php_hotspots_read::{
    argument, argument_value, call_arguments, created_class, file_names, function_name, is_name,
    is_string, operands, qualified, trim_quotes, unparenthesized,
};
use super::php_regex::unique_value;
use super::prelude::*;
use super::text_of;
use crate::semantic::cs_index::Span;

pub(crate) const SKIPPED_TEST: &str = "php/test-skipped-without-reason";
pub(crate) const TEST_CLASS_WITHOUT_TESTS: &str = "php/test-class-without-tests";
pub(crate) const TEST_WITHOUT_ASSERTION: &str = "php/test-without-assertion";
pub(crate) const TEST_CLASS_NAME: &str = "php/test-class-name";
pub(crate) const ASSERTION_ARGUMENT_ORDER: &str = "php/assertion-argument-order";
pub(crate) const ASSERTION_IN_TRY_CATCH: &str = "php/assertion-in-try-catch";
pub(crate) const ASSERT_TRUE_COMPARISON: &str = "php/assert-true-comparison";
pub(crate) const ASSERTION_COMPARES_TO_SELF: &str = "php/assertion-compares-to-self";
pub(crate) const INCLUDE_INSTEAD_OF_USE: &str = "php/include-instead-of-use";

/// The rules the project pass reports.
pub(crate) const RULES: &[&str] = &[
    SKIPPED_TEST,
    TEST_CLASS_WITHOUT_TESTS,
    TEST_WITHOUT_ASSERTION,
    TEST_CLASS_NAME,
    ASSERTION_ARGUMENT_ORDER,
    ASSERTION_IN_TRY_CATCH,
    ASSERT_TRUE_COMPARISON,
    ASSERTION_COMPARES_TO_SELF,
    INCLUDE_INSTEAD_OF_USE,
];

/// The rule that only reads main code; SonarQube's PHPUnit rules read
/// test and main code alike.
const MAIN_CODE_RULES: &[&str] = &[INCLUDE_INSTEAD_OF_USE];

pub(super) static CATALOG: &[Rule] = &[
    Rule {
        id: SKIPPED_TEST,
        name: "A reason should be provided when skipping a test",
        description: "`markTestSkipped()` or `markTestIncomplete()` without a message leaves whoever reads the test report guessing why the test didn't run, and whether it ever should again.",
        message: "Either remove this call or add an explanation about why the test is aborted.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 10,
        sonar: &[exact("S1607")],
        check: Check::Structural,
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nclass CartTest extends \\PHPUnit\\Framework\\TestCase {\n    public function testTotal() {\n        $this->markTestSkipped();\n    }\n}\n",
            good: "<?php\nclass CartTest extends \\PHPUnit\\Framework\\TestCase {\n    public function testTotal() {\n        $this->markTestSkipped('The tax service is down until #812 is fixed.');\n    }\n}\n",
        }),
    },
    Rule {
        id: TEST_CLASS_WITHOUT_TESTS,
        name: "TestCases should contain tests",
        description: "A concrete `TestCase` with no test method, of its own or inherited, runs nothing: PHPUnit warns about it, and whatever it was meant to check goes unchecked.",
        message: "Add some tests to this class.",
        category: CodeSmell,
        severity: Blocker,
        effort_minutes: 5,
        sonar: &[exact("S2187")],
        check: Check::Structural,
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nclass CartTest extends \\PHPUnit\\Framework\\TestCase {\n    public function setUp(): void {}\n}\n",
            good: "<?php\nclass CartTest extends \\PHPUnit\\Framework\\TestCase {\n    public function testIsEmpty() {\n        $this->assertCount(0, []);\n    }\n}\n",
        }),
    },
    Rule {
        id: TEST_WITHOUT_ASSERTION,
        name: "Tests should include assertions",
        description: "A test without an assertion passes whenever it doesn't throw, so it checks much less than it seems to.",
        message: "Add at least one assertion to this test case.",
        category: CodeSmell,
        severity: Blocker,
        effort_minutes: 10,
        sonar: &[exact("S2699")],
        check: Check::Structural,
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nclass CartTest extends \\PHPUnit\\Framework\\TestCase {\n    public function testAdd() {\n        $cart = new Cart();\n        $cart->add('book');\n    }\n}\n",
            good: "<?php\nclass CartTest extends \\PHPUnit\\Framework\\TestCase {\n    public function testAdd() {\n        $cart = new Cart();\n        $cart->add('book');\n        $this->assertCount(1, $cart->items());\n    }\n}\n",
        }),
    },
    Rule {
        id: TEST_CLASS_NAME,
        name: "Test class names should end with \"Test\"",
        description: "PHPUnit's command line finds test classes by the `Test` at the end of their names; a `TestCase` named otherwise never runs.",
        message: "Rename this class to end with \"Test\" to ensure it will be executed by the PHPUnit CLI.",
        category: CodeSmell,
        severity: Blocker,
        effort_minutes: 2,
        sonar: &[exact("S3360")],
        check: Check::Structural,
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nclass CartChecks extends \\PHPUnit\\Framework\\TestCase {\n    public function testAdd() {\n        $this->assertTrue(true);\n    }\n}\n",
            good: "<?php\nclass CartTest extends \\PHPUnit\\Framework\\TestCase {\n    public function testAdd() {\n        $this->assertTrue(true);\n    }\n}\n",
        }),
    },
    Rule {
        id: ASSERTION_ARGUMENT_ORDER,
        name: "Assertion arguments should be passed in the correct order",
        description: "PHPUnit's assertions take the expected value first. With a literal passed second, a failure reports the computed value as the expected one, which misleads whoever reads it.",
        message: "Swap these 2 arguments so they are in the correct order: expected value, actual value.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 2,
        sonar: &[exact("S3415")],
        check: Check::Structural,
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nclass CartTest extends \\PHPUnit\\Framework\\TestCase {\n    public function testTotal() {\n        $this->assertEquals($this->cart->total(), 42);\n    }\n}\n",
            good: "<?php\nclass CartTest extends \\PHPUnit\\Framework\\TestCase {\n    public function testTotal() {\n        $this->assertEquals(42, $this->cart->total());\n    }\n}\n",
        }),
    },
    Rule {
        id: ASSERTION_IN_TRY_CATCH,
        name: "Assertion failure exceptions should not be ignored",
        description: "A failed assertion throws. Inside a `try` that catches `Exception`, or PHPUnit's own failure exceptions, and ignores what it caught, the failure is swallowed and the test passes.",
        message: "Don't use this assertion inside a try-catch catching an assertion exception.",
        category: Bug,
        severity: Critical,
        effort_minutes: 5,
        sonar: &[exact("S5779")],
        check: Check::Structural,
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nclass CartTest extends \\PHPUnit\\Framework\\TestCase {\n    public function testTotal() {\n        try {\n            $this->assertEquals(42, total());\n        } catch (\\Exception $e) {\n        }\n    }\n}\n",
            good: "<?php\nclass CartTest extends \\PHPUnit\\Framework\\TestCase {\n    public function testTotal() {\n        $this->assertEquals(42, total());\n    }\n}\n",
        }),
    },
    Rule {
        id: ASSERT_TRUE_COMPARISON,
        name: "PHPUnit assertTrue/assertFalse should be simplified to the corresponding dedicated assertion",
        description: "`assertTrue($a === $b)` fails with \"false is not true\"; `assertSame($b, $a)` says what was expected and what came instead.",
        message: "Use the dedicated assertion instead.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 2,
        sonar: &[exact("S5785")],
        check: Check::Structural,
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nclass CartTest extends \\PHPUnit\\Framework\\TestCase {\n    public function testTotal() {\n        $this->assertTrue(total() === 42);\n    }\n}\n",
            good: "<?php\nclass CartTest extends \\PHPUnit\\Framework\\TestCase {\n    public function testTotal() {\n        $this->assertSame(42, total());\n    }\n}\n",
        }),
    },
    Rule {
        id: ASSERTION_COMPARES_TO_SELF,
        name: "Assertions should not compare an object to itself",
        description: "An assertion that compares a variable with itself always passes, so it tests nothing.",
        message: "Replace this assertion to not have the same actual and expected expression.",
        category: Bug,
        severity: Major,
        effort_minutes: 5,
        sonar: &[exact("S5863")],
        check: Check::Structural,
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nclass CartTest extends \\PHPUnit\\Framework\\TestCase {\n    public function testTotal() {\n        $total = total();\n        $this->assertSame($total, $total);\n    }\n}\n",
            good: "<?php\nclass CartTest extends \\PHPUnit\\Framework\\TestCase {\n    public function testTotal() {\n        $total = total();\n        $this->assertSame(42, $total);\n    }\n}\n",
        }),
    },
    Rule {
        id: INCLUDE_INSTEAD_OF_USE,
        name: "Use of namespaces should be preferred to \"include\" or \"require\" functions",
        description: "A file that declares a class is better loaded by the autoloader, through a `use` of its namespace, than by an `include` or `require` written against its path.",
        message: "Replace this include with namespace import mechanism through the \"use\" keyword.",
        category: CodeSmell,
        severity: Major,
        effort_minutes: 5,
        sonar: &[exact("S4833")],
        check: Check::Structural,
        example: Some(Example {
            lang: Lang::Php,
            bad: "<?php\nclass Cart {}\nrequire_once 'bad';\n",
            good: "<?php\nclass Cart {}\nuse App\\Cart;\n",
        }),
    },
];

/// The fact holding a file's [`FileFacts`].
pub(crate) const FACT: &str = "php-project";

/// What the project pass needs from a file.
#[derive(Serialize, Deserialize, Default, Debug)]
pub(crate) struct FileFacts {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    classes: Vec<Class>,
    /// What the PHPUnit rules report if the class they're in is a test case.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    candidates: Vec<Candidate>,
    /// `include` and `require` statements of a file path, S4833's.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    includes: Vec<Include>,
    /// Whether the file declares a class, interface, trait or enum.
    #[serde(default)]
    declares_class: bool,
    /// Whether the file uses Laravel or loads WordPress, which S4833
    /// leaves alone.
    #[serde(default)]
    framework: bool,
}

impl FileFacts {
    fn is_empty(&self) -> bool {
        self.classes.is_empty()
            && self.candidates.is_empty()
            && self.includes.is_empty()
            && !self.declares_class
    }
}

/// A class: its fully qualified name, and what it extends and implements,
/// in lower case.
#[derive(Serialize, Deserialize, Debug, Clone)]
struct Class {
    name: String,
    supertypes: Vec<String>,
    #[serde(default)]
    is_abstract: bool,
    /// Whether one of its own methods is a test.
    #[serde(default)]
    has_test: bool,
    /// Its name, where S2187 and S3360 report.
    at: Span,
    /// Whether its name ends with `Test`, whatever the case.
    #[serde(default)]
    named_test: bool,
}

#[derive(Serialize, Deserialize, Debug)]
struct Candidate {
    rule: String,
    class: String,
    at: Span,
}

#[derive(Serialize, Deserialize, Debug)]
struct Include {
    path: String,
    at: Span,
}

// ---------------------------------------------------------- per file

/// The file's facts; none if it has nothing for the project pass.
pub(crate) fn facts(root: Node, src: &[u8]) -> Option<FileFacts> {
    let mut x = Extractor {
        root,
        src,
        facts: FileFacts::default(),
        class: None,
        test_method: false,
        assertive: HashMap::new(),
    };
    x.walk(root);
    x.includes();
    (!x.facts.is_empty()).then_some(x.facts)
}

/// Where the walk is: entering a node, or leaving one whose state it set.
enum Step<'t> {
    Enter(Node<'t>),
    LeaveClass,
    LeaveMethod,
}

struct Extractor<'t, 's> {
    root: Node<'t>,
    src: &'s [u8],
    facts: FileFacts,
    /// The class SonarQube's PHPUnit checks are in, if any: set by each
    /// class declaration and cleared after it, as theirs is.
    class: Option<String>,
    /// Whether they are in a test method of that class.
    test_method: bool,
    /// Whether each method (by node id) has an assertion, for S2699.
    assertive: HashMap<usize, bool>,
}

impl<'t> Extractor<'t, '_> {
    fn text(&self, n: Node) -> &str {
        text_of(n, self.src)
    }

    fn span(&self, n: Node) -> Span {
        span(n, self.src)
    }

    fn candidate(&mut self, rule: &str, n: Node) {
        if let Some(class) = &self.class {
            self.facts.candidates.push(Candidate {
                rule: rule.to_string(),
                class: class.clone(),
                at: span(n, self.src),
            });
        }
    }

    fn walk(&mut self, root: Node<'t>) {
        let mut stack = vec![Step::Enter(root)];
        while let Some(step) = stack.pop() {
            let n = match step {
                Step::Enter(n) => n,
                Step::LeaveClass => {
                    self.class = None;
                    continue;
                }
                Step::LeaveMethod => {
                    self.test_method = false;
                    continue;
                }
            };
            match n.kind() {
                "class_declaration" => {
                    self.class = self.class_fact(n);
                    stack.push(Step::LeaveClass);
                }
                "interface_declaration" | "trait_declaration" | "enum_declaration" => {
                    self.facts.declares_class = true;
                    self.class = None;
                    stack.push(Step::LeaveClass);
                }
                "method_declaration" => {
                    self.test_method = self.class.is_some() && self.is_test_method(n);
                    if self.test_method {
                        self.test_without_assertion(n);
                    }
                    stack.push(Step::LeaveMethod);
                }
                "try_statement" if self.class.is_some() => self.assertion_in_try(n),
                kind if CALLS.contains(&kind) => self.call(n),
                _ => {}
            }
            let mut c = n.walk();
            let kids: Vec<Node> = n.named_children(&mut c).collect();
            stack.extend(kids.into_iter().rev().map(Step::Enter));
        }
    }

    /// Records a class, and returns its name.
    fn class_fact(&mut self, class: Node) -> Option<String> {
        self.facts.declares_class = true;
        let name_node = class.child_by_field_name("name")?;
        let names = file_names(self.root, self.src);
        let own = self.text(name_node).to_lowercase();
        let name = match &names.namespace {
            Some(ns) => format!("{ns}\\{own}"),
            None => own.clone(),
        };
        let mut c = class.walk();
        let parts: Vec<Node> = class.named_children(&mut c).collect();
        let supertypes = parts
            .iter()
            .filter(|p| matches!(p.kind(), "base_clause" | "class_interface_clause"))
            .flat_map(|clause| {
                let mut c = clause.walk();
                clause
                    .named_children(&mut c)
                    .filter(|k| is_name(*k))
                    .collect::<Vec<_>>()
            })
            .map(|t| qualified(t, self.root, self.src))
            .collect();
        let is_abstract = parts.iter().any(|p| p.kind() == "abstract_modifier");
        let has_test = class.child_by_field_name("body").is_some_and(|body| {
            let mut c = body.walk();
            body.named_children(&mut c)
                .any(|m| m.kind() == "method_declaration" && self.is_test_method(m))
        });
        self.facts.classes.push(Class {
            name: name.clone(),
            supertypes,
            is_abstract,
            has_test,
            at: self.span(name_node),
            named_test: own.ends_with("test"),
        });
        Some(name)
    }

    /// A public method named `test...`, marked `@test`, or with the `Test`
    /// attribute.
    fn is_test_method(&self, method: Node) -> bool {
        // An anonymous class's methods have no symbol to say so.
        if std::iter::successors(method.parent(), Node::parent)
            .find(|p| matches!(p.kind(), "class_declaration" | "anonymous_class"))
            .is_some_and(|c| c.kind() == "anonymous_class")
        {
            return false;
        }
        let mut c = method.walk();
        let public = method
            .named_children(&mut c)
            .filter(|k| k.kind() == "visibility_modifier")
            .all(|v| self.text(v).eq_ignore_ascii_case("public"));
        if !public {
            return false;
        }
        let named_test = method
            .child_by_field_name("name")
            .is_some_and(|n| self.text(n).starts_with("test"));
        named_test
            || self.has_annotation(method, "@test")
            || self.attributes(method).iter().any(|a| {
                qualified(*a, self.root, self.src) == "phpunit\\framework\\attributes\\test"
            })
    }

    /// Whether the comment right before a declaration mentions `annotation`.
    fn has_annotation(&self, declaration: Node, annotation: &str) -> bool {
        declaration
            .prev_sibling()
            .filter(|p| p.kind() == "comment")
            .is_some_and(|c| self.text(c).to_lowercase().contains(annotation))
    }

    /// The names of a declaration's attributes.
    fn attributes(&self, declaration: Node<'t>) -> Vec<Node<'t>> {
        let Some(list) = declaration.child_by_field_name("attributes") else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut c = list.walk();
        for group in list.named_children(&mut c) {
            let mut c = group.walk();
            for attribute in group.named_children(&mut c) {
                let mut c = attribute.walk();
                out.extend(attribute.named_children(&mut c).filter(|k| is_name(*k)));
            }
        }
        out
    }

    /// An annotation `@name`, or an attribute named `name`.
    fn has_annotation_or_attribute(&self, method: Node<'t>, name: &str) -> bool {
        self.has_annotation(method, &format!("@{}", name.to_lowercase()))
            || self.attributes(method).iter().any(|a| {
                let full = self.text(*a);
                full.rsplit('\\')
                    .next()
                    .is_some_and(|simple| simple.eq_ignore_ascii_case(name))
            })
    }

    fn call(&mut self, call: Node<'t>) {
        if self.class.is_none() {
            return;
        }
        let name = function_name(call, self.src);
        if matches!(
            name.as_deref(),
            Some("marktestskipped" | "marktestincomplete")
        ) && call_arguments(call).is_empty()
            && call.kind() != "object_creation_expression"
        {
            self.candidate(SKIPPED_TEST, call);
        }
        if !self.test_method || call.kind() == "object_creation_expression" {
            return;
        }
        let Some(assertion) = name.as_deref().and_then(assertion) else {
            return;
        };
        self.argument_order(call, assertion);
        self.compares_to_self(call, assertion);
        if matches!(assertion.0, "asserttrue" | "assertfalse") {
            self.boolean_assertion(call);
        }
    }
}

// ------------------------------------------------------- assertions

/// PHPUnit's assertions and constraints, in lower case, and whether each
/// takes an expected value first.
const ASSERTIONS: &[(&str, bool)] = &[
    ("assertarrayhaskey", false),
    ("assertarraysubset", false),
    ("assertarraynothaskey", false),
    ("assertcontains", false),
    ("assertcontainsequals", false),
    ("assertattributecontains", false),
    ("assertnotcontains", false),
    ("assertnotcontainsequals", false),
    ("assertattributenotcontains", false),
    ("assertcontainsonly", false),
    ("assertcontainsonlyinstancesof", false),
    ("assertattributecontainsonly", false),
    ("assertnotcontainsonly", false),
    ("assertattributenotcontainsonly", false),
    ("assertcount", true),
    ("assertattributecount", false),
    ("assertnotcount", true),
    ("assertattributenotcount", false),
    ("assertequals", true),
    ("assertequalscanonicalizing", true),
    ("assertequalsignoringcase", true),
    ("assertequalswithdelta", true),
    ("assertattributeequals", false),
    ("assertnotequals", true),
    ("assertnotequalscanonicalizing", true),
    ("assertnotequalsignoringcase", true),
    ("assertnotequalswithdelta", true),
    ("assertattributenotequals", false),
    ("assertempty", false),
    ("assertattributeempty", false),
    ("assertnotempty", false),
    ("assertattributenotempty", false),
    ("assertgreaterthan", true),
    ("assertattributegreaterthan", false),
    ("assertgreaterthanorequal", true),
    ("assertattributegreaterthanorequal", false),
    ("assertlessthan", true),
    ("assertattributelessthan", true),
    ("assertlessthanorequal", true),
    ("assertattributelessthanorequal", false),
    ("assertfileequals", true),
    ("assertfileequalscanonicalizing", true),
    ("assertfileequalsignoringcase", true),
    ("assertfilenotequals", true),
    ("assertfilenotequalscanonicalizing", true),
    ("assertfilenotequalsignoringcase", true),
    ("assertstringequalsfile", true),
    ("assertstringequalsfilecanonicalizing", true),
    ("assertstringequalsfileignoringcase", true),
    ("assertstringnotequalsfile", true),
    ("assertstringnotequalsfilecanonicalizing", true),
    ("assertstringnotequalsfileignoringcase", true),
    ("assertisreadable", false),
    ("assertnotisreadable", false),
    ("assertiswritable", false),
    ("assertnotiswritable", false),
    ("assertdirectoryexists", false),
    ("assertdirectorynotexists", false),
    ("assertdirectoryisreadable", false),
    ("assertdirectorynotisreadable", false),
    ("assertdirectoryiswritable", false),
    ("assertdirectorynotiswritable", false),
    ("assertfileexists", false),
    ("assertfilenotexists", false),
    ("assertfileisreadable", false),
    ("assertfilenotisreadable", false),
    ("assertfileiswritable", false),
    ("assertfilenotiswritable", false),
    ("asserttrue", false),
    ("assertnottrue", false),
    ("assertfalse", false),
    ("assertnotfalse", false),
    ("assertnull", false),
    ("assertnotnull", false),
    ("assertfinite", false),
    ("assertinfinite", false),
    ("assertnan", false),
    ("assertclasshasattribute", false),
    ("assertclassnothasattribute", false),
    ("assertclasshasstaticattribute", false),
    ("assertclassnothasstaticattribute", false),
    ("assertobjecthasattribute", false),
    ("assertobjectnothasattribute", false),
    ("assertsame", true),
    ("assertattributesame", false),
    ("assertnotsame", true),
    ("assertattributenotsame", false),
    ("assertinstanceof", true),
    ("assertattributeinstanceof", false),
    ("assertnotinstanceof", true),
    ("assertattributenotinstanceof", false),
    ("assertinternaltype", true),
    ("assertattributeinternaltype", false),
    ("assertisarray", false),
    ("assertisbool", false),
    ("assertisfloat", false),
    ("assertisint", false),
    ("assertisnumeric", false),
    ("assertisobject", false),
    ("assertisresource", false),
    ("assertisstring", false),
    ("assertisscalar", false),
    ("assertiscallable", false),
    ("assertisiterable", false),
    ("assertnotinternaltype", true),
    ("assertisnotarray", false),
    ("assertisnotbool", false),
    ("assertisnotfloat", false),
    ("assertisnotint", false),
    ("assertisnotnumeric", false),
    ("assertisnotobject", false),
    ("assertisnotresource", false),
    ("assertisnotstring", false),
    ("assertisnotscalar", false),
    ("assertisnotcallable", false),
    ("assertisnotiterable", false),
    ("assertattributenotinternaltype", false),
    ("assertregexp", false),
    ("assertnotregexp", false),
    ("assertsamesize", true),
    ("assertnotsamesize", true),
    ("assertstringmatchesformat", false),
    ("assertstringnotmatchesformat", false),
    ("assertstringmatchesformatfile", false),
    ("assertstringnotmatchesformatfile", false),
    ("assertstringstartswith", false),
    ("assertstringstartsnotwith", false),
    ("assertstringcontainsstring", false),
    ("assertstringcontainsstringignoringcase", false),
    ("assertstringnotcontainsstring", false),
    ("assertstringnotcontainsstringignoringcase", false),
    ("assertstringendswith", false),
    ("assertstringendsnotwith", false),
    ("assertxmlfileequalsxmlfile", true),
    ("assertxmlfilenotequalsxmlfile", true),
    ("assertxmlstringequalsxmlfile", true),
    ("assertxmlstringnotequalsxmlfile", true),
    ("assertxmlstringequalsxmlstring", true),
    ("assertxmlstringnotequalsxmlstring", true),
    ("assertequalxmlstructure", true),
    ("assertthat", false),
    ("assertjson", false),
    ("assertjsonstringequalsjsonstring", true),
    ("assertjsonstringnotequalsjsonstring", true),
    ("assertjsonstringequalsjsonfile", true),
    ("assertjsonstringnotequalsjsonfile", true),
    ("assertjsonfileequalsjsonfile", true),
    ("assertjsonfilenotequalsjsonfile", true),
    ("logicaland", false),
    ("logicalor", false),
    ("logicalnot", false),
    ("logicalxor", false),
    ("anything", false),
    ("istrue", false),
    ("callback", false),
    ("isfalse", false),
    ("isjson", false),
    ("isnull", false),
    ("isfinite", false),
    ("isinfinite", false),
    ("isnan", false),
    ("attribute", false),
    ("contains", false),
    ("containsequal", false),
    ("containsidentical", false),
    ("containsonly", false),
    ("containsonlyinstancesof", false),
    ("arrayhaskey", false),
    ("equalto", false),
    ("attributeequalto", false),
    ("isempty", false),
    ("iswritable", false),
    ("isreadable", false),
    ("directoryexists", false),
    ("fileexists", false),
    ("greaterthan", false),
    ("greaterthanorequal", false),
    ("classhasattribute", false),
    ("classhasstaticattribute", false),
    ("objecthasattribute", false),
    ("identicalto", false),
    ("isinstanceof", false),
    ("istype", false),
    ("lessthan", false),
    ("lessthanorequal", false),
    ("matchesregularexpression", false),
    ("matches", false),
    ("stringstartswith", false),
    ("stringcontains", false),
    ("stringendswith", false),
];

/// The assertion a (lower-case) function name is, if any.
fn assertion(name: &str) -> Option<(&'static str, bool)> {
    ASSERTIONS.iter().find(|(a, _)| *a == name).copied()
}

/// The calls SonarQube's PHP analyzer sees as function calls: a `new`'s
/// class is called too.
const CALLS: &[&str] = &[
    "function_call_expression",
    "member_call_expression",
    "nullsafe_member_call_expression",
    "scoped_call_expression",
    "object_creation_expression",
];

/// The variables PHP defines, which SonarQube's PHP analyzer gives no
/// symbol: two of them are never "the same variable".
const BUILT_IN_VARIABLES: &[&str] = &[
    "$this",
    "$GLOBALS",
    "$_SERVER",
    "$_GET",
    "$_POST",
    "$_FILES",
    "$_SESSION",
    "$_ENV",
    "$php_errormsg",
    "$HTTP_RAW_POST_DATA",
    "$http_response_header",
    "$_COOKIE",
    "$_REQUEST",
];

/// The first two arguments of a call, by position, whatever their names.
fn first_two(call: Node) -> Option<(Node, Node)> {
    let args = call_arguments(call);
    Some((
        argument_value(*args.first()?)?,
        argument_value(*args.get(1)?)?,
    ))
}

impl<'t> Extractor<'t, '_> {
    /// S3415: a literal, `::class` or parameter passed as the actual value,
    /// and none as the expected one.
    fn argument_order(&mut self, call: Node<'t>, (_, expects): (&str, bool)) {
        if !expects
            || call_arguments(call)
                .iter()
                .any(|a| a.child_by_field_name("name").is_some())
        {
            return;
        }
        let Some((expected, actual)) = first_two(call) else {
            return;
        };
        if self.is_fixed(actual) && !self.is_fixed(expected) {
            self.candidate(ASSERTION_ARGUMENT_ORDER, actual);
        }
    }

    /// A literal (or a variable assigned only one), `X::class`, or a
    /// parameter of the method (or an element of one).
    fn is_fixed(&self, n: Node) -> bool {
        let value = if n.kind() == "variable_name" {
            unique_value(n, self.src).unwrap_or(n)
        } else {
            n
        };
        if matches!(
            value.kind(),
            "boolean" | "null" | "integer" | "float" | "string" | "encapsed_string"
        ) {
            return true;
        }
        if n.kind() == "class_constant_access_expression" {
            let mut c = n.walk();
            let last = n.named_children(&mut c).last();
            if last.is_some_and(|m| self.text(m) == "class") {
                return true;
            }
        }
        let variable = match n.kind() {
            "variable_name" => Some(n),
            "subscript_expression" => n.named_child(0).filter(|o| o.kind() == "variable_name"),
            _ => None,
        };
        let Some(variable) = variable else {
            return false;
        };
        let name = self.text(variable);
        let Some(method) = std::iter::successors(n.parent(), Node::parent)
            .find(|p| p.kind() == "method_declaration")
        else {
            return false;
        };
        method.child_by_field_name("parameters").is_some_and(|ps| {
            let mut c = ps.walk();
            ps.named_children(&mut c).any(|p| {
                p.child_by_field_name("name")
                    .is_some_and(|v| self.text(v) == name)
            })
        })
    }

    /// S5863: the same variable as expected and actual value.
    fn compares_to_self(&mut self, call: Node<'t>, (_, expects): (&str, bool)) {
        if !expects {
            return;
        }
        let Some((expected, actual)) = first_two(call) else {
            return;
        };
        let variable =
            |n: Node| n.kind() == "variable_name" && !BUILT_IN_VARIABLES.contains(&self.text(n));
        if variable(expected) && variable(actual) && self.text(expected) == self.text(actual) {
            self.candidate(ASSERTION_COMPARES_TO_SELF, actual);
        }
    }

    /// S5785: `assertTrue()` or `assertFalse()` of a comparison.
    fn boolean_assertion(&mut self, call: Node<'t>) {
        let Some(value) = argument(call, "", 0, self.src) else {
            return;
        };
        if self.is_comparison(value) {
            self.candidate(ASSERT_TRUE_COMPARISON, call);
        }
    }

    /// `==`, `===`, `!=` or `!==` (not `<>`), in parentheses or negated.
    fn is_comparison(&self, n: Node) -> bool {
        let n = unparenthesized(n);
        if n.kind() == "unary_op_expression" && n.child(0).is_some_and(|o| self.text(o) == "!") {
            return n
                .child_by_field_name("argument")
                .or_else(|| n.named_child(0))
                .is_some_and(|inner| self.is_comparison(inner));
        }
        ["==", "===", "!=", "!=="]
            .iter()
            .any(|op| operands(n, op, self.src).is_some())
    }

    /// S5779: assertions in a `try` that catches and ignores `Exception` or
    /// PHPUnit's failures.
    fn assertion_in_try(&mut self, statement: Node<'t>) {
        let mut c = statement.walk();
        let swallows = statement
            .named_children(&mut c)
            .filter(|k| k.kind() == "catch_clause")
            .any(|catch| self.swallows_failures(catch));
        if !swallows {
            return;
        }
        let Some(body) = statement.child_by_field_name("body") else {
            return;
        };
        let mut stack = vec![body];
        while let Some(n) = stack.pop() {
            if n.kind() != "object_creation_expression"
                && CALLS.contains(&n.kind())
                && function_name(n, self.src)
                    .as_deref()
                    .and_then(assertion)
                    .is_some()
            {
                self.candidate(ASSERTION_IN_TRY_CATCH, n);
            }
            let mut c = n.walk();
            stack.extend(n.named_children(&mut c));
        }
    }

    /// A `catch` of `Exception` or PHPUnit's failure exceptions whose
    /// variable, if any, is never used.
    fn swallows_failures(&self, catch: Node) -> bool {
        if let Some(variable) = catch.child_by_field_name("name")
            && self.is_used(variable)
        {
            return false;
        }
        let Some(types) = catch.child_by_field_name("type") else {
            return false;
        };
        let mut stack = vec![types];
        while let Some(n) = stack.pop() {
            if is_name(n) {
                let name = qualified(n, self.root, self.src);
                if matches!(
                    name.as_str(),
                    "exception"
                        | "phpunit\\framework\\expectationfailedexception"
                        | "phpunit\\framework\\assertionfailederror"
                ) {
                    return true;
                }
                continue;
            }
            let mut c = n.walk();
            stack.extend(n.named_children(&mut c));
        }
        false
    }

    /// Whether a variable is used elsewhere in its function.
    fn is_used(&self, variable: Node) -> bool {
        let name = self.text(variable);
        let Some(scope) =
            std::iter::successors(variable.parent(), Node::parent).find(|p| is_function_scope(*p))
        else {
            return false;
        };
        let mut stack = vec![scope];
        while let Some(n) = stack.pop() {
            if n.kind() == "variable_name" && n.id() != variable.id() && self.text(n) == name {
                return true;
            }
            let mut c = n.walk();
            for k in n.named_children(&mut c) {
                // A nested function has variables of its own, but the
                // ones its `use` clause captures.
                if is_function_scope(k) && k.kind() != "arrow_function" {
                    let mut c = k.walk();
                    stack.extend(
                        k.named_children(&mut c)
                            .filter(|u| u.kind() == "anonymous_function_use_clause"),
                    );
                } else {
                    stack.push(k);
                }
            }
        }
        false
    }

    /// S2699: a test with no assertion, nor anything that may be one.
    fn test_without_assertion(&mut self, method: Node<'t>) {
        for annotation in [
            "expectedException",
            "doesNotPerformAssertions",
            "expectedDeprecation",
        ] {
            if self.has_annotation_or_attribute(method, annotation) {
                return;
            }
        }
        if !self.asserts(method)
            && let Some(name) = method.child_by_field_name("name")
        {
            self.candidate(TEST_WITHOUT_ASSERTION, name);
        }
    }

    /// Whether a function has a call that is, or may be, an assertion.
    fn asserts(&mut self, function: Node<'t>) -> bool {
        let mut stack = vec![function];
        while let Some(n) = stack.pop() {
            if CALLS.contains(&n.kind()) && self.may_assert(n) {
                return true;
            }
            let mut c = n.walk();
            stack.extend(n.named_children(&mut c));
        }
        false
    }

    fn may_assert(&mut self, call: Node<'t>) -> bool {
        let name = match call.kind() {
            "object_creation_expression" => {
                created_class(call).map(|c| self.text(c).trim_start_matches('\\').to_lowercase())
            }
            _ => function_name(call, self.src),
        };
        if let Some(name) = &name
            && (assertion(name).is_some() || counts_as_assertion(name))
        {
            return true;
        }
        if is_dynamic(call) {
            return true;
        }
        self.local_method(call)
            .is_some_and(|method| self.method_asserts(method))
    }

    /// Whether a method of this file has an assertion; a method being
    /// looked at has none, so recursion ends.
    fn method_asserts(&mut self, method: Node<'t>) -> bool {
        if let Some(&known) = self.assertive.get(&method.id()) {
            return known;
        }
        self.assertive.insert(method.id(), false);
        let found = self.asserts(method);
        self.assertive.insert(method.id(), found);
        found
    }

    /// The method of the call's class, or of a class it extends that the
    /// file declares before it, that a method call names.
    fn local_method(&self, call: Node<'t>) -> Option<Node<'t>> {
        if !matches!(
            call.kind(),
            "member_call_expression" | "nullsafe_member_call_expression" | "scoped_call_expression"
        ) {
            return None;
        }
        let name = call
            .child_by_field_name("name")
            .filter(|n| n.kind() == "name")?;
        let name = self.text(name);
        let mut class = std::iter::successors(call.parent(), Node::parent).find(|p| {
            matches!(
                p.kind(),
                "class_declaration"
                    | "interface_declaration"
                    | "trait_declaration"
                    | "enum_declaration"
                    | "anonymous_class"
            )
        })?;
        for _ in 0..MAX_DEPTH {
            if let Some(method) = self.declared_method(class, name) {
                return Some(method);
            }
            class = self.earlier_parent(class)?;
        }
        None
    }

    fn declared_method(&self, class: Node<'t>, name: &str) -> Option<Node<'t>> {
        let body = class.child_by_field_name("body").or_else(|| {
            let mut c = class.walk();
            class
                .named_children(&mut c)
                .find(|k| k.kind() == "declaration_list")
        })?;
        let mut c = body.walk();
        body.named_children(&mut c).find(|m| {
            m.kind() == "method_declaration"
                && m.child_by_field_name("name")
                    .is_some_and(|n| self.text(n).eq_ignore_ascii_case(name))
        })
    }

    /// The class a class extends, if the file declares it before.
    fn earlier_parent(&self, class: Node<'t>) -> Option<Node<'t>> {
        let mut c = class.walk();
        let base = class
            .named_children(&mut c)
            .find(|k| k.kind() == "base_clause")?;
        let mut c = base.walk();
        let parent = base.named_children(&mut c).find(|k| is_name(*k))?;
        let wanted = qualified(parent, self.root, self.src);
        let names = file_names(self.root, self.src);
        let mut stack = vec![self.root];
        while let Some(n) = stack.pop() {
            if n.start_byte() >= class.start_byte() {
                continue;
            }
            if n.kind() == "class_declaration"
                && let Some(own) = n.child_by_field_name("name")
            {
                let own = self.text(own).to_lowercase();
                let full = match &names.namespace {
                    Some(ns) => format!("{ns}\\{own}"),
                    None => own,
                };
                if full == wanted {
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
}

/// How many classes up a method is looked for.
const MAX_DEPTH: usize = 20;

/// A function's name SonarQube takes for an assertion's: one starting with
/// `assert`, `verify`, `fail`, `pass`, `should`, `will`, `check`, `expect`
/// or `validate`, or containing `test`; or one that ends a test early.
fn counts_as_assertion(name: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "assert", "verify", "fail", "pass", "should", "will", "check", "expect", "validate",
    ];
    PREFIXES.iter().any(|p| name.starts_with(p))
        || name.contains("test")
        || matches!(
            name,
            "addtoassertioncount" | "marktestskipped" | "marktestincomplete"
        )
}

/// A call of a function or method whose name is computed.
fn is_dynamic(call: Node) -> bool {
    let callee = match call.kind() {
        "function_call_expression" => call.child_by_field_name("function"),
        "object_creation_expression" => {
            let mut c = call.walk();
            call.named_children(&mut c)
                .find(|k| k.kind() != "arguments" && k.kind() != "attribute_list")
        }
        _ => call.child_by_field_name("name"),
    };
    callee.is_some_and(|c| !is_name(c) && c.kind() != "anonymous_class")
}

/// A function, method or closure, whose variables are its own.
fn is_function_scope(n: Node) -> bool {
    matches!(
        n.kind(),
        "function_definition" | "method_declaration" | "anonymous_function" | "arrow_function"
    )
}

fn span(n: Node, src: &[u8]) -> Span {
    let column = |byte: usize| -> usize {
        let start = src[..byte]
            .iter()
            .rposition(|b| *b == b'\n')
            .map_or(0, |i| i + 1);
        String::from_utf8_lossy(&src[start..byte]).chars().count() + 1
    };
    Span {
        line: n.start_position().row + 1,
        column: column(n.start_byte()),
        end_line: n.end_position().row + 1,
        end_column: column(n.end_byte()),
    }
}

// ------------------------------------------------------------- includes

/// The files PHP runs as code, by their extensions.
const PHP_EXTENSIONS: &[&str] = &["php", "php3", "php4", "php5", "phtml", "inc"];

/// What a file includes that WordPress's bootstrap files are, to S4833.
const WORDPRESS_FILES: &[&str] = &[
    "wp-load.php",
    "wp-config.php",
    "wp-settings.php",
    "wp-blog-header.php",
    "wp-includes/wp-load.php",
    "wp-includes/wp-config.php",
    "wp-includes/functions.php",
    "wp-includes/load.php",
    "wp-includes/plugin.php",
    "wp-admin/admin.php",
    "wp-admin/includes/admin.php",
];

const INCLUDES: &[&str] = &[
    "include_expression",
    "include_once_expression",
    "require_expression",
    "require_once_expression",
];

impl Extractor<'_, '_> {
    /// S4833's includes, and whether the file is Laravel's or WordPress's:
    /// the last `use` of `Illuminate`, `Drupal` or `Yii`, or include of
    /// WordPress, decides.
    fn includes(&mut self) {
        let mut framework = None;
        let mut stack = vec![self.root];
        while let Some(n) = stack.pop() {
            match n.kind() {
                "namespace_use_clause" => {
                    let name = n.named_child(0).map(|k| self.text(k)).unwrap_or("");
                    let name = name.trim_start_matches('\\');
                    for (prefix, excluded) in
                        [("Drupal", false), ("Yii", false), ("Illuminate", true)]
                    {
                        if name.starts_with(prefix) {
                            framework = Some(excluded);
                        }
                    }
                }
                kind if INCLUDES.contains(&kind) => {
                    if self.includes_wordpress(n) {
                        framework = Some(true);
                    }
                    self.include(n);
                }
                _ => {}
            }
            let mut c = n.walk();
            let kids: Vec<Node> = n.named_children(&mut c).collect();
            stack.extend(kids.into_iter().rev());
        }
        self.facts.framework = framework == Some(true);
    }

    fn includes_wordpress(&self, include: Node) -> bool {
        include
            .named_child(0)
            .and_then(|arg| self.wordpress_path(unparenthesized(arg)))
            .is_some_and(|path| {
                let path = path.to_lowercase();
                !path.is_empty() && WORDPRESS_FILES.iter().any(|f| path.contains(f))
            })
    }

    /// The path an include names as WordPress's detection reads it.
    fn wordpress_path(&self, n: Node) -> Option<String> {
        if let Some((left, right)) = operands(n, ".", self.src) {
            if right.kind() == "string" {
                return Some(trim_quotes(self.text(right)).to_string());
            }
            if left.kind() == "string" {
                let right = self.wordpress_path(right)?;
                return Some(format!("{}{right}", trim_quotes(self.text(left))));
            }
            return None;
        }
        (n.kind() == "string").then(|| trim_quotes(self.text(n)).to_string())
    }

    /// An include statement of a literal `.php` path, not the autoloader.
    fn include(&mut self, include: Node) {
        if include
            .parent()
            .is_none_or(|p| p.kind() != "expression_statement")
        {
            return;
        }
        let text = self.text(include);
        if text.ends_with("autoload.php'") {
            return;
        }
        let Some(arg) = include.named_child(0) else {
            return;
        };
        if is_string(arg) {
            let path = trim_quotes(self.text(arg)).to_lowercase();
            if let Some(dot) = path.rfind('.')
                && !PHP_EXTENSIONS.contains(&&path[dot + 1..])
            {
                return;
            }
        }
        let arg = unparenthesized(arg);
        if !is_string(arg) {
            return;
        }
        self.facts.includes.push(Include {
            path: trim_quotes(self.text(arg)).to_string(),
            at: span(include, self.src),
        });
    }
}

// --------------------------------------------------------- project pass

pub(crate) type Finding = (&'static str, usize, Span);

/// The project's findings: for each file (by its path and facts), what
/// applies to it.
pub(crate) fn run<'f>(
    files: impl Iterator<Item = (&'f str, Option<FileFacts>)>,
    active: &[&str],
    is_test_file: impl Fn(&str) -> bool,
) -> Vec<Finding> {
    let files: Vec<(&str, FileFacts)> = files
        .map(|(path, facts)| (path, facts.unwrap_or_default()))
        .collect();
    let project = Project {
        classes: files
            .iter()
            .flat_map(|(_, facts)| &facts.classes)
            .map(|class| (class.name.as_str(), class))
            .collect(),
        with_classes: files
            .iter()
            .filter(|(_, f)| f.declares_class)
            .map(|(path, _)| *path)
            .collect(),
    };
    let mut out = Vec::new();
    for (index, (path, facts)) in files.iter().enumerate() {
        let test = is_test_file(path);
        let applies =
            |rule: &str| active.contains(&rule) && !(test && MAIN_CODE_RULES.contains(&rule));
        project.test_findings(index, facts, &applies, &mut out);
        if applies(INCLUDE_INSTEAD_OF_USE) {
            project.include_findings(index, path, facts, &mut out);
        }
    }
    out
}

/// What the project pass knows of the whole project.
struct Project<'f> {
    /// The project's classes, by their lowercase qualified name.
    classes: HashMap<&'f str, &'f Class>,
    /// The files that declare a class, interface, trait or enum.
    with_classes: HashSet<&'f str>,
}

impl Project<'_> {
    /// The PHPUnit rules' findings in a file.
    fn test_findings(
        &self,
        index: usize,
        facts: &FileFacts,
        applies: &dyn Fn(&str) -> bool,
        out: &mut Vec<Finding>,
    ) {
        for candidate in &facts.candidates {
            if let Some(rule) = RULES.iter().find(|r| **r == candidate.rule)
                && applies(rule)
                && is_test_case(&self.classes, &candidate.class)
            {
                out.push((*rule, index, candidate.at));
            }
        }
        for class in &facts.classes {
            if class.is_abstract || !is_test_case(&self.classes, &class.name) {
                continue;
            }
            if applies(TEST_CLASS_WITHOUT_TESTS) && !inherits_test(&self.classes, &class.name) {
                out.push((TEST_CLASS_WITHOUT_TESTS, index, class.at));
            }
            if applies(TEST_CLASS_NAME) && !class.named_test {
                out.push((TEST_CLASS_NAME, index, class.at));
            }
        }
    }

    /// S4833's findings in a file: includes of a file that declares a class.
    fn include_findings(
        &self,
        index: usize,
        path: &str,
        facts: &FileFacts,
        out: &mut Vec<Finding>,
    ) {
        if facts.framework || excluded_file(path) {
            return;
        }
        for include in &facts.includes {
            if resolve(path, &include.path).is_some_and(|p| self.with_classes.contains(p.as_str()))
            {
                out.push((INCLUDE_INSTEAD_OF_USE, index, include.at));
            }
        }
    }
}

/// Whether a class is PHPUnit's `TestCase`'s subtype, through the project's
/// classes; one outside the project ends the search at its name.
fn is_test_case(classes: &HashMap<&str, &Class>, name: &str) -> bool {
    supertypes(classes, name).iter().any(|t| {
        matches!(
            t.as_str(),
            "phpunit\\framework\\testcase" | "phpunit_framework_testcase"
        )
    })
}

/// Whether a class, or one it extends or implements, has a test method.
fn inherits_test(classes: &HashMap<&str, &Class>, name: &str) -> bool {
    supertypes(classes, name)
        .iter()
        .any(|t| classes.get(t.as_str()).is_some_and(|c| c.has_test))
}

/// A class and everything it extends or implements.
fn supertypes(classes: &HashMap<&str, &Class>, name: &str) -> HashSet<String> {
    let mut seen = HashSet::new();
    let mut todo = vec![name.to_string()];
    while let Some(t) = todo.pop() {
        if !seen.insert(t.clone()) {
            continue;
        }
        if let Some(class) = classes.get(t.as_str()) {
            todo.extend(class.supertypes.iter().cloned());
        }
    }
    seen
}

/// Files S4833 leaves alone: the autoloader, and Composer's script handler.
fn excluded_file(path: &str) -> bool {
    matches!(
        path.rsplit('/').next(),
        Some("autoload.php" | "ScriptHandler.php")
    )
}

/// The path an include names, from the including file's directory.
fn resolve(from: &str, included: &str) -> Option<String> {
    if included.starts_with('/') {
        return None;
    }
    let mut parts: Vec<&str> = from.split('/').collect();
    parts.pop();
    for part in included.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            _ => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn includes_resolve_from_the_including_file() {
        assert_eq!(
            resolve("src/a/b.php", "c.php").as_deref(),
            Some("src/a/c.php")
        );
        assert_eq!(
            resolve("src/a/b.php", "../c.php").as_deref(),
            Some("src/c.php")
        );
        assert_eq!(
            resolve("src/a/b.php", "./d/c.php").as_deref(),
            Some("src/a/d/c.php")
        );
        assert_eq!(resolve("b.php", "../c.php"), None);
        assert_eq!(resolve("b.php", "/abs/c.php"), None);
    }

    #[test]
    fn names_that_count_as_assertions() {
        assert!(counts_as_assertion("assertvalid"));
        assert!(counts_as_assertion("dotestthing"));
        assert!(counts_as_assertion("expectexception"));
        assert!(!counts_as_assertion("run"));
        assert!(assertion("assertsame").is_some_and(|a| a.1));
        assert!(assertion("asserttrue").is_some_and(|a| !a.1));
    }
}
