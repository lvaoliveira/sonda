//! The Go, Ruby and PHP rules of SonarQube's analyzers, on the probe files
//! SonarQube 26.7 was run on (ADR-0036, ADR-0037): for each key, the lines it
//! reported, which the rule (or rules) under that key must report, no more
//! and no fewer. Every rule is on, as in the profile the probes were
//! measured with.

use crate::analysis::analyze;
use crate::config::Config;
use crate::lang::Lang;
use crate::rules::RuleSet;
use std::time::{Duration, Instant};

/// SonarQube's keys, and the rules that answer to each.
pub(super) type Keys = &'static [(&'static str, &'static [&'static str])];
/// The probes: a file's name, its source, and the keys compared in it
/// (all of them, unless given).
pub(super) type Probes = &'static [(&'static str, &'static str, Option<&'static [&'static str]>)];
/// The lines SonarQube reported, by file and key; none where not listed.
pub(super) type Expected = &'static [(&'static str, &'static str, &'static [usize])];

/// The lines each of `rules` reports in `src`, together.
fn lines(lang: Lang, path: &str, src: &str, rules: &[&str]) -> Vec<usize> {
    let mut cfg = Config::default();
    cfg.rules.enabled = super::OFF_BY_DEFAULT.iter().map(|&id| id.into()).collect();
    let set = RuleSet::new(&cfg.rules).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let a = analyze(path, lang, src, None, &set, &cfg, deadline).unwrap();
    let mut found: Vec<usize> = a
        .issues
        .iter()
        .filter(|i| rules.contains(&i.rule))
        .map(|i| i.line)
        .collect();
    found.sort_unstable();
    found.dedup();
    found
}

/// Every probe's lines, for every key, against SonarQube's.
pub(super) fn check(lang: Lang, keys: Keys, probes: Probes, expected: Expected) {
    for (name, src, only) in probes {
        let path = format!("src/{name}");
        for (key, rules) in keys {
            if only.is_some_and(|o| !o.contains(key)) {
                continue;
            }
            let want = expected
                .iter()
                .find(|(file, k, _)| file == name && k == key)
                .map_or(&[][..], |(_, _, lines)| lines);
            assert_eq!(
                lines(lang, &path, src, rules),
                want,
                "{path}: {key} ({rules:?})"
            );
        }
    }
}

#[test]
fn go_probes() {
    check(Lang::Go, GO_KEYS, GO_PROBES, GO_EXPECTED);
}

#[test]
fn ruby_probes() {
    check(Lang::Ruby, RUBY_KEYS, RUBY_PROBES, RUBY_EXPECTED);
}

#[test]
fn php_probes() {
    check(Lang::Php, PHP_KEYS, PHP_PROBES, PHP_EXPECTED);
}

const GO_KEYS: Keys = &[
    ("S100", &["go/underscore-in-name"]),
    ("S1067", &["go/expression-complexity"]),
    ("S108", &["go/empty-block"]),
    ("S1110", &["go/redundant-parentheses"]),
    ("S1125", &["go/boolean-literal-operand"]),
    ("S1145", &["go/constant-if"]),
    ("S1151", &["go/long-case"]),
    ("S117", &["go/local-variable-name"]),
    ("S1192", &["go/duplicated-string"]),
    ("S122", &["go/statements-on-one-line"]),
    ("S126", &["go/else-if-without-else"]),
    ("S131", &["go/switch-without-default"]),
    ("S1314", &["go/octal-literal"]),
    ("S134", &["go/nesting-depth"]),
    ("S1479", &["go/too-many-cases"]),
    ("S1656", &["go/self-assignment"]),
    ("S1821", &["go/nested-switch"]),
    ("S1871", &["go/duplicated-branch"]),
    ("S1940", &["go/inverted-comparison"]),
    ("S2260", &["go/parse-failure"]),
    ("S2757", &["go/misleading-operator"]),
    ("S3923", &["go/identical-branches"]),
    ("S4144", &["go/identical-functions"]),
    ("S4663", &["go/empty-comment"]),
];

const GO_EXPECTED: Expected = &[
    ("blocks.go", "S108", &[11, 25]),
    ("blocks.go", "S3923", &[21]),
    ("blocks.go", "S4663", &[32, 34, 39]),
    ("control.go", "S1145", &[66, 69]),
    ("control.go", "S1151", &[53]),
    ("control.go", "S126", &[6, 77]),
    ("control.go", "S131", &[16, 26, 33, 45, 80, 104]),
    ("control.go", "S134", &[35]),
    ("control.go", "S1821", &[45]),
    ("control.go", "S1871", &[95, 109]),
    ("control.go", "S3923", &[99, 114, 120]),
    ("dup.go", "S1192", &[6, 17]),
    ("exprs.go", "S1067", &[5, 6, 7]),
    ("exprs.go", "S108", &[11]),
    ("exprs.go", "S1110", &[8]),
    ("exprs.go", "S1125", &[15, 16, 17]),
    ("exprs.go", "S122", &[39]),
    ("exprs.go", "S1656", &[32]),
    ("exprs.go", "S1940", &[18, 19]),
    ("exprs.go", "S2757", &[22, 23, 25]),
    ("identical.go", "S4144", &[9, 28]),
    ("manycases.go", "S131", &[4, 74]),
    ("manycases.go", "S1479", &[4]),
    ("naming.go", "S100", &[5, 7]),
    ("naming.go", "S108", &[12]),
    ("naming.go", "S117", &[4, 9, 12, 14, 16]),
    ("parse_error.go", "S2260", &[3]),
    ("round2.go", "S126", &[88, 110]),
    ("round2.go", "S1314", &[6, 11, 14]),
    ("round2.go", "S134", &[79]),
    ("round2.go", "S1871", &[110]),
    ("round2.go", "S3923", &[100]),
    ("round3.go", "S108", &[133, 137]),
    ("round3.go", "S1151", &[30, 37, 45]),
    ("round3.go", "S1192", &[4, 7, 10, 16]),
    ("round3.go", "S122", &[80]),
    ("round3.go", "S126", &[60, 90]),
    ("round3.go", "S131", &[63]),
    ("round3.go", "S1314", &[22, 25]),
    ("round3.go", "S134", &[108]),
    ("round3.go", "S1871", &[38, 46]),
    ("round4.go", "S1192", &[9, 12, 15, 18]),
];

const GO_PROBES: Probes = &[
    ("blocks.go", GO_BLOCKS_GO, None),
    ("control.go", GO_CONTROL_GO, None),
    ("dup.go", GO_DUP_GO, None),
    ("exprs.go", GO_EXPRS_GO, None),
    ("header.go", GO_HEADER_GO, None),
    ("identical.go", GO_IDENTICAL_GO, None),
    ("manycases.go", GO_MANYCASES_GO, None),
    ("naming.go", GO_NAMING_GO, None),
    ("parse_error.go", GO_PARSE_ERROR_GO, Some(&["S2260"])),
    ("round2.go", GO_ROUND2_GO, None),
    ("round3.go", GO_ROUND3_GO, None),
    ("round4.go", GO_ROUND4_GO, None),
    ("unreachable.go", GO_UNREACHABLE_GO, None),
];

const RUBY_KEYS: Keys = &[
    ("S100", &["ruby/method-name-camelcase"]),
    ("S101", &["ruby/class-name"]),
    ("S1066", &["ruby/collapsible-if"]),
    ("S1067", &["ruby/expression-complexity"]),
    ("S108", &["ruby/empty-block"]),
    ("S1110", &["ruby/redundant-parentheses"]),
    ("S1145", &["ruby/constant-if"]),
    ("S1151", &["ruby/long-case"]),
    ("S117", &["ruby/parameter-name"]),
    ("S1172", &["ruby/unused-parameter"]),
    ("S1186", &["ruby/empty-method"]),
    ("S1192", &["ruby/duplicated-string"]),
    ("S122", &["ruby/statements-on-one-line"]),
    ("S126", &["ruby/else-if-without-else"]),
    ("S131", &["ruby/case-without-else"]),
    ("S1313", &["ruby/hardcoded-ip"]),
    ("S1314", &["ruby/octal-literal"]),
    ("S134", &["ruby/nesting-depth"]),
    ("S1479", &["ruby/too-many-cases"]),
    ("S1481", &["ruby/unused-local-variable"]),
    ("S1656", &["ruby/self-assignment"]),
    ("S1764", &["ruby/identical-operands"]),
    ("S1821", &["ruby/nested-case"]),
    (
        "S1862",
        &["ruby/same-condition-in-chain", "ruby/duplicate-when"],
    ),
    ("S1871", &["ruby/duplicated-branch"]),
    ("S1940", &["ruby/inverted-comparison"]),
    ("S2757", &["ruby/misleading-operator"]),
    ("S3923", &["ruby/identical-branches"]),
    ("S4144", &["ruby/identical-methods"]),
    ("S4663", &["ruby/empty-comment"]),
];

const RUBY_EXPECTED: Expected = &[
    ("blocks.rb", "S108", &[9, 19, 20, 23, 24, 26]),
    ("blocks.rb", "S1186", &[1]),
    ("blocks.rb", "S3923", &[22]),
    ("blocks.rb", "S4663", &[30]),
    ("control.rb", "S1066", &[24, 84, 89]),
    ("control.rb", "S1145", &[66, 69, 72]),
    ("control.rb", "S1151", &[44]),
    ("control.rb", "S126", &[4, 75]),
    ("control.rb", "S131", &[14, 36, 78, 110]),
    ("control.rb", "S134", &[27]),
    ("control.rb", "S1481", &[120]),
    ("control.rb", "S1821", &[36]),
    ("control.rb", "S1862", &[75, 81]),
    ("control.rb", "S1871", &[102, 115]),
    ("control.rb", "S3923", &[105, 120, 121]),
    ("dup.rb", "S1192", &[2, 10]),
    ("exprs.rb", "S1067", &[3, 4, 5]),
    ("exprs.rb", "S1110", &[6]),
    ("exprs.rb", "S122", &[33]),
    ("exprs.rb", "S1313", &[49, 51]),
    ("exprs.rb", "S1481", &[42]),
    ("exprs.rb", "S1656", &[28, 29]),
    ("exprs.rb", "S1764", &[24, 25, 26, 27]),
    ("exprs.rb", "S1940", &[17, 18, 19]),
    ("exprs.rb", "S2757", &[23]),
    ("identical.rb", "S4144", &[8, 27]),
    ("manycases.rb", "S131", &[2, 71]),
    ("manycases.rb", "S1479", &[2]),
    ("naming.rb", "S100", &[6, 9, 29]),
    ("naming.rb", "S101", &[42]),
    ("naming.rb", "S117", &[9]),
    ("naming.rb", "S1186", &[6, 29]),
    ("round2.rb", "S1066", &[74]),
    ("round2.rb", "S1145", &[62]),
    ("round2.rb", "S1172", &[16, 20, 24, 28, 32]),
    ("round2.rb", "S1313", &[96, 99, 101, 102, 103]),
    ("round2.rb", "S1314", &[2]),
    ("round2.rb", "S134", &[76, 87]),
    ("round2.rb", "S1481", &[107, 111, 112, 117, 118, 119, 122]),
    ("round3.rb", "S108", &[23, 29, 33]),
    ("round3.rb", "S1151", &[85]),
    ("round3.rb", "S1172", &[40, 56, 64]),
    ("round3.rb", "S1192", &[2, 5, 11]),
    ("round3.rb", "S126", &[72]),
    ("round3.rb", "S131", &[75]),
    ("round3.rb", "S1314", &[17, 18]),
    ("round4.rb", "S1192", &[2, 5, 8]),
];

const RUBY_PROBES: Probes = &[
    ("blocks.rb", RUBY_BLOCKS_RB, None),
    ("control.rb", RUBY_CONTROL_RB, None),
    ("dup.rb", RUBY_DUP_RB, None),
    ("exprs.rb", RUBY_EXPRS_RB, None),
    ("header.rb", RUBY_HEADER_RB, None),
    ("identical.rb", RUBY_IDENTICAL_RB, None),
    ("manycases.rb", RUBY_MANYCASES_RB, None),
    ("naming.rb", RUBY_NAMING_RB, None),
    ("round2.rb", RUBY_ROUND2_RB, None),
    ("round3.rb", RUBY_ROUND3_RB, None),
    ("round4.rb", RUBY_ROUND4_RB, None),
    ("unreachable.rb", RUBY_UNREACHABLE_RB, None),
];

const PHP_KEYS: Keys = &[
    ("S100", &["php/method-name-underscore"]),
    ("S101", &["php/class-name"]),
    ("S1066", &["php/collapsible-if"]),
    ("S1067", &["php/expression-complexity"]),
    ("S108", &["php/empty-block"]),
    ("S1110", &["php/redundant-parentheses"]),
    ("S1125", &["php/redundant-bool-literal"]),
    ("S114", &["php/interface-name"]),
    ("S1145", &["php/constant-if"]),
    ("S115", &["php/constant-name"]),
    ("S1151", &["php/long-case"]),
    ("S116", &["php/field-name"]),
    ("S117", &["php/local-variable-name"]),
    ("S1172", &["php/unused-parameter"]),
    ("S1186", &["php/empty-function"]),
    ("S1192", &["php/duplicated-string"]),
    ("S121", &["php/missing-braces"]),
    ("S122", &["php/statements-on-one-line"]),
    ("S126", &["php/else-if-without-else"]),
    ("S1301", &["php/small-switch"]),
    ("S131", &["php/switch-without-default"]),
    ("S1313", &["php/hardcoded-ip"]),
    ("S1314", &["php/octal-literal"]),
    ("S134", &["php/nesting-depth"]),
    ("S1479", &["php/too-many-cases"]),
    ("S1481", &["php/unused-local-variable"]),
    ("S1488", &["php/immediately-returned-variable"]),
    ("S1656", &["php/self-assignment"]),
    ("S1763", &["php/unreachable-code"]),
    ("S1764", &["php/identical-operands"]),
    ("S1793", &["php/else-if-keyword"]),
    ("S1821", &["php/nested-switch"]),
    (
        "S1862",
        &["php/same-condition-in-chain", "php/duplicate-case"],
    ),
    ("S1871", &["php/duplicated-branch"]),
    ("S1940", &["php/inverted-comparison"]),
    ("S2010", &["php/logical-keyword-operator"]),
    ("S2260", &["php/parse-failure"]),
    ("S2757", &["php/misleading-operator"]),
    ("S2761", &["php/repeated-unary-operator"]),
    ("S3923", &["php/identical-branches"]),
    ("S4144", &["php/identical-functions"]),
];

const PHP_EXPECTED: Expected = &[
    (
        "blocks.php",
        "S108",
        &[11, 16, 18, 20, 22, 23, 27, 28, 34, 36, 38, 40, 41],
    ),
    ("blocks.php", "S1186", &[3]),
    ("blocks.php", "S1301", &[30]),
    ("blocks.php", "S1481", &[20, 36, 37]),
    ("blocks.php", "S3923", &[40]),
    ("control.php", "S1066", &[34, 47, 120]),
    ("control.php", "S108", &[53]),
    ("control.php", "S1145", &[97, 100]),
    ("control.php", "S1151", &[71, 83]),
    ("control.php", "S126", &[6, 11, 108, 181]),
    ("control.php", "S1301", &[21, 26, 36, 59, 61, 111, 160]),
    ("control.php", "S131", &[21, 36, 61, 111, 147]),
    ("control.php", "S134", &[38, 50]),
    ("control.php", "S1481", &[168]),
    ("control.php", "S1793", &[11]),
    ("control.php", "S1821", &[61]),
    ("control.php", "S1862", &[108, 115]),
    ("control.php", "S1871", &[116, 138, 153, 181]),
    ("control.php", "S3923", &[142, 160, 168, 169]),
    ("exprs.php", "S1067", &[5, 6, 7]),
    ("exprs.php", "S1110", &[8, 11]),
    ("exprs.php", "S1125", &[14, 15, 16, 17, 18]),
    ("exprs.php", "S1192", &[45, 48, 65]),
    ("exprs.php", "S122", &[40]),
    ("exprs.php", "S1313", &[71, 73, 76]),
    ("exprs.php", "S1314", &[36, 38]),
    ("exprs.php", "S1656", &[33]),
    ("exprs.php", "S1764", &[28, 29, 30, 31]),
    ("exprs.php", "S1940", &[20, 21]),
    ("exprs.php", "S2010", &[7]),
    ("exprs.php", "S2757", &[24, 25, 27]),
    ("exprs.php", "S2761", &[23]),
    ("identical.php", "S1488", &[25, 30, 36, 41]),
    ("identical.php", "S4144", &[10, 29, 40]),
    ("manycases.php", "S131", &[4, 74]),
    ("manycases.php", "S1479", &[4]),
    ("naming.php", "S100", &[7, 11, 24]),
    ("naming.php", "S101", &[15, 18]),
    ("naming.php", "S114", &[37]),
    ("naming.php", "S115", &[22]),
    ("naming.php", "S116", &[19]),
    ("naming.php", "S117", &[28]),
    ("parse_error.php", "S2260", &[2]),
    ("round2.php", "S100", &[60]),
    ("round2.php", "S108", &[44]),
    ("round2.php", "S117", &[60, 61, 65]),
    ("round2.php", "S1186", &[12, 19, 22]),
    ("round2.php", "S121", &[72, 73]),
    ("round2.php", "S122", &[72, 73]),
    ("round2.php", "S1301", &[104]),
    ("round2.php", "S131", &[74, 104]),
    ("round2.php", "S1481", &[41, 44, 46, 48, 49, 56]),
    ("round2.php", "S1763", &[89]),
    ("round2.php", "S1871", &[108]),
    ("round3.php", "S1066", &[41, 44, 45]),
    ("round3.php", "S1186", &[4]),
    ("round3.php", "S1192", &[25, 34]),
    ("round3.php", "S121", &[16, 17, 20]),
    ("round3.php", "S122", &[13, 14, 15, 16, 17, 20]),
    ("round3.php", "S126", &[20]),
    ("round3.php", "S134", &[45]),
    ("round3.php", "S1481", &[70]),
    ("round3.php", "S1488", &[42, 59, 64, 84]),
    ("round3.php", "S1793", &[20, 109]),
    ("round3.php", "S2010", &[103]),
    ("round3.php", "S2761", &[80, 81, 82, 83, 84]),
    ("round4.php", "S1172", &[12, 16, 20, 34, 54, 82, 88]),
    ("round4.php", "S1192", &[103, 109]),
    ("round5.php", "S1172", &[155]),
    ("round5.php", "S1186", &[177]),
    ("round5.php", "S122", &[120]),
    ("round5.php", "S126", &[78, 198]),
    ("round5.php", "S1301", &[96]),
    ("round5.php", "S131", &[4, 17, 62]),
    ("round5.php", "S1313", &[182, 183, 187]),
    ("round5.php", "S1871", &[8, 10, 52, 66, 68]),
    ("round5.php", "S4144", &[131, 163]),
    ("unreachable.php", "S1763", &[6, 10, 14, 21]),
    ("unused.php", "S1172", &[4, 8, 12, 16, 21, 36]),
    ("unused.php", "S1481", &[26, 28, 29, 30]),
    ("unused.php", "S1488", &[36]),
];

const PHP_PROBES: Probes = &[
    ("blocks.php", PHP_BLOCKS_PHP, None),
    ("control.php", PHP_CONTROL_PHP, None),
    ("exprs.php", PHP_EXPRS_PHP, None),
    ("header.php", PHP_HEADER_PHP, None),
    ("identical.php", PHP_IDENTICAL_PHP, None),
    ("manycases.php", PHP_MANYCASES_PHP, None),
    ("naming.php", PHP_NAMING_PHP, None),
    ("parse_error.php", PHP_PARSE_ERROR_PHP, Some(&["S2260"])),
    ("round2.php", PHP_ROUND2_PHP, None),
    ("round3.php", PHP_ROUND3_PHP, None),
    ("round4.php", PHP_ROUND4_PHP, None),
    ("round5.php", PHP_ROUND5_PHP, None),
    ("unreachable.php", PHP_UNREACHABLE_PHP, None),
    ("unused.php", PHP_UNUSED_PHP, None),
];

const GO_BLOCKS_GO: &str = r####"package main

func emptyFn() {
}

func emptyWithComment() {
	// nothing to do
}

func blocks(x int) {
	if x > 0 {
	}
	if x > 1 {
		// intentionally empty
	}
	for x < 10 {
	}
	for {
		break
	}
	switch x {
	case 1:
	default:
	}
	{
	}
	func() {}()
	go func() {}()
	select {}
}

/* */

/*
*/

/* text */

/**/

type I interface{ M() }
"####;

const GO_CONTROL_GO: &str = r####"package main

func control(a, b, c, d, e int) int {
	if a > 0 {
		a++
	} else if b > 0 {
		b++
	}
	if a > 0 {
		a++
	} else if b > 0 {
		b++
	} else {
		c++
	}
	switch a {
	case 1:
		a++
	}
	switch {
	case a > 1:
		a++
	default:
		b++
	}
	switch v := interface{}(a).(type) {
	case int:
		_ = v
	}
	if a > 0 {
		if b > 0 {
			for c > 0 {
				switch d {
				case 1:
					if e > 0 {
						e++
					}
				}
				c--
			}
		}
	}
	switch a {
	case 1:
		switch b {
		case 2:
			b++
		}
	default:
		a++
	}
	switch a {
	case 1:
		a++
		a++
		a++
		a++
		a++
		a++
		a++
	case 2:
		a++
	default:
		a--
	}
	if true {
		a++
	}
	if false {
		a++
	}
	for true {
		break
	}
	if a > 1 {
		a++
	} else if a > 1 {
		a--
	}
	switch a {
	case 1:
		b++
	case 1 + 0:
		b++
	}
	return a + b + c + d + e
}

func branches(a, b int) int {
	if a > 0 {
		b++
		b *= 2
	} else if a < 0 {
		b--
	} else {
		b++
		b *= 2
	}
	if a > 1 {
		b++
	} else {
		b++
	}
	switch a {
	case 1:
		b += 3
		b *= 4
	case 2:
		b += 3
		b *= 4
	case 3:
		b--
	}
	switch a {
	case 1:
		b++
	default:
		b++
	}
	if a > 2 {
		return 1
	} else if a > 3 {
		return 1
	} else {
		return 1
	}
}
"####;

const GO_DUP_GO: &str = r####"package main

import "fmt"

func dup() {
	fmt.Println("hello world")
	fmt.Println("hello world")
	fmt.Println("hello world")
	fmt.Println("abcd")
	fmt.Println("abcd")
	fmt.Println("abcd")
	fmt.Println("twice only")
	fmt.Println("twice only")
	fmt.Println(`raw string`)
	fmt.Println(`raw string`)
	fmt.Println(`raw string`)
	fmt.Println("with space ")
	fmt.Println("with space ")
	fmt.Println("with space ")
	fmt.Println("abcde")
	fmt.Println("abcde")
	fmt.Println("abcde")
}
"####;

const GO_EXPRS_GO: &str = r####"package main

func exprs(a, b, c, d, e bool, x, y int) {
	_ = a && b && c && d
	_ = a && b && c && d && e
	_ = a || b && c || d || e
	_ = (a && b) || (c && d) || e
	_ = ((x))
	_ = (x)
	_ = (x + y) * 2
	if (a) {
	}
	_ = a == true
	_ = a != false
	_ = !true
	_ = true && a
	_ = a || false
	_ = !(x == y)
	_ = !(x < y)
	_ = !(a && b)
	_ = !!a
	x =+ 1
	x =- 1
	x = +1
	x =! a
	_ = x - x
	_ = a && a
	_ = x == x
	_ = x / x
	_ = x * x
	_ = x + x
	x = x
	y = y + 0
	_ = 0644
	_ = 0o644
	_ = 0
	_ = 00
	_ = 0x10
	x = 1; y = 2
	_, _ = x, y
}
"####;

const GO_HEADER_GO: &str = r####"// Copyright 2026 Example
// SPDX-License-Identifier: MIT

package main
"####;

const GO_IDENTICAL_GO: &str = r####"package main

func first(a int) int {
	b := a * 2
	b += 3
	return b
}

func second(a int) int {
	b := a * 2
	b += 3
	return b
}

func third(a int) int {
	return a
}

func fourth(a int) int {
	return a
}

func fifth(a int) int {
	b := a * 2
	return b
}

func sixth(a int) int {
	b := a * 2
	return b
}
"####;

const GO_MANYCASES_GO: &str = r####"package main

func many(a int) int {
	switch a {
	case 0:
		return 0
	case 1:
		return 1
	case 2:
		return 2
	case 3:
		return 3
	case 4:
		return 4
	case 5:
		return 5
	case 6:
		return 6
	case 7:
		return 7
	case 8:
		return 8
	case 9:
		return 9
	case 10:
		return 10
	case 11:
		return 11
	case 12:
		return 12
	case 13:
		return 13
	case 14:
		return 14
	case 15:
		return 15
	case 16:
		return 16
	case 17:
		return 17
	case 18:
		return 18
	case 19:
		return 19
	case 20:
		return 20
	case 21:
		return 21
	case 22:
		return 22
	case 23:
		return 23
	case 24:
		return 24
	case 25:
		return 25
	case 26:
		return 26
	case 27:
		return 27
	case 28:
		return 28
	case 29:
		return 29
	case 30:
		return 30
	case 31:
		return 31
	}
	return -1
}

func few(a int) int {
	switch a {
	case 0:
		return 0
	case 1:
		return 1
	case 2:
		return 2
	case 3:
		return 3
	case 4:
		return 4
	case 5:
		return 5
	case 6:
		return 6
	case 7:
		return 7
	case 8:
		return 8
	case 9:
		return 9
	case 10:
		return 10
	case 11:
		return 11
	case 12:
		return 12
	case 13:
		return 13
	case 14:
		return 14
	case 15:
		return 15
	case 16:
		return 16
	case 17:
		return 17
	case 18:
		return 18
	case 19:
		return 19
	case 20:
		return 20
	case 21:
		return 21
	case 22:
		return 22
	case 23:
		return 23
	case 24:
		return 24
	case 25:
		return 25
	case 26:
		return 26
	case 27:
		return 27
	case 28:
		return 28
	case 29:
		return 29
	}
	return -1
}
"####;

const GO_NAMING_GO: &str = r####"package main

func GoodName() {}
func goodName2(a int, b_c int) int { return a + b_c }
func bad_name() {}
func _() {}
func (s *T) Method_Name() {}
func (s *T) method() {
	my_var := 1
	okVar := 2
	_ = my_var + okVar
	for i_x := 0; i_x < 3; i_x++ {
	}
	var under_score int
	_ = under_score
	const MY_CONST = 1
	_ = MY_CONST
}

type T struct{ my_field int }
"####;

const GO_PARSE_ERROR_GO: &str = r####"package main

func broken( {
"####;

const GO_ROUND2_GO: &str = r####"package main

import "os"

func octal() {
	_ = 010
	_ = 07
	_ = 0644
	_ = 0777
	_ = 01
	_ = 0o10
	os.Chmod("f", 0644)
	_ = 00
	_ = 012345
}

func plainReturn(a int) int {
	return a
	a++
}

func gotoThen(a int) int {
	goto x
	a++
x:
	return a
}

func dupCases(a int, s string) {
	switch a {
	case 1:
		a++
	case 2, 1:
		a--
	default:
	}
	switch s {
	case "x":
		a++
	case "x":
		a--
	default:
	}
}

func unusedParam(a int, unused int) int {
	return a
}

func strs() {
	println("abcdef")
	println("abcdef")
	println("abcdef")
	println("abc_ef")
	println("abc_ef")
	println("abc_ef")
	println("a.b.c")
	println("a.b.c")
	println("a.b.c")
	println("abcdefghij")
	println("abcdefghij")
}

func selects(c chan int) {
	select {
	case <-c:
	}
	select {
	case <-c:
	default:
	}
}

func nestedFor(a int) {
	for a > 0 {
		for a > 1 {
			for a > 2 {
				for a > 3 {
					for a > 4 {
						a--
					}
				}
			}
		}
	}
	if a > 0 {
		a++
	} else if a > 1 {
		if a > 2 {
			if a > 3 {
				if a > 4 {
					a++
				}
			}
		}
	}
}

func ifElse(a int) {
	if a > 0 {
		a++
		a++
	} else {
		a++
		a++
	}
	if a > 0 {
		a++
		a++
	} else if a > 1 {
		a++
		a++
	}
}
"####;

const GO_ROUND3_GO: &str = r####"package main

func strs3() {
	println("abc-defg")
	println("abc-defg")
	println("abc-defg")
	println("abc.defg")
	println("abc.defg")
	println("abc.defg")
	println("abcdefg!")
	println("abcdefg!")
	println("abcdefg!")
	println("ABCDEFG")
	println("ABCDEFG")
	println("ABCDEFG")
	println("abc def")
	println("abc def")
	println("abc def")
}

func octal4() {
	_ = 01777
	_ = 0o644
	_ = 0o7
	_ = 00644
}

func caseLen(a int) {
	switch a {
	case 1:
		a++
		a++
		a++
		a++
		a++
		a++
	case 2:
		a++
		a++
		a++
		a++
		a++

		a++
	case 3:
		a++
		// c
		a++
		a++
		a++
		a++
		a++
	default:
	}
}

func singleDup(a, b int) int {
	if a > 0 {
		b++
	} else if a > 1 {
		b++
	}
	switch a {
	case 1:
		b++
	case 2:
		b++
	}
	switch a {
	case 1:
		return 1
	case 2:
		return 1
	default:
		return 2
	}
}

func three() {
	a := 1; b := 2; c := 3
	_, _, _ = a, b, c
}

func chain(a int) {
	if a > 0 {
		a++
	} else if a > 1 {
		a++
		a--
	} else if a > 2 {
		a--
	}
}

func complexArgs(a, b, c, d, e bool) {
	f(a && b, c && d && e)
	_ = f(a && b && c) && d && e
}

func f(x ...bool) bool { return true }

func lit(a int) {
	if a > 0 {
		if a > 1 {
			if a > 2 {
				func() {
					if a > 3 {
						if a > 4 {
							a++
						}
					}
				}()
			}
		}
	}
}

func paramsDiffer(x int) int {
	y := x * 2
	return y
}

func paramsDiffer2(z int) int {
	y := x * 2
	return y
}

var x = 1

func emptyElse(a int) {
	if a > 0 {
		a++
	} else {
	}
	for {
	}
	for range []int{} {
	}
}
"####;

const GO_ROUND4_GO: &str = r####"package main

import "fmt"

func fmts(a int) {
	fmt.Printf("value is %d here", a)
	fmt.Printf("value is %d here", a)
	fmt.Printf("value is %d here", a)
	fmt.Println("100% done now")
	fmt.Println("100% done now")
	fmt.Println("100% done now")
	fmt.Println("tab\there ok")
	fmt.Println("tab\there ok")
	fmt.Println("tab\there ok")
	fmt.Println("percent %% sign")
	fmt.Println("percent %% sign")
	fmt.Println("percent %% sign")
	fmt.Println("plain value %v")
	fmt.Println("plain value %v")
	fmt.Println("plain value %v")
}
"####;

const GO_UNREACHABLE_GO: &str = r####"package main

func unreachable(a int) int {
	for a > 0 {
		break
		a--
	}
	for a > 0 {
		continue
		a--
	}
	if a > 0 {
		panic("x")
		a++
	}
	if a > 1 {
		goto end
		a++
	}
end:
	return a
	a++
}

func unreachable2() int {
	return 1
	// comment
}

func unreachable3(a int) int {
	if a > 0 {
		return 1
	} else {
		return 2
	}
	a++
	return 3
}
"####;

const RUBY_BLOCKS_RB: &str = r####"def empty_method
end

def empty_with_comment
  # nothing
end

def blocks(x)
  if x > 0
  end
  if x > 1
    # intentionally empty
  end
  while x < 10
  end
  [1].each do |i|
  end
  [1].each { |i| }
  begin
  rescue StandardError
  end
  case x
  when 1
  else
  end
  unless x
  end
end

=begin
=end

=begin
text
=end
"####;

const RUBY_CONTROL_RB: &str = r####"def control(a, b, c, d, e)
  if a > 0
    a += 1
  elsif b > 0
    b += 1
  end
  if a > 0
    a += 1
  elsif b > 0
    b += 1
  else
    c += 1
  end
  case a
  when 1
    a += 1
  end
  case a
  when 1
    a += 1
  else
    b += 1
  end
  if a > 0
    if b > 0
      while c > 0
        if d > 0
          e += 1
        end
        c -= 1
      end
    end
  end
  case a
  when 1
    case b
    when 2
      b += 1
    end
  else
    a += 1
  end
  case a
  when 1
    a += 1
    a += 1
    a += 1
    a += 1
    a += 1
    a += 1
    a += 1
    a += 1
    a += 1
    a += 1
    a += 1
    a += 1
    a += 1
    a += 1
    a += 1
    a += 1
  when 2
    a += 1
  else
    a -= 1
  end
  if true
    a += 1
  end
  if false
    a += 1
  end
  a += 1 if true
  if a > 1
    a += 1
  elsif a > 1
    a -= 1
  end
  case a
  when 1
    b += 1
  when 1
    b += 2
  end
  if a > 0
    if b > 0
      c += 1
    end
  end
  if a > 0
    c += 1 if b > 0
  end
  a + b + c + d + e
end

def branches(a, b)
  if a > 0
    b += 1
    b *= 2
  elsif a < 0
    b -= 1
  else
    b += 1
    b *= 2
  end
  if a > 1
    b += 1
  else
    b += 1
  end
  case a
  when 1
    b += 3
    b *= 4
  when 2
    b += 3
    b *= 4
  when 3
    b -= 1
  end
  x = a > 2 ? 1 : 1
  if a > 2
    1
  elsif a > 3
    1
  else
    1
  end
end
"####;

const RUBY_DUP_RB: &str = r####"def dup
  p "hello world"
  p "hello world"
  p "hello world"
  p "abcd"
  p "abcd"
  p "abcd"
  p "twice only"
  p "twice only"
  p 'single quoted'
  p 'single quoted'
  p 'single quoted'
  p "abcde"
  p "abcde"
  p "abcde"
  p :sym_value
  p :sym_value
  p :sym_value
end
"####;

const RUBY_EXPRS_RB: &str = r####"def exprs(a, b, c, d, e, x, y)
  p(a && b && c && d)
  p(a && b && c && d && e)
  p(a || b && c || d || e)
  p((a and b and c and d and e))
  p(((x)))
  p((x))
  p((x + y) * 2)
  if (a)
    p 1
  end
  p(a == true)
  p(a != false)
  p(!true)
  p(true && a)
  p(a || false)
  p(!(x == y))
  p(!(x < y))
  p((not(x == y)))
  x =+ 1
  x =- 1
  x = +1
  x =! a
  p(x - x)
  p(a && a)
  p(x == x)
  p(x / x)
  x = x
  @v = @v
  p 0644
  p 0o644
  p 0
  x = 1; y = 2
  p(x, y)
end

def params(used, unused, _ignored)
  used
end

def locals
  unused_local = 1
  used_local = 2
  _ignored = 3
  used_local
end

def ip
  p "192.168.1.10"
  p "127.0.0.1"
  p "10.0.0.1:8080"
  p "::1"
  p "2001:db8::1"
end

def creds
  password = "s3cret"
  passwd = "abc"
  pwd = ""
  db = { password: "hunter2" }
  url = "https://user:pass@example.com"
  p password, passwd, pwd, db, url
end
"####;

const RUBY_HEADER_RB: &str = r####"# Copyright 2026 Example
# SPDX-License-Identifier: MIT

class Licensed
end
"####;

const RUBY_IDENTICAL_RB: &str = r####"class Ident
  def first(a)
    b = a * 2
    b += 3
    b
  end

  def second(a)
    b = a * 2
    b += 3
    b
  end

  def third(a)
    a
  end

  def fourth(a)
    a
  end

  def fifth(a)
    b = a * 2
    b
  end

  def sixth(a)
    b = a * 2
    b
  end
end
"####;

const RUBY_MANYCASES_RB: &str = r####"def many(a)
  case a
  when 0
    0
  when 1
    1
  when 2
    2
  when 3
    3
  when 4
    4
  when 5
    5
  when 6
    6
  when 7
    7
  when 8
    8
  when 9
    9
  when 10
    10
  when 11
    11
  when 12
    12
  when 13
    13
  when 14
    14
  when 15
    15
  when 16
    16
  when 17
    17
  when 18
    18
  when 19
    19
  when 20
    20
  when 21
    21
  when 22
    22
  when 23
    23
  when 24
    24
  when 25
    25
  when 26
    26
  when 27
    27
  when 28
    28
  when 29
    29
  when 30
    30
  when 31
    31
  end
end

def few(a)
  case a
  when 0
    0
  when 1
    1
  when 2
    2
  when 3
    3
  when 4
    4
  when 5
    5
  when 6
    6
  when 7
    7
  when 8
    8
  when 9
    9
  when 10
    10
  when 11
    11
  when 12
    12
  when 13
    13
  when 14
    14
  when 15
    15
  when 16
    16
  when 17
    17
  when 18
    18
  when 19
    19
  when 20
    20
  when 21
    21
  when 22
    22
  when 23
    23
  when 24
    24
  when 25
    25
  when 26
    26
  when 27
    27
  when 28
    28
  when 29
    29
  end
end
"####;

const RUBY_NAMING_RB: &str = r####"class GoodName
  def good_method(a, b_c)
    a + b_c
  end

  def BadMethod
  end

  def badMethod(camelParam)
    camelParam
  end

  def predicate?
    true
  end

  def setter=(v)
    @v = v
  end

  def ==(other)
    true
  end

  def [](i)
    i
  end

  def self.ClassMethod
  end

  def block_params
    [1].each { |someVal| p someVal }
    [1].each { |ok_val| p ok_val }
  end
end


class HTTPClient
end

class Snake_Case
end

module Some_Module
end
"####;

const RUBY_ROUND2_RB: &str = r####"def octal
  p 010
  p 07
  p 0777
  p 01
  File.chmod(0644, "f")
end

class Params
  def public_unused(a, unused)
    a
  end

  private

  def private_unused(a, unused)
    a
  end

  def with_block(a, &blk)
    a
  end

  def with_splat(a, *rest, **opts)
    a
  end

  def kw(a, key:)
    a
  end

  def self.cls(a, unused)
    a
  end
end

def toplevel_unused(a, unused)
  a
end

def super_call(a, b)
  super
end

def strs
  p "abcdef"
  p "abcdef"
  p "abcdef"
  p "abc_ef"
  p "abc_ef"
  p "abc_ef"
  p "a b"
  p "a b"
  p "a b"
  p "interp #{1}"
  p "interp #{1}"
  p "interp #{1}"
end

def jumps(a)
  loop do
    redo if false
  end
  if a
    return
    a += 1
  end
  exit
  a += 1
end

def nested(a)
  begin
    if a
      unless a
        while a
          a -= 1
        end
      end
    end
  rescue StandardError
    a
  end
  for i in [1]
    if a
      until a
        if a
          a
        end
      end
    end
  end
end

def ips
  p "192.168.0.1"
  p "255.255.255.255"
  p "0.0.0.0"
  p "1.2.3.4"
  p "v1.2.3.4"
  p "fe80::1"
  p "2002:db8::1"
  p "::ffff:192.168.1.1"
end

def locals2
  a, b = 1, 2
  p a
  c = 1
  c = 2
  [1].each { |i| d = i }
  e = 1
  binding
end

def creds2
  secret = "abc"
  passphrase = "longone"
  my_password = "abc"
  password = ENV["X"]
  password = nil
  pass = "abc"
  @password = "abc"
  config["password"] = "abc"
  { "password" => "abc" }
end
"####;

const RUBY_ROUND3_RB: &str = r####"def strs3
  p "abc-defg"
  p "abc-defg"
  p "abc-defg"
  p "abc.defg"
  p "abc.defg"
  p "abc.defg"
  p "ABCDEFG"
  p "ABCDEFG"
  p "ABCDEFG"
  p "abc def"
  p "abc def"
  p "abc def"
end

def octal4
  p 01777
  p 0o10
  p 0o644
end

def empties(a)
  for i in [1]
  end
  until a
  end
  begin
    a
  ensure
  end
  if a
    a
  else
  end
  loop do
  end
end

class Priv
  private def pd(a, unused)
    a
  end

  protected

  def prot(a, unused)
    a
  end

  private

  def used_in_block(a)
    [1].each { p a }
  end

  def default_arg(a, b = 1)
    a
  end
end

module Mod
  private

  def modpriv(a, unused)
    a
  end
end

def single_dup(a, b)
  if a > 0
    b += 1
  elsif a > 1
    b += 1
  end
  case a
  when 1
    b += 1
  when 2
    b += 1
  end
end

def case_len(a)
  case a
  when 1
    a += 1
    a += 1
    a += 1
    a += 1
    a += 1
    a += 1
    a += 1
    a += 1
    a += 1
    a += 1
    a += 1
    a += 1
    a += 1
    a += 1
    a += 1
  else
    a
  end
end

def locals3
  x = 1
  x += 1
  y = 2
  p y
  z ||= 3
  w = 1
  w
end
"####;

const RUBY_ROUND4_RB: &str = r####"def fmts(a)
  format("value is %d here", a)
  format("value is %d here", a)
  format("value is %d here", a)
  p "100% done now"
  p "100% done now"
  p "100% done now"
  p "tab\there ok"
  p "tab\there ok"
  p "tab\there ok"
end
"####;

const RUBY_UNREACHABLE_RB: &str = r####"def unreachable(a)
  while a > 0
    break
    a -= 1
  end
  [1].each do |i|
    next
    p i
  end
  if a > 0
    raise "x"
    a += 1
  end
  return a
  a += 1
end

def unreachable2
  return 1
  # comment
end
"####;

const PHP_BLOCKS_PHP: &str = r####"<?php

function emptyFn() {
}

function emptyWithComment() {
    // nothing
}

function blocks($x) {
    if ($x > 0) {
    }
    if ($x > 1) {
        // intentionally empty
    }
    while ($x < 10) {
    }
    for ($i = 0; $i < 3; $i++) {
    }
    foreach ([1] as $v) {
    }
    try {
    } catch (Exception $e) {
    }
    try {
        $x++;
    } catch (Exception $e) {
    } finally {
    }
    switch ($x) {
        case 1:
        default:
    }
    {
    }
    $f = function () {};
    $g = fn() => 1;
    do {
    } while ($x);
    if ($x) {
    } else {
    }
}

/* */

/*
*/

/* text */

/**/

/** */

interface I { function m(); }

abstract class A {
    abstract function m();
    public function empty1() {}
    public function __construct() {}
}
"####;

const PHP_CONTROL_PHP: &str = r####"<?php

function control($a, $b, $c, $d, $e) {
    if ($a > 0) {
        $a++;
    } elseif ($b > 0) {
        $b++;
    }
    if ($a > 0) {
        $a++;
    } else if ($b > 0) {
        $b++;
    }
    if ($a > 0) {
        $a++;
    } elseif ($b > 0) {
        $b++;
    } else {
        $c++;
    }
    switch ($a) {
        case 1:
            $a++;
            break;
    }
    switch ($a) {
        case 1:
            $a++;
            break;
        default:
            $b++;
    }
    if ($a > 0) {
        if ($b > 0) {
            for ($i = 0; $i < $c; $i++) {
                switch ($d) {
                    case 1:
                        if ($e > 0) {
                            $e++;
                        }
                        break;
                }
            }
        }
    }
    if ($a > 0) {
        if ($b > 0) {
            while ($c > 0) {
                try {
                    if ($d > 0) {
                        $e++;
                    }
                } catch (Exception $x) {
                }
                $c--;
            }
        }
    }
    switch ($a) {
        case 1:
            switch ($b) {
                case 2:
                    $b++;
                    break;
            }
            break;
        default:
            $a++;
    }
    switch ($a) {
        case 1:
            $a++;
            $a++;
            $a++;
            $a++;
            $a++;
            $a++;
            $a++;
            $a++;
            $a++;
            $a++;
            break;
        case 2:
            $a++;
            $a++;
            $a++;
            $a++;
            $a++;
            $a++;
            $a++;
            $a++;
            $a++;
            break;
        default:
            $a--;
    }
    if (true) {
        $a++;
    }
    if (false) {
        $a++;
    }
    while (true) {
        break;
    }
    if ($a > 1) {
        $a++;
    } elseif ($a > 1) {
        $a--;
    }
    switch ($a) {
        case 1:
            $b++;
            break;
        case 1:
            $b++;
            break;
    }
    if ($a > 0) {
        if ($b > 0) {
            $c++;
        }
    }
    if ($a > 0) {
        return 1;
    } elseif ($a < 0) {
        return 2;
    }
    return $a + $b + $c + $d + $e;
}

function branches($a, $b) {
    if ($a > 0) {
        $b++;
        $b *= 2;
    } elseif ($a < 0) {
        $b--;
    } else {
        $b++;
        $b *= 2;
    }
    if ($a > 1) {
        $b++;
    } else {
        $b++;
    }
    switch ($a) {
        case 1:
            $b += 3;
            $b *= 4;
            break;
        case 2:
            $b += 3;
            $b *= 4;
            break;
        case 3:
            $b--;
            break;
    }
    switch ($a) {
        case 1:
            $b++;
            break;
        default:
            $b++;
            break;
    }
    $x = $a > 2 ? 1 : 1;
    if ($a > 2) {
        return 1;
    } elseif ($a > 3) {
        return 1;
    } else {
        return 1;
    }
}

function singleDup($a, $b) {
    if ($a > 0) {
        $b++;
    } elseif ($a > 1) {
        $b++;
    }
    return $b;
}
"####;

const PHP_EXPRS_PHP: &str = r####"<?php

function exprs($a, $b, $c, $d, $e, $x, $y) {
    $r = $a && $b && $c && $d;
    $r = $a && $b && $c && $d && $e;
    $r = $a || $b && $c || $d || $e;
    $r = ($a and $b and $c and $d and $e);
    $r = (($x));
    $r = ($x);
    $r = ($x + $y) * 2;
    if (($a)) {
        $r = 1;
    }
    $r = $a == true;
    $r = $a != false;
    $r = !true;
    $r = true && $a;
    $r = $a || false;
    $r = $a === true;
    $r = !($x == $y);
    $r = !($x < $y);
    $r = !($a && $b);
    $r = !!$a;
    $x =+ 1;
    $x =- 1;
    $x = +1;
    $x =! $a;
    $r = $x - $x;
    $r = $a && $a;
    $r = $x == $x;
    $r = $x / $x;
    $r = $x * $x;
    $x = $x;
    $r = 0644;
    $r = 0o644;
    $r = 010;
    $r = 07;
    $r = 012345;
    $r = 0;
    $x = 1; $y = 2;
    return $r . $x . $y;
}

function strs() {
    echo "hello world";
    echo "hello world";
    echo "hello world";
    echo 'single quoted';
    echo 'single quoted';
    echo 'single quoted';
    echo "abcd";
    echo "abcd";
    echo "abcd";
    echo "abcde";
    echo "abcde";
    echo "abcde";
    echo "abcdef";
    echo "abcdef";
    echo "abcdef";
    echo "interp $x here";
    echo "interp $x here";
    echo "interp $x here";
    echo "twice only";
    echo "twice only";
    printf("value is %d here", 1);
    printf("value is %d here", 1);
    printf("value is %d here", 1);
}

function ips() {
    echo "192.168.1.10";
    echo "127.0.0.1";
    echo "10.0.0.1:8080";
    echo "::1";
    echo "2001:db8::1";
    echo "fe80::1";
    echo "255.255.255.255";
}
"####;

const PHP_HEADER_PHP: &str = r####"<?php
// Copyright 2026 Example
// SPDX-License-Identifier: MIT

class Licensed {
}
"####;

const PHP_IDENTICAL_PHP: &str = r####"<?php

class Ident {
    public function first($a) {
        $b = $a * 2;
        $b += 3;
        return $b;
    }

    public function second($a) {
        $b = $a * 2;
        $b += 3;
        return $b;
    }

    public function third($a) {
        return $a;
    }

    public function fourth($a) {
        return $a;
    }

    public function fifth($a) {
        $b = $a * 2;
        return $b;
    }

    public function sixth($a) {
        $b = $a * 2;
        return $b;
    }
}

function topA($a) {
    $b = $a * 2;
    return $b;
}

function topB($a) {
    $b = $a * 2;
    return $b;
}
"####;

const PHP_MANYCASES_PHP: &str = r####"<?php

function many($a) {
    switch ($a) {
        case 0:
            return 0;
        case 1:
            return 1;
        case 2:
            return 2;
        case 3:
            return 3;
        case 4:
            return 4;
        case 5:
            return 5;
        case 6:
            return 6;
        case 7:
            return 7;
        case 8:
            return 8;
        case 9:
            return 9;
        case 10:
            return 10;
        case 11:
            return 11;
        case 12:
            return 12;
        case 13:
            return 13;
        case 14:
            return 14;
        case 15:
            return 15;
        case 16:
            return 16;
        case 17:
            return 17;
        case 18:
            return 18;
        case 19:
            return 19;
        case 20:
            return 20;
        case 21:
            return 21;
        case 22:
            return 22;
        case 23:
            return 23;
        case 24:
            return 24;
        case 25:
            return 25;
        case 26:
            return 26;
        case 27:
            return 27;
        case 28:
            return 28;
        case 29:
            return 29;
        case 30:
            return 30;
        case 31:
            return 31;
    }
    return -1;
}

function few($a) {
    switch ($a) {
        case 0:
            return 0;
        case 1:
            return 1;
        case 2:
            return 2;
        case 3:
            return 3;
        case 4:
            return 4;
        case 5:
            return 5;
        case 6:
            return 6;
        case 7:
            return 7;
        case 8:
            return 8;
        case 9:
            return 9;
        case 10:
            return 10;
        case 11:
            return 11;
        case 12:
            return 12;
        case 13:
            return 13;
        case 14:
            return 14;
        case 15:
            return 15;
        case 16:
            return 16;
        case 17:
            return 17;
        case 18:
            return 18;
        case 19:
            return 19;
        case 20:
            return 20;
        case 21:
            return 21;
        case 22:
            return 22;
        case 23:
            return 23;
        case 24:
            return 24;
        case 25:
            return 25;
        case 26:
            return 26;
        case 27:
            return 27;
        case 28:
            return 28;
        case 29:
            return 29;
    }
    return -1;
}
"####;

const PHP_NAMING_PHP: &str = r####"<?php

function goodName($a, $b_c) {
    return $a . $b_c;
}

function bad_name() {
    return 1;
}

function BadName() {
    return 1;
}

class goodClass {
}

class Snake_Case {
    private $my_field;
    public $okField;
    const MY_CONST = 1;
    const badConst = 2;

    public function Method_Name($camelParam, $snake_param, $_under) {
        $my_var = 1;
        $okVar = 2;
        $_x = 3;
        $MyVar = 4;
        return $my_var + $okVar + $_x + $MyVar + $camelParam + $snake_param + $_under;
    }

    public function __construct() {
        $this->okField = 1;
    }
}

interface good_interface {
}

class HTTPClient {
}
"####;

const PHP_PARSE_ERROR_PHP: &str = r####"<?php
function broken( {
"####;

const PHP_ROUND2_PHP: &str = r####"<?php

interface Shape {
    public function area($scale);
}

class Square implements Shape {
    public function area($scale) {
        return 4;
    }

    public function empty2() {
    }

    public function withComment() {
        // nothing
    }

    public static function emptyStatic() {
    }

    public function __destruct() {
    }

    public function compactUse($a, $b) {
        return compact('a', 'b');
    }

    public function argsUse($a) {
        return func_get_args();
    }
}

final class Leaf extends Square {
    public function area($scale) {
        return 1;
    }
}

function locals2($items) {
    foreach ($items as $k => $v) {
        echo $v;
    }
    foreach ($items as $item) {
    }
    $total = 0;
    $total += 1;
    $ref = &$items;
    static $cache = 1;
    global $config;
    $name = 'x';
    $$name = 1;
    $closure = function () use ($items) {
        return $items;
    };
    $unusedClosureVar = fn($p) => $p;
    return $closure;
}

function bad_Param($Bad_param, $good) {
    $Local_var = 1;
    foreach ([1] as $Loop_var) {
        echo $Loop_var;
    }
    $f = function ($Closure_param) {
        return $Closure_param;
    };
    return $Local_var + $Bad_param + $good + $f(1);
}

function noBraces($a) {
    if ($a) echo 1;
    if ($a) echo 1; else echo 2;
    switch ($a) {
        case 1:
            return 1;
        case 2:
            return 2;
        case 3:
            return 3;
    }
    switch ($a) {
        case 1:
            return 1;
        case 2:
        default:
            return 3;
    }
    return 0;
}

function dupSingle($a, $b) {
    switch ($a) {
        case 1:
            return $b;
        case 2:
            return $b;
        default:
            return 0;
    }
}

function dupNoDefault($a, $b) {
    switch ($a) {
        case 1:
            return $b;
        case 2:
            return $b;
    }
    if ($a > 0) {
        $b++;
    } elseif ($a > 1) {
        $b++;
    } else {
        $b--;
    }
    return $b;
}
"####;

const PHP_ROUND3_PHP: &str = r####"<?php

class Concrete {
    public function __construct() {
    }

    public function __toString() {
        return "";
    }
}

function oneLiners($a) {
    if ($a) { return 1; }
    if ($a) { $a++; $a--; }
    while ($a) { $a--; }
    for ($i = 0; $i < 2; $i++) echo $i;
    foreach ([1] as $v) echo $v;
    if ($a) {
        echo 1;
    } else if ($a > 1) echo 2;
    return $a;
}

function strs5() {
    echo "a b c";
    echo "a b c";
    echo "a b c";
    echo "a-b-c";
    echo "a-b-c";
    echo "a-b-c";
    echo "abc12";
    echo "abc12";
    echo "abc12";
    echo "a b c d";
    echo "a b c d";
    echo "a b c d";
}

function nestClosure($a) {
    if ($a) {
        if ($a > 1) {
            $f = function () use ($a) {
                if ($a > 2) {
                    if ($a > 3) {
                        if ($a > 4) {
                            return 1;
                        }
                    }
                }
                return 0;
            };
            return $f;
        }
    }
    return null;
}

function returns($a) {
    $x = $a + 1;
    return $x;
}

function returns2($a) {
    $x = $a + 1;
    throw $x;
}

function returns3($a) {
    $x = $a + 1;
    $y = $x;
    return $x;
}

function returns4($a) {
    $x = $a + 1;
    return $x + 1;
}

function unary($a) {
    $r = !!$a;
    $r = - -$a;
    $r = ~~$a;
    $r = !!!$a;
    $r = -(-$a);
    return $r;
}

function matches($a) {
    $r = match ($a) {
        1 => 'x',
        2 => 'x',
        default => 'x',
    };
    $s = match ($a) {
        1 => 'x',
        2 => 'x',
        default => 'y',
    };
    return $r . $s;
}

function logic($a, $b) {
    return $a and $b or $a xor $b;
}

function elseifs($a) {
    if ($a) {
        echo 1;
    } else if ($a > 1) {
        echo 2;
    } else {
        echo 3;
    }
}
"####;

const PHP_ROUND4_PHP: &str = r####"<?php

interface Known {
    public function inKnown($x);
}

class ImplKnown implements Known {
    public function inKnown($x) {
        return 1;
    }

    public function notInKnown($x) {
        return 1;
    }

    protected function prot($x) {
        return 1;
    }

    private function priv($x) {
        return 1;
    }
}

class ExtUnknown extends UnknownBase {
    public function pub($x) {
        return 1;
    }

    protected function prot($x) {
        return 1;
    }

    private function priv($x) {
        return 1;
    }

    public static function stat($x) {
        return 1;
    }
}

class ImplUnknown implements \Some\UnknownInterface {
    public function pub($x) {
        return 1;
    }

    protected function prot($x) {
        return 1;
    }
}

class Plain {
    public function pub($x) {
        return 1;
    }

    public function __call($name, $args) {
        return 1;
    }

    public static function __callStatic($name, $args) {
        return 1;
    }

    public function __get($name) {
        return 1;
    }
}

abstract class Base {
    public function hook($x) {
        return 1;
    }
}

class Child extends Base {
    public function hook($x) {
        return 2;
    }

    public function other($x) {
        return 2;
    }
}

trait T {
    public function traitMethod($x) {
        return 1;
    }
}

function strs6() {
    echo '</table>';
    echo '</table>';
    echo '</table>';
    echo '<br/>x';
    echo '<br/>x';
    echo '<br/>x';
    echo 'a.b.c';
    echo 'a.b.c';
    echo 'a.b.c';
    echo 'a/b/c';
    echo 'a/b/c';
    echo 'a/b/c';
    echo 'a:b:c';
    echo 'a:b:c';
    echo 'a:b:c';
    echo '{a}bc';
    echo '{a}bc';
    echo '{a}bc';
    echo 'ab,cd';
    echo 'ab,cd';
    echo 'ab,cd';
}

class Dup {
    public function one($a) {
        $this->items[] = $a;
        return $this;
    }

    public function two(int $a): self {
        $this->items[] = $a;
        return $this;
    }

    public function three($b) {
        $this->items[] = $b;
        return $this;
    }
}
"####;

const PHP_ROUND5_PHP: &str = r####"<?php

function sw1($m, $size) {
    switch ($m) {
        case 'g':
            $size *= 1024;
        case 'm':
            $size *= 1024;
        case 'k':
            $size *= 1024;
            break;
    }
    return $size;
}

function sw2($m, $b) {
    switch ($m) {
        case 1:
            $b++;
            break;
        case 2:
            $b++;
            break;
        case 3:
            $b--;
            break;
    }
    return $b;
}

function sw3($m, $b) {
    switch ($m) {
        case 1:
            $b++;
            break;
        case 2:
            $b++;
            break;
        default:
            $b--;
    }
    return $b;
}

function sw4($m, $b) {
    switch ($m) {
        case 1:
            $b++;
            $b++;
            break;
        case 2:
            $b++;
            $b++;
            break;
        default:
            $b--;
    }
    return $b;
}

function sw5($m, $b) {
    switch ($m) {
        case 1:
            return $b + 1;
        case 2:
            return $b + 1;
        case 3:
            return $b + 1;
    }
    return $b;
}

function if1($a, $b) {
    if ($a == 1) {
        $b++;
    } elseif ($a == 2) {
        $b++;
    } elseif ($a == 3) {
        $b--;
    }
    return $b;
}

function if2($a, $b) {
    if ($a == 1) {
        $b++;
    } elseif ($a == 2) {
        $b++;
    } else {
        $b--;
    }
    return $b;
}

function longCase($a) {
    switch ($a) {
        case 1:
            // one

            $a++;

            $a++;

            $a++;

            $a++;

            $a++;

            $a++;
            break;
        default:
            $a--;
    }
    return $a;
}

function closures($items) {
    $f = array_map(function ($x) { return $x + 1; }, $items);
    $g = function ($x) { $x++; return $x; };
    return [$f, $g];
}

class Accessors {
    private $x;

    public function getX() {
        return $this->x;
    }

    public function getY() {
        return $this->x;
    }

    public function hasX() {
        return true;
    }

    public function hasY() {
        return true;
    }

    public function fooX() {
        return 1;
    }

    public function fooY() {
        return 1;
    }

    public function isA(): bool {
        return false;
    }

    public function isB($p): bool {
        return false;
    }

    public function setX($v) {
        $this->x = $v;
    }

    public function setY($v) {
        $this->x = $v;
    }

    /**
     * Documented.
     */
    public function documentedEmpty() {
    }

    // Line comment.
    public function commentedEmpty() {
    }

    private function __construct() {
    }
}

function ips() {
    $a = 'https://8.8.8.8/x';
    $b = '1.0.0.0-dev';
    $c = 'host 10.1.2.3 here';
    $d = 'v1.2.3.4';
    $e = '127.0.0.1:8080';
    $f = '192.168.1.10:80';
    return [$a, $b, $c, $d, $e, $f];
}

function exitsDeep($a) {
    if ($a > 1) {
        foreach ([1] as $x) {
            if ($x) {
                return 1;
            }
        }
    } elseif ($a > 0) {
        echo 1;
        return 2;
    }
    return 0;
}
"####;

const PHP_UNREACHABLE_PHP: &str = r####"<?php

function unreachable($a) {
    while ($a > 0) {
        break;
        $a--;
    }
    while ($a > 0) {
        continue;
        $a--;
    }
    if ($a > 0) {
        throw new Exception("x");
        $a++;
    }
    if ($a > 1) {
        exit(1);
        $a++;
    }
    return $a;
    $a++;
}

function unreachable2() {
    return 1;
    // comment
}
"####;

const PHP_UNUSED_PHP: &str = r####"<?php

class Params {
    public function publicUnused($a, $unused) {
        return $a;
    }

    private function privateUnused($a, $unused) {
        return $a;
    }

    protected function protectedUnused($a, $unused) {
        return $a;
    }

    private function underscore($a, $_unused) {
        return $a;
    }
}

function topUnused($a, $unused) {
    return $a;
}

function locals() {
    $unused = 1;
    $used = 2;
    $_ignored = 3;
    list($p, $q) = [1, 2];
    $c = 1;
    $c = 2;
    return $used + $p;
}

function closures() {
    $f = function ($x, $unused) {
        return $x;
    };
    return $f;
}
"####;
