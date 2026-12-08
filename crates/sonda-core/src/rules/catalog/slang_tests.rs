//! The Go and Ruby rules SonarQube's analyzers share, on the probe files
//! SonarQube 26.7 was run on (ADR-0036): for each key, the lines it
//! reported, which the rule (or rules) under that key must report, no more
//! and no fewer. Every rule is on, as in the profile the probes were
//! measured with.

use crate::analysis::analyze;
use crate::config::Config;
use crate::lang::Lang;
use crate::rules::RuleSet;
use std::time::{Duration, Instant};

/// SonarQube's keys, and the rules that answer to each.
type Keys = &'static [(&'static str, &'static [&'static str])];
/// The probes: a file's name, its source, and the keys compared in it
/// (all of them, unless given).
type Probes = &'static [(&'static str, &'static str, Option<&'static [&'static str]>)];
/// The lines SonarQube reported, by file and key; none where not listed.
type Expected = &'static [(&'static str, &'static str, &'static [usize])];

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
fn check(lang: Lang, keys: Keys, probes: Probes, expected: Expected) {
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

/// Deep nesting stays cheap: `parent()` searches down from the root, so a
/// rule asking each node for its ancestors costs the square of the depth or
/// worse, and so does comparing every level's branches token by token
/// (ADR-0036). The shared rules are on, the others off.
#[test]
fn deep_nesting_stays_cheap() {
    // 2,000 levels: the quadratic version ran past the 15-second per-file
    // timeout there, in a release build; linear takes well under a second,
    // and the deadline leaves room for coverage builds and slow runners.
    let depth = 2_000;
    let go = format!(
        "package p\n\nfunc g(a, b bool, x int) {{\n{}{}}}\n",
        "if a && b || !(x == 1) {\nx = ((x)) + 1\nswitch x {\ncase 1:\n".repeat(depth),
        "}\n} else {\nx--\n}\n".repeat(depth)
    );
    let ruby = format!(
        "def g(a, b, x)\n{}{}end\n",
        "if a && b || !(x == 1)\nx = ((x)) + 1\ncase x\nwhen 1\n".repeat(depth),
        "end\nelse\nx -= 1\nend\n".repeat(depth)
    );
    let shared: Vec<&str> = super::slang::RULES.iter().map(|r| r.id).collect();
    let mut cfg = Config::default();
    cfg.rules.enabled = shared.iter().map(|&id| id.into()).collect();
    cfg.rules.disabled = crate::rules::RULES
        .iter()
        .filter(|r| !shared.contains(&r.id))
        .map(|r| r.id.into())
        .collect();
    let set = RuleSet::new(&cfg.rules).unwrap();
    for (lang, src) in [(Lang::Go, go), (Lang::Ruby, ruby)] {
        let deadline = Instant::now() + Duration::from_secs(60);
        assert!(
            analyze("t", lang, &src, None, &set, &cfg, deadline).is_ok(),
            "{lang:?} ran past the deadline"
        );
    }
}
