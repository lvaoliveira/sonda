//! What the rules SonarQube's Go and Ruby analyzers share look at, over
//! either grammar ([ADR-0036](../../../../../docs/adr/0036-go-ruby-parity.md)).
//! Both analyzers are built on one library (SLang), so their rules under the
//! same key behave alike: the filters here take a node of either language
//! and tell them apart by the kinds tree-sitter gives them, which don't
//! clash where it matters. `slang.rs` has the rules themselves. Each
//! behavior was settled on SonarQube 26.7 (the ADR says how).

use std::collections::{HashMap, HashSet};

use super::prelude::*;
use super::text_of;

// ---------------------------------------------------------------- the tree

/// The nodes under `n`, `n` included, in document order, without
/// recursion: its tokens too.
pub(super) fn walk(n: Node) -> Vec<Node> {
    let mut out = Vec::new();
    let mut stack = vec![n];
    while let Some(x) = stack.pop() {
        out.push(x);
        let mut c = x.walk();
        let children: Vec<Node> = x.children(&mut c).collect();
        stack.extend(children.into_iter().rev());
    }
    out
}

/// Visits the named nodes under `root`, `root` included, in document order,
/// with a tree cursor: no recursion, and nothing allocated per node. `f`
/// gets each node, its named parent and what `f` returned for that parent,
/// and returns what the node's children get. A keyword token (`if`, `else`,
/// `case`) can have a node's kind, so only named nodes are visited.
/// `Node::parent()` searches down from the root, so a rule that asks every
/// node for it costs the square of the file's depth: rules that need a
/// node's context get it from here instead.
pub(super) fn visit_named<'t, C: Copy>(
    root: Node<'t>,
    top: C,
    mut f: impl FnMut(Node<'t>, Option<Node<'t>>, C) -> C,
) {
    let mut stack: Vec<(Node<'t>, C)> = vec![(root, f(root, None, top))];
    let mut cursor = root.walk();
    if !cursor.goto_first_child() {
        return;
    }
    loop {
        let n = cursor.node();
        let descend = if n.is_named() {
            // The root stays on the stack while the cursor is below it.
            let Some(&(parent, context)) = stack.last() else {
                return;
            };
            let mine = f(n, Some(parent), context);
            let down = cursor.goto_first_child();
            if down {
                stack.push((n, mine));
            }
            down
        } else {
            cursor.goto_first_child()
        };
        if !descend && !next_node(&mut cursor, root, &mut stack) {
            return;
        }
    }
}

/// Moves the cursor past a node whose children are done: to its next
/// sibling, or up to an ancestor's, leaving the stack's entries it passes.
/// False once back at the root.
fn next_node<'t, C>(
    cursor: &mut tree_sitter::TreeCursor<'t>,
    root: Node<'t>,
    stack: &mut Vec<(Node<'t>, C)>,
) -> bool {
    loop {
        if cursor.goto_next_sibling() {
            return true;
        }
        if !cursor.goto_parent() || cursor.node() == root {
            return false;
        }
        if stack.last().is_some_and(|(p, _)| *p == cursor.node()) {
            stack.pop();
        }
    }
}

// ---------------------------------------------------------------- one walk

/// A node found, as its byte range and kind's id: what a file's walk keeps,
/// as a node can't outlive its tree.
type Span = (usize, usize, u16);

/// What the whole-file rules find in a file.
#[derive(Default)]
struct Facts {
    empty_blocks: Vec<Span>,
    else_ifs: Vec<Span>,
    too_deep: Vec<Span>,
    too_complex: Vec<Span>,
    nested_switches: Vec<Span>,
    duplicated_strings: Vec<Span>,
    identical_branches: Vec<Span>,
    duplicated_branches: Vec<Span>,
    identical_functions: Vec<Span>,
    go_local_names: Vec<Span>,
}

/// What a node's children know of where they are.
#[derive(Clone, Copy, Default)]
struct Context<'t> {
    /// S134's nesting depth in the function.
    depth: usize,
    /// Under a switch's case, in the same function (S1821).
    in_switch: bool,
    /// Under a logical operator another counted already (S1067).
    counted: bool,
    /// The parent's parent (S1192's `printf` formats).
    grandparent: Option<Node<'t>>,
    /// In a function, for Go's local names (S117).
    in_function: bool,
}

/// The whole-file rules' findings, from one walk of the file, kept while
/// its rules run (`js_index::memo`): each rule asking for its own walk would
/// walk every file as many times as there are such rules.
fn facts(root: Node, src: &[u8]) -> std::rc::Rc<Facts> {
    super::js_index::memo(src, ("slang", &[]), || compute_facts(root, src))
}

fn span(n: Node) -> Span {
    (n.start_byte(), n.end_byte(), n.kind_id())
}

/// The nodes for spans: the named node of that kind over exactly that range.
fn resolve<'t>(root: Node<'t>, spans: &[Span]) -> Vec<Node<'t>> {
    spans
        .iter()
        .filter_map(|&(start, end, kind)| {
            let mut n = root.descendant_for_byte_range(start, end)?;
            while n.kind_id() != kind || !n.is_named() || n.byte_range() != (start..end) {
                n = n.parent().filter(|p| p.byte_range() == (start..end))?;
            }
            Some(n)
        })
        .collect()
}

fn compute_facts(root: Node, src: &[u8]) -> Facts {
    let ruby = root.kind() == "program";
    let mut walk = Walk {
        src,
        ruby,
        max_depth: if ruby { 3 } else { 4 },
        facts: Facts::default(),
        strings: HashMap::new(),
        string_order: Vec::new(),
        hashes: HashMap::new(),
        functions: Vec::new(),
    };
    visit_named(root, Context::default(), |n, parent, ctx| {
        walk.visit(n, parent, ctx)
    });
    walk.finish()
}

/// One walk of a file, with what its rules keep between nodes.
struct Walk<'t, 'a> {
    src: &'a [u8],
    ruby: bool,
    max_depth: usize,
    facts: Facts,
    strings: HashMap<&'a str, (Node<'t>, usize)>,
    string_order: Vec<&'a str>,
    hashes: HashMap<usize, u64>,
    functions: Vec<Vec<&'a str>>,
}

impl<'t, 'a> Walk<'t, 'a> {
    /// Each rule's look at one node, and what its children get.
    fn visit(&mut self, n: Node<'t>, parent: Option<Node<'t>>, ctx: Context<'t>) -> Context<'t> {
        let src = self.src;
        if is_empty_block(n, parent, self.ruby) {
            self.facts.empty_blocks.push(span(n));
        }
        if let Some(last) = else_if_without_else(n, parent, src) {
            self.facts.else_ifs.push(span(last));
        }
        self.strings(n, parent, ctx);
        self.branches(n, parent);
        self.functions(n, parent);
        Context {
            depth: self.nesting(n, parent, ctx),
            in_switch: self.switch(n, ctx),
            counted: self.condition(n, ctx),
            grandparent: parent,
            in_function: self.locals(n, ctx),
        }
    }

    /// S134: the node's depth, for its children.
    fn nesting(&mut self, n: Node<'t>, parent: Option<Node<'t>>, ctx: Context<'t>) -> usize {
        if is_function(n) {
            return 0;
        }
        if !nests(n, parent) {
            return ctx.depth;
        }
        if ctx.depth + 1 == self.max_depth + 1 {
            self.facts.too_deep.push(span(n));
        }
        ctx.depth + 1
    }

    /// S1067: whether the node's children are counted already.
    fn condition(&mut self, n: Node<'t>, ctx: Context<'t>) -> bool {
        let logical = is_logical(n, self.src);
        if logical && !ctx.counted && logical_operators(n, self.src) > 3 {
            self.facts.too_complex.push(span(n));
        }
        is_expression_part(n) && (ctx.counted || logical)
    }

    /// S1821: whether the node's children are in a switch.
    fn switch(&mut self, n: Node<'t>, ctx: Context<'t>) -> bool {
        if is_function(n) || n.kind() == "func_literal" {
            return false;
        }
        if ctx.in_switch && is_switch(n) {
            self.facts.nested_switches.push(span(n));
        }
        ctx.in_switch || is_switch(n)
    }

    /// S1192: counts the node, if it's a string.
    fn strings(&mut self, n: Node<'t>, parent: Option<Node<'t>>, ctx: Context<'t>) {
        let src = self.src;
        if let Some(value) = plain_string(n, src).filter(|v| {
            !parent.is_some_and(|p| p.kind() == "import_spec")
                && !is_go_format(parent, ctx.grandparent, v, src)
        }) {
            count_string(n, value, &mut self.strings, &mut self.string_order);
        }
    }

    /// S3923 and S1871.
    fn branches(&mut self, n: Node<'t>, parent: Option<Node<'t>>) {
        let Some((branches, complete)) = conditional(n, parent, self.src, &mut self.hashes) else {
            return;
        };
        if all_same(&branches, complete) {
            self.facts.identical_branches.push(span(n));
            return;
        }
        for (i, (code, statements, at)) in branches.iter().enumerate() {
            if *statements > 1 && branches[..i].iter().any(|(earlier, _, _)| earlier == code) {
                self.facts.duplicated_branches.push(span(*at));
            }
        }
    }

    /// S4144.
    fn functions(&mut self, n: Node<'t>, parent: Option<Node<'t>>) {
        let Some(key) = function_key(n, parent, self.src) else {
            return;
        };
        if self.functions.contains(&key) {
            self.facts.identical_functions.push(span(n));
        } else {
            self.functions.push(key);
        }
    }

    /// S117 (Go): whether the node's children are in a function.
    fn locals(&mut self, n: Node<'t>, ctx: Context<'t>) -> bool {
        if self.ruby {
            return false;
        }
        let in_function = ctx.in_function
            || matches!(
                n.kind(),
                "function_declaration" | "method_declaration" | "func_literal"
            );
        let src = self.src;
        self.facts.go_local_names.extend(
            go_declared_names(n, in_function)
                .into_iter()
                .filter(|i| !is_go_name(text_of(*i, src)))
                .map(span),
        );
        in_function
    }

    fn finish(mut self) -> Facts {
        let strings = &self.strings;
        self.facts.duplicated_strings = self
            .string_order
            .iter()
            .filter_map(|v| {
                strings
                    .get(v)
                    .filter(|(_, count)| *count >= 3)
                    .map(|(n, _)| span(*n))
            })
            .collect();
        self.facts
    }
}

/// Whether an `if` continues its parent's chain: Go's `else if`.
fn is_else_if(n: Node, parent: Option<Node>) -> bool {
    n.kind() == "if_statement"
        && parent.is_some_and(|p| {
            p.kind() == "if_statement" && p.child_by_field_name("alternative") == Some(n)
        })
}

/// The named children of a node, comments left out.
pub(super) fn statements(n: Node) -> Vec<Node> {
    let mut c = n.walk();
    n.named_children(&mut c)
        .filter(|s| s.kind() != "comment")
        .collect()
}

/// A node's tokens, comments left out: code compared as code, whatever
/// its spacing.
pub(super) fn tokens<'a>(n: Node, src: &'a [u8]) -> Vec<&'a str> {
    walk(n)
        .into_iter()
        .filter(|t| t.child_count() == 0 && t.kind() != "comment")
        .map(|t| text_of(t, src))
        .collect()
}

/// Through parentheses: Go's `parenthesized_expression`, Ruby's
/// `parenthesized_statements` with one statement.
pub(super) fn unparen(mut n: Node) -> Node {
    while matches!(
        n.kind(),
        "parenthesized_expression" | "parenthesized_statements"
    ) {
        match statements(n).as_slice() {
            [inner] => n = *inner,
            _ => break,
        }
    }
    n
}

/// A binary expression's operator text.
pub(super) fn operator<'a>(n: Node, src: &'a [u8]) -> &'a str {
    n.child_by_field_name("operator")
        .map_or("", |o| text_of(o, src))
}

/// The functions (Go: declarations, methods; Ruby: methods) that end a
/// nesting count or hold the code a rule looks at.
pub(super) fn is_function(n: Node) -> bool {
    matches!(
        n.kind(),
        "function_declaration" | "method_declaration" | "method" | "singleton_method"
    )
}

// ---------------------------------------------------------------- blocks

/// S108: the nested blocks of a file with nothing in them, not even a
/// comment. Not a function's body (S1186's), a `while`-like loop's
/// (`for x < 10 {}`, Ruby's `while` and `until`: waiting loops), a Ruby
/// block (`each do end`), or an empty `rescue` ending a method's body.
pub(super) fn empty_blocks<'t>(root: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    resolve(root, &facts(root, src).empty_blocks)
}

fn is_empty_block(n: Node, parent: Option<Node>, ruby: bool) -> bool {
    match n.kind() {
        "block" if !ruby => {
            let skipped = parent.is_some_and(|p| {
                matches!(
                    p.kind(),
                    "function_declaration" | "method_declaration" | "func_literal"
                ) || p.kind() == "for_statement" && !has_child(p, &["for_clause", "range_clause"])
            });
            !skipped && n.named_child_count() == 0
        }
        // Ruby: nothing but what the construct itself has.
        "if" | "unless" | "elsif" if ruby => {
            n.child_by_field_name("consequence").is_none() && !has_child(n, &["comment"])
        }
        "when" if ruby => n.child_by_field_name("body").is_none() && !has_child(n, &["comment"]),
        // Only a `rescue` of an explicit `begin`, as SonarQube does.
        "rescue" if ruby => {
            n.child_by_field_name("body").is_none()
                && !has_child(n, &["comment"])
                && parent.is_some_and(|p| p.kind() == "begin")
        }
        "else" | "ensure" if ruby => n.named_child_count() == 0,
        "begin" if ruby => !has_child_except(n, &["rescue", "else", "ensure"]),
        "for" if ruby => n
            .child_by_field_name("body")
            .is_some_and(|b| b.named_child_count() == 0),
        _ => false,
    }
}

fn has_child(n: Node, kinds: &[&str]) -> bool {
    let mut c = n.walk();
    n.named_children(&mut c).any(|k| kinds.contains(&k.kind()))
}

fn has_child_except(n: Node, kinds: &[&str]) -> bool {
    let mut c = n.walk();
    n.named_children(&mut c).any(|k| !kinds.contains(&k.kind()))
}

/// S4663: a block comment with nothing in it: `/* */`, or Ruby's `=begin`
/// and `=end` with only blank lines between.
pub(super) fn empty_comment(n: Node, src: &[u8]) -> bool {
    let t = text_of(n, src);
    if let Some(inner) = t.strip_prefix("/*").and_then(|t| t.strip_suffix("*/")) {
        return inner.trim().is_empty();
    }
    if t.starts_with("=begin") {
        let mut lines = t.lines();
        lines.next();
        return lines
            .take_while(|l| !l.starts_with("=end"))
            .all(|l| l.trim().is_empty());
    }
    false
}

// ---------------------------------------------------------------- statements

/// S122: the first statement of a line that another statement already
/// started, in a list of statements.
pub(super) fn statements_on_one_line<'t>(list: Node<'t>, _src: &[u8]) -> Vec<Node<'t>> {
    let mut out = Vec::new();
    let mut reported_row = None;
    // A heredoc's body is a node of the list, on the lines after its start.
    let items: Vec<Node> = statements(list)
        .into_iter()
        .filter(|s| s.kind() != "heredoc_body")
        .collect();
    for pair in items.windows(2) {
        let (prev, next) = (pair[0], pair[1]);
        let row = next.start_position().row;
        if prev.end_position().row == row && reported_row != Some(row) {
            out.push(next);
            reported_row = Some(row);
        }
    }
    out
}

// ---------------------------------------------------------------- conditionals

/// S126: the last `else if` of each chain with no `else` at its end, unless
/// every branch ends with a jump (`return`, `raise`...): then what follows
/// the chain is its `else`.
pub(super) fn else_ifs_without_else<'t>(root: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    resolve(root, &facts(root, src).else_ifs)
}

/// The last `else if` of the chain `head` starts, if S126 reports it.
fn else_if_without_else<'t>(
    head: Node<'t>,
    parent: Option<Node<'t>>,
    src: &[u8],
) -> Option<Node<'t>> {
    if !matches!(head.kind(), "if_statement" | "if" | "unless") || is_else_if(head, parent) {
        return None;
    }
    let mut last = head;
    while let Some(next) = last
        .child_by_field_name("alternative")
        .filter(|a| matches!(a.kind(), "if_statement" | "elsif"))
    {
        last = next;
    }
    if last == head || last.child_by_field_name("alternative").is_some() {
        return None;
    }
    let all_jump = branches(head).is_some_and(|(branches, _)| {
        branches
            .iter()
            .all(|(body, _)| body.last().is_some_and(|s| is_jump(*s, src)))
    });
    (!all_jump).then_some(last)
}

/// A statement after which nothing else in its block runs.
fn is_jump(s: Node, src: &[u8]) -> bool {
    match s.kind() {
        "return_statement" | "break_statement" | "continue_statement" | "goto_statement"
        | "return" | "break" | "next" | "redo" | "retry" => true,
        "expression_statement" => s.named_child(0).is_some_and(|c| is_jump(c, src)),
        "call_expression" => s
            .child_by_field_name("function")
            .is_some_and(|f| text_of(f, src) == "panic"),
        "call" | "identifier" => {
            let name = s.child_by_field_name("method").unwrap_or(s);
            s.child_by_field_name("receiver").is_none()
                && matches!(text_of(name, src), "raise" | "fail")
        }
        _ => false,
    }
}

/// S131: a `switch` (Go, not a `select`) or `case` (Ruby) with no default.
pub(super) fn switch_without_default(n: Node, _src: &[u8]) -> bool {
    match n.kind() {
        "expression_switch_statement" | "type_switch_statement" => !has_child(n, &["default_case"]),
        "case" => !has_child(n, &["else"]),
        _ => false,
    }
}

/// S1145: an `if` whose condition is `true` or `false`.
pub(super) fn constant_if(n: Node, _src: &[u8]) -> bool {
    if n.child_by_field_name("initializer").is_some() {
        return false;
    }
    n.child_by_field_name("condition")
        .map(unparen)
        .is_some_and(|c| matches!(c.kind(), "true" | "false"))
}

// ---------------------------------------------------------------- switches

/// The case clauses of a switch, its default included.
pub(super) fn cases(n: Node) -> Vec<Node> {
    let mut c = n.walk();
    n.named_children(&mut c)
        .filter(|k| {
            matches!(
                k.kind(),
                "expression_case"
                    | "type_case"
                    | "communication_case"
                    | "default_case"
                    | "when"
                    | "else"
            )
        })
        .collect()
}

pub(super) fn is_switch(n: Node) -> bool {
    matches!(
        n.kind(),
        "expression_switch_statement" | "type_switch_statement" | "case"
    )
}

/// S1479: a switch with more than 30 cases, its default left out.
pub(super) fn too_many_cases(n: Node, _src: &[u8]) -> bool {
    cases(n)
        .iter()
        .filter(|k| !matches!(k.kind(), "default_case" | "else"))
        .count()
        > 30
}

/// S1821: the switches inside a case of another, in the same function.
pub(super) fn nested_switches<'t>(root: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    resolve(root, &facts(root, src).nested_switches)
}

/// S1151: a case clause spanning more lines than `max`, its label's
/// included: 6 in Go, 15 in Ruby, SonarQube's defaults.
pub(super) fn long_case(n: Node, _src: &[u8]) -> bool {
    let max = if matches!(n.kind(), "when" | "else") {
        15
    } else {
        6
    };
    let Some(last) = case_body(n).into_iter().last() else {
        return false;
    };
    last.end_position().row - n.start_position().row + 1 > max
}

/// Whether a child of a case clause is its label: the values a Go case or a
/// Ruby `when` tests.
fn is_case_label(child: Node, clause: Node) -> bool {
    ["value", "type", "pattern", "communication"]
        .iter()
        .any(|f| {
            let mut c = clause.walk();
            clause.children_by_field_name(f, &mut c).any(|v| v == child)
        })
}

/// A case clause's statements, its label left out: Go's after the colon,
/// Ruby's `then`.
pub(super) fn case_body(clause: Node) -> Vec<Node> {
    if clause.kind() == "when" {
        return clause
            .child_by_field_name("body")
            .map(statements)
            .unwrap_or_default();
    }
    if clause.kind() == "else" {
        return statements(clause);
    }
    statements(clause)
        .into_iter()
        .filter(|s| !is_case_label(*s, clause))
        .flat_map(|s| {
            if s.kind() == "statement_list" {
                statements(s)
            } else {
                vec![s]
            }
        })
        .collect()
}

// ---------------------------------------------------------------- nesting

/// The constructs S134 counts. A Go `else if` and a Ruby `elsif` continue
/// their `if`, so they don't count again; a Go function literal doesn't
/// start the count over.
fn nests(n: Node, parent: Option<Node>) -> bool {
    match n.kind() {
        "if_statement" => !is_else_if(n, parent),
        "for_statement" | "expression_switch_statement" | "type_switch_statement" => true,
        "if" | "unless" | "while" | "until" | "for" | "case" | "begin" | "if_modifier"
        | "unless_modifier" | "while_modifier" | "until_modifier" => true,
        _ => false,
    }
}

/// S134: the control structures one level deeper than the most allowed: 4
/// in Go and 3 in Ruby, SonarQube's defaults.
pub(super) fn too_deep<'t>(root: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    resolve(root, &facts(root, src).too_deep)
}

// ---------------------------------------------------------------- expressions

fn is_logical(n: Node, src: &[u8]) -> bool {
    matches!(n.kind(), "binary_expression" | "binary")
        && matches!(operator(n, src), "&&" | "||" | "and" | "or")
}

/// Whether a node continues an expression: what S1067 counts through.
fn is_expression_part(n: Node) -> bool {
    matches!(
        n.kind(),
        "binary_expression"
            | "binary"
            | "unary_expression"
            | "unary"
            | "parenthesized_expression"
            | "parenthesized_statements"
    )
}

/// S1067: the outermost of each expression with more than three `&&` and
/// `||` (and Ruby's `and` and `or`), counted through parentheses and `!`,
/// not into calls' arguments.
pub(super) fn too_complex<'t>(root: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    resolve(root, &facts(root, src).too_complex)
}

/// The logical operators of an expression, through parentheses and `!`.
fn logical_operators(n: Node, src: &[u8]) -> usize {
    let mut count = 0;
    let mut stack = vec![n];
    while let Some(e) = stack.pop() {
        if is_logical(e, src) {
            count += 1;
        }
        let mut c = e.walk();
        stack.extend(e.named_children(&mut c).filter(|k| is_expression_part(*k)));
    }
    count
}

/// S1110: parentheses around parentheses: `((x))`.
pub(super) fn redundant_parentheses(n: Node, _src: &[u8]) -> bool {
    matches!(
        statements(n).as_slice(),
        [inner] if inner.kind() == n.kind()
    )
}

/// S1125 (Go): `true` or `false` as an operand of `&&`, `||` or `!`.
pub(super) fn boolean_literal_operand(n: Node, src: &[u8]) -> bool {
    let operands: Vec<Node> = match n.kind() {
        "binary_expression" if matches!(operator(n, src), "&&" | "||") => ["left", "right"]
            .iter()
            .filter_map(|f| n.child_by_field_name(f))
            .collect(),
        "unary_expression" if operator(n, src) == "!" => {
            n.child_by_field_name("operand").into_iter().collect()
        }
        _ => return false,
    };
    operands
        .into_iter()
        .map(unparen)
        .any(|o| matches!(o.kind(), "true" | "false"))
}

/// S1940: `!` (or Ruby's `not`) on a comparison: `!(a == b)` is `a != b`.
pub(super) fn inverted_comparison(n: Node, src: &[u8]) -> bool {
    if !matches!(operator(n, src), "!" | "not") {
        return false;
    }
    n.child_by_field_name("operand")
        .map(unparen)
        .is_some_and(|o| {
            matches!(o.kind(), "binary_expression" | "binary")
                && matches!(operator(o, src), "==" | "!=" | "<" | ">" | "<=" | ">=")
        })
}

/// S2757: `x =+ 1`, `x =- 1`, `x =! y`: an `=` with a sign written against
/// it and apart from its operand, where `+=`, `-=` or `!=` was meant.
pub(super) fn misleading_operator<'t>(n: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let right = n.child_by_field_name("right")?;
    let value = if right.kind() == "expression_list" {
        right.named_child(0)?
    } else {
        right
    };
    if !matches!(value.kind(), "unary_expression" | "unary") {
        return None;
    }
    let op = value.child_by_field_name("operator")?;
    let operand = value.child_by_field_name("operand")?;
    // Ruby reads `=+ 1` as the number `+1`: only a sign on something else
    // is an operator there.
    if n.kind() == "assignment" && matches!(operand.kind(), "integer" | "float") {
        return None;
    }
    let start = value.start_byte();
    let before = start.checked_sub(1).and_then(|i| src.get(i));
    let after_op = src.get(op.end_byte());
    (before == Some(&b'=')
        && matches!(text_of(op, src), "+" | "-" | "!")
        && after_op.is_some_and(u8::is_ascii_whitespace)
        && operand.start_byte() > op.end_byte())
    .then_some(value)
}

// ---------------------------------------------------------------- literals

/// A string literal's value, as written between its quotes, when it has no
/// interpolation: Go's interpreted strings (not raw ones), Ruby's strings
/// and, for S1192, regular expressions.
pub(super) fn plain_string<'a>(n: Node, src: &'a [u8]) -> Option<&'a str> {
    if !matches!(n.kind(), "interpreted_string_literal" | "string" | "regex") {
        return None;
    }
    let parts = statements(n);
    if !parts.iter().all(|p| {
        matches!(
            p.kind(),
            "interpreted_string_literal_content" | "string_content" | "escape_sequence"
        )
    }) {
        return None;
    }
    match (parts.first(), parts.last()) {
        (Some(first), Some(last)) => src
            .get(first.start_byte()..last.end_byte())
            .and_then(|b| std::str::from_utf8(b).ok()),
        _ => Some(""),
    }
}

/// S1192: a string literal repeated three times or more in a file, at its
/// first occurrence. Not one of five characters or fewer, nor a single word
/// (`[A-Za-z0-9_]+`), nor Go's import paths and `printf` formats.
pub(super) fn duplicated_strings<'t>(root: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    resolve(root, &facts(root, src).duplicated_strings)
}

/// Counts a string toward S1192, if it's longer than five characters and
/// more than one word.
fn count_string<'t, 'a>(
    n: Node<'t>,
    value: &'a str,
    seen: &mut HashMap<&'a str, (Node<'t>, usize)>,
    order: &mut Vec<&'a str>,
) {
    // A regular expression's `\/` is its slash: `/\/\d\d/` is 5 long.
    let length = if n.kind() == "regex" {
        value.replace("\\/", "/").chars().count()
    } else {
        value.chars().count()
    };
    if length <= 5
        || value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return;
    }
    let entry = seen.entry(value).or_insert_with(|| {
        order.push(value);
        (n, 0)
    });
    entry.1 += 1;
}

/// Whether a Go string is the format of a `printf`-style call (`Printf`,
/// `Sprintf`, `Errorf`...), given its parent and grandparent: SonarQube
/// leaves those out of S1192.
fn is_go_format(parent: Option<Node>, call: Option<Node>, value: &str, src: &[u8]) -> bool {
    value.contains('%')
        && parent.is_some_and(|p| p.kind() == "argument_list")
        && call
            .and_then(|c| c.child_by_field_name("function"))
            .map(|f| f.child_by_field_name("field").unwrap_or(f))
            .is_some_and(|name| text_of(name, src).ends_with('f'))
}

/// S1314: an octal integer, but of one digit or three (a file mode, `0644`).
pub(super) fn octal_literal(n: Node, src: &[u8]) -> bool {
    let t = text_of(n, src).replace('_', "");
    let digits = if let Some(d) = t.strip_prefix("0o").or_else(|| t.strip_prefix("0O")) {
        d
    } else if t.len() > 1 && t.starts_with('0') && t.as_bytes()[1].is_ascii_digit() {
        &t[1..]
    } else {
        return false;
    };
    !digits.is_empty()
        && digits.bytes().all(|b| (b'0'..=b'7').contains(&b))
        && !matches!(digits.len(), 1 | 3)
}

// ---------------------------------------------------------------- branches

/// The branches of a conditional, and whether one runs whatever happens
/// (it has an `else` or a default): Go's `if` chains and switches, Ruby's
/// `if`/`unless` chains, `case` and the ternary. Each branch is its
/// statements and the node to report it at.
/// A conditional's branches: each one's statements and the node to report.
type Branches<'t> = Vec<(Vec<Node<'t>>, Node<'t>)>;

pub(super) fn branches(n: Node) -> Option<(Branches, bool)> {
    match n.kind() {
        "if_statement" => {
            let mut out = Vec::new();
            let mut cur = n;
            loop {
                let block = cur.child_by_field_name("consequence")?;
                out.push((block_statements(block), block));
                match cur.child_by_field_name("alternative") {
                    Some(a) if a.kind() == "if_statement" => cur = a,
                    Some(a) => {
                        out.push((block_statements(a), a));
                        return Some((out, true));
                    }
                    None => return Some((out, false)),
                }
            }
        }
        "if" | "unless" => {
            let mut out = Vec::new();
            let mut cur = n;
            loop {
                let body = cur
                    .child_by_field_name("consequence")
                    .map(statements)
                    .unwrap_or_default();
                let at = body.first().copied().unwrap_or(cur);
                out.push((body, at));
                match cur.child_by_field_name("alternative") {
                    Some(a) if a.kind() == "elsif" => cur = a,
                    Some(a) => {
                        let body = statements(a);
                        let at = body.first().copied().unwrap_or(a);
                        out.push((body, at));
                        return Some((out, true));
                    }
                    None => return Some((out, false)),
                }
            }
        }
        "expression_switch_statement" | "type_switch_statement" | "case" => {
            let clauses = cases(n);
            let complete = clauses
                .iter()
                .any(|k| matches!(k.kind(), "default_case" | "else"));
            let out = clauses
                .into_iter()
                .map(|k| {
                    let body = case_body(k);
                    let at = body.first().copied().unwrap_or(k);
                    (body, at)
                })
                .collect();
            Some((out, complete))
        }
        "conditional" => {
            let c = n.child_by_field_name("consequence")?;
            let a = n.child_by_field_name("alternative")?;
            Some((vec![(vec![c], c), (vec![a], a)], true))
        }
        _ => None,
    }
}

/// A Go block's statements.
fn block_statements(block: Node) -> Vec<Node> {
    statements(block)
        .into_iter()
        .flat_map(|s| {
            if s.kind() == "statement_list" {
                statements(s)
            } else {
                vec![s]
            }
        })
        .collect()
}

/// A node's code as one number, comments and spacing aside: a hash of its
/// tokens, built from its children's and kept in `memo`, so nested branches
/// share the work (comparing every level's branches token by token would
/// cost the square of the depth). Two pieces of code with the same hash are
/// taken as the same: with 64 bits, a collision isn't a practical concern.
fn code_hash(node: Node, src: &[u8], memo: &mut HashMap<usize, u64>) -> u64 {
    const PRIME: u64 = 0x0100_0000_01b3;
    const BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    let mix = |h: u64, bytes: &[u8]| {
        bytes
            .iter()
            .fold(h, |h, b| (h ^ u64::from(*b)).wrapping_mul(PRIME))
    };
    // Post-order: a node is hashed once its children are.
    let mut stack = vec![(node, false)];
    while let Some((n, children_done)) = stack.pop() {
        if memo.contains_key(&n.id()) {
            continue;
        }
        let mut c = n.walk();
        let children: Vec<Node> = n
            .children(&mut c)
            .filter(|k| k.kind() != "comment")
            .collect();
        if !children_done && !children.is_empty() {
            stack.push((n, true));
            stack.extend(children.into_iter().rev().map(|k| (k, false)));
            continue;
        }
        let h = if children.is_empty() {
            mix(BASIS, text_of(n, src).as_bytes())
        } else {
            children.iter().fold(BASIS, |h, k| {
                mix(h, &memo.get(&k.id()).copied().unwrap_or(0).to_le_bytes())
            })
        };
        memo.insert(n.id(), h);
    }
    memo.get(&node.id()).copied().unwrap_or(0)
}

/// A conditional's branches, if it heads its chain (an `else if` is
/// checked with the `if` it continues) and has more than one: each branch's
/// code (as its statements' hashes), its number of statements and its node
/// to report, and whether the conditional is complete.
#[allow(clippy::type_complexity)]
fn conditional<'t>(
    n: Node<'t>,
    parent: Option<Node<'t>>,
    src: &[u8],
    memo: &mut HashMap<usize, u64>,
) -> Option<(Vec<(Vec<u64>, usize, Node<'t>)>, bool)> {
    if is_else_if(n, parent) {
        return None;
    }
    let (branches, complete) = branches(n)?;
    if branches.len() < 2 {
        return None;
    }
    let branches = branches
        .into_iter()
        .map(|(body, at)| {
            let code: Vec<u64> = body.iter().map(|s| code_hash(*s, src, memo)).collect();
            (code, body.len(), at)
        })
        .collect();
    Some((branches, complete))
}

fn all_same(branches: &[(Vec<u64>, usize, Node)], complete: bool) -> bool {
    complete && branches.len() > 1 && branches.iter().all(|(t, _, _)| *t == branches[0].0)
}

/// S3923: the conditionals whose branches all do the same, with an `else`
/// or default so that one of them always runs.
pub(super) fn identical_branches<'t>(root: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    resolve(root, &facts(root, src).identical_branches)
}

/// S1871: the branches of more than one statement that repeat an earlier
/// one, unless every branch does (S3923).
pub(super) fn duplicated_branches<'t>(root: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    resolve(root, &facts(root, src).duplicated_branches)
}

// ---------------------------------------------------------------- functions

/// A function's parameters and body, as code to compare, if it has more
/// than one statement.
fn function_parts(f: Node) -> Option<(Option<Node>, Vec<Node>)> {
    let body = f.child_by_field_name("body")?;
    let statements = if body.kind() == "block" {
        block_statements(body)
    } else {
        statements(body)
    };
    (statements.len() > 1).then(|| (f.child_by_field_name("parameters"), statements))
}

/// S4144: a function with the same parameters and body as one earlier in
/// the file, of more than one statement.
pub(super) fn identical_functions<'t>(root: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    resolve(root, &facts(root, src).identical_functions)
}

/// A function's parameters and body as one piece of code to compare, if it
/// has more than one statement and is defined at its file's or class's
/// level: a method defined under a condition (`def x ... end if y`) isn't
/// compared, as SonarQube doesn't.
fn function_key<'a>(f: Node, parent: Option<Node>, src: &'a [u8]) -> Option<Vec<&'a str>> {
    if !is_function(f)
        || !parent.is_some_and(|p| matches!(p.kind(), "source_file" | "program" | "body_statement"))
    {
        return None;
    }
    let (params, body) = function_parts(f)?;
    let mut key = params.map(|p| tokens(p, src)).unwrap_or_default();
    key.push("\u{0}");
    for s in &body {
        key.extend(tokens(*s, src));
    }
    Some(key)
}

// ---------------------------------------------------------------- names

/// Ruby's method and parameter name format, SonarQube's default:
/// `^(@{0,2}[\da-z_]+[!?=]?)|([*+-/%=!><~]+)|(\[]=?)$`, matched whole.
pub(super) fn is_ruby_method_name(name: &str) -> bool {
    let plain = {
        let rest = name.trim_start_matches('@');
        let ats = name.len() - rest.len();
        let core = rest.strip_suffix(['!', '?', '=']).unwrap_or(rest);
        ats <= 2
            && !core.is_empty()
            && core
                .bytes()
                .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase() || b == b'_')
    };
    // `[*+-/%=!><~]`: `+-/` is a range, so `,` `-` `.` are in it too.
    let operator = !name.is_empty() && name.bytes().all(|b| b"*+,-./%=!><~".contains(&b));
    plain || operator || name == "[]" || name == "[]="
}

/// Go's names for functions, locals and parameters, SonarQube's default:
/// `^(_|[a-zA-Z0-9]+)$`.
pub(super) fn is_go_name(name: &str) -> bool {
    name == "_" || !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// S117 (Go): the names functions declare for their parameters and locals
/// that don't follow the format. Package-level variables aren't locals.
pub(super) fn go_local_names<'t>(root: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    resolve(root, &facts(root, src).go_local_names)
}

/// The names a node declares for a parameter or a local, `in_function`
/// telling a local `var` from a package-level one.
fn go_declared_names(n: Node, in_function: bool) -> Vec<Node> {
    match n.kind() {
        "parameter_declaration" | "variadic_parameter_declaration" => {
            let mut c = n.walk();
            n.children_by_field_name("name", &mut c).collect()
        }
        "short_var_declaration" | "range_clause" => n
            .child_by_field_name("left")
            .map(|l| {
                statements(l)
                    .into_iter()
                    .filter(|i| i.kind() == "identifier")
                    .collect()
            })
            .unwrap_or_default(),
        "var_spec" | "const_spec" if in_function => {
            let mut c = n.walk();
            n.children_by_field_name("name", &mut c).collect()
        }
        _ => Vec::new(),
    }
}

/// S117 (Ruby): a method's parameters whose names don't follow the format.
pub(super) fn ruby_parameter_names<'t>(params: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    statements(params)
        .into_iter()
        .filter_map(|p| {
            if p.kind() == "identifier" {
                Some(p)
            } else {
                p.child_by_field_name("name")
            }
        })
        .filter(|name| !is_ruby_method_name(text_of(*name, src)))
        .collect()
}

/// S101 (Ruby): a class name other than `^[A-Z][a-zA-Z0-9]*$`.
pub(super) fn ruby_class_name<'t>(n: Node<'t>, src: &[u8]) -> Option<Node<'t>> {
    let name = n.child_by_field_name("name")?;
    let last = text_of(name, src).rsplit("::").next().unwrap_or_default();
    let ok = last.chars().next().is_some_and(|c| c.is_ascii_uppercase())
        && last.chars().all(|c| c.is_ascii_alphanumeric());
    (!ok).then_some(name)
}

// ---------------------------------------------------------------- Ruby locals

/// The identifiers under a node, by name.
fn identifier_counts<'a>(n: Node, src: &'a [u8]) -> HashMap<&'a str, usize> {
    let mut counts = HashMap::new();
    for i in walk(n) {
        if i.kind() == "identifier" {
            *counts.entry(text_of(i, src)).or_insert(0) += 1;
        }
    }
    counts
}

/// S1481 (Ruby): a local a method assigns and never names again.
pub(super) fn unused_locals<'t>(method: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    let Some(body) = method.child_by_field_name("body") else {
        return Vec::new();
    };
    let counts = identifier_counts(body, src);
    let mut out = Vec::new();
    for n in walk(body) {
        if is_function(n) && n != method {
            continue;
        }
        if n.kind() != "assignment" {
            continue;
        }
        let Some(left) = n.child_by_field_name("left") else {
            continue;
        };
        let targets = if left.kind() == "left_assignment_list" {
            statements(left)
        } else {
            vec![left]
        };
        for t in targets.into_iter().filter(|t| t.kind() == "identifier") {
            let name = text_of(t, src);
            if !name.starts_with('_') && counts.get(name) == Some(&1) {
                out.push(t);
            }
        }
    }
    out
}

/// Whether a Ruby method is private: written after a bare `private` in its
/// class or module, or wrapped in `private def`.
fn is_private(method: Node, src: &[u8]) -> bool {
    let Some(parent) = method.parent() else {
        return false;
    };
    if parent.kind() == "argument_list" {
        return parent
            .parent()
            .and_then(|call| call.child_by_field_name("method"))
            .is_some_and(|m| text_of(m, src) == "private");
    }
    if parent.kind() != "body_statement"
        || !parent
            .parent()
            .is_some_and(|c| matches!(c.kind(), "class" | "module"))
    {
        return false;
    }
    let mut visibility = "public";
    let mut c = parent.walk();
    for s in parent.named_children(&mut c) {
        if s == method {
            break;
        }
        if s.kind() == "identifier" {
            let t = text_of(s, src);
            if matches!(t, "private" | "public" | "protected") {
                visibility = t;
            }
        }
    }
    visibility == "private"
}

/// S1172 (Ruby): the parameters a private method never uses. A bare `super`
/// passes them all on.
pub(super) fn unused_parameters<'t>(method: Node<'t>, src: &[u8]) -> Vec<Node<'t>> {
    if !is_private(method, src) {
        return Vec::new();
    }
    let (Some(params), Some(body)) = (
        method.child_by_field_name("parameters"),
        method.child_by_field_name("body"),
    ) else {
        return Vec::new();
    };
    let nodes = walk(body);
    if nodes.iter().any(|n| {
        n.kind() == "super"
            && n.parent()
                .is_none_or(|p| p.child_by_field_name("method") != Some(*n))
    }) {
        return Vec::new();
    }
    let used: HashSet<&str> = nodes
        .iter()
        .filter(|n| n.kind() == "identifier")
        .map(|n| text_of(*n, src))
        .collect();
    let yields = nodes.iter().any(|n| n.kind() == "yield");
    statements(params)
        .into_iter()
        .filter_map(|p| {
            let name = if p.kind() == "identifier" {
                p
            } else {
                p.child_by_field_name("name")?
            };
            let t = text_of(name, src);
            let unused =
                t != "_" && !used.contains(t) && !(p.kind() == "block_parameter" && yields);
            unused.then_some(name)
        })
        .collect()
}

// ---------------------------------------------------------------- Ruby addresses

/// S1313 (Ruby): a string that is an IPv4 address (with a port too) or an
/// IPv6 one, but a loopback, unspecified, broadcast or documentation
/// (`2001:db8::/32`) address.
pub(super) fn hardcoded_ip(n: Node, src: &[u8]) -> bool {
    plain_string(n, src).is_some_and(is_hardcoded_address)
}

fn is_hardcoded_address(s: &str) -> bool {
    let host = match s.rsplit_once(':') {
        Some((h, port))
            if !h.contains(':') && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) =>
        {
            h
        }
        _ => s,
    };
    if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        return !(v4.is_loopback() || v4.is_unspecified() || v4.is_broadcast());
    }
    if let Ok(v6) = s.parse::<std::net::Ipv6Addr>() {
        let seg = v6.segments();
        let documentation = seg[0] == 0x2001 && seg[1] == 0x0db8;
        return !(v6.is_loopback() || v6.is_unspecified() || documentation);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ruby_names_follow_sonarqubes_whole_match() {
        for ok in [
            "good_method",
            "predicate?",
            "setter=",
            "==",
            "[]",
            "[]=",
            "<=>",
            "@x",
            "_",
        ] {
            assert!(is_ruby_method_name(ok), "{ok}");
        }
        for bad in ["BadMethod", "badMethod", "ClassMethod", "@@@x", "a-b"] {
            assert!(!is_ruby_method_name(bad), "{bad}");
        }
    }

    #[test]
    fn addresses_leave_out_loopback_broadcast_and_documentation() {
        for yes in [
            "192.168.1.10",
            "10.0.0.1:8080",
            "1.2.3.4",
            "fe80::1",
            "2002:db8::1",
            "::ffff:192.168.1.1",
        ] {
            assert!(is_hardcoded_address(yes), "{yes}");
        }
        for no in [
            "127.0.0.1",
            "::1",
            "2001:db8::1",
            "0.0.0.0",
            "255.255.255.255",
            "v1.2.3.4",
            "1.2.3",
        ] {
            assert!(!is_hardcoded_address(no), "{no}");
        }
    }
}
