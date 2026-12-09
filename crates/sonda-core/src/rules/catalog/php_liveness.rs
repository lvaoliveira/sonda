//! A control-flow graph of a PHP function's own body, and the variables
//! live at each of its points: what the dead-store (S1854) and
//! overwritten-parameter (S1226) rules of
//! [ADR-0039](../../../../../docs/adr/0039-php-parity-3.md) need.
//!
//! The graph's elements are statements and the conditions of control
//! structures; each knows which variables it reads and writes. Code nested
//! too deep, or with `goto`, gets no graph: the rules then say nothing.

use std::collections::HashSet;

use super::php_parity2::jump_levels;
use super::prelude::*;
use super::slang_rules::statements;
use super::text_of;

/// Deeper control structures than this, and a function gets no graph.
const MAX_DEPTH: usize = 200;

/// How an element uses a variable.
#[derive(Clone, Copy, Default)]
pub(super) struct Usage {
    pub(super) read: bool,
    pub(super) write: bool,
}

/// A statement or condition, with what it does to each variable.
pub(super) struct Element<'t> {
    pub(super) node: Node<'t>,
    pub(super) usages: Vec<(String, Usage)>,
    /// Where it first writes each variable it writes.
    pub(super) writes: Vec<(String, Node<'t>)>,
}

/// A run of elements that execute in sequence.
#[derive(Default)]
pub(super) struct Block<'t> {
    pub(super) elements: Vec<Element<'t>>,
    succ: Vec<usize>,
}

/// A function's graph, what it knows of the function's variables, and the
/// variables live where each block ends.
pub(super) struct Analysis<'t> {
    pub(super) blocks: Vec<Block<'t>>,
    /// The variables live where each block ends.
    pub(super) live_out: Vec<HashSet<String>>,
    /// The variables live where the function starts.
    pub(super) live_at_start: HashSet<String>,
    /// The variables some element reads.
    pub(super) read: HashSet<String>,
    /// The variables bound by reference (`&$x`, `$a = &$b`), `static` or
    /// `global`: their writes are seen elsewhere.
    pub(super) shared: HashSet<String>,
    /// Whether a `compact()` names its variables other than by literals.
    pub(super) unresolved_compact: bool,
}

/// The graph of a function, closure or method, and its live variables.
pub(super) fn analyze<'t>(f: Node<'t>, src: &[u8]) -> Option<Analysis<'t>> {
    let body = f.child_by_field_name("body")?;
    if body.kind() != "compound_statement" {
        return None;
    }
    let mut b = Builder {
        src,
        blocks: vec![Block::default(), Block::default()],
        jumps: Vec::new(),
        depth: 0,
        failed: false,
        shared: HashSet::new(),
        unresolved_compact: false,
    };
    if let Some(last) = b.seq(statements(body), START) {
        b.edge(last, END);
    }
    if b.failed {
        return None;
    }
    let blocks = b.blocks;
    let live_out = live_variables(&blocks);
    let live_at_start = transfer(&blocks[START], &live_out[START]);
    let read = blocks
        .iter()
        .flat_map(|b| &b.elements)
        .flat_map(|e| &e.usages)
        .filter(|(_, u)| u.read)
        .map(|(v, _)| v.clone())
        .collect();
    Some(Analysis {
        blocks,
        live_out,
        live_at_start,
        read,
        shared: b.shared,
        unresolved_compact: b.unresolved_compact,
    })
}

/// The first block, where the function starts.
const START: usize = 0;
/// The block every `return` and `throw` goes to.
const END: usize = 1;

/// The variables live at a block's start, from those live at its end.
fn transfer(block: &Block, out: &HashSet<String>) -> HashSet<String> {
    let mut live = out.clone();
    for e in block.elements.iter().rev() {
        for (v, u) in &e.usages {
            if u.read {
                live.insert(v.clone());
            } else if u.write {
                live.remove(v);
            }
        }
    }
    live
}

/// The variables live at each block's end, to a fixed point.
fn live_variables(blocks: &[Block]) -> Vec<HashSet<String>> {
    let mut live_in: Vec<HashSet<String>> = vec![HashSet::new(); blocks.len()];
    let mut live_out: Vec<HashSet<String>> = vec![HashSet::new(); blocks.len()];
    let mut changed = true;
    while changed {
        changed = false;
        for (i, block) in blocks.iter().enumerate().rev() {
            let out: HashSet<String> = block
                .succ
                .iter()
                .flat_map(|s| live_in[*s].iter().cloned())
                .collect();
            let inn = transfer(block, &out);
            if inn != live_in[i] {
                live_in[i] = inn;
                changed = true;
            }
            live_out[i] = out;
        }
    }
    live_out
}

struct Builder<'t, 'a> {
    src: &'a [u8],
    blocks: Vec<Block<'t>>,
    /// For each loop and `switch` around: where `continue` and `break` go.
    jumps: Vec<(usize, usize)>,
    depth: usize,
    failed: bool,
    shared: HashSet<String>,
    unresolved_compact: bool,
}

impl<'t> Builder<'t, '_> {
    fn block(&mut self) -> usize {
        self.blocks.push(Block::default());
        self.blocks.len() - 1
    }

    fn edge(&mut self, from: usize, to: usize) {
        self.blocks[from].succ.push(to);
    }

    /// Adds an element to a block: a statement, or a control structure's
    /// condition.
    fn element(&mut self, at: usize, node: Node<'t>) {
        let mut writes = Vec::new();
        let usages = self.usages(node, &mut writes);
        self.blocks[at].elements.push(Element {
            node,
            usages,
            writes,
        });
    }

    /// A `foreach`'s header: its key and value are written and read on
    /// each iteration (SonarQube keeps a value stored before the loop).
    fn foreach_header(&mut self, at: usize, f: Node<'t>) {
        let mut usages: Vec<(String, Usage)> = Vec::new();
        for part in statements(f).into_iter().skip(1) {
            if Some(part) == f.child_by_field_name("body") {
                continue;
            }
            for v in super::slang_rules::walk(part) {
                if v.kind() == "by_ref" {
                    self.shared.extend(variable_names(v, self.src));
                }
                if let Some(name) = variable(v, self.src) {
                    add(
                        &mut usages,
                        name,
                        Usage {
                            read: true,
                            write: true,
                        },
                    );
                }
            }
        }
        self.blocks[at].elements.push(Element {
            node: f,
            usages,
            writes: Vec::new(),
        });
    }

    /// Statements in sequence from `at`: the block where flow goes on,
    /// None when it doesn't (code after a `return` gets a block of its
    /// own, unreachable).
    fn seq(&mut self, list: Vec<Node<'t>>, at: usize) -> Option<usize> {
        let mut cur = Some(at);
        for s in list {
            let from = match cur {
                Some(b) => b,
                None => self.block(),
            };
            cur = self.statement(s, from);
        }
        cur
    }

    fn statement(&mut self, s: Node<'t>, at: usize) -> Option<usize> {
        if self.failed {
            return None;
        }
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            self.failed = true;
        }
        let next = if self.failed {
            None
        } else {
            self.statement_kind(s, at)
        };
        self.depth -= 1;
        next
    }

    fn statement_kind(&mut self, s: Node<'t>, at: usize) -> Option<usize> {
        match s.kind() {
            "compound_statement" | "colon_block" => self.seq(statements(s), at),
            "if_statement" => self.if_statement(s, at),
            "while_statement" => self.while_statement(s, at),
            "do_statement" => self.do_statement(s, at),
            "for_statement" => self.for_statement(s, at),
            "foreach_statement" => self.foreach_statement(s, at),
            "switch_statement" => self.switch_statement(s, at),
            "try_statement" => self.try_statement(s, at),
            "break_statement" | "continue_statement" => {
                let levels = jump_levels(s, self.src).max(1);
                let target = match self.jumps.len().checked_sub(levels) {
                    Some(i) if s.kind() == "break_statement" => self.jumps[i].1,
                    Some(i) => self.jumps[i].0,
                    None => END,
                };
                self.edge(at, target);
                None
            }
            "return_statement" | "exit_statement" => {
                self.element(at, s);
                self.edge(at, END);
                None
            }
            "expression_statement"
                if statements(s)
                    .first()
                    .is_some_and(|e| e.kind() == "throw_expression") =>
            {
                self.element(at, s);
                self.edge(at, END);
                None
            }
            "goto_statement" | "named_label_statement" => {
                self.failed = true;
                None
            }
            "function_definition"
            | "class_declaration"
            | "interface_declaration"
            | "trait_declaration"
            | "enum_declaration"
            | "empty_statement"
            | "text_interpolation"
            | "text"
            | "php_tag" => Some(at),
            _ => {
                self.element(at, s);
                Some(at)
            }
        }
    }

    /// Where the branches of a conditional join, if any runs to its end.
    fn join(&mut self, exits: Vec<usize>) -> Option<usize> {
        if exits.is_empty() {
            return None;
        }
        let j = self.block();
        for e in exits {
            self.edge(e, j);
        }
        Some(j)
    }

    /// A branch's body, from a new block reached from `from`.
    fn branch(&mut self, from: usize, body: Option<Node<'t>>) -> Option<usize> {
        let b = self.block();
        self.edge(from, b);
        match body {
            Some(body) => self.statement(body, b),
            None => Some(b),
        }
    }

    fn if_statement(&mut self, s: Node<'t>, at: usize) -> Option<usize> {
        if let Some(c) = s.child_by_field_name("condition") {
            self.element(at, c);
        }
        let mut exits: Vec<usize> = self
            .branch(at, s.child_by_field_name("body"))
            .into_iter()
            .collect();
        let mut from = at;
        let mut has_else = false;
        let mut c = s.walk();
        let alternatives: Vec<Node> = s.children_by_field_name("alternative", &mut c).collect();
        for alt in alternatives {
            if alt.kind() == "else_if_clause" {
                let cond = self.block();
                self.edge(from, cond);
                if let Some(c) = alt.child_by_field_name("condition") {
                    self.element(cond, c);
                }
                exits.extend(self.branch(cond, alt.child_by_field_name("body")));
                from = cond;
            } else {
                has_else = true;
                exits.extend(self.branch(from, alt.child_by_field_name("body")));
            }
        }
        if !has_else {
            exits.push(from);
        }
        self.join(exits)
    }

    /// A loop's body, with `continue` going to `next` and `break` to
    /// `after`; its end goes to `next`.
    fn loop_body(&mut self, body: Option<Node<'t>>, start: usize, next: usize, after: usize) {
        self.jumps.push((next, after));
        let end = match body {
            Some(body) => self.statement(body, start),
            None => Some(start),
        };
        self.jumps.pop();
        if let Some(end) = end {
            self.edge(end, next);
        }
    }

    fn while_statement(&mut self, s: Node<'t>, at: usize) -> Option<usize> {
        let cond = self.block();
        self.edge(at, cond);
        if let Some(c) = s.child_by_field_name("condition") {
            self.element(cond, c);
        }
        let after = self.block();
        self.edge(cond, after);
        let body = self.block();
        self.edge(cond, body);
        self.loop_body(s.child_by_field_name("body"), body, cond, after);
        Some(after)
    }

    fn do_statement(&mut self, s: Node<'t>, at: usize) -> Option<usize> {
        let body = self.block();
        self.edge(at, body);
        let cond = self.block();
        let after = self.block();
        self.loop_body(s.child_by_field_name("body"), body, cond, after);
        if let Some(c) = s.child_by_field_name("condition") {
            self.element(cond, c);
        }
        self.edge(cond, body);
        self.edge(cond, after);
        Some(after)
    }

    fn for_statement(&mut self, s: Node<'t>, at: usize) -> Option<usize> {
        for e in s
            .child_by_field_name("initialize")
            .map(sequence)
            .unwrap_or_default()
        {
            self.element(at, e);
        }
        let cond = self.block();
        self.edge(at, cond);
        let condition = s.child_by_field_name("condition");
        for e in condition.map(sequence).unwrap_or_default() {
            self.element(cond, e);
        }
        let after = self.block();
        if condition.is_some() {
            self.edge(cond, after);
        }
        let update = self.block();
        for e in s
            .child_by_field_name("update")
            .map(sequence)
            .unwrap_or_default()
        {
            self.element(update, e);
        }
        self.edge(update, cond);
        let body = self.block();
        self.edge(cond, body);
        self.loop_body(s.child_by_field_name("body"), body, update, after);
        Some(after)
    }

    fn foreach_statement(&mut self, s: Node<'t>, at: usize) -> Option<usize> {
        if let Some(subject) = statements(s).first() {
            self.element(at, *subject);
        }
        let head = self.block();
        self.edge(at, head);
        self.foreach_header(head, s);
        let after = self.block();
        self.edge(head, after);
        let body = self.block();
        self.edge(head, body);
        self.loop_body(s.child_by_field_name("body"), body, head, after);
        Some(after)
    }

    fn switch_statement(&mut self, s: Node<'t>, at: usize) -> Option<usize> {
        if let Some(c) = s.child_by_field_name("condition") {
            self.element(at, c);
        }
        let clauses: Vec<Node> = s
            .child_by_field_name("body")
            .map(statements)
            .unwrap_or_default()
            .into_iter()
            .filter(|c| matches!(c.kind(), "case_statement" | "default_statement"))
            .collect();
        for value in clauses
            .iter()
            .filter_map(|c| c.child_by_field_name("value"))
        {
            self.element(at, value);
        }
        let after = self.block();
        self.jumps.push((after, after));
        let mut previous: Option<usize> = None;
        let mut has_default = false;
        for clause in clauses {
            has_default |= clause.kind() == "default_statement";
            let b = self.block();
            self.edge(at, b);
            if let Some(p) = previous {
                self.edge(p, b);
            }
            let value = clause.child_by_field_name("value");
            let body: Vec<Node> = statements(clause)
                .into_iter()
                .filter(|k| Some(*k) != value)
                .collect();
            previous = self.seq(body, b);
        }
        self.jumps.pop();
        if let Some(p) = previous {
            self.edge(p, after);
        }
        if !has_default {
            self.edge(at, after);
        }
        Some(after)
    }

    /// A `try`: each `catch` may start from anywhere in the body, so from
    /// its first block and its last.
    fn try_statement(&mut self, s: Node<'t>, at: usize) -> Option<usize> {
        let end = match s.child_by_field_name("body") {
            Some(body) => self.statement(body, at),
            None => Some(at),
        };
        let mut exits: Vec<usize> = end.into_iter().collect();
        let mut finally = None;
        for clause in statements(s) {
            match clause.kind() {
                "catch_clause" => {
                    let b = self.block();
                    self.edge(at, b);
                    if let Some(e) = end {
                        self.edge(e, b);
                    }
                    let caught = match clause.child_by_field_name("body") {
                        Some(body) => self.statement(body, b),
                        None => Some(b),
                    };
                    exits.extend(caught);
                }
                "finally_clause" => finally = Some(clause),
                _ => {}
            }
        }
        let Some(finally) = finally else {
            return self.join(exits);
        };
        let f = self.block();
        self.edge(at, f);
        for e in exits {
            self.edge(e, f);
        }
        match finally.child_by_field_name("body") {
            Some(body) => self.statement(body, f),
            None => Some(f),
        }
    }

    /// What an element does to each variable, in its own code: a closure's
    /// `use` reads what it captures, an arrow function what it names.
    fn usages(
        &mut self,
        element: Node<'t>,
        writes: &mut Vec<(String, Node<'t>)>,
    ) -> Vec<(String, Usage)> {
        let mut out: Vec<(String, Usage)> = Vec::new();
        // Each node with its parent, its parent's parent, and whether it's
        // in a call's argument: SonarQube counts a variable there as read
        // (the parameter may be a reference), whatever else it does.
        let mut stack = vec![(element, None::<Node>, None::<Node>, false)];
        while let Some((n, parent, grand, in_argument)) = stack.pop() {
            match n.kind() {
                "anonymous_function" => {
                    self.closure_use(n, &mut out);
                    continue;
                }
                "arrow_function" => {
                    for name in variable_names(n, self.src) {
                        add(&mut out, &name, READ);
                    }
                    continue;
                }
                "function_definition" | "class_declaration" | "anonymous_class" => continue,
                "variable_name" => {
                    if let Some(name) = variable(n, self.src) {
                        let mut usage = self.usage_of(n, parent, grand, name);
                        usage.read |= in_argument;
                        if usage.write && !writes.iter().any(|(w, _)| w == name) {
                            writes.push((name.to_string(), n));
                        }
                        add(&mut out, name, usage);
                    }
                    continue;
                }
                "function_call_expression" => self.compact(n, &mut out),
                _ => {}
            }
            let mut c = n.walk();
            let kids: Vec<Node> = n.named_children(&mut c).collect();
            let in_argument = in_argument || n.kind() == "argument";
            stack.extend(
                kids.into_iter()
                    .rev()
                    .map(|k| (k, Some(n), parent, in_argument)),
            );
        }
        out
    }

    /// A closure's `use` clause reads what it captures, by value or by
    /// reference (SonarQube doesn't take `use (&$x)` for a reference of
    /// the caller's `$x`).
    fn closure_use(&mut self, f: Node, out: &mut Vec<(String, Usage)>) {
        for clause in statements(f)
            .into_iter()
            .filter(|c| c.kind() == "anonymous_function_use_clause")
        {
            for name in variable_names(clause, self.src) {
                add(out, &name, READ);
            }
        }
    }

    /// `compact('a', 'b')` reads `$a` and `$b`.
    fn compact(&mut self, call: Node, out: &mut Vec<(String, Usage)>) {
        let is_compact = call.child_by_field_name("function").is_some_and(|f| {
            text_of(f, self.src)
                .trim_start_matches('\\')
                .eq_ignore_ascii_case("compact")
        });
        if !is_compact {
            return;
        }
        for arg in super::php::arguments(call) {
            match super::slang_rules::plain_string(arg, self.src) {
                Some(name) => add(out, name, READ),
                None => self.unresolved_compact = true,
            }
        }
    }

    /// How a variable occurrence is used, from its parent.
    fn usage_of(
        &mut self,
        n: Node,
        parent: Option<Node>,
        grand: Option<Node>,
        name: &str,
    ) -> Usage {
        let Some(parent) = parent else {
            return READ;
        };
        let is_left = parent.child_by_field_name("left") == Some(n);
        match parent.kind() {
            "assignment_expression" if is_left => WRITE,
            "augmented_assignment_expression" if is_left => READ_WRITE,
            "update_expression" => READ_WRITE,
            "reference_assignment_expression" => {
                self.shared.insert(name.to_string());
                if is_left { WRITE } else { READ }
            }
            "list_literal" => WRITE,
            "pair" if grand.is_some_and(|g| g.kind() == "list_literal") => WRITE,
            "by_ref" => {
                self.shared.insert(name.to_string());
                READ
            }
            "argument"
                if statements(parent)
                    .iter()
                    .any(|k| k.kind() == "reference_modifier") =>
            {
                self.shared.insert(name.to_string());
                READ
            }
            "static_variable_declaration" if parent.child_by_field_name("name") == Some(n) => {
                self.shared.insert(name.to_string());
                WRITE
            }
            "global_declaration" => {
                self.shared.insert(name.to_string());
                WRITE
            }
            _ => READ,
        }
    }
}

const READ: Usage = Usage {
    read: true,
    write: false,
};
const WRITE: Usage = Usage {
    read: false,
    write: true,
};
const READ_WRITE: Usage = Usage {
    read: true,
    write: true,
};

/// Adds a use of a variable to an element's, merged with its others.
fn add(out: &mut Vec<(String, Usage)>, name: &str, usage: Usage) {
    match out.iter_mut().find(|(v, _)| v == name) {
        Some((_, u)) => {
            u.read |= usage.read;
            u.write |= usage.write;
        }
        None => out.push((name.to_string(), usage)),
    }
}

/// A variable's name without its `$`; None for `$this`.
fn variable<'a>(v: Node, src: &'a [u8]) -> Option<&'a str> {
    (v.kind() == "variable_name")
        .then(|| text_of(v, src).trim_start_matches('$'))
        .filter(|name| *name != "this")
}

/// The names of the variables under a node.
fn variable_names(n: Node, src: &[u8]) -> Vec<String> {
    super::slang_rules::walk(n)
        .into_iter()
        .filter_map(|v| variable(v, src))
        .map(str::to_string)
        .collect()
}

/// The expressions of a `for` clause: `$i = 0, $j = 0` is two.
pub(super) fn sequence(n: Node) -> Vec<Node> {
    let mut out = Vec::new();
    let mut stack = vec![n];
    while let Some(x) = stack.pop() {
        if x.kind() == "sequence_expression" {
            let mut kids = statements(x);
            kids.reverse();
            stack.extend(kids);
        } else {
            out.push(x);
        }
    }
    out
}

/// A function's parameters, by name, with whether each is taken by
/// reference.
pub(super) fn parameter_names(f: Node, src: &[u8]) -> Vec<(String, bool)> {
    super::php_parity::parameters(f)
        .into_iter()
        .filter_map(|(name, p)| {
            let by_ref = statements(p)
                .iter()
                .any(|k| k.kind() == "reference_modifier");
            Some((variable(name, src)?.to_string(), by_ref))
        })
        .collect()
}
