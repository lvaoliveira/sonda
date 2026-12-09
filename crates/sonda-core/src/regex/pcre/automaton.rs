//! A parsed pattern as the automaton SonarQube's shared regex analysis
//! walks: each tree is a state, linked to what follows it, plus the
//! helper states that end repetitions, groups, conditionals and
//! lookarounds. On top of it, the checks the PHP rules share: whether one
//! sub-automaton matches everything another does, whether two can match
//! the same input, and what is reachable without consuming input.
//!
//! The checks recurse along the automaton; past `MAX_RECURSION` steps they
//! give their neutral answer instead of risking the stack.

use std::collections::{HashMap, HashSet};

use super::charset::Charset;
use super::{Boundary, Flags, Id, Kind, Modifier, Quantifier, Regex, Span};

const MAX_CACHE: usize = 5_000;
const MAX_RECURSION: usize = 2_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum State {
    Tree(Id),
    /// After a repetition's element: on to what follows the repetition.
    EndRepetition(Id),
    /// Where a repetition loops or a conditional picks its branch.
    Branch(usize),
    EndCapture(Id),
    EndConditional(Id),
    EndLook(Id),
    /// Into a negative lookaround's element.
    Negation(Id),
    /// Into a lookbehind's element.
    StartBehind(Id),
    Start,
    Final,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Transition {
    Epsilon,
    Character,
    BackReference,
    LookBacktracking,
    Negation,
}

pub(crate) struct Automaton<'r> {
    pub(crate) re: &'r Regex,
    cont: Vec<Option<State>>,
    /// What follows each repetition.
    rep_next: HashMap<Id, State>,
    /// Each branch's parent tree and its successors.
    branches: Vec<(Id, Vec<State>)>,
}

fn flip(q: &Quantifier, first: State, second: State) -> Vec<State> {
    if q.modifier == Modifier::Reluctant {
        vec![second, first]
    } else {
        vec![first, second]
    }
}

impl<'r> Automaton<'r> {
    pub(crate) fn new(re: &'r Regex) -> Automaton<'r> {
        let mut a = Automaton {
            re,
            cont: vec![None; re.trees.len()],
            rep_next: HashMap::new(),
            branches: Vec::new(),
        };
        a.link(re.root, State::Final);
        a
    }

    fn branch(&mut self, parent: Id, next: Vec<State>) -> State {
        self.branches.push((parent, next));
        State::Branch(self.branches.len() - 1)
    }

    fn link(&mut self, id: Id, c: State) {
        let re = self.re;
        self.cont[id] = Some(c);
        match re.kind(id) {
            Kind::Sequence(items) => {
                for w in items.windows(2) {
                    self.link(w[0], State::Tree(w[1]));
                }
                if let Some(&last) = items.last() {
                    self.link(last, c);
                }
            }
            Kind::Disjunction { alternatives, .. } => {
                for &alt in alternatives {
                    self.link(alt, c);
                }
            }
            Kind::Repetition {
                element,
                quantifier,
            } => {
                let end = State::EndRepetition(id);
                self.rep_next.insert(id, c);
                self.cont[id] = Some(end);
                if quantifier.max == Some(1) {
                    self.link(*element, end);
                } else if quantifier.min >= 1 {
                    let b = self.branch(id, flip(quantifier, State::Tree(id), end));
                    self.link(*element, b);
                } else {
                    self.link(*element, State::Tree(id));
                }
            }
            Kind::Capturing { element, .. } => self.link(*element, State::EndCapture(id)),
            Kind::Look { element, .. } => self.link(*element, State::EndLook(id)),
            Kind::NonCapturing {
                element: Some(element),
                ..
            }
            | Kind::Atomic(element) => self.link(*element, c),
            Kind::Conditional { condition, yes, no } => {
                self.link(*yes, State::EndConditional(id));
                if let Some(no) = no {
                    self.link(*no, State::EndConditional(id));
                }
                let b = self.branch(id, vec![State::Tree(*yes), no.map_or(c, State::Tree)]);
                self.link(*condition, b);
            }
            _ => {}
        }
    }

    fn cont_of(&self, id: Id) -> State {
        self.cont[id].unwrap_or(State::Final)
    }

    /// Where a lookaround leads into its element.
    fn look_inner(&self, look: Id) -> State {
        match self.re.kind(look) {
            Kind::Look { behind: true, .. } => State::StartBehind(look),
            _ => self.negation_inner(look),
        }
    }

    /// A lookaround's element, behind a negation when it's negative.
    fn negation_inner(&self, look: Id) -> State {
        match self.re.kind(look) {
            Kind::Look { negative: true, .. } => State::Negation(look),
            Kind::Look { element, .. } => State::Tree(*element),
            _ => State::Final,
        }
    }

    fn look_element(&self, look: Id) -> State {
        match self.re.kind(look) {
            Kind::Look { element, .. } => State::Tree(*element),
            _ => State::Final,
        }
    }

    pub(crate) fn tree(&self, s: State) -> Option<Id> {
        match s {
            State::Tree(id) => Some(id),
            _ => None,
        }
    }

    pub(crate) fn continuation(&self, s: State) -> Option<State> {
        Some(match s {
            State::Tree(id) => self.cont[id]?,
            State::EndRepetition(rep) => *self.rep_next.get(&rep)?,
            State::Branch(i) => self.cont_of(self.branches[i].0),
            State::EndCapture(g) | State::EndConditional(g) | State::EndLook(g) => self.cont_of(g),
            State::Negation(look) => self.look_element(look),
            State::StartBehind(look) => self.negation_inner(look),
            State::Start => State::Tree(self.re.root),
            State::Final => return None,
        })
    }

    pub(crate) fn successors(&self, s: State) -> Vec<State> {
        let State::Tree(id) = s else {
            return match s {
                State::Branch(i) => self.branches[i].1.clone(),
                State::Final => Vec::new(),
                _ => self.continuation(s).into_iter().collect(),
            };
        };
        let cont = self.cont_of(id);
        match self.re.kind(id) {
            Kind::Sequence(items) => vec![items.first().map_or(cont, |&i| State::Tree(i))],
            Kind::Disjunction { alternatives, .. } => {
                alternatives.iter().map(|&a| State::Tree(a)).collect()
            }
            Kind::Repetition {
                element,
                quantifier,
            } => {
                if quantifier.min > 0 {
                    vec![State::Tree(*element)]
                } else if quantifier.max == Some(0) {
                    vec![cont]
                } else {
                    flip(quantifier, State::Tree(*element), cont)
                }
            }
            Kind::Capturing { element, .. } | Kind::Atomic(element) => vec![State::Tree(*element)],
            Kind::NonCapturing { element, .. } => vec![element.map_or(cont, State::Tree)],
            Kind::Look { .. } => vec![self.look_inner(id), cont],
            _ => vec![cont],
        }
    }

    pub(crate) fn transition(&self, s: State) -> Transition {
        match s {
            State::Tree(id) => match self.re.kind(id) {
                Kind::Character { .. }
                | Kind::Dot
                | Kind::Escaped { .. }
                | Kind::Class { .. }
                | Kind::Misc => Transition::Character,
                Kind::Backref { .. } => Transition::BackReference,
                _ => Transition::Epsilon,
            },
            State::EndLook(look) => match self.re.kind(look) {
                Kind::Look { behind: true, .. } => Transition::Epsilon,
                _ => Transition::LookBacktracking,
            },
            State::Negation(_) => Transition::Negation,
            State::StartBehind(_) => Transition::LookBacktracking,
            _ => Transition::Epsilon,
        }
    }

    fn is_kind(&self, s: State, f: impl Fn(&Kind) -> bool) -> bool {
        self.tree(s).is_some_and(|id| f(self.re.kind(id)))
    }

    fn is_look(&self, s: State) -> bool {
        self.is_kind(s, |k| matches!(k, Kind::Look { .. }))
    }

    fn is_boundary(&self, s: State) -> bool {
        self.is_kind(s, |k| matches!(k, Kind::Boundary(_)))
    }

    pub(crate) fn is_end_boundary(&self, s: State) -> bool {
        self.is_kind(s, |k| {
            matches!(
                k,
                Kind::Boundary(Boundary::LineEnd | Boundary::InputEnd | Boundary::InputEndFinal)
            )
        })
    }

    // ---- reachability without consuming input

    /// A `\n`-like escape, or `.` under DOTALL, after a `$` or `\Z` already
    /// passed: those boundaries leave a final line break to match.
    fn line_break_after_end(&self, visited: &HashSet<State>, s: State) -> bool {
        let consumes_break = self.tree(s).is_some_and(|id| match self.re.kind(id) {
            Kind::Character { escape, .. } => *escape,
            Kind::Dot => self.re.trees[id].flags.has(Flags::DOTALL),
            _ => false,
        });
        consumes_break
            && visited.iter().any(|&v| {
                self.is_kind(v, |k| {
                    matches!(
                        k,
                        Kind::Boundary(Boundary::InputEndFinal | Boundary::LineEnd)
                    )
                })
            })
    }

    /// Whether `goal` follows `start` with no input in between.
    pub(crate) fn reaches_without_input(
        &self,
        start: State,
        goal: State,
        stop_at_boundaries: bool,
    ) -> bool {
        self.without_input(start, goal, stop_at_boundaries, &mut HashSet::new(), 0)
    }

    /// The same, from a start state leading straight to `first`.
    pub(crate) fn reaches_without_input_through(&self, first: State, goal: State) -> bool {
        self.without_input_next(&[first], goal, false, &mut HashSet::new(), 0)
    }

    fn without_input(
        &self,
        start: State,
        goal: State,
        stop: bool,
        visited: &mut HashSet<State>,
        depth: usize,
    ) -> bool {
        if start == goal {
            return true;
        }
        if visited.contains(&start) || (stop && self.is_boundary(start)) || depth > MAX_RECURSION {
            return false;
        }
        visited.insert(start);
        self.without_input_next(&self.successors(start), goal, stop, visited, depth)
    }

    fn without_input_next(
        &self,
        next: &[State],
        goal: State,
        stop: bool,
        visited: &mut HashSet<State>,
        depth: usize,
    ) -> bool {
        next.iter().any(|&s| {
            let t = self.transition(s);
            (matches!(s, State::EndLook(_)) && s == goal)
                || ((t == Transition::Epsilon
                    || t == Transition::Negation
                    || self.line_break_after_end(visited, s))
                    && self.without_input(s, goal, stop, visited, depth + 1))
        })
    }

    /// Whether every path from `start` hits an end boundary before the end.
    pub(crate) fn is_anchored_at_end(&self, start: State) -> bool {
        self.anchored(start, &mut HashSet::new(), 0)
    }

    fn anchored(&self, start: State, visited: &mut HashSet<State>, depth: usize) -> bool {
        if self.is_end_boundary(start) {
            return true;
        }
        if start == State::Final || depth > MAX_RECURSION {
            return false;
        }
        visited.insert(start);
        for s in self.successors(start) {
            if !visited.contains(&s) && !self.anchored(s, visited, depth + 1) {
                return false;
            }
        }
        true
    }

    /// Whether nothing after `start` can consume input.
    pub(crate) fn only_matches_empty_suffix(&self, start: State) -> bool {
        self.empty_suffix(start, &mut HashSet::new(), 0)
    }

    fn empty_suffix(&self, start: State, visited: &mut HashSet<State>, depth: usize) -> bool {
        if start == State::Final || visited.contains(&start) {
            return true;
        }
        if depth > MAX_RECURSION {
            return false;
        }
        visited.insert(start);
        if self.is_look(start) {
            let next = self.continuation(start).unwrap_or(State::Final);
            return self.empty_suffix(next, visited, depth + 1);
        }
        if self.transition(start) != Transition::Epsilon {
            return false;
        }
        self.successors(start)
            .into_iter()
            .all(|s| self.empty_suffix(s, visited, depth + 1))
    }
}

/// Reachability with a cache, which SonarQube keeps per finder and pattern.
pub(crate) struct Reach<'a, 'r> {
    a: &'a Automaton<'r>,
    default: bool,
    cache: HashMap<(State, State), bool>,
}

impl<'a, 'r> Reach<'a, 'r> {
    pub(crate) fn new(a: &'a Automaton<'r>, default: bool) -> Reach<'a, 'r> {
        Reach {
            a,
            default,
            cache: HashMap::new(),
        }
    }

    pub(crate) fn can_reach(&mut self, start: State, goal: State) -> bool {
        self.reach(start, goal, 0)
    }

    fn reach(&mut self, start: State, goal: State, depth: usize) -> bool {
        if start == goal {
            return true;
        }
        if let Some(&v) = self.cache.get(&(start, goal)) {
            return v;
        }
        if self.cache.len() >= MAX_CACHE || depth > MAX_RECURSION {
            return self.default;
        }
        self.cache.insert((start, goal), false);
        let result = self
            .a
            .successors(start)
            .into_iter()
            .any(|s| self.reach(s, goal, depth + 1));
        self.cache.insert((start, goal), result);
        result
    }

    /// Whether `goal` can follow `start` after some input.
    pub(crate) fn with_input(&mut self, start: State, goal: State) -> bool {
        self.with_input_from(start, goal, &mut HashSet::new(), 0)
    }

    fn with_input_from(
        &mut self,
        start: State,
        goal: State,
        visited: &mut HashSet<State>,
        depth: usize,
    ) -> bool {
        if start == goal || visited.contains(&start) || depth > MAX_RECURSION {
            return false;
        }
        visited.insert(start);
        if self.a.is_look(start) {
            let next = self.a.continuation(start).unwrap_or(State::Final);
            return self.with_input_from(next, goal, visited, depth + 1);
        }
        for s in self.a.successors(start) {
            let consumes = self.a.transition(s) == Transition::Character;
            if (consumes && !self.a.line_break_after_end(visited, s) && self.can_reach(s, goal))
                || (!consumes && self.with_input_from(s, goal, visited, depth + 1))
            {
                return true;
            }
        }
        false
    }
}

/// A part of the automaton: from `start` up to `end`, skipping trees inside
/// `excluded`; with `allow_prefix`, it may stop matching early.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Sub {
    pub(crate) start: State,
    pub(crate) end: State,
    pub(crate) excluded: Option<Span>,
    pub(crate) allow_prefix: bool,
}

impl Sub {
    pub(crate) fn new(start: State, end: State, allow_prefix: bool) -> Sub {
        Sub {
            start,
            end,
            excluded: None,
            allow_prefix,
        }
    }

    fn at_end(self) -> bool {
        self.start == self.end
    }
}

/// Whether everything `sub` matches, `sup` matches too.
pub(crate) fn superset_of(a: &Automaton, sup: Sub, sub: Sub, default: bool) -> bool {
    Checker::new(a, true, default).check(sup, sub, false, 0)
}

/// Whether some input matches both.
pub(crate) fn intersects(a: &Automaton, s1: Sub, s2: Sub, default: bool) -> bool {
    Checker::new(a, false, default).check(s1, s2, false, 0)
}

struct Checker<'a, 'r> {
    a: &'a Automaton<'r>,
    superset: bool,
    default: bool,
    cache: HashMap<(Sub, Sub, bool), bool>,
}

impl<'a, 'r> Checker<'a, 'r> {
    fn new(a: &'a Automaton<'r>, superset: bool, default: bool) -> Checker<'a, 'r> {
        Checker {
            a,
            superset,
            default,
            cache: HashMap::new(),
        }
    }

    fn neutral(&self) -> bool {
        self.superset && self.default
    }

    /// Lookarounds, negations, back-references, boundaries, and bounded
    /// repetitions past one aren't modeled.
    fn unsupported(&self, s: Sub) -> bool {
        if s.at_end() {
            return false;
        }
        let t = self.a.transition(s.start);
        matches!(
            t,
            Transition::LookBacktracking | Transition::Negation | Transition::BackReference
        ) || self.a.is_look(s.start)
            || self.a.is_boundary(s.start)
            || self.a.is_kind(s.start, |k| {
                matches!(k, Kind::Repetition { quantifier, .. } if quantifier.max.is_some_and(|m| m > 1))
            })
    }

    fn subs(&self, s: Sub) -> Vec<Sub> {
        self.a
            .successors(s.start)
            .into_iter()
            .filter(|&n| {
                self.a.tree(n).is_none_or(|id| {
                    !s.excluded
                        .is_some_and(|e| e.contains(self.a.re.trees[id].span))
                })
            })
            .map(|n| Sub { start: n, ..s })
            .collect()
    }

    fn check(&mut self, s1: Sub, s2: Sub, consumed: bool, depth: usize) -> bool {
        if self.unsupported(s1) || self.unsupported(s2) {
            return self.default;
        }
        let key = (s1, s2, consumed);
        if let Some(&v) = self.cache.get(&key) {
            return v;
        }
        if self.cache.len() >= MAX_CACHE || depth > MAX_RECURSION {
            return self.neutral();
        }
        self.cache.insert(key, self.neutral());
        let v = self.step(s1, s2, consumed, depth);
        self.cache.insert(key, v);
        v
    }

    /// The answer for a pair not in the cache: by the transitions into
    /// their starts.
    fn step(&mut self, s1: Sub, s2: Sub, consumed: bool, depth: usize) -> bool {
        let answer = consumed || self.default;
        let t1 = self.a.transition(s1.start);
        let t2 = self.a.transition(s2.start);
        if s1.at_end() && s2.at_end() {
            answer
        } else if s1.at_end() && t2 != Transition::Epsilon {
            s2.allow_prefix && answer
        } else if s2.at_end() && t1 != Transition::Epsilon {
            s1.allow_prefix && answer
        } else if t2 == Transition::Epsilon && !s2.at_end() {
            self.through_second(s1, s2, consumed, depth)
        } else if t1 == Transition::Epsilon {
            let next = self.subs(s1);
            next.into_iter()
                .any(|n| self.check(n, s2, consumed, depth + 1))
        } else {
            self.both(s1, s2, depth)
        }
    }

    /// Past an epsilon step of the second: every way on for a superset,
    /// any for an intersection.
    fn through_second(&mut self, s1: Sub, s2: Sub, consumed: bool, depth: usize) -> bool {
        let next = self.subs(s2);
        if self.superset {
            next.into_iter()
                .all(|n| self.check(s1, n, consumed, depth + 1))
        } else {
            next.into_iter()
                .any(|n| self.check(s1, n, consumed, depth + 1))
        }
    }

    fn both(&mut self, s1: Sub, s2: Sub, depth: usize) -> bool {
        let re = self.a.re;
        let charset = |s: State| self.a.tree(s).and_then(|id| Charset::of(re, id));
        let (Some(c1), Some(c2)) = (charset(s1.start), charset(s2.start)) else {
            return self.default;
        };
        let (next1, next2) = (self.subs(s1), self.subs(s2));
        if self.superset {
            c1.superset_of(&c2, self.default)
                && next2
                    .iter()
                    .all(|&n2| next1.iter().any(|&n1| self.check(n1, n2, true, depth + 1)))
        } else {
            c1.intersects(&c2, self.default)
                && next1
                    .iter()
                    .any(|&n1| next2.iter().any(|&n2| self.check(n1, n2, true, depth + 1)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Outcome, modifier_flags, parse};
    use super::*;

    fn regex(p: &str) -> Regex {
        match parse(p, false, modifier_flags("")) {
            Outcome::Parsed(re) => re,
            _ => panic!("{p}"),
        }
    }

    fn alternatives(re: &Regex) -> Vec<Id> {
        match re.kind(re.root) {
            Kind::Disjunction { alternatives, .. } => alternatives.clone(),
            _ => panic!("not a disjunction"),
        }
    }

    fn redundant(p: &str) -> bool {
        let re = regex(p);
        let a = Automaton::new(&re);
        let alts = alternatives(&re);
        let sub = |id: Id| Sub::new(State::Tree(id), a.cont_of(id), false);
        superset_of(&a, sub(alts[0]), sub(alts[1]), false)
            || superset_of(&a, sub(alts[1]), sub(alts[0]), false)
    }

    #[test]
    fn superset_alternatives() {
        assert!(redundant(".|a"));
        assert!(redundant(r"\d|5"));
        assert!(redundant("a|[ab]"));
        assert!(redundant("ab|a+b"));
        assert!(!redundant("a|b"));
        assert!(!redundant("ab|a"));
        assert!(!redundant(r"\n|."));
    }

    #[test]
    fn lookahead_intersection() {
        let re = regex("(?=a)b");
        let a = Automaton::new(&re);
        let Kind::Sequence(items) = re.kind(re.root) else {
            panic!()
        };
        let Kind::Look { element, .. } = re.kind(items[0]) else {
            panic!()
        };
        let look = Sub::new(State::Tree(*element), a.cont_of(*element), true);
        let rest = Sub::new(a.cont_of(items[0]), State::Final, true);
        assert!(!intersects(&a, look, rest, true));
    }

    #[test]
    fn reachability() {
        let re = regex("a$b");
        let a = Automaton::new(&re);
        let Kind::Sequence(items) = re.kind(re.root) else {
            panic!()
        };
        assert!(!a.reaches_without_input(State::Tree(items[1]), State::Final, false));
        assert!(a.is_anchored_at_end(State::Tree(items[0])));
        let re = regex("a*?");
        let a = Automaton::new(&re);
        assert!(a.only_matches_empty_suffix(a.cont_of(re.root)));
        let mut reach = Reach::new(&a, false);
        assert!(reach.can_reach(State::Start, State::Final));
    }
}
