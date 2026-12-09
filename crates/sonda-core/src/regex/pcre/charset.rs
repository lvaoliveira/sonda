//! The characters an element of a pattern can match, simplified the way
//! SonarQube's shared regex analysis simplifies them: exact for literal
//! characters, ranges, `.`, and ASCII `\d \w \s`; anything it can't model
//! (other escapes, `\R`, intersections) marks the set as holding unknown
//! characters, and POSIX classes add nothing.

use std::collections::BTreeMap;

use super::{Flags, Id, Kind, Regex};

const MAX: u32 = 0x10_FFFF;

/// From each key up to the next one, the code points belong to the element
/// in the value, or to none when it's `None`.
#[derive(Clone, Debug, Default)]
pub(crate) struct Charset {
    contents: BTreeMap<u32, Option<Id>>,
    unknown: bool,
}

impl Charset {
    /// The set a character-matching state stands for: a class element or `.`.
    pub(crate) fn of(re: &Regex, id: Id) -> Option<Charset> {
        let mut set = Charset::default();
        match re.kind(id) {
            Kind::Dot => set.add_dot(re, id),
            Kind::Character { .. }
            | Kind::Escaped { .. }
            | Kind::Class { .. }
            | Kind::Misc
            | Kind::Range { .. }
            | Kind::Union(_)
            | Kind::Intersection(_)
            | Kind::Posix => set.add(re, id),
            _ => return None,
        }
        Some(set)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.contents.is_empty() && !self.unknown
    }

    /// Adds a class element.
    pub(crate) fn add(&mut self, re: &Regex, id: Id) {
        let flags = re.trees[id].flags;
        match re.kind(id) {
            Kind::Character { code, .. } => self.add_folded(*code, *code, id, flags),
            Kind::Range { lo, hi } => {
                let code = |t: Id| match re.kind(t) {
                    Kind::Character { code, .. } => *code,
                    _ => 0,
                };
                self.add_folded(code(*lo), code(*hi), id, flags);
            }
            Kind::Misc | Kind::Intersection(_) => self.unknown = true,
            Kind::Union(items) => {
                for &item in items {
                    self.add(re, item);
                }
            }
            Kind::Class {
                negated: false,
                contents,
            } => self.add(re, *contents),
            Kind::Class {
                negated: true,
                contents,
            } => self.add_negated(re, id, *contents),
            Kind::Escaped { kind, property } => {
                if property.is_some() {
                    self.unknown = true;
                } else {
                    self.add_escape(*kind, id, flags);
                }
            }
            _ => {}
        }
    }

    fn add_negated(&mut self, re: &Regex, class: Id, contents: Id) {
        let mut inner = Charset::default();
        inner.add(re, contents);
        if inner.unknown {
            // Whatever it excludes is unknown, so nothing is known to be in it.
            self.unknown = true;
            self.contents = BTreeMap::new();
            return;
        }
        let mut last_in = false;
        if inner.contents.get(&0).copied().flatten().is_none() {
            self.contents.insert(0, Some(class));
            last_in = true;
        }
        for (&k, v) in &inner.contents {
            if v.is_none() {
                self.contents.insert(k, Some(class));
                last_in = true;
            } else if last_in {
                self.contents.insert(k, None);
                last_in = false;
            }
        }
    }

    fn add_escape(&mut self, kind: char, id: Id, flags: Flags) {
        let unicode = flags.has(Flags::UNICODE_CLASS);
        let Some(ranges) = escape_ranges(kind, unicode) else {
            self.unknown = true;
            return;
        };
        for (from, to) in ranges {
            self.add_folded(from, to, id, flags);
        }
        if unicode && matches!(kind, 'd' | 'D' | 'w' | 'W') {
            self.unknown = true;
        }
    }

    fn add_dot(&mut self, re: &Regex, id: Id) {
        let flags = re.trees[id].flags;
        let excluded: &[u32] = if flags.has(Flags::DOTALL) {
            &[]
        } else if flags.has(Flags::UNIX_LINES) {
            &[0x0a]
        } else {
            &[0x0a, 0x0d, 0x85, 0x2028, 0x2029]
        };
        let mut from = 0;
        for &c in excluded {
            let to = c - 1;
            if to > from {
                self.add_range(from, to, id);
            }
            from = c + 1;
        }
        self.add_range(from, MAX, id);
    }

    /// A range, and with case-insensitive matching its other-case letters.
    fn add_folded(&mut self, from: u32, to: u32, id: Id, flags: Flags) {
        self.add_range(from, to, id);
        if flags.has(Flags::CASE_INSENSITIVE) {
            self.add_other_case(from, to, id, (0x41, 0x5a), 0x61);
            if flags.has(Flags::UNICODE_CASE) {
                self.add_other_case(from, to, id, (0xc0, 0xde), 0xe0);
            }
        }
    }

    fn add_other_case(&mut self, from: u32, to: u32, id: Id, upper: (u32, u32), lower_start: u32) {
        let shift = lower_start - upper.0;
        let lower = (lower_start, upper.1 + shift);
        if from <= upper.1 && to >= upper.0 {
            self.add_range(from.max(upper.0) + shift, to.min(upper.1) + shift, id);
        }
        if from <= lower.1 && to >= lower.0 {
            self.add_range(from.max(lower.0) - shift, to.min(lower.1) - shift, id);
        }
    }

    fn floor(&self, key: u32) -> Option<(u32, Option<Id>)> {
        self.contents
            .range(..=key)
            .next_back()
            .map(|(k, v)| (*k, *v))
    }

    /// The keys in `(from, to]`.
    fn between(&self, from: u32, to: u32) -> impl Iterator<Item = (&u32, &Option<Id>)> {
        let range = (from < to).then_some(from + 1..=to);
        range.into_iter().flat_map(|r| self.contents.range(r))
    }

    pub(crate) fn add_range(&mut self, from: u32, to: u32, id: Id) {
        let old = self.floor(to);
        let old_end = old.and_then(|(k, _)| self.contents.range(k + 1..).next().map(|(k, _)| *k));
        self.contents.insert(from, Some(id));
        if from < to {
            for (_, v) in self.contents.range_mut(from + 1..=to) {
                if v.is_none() {
                    *v = Some(id);
                }
            }
        }
        let next = to + 1;
        if next <= MAX {
            match old {
                Some((_, Some(old_id))) if old_end.is_none_or(|e| e > next) => {
                    self.contents.insert(next, Some(old_id));
                }
                _ => {
                    self.contents.entry(next).or_insert(None);
                }
            }
        }
    }

    fn has_entry_between(&self, from: u32, to: u32) -> bool {
        self.floor(from).is_some_and(|(_, v)| v.is_some())
            || self.between(from, to).next().is_some()
    }

    pub(crate) fn intersects(&self, that: &Charset, default: bool) -> bool {
        if default && ((self.unknown && !that.is_empty()) || (!self.is_empty() && that.unknown)) {
            return true;
        }
        !self.find_intersections(that, true).is_empty()
    }

    /// The elements of `that` which share characters with this set.
    pub(crate) fn find_intersections(&self, that: &Charset, first_only: bool) -> Vec<Id> {
        let entries: Vec<(u32, Option<Id>)> = that.contents.iter().map(|(k, v)| (*k, *v)).collect();
        let mut found = Vec::new();
        let Some(&last) = entries.last() else {
            return found;
        };
        for w in entries.windows(2) {
            let (key, value) = w[0];
            let to = if w[1].1.is_none() { w[1].0 - 1 } else { w[1].0 };
            if let Some(v) = value
                && self.has_entry_between(key, to)
            {
                found.push(v);
                if first_only {
                    return found;
                }
            }
        }
        if let Some(v) = last.1
            && self.has_entry_between(last.0, MAX)
        {
            found.push(v);
        }
        found
    }

    pub(crate) fn superset_of(&self, that: &Charset, default: bool) -> bool {
        if (self.is_empty() && !that.is_empty()) || (that.unknown && !default) {
            return false;
        }
        let entries: Vec<(u32, Option<Id>)> = that.contents.iter().map(|(k, v)| (*k, *v)).collect();
        let Some(&last) = entries.last() else {
            return true;
        };
        for w in entries.windows(2) {
            if self.misses(w[0], w[1]) {
                return false;
            }
        }
        if last.1.is_none() {
            return true;
        }
        self.contents
            .iter()
            .next_back()
            .is_some_and(|(k, v)| v.is_some() && *k <= last.0)
    }

    /// Whether this set misses some of `that`'s characters from `entry` up
    /// to `next`.
    fn misses(&self, entry: (u32, Option<Id>), next: (u32, Option<Id>)) -> bool {
        if entry.1.is_none() {
            return false;
        }
        if self.floor(entry.0).is_none_or(|(_, v)| v.is_none()) {
            return true;
        }
        let to = if next.1.is_none() { next.0 - 1 } else { next.0 };
        self.between(entry.0, to).any(|(_, v)| v.is_none())
    }
}

/// The ranges `\d`, `\w`, `\s` and their negations stand for, the ASCII
/// ones or, under the `u` modifier, the known part of the Unicode ones;
/// none for the other escapes.
fn escape_ranges(kind: char, unicode: bool) -> Option<Vec<(u32, u32)>> {
    let upper = |unicode_end: u32| if unicode { unicode_end } else { MAX };
    Some(match kind {
        'd' => vec![(0x30, 0x39)],
        'D' => vec![(0, 0x2f), (0x3a, upper(0xff))],
        'w' => vec![(0x30, 0x39), (0x41, 0x5a), (0x5f, 0x5f), (0x61, 0x7a)],
        'W' => vec![
            (0, 0x2f),
            (0x3a, 0x40),
            (0x5b, 0x5e),
            (0x60, 0x60),
            (0x7b, upper(0xb4)),
        ],
        's' if unicode => vec![
            (0x09, 0x0d),
            (0x20, 0x20),
            (0x85, 0x85),
            (0xa0, 0xa0),
            (0x1680, 0x1680),
            (0x2000, 0x200a),
            (0x2028, 0x2029),
            (0x202f, 0x202f),
            (0x205f, 0x205f),
            (0x3000, 0x3000),
        ],
        's' => vec![(0x09, 0x0d), (0x20, 0x20)],
        'S' if unicode => vec![
            (0, 0x08),
            (0x0e, 0x1f),
            (0x21, 0x84),
            (0x86, 0x9f),
            (0xa1, 0x167f),
            (0x1681, 0x1fff),
            (0x200b, 0x2027),
            (0x202a, 0x202e),
            (0x2030, 0x205e),
            (0x2060, 0x2fff),
            (0x3001, MAX),
        ],
        'S' => vec![(0, 0x08), (0x0e, 0x1f), (0x21, MAX)],
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::super::{Flags, Outcome, parse};
    use super::*;

    fn class(p: &str, flags: &str) -> (Regex, Charset) {
        let Outcome::Parsed(re) = parse(p, false, super::super::modifier_flags(flags)) else {
            panic!("{p}");
        };
        let set = Charset::of(&re, re.root).expect("a class element");
        (re, set)
    }

    #[test]
    fn supersets_and_intersections() {
        let (_, word) = class(r"\w", "");
        let (_, digit) = class(r"\d", "");
        let (_, five) = class("5", "");
        let (_, dot) = class(".", "");
        let (_, newline) = class(r"\n", "");
        let (_, not_a) = class("[^a]", "");
        let (_, a) = class("a", "");
        let (_, upper_a) = class("A", "i");
        assert!(word.superset_of(&digit, false));
        assert!(!digit.superset_of(&word, false));
        assert!(digit.superset_of(&five, false));
        assert!(dot.superset_of(&five, false));
        assert!(!dot.superset_of(&newline, false));
        assert!(!not_a.intersects(&a, false));
        assert!(not_a.intersects(&five, false));
        assert!(upper_a.superset_of(&a, false));
        assert!(!digit.intersects(&a, false));
        let _ = Flags::default();
    }

    #[test]
    fn unknown_characters_follow_the_default() {
        let (_, h) = class(r"\h", "");
        let (_, a) = class("a", "");
        assert!(h.intersects(&a, true));
        assert!(!h.intersects(&a, false));
        assert!(!a.superset_of(&h, false));
    }
}
