//! Makes checked policies smaller. Every rule still matches exactly the same
//! actions, because the audit log names the rules that matched.

use crate::ir::{Condition, Policy, Rule};
use Condition::{All, Any, Constant, Not};

impl Policy {
    /// The same policy with fewer tests, and without rules that never match.
    pub fn optimized(&self) -> Self {
        let rules = self.rules.iter().map(|rule| Rule {
            id: rule.id.clone(),
            verb: rule.verb,
            when: simplify(rule.when.clone()),
        });
        Self { rules: rules.filter(|rule| rule.when != Constant(false)).collect() }
    }
}

/// Only uses what holds for every question, also for one that no gateway asks:
/// a tier need not be one of the three this language has a word for.
fn simplify(condition: Condition) -> Condition {
    match condition {
        Not(inner) => match simplify(*inner) {
            Constant(value) => Constant(!value),
            Not(inner) => *inner,
            other => Not(Box::new(other)),
        },
        All(parts) => join(parts, true),
        Any(parts) => join(parts, false),
        test => unique(test),
    }
}

/// Lists without repetition. Nothing is in an empty one.
fn unique(test: Condition) -> Condition {
    let same = match &test {
        Condition::Tier(_) | Condition::Operation(_) => merge(&test, &test, false),
        Condition::Agent(_) | Condition::Target(_) => merge(&test, &test, false),
        Condition::Destinations { every, .. } => merge(&test, &test, *every),
        Condition::Listed(..) => merge(&test, &test, false),
        _ => None,
    };
    same.unwrap_or(test)
}

/// `parts` joined with `and` if `all`, or else with `or`.
fn join(parts: Vec<Condition>, all: bool) -> Condition {
    let mut open: Vec<Condition> = Vec::new();
    // Parts to look at, the next one last, and whether they are simple already.
    // To do that again at every level would take for ever.
    let mut left: Vec<(Condition, bool)> = parts.into_iter().rev().map(|p| (p, false)).collect();
    while let Some((part, is_simple)) = left.pop() {
        let part = if is_simple { part } else { simplify(part) };
        // What was found before is settled for all that comes after it.
        let after = open.iter().fold(part.clone(), |part, known| assume(part, known, all));
        match if after == part { part } else { simplify(after) } {
            Constant(value) if value == all => {}
            Constant(value) => return Constant(value),
            All(inner) if all => left.extend(inner.into_iter().rev().map(|p| (p, true))),
            Any(inner) if !all => left.extend(inner.into_iter().rev().map(|p| (p, true))),
            part => {
                let merged = open
                    .iter()
                    .enumerate()
                    .find_map(|(index, other)| Some((index, merge(other, &part, all)?)));
                if let Some((index, merged)) = merged {
                    open.remove(index);
                    left.push((merged, true));
                    continue;
                }
                // And the other way round. What gets simpler is looked at again.
                let (changed, same): (Vec<_>, Vec<_>) = open
                    .into_iter()
                    .map(|other| (assume(other.clone(), &part, all), other))
                    .partition(|(after, before)| after != before);
                open = same.into_iter().map(|(_, before)| before).collect();
                open.push(part);
                left.extend(changed.into_iter().rev().map(|(after, _)| (after, false)));
            }
        }
    }
    match open.len() {
        0 => Constant(all),
        1 => open.remove(0),
        _ if all => All(open),
        _ => Any(open),
    }
}

/// `condition` where `known` is already known to be `value`.
fn assume(condition: Condition, known: &Condition, value: bool) -> Condition {
    if condition == *known {
        return Constant(value);
    }
    if let Not(inner) = known {
        if condition == **inner {
            return Constant(!value);
        }
    }
    let each = |parts: Vec<_>| parts.into_iter().map(|part| assume(part, known, value)).collect();
    match condition {
        Not(inner) => Not(Box::new(assume(*inner, known, value))),
        All(parts) => All(each(parts)),
        Any(parts) => Any(each(parts)),
        test => test,
    }
}

/// Two tests of the same thing as one, if there is one that says the same.
fn merge(one: &Condition, other: &Condition, all: bool) -> Option<Condition> {
    fn lists<T: Clone + PartialEq>(one: &[T], other: &[T], all: bool) -> Vec<T> {
        let mut out: Vec<T> = Vec::new();
        for value in one.iter().chain(other.iter().filter(|_| !all)) {
            if !out.contains(value) && (!all || other.contains(value)) {
                out.push(value.clone());
            }
        }
        out
    }
    let nothing_if_empty =
        |test: Condition, is_empty: bool| if is_empty { Constant(false) } else { test };
    macro_rules! same_kind {
        ($($kind:ident),*) => {
            match (one, other) {
                $((Condition::$kind(a), Condition::$kind(b)) => {
                    let values = lists(a, b, all);
                    let is_empty = values.is_empty();
                    Some(nothing_if_empty(Condition::$kind(values), is_empty))
                })*
                (
                    Condition::Destinations { every, values: a },
                    Condition::Destinations { every: same, values: b },
                ) if every == same && *every == all => {
                    let values = lists(a, b, all);
                    let is_empty = values.is_empty();
                    let every = *every;
                    Some(nothing_if_empty(Condition::Destinations { every, values }, is_empty))
                }
                (Condition::Listed(name, a), Condition::Listed(same, b)) if name == same && !all => {
                    Some(Condition::Listed(name, lists(a, b, all)))
                }
                _ => None,
            }
        };
    }
    same_kind!(Tier, Operation, Agent, Target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{check, compile};

    /// What is left of a condition, or nothing if it never holds.
    fn when(condition: &str) -> Option<Condition> {
        let source = format!("block r when {condition};");
        check(&source).0.unwrap().optimized().rules.pop().map(|rule| rule.when)
    }

    #[test]
    fn what_is_known_is_not_asked_again() {
        let same = [
            ("influenced and influenced", "influenced"),
            ("not (not influenced)", "influenced"),
            (
                "influenced and (sandboxed and (influenced and sandboxed))",
                "influenced and sandboxed",
            ),
            // Absorbed, and with one part already decided.
            ("influenced and (influenced or sandboxed)", "influenced"),
            ("(influenced or sandboxed) and influenced", "influenced"),
            ("influenced or (influenced and sandboxed)", "influenced"),
            ("influenced and (not influenced or sandboxed)", "influenced and sandboxed"),
            ("not influenced and (influenced or sandboxed)", "not influenced and sandboxed"),
            (
                "(influenced and sandboxed) and not (influenced and denylisted)",
                "influenced and sandboxed and not denylisted",
            ),
            // Several tests of one thing.
            ("tier in [low, high] and tier in [high, medium]", "tier is high"),
            ("tier is low or influenced or tier is high", "influenced or tier in [low, high]"),
            ("agent in [\"a\", \"a\"]", "agent is \"a\""),
            (
                "some destination in [\"a\"] or some destination in [\"b\"]",
                "some destination in [\"a\", \"b\"]",
            ),
            (
                "every destination in [\"a\", \"b\"] and every destination in [\"b\"]",
                "every destination in [\"b\"]",
            ),
            (
                "path is \"/a\" or program is \"/a\" or path in [\"/b\", \"/a\"]",
                "program is \"/a\" or path in [\"/a\", \"/b\"]",
            ),
            // These are not the same as one of them.
            ("path is \"/a\" and path is \"/b\"", "path is \"/a\" and path is \"/b\""),
            (
                "some destination in [\"a\"] and some destination in [\"b\"]",
                "some destination in [\"a\"] and some destination in [\"b\"]",
            ),
            // A tier that has no name here is possible.
            ("tier in [low, medium, high]", "tier in [low, medium, high]"),
        ];
        for (long, short) in same {
            let short = check(&format!("block r when {short};")).0.unwrap();
            assert_eq!(when(long).as_ref(), short.rules.first().map(|r| &r.when), "{long}");
        }
        for always in ["true", "influenced or not influenced", "influenced or true"] {
            assert_eq!(when(always), Some(Constant(true)), "{always}");
        }
        for never in [
            "false",
            "influenced and not influenced",
            "tier is low and tier is high",
            "influenced and (not influenced and sandboxed)",
            "agent is \"a\" and (agent is \"b\" or influenced) and not influenced",
        ] {
            assert_eq!(when(never), None, "{never}");
        }
        assert_eq!(compile("block r when false;").unwrap(), "");
    }

    #[test]
    fn the_largest_rule_does_not_take_long() {
        let tests = ["influenced", "sandboxed", "denylisted", "tier is low", "agent is \"a\""];
        let part = |n: usize| {
            let name = tests[n % 5];
            let other = tests[(n / 5) % 5];
            format!("(not {name} or {other} or target is \"{n}\")")
        };
        let source: Vec<_> = (0..330).map(part).collect();
        let started = std::time::Instant::now();
        when(&source.join(" and "));
        // Nested, this must not take twice as long per level.
        let deep = (0..24).fold("influenced".into(), |inner: String, n| {
            let sign = if n % 4 < 2 { "and" } else { "or" };
            format!("(sandboxed {sign} target is \"{n}\" {sign} {inner})")
        });
        when(&deep);
        assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
    }
}
