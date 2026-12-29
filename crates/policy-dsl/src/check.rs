//! Finds out what names mean, and whether a rule lets untrusted input reach
//! something without saying so.

use crate::Diagnostic;
use crate::ir::{Condition, Policy, Rule};
use crate::syntax::{self, Expr, Item, Verb, Word};
use crate::vocabulary::{FACTS, LISTS, OPERATIONS, ROLES, SINKS, STATES, SUBJECTS, TIERS};
use agent_os_contracts::{OperationKind, RiskTier};
use std::collections::HashMap;

/// Tests in one rule, with named conditions written out.
const MAX_COST: usize = 1000;
/// Cases tried for one rule and operation. Beyond, anything is held possible.
const MAX_CASES: usize = 10_000;

/// Checks a policy. There is none if any of the diagnostics is an error.
pub fn check(source: &str) -> (Option<Policy>, Vec<Diagnostic>) {
    let (items, mut found) = syntax::parse(source);
    let mut named: HashMap<&str, Named> = HashMap::new();
    let mut policy = Policy::default();
    for item in &items {
        match item {
            Item::Let { name, is } => {
                let taken = crate::vocabulary::explain(&name.text).is_some();
                if taken || named.contains_key(name.text.as_str()) {
                    found.push(Diagnostic::error(&name.at, format!("{name} is already taken")));
                }
                let means = resolve(is, &mut named, &mut found);
                let known = Named { cost: cost(&means), means, name, used: false };
                named.insert(&name.text, known);
            }
            Item::Rule(rule) => {
                if policy.rules.iter().any(|other| other.id == rule.name.text) {
                    let message = format!("there is another rule called {}", rule.name);
                    found.push(Diagnostic::error(&rule.name.at, message));
                }
                let when = match &rule.when {
                    Some(when) => resolve(when, &mut named, &mut found),
                    None => Condition::Constant(true),
                };
                if cost(&when) > MAX_COST {
                    let message = format!("this rule has more than {MAX_COST} tests");
                    found.push(Diagnostic::error(&rule.name.at, message));
                } else if !found.iter().any(|d| !d.is_warning) {
                    effects(rule, &when, &mut found);
                }
                policy.rules.push(Rule { id: rule.name.text.clone(), verb: rule.verb, when });
            }
        }
    }
    for unused in named.values().filter(|n| !n.used) {
        let message = format!("no rule uses {}", unused.name);
        let at = unused.name.at.clone();
        found.push(Diagnostic { at, message, is_warning: true });
    }
    found.sort_by_key(|d| d.at.start);
    let is_valid = found.iter().all(|d| d.is_warning);
    (is_valid.then_some(policy), found)
}

struct Named<'a> {
    name: &'a Word,
    means: Condition,
    cost: usize,
    used: bool,
}

fn cost(condition: &Condition) -> usize {
    match condition {
        Condition::Not(inner) => cost(inner),
        Condition::All(inner) | Condition::Any(inner) => inner.iter().map(cost).sum(),
        _ => 1,
    }
}

/// `one of` a table of words, or an error that lists them.
fn pick<T: Copy>(
    word: &Word,
    table: impl Iterator<Item = (&'static str, T)> + Clone,
    found: &mut Vec<Diagnostic>,
) -> Option<T> {
    let known = table.clone().find(|(name, _)| !word.quoted && *name == word.text);
    if known.is_none() {
        let names: Vec<_> = table.map(|(name, _)| name).collect();
        let message = format!("{word} is not one of {}", names.join(", "));
        found.push(Diagnostic::error(&word.at, message));
    }
    known.map(|(_, value)| value)
}

fn sinks() -> impl Iterator<Item = (&'static str, &'static [OperationKind])> + Clone {
    SINKS.iter().map(|(name, _, kinds)| (*name, *kinds))
}

/// What is wrong is reported and replaced by something harmless.
fn resolve(
    expr: &Expr,
    named: &mut HashMap<&str, Named>,
    found: &mut Vec<Diagnostic>,
) -> Condition {
    let quoted = |values: &[Word], found: &mut Vec<Diagnostic>| {
        for value in values.iter().filter(|v| !v.quoted) {
            found.push(Diagnostic::error(&value.at, format!("write \"{value}\", in quotes")));
        }
        values.iter().map(|v| v.text.clone()).collect::<Vec<_>>()
    };
    match expr {
        Expr::Name(name) => {
            if let Ok(value) = name.text.parse() {
                return Condition::Constant(value);
            }
            if let Some((fact, _)) = FACTS.iter().find(|(fact, _)| *fact == name.text) {
                return Condition::Fact(fact);
            }
            match named.get_mut(name.text.as_str()) {
                Some(known) => {
                    known.used = true;
                    // Written out, it could grow without end.
                    if known.cost <= MAX_COST {
                        return known.means.clone();
                    }
                    let message = format!("{name} has more than {MAX_COST} tests");
                    found.push(Diagnostic::error(&name.at, message));
                }
                None => found.push(Diagnostic::error(&name.at, unknown(name))),
            }
            Condition::Constant(false)
        }
        Expr::Is { subject, values } => match subject.text.as_str() {
            "tier" => Condition::Tier(
                values.iter().filter_map(|v| pick(v, TIERS.iter().copied(), found)).collect(),
            ),
            "operation" => {
                let kinds = OPERATIONS.iter().map(|(name, kind, _)| (*name, *kind));
                let picked = values.iter().filter_map(|v| pick(v, kinds.clone(), found));
                Condition::Operation(picked.collect())
            }
            "agent" => Condition::Agent(quoted(values, found)),
            "target" => Condition::Target(quoted(values, found)),
            role => {
                if let Some((_, fact, _)) = LISTS.iter().find(|(name, ..)| *name == role) {
                    for value in values.iter().filter(|v| v.quoted) {
                        if let Some(message) = never_listed(fact, &value.text) {
                            found.push(Diagnostic::error(&value.at, message));
                        }
                    }
                    return Condition::Listed(fact, quoted(values, found));
                }
                let Some((_, role, _)) = ROLES.iter().find(|(name, ..)| *name == role) else {
                    let message = if crate::vocabulary::explain(role).is_some() {
                        format!("{role} is true or false: leave out what follows")
                    } else {
                        unknown(subject)
                    };
                    found.push(Diagnostic::error(&subject.at, message));
                    return Condition::Constant(false);
                };
                let states = STATES.iter().map(|(name, state, _)| (*name, *state));
                let picked = values.iter().filter_map(|v| pick(v, states.clone(), found));
                let mut parts: Vec<_> = picked.map(|s| Condition::Part(*role, s)).collect();
                if parts.len() > 1 { Condition::Any(parts) } else { parts.pop().unwrap_or(NEVER) }
            }
        },
        Expr::Destinations { every, values } => {
            let values = quoted(values, found).iter().map(|v| v.to_ascii_lowercase()).collect();
            Condition::Destinations { every: *every, values }
        }
        Expr::Reaches(sink) => {
            Condition::Operation(pick(sink, sinks(), found).unwrap_or_default().to_vec())
        }
        Expr::Not(inner) => Condition::Not(Box::new(resolve(inner, named, found))),
        Expr::All(inner) => {
            Condition::All(inner.iter().map(|e| resolve(e, named, found)).collect())
        }
        Expr::Any(inner) => {
            Condition::Any(inner.iter().map(|e| resolve(e, named, found)).collect())
        }
    }
}

/// Why no action can have this value in the list `fact`. Such a rule would look
/// as if it protected something.
fn never_listed(fact: &str, value: &str) -> Option<String> {
    let normal = |path: &str| {
        path == "/"
            || path
                .strip_prefix('/')
                .is_some_and(|rest| rest.split('/').all(|step| !matches!(step, "" | "." | "..")))
    };
    let wrong = match fact {
        "ports" => value.parse::<u16>().ok().filter(|p| *p > 0 && p.to_string() == value).is_none(),
        "programs" => value.is_empty() || (value.starts_with('/') && !normal(value)),
        _ => !normal(value),
    };
    wrong.then(|| match fact {
        "ports" => format!("{value:?} is not a port"),
        _ => format!(
            "{value:?} is not a full path without `.`, `..`, double slashes or a slash at the end"
        ),
    })
}

const NEVER: Condition = Condition::Constant(false);

fn unknown(name: &Word) -> String {
    let shared = |known: &str| {
        let same = known.chars().zip(name.text.chars()).take_while(|(a, b)| a == b).count();
        same * 2 >= known.len().max(name.text.len())
    };
    let names = FACTS.iter().chain(&SUBJECTS).map(|(known, _)| *known);
    let names = names.chain(LISTS.iter().map(|(known, ..)| *known));
    let near = names.chain(ROLES.iter().map(|(known, ..)| *known)).find(|known| shared(known));
    let hint = near.map_or(String::new(), |known| format!("; did you mean {known}?"));
    format!("{name} is neither a fact nor a condition defined above{hint}")
}

/// Which sinks tainted input can reach through a rule that lets it pass, other
/// than after a person agreed.
pub(crate) fn tainted_sinks(when: &Condition) -> Vec<&'static str> {
    let reached = |kind: OperationKind| {
        let mut world = World { operation: Some(kind), ..World::default() };
        world.known.insert(Condition::Fact("influenced"), true);
        world.known.insert(Condition::Fact("approval_validated"), false);
        world.can_hold(when, &mut 0)
    };
    let kinds: Vec<_> = OPERATIONS.iter().map(|(_, k, _)| *k).filter(|k| reached(*k)).collect();
    sinks().filter(|(_, by)| by.iter().any(|k| kinds.contains(k))).map(|(name, _)| name).collect()
}

fn effects(rule: &syntax::Rule, when: &Condition, found: &mut Vec<Diagnostic>) {
    for sink in &rule.accepts {
        pick(sink, sinks(), found);
    }
    let mut warn = |at: &std::ops::Range<usize>, message: String| {
        found.push(Diagnostic { at: at.clone(), message, is_warning: true });
    };
    if !World::default().can_hold(when, &mut 0) {
        warn(&rule.name.at, format!("{} never matches anything", rule.name));
    }
    let reached = match rule.verb {
        Verb::Allow | Verb::Permit => tainted_sinks(when),
        Verb::Block | Verb::Guard | Verb::Confirm => Vec::new(),
    };
    for sink in rule.accepts.iter().filter(|s| !reached.contains(&s.text.as_str())) {
        warn(&sink.at, format!("tainted input cannot reach {sink} through this rule"));
    }
    let accepted = |sink: &str| rule.accepts.iter().any(|s| s.text == sink);
    let unsaid: Vec<_> = reached.into_iter().filter(|sink| !accepted(sink)).collect();
    if !unsaid.is_empty() {
        let message = format!(
            "{} lets untrusted input reach {sinks}. Add `not influenced` to its condition, \
             or say so with `accepts tainted {sinks}`",
            rule.name,
            sinks = unsaid.join(", ")
        );
        found.push(Diagnostic::error(&rule.name.at, message));
    }
}

/// What is assumed about an action while looking for one that matches.
#[derive(Clone, Default)]
struct World {
    tier: Option<RiskTier>,
    operation: Option<OperationKind>,
    known: HashMap<Condition, bool>,
}

impl World {
    /// `Err` is a test whose result is still open.
    fn value<'a>(&self, condition: &'a Condition) -> Result<bool, &'a Condition> {
        let among = |inner: &'a [Condition], decisive: bool| {
            let mut open = None;
            for part in inner {
                match self.value(part) {
                    Ok(value) if value == decisive => return Ok(decisive),
                    Ok(_) => {}
                    Err(test) => open = open.or(Some(test)),
                }
            }
            open.map_or(Ok(!decisive), Err)
        };
        match condition {
            Condition::Constant(value) => Ok(*value),
            Condition::Not(inner) => self.value(inner).map(|value| !value),
            Condition::All(inner) => among(inner, false),
            Condition::Any(inner) => among(inner, true),
            Condition::Tier(tiers) => self.tier.map(|t| tiers.contains(&t)).ok_or(condition),
            Condition::Operation(kinds) => {
                self.operation.map(|k| kinds.contains(&k)).ok_or(condition)
            }
            test => self.known.get(test).copied().ok_or(test),
        }
    }

    /// Tests are taken as independent of each other, so the answer can be yes
    /// where it should be no, but never the other way round.
    fn can_hold(&self, condition: &Condition, cases: &mut usize) -> bool {
        *cases += 1;
        if *cases > MAX_CASES {
            return true;
        }
        let test = match self.value(condition) {
            Ok(value) => return value,
            Err(test) => test,
        };
        let mut next = self.clone();
        match test {
            Condition::Tier(_) => TIERS.iter().any(|(_, tier)| {
                next.tier = Some(*tier);
                next.can_hold(condition, cases)
            }),
            Condition::Operation(_) => OPERATIONS.iter().any(|(_, kind, _)| {
                next.operation = Some(*kind);
                next.can_hold(condition, cases)
            }),
            test => [true, false].into_iter().any(|value| {
                next.known.insert(test.clone(), value);
                next.can_hold(condition, cases)
            }),
        }
    }
}
