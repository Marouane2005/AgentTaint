//! What a checked policy means: resolved conditions, an interpreter to compare
//! backends with, and the Cedar backend.

use crate::syntax::Verb;
use crate::vocabulary::{FACTS, LISTS, OPERATIONS, ROLES};
use agent_os_contracts::{OperationKind, RiskTier, SpanRole};
use serde_json::Value;
use std::fmt::Write;

pub use crate::vocabulary::State;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Condition {
    Constant(bool),
    Fact(&'static str),
    Tier(Vec<RiskTier>),
    Operation(Vec<OperationKind>),
    Agent(Vec<String>),
    Target(Vec<String>),
    Part(SpanRole, State),
    Destinations {
        every: bool,
        values: Vec<String>,
    },
    /// One of the values is in this fact, one of [`lists`].
    Listed(&'static str, Vec<String>),
    Not(Box<Self>),
    All(Vec<Self>),
    Any(Vec<Self>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub id: String,
    pub verb: Verb,
    pub when: Condition,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    pub rules: Vec<Rule>,
}

/// One question to a policy, as [`agent_os_contracts::POLICY_SCHEMA`] has it.
#[derive(Clone, Copy, Debug)]
pub struct Question<'a> {
    pub agent: &'a str,
    pub target: &'a str,
    /// May it wait for a person, instead of going ahead right away?
    pub with_confirmation: bool,
    pub facts: &'a Value,
}

/// Every name a [`Condition::Fact`] can have.
pub fn facts() -> impl Iterator<Item = &'static str> {
    FACTS.iter().map(|(name, _)| *name)
}

/// Every fact a [`Condition::Listed`] can look into.
pub fn lists() -> impl Iterator<Item = &'static str> {
    LISTS.iter().map(|(_, fact, _)| *fact)
}

pub fn tier_name(tier: RiskTier) -> &'static str {
    match tier {
        RiskTier::Low => "LOW",
        RiskTier::Medium => "MEDIUM",
        RiskTier::High => "HIGH",
    }
}

pub fn operation_name(kind: OperationKind) -> &'static str {
    OPERATIONS.iter().find(|(_, k, _)| *k == kind).map_or("", |(name, ..)| name)
}

pub fn role_name(role: SpanRole) -> &'static str {
    ROLES.iter().find(|(_, r, _)| *r == role).map_or("", |(name, ..)| name)
}

impl Condition {
    pub fn holds(&self, question: &Question) -> bool {
        let fact = |name: &str| question.facts.get(name);
        let is = |name: &str, text: &str| fact(name).and_then(Value::as_str) == Some(text);
        let list = |name: &str| fact(name).and_then(Value::as_array).into_iter().flatten();
        let has = |name: &str, text: &str| list(name).any(|v| v.as_str() == Some(text));
        match self {
            Self::Constant(value) => *value,
            Self::Fact(name) => fact(name) == Some(&Value::Bool(true)),
            Self::Tier(tiers) => tiers.iter().any(|t| is("tier", tier_name(*t))),
            Self::Operation(kinds) => kinds.iter().any(|k| is("operation", operation_name(*k))),
            Self::Agent(names) => names.iter().any(|name| name == question.agent),
            Self::Target(names) => names.iter().any(|name| name == question.target),
            Self::Part(role, state) => {
                let role = role_name(*role);
                match state {
                    State::Present => has("parts", role),
                    State::Tainted => has("parts_tainted", role),
                    State::Unverified => has("parts_unverified", role),
                    State::Trusted => has("parts", role) && !has("parts_unverified", role),
                }
            }
            Self::Destinations { every, values } => {
                let mut listed = list("destinations")
                    .map(|v| values.iter().any(|wanted| v.as_str() == Some(wanted)))
                    .peekable();
                if *every {
                    listed.peek().is_some() && listed.all(|l| l)
                } else {
                    listed.any(|l| l)
                }
            }
            Self::Listed(name, values) => values.iter().any(|value| has(name, value)),
            Self::Not(inner) => !inner.holds(question),
            Self::All(inner) => inner.iter().all(|c| c.holds(question)),
            Self::Any(inner) => inner.iter().any(|c| c.holds(question)),
        }
    }

    fn to_cedar(&self) -> String {
        fn text(text: &str) -> String {
            format!("\"{}\"", text.escape_debug())
        }
        /// `subject` is one of `values`.
        fn among(subject: &str, values: &[String]) -> String {
            match values {
                [value] => format!("{subject} == {value}"),
                values => format!("[{}].contains({subject})", values.join(", ")),
            }
        }
        let each = |names: &[String], kind: &str| -> Vec<String> {
            names.iter().map(|name| format!("{kind}{}", text(name))).collect()
        };
        let join = |parts: &[Self], sign: &str| {
            let parts: Vec<String> = parts.iter().map(Self::to_cedar).collect();
            format!("({})", parts.join(sign))
        };
        match self {
            Self::Constant(value) => value.to_string(),
            Self::Fact(name) => format!("context.{name}"),
            Self::Tier(tiers) => {
                let names: Vec<_> = tiers.iter().map(|t| text(tier_name(*t))).collect();
                among("context.tier", &names)
            }
            Self::Operation(kinds) => {
                let names: Vec<_> = kinds.iter().map(|k| text(operation_name(*k))).collect();
                among("context.operation", &names)
            }
            Self::Agent(names) => among("principal", &each(names, "Agent::")),
            Self::Target(names) => among("resource", &each(names, "Operation::")),
            Self::Part(role, state) => {
                let among =
                    |set: &str| format!("context.{set}.contains({})", text(role_name(*role)));
                match state {
                    State::Present => among("parts"),
                    State::Tainted => among("parts_tainted"),
                    State::Unverified => among("parts_unverified"),
                    State::Trusted => {
                        format!("({} && !{})", among("parts"), among("parts_unverified"))
                    }
                }
            }
            Self::Destinations { every, values } => {
                let values = each(values, "").join(", ");
                if *every {
                    format!(
                        "(!context.destinations.isEmpty() && \
                         [{values}].containsAll(context.destinations))"
                    )
                } else {
                    format!("[{values}].containsAny(context.destinations)")
                }
            }
            Self::Listed(name, values) => {
                format!("[{}].containsAny(context.{name})", each(values, "").join(", "))
            }
            Self::Not(inner) => format!("!({})", inner.to_cedar()),
            Self::All(inner) => join(inner, " && "),
            Self::Any(inner) => join(inner, " || "),
        }
    }
}

impl Policy {
    /// The answer and the rules behind it, as Cedar's authorizer gives them.
    pub fn ask(&self, question: &Question) -> (bool, Vec<&str>) {
        let confirm = question.with_confirmation;
        let matching = |forbids: bool| -> Vec<&str> {
            let applies = |verb| match verb {
                Verb::Block => forbids,
                Verb::Guard => forbids && !confirm,
                Verb::Allow => !forbids && !confirm,
                Verb::Confirm => !forbids && confirm,
                Verb::Permit => !forbids,
            };
            let rules = self.rules.iter().filter(|r| applies(r.verb) && r.when.holds(question));
            rules.map(|r| r.id.as_str()).collect()
        };
        let forbidden = matching(true);
        if !forbidden.is_empty() {
            return (false, forbidden);
        }
        let permitted = matching(false);
        (!permitted.is_empty(), permitted)
    }

    pub fn to_cedar(&self) -> String {
        let mut out = String::new();
        for rule in &self.rules {
            let (effect, action) = match rule.verb {
                Verb::Block => ("forbid", ""),
                Verb::Guard => ("forbid", " == Action::\"execute\""),
                Verb::Allow => ("permit", " == Action::\"execute\""),
                Verb::Confirm => ("permit", " == Action::\"execute_with_confirmation\""),
                Verb::Permit => ("permit", ""),
            };
            let (id, when) = (rule.id.escape_debug(), rule.when.to_cedar());
            let _ = writeln!(
                out,
                "@id(\"{id}\")\n{effect} (principal, action{action}, resource)\nwhen {{ {when} }};\n"
            );
        }
        out
    }
}
