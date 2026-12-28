//! Cedar policies to this language.

use crate::check::{check, tainted_sinks};
use crate::ir::tier_name;
use crate::syntax::{Expr, Item, Rule, Verb, Word};
use crate::vocabulary::{FACTS, TIERS};
use crate::{at, render};
use cedar_policy::{PolicyId, PolicySet};
use serde_json::Value;
use std::str::FromStr;

/// Rewrites Cedar policies for the gateway. The result decides the same, rule
/// by rule. Comments are lost. The error names every policy that says something
/// this language cannot.
pub fn migrate(cedar: &str) -> Result<String, String> {
    let set = PolicySet::from_str(cedar).map_err(|e| format!("{e:?}"))?;
    if set.templates().next().is_some() {
        return Err("templates are not supported".to_owned());
    }
    let (mut out, mut errors) = (Vec::new(), Vec::new());
    // The parser names them `policy0`, `policy1`, ... in order.
    for index in 0..set.policies().count() {
        let Some(policy) = set.policy(&PolicyId::new(format!("policy{index}"))) else {
            return Err(format!("policy {index} is missing"));
        };
        let Some(id) = policy.annotation("id") else {
            errors.push(format!("policy {} has no @id", index + 1));
            continue;
        };
        let json = policy.to_json().map_err(|e| e.to_string())?;
        match rule(id, &json) {
            Ok(rule) => out.push(Item::Rule(rule).to_string()),
            Err(what) => errors.push(format!("{id}: cannot be expressed: {what}")),
        }
    }
    if !errors.is_empty() {
        return Err(errors.join("\n"));
    }
    let source = out.join("\n");
    match check(&source) {
        (Some(_), _) => Ok(source),
        (None, found) => Err(render(&source, &found)),
    }
}

/// The part that has no counterpart, as JSON.
type Migrated<T> = Result<T, String>;

fn rule(id: &str, policy: &Value) -> Migrated<Rule> {
    let actions = actions(at(policy, "/action"))?;
    let verb = match (at(policy, "/effect").as_str(), &actions[..]) {
        (Some("forbid"), [true, true]) => Verb::Block,
        (Some("forbid"), [true, false]) => Verb::Guard,
        (Some("permit"), [true, true]) => Verb::Permit,
        (Some("permit"), [true, false]) => Verb::Allow,
        (Some("permit"), [false, true]) => Verb::Confirm,
        _ => return Err(format!("its action {}", at(policy, "/action"))),
    };
    let mut parts = Vec::new();
    for (variable, kind, subject) in
        [("principal", "Agent", "agent"), ("resource", "Operation", "target")]
    {
        parts.extend(scope(at(policy, &format!("/{variable}")), kind, subject)?);
    }
    for condition in at(policy, "/conditions").as_array().into_iter().flatten() {
        let body = expression(at(condition, "/body"))?;
        parts.push(if at(condition, "/kind") == "unless" { negate(body) } else { body });
    }
    let when = if parts.len() > 1 { Some(Expr::All(flat(parts))) } else { parts.pop() };
    let mut rule = Rule { verb, name: Word::new(id), accepts: Vec::new(), when };
    if matches!(verb, Verb::Allow | Verb::Permit) {
        // The checker wants it said, and the Cedar policy already allows it.
        let everything = Item::Rule(Rule { verb: Verb::Confirm, ..rule.clone() }).to_string();
        let (checked, found) = check(&everything);
        let checked = checked.ok_or_else(|| render(&everything, &found))?;
        let sinks = checked.rules.iter().flat_map(|r| tainted_sinks(&r.when));
        rule.accepts = sinks.map(Word::new).collect();
    }
    Ok(rule)
}

/// Whether it covers going ahead, and going ahead after a confirmation.
fn actions(scope: &Value) -> Migrated<[bool; 2]> {
    if at(scope, "/op") == "All" {
        return Ok([true, true]);
    }
    let one = scope.get("entity").into_iter();
    let ids: Vec<_> = one
        .chain(at(scope, "/entities").as_array().into_iter().flatten())
        .map(|entity| at(entity, "/id").as_str().unwrap_or_default())
        .collect();
    if ids.iter().any(|id| !["execute", "execute_with_confirmation"].contains(id)) {
        return Err(format!("its action {scope}"));
    }
    Ok(["execute", "execute_with_confirmation"].map(|id| ids.contains(&id)))
}

fn scope(scope: &Value, kind: &str, subject: &str) -> Migrated<Option<Expr>> {
    let entity = at(scope, "/entity");
    match at(scope, "/op").as_str() {
        Some("All") => Ok(None),
        Some("is") if at(scope, "/entity_type") == kind && scope.get("in").is_none() => Ok(None),
        // Nothing contains anything here, so `in` is the same as `==`.
        Some("==" | "in") if at(entity, "/type") == kind => {
            Ok(Some(is(subject, vec![quoted(at(entity, "/id"))?])))
        }
        _ => Err(format!("its scope {scope}")),
    }
}

fn is(subject: &str, values: Vec<Word>) -> Expr {
    Expr::Is { subject: Word::new(subject), values }
}

fn quoted(id: &Value) -> Migrated<Word> {
    match id.as_str() {
        Some(id) if !id.contains(char::is_control) => Ok(Word::quoted(id)),
        _ => Err(format!("the name {id}")),
    }
}

fn negate(expr: Expr) -> Expr {
    match expr {
        Expr::Not(inner) => *inner,
        other => Expr::Not(Box::new(other)),
    }
}

/// `(a and b) and c` is `a and b and c`.
fn flat(parts: Vec<Expr>) -> Vec<Expr> {
    let inner = |part| if let Expr::All(inner) = part { inner } else { vec![part] };
    parts.into_iter().flat_map(inner).collect()
}

fn expression(json: &Value) -> Migrated<Expr> {
    let unknown = || Err(json.to_string());
    let Some((operator, of)) = json.as_object().and_then(|o| o.iter().next()) else {
        return unknown();
    };
    let sides = || Ok::<_, String>((expression(at(of, "/left"))?, expression(at(of, "/right"))?));
    match operator.as_str() {
        "Value" if of.is_boolean() => {
            Ok(Expr::Name(Word { text: of.to_string(), quoted: false, at: 0..0 }))
        }
        "." if at(of, "/left/Var") == "context" => {
            match FACTS.iter().find(|(name, _)| at(of, "/attr") == *name) {
                Some((name, _)) => Ok(Expr::Name(Word::new(name))),
                None => unknown(),
            }
        }
        "!" => Ok(negate(expression(at(of, "/arg"))?)),
        "&&" => sides().map(|(a, b)| Expr::All(flat(vec![a, b]))),
        "||" => sides().map(|(a, b)| {
            let inner = |part| if let Expr::Any(inner) = part { inner } else { vec![part] };
            Expr::Any([a, b].into_iter().flat_map(inner).collect())
        }),
        "if-then-else" => {
            let (test, yes, no) = (
                expression(at(of, "/if"))?,
                expression(at(of, "/then"))?,
                expression(at(of, "/else"))?,
            );
            Ok(Expr::Any(vec![
                Expr::All(vec![test.clone(), yes]),
                Expr::All(vec![negate(test), no]),
            ]))
        }
        "==" | "!=" => {
            let (left, right) = (at(of, "/left"), at(of, "/right"));
            let equal = member(left, std::slice::from_ref(right))
                .or_else(|_| member(right, std::slice::from_ref(left)))
                .or_else(|_| same_truth(left, right));
            equal.map(|e| if operator == "!=" { negate(e) } else { e }).or_else(|_| unknown())
        }
        "contains" => match at(of, "/left/Set").as_array() {
            Some(values) => member(at(of, "/right"), values).or_else(|_| unknown()),
            None => unknown(),
        },
        _ => unknown(),
    }
}

/// `context.fact == true`.
fn same_truth(left: &Value, right: &Value) -> Migrated<Expr> {
    let (test, value) = match (at(left, "/Value").as_bool(), at(right, "/Value").as_bool()) {
        (None, Some(value)) => (left, value),
        (Some(value), None) => (right, value),
        _ => return Err(String::new()),
    };
    let test = expression(test)?;
    Ok(if value { test } else { negate(test) })
}

/// `subject` is one of the literals `values`.
fn member(subject: &Value, values: &[Value]) -> Migrated<Expr> {
    let entities = |kind: &str, name: &str| {
        let ids = values.iter().map(|value| {
            let entity = at(value, "/Value/__entity");
            if at(entity, "/type") == kind {
                quoted(at(entity, "/id"))
            } else {
                Err(value.to_string())
            }
        });
        Ok(is(name, ids.collect::<Migrated<_>>()?))
    };
    if values.is_empty() {
        return Err("an empty list".to_owned());
    }
    match at(subject, "/Var").as_str() {
        Some("principal") => return entities("Agent", "agent"),
        Some("resource") => return entities("Operation", "target"),
        _ => {}
    }
    if at(subject, "/./left/Var") != "context" || at(subject, "/./attr") != "tier" {
        return Err(subject.to_string());
    }
    let tiers = values.iter().map(|value| {
        let known = TIERS.iter().find(|(_, tier)| at(value, "/Value") == tier_name(*tier));
        known.map(|(name, _)| Word::new(name)).ok_or_else(|| value.to_string())
    });
    Ok(is("tier", tiers.collect::<Migrated<_>>()?))
}
