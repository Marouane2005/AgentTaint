//! What an operator reads. It holds hashes, ids and business keys, never an
//! argument or a result.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::{Value, json};

use crate::journal::{Call, Decision, Ledger, Past, State, name_of};

/// Calls in doubt, the oldest first.
pub fn in_doubt(ledger: &Ledger, include_resolved: bool) -> Vec<Value> {
    calls_in_doubt(ledger)
        .into_iter()
        .filter(|(_, call)| include_resolved || call.resolutions.is_empty())
        .map(|(id, call)| {
            let status = call.resolutions.last().map(|current| name_of(current.decision));
            let status = status.unwrap_or_else(|| "UNRESOLVED".into());
            with(call, &[("call_id", id.as_str().into()), ("resolution_status", status.into())])
        })
        .collect()
}

/// Calls that were not answered yet. If no gateway runs, the next one to start
/// puts them into doubt.
pub fn unfinished(ledger: &Ledger) -> Vec<Value> {
    let calls = ledger.calls().filter(|(_, call)| call.is_pending());
    calls.map(|(id, call)| with(call, &[("call_id", id.as_str().into())])).collect()
}

/// Every call in doubt with its resolutions, and every compensation.
pub fn report(ledger: &Ledger) -> Value {
    let calls = calls_in_doubt(ledger);
    let mut sessions: BTreeMap<&str, Vec<&Call>> = BTreeMap::new();
    for (_, call) in &calls {
        sessions.entry(&call.session).or_default().push(call);
    }
    let sessions = sessions
        .into_iter()
        .map(|(session, calls)| with(tally(calls.iter().copied()), &[("session", session.into())]));
    let superseded: usize =
        calls.iter().map(|(_, call)| call.resolutions.len().saturating_sub(1)).sum();
    json!({
        "lease_epoch": ledger.epoch(),
        "calls": with(tally(calls.iter().map(|(_, call)| *call)), &[
            ("superseded_resolutions", superseded.into()),
            ("sessions", sessions.collect()),
            ("in_doubt", in_doubt(ledger, true).into()),
            ("unfinished", unfinished(ledger).into()),
        ]),
        "compensations": compensations(ledger),
    })
}

fn calls_in_doubt(ledger: &Ledger) -> Vec<(&String, &Call)> {
    let mut calls: Vec<_> =
        ledger.calls().filter(|(_, call)| call.state == State::InDoubt).collect();
    calls.sort_by_key(|(_, call)| first(&call.events));
    calls
}

fn first(events: &[Past]) -> u64 {
    events.first().map_or(0, |event| event.sequence)
}

fn with(value: impl Serialize, more: &[(&str, Value)]) -> Value {
    let mut value = serde_json::to_value(value).unwrap_or_default();
    if let Some(map) = value.as_object_mut() {
        map.extend(more.iter().map(|(key, value)| ((*key).to_owned(), value.clone())));
    }
    value
}

fn tally<'a>(calls: impl Iterator<Item = &'a Call>) -> Value {
    let decisions =
        [Decision::ConfirmedApplied, Decision::ConfirmedNotApplied, Decision::AcceptedUnknown];
    let mut by_decision: BTreeMap<_, usize> =
        decisions.into_iter().map(|decision| (name_of(decision), 0)).collect();
    let (mut total, mut resolved) = (0, 0);
    for call in calls {
        total += 1;
        if let Some(current) = call.resolutions.last() {
            resolved += 1;
            *by_decision.entry(name_of(current.decision)).or_default() += 1;
        }
    }
    json!({
        "in_doubt_total": total,
        "unresolved": total - resolved,
        "resolved": resolved,
        "resolved_by_decision": by_decision,
    })
}

#[derive(Default, Serialize)]
struct Totals {
    target_minor: u64,
    reversed_minor: u64,
    remaining_minor: u64,
    compensations: u64,
    /// Without an established amount, their target is money at stake. It is
    /// kept apart, so that the other totals do not seem to cover it.
    unresolved_compensations: u64,
    unresolved_target_minor: u64,
}

fn compensations(ledger: &Ledger) -> Value {
    let mut rows: Vec<_> = ledger.compensations().collect();
    let open = |status| matches!(status, "PLANNED" | "DISPATCHED_UNOBSERVED" | "IN_DOUBT");
    rows.sort_by_key(|(_, row)| (!open(row.status()), first(&row.events)));
    let mut by_status: BTreeMap<_, u64> = BTreeMap::new();
    let mut totals: BTreeMap<&str, Totals> = BTreeMap::new();
    for (_, row) in &rows {
        *by_status.entry(row.status()).or_default() += 1;
        let Some(target) = &row.plan.target else {
            continue;
        };
        let total = totals.entry(&target.currency_code).or_default();
        let add = |sum: &mut u64, amount: u64| *sum = sum.saturating_add(amount);
        match row.reversed_minor {
            None => {
                add(&mut total.unresolved_compensations, 1);
                add(&mut total.unresolved_target_minor, target.minor);
            }
            Some(reversed) => {
                add(&mut total.compensations, 1);
                add(&mut total.target_minor, target.minor);
                add(&mut total.reversed_minor, reversed);
                add(&mut total.remaining_minor, target.minor.saturating_sub(reversed));
            }
        }
    }
    let entries: Vec<_> = rows
        .iter()
        .map(|(id, row)| {
            with(row, &[("compensation_id", id.as_str().into()), ("status", row.status().into())])
        })
        .collect();
    json!({
        "total": rows.len(),
        "by_status": by_status,
        "monetary_totals": totals,
        "entries": entries,
    })
}
