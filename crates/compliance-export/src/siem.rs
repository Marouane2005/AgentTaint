//! Events as Common Event Format (ArcSight, version 25 of the standard) and as
//! Elastic Common Schema.

use agent_os_audit_log::Record;
use agent_os_contracts::EventKind;
use serde_json::{Map, Value, json};
use std::io::{self, Write};

/// What both formats say about an event.
struct Facts {
    /// The kind, or what somebody did in the control plane.
    action: String,
    /// From 0 to 10.
    severity: u8,
    is_alert: bool,
    outcome: Option<&'static str>,
    category: Option<&'static str>,
    types: &'static [&'static str],
    verdict: Option<String>,
    reason: Option<String>,
    agent: Option<String>,
    person: Option<String>,
    target: Option<String>,
    policy: Option<String>,
}

fn facts(record: &Record) -> Facts {
    let payload: Value = serde_json::from_str(record.payload.get()).unwrap_or_default();
    let text = |pointer: &str| payload.pointer(pointer)?.as_str().map(str::to_owned);
    let kind = serde_json::to_value(record.event.kind).unwrap_or_default();
    let mut facts = Facts {
        action: kind.as_str().unwrap_or_default().to_owned(),
        severity: 2,
        is_alert: false,
        outcome: None,
        category: None,
        types: &["info"],
        verdict: None,
        reason: None,
        agent: None,
        person: text("/person").or_else(|| text("/approver")),
        target: None,
        policy: None,
    };
    match record.event.kind {
        EventKind::Decision => {
            facts.verdict = text("/decision/verdict");
            facts.reason = text("/decision/reason_code");
            facts.policy = text("/decision/policy_digest");
            facts.agent = text("/action/agent_id");
            facts.target = text("/action/operation")
                .zip(text("/action/target"))
                .map(|(operation, target)| format!("{operation} {target}"));
            facts.category = Some("intrusion_detection");
            (facts.severity, facts.is_alert, facts.outcome, facts.types) =
                match facts.verdict.as_deref() {
                    Some("ALLOW") => (1, false, Some("success"), &["allowed"]),
                    Some("CONFIRM") => (5, false, Some("unknown"), &["info"]),
                    _ => (8, true, Some("failure"), &["denied"]),
                };
        }
        EventKind::ApprovalGranted | EventKind::ApprovalConsumed => facts.severity = 4,
        EventKind::ApprovalDenied | EventKind::CapabilityRevoked => facts.severity = 5,
        EventKind::SessionStopped => {
            (facts.severity, facts.category, facts.types) = (6, Some("session"), &["end"]);
        }
        EventKind::SandboxRan => {
            (facts.category, facts.types) = (Some("process"), &["end"]);
        }
        EventKind::RoleChanged => {
            facts.target = text("/name");
            facts.reason = Some(text("/role").unwrap_or_else(|| "removed".to_owned()));
            (facts.severity, facts.category) = (6, Some("iam"));
            facts.types = &["user", "change"];
        }
        EventKind::ControlAction => {
            facts.action = text("/action").unwrap_or(facts.action);
            (facts.severity, facts.outcome, facts.category, facts.types) =
                match facts.action.as_str() {
                    "refused" => (6, Some("failure"), Some("iam"), &["info"]),
                    "sign_in" => (3, Some("success"), Some("authentication"), &["start"]),
                    "sign_in_failed" => (6, Some("failure"), Some("authentication"), &["start"]),
                    "sign_out" => (3, Some("success"), Some("authentication"), &["end"]),
                    "save_policy" | "fleet_install_policy" => {
                        (6, None, Some("configuration"), &["change"])
                    }
                    _ => (3, None, Some("configuration"), &["access"]),
                };
            facts.is_alert = matches!(facts.action.as_str(), "refused" | "sign_in_failed");
            facts.reason = text("/detail/reason");
            facts.target = text("/detail/right");
        }
        EventKind::PolicyActivated => {
            facts.policy = text("/policy_digest");
            facts.target = text("/name")
                .zip(payload.get("version"))
                .map(|(name, version)| format!("{name} version {version}"));
            (facts.severity, facts.category) = (6, Some("configuration"));
            facts.types = &["change"];
        }
        EventKind::CallJournaled => {
            facts.action = text("/event").unwrap_or(facts.action).to_lowercase();
            facts.target = text("/tool").or_else(|| text("/call_id"));
            facts.reason = text("/decision").or_else(|| text("/outcome"));
            // The effect of the call is not known until somebody looks.
            let is_in_doubt = facts.action.ends_with("in_doubt")
                || facts.action.ends_with("transport_lost")
                || facts.reason.as_deref() == Some("COMPENSATION_IN_DOUBT");
            if is_in_doubt {
                (facts.severity, facts.is_alert) = (7, true);
            }
        }
        EventKind::LogRecovered => (facts.severity, facts.is_alert) = (7, true),
        EventKind::InputObserved
        | EventKind::CapabilityPresented
        | EventKind::BudgetCharged
        | EventKind::AgentSpawned => {}
    }
    facts
}

/// Writes one event of the log `log` to both.
pub(crate) fn write(
    log: &str,
    record: &Record,
    cef: &mut impl Write,
    ecs: &mut impl Write,
) -> io::Result<()> {
    let facts = facts(record);
    let hash = record.hash()?;
    writeln!(cef, "{}", as_cef(log, record, &facts, &hash))?;
    writeln!(ecs, "{}", as_ecs(log, record, &facts, &hash)?)
}

fn as_cef(log: &str, record: &Record, facts: &Facts, hash: &str) -> String {
    let event = &record.event;
    let header = |text: &str| text.replace('\\', "\\\\").replace('|', "\\|");
    let mut line = format!(
        "CEF:0|AgentTaint|Gateway|{}|{}|{}|{}|",
        event.contract_version,
        header(&facts.action),
        header(&facts.action.replace('_', " ")),
        facts.severity
    );
    // Always in the same place, whichever of them an event has.
    let labelled = [
        ("session", Some(event.session_id.clone()).filter(|id| !id.is_empty())),
        ("target", facts.target.clone()),
        ("decision", event.decision_id.clone()),
        ("policy", facts.policy.clone()),
        ("eventHash", Some(hash.to_owned())),
    ];
    let mut fields = vec![
        ("rt".to_owned(), Some(event.timestamp_ms.to_string()), 20),
        ("externalId".to_owned(), Some(event.sequence.to_string()), 40),
        ("cat".to_owned(), Some(log.to_owned()), 1023),
        ("act".to_owned(), facts.verdict.clone(), 63),
        ("outcome".to_owned(), facts.outcome.map(str::to_owned), 63),
        ("reason".to_owned(), facts.reason.clone(), 1023),
        ("suid".to_owned(), facts.agent.clone(), 1023),
        ("suser".to_owned(), facts.person.clone(), 1023),
    ];
    for (index, (label, value)) in (1..).zip(labelled) {
        fields.push((format!("cs{index}Label"), value.as_ref().map(|_| label.to_owned()), 1023));
        fields.push((format!("cs{index}"), value, 4000));
    }
    let fields = fields.into_iter().filter_map(|(key, value, limit)| {
        let value: String = value?.chars().take(limit).collect();
        let value = value.replace('\\', "\\\\").replace('=', "\\=");
        Some(format!("{key}={}", value.replace('\n', "\\n").replace('\r', "\\r")))
    });
    line.push_str(&fields.collect::<Vec<_>>().join(" "));
    line
}

fn as_ecs(log: &str, record: &Record, facts: &Facts, hash: &str) -> serde_json::Result<Value> {
    let event = &record.event;
    let present = |fields: Vec<(&str, Option<Value>)>| -> Value {
        let fields = fields.into_iter().filter_map(|(key, value)| Some((key.to_owned(), value?)));
        fields.collect::<Map<_, _>>().into()
    };
    Ok(present(vec![
        // Elasticsearch reads milliseconds as a date.
        ("@timestamp", Some(json!(event.timestamp_ms))),
        ("ecs", Some(json!({ "version": "8.11.0" }))),
        (
            "event",
            Some(present(vec![
                ("kind", Some(json!(if facts.is_alert { "alert" } else { "event" }))),
                ("category", facts.category.map(|c| json!([c]))),
                ("type", Some(json!(facts.types))),
                ("action", Some(json!(facts.action))),
                ("outcome", facts.outcome.map(Value::from)),
                ("reason", facts.reason.clone().map(Value::from)),
                ("severity", Some(json!(facts.severity))),
                ("sequence", Some(json!(event.sequence))),
                ("id", Some(json!(hash))),
                ("module", Some(json!("agenttaint"))),
                ("dataset", Some(json!(format!("agenttaint.{}", log.trim_end_matches(".log"))))),
                ("original", Some(json!(serde_json::to_string(record)?))),
            ])),
        ),
        ("user", facts.person.as_ref().map(|name| json!({ "name": name }))),
        (
            "agenttaint",
            Some(present(vec![
                ("session", Some(json!(event.session_id))),
                ("agent", facts.agent.clone().map(Value::from)),
                ("target", facts.target.clone().map(Value::from)),
                ("verdict", facts.verdict.clone().map(Value::from)),
                ("decision", event.decision_id.clone().map(Value::from)),
                ("policy", facts.policy.clone().map(Value::from)),
            ])),
        ),
    ]))
}
