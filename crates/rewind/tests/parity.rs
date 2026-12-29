//! The cases of `compat/rewind-python` give what the Python REWIND gives.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

use std::{collections::HashMap, path::PathBuf, process::Command};

use agent_os_rewind::{
    Contract, Entry, Event, Ledger, Metadata, Prepared, Refused, Resolution, Source, classify,
    logic, path, prepare, prepare_run, report, sha256,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

fn folder() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../compat/rewind-python")
}

fn vectors() -> Value {
    serde_json::from_slice(&std::fs::read(folder().join("vectors.json")).unwrap()).unwrap()
}

/// Sets or removes what each JSON pointer names.
fn change(base: &Value, changes: &Value) -> Contract {
    try_change(base, changes).unwrap()
}

fn try_change(base: &Value, changes: &Value) -> Result<Contract, Refused> {
    let mut document = base.clone();
    for change in changes.as_array().into_iter().flatten() {
        let (parent, last) = change[0].as_str().unwrap().rsplit_once('/').unwrap();
        let place = document.pointer_mut(parent).unwrap();
        match (place, change.get(1)) {
            (Value::Object(map), Some(value)) => drop(map.insert(last.into(), value.clone())),
            (Value::Object(map), None) => drop(map.remove(last)),
            _ => panic!("{change} has no place"),
        }
    }
    Contract::parse(document.to_string().as_bytes())
}

fn from<T: DeserializeOwned>(value: &Value) -> T {
    serde_json::from_value(value.clone()).unwrap()
}

fn intent(contract: &Contract, step: &Value) -> Result<agent_os_rewind::Intent, Refused> {
    let id = step.get("jsonrpc_id").cloned().unwrap_or(json!(1));
    let metadata = Metadata::parse(step.get("metadata"))?;
    contract.intent(step["tool"].as_str().unwrap(), &step["arguments"], &id, metadata)
}

fn run(vectors: &Value, case: &Value) -> Result<Value, Refused> {
    let base = &vectors["contract"];
    match case["kind"].as_str().unwrap() {
        "contract" => try_change(base, &case["change"]).map(|_| true.into()),
        "contract_text" => {
            Contract::parse(case["text"].as_str().unwrap().as_bytes()).map(|_| true.into())
        }
        "source" => Source::parse(case["text"].as_str().unwrap().as_bytes()).map(|_| true.into()),
        "logic" => {
            logic::validate(&case["rule"])?;
            Ok(json!({ "value": logic::evaluate(&case["rule"], &vectors["data"])? }))
        }
        "path" => {
            let value = path::read(&vectors["document"], case["path"].as_str().unwrap())?;
            Ok(json!({ "found": value.is_some(), "value": value }))
        }
        "hash" => Ok(sha256(&case["value"]).into()),
        "call" => intent(&change(base, &case["change"]), case).map(|intent| {
            json!({
                "business_key": intent.business_key,
                "trust": intent.business_key_trust,
                "arguments_sha256": intent.arguments_sha256,
            })
        }),
        "scenario" => Ok(Scenario::new(base).run(case)),
        kind => panic!("unknown kind {kind}"),
    }
}

struct Scenario<'a> {
    base: &'a Value,
    contract: Contract,
    ledger: Ledger,
    sequence: u64,
    runs: HashMap<String, Prepared>,
}

impl<'a> Scenario<'a> {
    fn new(base: &'a Value) -> Self {
        let contract = change(base, &Value::Null);
        let mut scenario =
            Self { base, contract, ledger: Ledger::default(), sequence: 0, runs: HashMap::new() };
        scenario.restart().unwrap();
        scenario
    }

    fn run(mut self, case: &Value) -> Value {
        for step in case["steps"].as_array().unwrap() {
            let answer = self.step(step).unwrap_or("refused".into());
            assert_eq!(answer, step["expected"], "{}: {step}", case["name"]);
        }
        let report = report(&self.ledger);
        let mut calls = report["calls"].clone();
        calls
            .as_object_mut()
            .unwrap()
            .retain(|key, _| !["sessions", "in_doubt", "unfinished"].contains(&key.as_str()));
        json!({
            "calls": calls,
            "by_status": report["compensations"]["by_status"],
            "monetary_totals": report["compensations"]["monetary_totals"],
        })
    }

    fn add(&mut self, epoch: u64, event: Event) -> Result<(), Refused> {
        self.sequence += 1;
        // Through JSON, as in the audit log.
        let entry = from::<Entry>(&serde_json::to_value(Entry { epoch, event }).unwrap());
        self.ledger.apply("s", self.sequence, 0, &entry)
    }

    fn restart(&mut self) -> Result<usize, Refused> {
        let epoch = self.ledger.epoch() + 1;
        self.add(epoch, Event::LeaseTaken { token_sha256: String::new() })?;
        let orphans = self.ledger.orphans();
        let count = orphans.len();
        orphans.into_iter().try_for_each(|(_, event)| self.add(epoch, event))?;
        Ok(count)
    }

    fn step(&mut self, step: &Value) -> Result<Value, Refused> {
        let id = step["id"].as_str().unwrap_or_default().to_owned();
        let (call_id, compensation_id) = (id.clone(), id.clone());
        let source = || Source::parse(step["source"].to_string().as_bytes());
        let attest = step["attest"] == true;
        let resolution = &step["resolution"];
        let supersede = resolution["supersede"] == true;
        let event = match step["do"].as_str().unwrap() {
            "restart" => return self.restart().map(Value::from),
            "intent" => Event::IntentRecorded { call_id, intent: intent(&self.contract, step)? },
            "forwarded" => Event::Forwarded { call_id },
            "observed" => {
                Event::ResponseObserved { call_id, payload_sha256: sha256(&step["result"]) }
            }
            "cancel" => Event::CancelRequested { call_id },
            "lost" => Event::TransportLost { call_id },
            "resolve" => {
                Event::OperatorResolved { call_id, resolution: from(resolution), supersede }
            }
            "plan" => {
                let call = step["call"].as_str().unwrap();
                let plan = prepare(&self.ledger, &self.contract, call, &source()?, attest)?.plan;
                if step["expected"] != "refused" {
                    assert_eq!(plan.request_sha256, step["request_sha256"]);
                }
                Event::CompensationPlanned { compensation_id, plan }
            }
            "dispatch" => {
                let contract = change(self.base, &step["change"]);
                let run = prepare_run(&self.ledger, &contract, &id, &source()?, attest)?;
                let request_sha256 = run.plan.request_sha256.clone();
                self.runs.insert(id.clone(), run);
                Event::CompensationIntentRecorded { compensation_id, request_sha256 }
            }
            "dispatched" => Event::CompensationForwarded { compensation_id },
            "answered" => {
                let run = self.runs.get(&id).ok_or_else(|| Refused("no run".into()))?;
                Event::CompensationResponseObserved {
                    compensation_id,
                    payload_sha256: sha256(&step["response"]),
                    outcome: classify(&self.contract, run, &step["response"])?,
                }
            }
            "dropped" => Event::CompensationTransportLost { compensation_id },
            "settle" => Event::CompensationResolved {
                compensation_id,
                resolution: from::<Resolution<_>>(resolution),
                reversed_minor: resolution["reversed_minor"].as_u64(),
                supersede,
            },
            "supplement" => Event::CompensationAdjusted {
                compensation_id,
                amount_minor: from(&step["supplement"]["amount_minor"]),
                evidence: from(&step["supplement"]["evidence"]),
                note: from(&step["supplement"]["note"]),
            },
            step => panic!("unknown step {step}"),
        };
        self.add(self.ledger.epoch(), event)?;
        if let Ok(call) = self.ledger.call(&id) {
            return Ok(serde_json::to_value(call.state).unwrap());
        }
        let report = report(&self.ledger);
        let rows = report["compensations"]["entries"].as_array().unwrap();
        let row = rows.iter().find(|row| row["compensation_id"] == *id).unwrap();
        Ok(json!([row["status"], row["reversed_minor"]]))
    }
}

#[test]
fn the_port_answers_like_the_reference() {
    let vectors = vectors();
    let cases = vectors["cases"].as_array().unwrap();
    assert!(cases.len() > 350, "only {} cases", cases.len());
    let different: Vec<_> = cases
        .iter()
        .filter_map(|case| {
            let answer = run(&vectors, case).unwrap_or("refused".into());
            (answer != case["expected"]).then(|| format!("{case}\n  gives {answer}"))
        })
        .collect();
    assert!(different.is_empty(), "{}", different.join("\n"));
}

/// Needs the reference: `AGENTTAINT_REWIND_PYTHON` names a Python that can
/// import `rewind`.
#[test]
fn the_vectors_are_what_the_reference_says_today() {
    let Some(python) = std::env::var_os("AGENTTAINT_REWIND_PYTHON") else {
        eprintln!("skipped: AGENTTAINT_REWIND_PYTHON is not set");
        return;
    };
    let status = Command::new(python)
        .arg(folder().join("reference.py"))
        .arg("--check")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .status()
        .unwrap();
    assert!(status.success());
}
