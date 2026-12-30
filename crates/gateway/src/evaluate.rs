//! Decides messages that nobody carries out: those of `evaluate`, and samples
//! that are only simulated.
//!
//! A simulation asks a real [`Gateway`], so it cannot decide differently. What
//! that gateway would log goes nowhere, and no permit leaves this module.

use crate::config::with_file;
use crate::mcp::summary;
use crate::policy_bundle::BundleFile;
use crate::replay::{Replay, ReplayError};
use crate::world::World;
use crate::{
    CapabilityConfig, Chain, Config, ConfigError, Gateway, HttpRequest, McpFirewall, Memory,
    ObserveError, Outcome, Route, StartError, explain, taint_engine,
};
use agent_os_audit_log::Record;
use agent_os_contracts::{
    AuditError, AuditEvent, AuditSink, DecisionRecord, EventKind, GENESIS_HASH, PolicyDecision,
    SourceKind, Trust, Verdict,
};
use agent_os_policy_engine::CedarPolicyEngine;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::error::Error;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

/// An `observe` line.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observed {
    source: SourceKind,
    trust: Trust,
    origin: String,
    content: String,
}

/// A `redirect` line.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Redirect {
    from: HttpRequest,
    location: String,
}

type Failure = Box<dyn Error + Send + Sync>;

fn parse<T: DeserializeOwned>(value: &Value) -> Result<T, Failure> {
    Ok(T::deserialize(value)?)
}

/// Decides one line of `evaluate`. Returns whether it was let through, and what
/// came of it. `root` is the workspace, if there is one.
pub fn evaluate(firewall: &mut McpFirewall, root: Option<&Path>, line: &str) -> (bool, Value) {
    let parsed: Value = serde_json::from_str(line).unwrap_or_default();
    let (agent, id) = (firewall.agent_id().to_owned(), firewall.session_id().to_owned());
    let outcome = if let Some(request) = parsed.get("http") {
        parse(request).and_then(|request: HttpRequest| {
            Ok(firewall.gateway().authorize_http(&agent, &id, &request, None)?)
        })
    } else if let Some(redirect) = parsed.get("redirect") {
        parse(redirect).and_then(|Redirect { from, location }| {
            Ok(firewall.gateway().authorize_redirect(&agent, &id, &from, &location, None)?)
        })
    } else if let Some(asked) = parsed.get("workspace") {
        parse(asked).and_then(|request| {
            let root = root.ok_or("the configuration has no workspace")?;
            Ok(firewall.gateway().authorize_workspace(&agent, &id, root, &request)?)
        })
    } else if let Some(observed) = parsed.get("observe") {
        let span = parse(observed).and_then(|Observed { source, trust, origin, content }| {
            Ok(firewall.gateway().observe(&id, source, trust, &origin, content)?)
        });
        return match span {
            Ok(span) => (true, json!({ "span": span })),
            Err(error) => (false, json!({ "error": error.to_string() })),
        };
    } else {
        let from_server = parsed.get("result").or(parsed.get("error")).is_some();
        let route = match from_server {
            true => firewall.from_server(line),
            false => firewall.from_client(line),
        };
        let message = |text: &str| serde_json::from_str::<Value>(text).unwrap_or_default();
        return match &route {
            Route::Forward(text) => (true, json!({ "forward": message(text) })),
            Route::Reply(text) => (false, json!({ "reply": message(text) })),
            Route::Drop => (false, json!({ "drop": true })),
        };
    };
    match outcome {
        Ok(outcome) => {
            let passed = matches!(outcome, Outcome::Released(_));
            (passed, json!({ "decision": outcome.decision() }))
        }
        Err(error) => (false, json!({ "error": error.to_string() })),
    }
}

/// The policy to simulate with.
#[derive(Clone, Copy, Debug)]
pub enum Candidate<'a> {
    /// The one that the gateway would load.
    Configured,
    /// This text in place of `policy_file`. A `.policy` file is in the policy
    /// language and any other in Cedar.
    File { path: &'a Path, text: &'a str },
    /// A bundle, signed or not, in place of the whole policy.
    Bundle(&'a str),
}

impl Candidate<'_> {
    /// The configuration at `path`, with this policy.
    pub fn load(self, path: &Path) -> Result<Config, ConfigError> {
        if matches!(self, Self::Configured) {
            return Config::load(path);
        }
        let mut config = Config::load_without_policy(path)?;
        config.policy_file = None;
        match self {
            Self::Configured => {}
            Self::File { .. } if config.policy_bundle.is_some() => {
                return Err(ConfigError::UnsignedPolicy);
            }
            Self::File { path, text } => {
                let policies = &mut config.policy.extra_policies;
                *policies = with_file(policies, path, text)
                    .map_err(|e| ConfigError::Policy(path.to_owned(), e))?;
            }
            Self::Bundle(text) => config.policy = BundleFile::parse(text)?.contents()?.0,
        }
        Ok(config)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SimulateError {
    #[error(transparent)]
    Start(#[from] StartError),
    #[error(transparent)]
    Observe(#[from] ObserveError),
}

/// What would have happened.
#[derive(Clone, Debug, PartialEq)]
pub struct Simulation {
    /// Whether everything would have been let through.
    pub passed: bool,
    /// One for each line: the decision and what it says in words, or what
    /// [`evaluate`] returns for a line that needs none.
    pub results: Vec<Value>,
}

/// Decides `sample`, lines as [`evaluate`] takes them, in a session that has
/// seen nothing but `task`. Changes no file and starts nothing.
pub fn simulate<'a>(
    config: &Config,
    session: &str,
    chain: Chain,
    task: Option<&str>,
    sample: impl IntoIterator<Item = &'a str>,
) -> Result<Simulation, SimulateError> {
    let decided = Decided::default();
    let mut firewall = McpFirewall::new(gateway(config, &decided)?, config, session);
    firewall.gateway().present(chain);
    if let Some(task) = task {
        let (source, trust) = (SourceKind::UserInstruction, Trust::Trusted);
        firewall.gateway().observe(session, source, trust, "task", task.to_owned())?;
    }
    let root = config.workspace.as_ref().map(|w| w.root.as_path());
    let mut done = Simulation { passed: true, results: Vec::new() };
    for line in sample.into_iter().filter(|line| !line.trim().is_empty()) {
        let (passed, shown) = evaluate(&mut firewall, root, line);
        done.passed &= passed;
        let decision = decided.lock().unwrap_or_else(PoisonError::into_inner).take();
        done.results.push(decision.map_or(shown, |decision| describe(&decision)));
    }
    Ok(done)
}

/// Decides the recorded request behind event `sequence` again, under the policy
/// of `config`. Everything else is as it was then.
pub fn simulate_event(
    replay: &mut Replay,
    sequence: u64,
    config: &Config,
) -> Result<Simulation, ReplayError> {
    let (recorded, simulated) = replay.simulate(sequence, config.policy.clone())?;
    let mut shown = describe(&simulated);
    if let Some(fields) = shown.as_object_mut() {
        fields.insert("recorded".to_owned(), summary(&recorded));
    }
    let passed = simulated.verdict == Verdict::Allow;
    Ok(Simulation { passed, results: vec![shown] })
}

fn describe(decision: &PolicyDecision) -> Value {
    json!({ "decision": decision, "explanation": explain(decision) })
}

/// The last decision, until somebody takes it.
type Decided = Arc<Mutex<Option<PolicyDecision>>>;

/// As [`Gateway::open`] builds it, without a past and without a log.
fn gateway(config: &Config, decided: &Decided) -> Result<Gateway, StartError> {
    let policy = CedarPolicyEngine::new(config.policy.clone())?;
    let issuer = config.capabilities.as_ref().map(CapabilityConfig::issuer_key).transpose()?;
    let memory = Memory::new(config, config.approver_key()?, issuer)?;
    let (taint, policy) = (Box::new(taint_engine(config)?), Box::new(policy));
    let audit = Box::new(Unwritten { next: 0, decided: Arc::clone(decided) });
    Ok(Gateway::assemble(config, memory, taint, policy, audit, World::Live))
}

/// Takes the place of the audit log and keeps only the last decision.
struct Unwritten {
    next: u64,
    decided: Decided,
}

impl AuditSink for Unwritten {
    fn append(
        &mut self,
        session_id: &str,
        kind: EventKind,
        payload: &Value,
        decision_id: Option<&str>,
        timestamp_ms: u64,
    ) -> Result<AuditEvent, AuditError> {
        let failed = |e: serde_json::Error| AuditError(e.to_string());
        let record = Record::following(
            self.next,
            GENESIS_HASH,
            session_id,
            kind,
            payload,
            decision_id,
            timestamp_ms,
        );
        let event = record.map_err(failed)?.event;
        if kind == EventKind::Decision {
            let decision = DecisionRecord::deserialize(payload).map_err(failed)?.decision;
            *self.decided.lock().unwrap_or_else(PoisonError::into_inner) = Some(decision);
        }
        self.next += 1;
        Ok(event)
    }

    fn next_sequence(&self) -> u64 {
        self.next
    }
}
