//! AgentTaint Gateway: decides whether an AI agent's tool calls and HTTP
//! requests may go ahead, based on where their arguments came from.
//!
//! [`Gateway`] is the decision path. [`McpFirewall`] and
//! [`Gateway::authorize_http`] normalise protocol traffic into it and enforce
//! its answer. An action can only be carried out with a [`Permit`], and a
//! `Permit` only exists once the decision behind it is durably recorded.

pub mod agents;
mod approvals;
mod config;
pub mod dashboard;
pub mod egress;
mod http;
mod mcp;
pub mod mcp_http;
mod wire;
pub mod workspace;

pub use agent_os_capabilities::Chain;
use approvals::stop_file;
pub use approvals::{Approver, Resolution, ResolveError};
pub use config::{
    AgentsConfig, CapabilityConfig, Config, ConfigError, ToolConfig, WorkspaceConfig,
};
pub use http::{HttpRequest, InvalidHttpRequest};
pub use mcp::{McpFirewall, Route};

use agent_os_audit_log::{ApprovalError, ApprovalLedger, AuditLog, OpenError, Record, SigningKey};
use agent_os_capabilities::{CapabilityLedger, ids, is_id};
use agent_os_contracts::{
    ActionRequest, ArgumentKind, AuditError, AuditSink, ContractVersion, DecisionRecord, EventKind,
    ObservedInput, PolicyDecision, PolicyEngine, PolicyInput, ProvenanceReport, RiskTier,
    SourceKind, SpanId, TaintAnalyzer, TaintError, Trust, Verdict, canonical_json, sha256_hex,
};
use agent_os_policy_engine::{CedarPolicyEngine, PolicyLoadError};
use agent_os_taint_engine::{InvalidAllowlistEntry, TaintEngine};
use agents::Swarms;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::fmt::Write;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Policy(#[from] PolicyLoadError),
    #[error(transparent)]
    Allowlist(#[from] InvalidAllowlistEntry),
    #[error(transparent)]
    Audit(#[from] OpenError),
}

/// Content could not be registered or recorded, so the agent must not see it.
#[derive(Debug, thiserror::Error)]
pub enum ObserveError {
    #[error(transparent)]
    Taint(#[from] TaintError),
    #[error(transparent)]
    Audit(#[from] AuditError),
}

/// Proof that one exact action was allowed and that the decision is on disk.
/// Only [`Gateway::authorize`] creates it.
#[derive(Debug)]
pub struct Permit {
    request: ActionRequest,
    decision: PolicyDecision,
    provenance: Option<ProvenanceReport>,
}

impl Permit {
    /// The action to carry out. Execute this, not the original message.
    pub fn request(&self) -> &ActionRequest {
        &self.request
    }

    pub fn decision(&self) -> &PolicyDecision {
        &self.decision
    }
}

#[derive(Debug)]
pub enum Outcome {
    Released(Permit),
    /// Waiting for a human. `rejected` says why a presented approval did not
    /// count.
    Held {
        decision: PolicyDecision,
        rejected: Option<ApprovalError>,
    },
    Blocked(PolicyDecision),
}

impl Outcome {
    pub fn decision(&self) -> &PolicyDecision {
        match self {
            Self::Released(permit) => &permit.decision,
            Self::Held { decision, .. } | Self::Blocked(decision) => decision,
        }
    }
}

/// The components a gateway is composed of.
pub struct Components {
    pub taint: Box<dyn TaintAnalyzer>,
    pub policy: Box<dyn PolicyEngine>,
    pub audit: Box<dyn AuditSink>,
    pub approvals: ApprovalLedger,
    /// Milliseconds since the Unix epoch.
    pub clock: Box<dyn Fn() -> u64 + Send>,
    /// A decision that takes longer is replaced by a block.
    pub decision_timeout: Duration,
}

/// Set when actions need a capability.
struct Rights {
    ledger: CapabilityLedger,
    /// The session's own capability, for requests that present none.
    own: Chain,
    revocations: PathBuf,
}

pub struct Gateway {
    parts: Components,
    rights: Option<Rights>,
    swarms: Option<Swarms>,
    /// Every input recorded per session. The taint engine must account for
    /// all of them, which it cannot after a restart.
    observed: HashMap<String, Vec<SpanId>>,
    /// Where approvers leave signed answers to held decisions.
    answers: Option<PathBuf>,
}

pub fn system_clock() -> u64 {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}

impl Gateway {
    pub fn new(parts: Components) -> Self {
        Self { parts, rights: None, swarms: None, observed: HashMap::new(), answers: None }
    }

    /// Builds a gateway from configuration. Fails if the policy does not load
    /// or the existing audit log does not verify.
    pub fn open(config: &Config) -> Result<Self, StartError> {
        let policy = CedarPolicyEngine::new(config.policy.clone())?;
        let mut allowlist = config.allowlist.clone();
        allowlist.extend(config.workspace.iter().map(|w| format!("{}/", w.root.display())));
        let taint = TaintEngine::new(&allowlist, config.max_session_bytes)?;
        let mut approvals = ApprovalLedger::new(config.approver_key()?);
        let mut observed: HashMap<String, Vec<SpanId>> = HashMap::new();
        let mut rights = match &config.capabilities {
            Some(capabilities) => Some(Rights {
                ledger: CapabilityLedger::new(capabilities.issuer_key()?),
                own: Chain::new(),
                revocations: capabilities.revocations_dir.clone(),
            }),
            None => None,
        };
        let mut swarms = match &config.agents {
            Some(agents) => Some(Swarms::new(agents)?),
            None => None,
        };
        let key: SigningKey = config.log_key()?;
        let now = system_clock();
        let audit =
            AuditLog::open(&config.audit_log, key, config.checkpoint_every, now, |record| {
                approvals.restore(record);
                if let Some(rights) = &mut rights {
                    rights.restore(record);
                }
                if let Some(swarms) = &mut swarms {
                    swarms.restore(record);
                }
                if record.event.kind == EventKind::InputObserved {
                    let payload: Option<serde_json::Value> =
                        serde_json::from_str(record.payload.get()).ok();
                    let id = payload.as_ref().and_then(|p| p.get("span_id")?.as_str());
                    observed
                        .entry(record.event.session_id.clone())
                        .or_default()
                        .push(id.unwrap_or("unreadable").to_owned());
                }
            })?;
        let mut gateway = Self::new(Components {
            taint: Box::new(taint),
            policy: Box::new(policy),
            audit: Box::new(audit),
            approvals,
            clock: Box::new(system_clock),
            decision_timeout: Duration::from_millis(config.decision_timeout_ms),
        });
        gateway.observed = observed;
        gateway.rights = rights;
        gateway.swarms = swarms;
        gateway.answers = Some(config.approvals_dir.clone());
        Ok(gateway)
    }

    /// Registers content on its way to the agent. If this fails the content
    /// must be withheld: later actions could not be traced back to it.
    pub fn observe(
        &mut self,
        session_id: &str,
        source: SourceKind,
        trust: Trust,
        origin: &str,
        content: String,
    ) -> Result<SpanId, ObserveError> {
        self.register(session_id, source, trust, origin, content, Map::new())
    }

    /// [`Self::observe`] with more to record about the content.
    fn register(
        &mut self,
        session_id: &str,
        source: SourceKind,
        trust: Trust,
        origin: &str,
        content: String,
        mut payload: Map<String, Value>,
    ) -> Result<SpanId, ObserveError> {
        let input = ObservedInput {
            contract_version: ContractVersion::CURRENT,
            session_id: session_id.to_owned(),
            source,
            trust,
            origin: origin.to_owned(),
            content,
        };
        let id = self.parts.taint.observe(&input)?;
        self.observed.entry(session_id.to_owned()).or_default().push(id.clone());
        for (name, value) in [
            ("span_id", json!(id)),
            ("source", json!(source)),
            ("trust", json!(trust)),
            ("origin", json!(origin)),
            ("bytes", json!(input.content.len())),
            ("sha256", json!(sha256_hex(&input.content))),
        ] {
            payload.insert(name.to_owned(), value);
        }
        let now = (self.parts.clock)();
        self.parts.audit.append(
            session_id,
            EventKind::InputObserved,
            &payload.into(),
            None,
            now,
        )?;
        Ok(id)
    }

    /// Sets the capability of requests that do not present their own.
    pub fn present(&mut self, chain: Chain) {
        if let Some(rights) = &mut self.rights {
            rights.own = chain;
        }
    }

    /// Decides one action. The decision is on disk before this returns, and an
    /// action whose decision could not be recorded is not released.
    pub fn authorize(
        &mut self,
        request: ActionRequest,
        risk: RiskTier,
        approval: Option<&str>,
    ) -> Outcome {
        let own = self.rights.as_ref().map(|r| r.own.clone()).unwrap_or_default();
        self.authorize_under(own, request, risk, approval)
    }

    /// [`Self::authorize`] for an agent that presents a capability of its own,
    /// such as one that was delegated to it. The action is then that agent's.
    pub fn authorize_under(
        &mut self,
        chain: Chain,
        request: ActionRequest,
        risk: RiskTier,
        approval: Option<&str>,
    ) -> Outcome {
        self.decide(chain, request, risk, approval, None)
    }

    /// `objection` is a reason to refuse that the caller found.
    fn decide(
        &mut self,
        chain: Chain,
        mut request: ActionRequest,
        risk: RiskTier,
        approval: Option<&str>,
        objection: Option<&str>,
    ) -> Outcome {
        let started = Instant::now();
        let holder = self.rights.as_ref().and_then(|r| r.ledger.holder(&chain).ok());
        if let Some(holder) = holder {
            request.agent_id = holder.to_owned();
        }
        let session = request.session_id.clone();
        request.observed_inputs = self.observed.get(&session).cloned().unwrap_or_default();
        let digest = request.digest();
        let policy_digest = self.parts.policy.policy_digest().to_owned();

        let settled = self
            .settle_stop(&session)
            .and_then(|()| self.settle_revocations(&chain, &session))
            .and_then(|()| self.settle_denials(&digest, &session));
        if settled.is_err() {
            return Outcome::Blocked(PolicyDecision::fail_closed(
                &request,
                self.parts.audit.next_sequence(),
                &policy_digest,
                "audit-unavailable",
            ));
        }
        let denied = self.parts.approvals.is_denied(&digest, &session);
        let stopped = self.parts.approvals.is_stopped(&session);
        // Nobody can approve these; asking must not use an approval up.
        let hopeless = stopped || objection.is_some();
        let now = (self.parts.clock)();
        let right = match &self.rights {
            Some(rights) => rights.ledger.check(&chain, &request, now).map(|()| ids(&chain)),
            None => Ok(Vec::new()),
        };
        // Stock clients can only repeat a call; they cannot attach a token.
        let tokens = match approval {
            // Nobody can approve what the agent has no right to do.
            _ if hopeless || right.is_err() => Vec::new(),
            Some(token) => vec![token.to_owned()],
            None if denied => Vec::new(),
            None => self.answers(&digest, &session, "token"),
        };

        let mut rejected = None;
        let mut spent = None;
        for token in tokens {
            let now = (self.parts.clock)();
            match self.parts.approvals.redeem(&token, &digest, &session, now) {
                Err(error) => rejected = Some(error),
                Ok(claims) => {
                    // Recorded before use, so no restart can make it valid again.
                    let recorded = serde_json::to_value(&claims)
                        .map_err(|e| AuditError(e.to_string()))
                        .and_then(|payload| {
                            self.parts.audit.append(
                                &session,
                                EventKind::ApprovalConsumed,
                                &payload,
                                Some(&claims.decision_id),
                                now,
                            )
                        });
                    if recorded.is_err() {
                        return Outcome::Blocked(PolicyDecision::fail_closed(
                            &request,
                            self.parts.audit.next_sequence(),
                            &policy_digest,
                            "audit-unavailable",
                        ));
                    }
                    spent = Some(claims);
                    break;
                }
            }
        }

        // Sequence numbers are never reused, so they tell repeated actions apart.
        let nonce = self.parts.audit.next_sequence();
        let fail =
            |reason: &str| PolicyDecision::fail_closed(&request, nonce, &policy_digest, reason);
        let analysis = catch_unwind(AssertUnwindSafe(|| self.parts.taint.analyze(&request)));
        let input = PolicyInput {
            contract_version: ContractVersion::CURRENT,
            request: request.clone(),
            risk,
            provenance: analysis.ok().and_then(Result::ok),
            approval_validated: spent.is_some(),
            nonce,
        };
        let evaluated = catch_unwind(AssertUnwindSafe(|| self.parts.policy.evaluate(&input)));
        let mut decision = match evaluated {
            Ok(decision) if decision.action_digest == digest => decision,
            Ok(_) => fail("decision-for-another-action"),
            Err(_) => fail("policy-engine-failure"),
        };
        if started.elapsed() > self.parts.decision_timeout {
            decision = fail("decision-timeout");
        }
        if let Some(swarms) = &mut self.swarms {
            swarms.hold_repeats(&mut decision, spent.is_some(), now);
        }
        if denied {
            decision = fail("denied-by-approver");
        }
        if let Some(reason) = objection {
            decision = fail(reason);
        }
        if let Err(error) = &right {
            decision = fail(error.code());
        }
        if stopped {
            decision = fail("session-stopped");
        }

        let record = DecisionRecord {
            decision,
            action: redact(request.clone()),
            approval: spent,
            capabilities: right.unwrap_or_default(),
        };
        let decided_at = (self.parts.clock)();
        let recorded = serde_json::to_value(&record)
            .map_err(|e| AuditError(e.to_string()))
            .and_then(|payload| {
                let id = Some(record.decision.decision_id.as_str());
                self.parts.audit.append(&session, EventKind::Decision, &payload, id, decided_at)
            });
        if recorded.is_err() {
            return Outcome::Blocked(fail("audit-unavailable"));
        }
        if let Some(rights) = &mut self.rights {
            rights.count(&record);
        }
        if let Some(swarms) = &mut self.swarms {
            swarms.count(&record.decision, decided_at);
        }
        let decision = record.decision;
        match decision.verdict {
            Verdict::Allow => {
                Outcome::Released(Permit { request, decision, provenance: input.provenance })
            }
            Verdict::Confirm => {
                self.parts.approvals.hold(&decision, &session);
                Outcome::Held { decision, rejected }
            }
            Verdict::Block => Outcome::Blocked(decision),
        }
    }

    /// What approvers left for earlier, identical actions.
    fn answers(&self, digest: &str, session: &str, kind: &str) -> Vec<String> {
        let Some(folder) = &self.answers else { return Vec::new() };
        let ids = self.parts.approvals.held_for(digest, session);
        let texts =
            ids.filter_map(|id| std::fs::read_to_string(folder.join(format!("{id}.{kind}"))).ok());
        texts.map(|text| text.trim().to_owned()).collect()
    }

    /// Takes over the approver's word that the session is over.
    fn settle_stop(&mut self, session: &str) -> Result<(), AuditError> {
        let Some(folder) = &self.answers else { return Ok(()) };
        if self.parts.approvals.is_stopped(session) {
            return Ok(());
        }
        let file = folder.join(stop_file(session));
        let text = match std::fs::read_to_string(&file) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(AuditError(format!("{}: {e}", file.display()))),
        };
        // One that is not signed by the approver means nothing.
        if self.parts.approvals.stop(&text, session) {
            let (kind, now) = (EventKind::SessionStopped, (self.parts.clock)());
            self.parts.audit.append(session, kind, &json!({}), None, now)?;
        }
        Ok(())
    }

    /// Takes over revocations of the capabilities in `chain`. They are recorded,
    /// so removing the file does not give the right back.
    fn settle_revocations(&mut self, chain: &Chain, session: &str) -> Result<(), AuditError> {
        let Some(rights) = &mut self.rights else { return Ok(()) };
        for id in ids(chain) {
            // Anything else than an id would name a file elsewhere.
            if rights.ledger.is_revoked(&id) || !is_id(&id) {
                continue;
            }
            let file = rights.revocations.join(format!("{id}.revoked"));
            let text = match std::fs::read_to_string(&file) {
                Ok(text) => text,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(AuditError(format!("{}: {e}", file.display()))),
            };
            // One that is not signed by the issuer means nothing.
            if rights.ledger.revoke(&id, &text) {
                let payload = json!({ "capability": id });
                let (kind, now) = (EventKind::CapabilityRevoked, (self.parts.clock)());
                self.parts.audit.append(session, kind, &payload, None, now)?;
            }
        }
        Ok(())
    }

    /// Takes over denials of this action. They are recorded, so a restart does
    /// not forget them.
    fn settle_denials(&mut self, digest: &str, session: &str) -> Result<(), AuditError> {
        for denial in self.answers(digest, session, "denied") {
            // One that is not signed by the approver means nothing.
            let Ok(claims) = self.parts.approvals.deny(&denial, digest, session) else { continue };
            let payload = serde_json::to_value(&claims).map_err(|e| AuditError(e.to_string()))?;
            let (now, id) = ((self.parts.clock)(), Some(claims.decision_id.as_str()));
            self.parts.audit.append(session, EventKind::ApprovalDenied, &payload, id, now)?;
        }
        Ok(())
    }
}

impl Rights {
    /// Replays one verified audit record.
    fn restore(&mut self, record: &Record) {
        let payload = record.payload.get();
        match record.event.kind {
            EventKind::Decision => {
                if let Ok(found) = serde_json::from_str(payload) {
                    self.count(&found);
                }
            }
            EventKind::CapabilityRevoked => {
                let payload: serde_json::Value = serde_json::from_str(payload).unwrap_or_default();
                if let Some(id) = payload.get("capability").and_then(|id| id.as_str()) {
                    self.ledger.restore_revocation(id);
                }
            }
            EventKind::AgentSpawned => {
                if let Ok(started) = serde_json::from_str::<agents::Started>(payload) {
                    self.ledger.record_child(&started.parent, &started.capability);
                }
            }
            _ => {}
        }
    }

    fn count(&mut self, record: &DecisionRecord) {
        if record.decision.verdict == Verdict::Allow {
            self.ledger.record(&record.capabilities);
        }
    }
}

/// The action as stored in the log. Text and secrets are kept as digests; the
/// evidence shows the parts that mattered. Observed inputs have their own
/// events.
fn redact(mut action: ActionRequest) -> ActionRequest {
    for argument in action.arguments.values_mut() {
        if matches!(argument.kind, ArgumentKind::Content | ArgumentKind::Opaque) {
            let text = canonical_json(&argument.value);
            argument.value = json!({ "sha256": sha256_hex(&text), "bytes": text.len() });
        }
    }
    action.observed_inputs.clear();
    action
}

/// A decision in words, for the agent's error message and the approver.
pub fn explain(decision: &PolicyDecision) -> String {
    let verdict = match decision.verdict {
        Verdict::Allow => "allowed",
        Verdict::Confirm => "held for approval",
        Verdict::Block => "blocked",
    };
    let mut text = format!("Action {verdict} ({}).", decision.reason_code);
    for item in decision.evidence.iter().take(8) {
        let origin = match (item.tainted, item.source_span_ids.first()) {
            (true, Some(source)) => format!("came from untrusted content {source}"),
            (true, None) => "came from untrusted content".to_owned(),
            (false, _) => "has no known origin".to_owned(),
        };
        let role = serde_json::to_value(item.role).unwrap_or_default();
        // Writing to a String cannot fail.
        let _ = write!(
            text,
            "\n- {}{}: {} {:?} {origin}",
            item.argument,
            item.pointer,
            role.as_str().unwrap_or("part").replace('_', " "),
            item.excerpt,
        );
    }
    let _ = write!(text, "\nDecision {}", decision.decision_id);
    text
}
