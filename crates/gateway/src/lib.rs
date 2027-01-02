//! AgentTaint Gateway: decides whether an AI agent's tool calls and HTTP
//! requests may go ahead, based on where their arguments came from.
//!
//! [`Gateway`] is the decision path. [`McpFirewall`] and
//! [`Gateway::authorize_http`] normalise protocol traffic into it and enforce
//! its answer. An action can only be carried out with a [`Permit`], and a
//! `Permit` only exists once the decision behind it is durably recorded.

mod access;
pub mod agents;
mod anchors;
mod approvals;
mod budgets;
mod collected;
mod config;
mod control;
pub mod dashboard;
pub mod egress;
pub mod evaluate;
mod files;
pub mod fleet;
mod http;
pub mod interceptors;
mod mcp;
pub mod mcp_http;
mod meter;
mod mirror;
#[cfg(not(fuzzing))]
mod oidc;
#[cfg(fuzzing)]
pub mod oidc;
mod policies;
pub mod policy_bundle;
mod privacy;
pub mod replay;
pub mod rewind;
mod roles;
#[cfg(not(fuzzing))]
mod wire;
#[cfg(fuzzing)]
pub mod wire;
pub mod workspace;
mod world;

pub use agent_os_capabilities::Chain;
pub use anchors::anchor;
use approvals::stop_file;
pub use approvals::{Approver, ExportError, Resolution, ResolveError};
pub use budgets::{BudgetsConfig, ModelPrice, usage};
pub use config::{
    AgentsConfig, AnchoringConfig, CapabilityConfig, Config, ConfigError, FilesConfig, FleetAccess,
    SignInConfig, TimestampConfig, ToolConfig, WorkspaceConfig,
};
pub use control::{ControlConfig, apply};
pub use http::{HttpRequest, InvalidHttpRequest};
pub use mcp::{McpFirewall, Route};
pub use privacy::PrivacyConfig;
pub use roles::{Right, Role};

use agent_os_audit_log::{
    ApprovalError, ApprovalLedger, KeyError, OpenError, Place, PrivacyError, Record, VerifyingKey,
    reveal,
};
use agent_os_capabilities::{CapabilityLedger, ids, is_id, is_metered};
use agent_os_contracts::{
    ActionRequest, ArgumentKind, AuditError, AuditSink, BudgetCharge, BudgetKind, CapabilityClaims,
    CapabilityToken, ContractVersion, DecisionRecord, EventKind, ObservedInput, PolicyDecision,
    PolicyEngine, PolicyInput, ProvenanceReport, RiskTier, SourceKind, SpanId, TaintAnalyzer,
    TaintError, Trust, Usage, Verdict, canonical_json, sha256_hex,
};
use agent_os_policy_engine::{CedarPolicyEngine, PolicyLoadError};
use agent_os_replay_db::{Recorder, Run};
use agent_os_taint_engine::{InvalidAllowlistEntry, TaintEngine};
use agents::Swarms;
use privacy::Privacy;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use world::{Call, World, Write};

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
    #[error("cannot anchor the audit log: {0}")]
    Anchoring(std::io::Error),
    #[error("the journal of calls cannot be used: {0}")]
    Rewind(String),
    #[error("the keys of the audit log: {0}")]
    PrivacyKeys(#[from] KeyError),
    #[error("cannot go on with this log: {0}")]
    Privacy(#[from] PrivacyError),
    #[error("cannot go on with this log: what event {0} counts against budgets cannot be read")]
    Uncounted(u64),
    #[error("cannot record: {0}")]
    Recording(#[from] std::io::Error),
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
    /// Something is reserved for it, and what it used has to be settled.
    is_metered: bool,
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
    /// Capabilities whose claims are in the log.
    introduced: BTreeMap<String, CapabilityClaims>,
    /// The first event whose amounts could not be read.
    uncounted: Option<u64>,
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
    /// Set when forwarded calls are journaled.
    journal: Option<rewind::Journal>,
    /// Set when the log is protected.
    privacy: Option<Arc<Privacy>>,
    /// The last decision that was logged, in clear text. For simulations.
    decided: Option<PolicyDecision>,
    world: World,
}

/// What a gateway knows from its log.
struct Memory {
    approvals: ApprovalLedger,
    rights: Option<Rights>,
    swarms: Option<Swarms>,
    observed: HashMap<String, Vec<SpanId>>,
    /// What the log says about policy bundles, oldest first.
    activations: Vec<String>,
    journal: Option<rewind::Journal>,
}

impl Memory {
    fn new(
        config: &Config,
        approver: VerifyingKey,
        issuer: Option<VerifyingKey>,
    ) -> Result<Self, ConfigError> {
        let rights =
            config.capabilities.as_ref().zip(issuer).map(|(capabilities, issuer)| Rights {
                ledger: CapabilityLedger::new(issuer),
                own: Chain::new(),
                revocations: capabilities.revocations_dir.clone(),
                introduced: BTreeMap::new(),
                uncounted: None,
            });
        let swarms = config.agents.as_ref().map(Swarms::new).transpose()?;
        let approvals = ApprovalLedger::new(approver);
        let (observed, activations) = (HashMap::new(), Vec::new());
        let journal = config.rewind.as_ref().map(|_| rewind::Journal::default());
        Ok(Self { approvals, rights, swarms, observed, activations, journal })
    }

    /// Fails if something that was used up could not be counted.
    fn check(&self) -> Result<(), StartError> {
        match self.rights.as_ref().and_then(|rights| rights.uncounted) {
            Some(sequence) => Err(StartError::Uncounted(sequence)),
            None => Ok(()),
        }
    }

    /// Replays one verified audit record.
    fn restore(&mut self, record: &Record) {
        self.approvals.restore(record);
        if let Some(rights) = &mut self.rights {
            rights.restore(record);
        }
        if let Some(swarms) = &mut self.swarms {
            swarms.restore(record);
        }
        if let Some(journal) = &mut self.journal {
            journal.restore(record);
        }
        if record.event.kind == EventKind::PolicyActivated {
            self.activations.push(record.payload.get().to_owned());
        }
        if record.event.kind == EventKind::InputObserved {
            let payload: Option<Value> = serde_json::from_str(record.payload.get()).ok();
            let id = payload.as_ref().and_then(|p| p.get("span_id")?.as_str());
            let session = record.event.session_id.clone();
            let id = id.unwrap_or("unreadable").to_owned();
            self.observed.entry(session).or_default().push(id);
        }
    }
}

pub fn system_clock() -> u64 {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}

impl Gateway {
    pub fn new(parts: Components) -> Self {
        let (observed, world) = (HashMap::new(), World::Live);
        Self {
            parts,
            rights: None,
            swarms: None,
            observed,
            answers: None,
            journal: None,
            privacy: None,
            decided: None,
            world,
        }
    }

    /// Builds a gateway from configuration. Fails if the policy does not load
    /// or is older than the one before, or the existing audit log does not
    /// verify or cannot be read with the keys that are there.
    pub fn open(config: &Config) -> Result<Self, StartError> {
        config.demand_policy()?;
        let policy = Box::new(CedarPolicyEngine::new(config.policy.clone())?);
        let taint = Box::new(taint_engine(config)?);
        let approver = config.approver_key()?;
        let issuer = config.capabilities.as_ref().map(CapabilityConfig::issuer_key).transpose()?;
        let mut memory = Memory::new(config, approver, issuer)?;
        let privacy = config.privacy.as_ref().map(PrivacyConfig::open).transpose()?;
        let keys = privacy.as_ref().map(|p| &p.keys);
        let now = system_clock();
        let mut readable = Ok(());
        let mut audit = anchors::open_log(config, now, |record| match reveal(keys, record) {
            Ok(record) => memory.restore(&record),
            // Without it, a denial or a budget could be forgotten.
            Err(error) if readable.is_ok() => readable = Err(error),
            Err(_) => {}
        })?;
        readable?;
        memory.check()?;
        policy_bundle::activate(config, &memory.activations, &mut audit, now)?;
        if let Some((rewind, journal)) = config.rewind.as_ref().zip(memory.journal.take()) {
            memory.journal =
                Some(journal.open(rewind, &config.audit_log, &mut audit, privacy.as_ref(), now)?);
        }
        let mut world = World::Live;
        if let Some(path) = &config.recording {
            let mut recorder = Recorder::open(path)?;
            let first = audit.next_sequence();
            let mut setup = serde_json::to_value(replay::Setup::new(config, approver, issuer))
                .map_err(std::io::Error::from)?;
            if let Some(keys) = keys {
                setup = keys.seal(&world::place_of_run(first), &setup)?;
            }
            let program = env!("CARGO_PKG_VERSION").to_owned();
            recorder.start(&Run { first, program, setup })?;
            world = World::Recorded(recorder, None);
        }
        Ok(Self::assemble(config, memory, taint, policy, Box::new(audit), privacy, world))
    }

    fn assemble(
        config: &Config,
        memory: Memory,
        taint: Box<dyn TaintAnalyzer>,
        policy: Box<dyn PolicyEngine>,
        audit: Box<dyn AuditSink>,
        privacy: Option<Privacy>,
        world: World,
    ) -> Self {
        Self {
            parts: Components {
                taint,
                policy,
                audit,
                approvals: memory.approvals,
                clock: Box::new(system_clock),
                decision_timeout: Duration::from_millis(config.decision_timeout_ms),
            },
            rights: memory.rights,
            swarms: memory.swarms,
            observed: memory.observed,
            answers: Some(config.approvals_dir.clone()),
            journal: memory.journal,
            privacy: privacy.map(Arc::new),
            decided: None,
            world,
        }
    }

    fn now(&mut self) -> u64 {
        self.world.ask(0, &self.parts.clock)
    }

    /// The text somebody may have left in `file`.
    fn read_answer(&mut self, file: &Path) -> Result<Option<String>, AuditError> {
        let answer =
            self.world.ask(Err("not recorded".to_owned()), || {
                match std::fs::read_to_string(file) {
                    Ok(text) => Ok(Some(text)),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                    Err(e) => Err(format!("{}: {e}", file.display())),
                }
            });
        answer.map_err(AuditError)
    }

    fn append(
        &mut self,
        session_id: &str,
        kind: EventKind,
        payload: &Value,
        decision_id: Option<&str>,
        now: u64,
    ) -> Result<(), AuditError> {
        let fate = self.world.played();
        let failed = || AuditError("the write failed".to_owned());
        if fate == Some(Write::Failed) {
            return Err(failed());
        }
        let audit = &mut self.parts.audit;
        let before = audit.next_sequence();
        let place = Place { sequence: before, session_id, kind, decision_id, timestamp_ms: now };
        let done = privacy::stored(self.privacy.as_deref(), place, payload)
            .map_err(|e| AuditError(e.to_string()))
            .and_then(|stored| audit.append(session_id, kind, &stored, decision_id, now));
        self.world.note(&match done {
            Ok(_) => Write::Done,
            Err(_) if audit.next_sequence() > before => Write::Unsealed,
            Err(_) => Write::Failed,
        });
        if fate == Some(Write::Unsealed) {
            return Err(failed());
        }
        if let (None, Err(error)) = (fate, &done) {
            // The agent only learns that the log is not available.
            eprintln!("agenttaint-gateway: {error}");
        }
        done.map(|_| ())
    }

    /// Records the request that comes next.
    fn begin(&mut self, call: impl FnOnce() -> Call) {
        self.world.begin(self.parts.audit.next_sequence(), call);
    }

    /// If this fails, the caller must not get what it asked for.
    fn finish(&mut self) -> Result<(), AuditError> {
        let keys = self.privacy.as_ref().map(|p| &p.keys);
        self.world.finish(self.parts.audit.next_sequence(), keys)
    }

    /// Registers content on its way to the agent. If this fails the content
    /// must be withheld: later actions could not be traced back to it.
    ///
    /// A file is always untrusted here. Only [`Self::observe_from`] knows more.
    pub fn observe(
        &mut self,
        session_id: &str,
        source: SourceKind,
        trust: Trust,
        origin: &str,
        content: String,
    ) -> Result<SpanId, ObserveError> {
        let trust = if source == SourceKind::File { Trust::Untrusted } else { trust };
        self.observe_with(session_id, source, trust, origin, content, Map::new())
    }

    /// [`Self::observe`] with more to record about the content.
    fn observe_with(
        &mut self,
        session_id: &str,
        source: SourceKind,
        trust: Trust,
        origin: &str,
        content: String,
        details: Map<String, Value>,
    ) -> Result<SpanId, ObserveError> {
        self.begin(|| Call::Observe {
            session: session_id.to_owned(),
            source,
            trust,
            origin: origin.to_owned(),
            content: content.clone(),
            details: details.clone(),
        });
        let id = self.register(session_id, source, trust, origin, content, details);
        self.finish()?;
        id
    }

    /// The same as part of another request.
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
        let now = self.now();
        self.append(session_id, EventKind::InputObserved, &payload.into(), None, now)?;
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
        self.authorize_under(self.own(), request, risk, approval)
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
        self.authorize_use(chain, request, risk, approval, Usage::default())
    }

    /// [`Self::authorize_under`] for an action that uses up more than a call.
    /// `needs` is reserved if it is released, and has to be there.
    fn authorize_use(
        &mut self,
        chain: Chain,
        request: ActionRequest,
        risk: RiskTier,
        approval: Option<&str>,
        needs: Usage,
    ) -> Outcome {
        // What a model reads and writes was handed in to be counted.
        let counts = self.rights.is_some() && (is_metered(&chain) || needs.tokens > 0);
        let needs = if counts { needs } else { Usage::default() };
        self.begin(|| Call::Authorize {
            chain: chain.clone(),
            request: request.clone(),
            risk,
            approval: approval.map(str::to_owned),
            needs,
        });
        let outcome = self.decide(chain, request, risk, approval, None, needs);
        match self.finish() {
            Ok(()) => outcome,
            Err(_) => Outcome::Blocked(withdrawn(outcome.decision())),
        }
    }

    /// `objection` is a reason to refuse that the caller found.
    fn decide(
        &mut self,
        chain: Chain,
        mut request: ActionRequest,
        risk: RiskTier,
        approval: Option<&str>,
        objection: Option<&str>,
        needs: Usage,
    ) -> Outcome {
        let started = Instant::now();
        let holder = self.rights.as_ref().and_then(|r| r.ledger.holder(&chain).ok());
        if let Some(holder) = holder {
            request.agent_id = holder.to_owned();
        }
        let session = request.session_id.clone();
        request.observed_inputs = self.observed.get(&session).cloned().unwrap_or_default();
        let plain_digest = request.digest();
        let digest = self.log_digest(&plain_digest, &session);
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
        let now = self.now();
        let right = match &self.rights {
            Some(rights) => rights.ledger.check(&chain, &request, now).map(|()| ids(&chain)),
            None => Ok(Vec::new()),
        };
        if right.is_ok() && self.introduce(&chain, &session, now).is_err() {
            return Outcome::Blocked(PolicyDecision::fail_closed(
                &request,
                self.parts.audit.next_sequence(),
                &policy_digest,
                "audit-unavailable",
            ));
        }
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
            let now = self.now();
            match self.parts.approvals.redeem(&token, &digest, &session, now) {
                Err(error) => rejected = Some(error),
                Ok(claims) => {
                    // Recorded before use, so no restart can make it valid again.
                    let recorded = serde_json::to_value(&claims)
                        .map_err(|e| AuditError(e.to_string()))
                        .and_then(|payload| {
                            let (kind, id) = (EventKind::ApprovalConsumed, &claims.decision_id);
                            self.append(&session, kind, &payload, Some(id), now)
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
        let privacy = self.privacy.clone();
        let keyed = |mut decision: PolicyDecision| {
            if let Some(privacy) = &privacy {
                privacy.key_digests(&mut decision, &digest);
            }
            decision
        };
        let fail = |reason: &str| {
            keyed(PolicyDecision::fail_closed(&request, nonce, &policy_digest, reason))
        };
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
            Ok(decision) if decision.action_digest == plain_digest => keyed(decision),
            Ok(_) => fail("decision-for-another-action"),
            Err(_) => fail("policy-engine-failure"),
        };
        let limit = self.parts.decision_timeout;
        if self.world.ask(true, || started.elapsed() > limit) {
            decision = fail("decision-timeout");
        }
        // Reservations have no text, so two of one size are not the same call. A
        // request that the gateway sends itself has all of it.
        let is_reservation = needs.tokens > 0 && needs.network_bytes == 0;
        let can_repeat = !is_reservation && !files::is_by_command(&request);
        if let Some(swarms) = self.swarms.as_mut().filter(|_| can_repeat) {
            swarms.hold_repeats(&mut decision, spent.is_some(), now);
        }
        let mut shortages = match &self.rights {
            Some(rights) if right.is_ok() => rights.ledger.budgets.shortages(&chain, &needs),
            _ => Vec::new(),
        };
        let is_agreed = spent.as_ref().is_some_and(|claims| {
            self.rights.as_ref().is_some_and(|r| r.ledger.budgets.was_shown(&claims.decision_id))
        });
        if !shortages.is_empty() {
            let rule = "budget-exhausted".to_owned();
            if decision.verdict == Verdict::Allow && !is_agreed {
                decision.verdict = Verdict::Confirm;
                decision.reason_code = rule.clone();
                decision.matched_rules.insert(0, rule);
            } else {
                decision.matched_rules.push(rule);
            }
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
        if decision.verdict == Verdict::Block {
            // There are other reasons, and nobody can approve it.
            shortages.clear();
        }

        let is_metered = decision.verdict == Verdict::Allow && !needs.is_zero();
        let record = DecisionRecord {
            reserved: is_metered.then_some(needs),
            shortages,
            decision,
            action: redact(request.clone()),
            approval: spent,
            capabilities: right.unwrap_or_default(),
            decided_in_us: self.world.ask(None, || {
                Some(u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX))
            }),
        };
        let decided_at = self.now();
        let recorded = serde_json::to_value(&record)
            .map_err(|e| AuditError(e.to_string()))
            .and_then(|payload| {
                let id = Some(record.decision.decision_id.as_str());
                self.append(&session, EventKind::Decision, &payload, id, decided_at)
            });
        if self.parts.audit.next_sequence() > nonce {
            self.decided = Some(record.decision.clone());
        }
        if recorded.is_err() {
            return Outcome::Blocked(fail("audit-unavailable"));
        }
        if let Some(rights) = &mut self.rights {
            rights.count(&record, &chain);
        }
        if let Some(swarms) = &mut self.swarms {
            if !files::is_by_command(&request) {
                swarms.count(&record.decision, decided_at);
            }
        }
        let decision = record.decision;
        match decision.verdict {
            Verdict::Allow => {
                let provenance = input.provenance;
                Outcome::Released(Permit { request, decision, provenance, is_metered })
            }
            Verdict::Confirm => {
                self.parts.approvals.hold(&decision, &session);
                Outcome::Held { decision, rejected }
            }
            Verdict::Block => Outcome::Blocked(decision),
        }
    }

    /// The digest that the log has for an action. One that was denied or held
    /// before the key changed, or before there was one, keeps what it had.
    fn log_digest(&self, digest: &str, session: &str) -> String {
        let Some(privacy) = &self.privacy else { return digest.to_owned() };
        let mut all = privacy.keys.digests(digest);
        all.push(digest.to_owned());
        let known = all.iter().position(|d| self.parts.approvals.knows(d, session));
        all.swap_remove(known.unwrap_or(0))
    }

    /// What approvers left for earlier, identical actions.
    fn answers(&mut self, digest: &str, session: &str, kind: &str) -> Vec<String> {
        let Some(folder) = self.answers.clone() else { return Vec::new() };
        let ids = self.parts.approvals.held_for(digest, session);
        let mut files: Vec<_> = ids.map(|id| folder.join(format!("{id}.{kind}"))).collect();
        // The ledger has no order, and a replay needs one.
        files.sort();
        let texts = files.iter().filter_map(|file| self.read_answer(file).ok().flatten());
        texts.map(|text| text.trim().to_owned()).collect()
    }

    /// Takes over the approver's word that the session is over.
    fn settle_stop(&mut self, session: &str) -> Result<(), AuditError> {
        let Some(folder) = &self.answers else { return Ok(()) };
        if self.parts.approvals.is_stopped(session) {
            return Ok(());
        }
        let file = folder.join(stop_file(session));
        let Some(text) = self.read_answer(&file)? else { return Ok(()) };
        // One that is not signed by the approver means nothing.
        if self.parts.approvals.stop(&text, session) {
            let (kind, now) = (EventKind::SessionStopped, self.now());
            self.append(session, kind, &json!({}), None, now)?;
        }
        Ok(())
    }

    /// Takes over revocations of the capabilities in `chain`. They are recorded,
    /// so removing the file does not give the right back.
    fn settle_revocations(&mut self, chain: &Chain, session: &str) -> Result<(), AuditError> {
        for id in ids(chain) {
            let Some(rights) = &self.rights else { return Ok(()) };
            // Anything else than an id would name a file elsewhere.
            if rights.ledger.is_revoked(&id) || !is_id(&id) {
                continue;
            }
            let file = rights.revocations.join(format!("{id}.revoked"));
            let Some(text) = self.read_answer(&file)? else { continue };
            // One that is not signed by the issuer means nothing.
            if self.rights.as_mut().is_some_and(|r| r.ledger.revoke(&id, &text)) {
                let payload = json!({ "capability": id });
                let (kind, now) = (EventKind::CapabilityRevoked, self.now());
                self.append(session, kind, &payload, None, now)?;
            }
        }
        Ok(())
    }

    /// Records what the capabilities in `chain` grant, each of them once. The
    /// decisions name only their ids.
    fn introduce(&mut self, chain: &Chain, session: &str, now: u64) -> Result<(), AuditError> {
        for token in chain {
            let id = &token.claims.revocation_id;
            if self.rights.as_ref().is_none_or(|r| r.introduced.contains_key(id)) {
                continue;
            }
            let payload = json!(token.claims);
            self.append(session, EventKind::CapabilityPresented, &payload, None, now)?;
            if let Some(rights) = &mut self.rights {
                rights.introduced.insert(id.clone(), token.claims.clone());
            }
        }
        Ok(())
    }

    /// Records how a command ran that the decision `decision_id` allowed.
    fn record_run(
        &mut self,
        session: &str,
        decision_id: &str,
        run: Value,
    ) -> Result<(), AuditError> {
        self.begin(|| Call::Ran {
            session: session.to_owned(),
            decision_id: decision_id.to_owned(),
            run: run.clone(),
        });
        let now = self.now();
        let done = self.append(session, EventKind::SandboxRan, &run, Some(decision_id), now);
        self.finish()?;
        done
    }

    /// Takes over denials of this action. They are recorded, so a restart does
    /// not forget them.
    fn settle_denials(&mut self, digest: &str, session: &str) -> Result<(), AuditError> {
        for denial in self.answers(digest, session, "denied") {
            // One that is not signed by the approver means nothing.
            let Ok(claims) = self.parts.approvals.deny(&denial, digest, session) else { continue };
            let payload = serde_json::to_value(&claims).map_err(|e| AuditError(e.to_string()))?;
            let (now, id) = (self.now(), Some(claims.decision_id.as_str()));
            self.append(session, EventKind::ApprovalDenied, &payload, id, now)?;
        }
        Ok(())
    }
}

fn taint_engine(config: &Config) -> Result<TaintEngine, InvalidAllowlistEntry> {
    let mut allowlist = config.allowlist.clone();
    let scope = |path: &PathBuf| format!("{}/", path.display());
    allowlist.extend(config.workspace.iter().map(|w| scope(&w.root)));
    // Otherwise a command could not read what the operator gave it.
    let decided = config.workspace.iter().filter(|w| w.files.is_some());
    allowlist.extend(decided.flat_map(|w| w.read_only_paths.iter().map(scope)));
    TaintEngine::new(&allowlist, config.max_session_bytes)
}

/// What is left of a decision that could not be recorded.
fn withdrawn(decision: &PolicyDecision) -> PolicyDecision {
    let reason = "audit-unavailable".to_owned();
    PolicyDecision {
        verdict: Verdict::Block,
        matched_rules: vec![reason.clone()],
        reason_code: reason,
        ..decision.clone()
    }
}

impl Rights {
    /// Replays one verified audit record.
    fn restore(&mut self, record: &Record) {
        let payload = record.payload.get();
        match record.event.kind {
            EventKind::Decision => match serde_json::from_str(payload) {
                Ok(found) => self.count(&found, &[]),
                Err(_) => self.uncounted = self.uncounted.or(Some(record.event.sequence)),
            },
            EventKind::BudgetCharged => match serde_json::from_str::<BudgetCharge>(payload) {
                Ok(charge) => {
                    let decision = record.event.decision_id.as_deref();
                    self.ledger.budgets.apply(decision, &charge);
                }
                Err(_) => self.uncounted = self.uncounted.or(Some(record.event.sequence)),
            },
            EventKind::CapabilityRevoked => {
                let payload: serde_json::Value = serde_json::from_str(payload).unwrap_or_default();
                if let Some(id) = payload.get("capability").and_then(|id| id.as_str()) {
                    self.ledger.restore_revocation(id);
                }
            }
            EventKind::CapabilityPresented => {
                if let Ok(claims) = serde_json::from_str::<CapabilityClaims>(payload) {
                    self.introduced.insert(claims.revocation_id.clone(), claims);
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

    /// `chain` is empty for a decision from before a restart.
    fn count(&mut self, record: &DecisionRecord, chain: &[CapabilityToken]) {
        let id = &record.decision.decision_id;
        if record.decision.verdict == Verdict::Confirm && !record.shortages.is_empty() {
            self.ledger.budgets.show(id);
        }
        if record.decision.verdict == Verdict::Allow {
            self.ledger.record(&record.capabilities);
            if let Some(amount) = record.reserved {
                let is_agreed =
                    record.shortages.iter().any(|s| s.budget == BudgetKind::NetworkBytes);
                let ids = &record.capabilities;
                self.ledger.budgets.reserve(id, ids, amount, chain, is_agreed);
            }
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
