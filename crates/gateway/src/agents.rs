//! Several agents in one session: they start others, send each other messages
//! and take turns.
//!
//! Every agent asks over the same Unix socket and shows its capability with
//! each request, which says who it is. All of them count as one session for
//! provenance: what one of them read taints the actions of all.

use crate::workspace::{Workspace, refusal};
use crate::world::Call;
use crate::{AgentsConfig, Chain, Config, ConfigError, Gateway, McpFirewall, Outcome};
use agent_os_audit_log::{Record, SigningKey, read_signing_key};
use agent_os_capabilities::{CapabilityError, delegate, ids, is_id};
use agent_os_contracts::{
    ActionRequest, AgentMessage, ArgumentKind, CapabilityBudget, CapabilityClaims, ContractVersion,
    DecisionRecord, EventKind, OperationKind, PolicyDecision, ResourceScope, RiskTier, SourceKind,
    TaintLabel, Trust, TypedArgument, Usage, Verdict,
};
use agent_os_kernel_bus::{Full, Mailboxes};
use agent_os_scheduler::{Limits, Repeats, Swarm, Turns};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

const MAX_CONNECTIONS: usize = 512;
/// Requests one agent can have waiting for their turn.
const MAX_WAITING: usize = 8;
const MAX_UNREAD: usize = 64;
const MAX_PATIENCE: Duration = Duration::from_secs(30);

/// The agent another one wants to start. It never gets more than its starter
/// has.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spawn {
    /// The new agent is called `<starter>/<name>`.
    pub name: String,
    pub operations: Vec<OperationKind>,
    pub resources: BTreeSet<ResourceScope>,
    pub calls: u64,
    #[serde(default)]
    pub children: u32,
    pub minutes: u64,
    /// These three are the starter's own limits if left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_micros: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_bytes: Option<u64>,
}

/// Payload of an [`EventKind::AgentSpawned`] event.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Started {
    pub agent: String,
    pub capability: String,
    pub parent: String,
}

/// Why nothing came of a request.
#[derive(Debug)]
pub enum Refusal {
    Decided(Box<PolicyDecision>),
    Failed(String),
}

impl From<String> for Refusal {
    fn from(why: String) -> Self {
        Self::Failed(why)
    }
}

impl From<Full> for Refusal {
    fn from(_: Full) -> Self {
        Self::Failed("the recipient has too many unread messages".to_owned())
    }
}

/// Counts what the agents of every session do.
pub(crate) struct Swarms {
    limits: Limits,
    issuer: Option<SigningKey>,
    of_session: HashMap<String, Swarm>,
    repeats: Repeats,
}

impl Swarms {
    pub fn new(config: &AgentsConfig) -> Result<Self, ConfigError> {
        let issuer = config.issuer_key.as_ref().map(|file| read_signing_key(file)).transpose()?;
        let (of_session, repeats) = (HashMap::new(), Repeats::default());
        Ok(Self { limits: config.limits.clone(), issuer, of_session, repeats })
    }

    /// Replays one verified audit record.
    pub fn restore(&mut self, record: &Record) {
        let payload = record.payload.get();
        match record.event.kind {
            EventKind::Decision => {
                if let Ok(found) = serde_json::from_str::<DecisionRecord>(payload) {
                    if found.approval.is_some() {
                        self.repeats.forget(&found.decision.action_digest);
                    }
                    self.count(&found.decision, record.event.timestamp_ms);
                }
            }
            EventKind::AgentSpawned => {
                if let Ok(started) = serde_json::from_str::<Started>(payload) {
                    self.record(&record.event.session_id, &started.capability);
                }
            }
            _ => {}
        }
    }

    fn record(&mut self, session: &str, capability: &str) {
        self.of_session.entry(session.to_owned()).or_default().record(capability);
    }

    /// Holds an action that its agent keeps repeating, until a person agrees.
    pub fn hold_repeats(&mut self, decision: &mut PolicyDecision, approved: bool, now: u64) {
        if approved {
            self.repeats.forget(&decision.action_digest);
        } else if decision.verdict == Verdict::Allow
            && self.repeats.is_loop(&self.limits, &decision.action_digest, now)
        {
            decision.verdict = Verdict::Confirm;
            decision.reason_code = "repeated-action".to_owned();
            decision.matched_rules.insert(0, decision.reason_code.clone());
        }
    }

    pub fn count(&mut self, decision: &PolicyDecision, now: u64) {
        if decision.verdict == Verdict::Allow {
            self.repeats.record(&self.limits, &decision.action_digest, now);
        }
    }
}

fn request(
    agent: &str,
    session: &str,
    operation: OperationKind,
    target: &str,
    content: (&str, Value),
) -> ActionRequest {
    let argument = TypedArgument { kind: ArgumentKind::Content, value: content.1 };
    ActionRequest {
        contract_version: ContractVersion::CURRENT,
        agent_id: agent.to_owned(),
        session_id: session.to_owned(),
        operation,
        target: target.to_owned(),
        arguments: BTreeMap::from([(content.0.to_owned(), argument)]),
        declared_lineage: BTreeMap::new(),
        observed_inputs: Vec::new(),
    }
}

fn refused(outcome: Outcome) -> Refusal {
    Refusal::Decided(Box::new(outcome.decision().clone()))
}

impl Gateway {
    /// Starts an agent: returns a capability for it that comes from `chain`.
    pub fn spawn(&mut self, session: &str, chain: Chain, new: &Spawn) -> Result<Chain, Refusal> {
        self.begin(|| Call::Spawn {
            session: session.to_owned(),
            chain: chain.clone(),
            new: new.clone(),
        });
        let started = self.start(session, chain, new);
        self.finish().map_err(|e| e.to_string())?;
        started
    }

    fn start(&mut self, session: &str, chain: Chain, new: &Spawn) -> Result<Chain, Refusal> {
        if !is_id(&new.name) {
            return Err(format!("{:?} is no name for an agent", new.name).into());
        }
        let issuer = self.swarms.as_ref().and_then(|s| s.issuer.clone());
        if !self.world.ask(false, || issuer.is_some()) {
            return Err("agents cannot start others: no issuer_key".to_owned().into());
        }
        let starter = chain.last().map(|token| &token.claims);
        let agent =
            starter.map_or_else(String::new, |s| format!("{}/{}", s.subject_agent, new.name));
        let expires = self.now().saturating_add(new.minutes.saturating_mul(60_000));
        let id = self.world.ask(Err("not recorded".to_owned()), || {
            let mut id = [0u8; 16];
            getrandom::fill(&mut id).map(|()| hex::encode(id)).map_err(|e| e.to_string())
        })?;
        let own = starter.map(|s| s.budget.clone()).unwrap_or_default();
        let claims = CapabilityClaims {
            contract_version: ContractVersion::CURRENT,
            issuer: "gateway".to_owned(),
            subject_agent: agent.clone(),
            session_id: session.to_owned(),
            operations: new.operations.clone(),
            resources: new.resources.clone(),
            budget: CapabilityBudget {
                max_calls: new.calls,
                max_children: new.children,
                max_tokens: new.tokens.or(own.max_tokens),
                max_cost_micros: new.cost_micros.or(own.max_cost_micros),
                max_network_bytes: new.network_bytes.or(own.max_network_bytes),
            },
            expires_at_ms: starter.map_or(0, |s| s.expires_at_ms).min(expires),
            revocation_id: id,
            parents: ids(&chain),
        };
        let mut wanted = json!({
            "operations": new.operations, "resources": new.resources,
            "calls": new.calls, "children": new.children, "minutes": new.minutes,
        });
        let amounts = [
            ("tokens", new.tokens),
            ("cost_micros", new.cost_micros),
            ("network_bytes", new.network_bytes),
        ];
        for (name, amount) in amounts {
            if let (Some(amount), Value::Object(wanted)) = (amount, &mut wanted) {
                wanted.insert(name.to_owned(), json!(amount));
            }
        }
        // A replay does not have the key.
        let invalid = || Err("capability-invalid".to_owned());
        let longer: Result<Chain, String> = self.world.ask(invalid(), || {
            let Some(issuer) = &issuer else { return invalid() };
            delegate(&chain, claims, issuer).map_err(|error| match error {
                CapabilityError::Escalation(_) => "capability-not-granted".to_owned(),
                _ => "capability-invalid".to_owned(),
            })
        });
        let objection = match (&longer, &self.rights, &self.swarms) {
            (Ok(longer), Some(rights), Some(swarms)) => {
                let none = Swarm::default();
                let swarm = swarms.of_session.get(session).unwrap_or(&none);
                let room = rights.ledger.check_children(longer).map_err(|e| e.code());
                room.and(swarm.check(&swarms.limits, longer.len()).map_err(|e| e.code())).err()
            }
            (Err(reason), ..) => Some(reason.as_str()),
            _ => Some("capability-invalid"),
        };
        let asked = request("", session, OperationKind::AgentSpawn, &agent, ("capability", wanted));
        match self.decide(chain, asked, RiskTier::Low, None, objection, Usage::default()) {
            Outcome::Released(_) => {}
            outcome => return Err(refused(outcome)),
        }
        let longer = longer?;
        let [.., parent, capability] = &ids(&longer)[..] else {
            return Err("the capability has no parent".to_owned().into());
        };
        let (parent, capability) = (parent.clone(), capability.clone());
        let started = Started { agent, capability, parent };
        let (payload, now) = (json!(started), self.now());
        // An agent that is not on record would not count after a restart.
        self.append(session, EventKind::AgentSpawned, &payload, None, now)
            .map_err(|e| e.to_string())?;
        if let Some(rights) = &mut self.rights {
            rights.ledger.record_child(&started.parent, &started.capability);
        }
        if let Some(swarms) = &mut self.swarms {
            swarms.record(session, &started.capability);
        }
        self.introduce(&longer, session, now).map_err(|e| e.to_string())?;
        Ok(longer)
    }

    /// Decides on a message to another agent and registers it. The recipient
    /// gets it with what is known about its origin.
    pub fn send(
        &mut self,
        session: &str,
        chain: Chain,
        to: &str,
        text: &str,
    ) -> Result<AgentMessage, Refusal> {
        self.begin(|| Call::Send {
            session: session.to_owned(),
            chain: chain.clone(),
            to: to.to_owned(),
            text: text.to_owned(),
        });
        let sent = self.pass_on(session, chain, to, text);
        self.finish().map_err(|e| e.to_string())?;
        sent
    }

    fn pass_on(
        &mut self,
        session: &str,
        chain: Chain,
        to: &str,
        text: &str,
    ) -> Result<AgentMessage, Refusal> {
        let asked = request("", session, OperationKind::IpcSend, to, ("message", json!(text)));
        let permit = match self.decide(chain, asked, RiskTier::Low, None, None, Usage::default()) {
            Outcome::Released(permit) => permit,
            outcome => return Err(refused(outcome)),
        };
        let from = permit.request.agent_id;
        let origin = permit.provenance.and_then(|mut p| p.arguments.remove("message"));
        let label = origin.as_ref().map_or(TaintLabel::Unknown, |p| p.label);
        let tainted = origin.as_ref().is_none_or(|p| p.tainted);
        let source_span_ids: BTreeSet<_> =
            origin.into_iter().flat_map(|p| p.sub_spans).flat_map(|s| s.source_span_ids).collect();
        let about = [
            ("to", json!(to)),
            ("label", json!(label)),
            ("tainted", json!(tainted)),
            ("source_span_ids", json!(source_span_ids)),
        ];
        let about = about.map(|(name, value)| (name.to_owned(), value)).into_iter().collect();
        let (source, trust) = (SourceKind::AgentMessage, Trust::Untrusted);
        let span_id = self
            .register(session, source, trust, &from, text.to_owned(), about)
            .map_err(|_| "the message is withheld: it could not be recorded".to_owned())?;
        Ok(AgentMessage {
            contract_version: ContractVersion::CURRENT,
            session_id: session.to_owned(),
            sender: from,
            recipient: to.to_owned(),
            text: text.to_owned(),
            span_id,
            label,
            tainted,
            source_span_ids,
        })
    }

    /// The agent that presents `chain`, if it may still take part in the
    /// session. The error is a reason code.
    pub(crate) fn identify(
        &mut self,
        session: &str,
        chain: &Chain,
    ) -> Result<String, &'static str> {
        self.begin(|| Call::Identify { session: session.to_owned(), chain: chain.clone() });
        let known = self.recognise(session, chain);
        self.finish().map_err(|_| "audit-unavailable")?;
        known
    }

    fn recognise(&mut self, session: &str, chain: &Chain) -> Result<String, &'static str> {
        self.settle_stop(session)
            .and_then(|()| self.settle_revocations(chain, session))
            .map_err(|_| "audit-unavailable")?;
        if self.parts.approvals.is_stopped(session) {
            return Err("session-stopped");
        }
        let now = self.now();
        let rights = self.rights.as_ref().ok_or(CapabilityError::Missing.code())?;
        let claims = rights.ledger.authenticate(chain, session, now).map_err(|e| e.code())?;
        Ok(claims.subject_agent.clone())
    }
}

/// What an agent asks for, besides what [`workspace::Request`] offers.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Ask {
    Spawn(Spawn),
    Send {
        to: String,
        message: String,
    },
    /// Waits this long for a message if there is none.
    Receive {
        #[serde(default)]
        wait_ms: u64,
    },
    /// What the agent may use and has used.
    Budget {},
}

/// Serves the agents of one session.
pub struct Agents {
    firewall: Arc<Mutex<McpFirewall>>,
    session: String,
    workspace: Option<Workspace>,
    mail: Mailboxes,
    turns: Turns,
    limits: Limits,
}

impl Agents {
    /// `sandbox` is the program that [`Config::sandbox`] names, for commands in
    /// the workspace if there is one.
    pub fn new(
        config: &Config,
        firewall: Arc<Mutex<McpFirewall>>,
        sandbox: PathBuf,
    ) -> io::Result<Self> {
        let missing = || io::Error::new(io::ErrorKind::NotFound, "no agents are configured");
        let limits = config.agents.as_ref().ok_or_else(missing)?.limits.clone();
        let workspace = match config.workspace {
            Some(_) => Some(Workspace::new(config, Arc::clone(&firewall), sandbox)?),
            None => None,
        };
        let session = lock(&firewall).map_err(io::Error::other)?.session_id().to_owned();
        let turns = Turns::new(limits.max_concurrent, MAX_WAITING);
        Ok(Self { firewall, session, workspace, mail: Mailboxes::new(MAX_UNREAD), turns, limits })
    }

    pub fn serve(self, listener: &UnixListener) -> io::Result<()> {
        agent_os_kernel_bus::serve(listener, MAX_CONNECTIONS, move |_, request| {
            self.handle(request)
        })
    }

    fn handle(&self, mut request: Value) -> Result<Value, String> {
        let malformed = |e: serde_json::Error| format!("malformed request: {e}");
        let chain = request.as_object_mut().and_then(|r| r.remove("capability"));
        let chain: Chain = serde_json::from_value(chain.unwrap_or_else(|| json!([])))
            .map_err(|e| format!("malformed capability: {e}"))?;
        let known = lock(&self.firewall)?.gateway().identify(&self.session, &chain);
        let agent = match known {
            Ok(agent) => agent,
            // Nothing was decided, since nobody known asked.
            Err(reason) => {
                let why = format!("The request was refused ({reason}).");
                let refused =
                    json!({"id": "", "verdict": "BLOCK", "reason": reason, "explanation": why});
                return Ok(json!({ "refused": refused }));
            }
        };
        let is = |name: &str| request.get(name).is_some();
        let ask = match ["spawn", "send", "receive", "budget"].into_iter().any(is) {
            true => Some(serde_json::from_value(request.clone()).map_err(malformed)?),
            false => None,
        };
        if let Some(Ask::Receive { wait_ms }) = ask {
            // Waiting takes no turn: whoever is to answer may need it.
            let patience = Duration::from_millis(wait_ms).min(MAX_PATIENCE);
            return Ok(json!({ "message": self.mail.receive(&agent, patience) }));
        }
        if let Some(Ask::Budget {}) = ask {
            return Ok(json!({ "budget": lock(&self.firewall)?.gateway().budget(&chain) }));
        }
        let family = chain.first().map_or("", |token| token.claims.revocation_id.as_str());
        let weight = self.limits.weights.get(&agent).copied().unwrap_or(1);
        let _turn = self.turns.enter(family, &agent, weight).map_err(|e| e.to_string())?;
        let done = match ask {
            Some(Ask::Spawn(new)) => lock(&self.firewall)?
                .gateway()
                .spawn(&self.session, chain, &new)
                .map(|chain| json!({ "capability": chain })),
            Some(Ask::Send { to, message }) => {
                let sent = self.mail.deliver(&to, || {
                    lock(&self.firewall)?.gateway().send(&self.session, chain, &to, &message)
                });
                sent.map(|()| json!({ "sent": to }))
            }
            _ => {
                let request = serde_json::from_value(request).map_err(malformed)?;
                let workspace = self.workspace.as_ref().ok_or("there is no workspace")?;
                return workspace.handle(Some(chain), &request);
            }
        };
        match done {
            Ok(answer) => Ok(answer),
            Err(Refusal::Decided(decision)) => Ok(refusal(&decision)),
            Err(Refusal::Failed(why)) => Err(why),
        }
    }
}

fn lock(firewall: &Mutex<McpFirewall>) -> Result<MutexGuard<'_, McpFirewall>, String> {
    firewall.lock().map_err(|_| "the firewall failed".to_owned())
}
