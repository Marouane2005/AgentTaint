//! Makes recorded decisions again and compares them with the audit log.
//!
//! The recording says what the gateway was asked and what the world outside
//! told it. A gateway that gets the same again has to write the same log, byte
//! by byte. The log is signed and the recording is not: one that was changed
//! leads to other events than the log has.

use crate::privacy::Privacy;
use crate::world::{Call, World, open_step, place_of_run};
use crate::{Config, Gateway, Memory, rewind, taint_engine};
use agent_os_audit_log::{
    Keyring, LogReader, PrivacyError, Record, VerifyError, VerifyingKey, reveal, unseal,
};
use agent_os_contracts::{
    AuditError, AuditEvent, AuditSink, ContractVersion, EventKind, GENESIS_HASH, PolicyDecision,
    PolicyEngine, PolicyInput, Verdict, sha256_hex,
};
use agent_os_policy_engine::{CedarPolicyEngine, PolicyConfig, PolicyLoadError};
use agent_os_replay_db::{Entry, Recording, Run};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::VecDeque;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// What a gateway is built from: its configuration and public keys.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Setup {
    config: Config,
    approver: String,
    issuer: Option<String>,
}

impl Setup {
    pub fn new(config: &Config, approver: VerifyingKey, issuer: Option<VerifyingKey>) -> Self {
        let mut config = config.clone();
        // A replay reads no files, and needs no private key.
        if let Some(agents) = &mut config.agents {
            agents.issuer_key = None;
        }
        let text = |key: VerifyingKey| hex::encode(key.as_bytes());
        Self { config, approver: text(approver), issuer: issuer.map(text) }
    }

    fn key(text: &str) -> Option<VerifyingKey> {
        VerifyingKey::from_bytes(&hex::decode(text).ok()?.try_into().ok()?).ok()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ReplayError {
    #[error("the log does not verify: {0}")]
    Log(#[from] VerifyError),
    #[error("cannot read the recording: {0}")]
    Recording(#[from] io::Error),
    #[error("cannot build the gateway of run {0}: {1}")]
    Setup(usize, String),
    /// Other versions have other built-in rules and write other events, so no
    /// decision could come out the same.
    #[error(
        "run {0} was recorded with contract version {1}; replay it with a gateway of that version"
    )]
    OtherVersion(usize, ContractVersion),
    #[error("event {0} is in the log, but not in the recording")]
    Unrecorded(u64),
    #[error("event {sequence} differs\n  log:    {expected}\n  replay: {found}")]
    Different { sequence: u64, expected: String, found: String },
    /// The same events, but not for the same reasons.
    #[error("the request behind event {0} was handled in another way")]
    Strayed(u64),
    #[error("the request behind event {0} led to no decision")]
    NoDecision(u64),
    #[error(transparent)]
    Policy(#[from] PolicyLoadError),
    #[error("cannot read everything: {0}")]
    Privacy(#[from] PrivacyError),
}

/// Another verdict that a changed policy would give.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Change {
    pub sequence: u64,
    pub target: String,
    pub from: Verdict,
    pub to: Verdict,
    /// Why, under the changed policy.
    pub reason: String,
}

/// What came out of a replay that agrees with the log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Report {
    pub events: u64,
    pub decisions: u64,
    /// Events from before recording was switched on.
    pub skipped: u64,
    /// Hash over every reproduced line. The same for every replay.
    pub digest: String,
    /// Only with a policy to compare with.
    pub changes: Vec<Change>,
}

/// Everything about one event.
#[derive(Clone, Debug, Serialize)]
pub struct Moment {
    pub event: Record,
    /// The request, in full.
    pub call: Value,
    /// What the policy was asked, with the origin of every part of every
    /// argument. None if the request led to no decision.
    pub input: Option<PolicyInput>,
}

/// What a replayed gateway did so far.
#[derive(Default)]
struct Seen {
    next: u64,
    previous: String,
    decisions: u64,
    digest: String,
    different: Option<(u64, String, String)>,
    input: Option<PolicyInput>,
    changes: Vec<Change>,
}

type Shared = Arc<Mutex<Seen>>;

fn lock(seen: &Shared) -> MutexGuard<'_, Seen> {
    seen.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Takes the place of the audit log.
struct Compare {
    log: Arc<Vec<Record>>,
    seen: Shared,
}

fn text(record: &Record) -> String {
    serde_json::to_string(record).unwrap_or_default()
}

impl AuditSink for Compare {
    fn append(
        &mut self,
        session_id: &str,
        kind: EventKind,
        payload: &Value,
        decision_id: Option<&str>,
        timestamp_ms: u64,
    ) -> Result<AuditEvent, AuditError> {
        let mut seen = lock(&self.seen);
        let record = Record::following(
            seen.next,
            &seen.previous,
            session_id,
            kind,
            payload,
            decision_id,
            timestamp_ms,
        );
        let failed = |e: serde_json::Error| AuditError(e.to_string());
        let record = record.map_err(failed)?;
        let index = usize::try_from(seen.next).unwrap_or(usize::MAX);
        let expected = self.log.get(index).map_or("nothing".to_owned(), text);
        let found = text(&record);
        seen.digest = sha256_hex(format!("{}{found}", seen.digest));
        if found != expected && seen.different.is_none() {
            seen.different = Some((seen.next, expected, found));
        }
        seen.previous = record.hash().map_err(failed)?;
        seen.next += 1;
        seen.decisions += u64::from(kind == EventKind::Decision);
        Ok(record.event)
    }

    fn next_sequence(&self) -> u64 {
        lock(&self.seen).next
    }
}

/// Decides like the recorded gateway, and notes what `other` would say.
struct Watch {
    policy: CedarPolicyEngine,
    other: Option<Arc<CedarPolicyEngine>>,
    seen: Shared,
}

impl PolicyEngine for Watch {
    fn evaluate(&self, input: &PolicyInput) -> PolicyDecision {
        let decision = self.policy.evaluate(input);
        let mut seen = lock(&self.seen);
        if let Some(other) = self.other.as_ref().map(|other| other.evaluate(input)) {
            if other.verdict != decision.verdict {
                seen.changes.push(Change {
                    sequence: input.nonce,
                    target: input.request.target.clone(),
                    from: decision.verdict,
                    to: other.verdict,
                    reason: other.reason_code,
                });
            }
        }
        seen.input = Some(input.clone());
        decision
    }

    fn policy_digest(&self) -> &str {
        self.policy.policy_digest()
    }
}

/// A verified log with its recording.
pub struct Replay {
    // shortcut: the whole log in memory, read it in parts for logs of many gigabytes.
    log: Arc<Vec<Record>>,
    recording: Recording,
    runs: Vec<(Run, Vec<Entry>)>,
    keys: Option<Keyring>,
}

/// Events that one request leads to at the most, or a few more.
const ONE_REQUEST: u64 = 64;

impl Replay {
    pub fn open(log: &Path, key: VerifyingKey, recording: &Path) -> Result<Self, ReplayError> {
        let mut records = Vec::new();
        LogReader::new(log, key).read_new(|record| records.push(record.clone()))?;
        let recording = Recording::open(recording)?;
        let runs = recording.runs().to_vec();
        Ok(Self { log: Arc::new(records), recording, runs, keys: None })
    }

    /// Takes the keys of a protected log. Its recording is encrypted with them.
    #[must_use]
    pub fn with_keys(self, keys: Option<Keyring>) -> Self {
        Self { keys, ..self }
    }

    /// [`Self::open`] while a gateway may be writing. The request it is busy
    /// with is left out: only the log or only the recording has it.
    pub fn open_running(
        log: &Path,
        key: VerifyingKey,
        recording: &Path,
    ) -> Result<Self, ReplayError> {
        let mut replay = Self::open(log, key, recording)?;
        let length = replay.log.len() as u64;
        for (_, entries) in &mut replay.runs {
            entries.retain(|entry| entry.next <= length);
        }
        replay.runs.retain(|(run, _)| run.first <= length);
        let end = replay.runs.last().map_or(0, |(run, e)| e.last().map_or(run.first, |e| e.next));
        // More than that is missing from the recording, which is an error.
        if length - end <= ONE_REQUEST {
            Arc::make_mut(&mut replay.log).truncate(usize::try_from(end).unwrap_or(usize::MAX));
        }
        Ok(replay)
    }

    /// Makes every recorded decision again. Fails at the first that differs.
    pub fn check(&mut self) -> Result<Report, ReplayError> {
        self.run_all(None)
    }

    /// [`Self::check`], and which policy verdicts would change under `policy`.
    /// Everything before a decision is taken as it was.
    pub fn compare(&mut self, policy: PolicyConfig) -> Result<Report, ReplayError> {
        self.run_all(Some(Arc::new(CedarPolicyEngine::new(policy)?)))
    }

    /// Goes to any event: what was asked then, and what was known.
    pub fn moment(&mut self, sequence: u64) -> Result<Moment, ReplayError> {
        let seen = Shared::default();
        let (mut gateway, entry) = self.before(sequence, &seen)?;
        self.step(&mut gateway, entry, &seen)?;
        let index = usize::try_from(sequence).unwrap_or(usize::MAX);
        let event = self.log.get(index).cloned().ok_or(ReplayError::Unrecorded(sequence))?;
        let input = lock(&seen).input.take();
        let step = open_step(self.recording.read(entry)?, self.keys.as_ref())?;
        Ok(Moment { event, call: step.call, input })
    }

    /// What was decided on the request behind an event, and what would be under
    /// `policy`. Everything before it is taken as it was.
    pub fn simulate(
        &mut self,
        sequence: u64,
        policy: PolicyConfig,
    ) -> Result<(PolicyDecision, PolicyDecision), ReplayError> {
        let policy = CedarPolicyEngine::new(policy)?;
        let seen = Shared::default();
        let decided = |gateway: Gateway| gateway.decided.ok_or(ReplayError::NoDecision(sequence));
        // First as it was, which shows that the recording is right.
        let (mut gateway, entry) = self.before(sequence, &seen)?;
        self.step(&mut gateway, entry, &seen)?;
        let recorded = decided(gateway)?;
        let (mut gateway, entry) = self.before(sequence, &seen)?;
        gateway.parts.policy = Box::new(policy);
        self.play(&mut gateway, entry)?;
        Ok((recorded, decided(gateway)?))
    }

    /// The gateway right before the request behind an event, and that request.
    fn before(&mut self, sequence: u64, seen: &Shared) -> Result<(Gateway, Entry), ReplayError> {
        let unrecorded = || ReplayError::Unrecorded(sequence);
        let (run, step) = self.recording.find(sequence).ok_or_else(unrecorded)?;
        let (start, entries) = self.runs.get(run).cloned().ok_or_else(unrecorded)?;
        let mut gateway = self.gateway(run, &start, None, seen)?;
        for entry in entries.iter().take(step) {
            self.step(&mut gateway, *entry, seen)?;
        }
        lock(seen).input = None;
        gateway.decided = None;
        Ok((gateway, *entries.get(step).ok_or_else(unrecorded)?))
    }

    fn run_all(&mut self, other: Option<Arc<CedarPolicyEngine>>) -> Result<Report, ReplayError> {
        let runs = self.runs.clone();
        let events = self.log.len() as u64;
        let first = runs.first().map_or(events, |(run, _)| run.first);
        let mut report = Report {
            events: 0,
            decisions: 0,
            skipped: first,
            digest: String::new(),
            changes: Vec::new(),
        };
        let mut done = first;
        for (index, (run, entries)) in runs.iter().enumerate() {
            self.covered(done, run.first)?;
            let seen = Shared::default();
            let mut gateway = self.gateway(index, run, other.clone(), &seen)?;
            for entry in entries {
                self.step(&mut gateway, *entry, &seen)?;
            }
            let mut seen = lock(&seen);
            report.events += seen.next - run.first;
            report.decisions += seen.decisions;
            report.digest = sha256_hex(format!("{}{}", report.digest, seen.digest));
            report.changes.append(&mut seen.changes);
            done = seen.next;
        }
        self.covered(done, events)?;
        Ok(report)
    }

    /// Between two runs, a gateway that starts can only record that it repaired
    /// the log, which policy it loaded, and what its lease put into doubt.
    fn covered(&self, from: u64, to: u64) -> Result<(), ReplayError> {
        let is_start = |r: &&Record| {
            matches!(r.event.kind, EventKind::LogRecovered | EventKind::PolicyActivated)
                || rewind::is_start(r)
        };
        let between = self.log.iter().filter(|r| (from..to).contains(&r.event.sequence));
        match between.filter(|r| !is_start(r)).map(|r| r.event.sequence).next() {
            Some(sequence) => Err(ReplayError::Unrecorded(sequence)),
            None => Ok(()),
        }
    }

    /// The gateway as it was when a run began.
    fn gateway(
        &self,
        index: usize,
        run: &Run,
        other: Option<Arc<CedarPolicyEngine>>,
        seen: &Shared,
    ) -> Result<Gateway, ReplayError> {
        let first = self.log.iter().find(|r| r.event.sequence == run.first);
        // The log says it, which is signed. The recording is not.
        if let Some(version) = first.map(|r| r.event.contract_version) {
            if version != ContractVersion::CURRENT {
                return Err(ReplayError::OtherVersion(index + 1, version));
            }
        }
        let failed = |why: String| ReplayError::Setup(index + 1, why);
        let keys = self.keys.as_ref();
        let (setup, key) = unseal(keys, &place_of_run(run.first), run.setup.clone())?;
        let setup: Setup = serde_json::from_value(setup).map_err(|e| failed(e.to_string()))?;
        // It is encrypted with the key that was the newest then.
        let privacy = setup.config.privacy.as_ref().map(|p| {
            let keys = keys.zip(key.as_deref()).and_then(|(keys, id)| keys.as_of(id));
            keys.map(|keys| Privacy { mode: p.mode, keys })
                .ok_or_else(|| failed("its configuration is not encrypted".to_owned()))
        });
        let privacy = privacy.transpose()?;
        let approver = Setup::key(&setup.approver).ok_or_else(|| failed("bad key".into()))?;
        let issuer = setup.issuer.as_deref().and_then(Setup::key);
        let mut memory = Memory::new(&setup.config, approver, issuer)
            .map_err(|error| failed(error.to_string()))?;
        let mut previous = GENESIS_HASH.to_owned();
        for record in self.log.iter().filter(|r| r.event.sequence < run.first) {
            memory.restore(&*reveal(keys, record)?);
            previous = record.hash().map_err(io::Error::from)?;
        }
        *lock(seen) = Seen { next: run.first, previous, ..Seen::default() };
        let policy = CedarPolicyEngine::new(setup.config.policy.clone())?;
        let taint = taint_engine(&setup.config).map_err(|e| failed(e.to_string()))?;
        let watch = Watch { policy, other, seen: Arc::clone(seen) };
        let audit = Compare { log: Arc::clone(&self.log), seen: Arc::clone(seen) };
        let world = World::Played { answers: VecDeque::new(), strayed: false };
        let (taint, watch, audit) = (Box::new(taint), Box::new(watch), Box::new(audit));
        Ok(Gateway::assemble(&setup.config, memory, taint, watch, audit, privacy, world))
    }

    /// Hands a recorded request to `gateway`.
    fn play(&mut self, gateway: &mut Gateway, entry: Entry) -> Result<(), ReplayError> {
        let step = open_step(self.recording.read(entry)?, self.keys.as_ref())?;
        let call = serde_json::from_value(step.call).map_err(io::Error::from)?;
        gateway.world = World::Played { answers: step.answers.into(), strayed: false };
        // What the caller got is in the events, or is an error without any.
        match call {
            Call::Observe { session, source, trust, origin, content, details } => {
                let _ = gateway.observe_with(&session, source, trust, &origin, content, details);
            }
            Call::Authorize { chain, request, risk, approval, needs } => {
                let _ = gateway.authorize_use(chain, request, risk, approval.as_deref(), needs);
            }
            Call::Spawn { session, chain, new } => {
                let _ = gateway.spawn(&session, chain, &new);
            }
            Call::Send { session, chain, to, text } => {
                let _ = gateway.send(&session, chain, &to, &text);
            }
            Call::Identify { session, chain } => {
                let _ = gateway.identify(&session, &chain);
            }
            Call::Ran { session, decision_id, run } => {
                let _ = gateway.record_run(&session, &decision_id, run);
            }
            Call::Journaled { session, decision_id, entry } => {
                let _ = gateway.add_entry(&session, decision_id.as_deref(), entry);
            }
            Call::Charge { session, bill } => {
                let _ = gateway.charge(&session, &bill);
            }
        }
        Ok(())
    }

    /// [`Self::play`], and compares what comes of it with the log.
    fn step(
        &mut self,
        gateway: &mut Gateway,
        entry: Entry,
        seen: &Shared,
    ) -> Result<(), ReplayError> {
        self.play(gateway, entry)?;
        if let Some((sequence, expected, found)) = lock(seen).different.take() {
            return Err(ReplayError::Different { sequence, expected, found });
        }
        let is_same = lock(seen).next == entry.next
            && matches!(&gateway.world, World::Played { answers, strayed: false } if answers.is_empty());
        if is_same { Ok(()) } else { Err(ReplayError::Strayed(entry.first)) }
    }
}
