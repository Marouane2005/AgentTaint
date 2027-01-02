//! Journals the tool calls that a contract covers, around their forwarding.
//!
//! The policy decides first. Of a call that it let through, the intent is on
//! disk before the call is sent, and what came back before the agent sees it.
//! What was unfinished when a gateway ended is in doubt; it is never sent
//! again. The journal is the audit log, through [`EventKind::CallJournaled`].

mod run;

use crate::mcp::{META_CALL, META_SPAN};
use crate::privacy::{Privacy, stored};
use crate::world::Call;
use crate::{Gateway, Permit, StartError};
use agent_os_audit_log::{
    Keyring, LogReader, Place, PrivacyError, Record, VerifyError, VerifyingKey, reveal,
};
use agent_os_contracts::{AuditError, AuditEvent, AuditSink, EventKind};
use agent_os_rewind::{
    Contract, Entry, Event, Fence, Ledger, Metadata, Refused, Source, State, new_id, sha256,
};
pub use run::{Run, RunError, Server, run};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};

/// Switches the journal on for the server behind this gateway.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RewindConfig {
    /// The contract of the server: its tools, and how their calls are checked,
    /// named and compensated.
    pub contract: PathBuf,
    #[serde(default)]
    pub scope: Scope,
}

/// What happens to tools that the contract does not declare.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// They are forwarded without a journal, as if it were off.
    #[default]
    Tools,
    /// They are refused, so that every call of the server is in the journal.
    Server,
}

#[derive(Debug, thiserror::Error)]
pub enum JournalError {
    #[error(transparent)]
    Refused(#[from] Refused),
    #[error(transparent)]
    Audit(#[from] AuditError),
    #[error("cannot read the log: {0}")]
    Log(#[from] VerifyError),
    #[error("cannot read the log: {0}")]
    Privacy(#[from] PrivacyError),
}

/// What the audit log says about calls, and what it takes to add to it.
#[derive(Default)]
pub(crate) struct Journal {
    ledger: Ledger,
    /// The first event of the log that breaks the rules.
    broken: Option<String>,
    /// None in a replay, which forwards nothing.
    writer: Option<Writer>,
}

struct Writer {
    fence: Fence,
    contract: Contract,
    scope: Scope,
}

impl Journal {
    /// Replays one verified audit record.
    pub fn restore(&mut self, record: &Record) {
        if record.event.kind != EventKind::CallJournaled || self.broken.is_some() {
            return;
        }
        let AuditEvent { sequence, timestamp_ms, .. } = record.event;
        let applied = serde_json::from_str(record.payload.get())
            .map_err(|error| Refused(error.to_string()))
            .and_then(|entry| {
                self.ledger.apply(&record.event.session_id, sequence, timestamp_ms, &entry)
            });
        self.broken = applied.err().map(|Refused(why)| format!("event {sequence}: {why}"));
    }

    fn sound(self) -> Result<Self, Refused> {
        match self.broken {
            Some(why) => Err(Refused(format!("the journal breaks its rules at {why}"))),
            None => Ok(self),
        }
    }

    /// Takes the lease, and puts into doubt what the last holder left open.
    pub fn open(
        self,
        config: &RewindConfig,
        log: &Path,
        audit: &mut impl AuditSink,
        privacy: Option<&Privacy>,
        now: u64,
    ) -> Result<Self, StartError> {
        let named =
            |Refused(why)| StartError::Rewind(format!("{}: {why}", config.contract.display()));
        let mut journal = self.sound().map_err(|e| StartError::Rewind(e.0))?;
        let contract =
            std::fs::read(&config.contract).map_err(|e| named(Refused(e.to_string())))?;
        let contract = Contract::parse(&contract).map_err(named)?;
        let failed = |error: Refused| StartError::Rewind(error.0);
        let fence = Fence::take(log, journal.ledger.epoch()).map_err(failed)?;
        let epoch = fence.epoch();
        let mut add = |ledger: &mut Ledger, session: &str, event| {
            let entry = Entry { epoch, event };
            let update = ledger.check(session, &entry).map_err(failed)?;
            let payload = serde_json::to_value(&entry).map_err(std::io::Error::from)?;
            let place = Place {
                sequence: audit.next_sequence(),
                session_id: session,
                kind: EventKind::CallJournaled,
                decision_id: None,
                timestamp_ms: now,
            };
            let payload = stored(privacy, place, &payload)?;
            let event = audit
                .append(session, place.kind, &payload, None, now)
                .map_err(|error| StartError::Rewind(error.to_string()))?;
            ledger.commit(update, event.sequence, now);
            Ok::<_, StartError>(())
        };
        let lease = Event::LeaseTaken { token_sha256: fence.token_sha256() };
        add(&mut journal.ledger, "", lease)?;
        for (session, event) in journal.ledger.orphans() {
            add(&mut journal.ledger, &session, event)?;
        }
        journal.writer = Some(Writer { fence, contract, scope: config.scope });
        Ok(journal)
    }
}

/// Whether a gateway records this on its own when it starts.
pub(crate) fn is_start(record: &Record) -> bool {
    use Event::{CompensationRestartInDoubt, LeaseTaken, RestartInDoubt};
    record.event.kind == EventKind::CallJournaled
        && serde_json::from_str::<Entry>(record.payload.get()).is_ok_and(|entry| {
            matches!(
                entry.event,
                LeaseTaken { .. } | RestartInDoubt { .. } | CompensationRestartInDoubt { .. }
            )
        })
}

/// What the journal in a log says, which takes `keys` if the log is protected.
/// A gateway may be writing to it.
pub fn read(log: &Path, key: VerifyingKey, keys: Option<&Keyring>) -> Result<Ledger, JournalError> {
    let mut journal = Journal::default();
    let mut readable = Ok(());
    LogReader::new(log, key).read_new(|record| match reveal(keys, record) {
        Ok(record) => journal.restore(&record),
        Err(error) if readable.is_ok() => readable = Err(error),
        Err(_) => {}
    })?;
    readable?;
    Ok(journal.sound()?.ledger)
}

/// Reads the operator's file with the input and result of a call. A client has
/// the result with the gateway's marks in it, which the journal's hash is without.
pub fn read_source(bytes: &[u8]) -> Result<Source, Refused> {
    let mut source = Source::parse(bytes)?;
    let result = source.result_mut().and_then(Value::as_object_mut);
    if let Some(result) = result {
        if let Some(Value::Object(meta)) = result.get_mut("_meta") {
            let marks = [META_SPAN, META_CALL].map(|mark| meta.remove(mark).is_some());
            if marks.contains(&true) && meta.is_empty() {
                result.remove("_meta");
            }
        }
    }
    Ok(source)
}

/// An answer in the server's place, with the codes of REWIND.
pub(crate) struct Refusal {
    pub code: i32,
    message: String,
    name: &'static str,
    category: &'static str,
    call_id: Option<String>,
}

impl Refusal {
    fn contract(Refused(why): Refused) -> Self {
        Self::new(-32010, why, "CONTRACT_FAILED", "CLIENT_PROTOCOL", None)
    }

    fn new(
        code: i32,
        message: impl Into<String>,
        name: &'static str,
        category: &'static str,
        call_id: Option<&str>,
    ) -> Self {
        let call_id = call_id.map(str::to_owned);
        Self { code, message: message.into(), name, category, call_id }
    }

    /// The answer to a call whose outcome nobody observed.
    pub fn lost(call_id: &str, why: &str) -> Self {
        let message = format!("{why}; whether the call took effect is in doubt");
        Self::new(-32014, message, "UPSTREAM_TERMINATED", "UPSTREAM", Some(call_id))
    }

    fn unrecorded(call_id: &str) -> Self {
        let message = "the outcome of the call was withheld: it is in doubt";
        Self::new(-32603, message, "EVIDENCE_NOT_RECORDED", "JOURNAL", Some(call_id))
    }

    pub fn text(&self, id: &Value) -> String {
        let mut data = json!({ "rewind_code": self.name, "category": self.category });
        if let (Some(call), Some(data)) = (&self.call_id, data.as_object_mut()) {
            data.insert("call_id".into(), call.as_str().into());
        }
        let error = json!({ "code": self.code, "message": self.message, "data": data });
        json!({ "jsonrpc": "2.0", "id": id, "error": error }).to_string()
    }
}

impl Gateway {
    /// The journal, if it is on.
    pub fn ledger(&self) -> Option<&Ledger> {
        self.journal.as_ref().map(|journal| &journal.ledger)
    }

    /// The contract of the server, if the journal is on.
    pub fn contract(&self) -> Option<&Contract> {
        Some(&self.journal.as_ref()?.writer.as_ref()?.contract)
    }

    /// Adds an event to the journal. Refused if it breaks the rules, or if
    /// another writer took over. It is on disk when this returns.
    pub fn journal(
        &mut self,
        session: &str,
        decision_id: Option<&str>,
        event: Event,
    ) -> Result<(), JournalError> {
        let Some(Journal { ledger, writer: Some(writer), .. }) = &self.journal else {
            return Err(Refused("the journal is not on".into()).into());
        };
        let entry = Entry { epoch: ledger.epoch(), event };
        ledger.check(session, &entry)?;
        writer.fence.check()?;
        self.add_entry(session, decision_id, entry)
    }

    /// The part of [`Self::journal`] that a replay repeats.
    pub(crate) fn add_entry(
        &mut self,
        session: &str,
        decision_id: Option<&str>,
        entry: Entry,
    ) -> Result<(), JournalError> {
        let Some(journal) = &self.journal else {
            return Err(Refused("the journal is not on".into()).into());
        };
        let update = journal.ledger.check(session, &entry)?;
        let payload = serde_json::to_value(&entry).map_err(|e| AuditError(e.to_string()))?;
        self.begin(|| Call::Journaled {
            session: session.to_owned(),
            decision_id: decision_id.map(str::to_owned),
            entry,
        });
        let (sequence, now) = (self.parts.audit.next_sequence(), self.now());
        let done = self.append(session, EventKind::CallJournaled, &payload, decision_id, now);
        // An append that failed for want of an anchor is in the log all the same.
        let is_logged = done.is_ok() || self.parts.audit.next_sequence() > sequence;
        if let (true, Some(journal)) = (is_logged, &mut self.journal) {
            journal.ledger.commit(update, sequence, now);
        }
        self.finish()?;
        Ok(done?)
    }

    /// Records that a permitted call is about to be sent. The answer is its id
    /// in the journal, or `None` if the contract leaves it out. On an error the
    /// call must not be sent.
    pub(crate) fn intend(
        &mut self,
        permit: &Permit,
        id: &Value,
        params: &Value,
    ) -> Result<Option<String>, Refusal> {
        let Some(journal) = &self.journal else { return Ok(None) };
        let unwritten = |why: String| {
            eprintln!("agenttaint-gateway: {why}");
            let message = "the call was not sent: its intent could not be recorded";
            Refusal::new(-32603, message, "JOURNAL_WRITE_FAILED", "JOURNAL", None)
        };
        let Some(Writer { contract, scope, .. }) = &journal.writer else {
            return Err(unwritten("the journal has no writer".into()));
        };
        let request = permit.request();
        let tool = &request.target;
        if !contract.declares(tool) {
            return match scope {
                Scope::Tools => Ok(None),
                Scope::Server => {
                    let message = format!("the contract does not declare the tool {tool:?}");
                    Err(Refusal::new(-32012, message, "UNDECLARED_TOOL", "CLIENT_PROTOCOL", None))
                }
            };
        }
        if request.arguments.contains_key("_rewind") {
            let message = "_rewind belongs next to the arguments, not into them";
            return Err(Refusal::new(-32602, message, "INVALID_PARAMS", "CLIENT_PROTOCOL", None));
        }
        let arguments: Map<_, _> =
            request.arguments.iter().map(|(name, a)| (name.clone(), a.value.clone())).collect();
        let intent = Metadata::parse(params.get("_rewind"))
            .and_then(|metadata| contract.intent(tool, &arguments.into(), id, metadata))
            .map_err(Refusal::contract)?;
        let call_id = new_id().map_err(|Refused(why)| unwritten(why))?;
        let event = Event::IntentRecorded { call_id: call_id.clone(), intent };
        // The parent of a call is the one rule that depends on the client.
        let entry = Entry { epoch: journal.ledger.epoch(), event: event.clone() };
        journal.ledger.check(&request.session_id, &entry).map_err(Refusal::contract)?;
        self.journal(&request.session_id, Some(&permit.decision().decision_id), event)
            .map_err(|error| unwritten(error.to_string()))?;
        Ok(Some(call_id))
    }

    /// Records that a call was written to the server. If that fails, its
    /// outcome will have to be withheld.
    pub(crate) fn forwarded(&mut self, session: &str, call_id: &str) -> Result<(), Refusal> {
        // Its answer can be faster than this, and records it too.
        let state = self.ledger().and_then(|ledger| ledger.call(call_id).ok()).map(|c| c.state);
        if state.is_some_and(|state| state != State::IntentRecorded) {
            return Ok(());
        }
        let event = Event::Forwarded { call_id: call_id.into() };
        self.journal(session, None, event).map_err(|e| self.withhold(session, call_id, &e))
    }

    /// Records the hash of what the server answered. If that fails, the answer
    /// must be withheld.
    pub(crate) fn answered(
        &mut self,
        session: &str,
        call_id: &str,
        answer: &Map<String, Value>,
    ) -> Result<(), Refusal> {
        self.forwarded(session, call_id)?;
        let payload = match (answer.get("result"), answer.get("error")) {
            (Some(payload), None) | (None, Some(payload)) => sha256(payload),
            _ => {
                let error = Refused("the answer has no result or error, or both".into()).into();
                return Err(self.withhold(session, call_id, &error));
            }
        };
        let event = Event::ResponseObserved { call_id: call_id.into(), payload_sha256: payload };
        self.journal(session, None, event).map_err(|e| self.withhold(session, call_id, &e))
    }

    fn withhold(&mut self, session: &str, call_id: &str, error: &JournalError) -> Refusal {
        eprintln!("agenttaint-gateway: call {call_id}: {error}");
        self.lost(session, call_id);
        Refusal::unrecorded(call_id)
    }

    /// Records that the outcome of a call will never be known. If that fails,
    /// the next start finds the call unfinished and does the same.
    pub(crate) fn lost(&mut self, session: &str, call_id: &str) {
        let event = Event::TransportLost { call_id: call_id.into() };
        if let Err(error) = self.journal(session, None, event) {
            eprintln!("agenttaint-gateway: call {call_id}: {error}");
        }
    }

    /// Records that the client no longer waits for a call. It may take effect
    /// all the same.
    pub(crate) fn cancelled(&mut self, session: &str, call_id: &str) -> Result<(), JournalError> {
        self.journal(session, None, Event::CancelRequested { call_id: call_id.into() })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::{Config, McpFirewall, Route};
    use agent_os_audit_log::generate_key_pair;

    /// A log that fails when it gets to the journal.
    struct Full;

    impl AuditSink for Full {
        fn append(
            &mut self,
            session_id: &str,
            kind: EventKind,
            payload: &Value,
            decision_id: Option<&str>,
            timestamp_ms: u64,
        ) -> Result<AuditEvent, AuditError> {
            if kind == EventKind::CallJournaled {
                return Err(AuditError("no space left".into()));
            }
            Record::following(0, "", session_id, kind, payload, decision_id, timestamp_ms)
                .map(|record| record.event)
                .map_err(|error| AuditError(error.to_string()))
        }

        fn next_sequence(&self) -> u64 {
            0
        }
    }

    /// Stores the event it is named after and fails all the same, as a log does
    /// whose anchor is away for a moment.
    struct Unanchored(Box<dyn AuditSink>, &'static str);

    impl AuditSink for Unanchored {
        fn append(
            &mut self,
            session_id: &str,
            kind: EventKind,
            payload: &Value,
            decision_id: Option<&str>,
            timestamp_ms: u64,
        ) -> Result<AuditEvent, AuditError> {
            let event = self.0.append(session_id, kind, payload, decision_id, timestamp_ms)?;
            match payload["event"] == self.1 {
                true => Err(AuditError("no anchor".into())),
                false => Ok(event),
            }
        }

        fn next_sequence(&self) -> u64 {
            self.0.next_sequence()
        }
    }

    /// A gateway that journals `email.read`.
    fn configured(dir: &Path) -> Config {
        generate_key_pair(dir, "log").unwrap();
        generate_key_pair(dir, "approver").unwrap();
        let tool = json!({
            "name": "email.read", "operation": "create", "effect": "read",
            "verification": "verifiable", "mutating_unverifiable": false,
            "business_key": {"trust": "CALL_ID_FALLBACK"}, "input_schema": {},
        });
        let contract = json!({"contract_version": 1, "server_name": "mail", "tools": [tool]});
        std::fs::write(dir.join("mail.json"), contract.to_string()).unwrap();
        let mut config = serde_json::to_value(Config::starter()).unwrap();
        config["rewind"] = json!({"contract": "mail.json"});
        let path = dir.join("agenttaint.json");
        std::fs::write(&path, config.to_string()).unwrap();
        Config::load(&path).unwrap()
    }

    fn call(id: u64) -> String {
        let params = json!({"name": "email.read", "arguments": {}});
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params}).to_string()
    }

    #[test]
    fn invariant_06_no_call_is_sent_or_answered_that_the_journal_does_not_have() {
        let dir = tempfile::tempdir().unwrap();
        let mut firewall = McpFirewall::open(&configured(dir.path()), "s").unwrap();
        assert!(matches!(firewall.from_client(&call(1)), Route::Forward(_)));
        firewall.gateway().parts.audit = Box::new(Full);
        // Neither the note that it was sent nor its answer can be kept.
        let withheld = firewall.sent_on("", &json!(1)).unwrap();
        assert!(withheld.contains("EVIDENCE_NOT_RECORDED"), "{withheld}");
        let answer = json!({"jsonrpc": "2.0", "id": 1, "result": {}}).to_string();
        assert_eq!(firewall.from_server(&answer), Route::Drop);
        let Route::Reply(refused) = firewall.from_client(&call(2)) else {
            unreachable!("the call was sent")
        };
        assert!(refused.contains("JOURNAL_WRITE_FAILED"), "{refused}");
        assert!(!firewall.is_in_flight("", &json!(2)));
    }

    #[test]
    fn an_event_that_was_stored_without_its_anchor_counts() {
        for stored in ["INTENT_RECORDED", "FORWARDED", "CANCEL_REQUESTED", "RESPONSE_OBSERVED"] {
            let dir = tempfile::tempdir().unwrap();
            let config = configured(dir.path());
            let mut firewall = McpFirewall::open(&config, "s").unwrap();
            let audit = &mut firewall.gateway().parts.audit;
            let log = std::mem::replace(audit, Box::new(Full));
            *audit = Box::new(Unanchored(log, stored));

            let is_sent = matches!(firewall.from_client(&call(1)), Route::Forward(_));
            assert_eq!(is_sent, stored != "INTENT_RECORDED");
            firewall.sent_on("", &json!(1));
            if stored == "CANCEL_REQUESTED" {
                let params = json!({"requestId": 1});
                let cancel = json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": params});
                assert_eq!(firewall.from_client(&cancel.to_string()), Route::Drop);
            }
            let answer = json!({"jsonrpc": "2.0", "id": 1, "result": {"content": "secret"}});
            if let Route::Forward(text) = firewall.from_server(&answer.to_string()) {
                assert!(text.contains("EVIDENCE_NOT_RECORDED"), "{stored}: {text}");
            }
            drop(firewall);

            // The log still follows the rules, so the next gateway starts.
            let mut firewall = McpFirewall::open(&config, "next").unwrap();
            let ledger = firewall.gateway().ledger().unwrap();
            let states: Vec<_> = ledger.calls().map(|(_, call)| call.state).collect();
            let expected = match stored {
                "RESPONSE_OBSERVED" => State::ResponseObserved,
                _ => State::InDoubt,
            };
            assert_eq!(states, [expected], "{stored}");
        }
    }
}
