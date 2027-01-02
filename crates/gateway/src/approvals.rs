use crate::{Config, Role, system_clock};
use agent_os_audit_log::{
    AuditLog, KeyError, Keyring, LogReader, Mode, OpenError, PrivacyError, Record, SigningKey,
    VerifyError, VerifyingKey, is_fresh, protection, reveal, sign_approval, sign_denial,
    sign_statement, sign_stop,
};
use agent_os_compliance_export::{BundleError, Manifest, create};
use agent_os_contracts::{
    ApprovalClaims, AuditError, AuditSink, ContractVersion, DecisionRecord, EventKind, Verdict,
    sha256_hex,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::Duration;

/// How long to wait for another approver who is just answering.
const LOCK_ATTEMPTS: u32 = 40;
const LOCK_PAUSE: Duration = Duration::from_millis(50);
const CHECKPOINT_EVERY: u64 = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolution {
    /// The action may be carried out once within this time.
    Approve(Duration),
    /// The action stays refused for the rest of its session.
    Deny,
}

#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
    #[error("no held decision with this id")]
    NotHeld,
    #[error("this decision was already answered")]
    AlreadyResolved,
    #[error("the log does not verify: {0}")]
    Log(#[from] VerifyError),
    #[error("the keys of the log: {0}")]
    Keys(#[from] KeyError),
    #[error("cannot read the decision: {0}")]
    Privacy(#[from] PrivacyError),
    /// Nobody can agree to something that they cannot see.
    #[error("the log has only hashes of this action, so it can be denied but not approved")]
    Hidden,
    #[error("cannot open the approver's log: {0}")]
    ControlLog(#[from] OpenError),
    #[error(transparent)]
    Audit(#[from] AuditError),
    #[error("cannot store the answer: {0}")]
    Store(#[from] io::Error),
}

#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    #[error(transparent)]
    Record(#[from] ResolveError),
    #[error(transparent)]
    Bundle(#[from] BundleError),
}

/// Answers held decisions. Runs apart from the gateway, which never sees the
/// private key. Every answer is first recorded in `control.log`, a log signed
/// with that key, and a decision found there is not answered again.
#[derive(Clone)]
pub struct Approver {
    key: SigningKey,
    name: String,
    log: PathBuf,
    log_key: VerifyingKey,
    /// Where the keys are that protect the gateway's log.
    keys: Option<PathBuf>,
    folder: PathBuf,
}

impl Approver {
    /// `name` is recorded with every answer.
    pub fn new(config: &Config, key: SigningKey, log_key: VerifyingKey, name: &str) -> Self {
        Self {
            key,
            name: name.to_owned(),
            log: config.audit_log.clone(),
            log_key,
            keys: config.privacy.as_ref().map(|privacy| privacy.keys.clone()),
            folder: config.approvals_dir.clone(),
        }
    }

    /// Somebody who answers nothing, and only records what is done, in
    /// `control.log` in `folder`.
    pub(crate) fn recording(key: SigningKey, name: &str, folder: &Path) -> Self {
        let (log, log_key) = (folder.join("control.log"), key.verifying_key());
        Self { key, name: name.to_owned(), log, log_key, keys: None, folder: folder.to_owned() }
    }

    /// The same, on behalf of somebody else.
    pub(crate) fn named(&self, name: &str) -> Self {
        Self { name: name.to_owned(), ..self.clone() }
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn log(&self) -> &Path {
        &self.log
    }

    pub(crate) fn log_key(&self) -> VerifyingKey {
        self.log_key
    }

    pub(crate) fn control_log(&self) -> PathBuf {
        self.folder.join("control.log")
    }

    pub(crate) fn public_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    /// The keys that open what the gateway's log hides, if it is protected.
    pub(crate) fn keys(&self) -> Result<Option<Keyring>, KeyError> {
        self.keys.as_deref().map(Keyring::read).transpose()
    }

    /// The held decision with this id, if it can still be answered.
    pub fn find(&self, decision_id: &str) -> Result<DecisionRecord, ResolveError> {
        Ok(self.look_up(decision_id)?.0)
    }

    /// [`Self::find`], and whether anybody can see what the action is.
    fn look_up(&self, decision_id: &str) -> Result<(DecisionRecord, bool), ResolveError> {
        let keys = self.keys()?;
        let mut found = None;
        let mut settled = false;
        LogReader::new(&self.log, self.log_key).read_new(|record| {
            if record.event.decision_id.as_deref() == Some(decision_id) {
                match record.event.kind {
                    EventKind::Decision => found = Some(record.clone()),
                    EventKind::ApprovalConsumed
                    | EventKind::ApprovalGranted
                    | EventKind::ApprovalDenied => settled = true,
                    EventKind::InputObserved
                    | EventKind::AgentSpawned
                    | EventKind::CapabilityPresented
                    | EventKind::SandboxRan
                    | EventKind::RoleChanged
                    | EventKind::ControlAction
                    | EventKind::SessionStopped
                    | EventKind::CapabilityRevoked
                    | EventKind::PolicyActivated
                    | EventKind::CallJournaled
                    | EventKind::BudgetCharged
                    | EventKind::LogRecovered => {}
                }
            }
        })?;
        let record = found.ok_or(ResolveError::NotHeld)?;
        let is_visible = protection(&record).is_none_or(|(mode, _)| mode == Mode::Encrypt);
        let record = reveal(keys.as_ref(), &record)?;
        let record = serde_json::from_str::<DecisionRecord>(record.payload.get())
            .ok()
            .filter(|r| r.decision.verdict == Verdict::Confirm)
            .ok_or(ResolveError::NotHeld)?;
        // Another answer may be creating the log right now.
        if !is_fresh(&self.control_log()) {
            LogReader::new(&self.control_log(), self.public_key()).read_new(|record| {
                settled |= record.event.decision_id.as_deref() == Some(decision_id);
            })?;
        }
        if settled { Err(ResolveError::AlreadyResolved) } else { Ok((record, is_visible)) }
    }

    /// Answers a held decision and returns the signed token.
    pub fn resolve(
        &self,
        decision_id: &str,
        resolution: Resolution,
    ) -> Result<String, ResolveError> {
        // Checked before the lock for the common errors, and by `answered` again under it.
        let (record, is_visible) = self.look_up(decision_id)?;
        if !is_visible && matches!(resolution, Resolution::Approve(_)) {
            return Err(ResolveError::Hidden);
        }
        let now = system_clock();
        let mut answered = HashSet::new();
        let mut control = self.open_control_log(now, |record| {
            answered.extend(record.event.decision_id.clone());
        })?;
        if answered.contains(decision_id) {
            return Err(ResolveError::AlreadyResolved);
        }
        let valid_for = match resolution {
            Resolution::Approve(time) => u64::try_from(time.as_millis()).unwrap_or(u64::MAX),
            Resolution::Deny => 0,
        };
        let claims = ApprovalClaims {
            contract_version: ContractVersion::CURRENT,
            decision_id: record.decision.decision_id,
            action_digest: record.decision.action_digest,
            session_id: record.action.session_id,
            approver: self.name.clone(),
            expires_at_ms: now.saturating_add(valid_for),
        };
        let signed = match resolution {
            Resolution::Approve(_) => sign_approval(&claims, &self.key),
            Resolution::Deny => sign_denial(&claims, &self.key),
        };
        let token = signed.map_err(io::Error::from)?;
        let (kind, suffix) = match resolution {
            Resolution::Approve(_) => (EventKind::ApprovalGranted, "token"),
            Resolution::Deny => (EventKind::ApprovalDenied, "denied"),
        };
        let payload = serde_json::to_value(&claims).map_err(io::Error::from)?;
        control.append(&claims.session_id, kind, &payload, Some(decision_id), now)?;
        write_whole(&self.folder, &format!("{decision_id}.{suffix}"), &token)?;
        Ok(token)
    }

    /// Ends a session: the gateway refuses whatever its agents still ask for.
    pub fn stop(&self, session_id: &str) -> Result<(), ResolveError> {
        let now = system_clock();
        let mut control = self.open_control_log(now, |_| {})?;
        let payload = json!({ "approver": self.name });
        control.append(session_id, EventKind::SessionStopped, &payload, None, now)?;
        write_whole(&self.folder, &stop_file(session_id), &sign_stop(session_id, &self.key))?;
        Ok(())
    }

    /// Records what somebody does besides answering, before it is done.
    pub(crate) fn note(&self, kind: EventKind, payload: &Value) -> Result<(), ResolveError> {
        let now = system_clock();
        let mut control = self.open_control_log(now, |_| {})?;
        control.append("", kind, payload, None, now)?;
        Ok(())
    }

    /// The same for a request of the fleet page, which counts once: false, and
    /// nothing is recorded, if one with this id was here before.
    pub(crate) fn note_request(&self, id: &str, payload: &Value) -> Result<bool, ResolveError> {
        let now = system_clock();
        let mut is_known = false;
        let mut control = self.open_control_log(now, |record| {
            if !is_known && record.event.kind == EventKind::ControlAction {
                let earlier: Value = serde_json::from_str(record.payload.get()).unwrap_or_default();
                is_known = earlier.pointer("/detail/request").is_some_and(|known| known == id);
            }
        })?;
        if !is_known {
            control.append("", EventKind::ControlAction, payload, None, now)?;
        }
        Ok(!is_known)
    }

    pub(crate) fn sign(&self, domain: &str, statement: &impl Serialize) -> io::Result<String> {
        Ok(sign_statement(domain, statement, &self.key)?)
    }

    /// Writes both logs, and what follows from them, into the new folder
    /// `folder` for somebody who checks them elsewhere. The export is on record
    /// in the bundle itself.
    pub fn export(&self, folder: &Path) -> Result<Manifest, ExportError> {
        let payload = json!({
            "person": self.name, "role": Role::Admin, "action": "export", "detail": {},
        });
        self.note(EventKind::ControlAction, &payload)?;
        let (log_key, now) = (&self.log_key, system_clock());
        let control = self.control_log();
        Ok(create(folder, &self.log, log_key, &control, &self.key, &self.name, now)?)
    }

    fn open_control_log(
        &self,
        now: u64,
        mut visit: impl FnMut(&Record),
    ) -> Result<AuditLog, OpenError> {
        let mut attempt = 0;
        loop {
            let path = self.control_log();
            match AuditLog::open(&path, self.key.clone(), CHECKPOINT_EVERY, now, &mut visit) {
                Err(OpenError::Locked) if attempt < LOCK_ATTEMPTS => attempt += 1,
                other => return other,
            }
            sleep(LOCK_PAUSE);
        }
    }
}

/// A session can have any name, and not every name can be a file's.
pub(crate) fn stop_file(session_id: &str) -> String {
    format!("{}.stopped", sha256_hex(session_id))
}

/// The gateway must never read half a file. One that is replaced keeps its
/// permissions.
pub(crate) fn write_whole(folder: &Path, name: &str, text: &str) -> io::Result<()> {
    let temporary = folder.join(format!("{name}.tmp"));
    let mut file = std::fs::File::create(&temporary)?;
    if let Ok(earlier) = std::fs::metadata(folder.join(name)) {
        file.set_permissions(earlier.permissions())?;
    }
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    std::fs::rename(&temporary, folder.join(name))
}
