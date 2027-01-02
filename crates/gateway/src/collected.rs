//! The logs of many gateways, as a collector keeps them on this machine: what
//! state they are in, what the gateways decided, and a search through all of
//! them.
//!
//! Only an index is kept in memory. An event gets into it once its log was
//! verified up to the signed head, and one that is read again to be shown has
//! to be the same as it was then.

use crate::control::Line;
use crate::system_clock;
use agent_os_audit_log::{
    HASHED, Keyring, LogReader, Mode, PrivacyError, Record, VerifyError, VerifyingKey, protection,
    reveal, show as show_payload,
};
use agent_os_contracts::{CollectionStatus, DecisionRecord, EventKind, Verdict, sha256_hex};
use serde_json::{Value, json};
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

/// Parts that a time range is divided into.
const SLOTS: usize = 24;
/// Events in one answer.
const PAGE: usize = 50;
/// Events read for one answer. A search goes on where the last answer ended.
const MAX_READ: usize = 5_000;
/// Shorter text is found in every digest.
const MIN_IN_DIGEST: usize = 8;
/// A collector whose clock is ahead by more is not believed.
const MAX_AHEAD_MS: u64 = 60_000;

/// Where an event is, and what is counted of it.
struct Row {
    offset: u64,
    length: usize,
    /// Of the whole line.
    digest: [u8; 32],
    sequence: u64,
    time: u64,
    session: Arc<str>,
    kind: EventKind,
    verdict: Option<Verdict>,
    decided_in_us: Option<u64>,
}

/// How far a log can be relied on, the worst last.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum State {
    Ok,
    /// The collector had no contact for too long.
    Stale,
    /// Nothing was collected or verified yet.
    Waiting,
    Unreadable,
    /// The copy is good, but the gateway's log no longer continues it.
    Tampered,
    /// The copy does not verify.
    Broken,
}

struct Known {
    rows: Vec<Row>,
    sessions: HashSet<Arc<str>>,
    /// The decision that last held an action, by session and action.
    held: HashMap<(Arc<str>, String), String>,
    /// Held decisions whose action nobody can see here.
    unseen: HashSet<String>,
    answered: HashSet<String>,
    stopped: HashSet<Arc<str>>,
    /// The signed head at the last look. A copy grows only together with it.
    head: String,
    checked_at: u64,
    /// The first failure. Stays until the process is restarted: a log that
    /// verifies again after it did not was changed twice.
    broken: Option<String>,
    unreadable: Option<String>,
    status: Result<Option<CollectionStatus>, String>,
}

impl Default for Known {
    fn default() -> Self {
        Self {
            rows: Vec::new(),
            sessions: HashSet::new(),
            held: HashMap::new(),
            unseen: HashSet::new(),
            answered: HashSet::new(),
            stopped: HashSet::new(),
            head: String::new(),
            checked_at: 0,
            broken: None,
            unreadable: None,
            status: Ok(None),
        }
    }
}

impl Known {
    fn contact(&self) -> Option<u64> {
        self.status.as_ref().ok()?.as_ref()?.contact_at_ms
    }

    fn fail(&mut self, error: &VerifyError) {
        match error {
            VerifyError::Io { .. } => self.unreadable = Some(error.to_string()),
            _ => self.break_with(error.to_string()),
        }
    }

    fn break_with(&mut self, why: String) {
        self.broken.get_or_insert(why);
    }

    fn is_shown(&self) -> bool {
        self.broken.is_none() && self.unreadable.is_none()
    }

    fn add(&mut self, record: &Record, offset: u64, line: &str, keys: Option<&Keyring>) {
        let event = &record.event;
        let session = match self.sessions.get(event.session_id.as_str()) {
            Some(known) => Arc::clone(known),
            None => {
                let new: Arc<str> = event.session_id.as_str().into();
                self.sessions.insert(Arc::clone(&new));
                new
            }
        };
        let mut digest = [0; 32];
        // It always has this form, and would match nothing if it had not.
        let _ = hex::decode_to_slice(sha256_hex(line), &mut digest);
        let mut row = Row {
            offset,
            length: line.len(),
            digest,
            sequence: event.sequence,
            time: event.timestamp_ms,
            session: Arc::clone(&session),
            kind: event.kind,
            verdict: None,
            decided_in_us: None,
        };
        match event.kind {
            EventKind::Decision => {
                if let Ok(found) = serde_json::from_str::<DecisionRecord>(record.payload.get()) {
                    row.verdict = Some(found.decision.verdict);
                    row.decided_in_us = found.decided_in_us;
                    // A repeated action is one question, asked by its latest decision.
                    let action = (session, found.decision.action_digest);
                    self.held.remove(&action);
                    if found.decision.verdict == Verdict::Confirm {
                        let is_hashed = protection(record).is_some_and(|(m, _)| m == Mode::Hash);
                        if is_hashed || reveal(keys, record).is_err() {
                            self.unseen.insert(found.decision.decision_id.clone());
                        }
                        self.held.insert(action, found.decision.decision_id);
                    }
                }
            }
            EventKind::ApprovalConsumed
            | EventKind::ApprovalGranted
            | EventKind::ApprovalDenied => self.answered.extend(event.decision_id.clone()),
            EventKind::SessionStopped => _ = self.stopped.insert(session),
            EventKind::InputObserved
            | EventKind::CapabilityRevoked
            | EventKind::CapabilityPresented
            | EventKind::AgentSpawned
            | EventKind::SandboxRan
            | EventKind::RoleChanged
            | EventKind::ControlAction
            | EventKind::PolicyActivated
            | EventKind::CallJournaled
            | EventKind::BudgetCharged
            | EventKind::LogRecovered => {}
        }
        self.rows.push(row);
    }
}

/// The copy of one log.
pub(crate) struct Source {
    /// Its folder in the collector's store.
    pub name: String,
    folder: PathBuf,
    key: VerifyingKey,
    /// Open what the log hides. Without them, only the rest is shown.
    keys: Option<Keyring>,
    known: RwLock<Known>,
}

impl Source {
    pub fn new(store: &Path, name: &str, key: VerifyingKey) -> Self {
        let folder = store.join(name);
        Self { name: name.to_owned(), folder, key, keys: None, known: RwLock::default() }
    }

    pub fn with_keys(self, keys: Option<Keyring>) -> Self {
        Self { keys, ..self }
    }

    pub fn keys(&self) -> Option<Keyring> {
        self.keys.clone()
    }

    pub fn log(&self) -> PathBuf {
        self.folder.join("audit.log")
    }

    pub fn key(&self) -> VerifyingKey {
        self.key
    }

    // A panic can only have left out events, and what is there is checked again.
    fn known(&self) -> RwLockReadGuard<'_, Known> {
        self.known.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn known_mut(&self) -> RwLockWriteGuard<'_, Known> {
        self.known.write().unwrap_or_else(PoisonError::into_inner)
    }

    fn read_status(&self) -> Result<Option<CollectionStatus>, String> {
        match std::fs::read_to_string(self.folder.join(CollectionStatus::FILE)) {
            Ok(text) => serde_json::from_str(&text).map(Some).map_err(|e| e.to_string()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Verifies what was collected since the last time, and only then takes it
    /// over.
    fn refresh(&self, reader: &mut LogReader) {
        let status = self.read_status();
        let head = std::fs::read_to_string(self.folder.join("audit.log.head")).unwrap_or_default();
        {
            let mut known = self.known_mut();
            known.status = status;
            // The head comes last, so without it the first transfer may be under way.
            let is_first = head.is_empty()
                && reader.is_unread()
                && !self.folder.join("audit.log.checkpoints").exists();
            if known.broken.is_some() || is_first || (!head.is_empty() && known.head == head) {
                return;
            }
        }
        // Outside the lock: a long log takes a while.
        let mut next = reader.clone();
        let mut offset = reader.sealed_bytes();
        let mut new = Vec::new();
        let result = next.read_new(|record| {
            // A record has exactly one spelling, which is the line it was read from.
            let line = serde_json::to_string(record).unwrap_or_default();
            let length = line.len() as u64 + 1;
            new.push((record.clone(), offset, line));
            offset += length;
        });
        let mut known = self.known_mut();
        match result {
            Err(error) => known.fail(&error),
            Ok(_) => {
                let keys = self.keys.as_ref();
                new.iter().for_each(|(record, at, line)| known.add(record, *at, line, keys));
                known.head = head;
                known.unreadable = None;
                *reader = next;
            }
        }
    }

    /// Finds changes to events that were already read.
    fn check_everything(&self) {
        if self.known().head.is_empty() {
            return;
        }
        let result = LogReader::new(&self.log(), self.key).read_new(|_| {});
        let mut known = self.known_mut();
        match result {
            Ok(_) => {
                known.checked_at = system_clock();
                known.unreadable = None;
            }
            Err(error) => known.fail(&error),
        }
    }

    /// Keeps up with the collector until the process ends.
    fn follow(&self, every: Duration, check_every: Duration) {
        let mut reader = LogReader::new(&self.log(), self.key);
        let mut check_at = Instant::now();
        loop {
            self.refresh(&mut reader);
            if Instant::now() >= check_at {
                let started = Instant::now();
                self.check_everything();
                // Long logs must not keep a processor busy all the time.
                check_at = Instant::now() + check_every.max(started.elapsed() * 10);
            }
            std::thread::sleep(every);
        }
    }

    fn state(&self, stale_after: Duration, now: u64) -> (State, Option<String>) {
        let known = self.known();
        let status = known.status.as_ref().ok().and_then(Option::as_ref);
        if let Some(why) = &known.broken {
            return (State::Broken, Some(why.clone()));
        }
        if let Some(alarm) = status.and_then(|s| s.alarm.as_ref()) {
            return (State::Tampered, Some(alarm.error.clone()));
        }
        if let Some(why) = &known.unreadable {
            return (State::Unreadable, Some(why.clone()));
        }
        if let Err(why) = &known.status {
            return (State::Unreadable, Some(format!("its status: {why}")));
        }
        let error = status.and_then(|s| s.error.clone());
        if known.head.is_empty() {
            return (State::Waiting, error);
        }
        let stale_after = u64::try_from(stale_after.as_millis()).unwrap_or(u64::MAX);
        let is_recent = known.contact().is_some_and(|contact| {
            contact <= now.saturating_add(MAX_AHEAD_MS)
                && now.saturating_sub(contact) <= stale_after
        });
        (if is_recent { State::Ok } else { State::Stale }, error)
    }

    /// An event that is in the index, read again.
    fn read(&self, file: &mut File, row: &Row) -> Option<Record> {
        let mut line = vec![0; row.length];
        file.seek(SeekFrom::Start(row.offset)).ok()?;
        file.read_exact(&mut line).ok()?;
        (sha256_hex(&line) == hex::encode(row.digest))
            .then(|| serde_json::from_slice(&line).ok())
            .flatten()
    }
}

/// A gateway, with the log of whoever approves for it if that is collected too.
pub(crate) struct Gateway {
    pub tenant: String,
    pub log: Source,
    pub approver: Option<Source>,
    /// A copy of its recording on this machine.
    pub recording: Option<PathBuf>,
    /// The way to answer and stop there. Without it, it is only looked at.
    pub control: Option<Line>,
}

impl Gateway {
    pub fn name(&self) -> &str {
        &self.log.name
    }

    /// Whether it is one of those meant. None means any.
    pub fn is_called(&self, tenant: Option<&str>, name: Option<&str>) -> bool {
        tenant.is_none_or(|t| self.tenant == t) && name.is_none_or(|n| self.name() == n)
    }

    fn sources(&self) -> impl Iterator<Item = &Source> {
        std::iter::once(&self.log).chain(&self.approver)
    }

    /// Starts to follow its logs, each on a thread of its own, so that a long
    /// one does not hold up the others.
    pub fn follow(self: &Arc<Self>, every: Duration, check_every: Duration) -> std::io::Result<()> {
        for is_approver in [false, true] {
            if is_approver && self.approver.is_none() {
                continue;
            }
            let gateway = Arc::clone(self);
            std::thread::Builder::new().spawn(move || {
                let source =
                    if is_approver { gateway.approver.as_ref() } else { Some(&gateway.log) };
                if let Some(source) = source {
                    source.follow(every, check_every);
                }
            })?;
        }
        Ok(())
    }

    /// If one of its logs does not verify, nothing of the gateway is shown.
    pub fn is_shown(&self) -> bool {
        self.sources().all(|source| source.known().is_shown())
    }

    /// The state of the worse of its logs.
    fn state(&self, stale_after: Duration, now: u64) -> (State, Option<String>) {
        let states = self.sources().map(|source| source.state(stale_after, now));
        let states = states.enumerate().map(|(index, (state, why))| match index {
            0 => (state, why),
            _ => (state, why.map(|why| format!("the approver's log: {why}"))),
        });
        // Of two that are as bad, the first.
        states.reduce(|a, b| if b.0 > a.0 { b } else { a }).unwrap_or((State::Waiting, None))
    }

    pub fn describe(&self, stale_after: Duration, now: u64, tally: Option<&Tally>) -> Value {
        let (state, detail) = self.state(stale_after, now);
        let known: Vec<_> = self.sources().map(Source::known).collect();
        json!({
            "name": self.name(),
            "tenant": self.tenant,
            "state": state,
            "detail": detail,
            // The older one counts: until then, all of it is known.
            "contact": known.iter().map(|k| k.contact()).min().flatten(),
            "checked_at": known.iter().map(|k| k.checked_at).min(),
            "has_recording": self.recording.is_some(),
            "has_control": self.control.is_some(),
            "metrics": tally.map(Tally::json),
        })
    }

    /// Whether its logs are intact, so that somebody can decide by them. An
    /// approver who never did anything has none yet.
    pub fn is_reliable(&self) -> bool {
        let state = |source: &Source| source.state(Duration::MAX, system_clock()).0;
        state(&self.log) < State::Waiting
            && self.approver.as_ref().is_none_or(|log| state(log) <= State::Waiting)
    }

    /// The held decisions that nobody answered, each with its session and
    /// action, as far as that was collected.
    pub fn open_questions(&self) -> HashMap<String, (Arc<str>, String)> {
        let logs: Vec<_> = self.sources().map(Source::known).collect();
        let held = logs.first().into_iter().flat_map(|known| &known.held);
        let open = held.filter(|((session, _), id)| {
            !logs.iter().any(|log| log.answered.contains(*id) || log.stopped.contains(session))
        });
        open.map(|(action, id)| (id.clone(), action.clone())).collect()
    }

    /// Whether somebody who looks at this held decision here sees what it is about.
    pub fn is_visible(&self, decision_id: &str) -> bool {
        !self.log.known().unseen.contains(decision_id)
    }

    pub fn has_session(&self, session: &str) -> bool {
        !session.is_empty() && self.log.known().sessions.contains(session)
    }

    /// Takes over that the gateway answered this decision, before it is
    /// collected.
    pub fn note_answer(&self, decision_id: &str) {
        self.log.known_mut().answered.insert(decision_id.to_owned());
    }

    pub fn note_stop(&self, session: &str) {
        self.log.known_mut().stopped.insert(session.into());
    }

    /// The time of its first event.
    pub fn begins(&self) -> Option<u64> {
        self.sources().filter_map(|s| s.known().rows.first().map(|row| row.time)).min()
    }

    /// Counts what happened from `since` to `now`. None if it is not shown.
    pub fn tally(&self, since: u64, now: u64) -> Option<Tally> {
        if !self.is_shown() {
            return None;
        }
        let mut tally = Tally { waiting: self.open_questions().len() as u64, ..Tally::default() };
        let known = self.log.known();
        let approver = self.approver.as_ref().map(Source::known);
        tally.events = known.rows.len() as u64;
        tally.last_event = known.rows.last().map(|row| row.time);
        for row in known.rows.iter().filter(|row| row.time >= since) {
            let Some(verdict) = row.verdict else { continue };
            tally.decided_in_us.extend(row.decided_in_us);
            let part = (row.time - since).saturating_mul(SLOTS as u64);
            let part = part / now.saturating_sub(since).max(1);
            let part = usize::try_from(part).unwrap_or(SLOTS).min(SLOTS - 1);
            for counts in tally.slots.get_mut(part).into_iter().chain([&mut tally.verdicts]) {
                if let Some(count) = counts.get_mut(verdict as usize) {
                    *count += 1;
                }
            }
        }
        // The approver's log has every answer, the gateway's only those it used.
        for row in approver.as_ref().unwrap_or(&known).rows.iter().filter(|r| r.time >= since) {
            match row.kind {
                EventKind::ApprovalGranted | EventKind::ApprovalConsumed => tally.approved += 1,
                EventKind::ApprovalDenied => tally.denied += 1,
                _ => {}
            }
        }
        Some(tally)
    }
}

/// What gateways did in some time.
#[derive(Clone, Default)]
pub(crate) struct Tally {
    /// Allowed, held and blocked.
    verdicts: [u64; 3],
    slots: [[u64; 3]; SLOTS],
    approved: u64,
    denied: u64,
    /// Held actions that nobody answered, whenever they were asked.
    waiting: u64,
    decided_in_us: Vec<u64>,
    events: u64,
    last_event: Option<u64>,
}

impl Tally {
    pub fn add(&mut self, other: &Self) {
        let own = self.verdicts.iter_mut().chain(self.slots.iter_mut().flatten());
        let more = other.verdicts.iter().chain(other.slots.iter().flatten());
        own.zip(more).for_each(|(own, more)| *own += more);
        self.approved += other.approved;
        self.denied += other.denied;
        self.waiting += other.waiting;
        self.decided_in_us.extend(&other.decided_in_us);
        self.events += other.events;
        self.last_event = self.last_event.max(other.last_event);
    }

    pub fn json(&self) -> Value {
        let [allowed, held, blocked] = self.verdicts;
        let mut times = self.decided_in_us.clone();
        times.sort_unstable();
        // The smallest value that so many percent do not exceed.
        let percentile = |percent: usize| {
            times.get((times.len() * percent).div_ceil(100).saturating_sub(1)).copied()
        };
        json!({
            "decisions": allowed + held + blocked,
            "allowed": allowed, "held": held, "blocked": blocked,
            "approved": self.approved, "denied": self.denied, "waiting": self.waiting,
            "p50_us": percentile(50), "p99_us": percentile(99),
            "slots": self.slots, "events": self.events, "last_event": self.last_event,
        })
    }
}

/// The place of an event among all of them: time, log and sequence number.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Place(u64, String, u64);

impl Place {
    pub fn parse(text: &str) -> Option<Self> {
        let mut parts = text.split('.');
        let place = Self(
            parts.next()?.parse().ok()?,
            parts.next()?.to_owned(),
            parts.next()?.parse().ok()?,
        );
        parts.next().is_none().then_some(place)
    }
}

impl std::fmt::Display for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

#[derive(Default)]
pub(crate) struct Query {
    /// In any case. Empty finds everything.
    pub text: String,
    pub since: u64,
    pub verdict: Option<Verdict>,
    pub session: Option<String>,
    /// Only held decisions that nobody answered.
    pub waiting: bool,
    /// Only what is older than this.
    pub before: Option<Place>,
}

/// Whether text is anywhere in a value, names of fields aside.
fn mentions(value: &Value, text: &str) -> bool {
    match value {
        Value::String(found) => {
            let digest = found.strip_prefix(HASHED).unwrap_or(found);
            let is_digest = digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit());
            (!is_digest || text.len() >= MIN_IN_DIGEST) && found.to_lowercase().contains(text)
        }
        Value::Array(items) => items.iter().any(|item| mentions(item, text)),
        Value::Object(fields) => fields.values().any(|field| mentions(field, text)),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

/// Finds events in the logs of `gateways`, the newest first.
pub(crate) fn search(gateways: &[&Gateway], query: &Query) -> Value {
    let text = query.text.to_lowercase();
    // A value of which only the hash was kept is found if it is given exactly.
    let hashes = |gateway: &&Gateway| {
        gateway.log.keys.as_ref().map_or_else(Vec::new, |keys| keys.hashes(&query.text))
    };
    let hashes: Vec<_> = gateways.iter().map(hashes).collect();
    let mut candidates = Vec::new();
    let open: Vec<_> = gateways.iter().map(|gateway| gateway.open_questions()).collect();
    for (at, gateway) in gateways.iter().enumerate().filter(|(_, g)| g.is_shown()) {
        for source in gateway.sources() {
            for (index, row) in source.known().rows.iter().enumerate() {
                let is_wanted = row.time >= query.since
                    && query.verdict.is_none_or(|verdict| row.verdict == Some(verdict))
                    && (!query.waiting || row.verdict == Some(Verdict::Confirm))
                    && query.session.as_deref().is_none_or(|session| *row.session == *session);
                let place = (row.time, source.name.as_str(), row.sequence);
                let is_next =
                    query.before.as_ref().is_none_or(|b| place < (b.0, b.1.as_str(), b.2));
                if is_wanted && is_next {
                    candidates.push((Reverse(place), at, source, index));
                }
            }
        }
    }
    candidates.sort_unstable_by_key(|(place, ..)| *place);
    let mut files: HashMap<&str, File> = HashMap::new();
    let mut found = Vec::new();
    let mut read = 0;
    let mut end = None;
    for (Reverse(place), at, source, index) in &candidates {
        if found.len() == PAGE || read == MAX_READ {
            break;
        }
        read += 1;
        end = Some(Place(place.0, place.1.to_owned(), place.2));
        let known = source.known();
        let (Some(gateway), Some(row)) = (gateways.get(*at), known.rows.get(*index)) else {
            continue;
        };
        if !files.contains_key(place.1) {
            match File::open(source.log()) {
                Ok(file) => _ = files.insert(place.1, file),
                Err(error) => {
                    drop(known);
                    source.known_mut().unreadable = Some(error.to_string());
                    continue;
                }
            }
        }
        let record = files.get_mut(place.1).and_then(|file| source.read(file, row));
        let Some(record) = record else {
            drop(known);
            let why = format!("event {} was changed after it was verified", place.2);
            source.known_mut().break_with(why);
            continue;
        };
        let id = record.event.decision_id.as_ref().filter(|_| row.verdict.is_some());
        let is_open = id.zip(open.get(*at)).is_some_and(|(id, open)| open.contains_key(id));
        let (event, error) = show(gateway, source, &record, is_open);
        // Only somebody who has the log key can have done that.
        if let Some(PrivacyError::Damaged(_)) = error {
            drop(known);
            source.known_mut().break_with(format!("event {} does not open", place.2));
            continue;
        }
        let is_hashed = || hashes.get(*at).is_some_and(|h| h.iter().any(|h| mentions(&event, h)));
        let is_found = text.is_empty() || mentions(&event, &text) || is_hashed();
        if (is_open || !query.waiting) && is_found {
            found.push((*at, event));
        }
    }
    // What was found in a log that turned out to be changed does not count.
    let shown: Vec<bool> = gateways.iter().map(|gateway| gateway.is_shown()).collect();
    found.retain(|(at, _)| shown.get(*at) == Some(&true));
    let left_out = gateways.iter().zip(&shown).filter(|(_, shown)| !**shown);
    json!({
        "events": found.into_iter().map(|(_, event)| event).collect::<Vec<_>>(),
        "read": read,
        "next": end.filter(|_| read < candidates.len()).map(|place| place.to_string()),
        "left_out": left_out.map(|(gateway, _)| gateway.name()).collect::<Vec<_>>(),
    })
}

fn show(
    gateway: &Gateway,
    source: &Source,
    record: &Record,
    is_open: bool,
) -> (Value, Option<PrivacyError>) {
    let event = &record.event;
    let (mut payload, error) = show_payload(source.keys.as_ref(), record);
    if let Value::Object(payload) = &mut payload {
        payload.remove("token_sha256");
        payload.remove("account_sha256");
    }
    let shown = json!({
        "tenant": gateway.tenant,
        "gateway": gateway.name(),
        "log": if source.name == gateway.log.name { "gateway" } else { "approver" },
        "sequence": event.sequence,
        "time": event.timestamp_ms,
        "session": event.session_id,
        "kind": event.kind,
        "decision_id": event.decision_id,
        "waiting": is_open,
        "payload": payload,
    });
    (shown, error)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use agent_os_audit_log::{AuditLog, SigningKey};
    use agent_os_contracts::AuditSink;

    #[test]
    fn invariant_07_a_full_check_finds_what_changed_behind_the_same_head() {
        let store = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[7; 32]);
        let source = Source::new(store.path(), "berlin", key.verifying_key());
        let mut reader = LogReader::new(&source.log(), source.key());
        source.refresh(&mut reader);
        source.check_everything();
        assert_eq!(source.state(Duration::MAX, 0), (State::Waiting, None));

        std::fs::create_dir(&source.folder).unwrap();
        let mut log = AuditLog::open(&source.log(), key, 4, 0, |_| {}).unwrap();
        for n in 0..6 {
            let payload = json!({"origin": "page", "n": n});
            log.append("s", EventKind::InputObserved, &payload, None, n).unwrap();
        }
        source.refresh(&mut reader);
        source.check_everything();
        assert!(source.is_shown_with(6));

        // Not to be read for a while is no change, and passes.
        let away = source.folder.join("away");
        std::fs::rename(source.log(), &away).unwrap();
        source.refresh(&mut reader);
        source.check_everything();
        assert_eq!(source.state(Duration::MAX, 0).0, State::Unreadable);
        assert!(!source.known().is_shown());
        std::fs::rename(&away, source.log()).unwrap();
        source.check_everything();
        assert!(source.is_shown_with(6));

        let text = std::fs::read_to_string(source.log()).unwrap();
        std::fs::write(source.log(), text.replacen("page", "mail", 1)).unwrap();
        source.refresh(&mut reader);
        assert!(source.is_shown_with(6), "nothing new was collected");
        source.check_everything();
        assert_eq!(source.state(Duration::MAX, 0).0, State::Broken);
        std::fs::write(source.log(), text).unwrap();
        source.check_everything();
        assert_eq!(source.state(Duration::MAX, 0).0, State::Broken);
    }

    impl Source {
        fn is_shown_with(&self, events: usize) -> bool {
            let known = self.known();
            known.is_shown() && known.rows.len() == events
        }
    }
}
