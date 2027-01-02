//! Where the files of the workspace came from, and the answers to a sandbox that
//! asks before a command reads or changes one.
//!
//! A command can put anything it has read into anything it writes. So commands
//! that overlap count as one, and every file they wrote is as untrusted as the
//! least trusted thing they read. What is known about a file holds for exactly
//! the content that was seen: if somebody else changed it, it is untrusted.

use crate::workspace::MAX_DENIALS;
use crate::{Chain, Gateway, McpFirewall, ObserveError, Outcome};
use agent_os_contracts::{
    ActionRequest, ArgumentKind, ContractVersion, EvidenceKind, FileAccess, OperationKind,
    ProvenanceReport, RiskTier, SourceKind, SpanId, TaintLabel, Trust, TypedArgument, sha256_hex,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

/// Sources named for one file. More do not make it more untrusted.
const MAX_SOURCES: usize = 16;

/// What the target of a decision about a file starts with, if a command wants
/// it and not the agent.
const BY_COMMAND: &str = "workspace.";

/// Whether a command asks for this. Programs open the same file again and again,
/// which is no sign of an agent that goes in circles.
pub(crate) fn is_by_command(request: &ActionRequest) -> bool {
    matches!(request.operation, OperationKind::FileOpen | OperationKind::FileWrite)
        && request.target.starts_with(BY_COMMAND)
}

/// Where content came from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Origin {
    pub label: TaintLabel,
    pub tainted: bool,
    /// Untrusted files, or untrusted spans of the session.
    pub sources: BTreeSet<String>,
}

impl Origin {
    /// Of what has no content. Joining it changes nothing.
    pub fn nothing() -> Self {
        Self { label: TaintLabel::Known, tainted: false, sources: BTreeSet::new() }
    }

    /// Of what came from outside, by the name of its source.
    pub fn untrusted(source: &str) -> Self {
        let sources = BTreeSet::from([source.to_owned()]);
        Self { label: TaintLabel::Unknown, tainted: true, sources }
    }

    /// Of an argument that the agent wrote.
    pub fn of_argument(report: Option<&ProvenanceReport>, name: &str) -> Self {
        let Some((report, argument)) = report.and_then(|r| Some((r, r.arguments.get(name)?)))
        else {
            return Self::untrusted("session");
        };
        let parts = &argument.sub_spans;
        // Being inside of a permitted scope is good enough to act on, but does
        // not say where the value came from.
        let is_scoped = parts.iter().any(|p| p.evidence.contains(&EvidenceKind::TrustedScope));
        let label = if is_scoped { TaintLabel::Unknown } else { argument.label };
        let sources = parts.iter().flat_map(|p| p.source_span_ids.iter().cloned());
        let origin = Self { label, tainted: argument.tainted, sources: sources.collect() };
        // The agent may have put into its own words what it has read.
        match report.session_untrusted_seen && !origin.tainted && label != TaintLabel::Known {
            true => origin.join(&Self::untrusted("session")),
            false => origin,
        }
    }

    /// Of two contents put together.
    #[must_use]
    pub fn join(&self, other: &Self) -> Self {
        Self {
            label: self.label.join(other.label),
            tainted: self.tainted || other.tainted,
            sources: self.sources.union(&other.sources).take(MAX_SOURCES).cloned().collect(),
        }
    }

    /// What a session is told that reads this.
    fn trust(&self) -> Trust {
        if self.tainted { Trust::Untrusted } else { Trust::Trusted }
    }

    fn describe(&self, path: &str, sha256: Option<&str>) -> Value {
        json!({
            "path": path,
            "sha256": sha256,
            "label": self.label,
            "tainted": self.tainted,
            "sources": self.sources,
        })
    }
}

impl Gateway {
    /// [`Self::observe`] for content with a known origin. Only what is `KNOWN`
    /// can vouch for later arguments. Content that is clean but was not seen in a
    /// trusted channel does neither harm nor good, so it is recorded without
    /// being registered: values from it stay as unknown as they were.
    ///
    /// `sha256` is of what was read, where that is not `content`.
    pub(crate) fn observe_from(
        &mut self,
        session_id: &str,
        source: SourceKind,
        name: &str,
        content: String,
        origin: &Origin,
        sha256: Option<&str>,
    ) -> Result<SpanId, ObserveError> {
        let details = json!({
            "label": origin.label,
            "sources": origin.sources,
            "read_sha256": sha256.map_or_else(|| sha256_hex(&content), str::to_owned),
        });
        let details = details.as_object().cloned().unwrap_or_default();
        let is_kept = origin.tainted || origin.label == TaintLabel::Known;
        let content = if is_kept { content } else { String::new() };
        self.observe_with(session_id, source, origin.trust(), name, content, details)
    }
}

struct Known {
    sha256: String,
    origin: Origin,
}

/// What is known about the files. Kept for as long as the gateway runs; after
/// that, every file is untrusted again.
#[derive(Default)]
struct State {
    known: BTreeMap<String, Known>,
    /// Commands that are running.
    running: usize,
    /// Of everything they have read so far.
    origin: Option<Origin>,
    /// What they may have written, with the origin of what was there before and
    /// may be left.
    written: BTreeMap<String, Origin>,
    /// Untrusted content of files that the session was told of.
    told: HashSet<(String, Option<String>)>,
}

impl State {
    fn of_commands(&self) -> Origin {
        self.origin.clone().unwrap_or_else(Origin::nothing)
    }

    fn origin(&self, path: &str, sha256: Option<&str>) -> Origin {
        if let Some(before) = self.written.get(path) {
            return before.join(&self.of_commands());
        }
        match self.known.get(path) {
            _ if sha256 == Some(&sha256_hex("")) => Origin::nothing(),
            Some(known) if Some(known.sha256.as_str()) == sha256 => known.origin.clone(),
            _ => Origin::untrusted(path),
        }
    }

    fn taint(&mut self, origin: &Origin) {
        self.origin = Some(self.of_commands().join(origin));
    }

    /// Moves what is known to another name, also of all that is in a folder.
    fn rename(&mut self, from: &str, to: &str) {
        fn moved<T>(all: &mut BTreeMap<String, T>, from: &str, to: &str, change: impl Fn(T) -> T) {
            all.retain(|path, _| !Path::new(path).starts_with(to));
            let is_moved = |path: &String| Path::new(path).starts_with(from);
            let paths: Vec<String> = all.keys().filter(|path| is_moved(path)).cloned().collect();
            for path in paths {
                let rest = path.get(from.len()..).unwrap_or_default();
                let new = format!("{to}{rest}");
                if let Some(value) = all.remove(&path) {
                    all.insert(new, change(value));
                }
            }
        }
        // Whoever chose the name decided what is found under it.
        let origin = self.of_commands();
        moved(&mut self.written, from, to, |before| before);
        moved(&mut self.known, from, to, |known| Known {
            origin: known.origin.join(&origin),
            ..known
        });
    }
}

#[derive(Default)]
pub(crate) struct Files(Mutex<State>);

impl Files {
    fn state(&self) -> Result<MutexGuard<'_, State>, String> {
        self.0.lock().map_err(|_| "the record of files failed".to_owned())
    }

    /// A command starts, which was given this.
    pub fn start(&self, origin: &Origin) -> Result<(), String> {
        let mut state = self.state()?;
        state.running += 1;
        state.taint(origin);
        Ok(())
    }

    /// A command and all that it started have ended. `digest` reads a file of the
    /// workspace. Returns where all that it could pass on came from.
    pub fn finish(&self, digest: impl Fn(&str) -> Option<String>) -> Result<Origin, String> {
        let mut state = self.state()?;
        let origin = state.of_commands();
        state.running = state.running.saturating_sub(1);
        if state.running == 0 {
            for (path, before) in std::mem::take(&mut state.written) {
                let known =
                    digest(&path).map(|sha256| Known { sha256, origin: before.join(&origin) });
                match known {
                    Some(known) => drop(state.known.insert(path, known)),
                    None => drop(state.known.remove(&path)),
                }
            }
            state.origin = None;
        }
        Ok(origin)
    }

    /// Of what the agent is about to read.
    pub fn origin(&self, path: &str, content: &str) -> Result<Origin, String> {
        Ok(self.state()?.origin(path, Some(&sha256_hex(content))))
    }

    /// Has the agent write a file, and keeps where the content came from.
    pub fn write<T>(
        &self,
        path: &str,
        content: &str,
        origin: Origin,
        write: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        let mut state = self.state()?;
        state.known.remove(path);
        if state.running > 0 {
            // A command may be reading it.
            state.taint(&origin);
        }
        let done = write()?;
        if state.running > 0 {
            // Only now is what was there before gone.
            state.written.insert(path.to_owned(), Origin::nothing());
        }
        state.known.insert(path.to_owned(), Known { sha256: sha256_hex(content), origin });
        Ok(done)
    }
}

/// What the sandbox asked about during one command.
#[derive(Default)]
pub(crate) struct Accesses {
    /// It asks at all. If it does not, the command did not run.
    pub connected: bool,
    pub read: BTreeMap<String, Value>,
    pub written: BTreeSet<String>,
    pub refused: Vec<Value>,
    /// In words, for the agent.
    pub reasons: Vec<String>,
    /// Refusals that are not listed.
    pub omitted: u64,
}

impl Accesses {
    /// For the log, with where the files that were written came from.
    pub fn record(&self, origin: &Origin) -> Value {
        json!({
            "origin": origin,
            "read": self.read.values().take(MAX_DENIALS).collect::<Vec<_>>(),
            "read_omitted": self.read.len().saturating_sub(MAX_DENIALS),
            "written": self.written.iter().take(MAX_DENIALS).collect::<Vec<_>>(),
            "written_omitted": self.written.len().saturating_sub(MAX_DENIALS),
        })
    }
}

/// Decides on the files of one command.
pub(crate) struct Decider<'a> {
    pub firewall: &'a Mutex<McpFirewall>,
    pub files: &'a Files,
    pub agent: &'a str,
    pub session: &'a str,
    pub chain: Option<&'a Chain>,
    /// The operator's own risk for a target.
    pub risks: &'a BTreeMap<String, RiskTier>,
}

impl Decider<'_> {
    /// Answers until the sandbox hangs up. If anything goes wrong, the connection
    /// ends without an answer, and with it the command.
    pub fn serve(&self, stream: &UnixStream, accesses: &mut Accesses) -> io::Result<()> {
        let mut lines = BufReader::new(stream).lines();
        let answer = |answer: Value| (&mut &*stream).write_all(format!("{answer}\n").as_bytes());
        let Some(version) = lines.next().transpose()? else { return Ok(()) };
        // Another major version does not parse.
        let _: ContractVersion = serde_json::from_str(&version)?;
        answer(json!(ContractVersion::CURRENT))?;
        accesses.connected = true;
        for line in lines {
            let access = serde_json::from_str(&line?)?;
            let allowed = self.decide(&access, accesses).map_err(io::Error::other)?;
            answer(json!(allowed))?;
        }
        Ok(())
    }

    fn decide(&self, access: &FileAccess, accesses: &mut Accesses) -> Result<bool, String> {
        let mut firewall = self.firewall.lock().map_err(|_| "the firewall failed")?;
        let gateway = firewall.gateway();
        // One question for each path, so that a capability has to cover them all.
        let steps = match access {
            FileAccess::Read { path, .. } => vec![("read", path, None)],
            FileAccess::Write { path, .. } => vec![("write", path, None)],
            FileAccess::Create { path, target } => vec![("create", path, target.as_deref())],
            FileAccess::Remove { path } => vec![("remove", path, None)],
            FileAccess::Rename { from, to } => vec![("remove", from, None), ("create", to, None)],
            FileAccess::Link { from, to, .. } => vec![("read", from, None), ("create", to, None)],
        };
        for (what, path, target) in steps {
            if !self.is_allowed(gateway, what, path, target, accesses) {
                return Ok(false);
            }
        }
        self.keep(gateway, access, accesses)
    }

    fn is_allowed(
        &self,
        gateway: &mut Gateway,
        what: &str,
        path: &str,
        leads_to: Option<&str>,
        accesses: &mut Accesses,
    ) -> bool {
        let target = format!("{BY_COMMAND}{what}");
        let (operation, risk) = match what {
            "read" => (OperationKind::FileOpen, RiskTier::Low),
            _ => (OperationKind::FileWrite, RiskTier::Medium),
        };
        let risk = self.risks.get(&target).copied().unwrap_or(risk);
        let arguments = [("path", Some(path)), ("link_target", leads_to)];
        let argument =
            |value: &str| TypedArgument { kind: ArgumentKind::Path, value: json!(value) };
        let request = ActionRequest {
            contract_version: ContractVersion::CURRENT,
            agent_id: self.agent.to_owned(),
            session_id: self.session.to_owned(),
            operation,
            target: target.clone(),
            arguments: arguments
                .into_iter()
                .filter_map(|(name, value)| Some((name.to_owned(), argument(value?))))
                .collect(),
            declared_lineage: BTreeMap::new(),
            observed_inputs: Vec::new(),
        };
        let outcome = match self.chain {
            Some(chain) => gateway.authorize_under(chain.clone(), request, risk, None),
            None => gateway.authorize(request, risk, None),
        };
        if matches!(outcome, Outcome::Released(_)) {
            return true;
        }
        let decision = outcome.decision();
        if accesses.refused.len() < MAX_DENIALS {
            accesses.refused.push(json!({
                "call": target,
                "path": path,
                "error": decision.reason_code,
                "decision_id": decision.decision_id,
            }));
            accesses.reasons.push(format!("{what} {path}: {}", crate::explain(decision)));
        } else {
            accesses.omitted += 1;
        }
        false
    }

    /// Follows what an allowed access does to the origin of files. It is false if
    /// the session could not be told that a command reads untrusted content.
    fn keep(
        &self,
        gateway: &mut Gateway,
        access: &FileAccess,
        accesses: &mut Accesses,
    ) -> Result<bool, String> {
        let mut state = self.files.state()?;
        let mut write = |state: &mut State, path: &str, before: Origin| {
            accesses.written.insert(path.to_owned());
            // Opened twice, the older content may still be there.
            let before = state.written.get(path).map_or(before.clone(), |b| b.join(&before));
            state.written.insert(path.to_owned(), before);
        };
        match access {
            FileAccess::Read { path, sha256 } => {
                let sha256 = sha256.as_deref();
                let origin = state.origin(path, sha256);
                if origin.tainted && state.told.insert((path.clone(), sha256.map(str::to_owned))) {
                    // Of the content, the agent sees only what the command prints.
                    let told = gateway.observe_from(
                        self.session,
                        SourceKind::File,
                        path,
                        String::new(),
                        &origin,
                        sha256,
                    );
                    if told.is_err() {
                        return Ok(false);
                    }
                }
                state.taint(&origin);
                accesses.read.insert(path.clone(), origin.describe(path, sha256));
            }
            FileAccess::Write { path, sha256, emptied } => {
                let before = match emptied {
                    true => Origin::nothing(),
                    false => state.origin(path, sha256.as_deref()),
                };
                write(&mut state, path, before);
            }
            FileAccess::Create { path, .. } => write(&mut state, path, Origin::nothing()),
            FileAccess::Remove { path } => {
                state.known.remove(path);
                state.written.remove(path);
            }
            FileAccess::Rename { from, to } => {
                state.rename(from, to);
                accesses.written.insert(to.clone());
            }
            FileAccess::Link { from, to, sha256 } => {
                let before = state.origin(from, sha256.as_deref());
                write(&mut state, to, before);
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn a_write_that_fails_while_a_command_runs_makes_nothing_more_trusted() {
        let files = Files::default();
        files.start(&Origin::nothing()).unwrap();
        let failed = files.write("/w/mail", "x", Origin::nothing(), || Err::<(), _>("no".into()));
        assert!(failed.is_err());
        assert!(files.origin("/w/mail", "evil").unwrap().tainted);
        files.finish(|_| Some(sha256_hex("evil"))).unwrap();
        assert!(files.origin("/w/mail", "evil").unwrap().tainted);
    }
}
