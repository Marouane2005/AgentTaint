//! Answers, stops and policy bundles that the fleet page passes on to a gateway.
//!
//! The page has no approver's key. It signs what somebody asks for with its
//! own, and a command of the operator's, usually `ssh`, takes that to the
//! gateway's machine. There [`apply`] checks it against what the gateway's
//! configuration lets this page and this person do, and only then answers or
//! stops, with the approver's key, which never leaves. A policy bundle also has
//! to be signed by a publisher that the gateway knows, which the page is not. The
//! page takes nothing but an answer signed with the approver's key for a success.

use crate::config::FleetAccess;
use crate::policy_bundle::{BundleFile, install};
use crate::{Approver, Config, ConfigError, Resolution, ResolveError, Right, Role, system_clock};
use agent_os_audit_log::{VerifyingKey, open_statement, read_verifying_key};
use agent_os_contracts::{ContractVersion, EventKind};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::error::Error;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Command, Stdio};
use std::sync::{Mutex, mpsc};
use std::time::Duration;

const REQUEST: &str = "agent-os/fleet-request/v1\n";
/// Part of the signed text, so a request cannot be passed off as its answer.
const ANSWER: &str = "agent-os/fleet-answer/v1\n";
/// How far ahead a request may expire: as long as the page can wait, and a
/// minute between the clocks.
const MAX_AHEAD_MS: u64 = 120_000;
const MAX_WAIT_SECONDS: u64 = 60;
const MAX_ANSWER: u64 = 16 << 10;
/// In characters.
const MAX_REASON: usize = 1000;

/// How the fleet page reaches a gateway, in `fleet.json`. Without it, the page
/// only looks.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlConfig {
    /// Has to end up in [`apply`] on the gateway's machine. It gets the request
    /// on its standard input.
    pub command: Vec<String>,
    /// Requests are good for as long as the page waits for an answer.
    #[serde(default = "twenty")]
    pub timeout_seconds: u64,
}

fn twenty() -> u64 {
    20
}

type Failure = Box<dyn Error + Send + Sync>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Choice {
    Approve,
    Deny,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Deed {
    Answer {
        answer: Choice,
        decision_id: String,
        action_digest: String,
        session: String,
    },
    Stop {
        session: String,
    },
    /// The text of a policy bundle.
    InstallPolicy {
        bundle: String,
    },
}

impl Deed {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Answer { answer: Choice::Approve, .. } => "approve",
            Self::Answer { answer: Choice::Deny, .. } => "deny",
            Self::Stop { .. } => "stop",
            Self::InstallPolicy { .. } => "install_policy",
        }
    }

    fn right(&self) -> Right {
        match self {
            Self::Answer { .. } => Right::Answer,
            Self::Stop { .. } => Right::Stop,
            Self::InstallPolicy { .. } => Right::EditPolicy,
        }
    }
}

/// What somebody on the fleet page wants from one gateway.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub contract_version: ContractVersion,
    /// Random. A gateway takes each only once.
    pub id: String,
    pub tenant: String,
    pub gateway: String,
    pub person: String,
    /// On the page. The gateway's configuration has to agree.
    pub role: Role,
    pub deed: Deed,
    pub expires_at_ms: u64,
}

impl Request {
    /// For the logs on both sides, with what came of it.
    pub fn detail(&self, outcome: &[(&str, &str)]) -> Value {
        let bundle = match &self.deed {
            Deed::InstallPolicy { bundle } => BundleFile::parse(bundle).ok(),
            _ => None,
        };
        let mut detail = vec![
            ("request", self.id.as_str()),
            ("tenant", &self.tenant),
            ("gateway", &self.gateway),
            ("asked", self.deed.name()),
        ];
        match &self.deed {
            Deed::Answer { decision_id, action_digest, session, .. } => detail.extend([
                ("decision", decision_id.as_str()),
                ("action_digest", action_digest),
                ("session", session),
            ]),
            Deed::Stop { session } => detail.push(("session", session)),
            Deed::InstallPolicy { .. } => {
                detail.push(("bundle", bundle.as_ref().map_or("unreadable", BundleFile::sha256)));
            }
        }
        detail.extend(outcome);
        detail.into_iter().map(|(name, value)| (name.to_owned(), json!(value))).collect()
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Outcome {
    /// How long an approval is good for.
    Done { minutes: Option<u64> },
    /// Nothing was done.
    Refused { reason: String },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    contract_version: ContractVersion,
    /// Id of the request.
    request: String,
    outcome: Outcome,
}

impl FleetAccess {
    /// Why a request is refused that the page did sign.
    fn objection(&self, request: &Request, now: u64) -> Option<&'static str> {
        let right = request.deed.right();
        let may = |role: &Role| role.rights().contains(&right);
        if request.tenant != self.tenant || request.gateway != self.gateway {
            Some("for-another-gateway")
        } else if now >= request.expires_at_ms {
            Some("expired")
        } else if request.expires_at_ms > now.saturating_add(MAX_AHEAD_MS) {
            Some("valid-for-too-long")
        } else if !may(&request.role) || !self.people.get(&request.person).is_some_and(may) {
            Some("not-allowed-for-this-person")
        } else {
            None
        }
    }
}

/// Does what the fleet page asks for in `text`, if the configuration lets it,
/// and returns the signed answer. After an error there is none, and the page
/// takes the outcome for unknown.
pub fn apply(
    config: &Config,
    approver: &Approver,
    valid_for: Duration,
    text: &str,
) -> Result<String, Failure> {
    let access = config.fleet.as_ref().ok_or("the configuration has no `fleet`")?;
    let key = read_verifying_key(&access.public_key)?;
    let request: Request = open_statement(REQUEST, text.trim(), &key)
        .ok_or("the request is malformed, or not signed by the fleet page")?;
    let outcome = carry_out(config, access, approver, valid_for, &request)?;
    let contract_version = ContractVersion::CURRENT;
    Ok(approver.sign(ANSWER, &Answer { contract_version, request: request.id, outcome })?)
}

fn carry_out(
    config: &Config,
    access: &FleetAccess,
    approver: &Approver,
    valid_for: Duration,
    request: &Request,
) -> Result<Outcome, Failure> {
    let record = |reason: Option<&str>| {
        let (action, outcome) = match reason {
            Some(reason) => ("refused".to_owned(), vec![("reason", reason)]),
            None => (format!("fleet_{}", request.deed.name()), Vec::new()),
        };
        let detail = request.detail(&outcome);
        let person = format!("fleet:{}", request.person);
        let role = access.people.get(&request.person);
        json!({ "person": person, "role": role, "action": action, "detail": detail })
    };
    let refused = |reason: &str| Ok(Outcome::Refused { reason: reason.to_owned() });
    let objection = access.objection(request, system_clock());
    // Recorded before anything is done, so no restart can make it new again.
    if !approver.note_request(&request.id, &record(objection))? {
        let reason = "already-used";
        approver.note(EventKind::ControlAction, &record(Some(reason)))?;
        return refused(reason);
    }
    if let Some(reason) = objection {
        return refused(reason);
    }
    // No name of a person here has a colon.
    let approver = approver.named(&format!("fleet:{}", request.person));
    let (answer, decision_id, action_digest, session) = match &request.deed {
        Deed::Stop { session } => {
            approver.stop(session)?;
            return Ok(Outcome::Done { minutes: None });
        }
        Deed::InstallPolicy { bundle } => {
            return match install(config, bundle) {
                Ok(_) => Ok(Outcome::Done { minutes: None }),
                // A compiler can say more than fits into an answer.
                Err(ConfigError::Bundle(why)) => {
                    refused(&why.to_string().chars().take(MAX_REASON).collect::<String>())
                }
                Err(error) => Err(error.into()),
            };
        }
        Deed::Answer { answer, decision_id, action_digest, session } => {
            (answer, decision_id, action_digest, session)
        }
    };
    let (resolution, minutes) = match answer {
        Choice::Approve => (Resolution::Approve(valid_for), Some(valid_for.as_secs() / 60)),
        Choice::Deny => (Resolution::Deny, None),
    };
    let done = approver.find(decision_id).and_then(|found| {
        // What the person saw has to be what is held here.
        if found.decision.action_digest != *action_digest || found.action.session_id != *session {
            return Err(ResolveError::NotHeld);
        }
        approver.resolve(decision_id, resolution)
    });
    match done {
        Ok(_) => Ok(Outcome::Done { minutes }),
        Err(ResolveError::NotHeld) => refused("not-held"),
        Err(ResolveError::AlreadyResolved) => refused("already-answered"),
        Err(ResolveError::Hidden) => refused("action-not-visible"),
        Err(error) => Err(error.into()),
    }
}

/// Why there is no signed answer.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NoAnswer {
    /// The request never left.
    NotSent(String),
    /// It may have been carried out.
    Unconfirmed(&'static str),
}

/// The way to one gateway.
pub(crate) struct Line {
    program: String,
    arguments: Vec<String>,
    timeout: Duration,
    /// Of the gateway's approver.
    key: VerifyingKey,
    /// Held while a request is under way, so that they cannot pile up.
    pub busy: Mutex<()>,
}

impl Line {
    pub fn new(config: ControlConfig, key: VerifyingKey) -> Result<Self, &'static str> {
        let mut command = config.command.into_iter();
        let program = command.next().ok_or("`control` has no command")?;
        if !(1..=MAX_WAIT_SECONDS).contains(&config.timeout_seconds) {
            return Err("`timeout_seconds` has to be from 1 to 60");
        }
        let timeout = Duration::from_secs(config.timeout_seconds);
        Ok(Self { program, arguments: command.collect(), timeout, key, busy: Mutex::new(()) })
    }

    /// When a request that is sent now is of no use any more.
    pub fn expiry(&self) -> u64 {
        system_clock().saturating_add(u64::try_from(self.timeout.as_millis()).unwrap_or(0))
    }

    /// Sends a request that `page` signs, and returns what the gateway signed.
    pub fn send(&self, request: &Request, page: &Approver) -> Result<Outcome, NoAnswer> {
        let text = page.sign(REQUEST, request).map_err(|e| NoAnswer::NotSent(e.to_string()))?;
        let answer = self.exchange(text)?;
        open_statement::<Answer>(ANSWER, answer.trim(), &self.key)
            .filter(|answer| answer.request == request.id)
            .map(|answer| answer.outcome)
            .ok_or(NoAnswer::Unconfirmed("its answer is not signed by its approver"))
    }

    fn exchange(&self, text: String) -> Result<String, NoAnswer> {
        let not_sent = |e: std::io::Error| NoAnswer::NotSent(format!("{}: {e}", self.program));
        let mut child = Command::new(&self.program)
            .args(&self.arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(not_sent)?;
        let (input, output) = (child.stdin.take(), child.stdout.take());
        let (done, answer) = mpsc::channel();
        // Both can block for as long as the command likes.
        let started = std::thread::Builder::new().spawn(move || {
            let mut line = String::new();
            // A command that did not take all of it has no signed answer either.
            let _ = input.map(|mut input| writeln!(input, "{text}"));
            let read = output.map(|o| BufReader::new(o.take(MAX_ANSWER)).read_line(&mut line));
            let _ = done.send(read.is_some_and(|read| read.is_ok()).then_some(line));
        });
        let answer = started.map(|_| answer.recv_timeout(self.timeout));
        // Nothing after its one line counts, nor does how it ends.
        let _ = child.kill();
        let _ = child.wait();
        match answer.map_err(not_sent)? {
            Ok(Some(line)) if !line.is_empty() => Ok(line),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                Err(NoAnswer::Unconfirmed("it did not answer in time"))
            }
            _ => Err(NoAnswer::Unconfirmed("there was no answer")),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use agent_os_audit_log::{SigningKey, sign_statement};
    use std::collections::BTreeMap;
    use std::time::Instant;

    fn request() -> Request {
        Request {
            contract_version: ContractVersion::CURRENT,
            id: "1".into(),
            tenant: "acme".into(),
            gateway: "berlin".into(),
            person: "sam".into(),
            role: Role::Approver,
            deed: Deed::Stop { session: "s".into() },
            expires_at_ms: 1_000,
        }
    }

    #[test]
    fn invariant_15_a_gateway_takes_only_what_is_meant_for_it_now() {
        let people = [("sam", Role::Approver), ("kim", Role::Auditor), ("lee", Role::Reviewer)];
        let access = FleetAccess {
            public_key: "fleet.pub".into(),
            tenant: "acme".into(),
            gateway: "berlin".into(),
            people: BTreeMap::from(people.map(|(name, role)| (name.to_owned(), role))),
        };
        let check = |change: &dyn Fn(&mut Request), now| {
            let mut request = request();
            change(&mut request);
            access.objection(&request, now)
        };
        let answer = |r: &mut Request| {
            r.deed = Deed::Answer {
                answer: Choice::Approve,
                decision_id: "d".into(),
                action_digest: "a".into(),
                session: "s".into(),
            };
        };
        assert_eq!(check(&|_| {}, 999), None);
        assert_eq!(check(&answer, 999), None);
        assert_eq!(check(&|_| {}, 1_000), Some("expired"));
        assert_eq!(check(&|r| r.expires_at_ms += MAX_AHEAD_MS, 1_000), None);
        assert_eq!(check(&|r| r.expires_at_ms += MAX_AHEAD_MS, 999), Some("valid-for-too-long"));
        assert_eq!(check(&|r| r.tenant = "globex".into(), 0), Some("for-another-gateway"));
        assert_eq!(check(&|r| r.gateway = "lagos".into(), 0), Some("for-another-gateway"));
        // It takes the word of both sides.
        let no = Some("not-allowed-for-this-person");
        for name in ["eve", "kim", "Sam", ""] {
            assert_eq!(check(&|r| r.person = name.into(), 0), no, "{name}");
        }
        assert_eq!(check(&|r| r.role = Role::Auditor, 0), no);
        assert_eq!(check(&|r| r.person = "lee".into(), 0), None);
        let lee_answers = |r: &mut Request| {
            answer(r);
            r.person = "lee".into();
        };
        assert_eq!(check(&lee_answers, 0), no, "a reviewer only stops");
    }

    /// A line to a shell script that prints `answer`.
    fn line(script: &str, answer: &str, key: &SigningKey) -> Line {
        let command = ["sh", "-c", script, "sh", answer].map(str::to_owned).to_vec();
        Line::new(ControlConfig { command, timeout_seconds: 1 }, key.verifying_key()).unwrap()
    }

    #[test]
    fn invariant_15_only_the_gateways_own_signed_answer_counts() {
        let folder = tempfile::tempdir().unwrap();
        let page = Approver::recording(SigningKey::from_bytes(&[1; 32]), "dana", folder.path());
        let (key, other) = (SigningKey::from_bytes(&[2; 32]), SigningKey::from_bytes(&[3; 32]));
        let answer = |request: &str| Answer {
            contract_version: ContractVersion::CURRENT,
            request: request.into(),
            outcome: Outcome::Done { minutes: Some(10) },
        };
        let send = |script: &str, answer: &str| line(script, answer, &key).send(&request(), &page);
        let good = sign_statement(ANSWER, &answer("1"), &key).unwrap();
        let print = "cat > /dev/null; printf '%s\\n' \"$1\"";
        assert_eq!(send(print, &good), Ok(Outcome::Done { minutes: Some(10) }));
        // How the command ends says nothing.
        assert!(send(&format!("{print}; exit 1"), &good).is_ok());

        let unknown = json!({"contract_version": "2.0", "request": "1", "outcome": {"done": {}}});
        for wrong in [
            sign_statement(ANSWER, &answer("1"), &other).unwrap(),
            sign_statement(ANSWER, &answer("2"), &key).unwrap(),
            sign_statement(REQUEST, &answer("1"), &key).unwrap(),
            sign_statement(ANSWER, &unknown, &key).unwrap(),
            good[1..].to_owned(),
            "ok".to_owned(),
        ] {
            assert!(matches!(send(print, &wrong), Err(NoAnswer::Unconfirmed(_))), "{wrong}");
        }
        for silent in ["cat > /dev/null", "exit 1", "exec <&-; exec >&-; exec sleep 5"] {
            let found = send(silent, "");
            assert_eq!(found, Err(NoAnswer::Unconfirmed("there was no answer")), "{silent}");
        }
        let started = Instant::now();
        let late = send("exec sleep 30", &good);
        assert_eq!(late, Err(NoAnswer::Unconfirmed("it did not answer in time")));
        assert!(started.elapsed() < Duration::from_secs(10));

        let nowhere = ControlConfig { command: vec!["/no/program".into()], timeout_seconds: 1 };
        let nowhere = Line::new(nowhere, key.verifying_key()).unwrap();
        assert!(matches!(nowhere.send(&request(), &page), Err(NoAnswer::NotSent(_))));
        for (command, timeout_seconds) in
            [(vec![], 1), (vec!["x".into()], 0), (vec!["x".into()], 61)]
        {
            let config = ControlConfig { command, timeout_seconds };
            assert!(Line::new(config, key.verifying_key()).is_err());
        }
    }
}
