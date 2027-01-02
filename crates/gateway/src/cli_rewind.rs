//! `agenttaint-gateway rewind`: what an operator does about calls in doubt.
//!
//! Everything is printed as JSON. Reading works beside a running gateway;
//! whatever writes takes the lease, and so needs the gateway to be stopped.

use crate::{Failure, read_chain, read_text};
use agent_os_audit_log::{Keyring, read_verifying_key};
use agent_os_gateway::rewind::{Run, RunError, Server, read, read_source, run};
use agent_os_gateway::{Config, Gateway};
use agent_os_rewind::{
    CompensationState, Event, Ledger, MAX_BYTES, Resolution, Source, in_doubt, new_id, prepare,
    report, unfinished,
};
use clap::{Args, Subcommand};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;
use url::Url;

#[derive(Subcommand)]
pub enum Action {
    /// List the calls in doubt that nobody has resolved.
    InDoubt {
        #[command(flatten)]
        log: Log,
        /// Also those that were resolved.
        #[arg(long)]
        include_resolved: bool,
    },
    /// Print every call in doubt with its resolutions, the calls that are not
    /// finished, and every compensation with the amounts per currency.
    Report {
        #[command(flatten)]
        log: Log,
    },
    /// Record what you established about a call in doubt. Nothing is sent.
    Resolve {
        #[arg(long)]
        config: PathBuf,
        call_id: String,
        /// `CONFIRMED_APPLIED`, `CONFIRMED_NOT_APPLIED` or `ACCEPTED_UNKNOWN`.
        #[arg(long)]
        decision: String,
        #[command(flatten)]
        words: Words,
        /// Replace an earlier resolution. It stays in the log.
        #[arg(long)]
        supersede: bool,
    },
    /// Undo a call that took effect, with the tool its contract names.
    Compensation {
        #[command(subcommand)]
        action: Compensation,
    },
}

#[derive(Subcommand)]
pub enum Compensation {
    /// Derive the compensating request and record its hash. Nothing is sent.
    Plan {
        #[command(flatten)]
        evidence: Evidence,
        call_id: String,
    },
    /// Send the planned request, once. Exits with 0 if the server reported all
    /// of it done, with 1 if it was sent and that is not so or not known, and
    /// with 2 if nothing was sent.
    Run {
        #[command(flatten)]
        evidence: Evidence,
        compensation_id: String,
        /// How long to wait for the answer, at most 600000.
        #[arg(long, default_value_t = 30_000, value_parser = clap::value_parser!(u64).range(1..=600_000))]
        timeout_ms: u64,
        /// The capability to act with. It must be for the session
        /// `rewind-COMPENSATION_ID`.
        #[arg(long)]
        capability: Option<PathBuf>,
        /// The server's MCP endpoint, if it does not speak stdio.
        #[arg(long, conflicts_with = "server", required_unless_present = "server")]
        upstream: Option<Url>,
        /// A file with the value of the `Authorization` header.
        #[arg(long, requires = "upstream")]
        authorization: Option<PathBuf>,
        /// The server's command line, after `--`.
        #[arg(last = true)]
        server: Vec<String>,
    },
    /// Record what you established about a compensation in doubt.
    Resolve {
        #[arg(long)]
        config: PathBuf,
        compensation_id: String,
        /// `COMP_CONFIRMED_COMPLETE`, `COMP_CONFIRMED_PARTIAL`,
        /// `COMP_CONFIRMED_FAILED` or `COMP_ACCEPTED_UNKNOWN`.
        #[arg(long)]
        decision: String,
        #[command(flatten)]
        words: Words,
        /// What was reversed, in minor units, if that was a part.
        #[arg(long)]
        reversed_minor: Option<u64>,
        #[arg(long)]
        supersede: bool,
    },
    /// Record a further amount that was reversed after a partial outcome.
    Supplement {
        #[arg(long)]
        config: PathBuf,
        compensation_id: String,
        /// In minor units.
        #[arg(long)]
        amount_minor: u64,
        #[command(flatten)]
        words: Words,
    },
}

#[derive(Args)]
pub struct Log {
    #[arg(long)]
    config: PathBuf,
    /// Public key of the audit log.
    #[arg(long)]
    log_public_key: PathBuf,
}

#[derive(Args)]
pub struct Words {
    /// `EXTERNALLY_RECONCILED` or `RESPONSE_CONFIRMED`; none for an outcome
    /// that stays unknown.
    #[arg(long)]
    evidence: Option<String>,
    /// How you know. It goes into the audit log.
    #[arg(long)]
    note: String,
}

#[derive(Args)]
pub struct Evidence {
    #[arg(long)]
    config: PathBuf,
    /// JSON with the `input` and `result` of the call. The journal has only
    /// their hashes, and checks the file against them.
    #[arg(long)]
    source: PathBuf,
    /// Vouch for the result of a call in doubt, which nobody observed.
    #[arg(long)]
    attest_output: bool,
}

impl Evidence {
    fn read(&self) -> Result<Source, Failure> {
        let named = |why: String| format!("{}: {why}", self.source.display());
        let mut bytes = Vec::new();
        std::fs::File::open(&self.source)
            .and_then(|file| file.take(MAX_BYTES as u64 + 1).read_to_end(&mut bytes))
            .map_err(|error| named(error.to_string()))?;
        Ok(read_source(&bytes).map_err(|error| named(error.to_string()))?)
    }
}

impl Log {
    fn read(&self) -> Result<Ledger, Failure> {
        let config = Config::load_without_policy(&self.config)?;
        let keys = config.privacy.as_ref().map(|p| Keyring::read(&p.keys)).transpose()?;
        Ok(read(&config.audit_log, read_verifying_key(&self.log_public_key)?, keys.as_ref())?)
    }
}

impl Words {
    fn resolution<D: DeserializeOwned>(self, decision: &str) -> Result<Resolution<D>, Failure> {
        let evidence = self.evidence.as_deref().map(word).transpose()?;
        Ok(Resolution { decision: word(decision)?, evidence, note: self.note })
    }
}

fn word<T: DeserializeOwned>(text: &str) -> Result<T, Failure> {
    Ok(serde_json::from_value(text.into())?)
}

fn show(value: &impl Serialize) -> Result<ExitCode, Failure> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(ExitCode::SUCCESS)
}

/// Opens the journal to write to it, which also puts into doubt what the last
/// gateway left unfinished.
fn open(config: &Path) -> Result<Gateway, Failure> {
    let gateway = Gateway::open(&Config::load(config)?)?;
    ledger(&gateway)?;
    Ok(gateway)
}

fn ledger(gateway: &Gateway) -> Result<&Ledger, Failure> {
    Ok(gateway.ledger().ok_or("the configuration has no `rewind`")?)
}

/// Records an event of a compensation and shows what it led to.
fn record(gateway: &mut Gateway, id: &str, event: Event) -> Result<ExitCode, Failure> {
    let found = ledger(gateway)?;
    let call_id = match &event {
        Event::CompensationPlanned { plan, .. } => &plan.call_id,
        _ => &found.compensation(id)?.plan.call_id,
    };
    let session = found.call(call_id)?.session.clone();
    gateway.journal(&session, None, event)?;
    show(&json!({ "compensation_id": id, "compensation": ledger(gateway)?.compensation(id)? }))
}

pub fn rewind(action: Action) -> Result<ExitCode, Failure> {
    match action {
        Action::InDoubt { log, include_resolved } => {
            let ledger = log.read()?;
            let calls = in_doubt(&ledger, include_resolved);
            show(&json!({ "in_doubt": calls, "unfinished": unfinished(&ledger) }))
        }
        Action::Report { log } => show(&report(&log.read()?)),
        Action::Resolve { config, call_id, decision, words, supersede } => {
            let resolution = words.resolution(&decision)?;
            let mut gateway = open(&config)?;
            let session = ledger(&gateway)?.call(&call_id)?.session.clone();
            let event = Event::OperatorResolved { call_id: call_id.clone(), resolution, supersede };
            gateway.journal(&session, None, event)?;
            show(&json!({ "call_id": call_id, "call": ledger(&gateway)?.call(&call_id)? }))
        }
        Action::Compensation { action } => compensation(action),
    }
}

fn compensation(action: Compensation) -> Result<ExitCode, Failure> {
    match action {
        Compensation::Plan { evidence, call_id } => {
            let source = evidence.read()?;
            let mut gateway = open(&evidence.config)?;
            let contract = gateway.contract().ok_or("the configuration has no `rewind`")?;
            let attest = evidence.attest_output;
            let plan = prepare(ledger(&gateway)?, contract, &call_id, &source, attest)?.plan;
            let compensation_id = new_id()?;
            let event =
                Event::CompensationPlanned { compensation_id: compensation_id.clone(), plan };
            record(&mut gateway, &compensation_id, event)
        }
        Compensation::Run {
            evidence,
            compensation_id,
            timeout_ms,
            capability,
            upstream,
            authorization,
            server,
        } => {
            let source = evidence.read()?;
            let config = Config::load(&evidence.config)?;
            let authorization = authorization.map(|file| read_text(&file)).transpose()?;
            let server = match upstream {
                Some(url) => Server::Url(url, authorization.map(|text| text.trim().to_owned())),
                None => Server::Command(server),
            };
            let asked = Run {
                compensation_id: &compensation_id,
                source: &source,
                attest: evidence.attest_output,
                capability: capability.as_deref().map(read_chain).transpose()?,
                timeout: Duration::from_millis(timeout_ms),
            };
            match run(&config, asked, server) {
                Ok(outcome) => {
                    show(&json!({ "compensation_id": compensation_id, "reported": outcome }))?;
                    let is_done = outcome.outcome == CompensationState::CompensationComplete;
                    Ok(if is_done { ExitCode::SUCCESS } else { ExitCode::FAILURE })
                }
                Err(error @ RunError::Lost(_)) => {
                    eprintln!("agenttaint-gateway: {error}; it is not sent again");
                    Ok(ExitCode::FAILURE)
                }
                Err(error) => Err(error.into()),
            }
        }
        Compensation::Resolve {
            config,
            compensation_id,
            decision,
            words,
            reversed_minor,
            supersede,
        } => {
            let event = Event::CompensationResolved {
                compensation_id: compensation_id.clone(),
                resolution: words.resolution(&decision)?,
                reversed_minor,
                supersede,
            };
            record(&mut open(&config)?, &compensation_id, event)
        }
        Compensation::Supplement { config, compensation_id, amount_minor, words } => {
            let event = Event::CompensationAdjusted {
                compensation_id: compensation_id.clone(),
                amount_minor,
                evidence: word(words.evidence.as_deref().ok_or("a supplement needs evidence")?)?,
                note: words.note,
            };
            record(&mut open(&config)?, &compensation_id, event)
        }
    }
}
