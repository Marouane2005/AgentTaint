//! Compiles the rules of a policy that the kernel can decide to entries of a
//! map, which the programs of `sandbox-ebpf` look into.
//!
//! Only rules that refuse are compiled, and each one per kind of action: it is
//! enforced there if its condition has a definite answer for *every* action of
//! that kind, and otherwise left to the user-space engine with the reason. So
//! the kernel refuses nothing that the engine would let go ahead.
//!
//! What a rule says about paths can only change at the paths it names. The map
//! therefore holds the answer for each named path, and the kernel's longest
//! match finds the one that counts, whatever `and`, `or` and `not` the rules
//! are made of. README.md describes the layout.

use agent_os_contracts::OperationKind;
use agent_os_policy_dsl::ir::{Condition, Policy, Rule};
use agent_os_policy_dsl::syntax::Verb;
use agent_os_policy_dsl::{check, render};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;

/// Bytes of a question after its class. `QUESTION` in `sandbox.bpf.c`.
pub const QUESTION: usize = 254;
/// A path is compared with two slashes after it.
const MAX_PATH: usize = QUESTION - 2;
/// Entries for one version of the rules.
pub const MAX_ENTRIES: usize = 4096;

/// The first byte of a key, and also a bit that says whether there are any.
/// The same numbers as in `sandbox.bpf.c`.
pub mod class {
    pub const READ: u8 = 1;
    pub const WRITE: u8 = 2;
    pub const RUN: u8 = 4;
    pub const CONNECT: u8 = 8;
    /// Something below this folder must not be read. Moving the folder would
    /// put it out of the rule's reach.
    pub const BELOW_READ: u8 = 16;
    pub const BELOW_WRITE: u8 = 32;
    /// No class: says that a version of the rules is there, even an empty one.
    pub const LOADED: u8 = 64;
}

/// The second byte of a key for connections: what of the address and the port
/// follows. The first one that is there counts, in this order.
pub mod connection {
    pub const BOTH: u8 = 1;
    pub const ADDRESS: u8 = 2;
    pub const PORT: u8 = 3;
    pub const OTHER: u8 = 4;
    /// Always there: the rule that refuses every connection, so also the one
    /// to the proxy.
    pub const EVERY: u8 = 5;
}

/// What a running program does that the kernel asks about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Opens a file or folder to read it: `file_open` in a policy.
    Read,
    /// Opens a file to write it, or creates, moves, links or removes it:
    /// `file_write`.
    Write,
    /// Starts a program: `shell_exec`.
    Run,
    /// Connects to an address: `http_request`.
    Connect,
}

impl Action {
    pub const ALL: [Self; 4] = [Self::Read, Self::Write, Self::Run, Self::Connect];

    pub fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Run => "run",
            Self::Connect => "connect",
        }
    }

    fn operation(self) -> OperationKind {
        match self {
            Self::Read => OperationKind::FileOpen,
            Self::Write => OperationKind::FileWrite,
            Self::Run => OperationKind::ShellExec,
            Self::Connect => OperationKind::HttpRequest,
        }
    }

    fn class(self) -> u8 {
        match self {
            Self::Read => class::READ,
            Self::Write => class::WRITE,
            Self::Run => class::RUN,
            Self::Connect => class::CONNECT,
        }
    }
}

/// Where one rule is enforced.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Placement {
    pub rule: String,
    /// The kernel enforces it for these actions, exactly.
    pub kernel: Vec<Action>,
    /// The rest is up to the user-space engine.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub user_space: Vec<Left>,
}

/// Why the kernel does not enforce a rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Left {
    /// For everything if left out.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<Action>,
    pub reason: String,
}

/// The rules for one agent, as the kernel gets them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KernelRules {
    /// The class and what follows it, and the number of the rule that refuses
    /// it, or 0 if none does. A class that has entries has one for everything,
    /// so the kernel can tell that one is missing, and refuses then.
    pub entries: BTreeMap<Vec<u8>, u32>,
    /// The names of the rules, the first with number 1.
    pub names: Vec<String>,
    /// Every path that the enforced rules name. The kernel knows a file only by
    /// the path without symbolic links, so none may lead over one.
    pub paths: BTreeSet<String>,
    /// Every rule of the policy.
    pub placements: Vec<Placement>,
}

impl KernelRules {
    /// The bits of all classes that have entries, and [`class::LOADED`].
    pub fn classes(&self) -> u8 {
        let classes = self.entries.keys().filter_map(|key| key.first());
        classes.fold(class::LOADED, |all, class| all | class)
    }
}

/// Reads a policy and compiles it. The error lists every mistake.
pub fn compile_source(source: &str, agent: &str) -> Result<KernelRules, String> {
    let (policy, found) = check(source);
    compile(&policy.ok_or_else(|| render(source, &found))?, agent)
}

/// Compiles the rules for one agent. Fails only if there is too much to
/// compare: a policy is never cut short.
pub fn compile(policy: &Policy, agent: &str) -> Result<KernelRules, String> {
    // Nothing is left of a condition that never holds.
    let small = policy.rules.iter().map(|rule| {
        let alone = Policy { rules: vec![rule.clone()] };
        (rule, alone.optimized().rules.pop().map(|rule| rule.when))
    });
    let small: Vec<_> = small.collect();
    let refuses = |rule: &Rule| matches!(rule.verb, Verb::Block | Verb::Guard);
    let mut listed = Listed::default();
    for (_, when) in small.iter().filter(|(rule, _)| refuses(rule)) {
        when.iter().for_each(|when| listed.collect(when));
    }
    let mut tables = listed.tables()?;

    let mut out = KernelRules::default();
    for (rule, when) in &small {
        let mut placement =
            Placement { rule: rule.id.clone(), kernel: Vec::new(), user_space: Vec::new() };
        let mut left = |action, reason: String| placement.user_space.push(Left { action, reason });
        match when {
            None => left(None, "it never matches anything".into()),
            Some(_) if !refuses(rule) => {
                left(None, "it lets actions go ahead, and the kernel only refuses".into());
            }
            Some(when) => {
                let mut known = None;
                for table in &mut tables {
                    let action = table.action;
                    let answers = table.rows.iter().map(|row| holds(when, agent, action, &row.of));
                    match answers.collect::<Result<Vec<_>, _>>() {
                        Err(reason) => left(Some(action), reason),
                        Ok(answers) if answers.contains(&true) => {
                            let number = match known {
                                Some(number) => number,
                                None => {
                                    out.names.push(rule.id.clone());
                                    paths_of(when, &mut out.paths);
                                    number(out.names.len())?
                                }
                            };
                            known = Some(number);
                            table.refuse(&answers, number);
                            placement.kernel.push(action);
                        }
                        Ok(_) => {}
                    }
                }
                if placement.kernel.is_empty() && placement.user_space.is_empty() {
                    let reason = "nothing that it matches happens inside a program of this agent";
                    placement.user_space.push(Left { action: None, reason: reason.into() });
                }
            }
        }
        out.placements.push(placement);
    }
    for table in &tables {
        table.write(&mut out.entries);
    }
    too_many(out.entries.len())?;
    Ok(out)
}

fn number(count: usize) -> Result<u32, String> {
    u32::try_from(count).map_err(|_| "the policy has too many rules".to_owned())
}

fn too_many(entries: usize) -> Result<(), String> {
    if entries <= MAX_ENTRIES {
        return Ok(());
    }
    Err(format!(
        "the rules need {entries} entries in the kernel, and there is room for {MAX_ENTRIES}: \
         list fewer paths, addresses or ports"
    ))
}

/// One action, or all that differ only in what no rule looks at.
enum Of<'a> {
    /// Below this folder, but in none of the listed folders below it.
    Below(&'a str),
    /// This program, or none of the listed ones.
    Program(Option<&'a str>),
    /// `None` is any address or port that is not listed.
    Connection(Option<&'a str>, Option<&'a str>),
}

struct Row<'a> {
    of: Of<'a>,
    /// The rule that refuses it.
    rule: u32,
}

/// The answers for one kind of action. The rows cover every such action.
struct Table<'a> {
    action: Action,
    rows: Vec<Row<'a>>,
    /// The first rule that holds for all of them.
    every: u32,
}

impl<'a> Table<'a> {
    fn new(action: Action, of: impl Iterator<Item = Of<'a>>) -> Self {
        Self { action, rows: of.map(|of| Row { of, rule: 0 }).collect(), every: 0 }
    }

    /// The first rule is the one that is reported.
    fn refuse(&mut self, answers: &[bool], rule: u32) {
        for (row, _) in
            self.rows.iter_mut().zip(answers).filter(|(r, holds)| **holds && r.rule == 0)
        {
            row.rule = rule;
        }
        if self.every == 0 && answers.iter().all(|holds| *holds) {
            self.every = rule;
        }
    }

    fn write(&self, entries: &mut BTreeMap<Vec<u8>, u32>) {
        if self.rows.iter().all(|row| row.rule == 0) {
            return;
        }
        let class = self.action.class();
        for Row { of, rule } in &self.rows {
            entries.insert([&[class], of.key().as_slice()].concat(), *rule);
            let (Of::Below(path), true) = (of, *rule != 0) else { continue };
            let below =
                if self.action == Action::Read { class::BELOW_READ } else { class::BELOW_WRITE };
            // Without the path itself, and without `/`, which cannot be moved.
            let above = Path::new(path).ancestors().skip(1).filter_map(Path::to_str);
            entries.insert(vec![below], 0);
            for folder in above.filter(|folder| *folder != "/") {
                let first = entries.entry([&[below], exactly(folder).as_slice()].concat());
                first.and_modify(|known| *known = (*known).min(*rule)).or_insert(*rule);
            }
        }
        if self.action == Action::Connect {
            entries.insert(vec![class, connection::EVERY], self.every);
        }
    }
}

/// Matches this path only: no path has two slashes in a row.
fn exactly(path: &str) -> Vec<u8> {
    [path.as_bytes(), b"//"].concat()
}

impl Of<'_> {
    fn key(&self) -> Vec<u8> {
        let connection = |kind: u8, address: Option<&str>, port: Option<&str>| {
            let mut key = vec![kind];
            if let Some(address) = address.and_then(|a| a.parse::<IpAddr>().ok()) {
                key.extend(match address {
                    IpAddr::V4(ip) => ip.to_ipv6_mapped().octets(),
                    IpAddr::V6(ip) => ip.octets(),
                });
            }
            if let Some(port) = port.and_then(|p| p.parse::<u16>().ok()) {
                key.extend(port.to_be_bytes());
            }
            key
        };
        match *self {
            Self::Below("/") => b"/".to_vec(),
            Self::Below(path) => [path.as_bytes(), b"/"].concat(),
            Self::Program(None) => Vec::new(),
            Self::Program(Some(path)) => exactly(path),
            Self::Connection(address, port) => {
                let kind = match (address, port) {
                    (Some(_), Some(_)) => connection::BOTH,
                    (Some(_), None) => connection::ADDRESS,
                    (None, Some(_)) => connection::PORT,
                    (None, None) => connection::OTHER,
                };
                connection(kind, address, port)
            }
        }
    }
}

/// What the rules compare with, as far as the kernel can.
#[derive(Default)]
struct Listed<'a> {
    paths: BTreeSet<&'a str>,
    programs: BTreeSet<&'a str>,
    addresses: BTreeSet<&'a str>,
    ports: BTreeSet<&'a str>,
}

/// Whether the kernel can compare with a value, or why not.
type Usable = fn(&str) -> Result<(), String>;

impl<'a> Listed<'a> {
    fn collect(&mut self, condition: &'a Condition) {
        let (set, values, usable): (_, _, Usable) = match condition {
            Condition::Not(inner) => return self.collect(inner),
            Condition::All(parts) | Condition::Any(parts) => {
                return parts.iter().for_each(|part| self.collect(part));
            }
            Condition::Listed("paths", values) => (&mut self.paths, values, is_path),
            Condition::Listed("programs", values) => (&mut self.programs, values, is_path),
            Condition::Listed("ports", values) => (&mut self.ports, values, is_port),
            Condition::Destinations { values, .. } => (&mut self.addresses, values, is_address),
            _ => return,
        };
        set.extend(values.iter().map(String::as_str).filter(|value| usable(value).is_ok()));
    }

    fn tables(&self) -> Result<[Table<'a>; 4], String> {
        let connections = (self.addresses.len() + 1).saturating_mul(self.ports.len() + 1);
        too_many(connections.saturating_add(self.paths.len()).saturating_add(self.programs.len()))?;
        let or_other = |set: &BTreeSet<&'a str>| -> Vec<Option<&'a str>> {
            set.iter().copied().map(Some).chain([None]).collect()
        };
        let folders: BTreeSet<&str> = self.paths.iter().copied().chain(["/"]).collect();
        let files = |action| Table::new(action, folders.iter().copied().map(Of::Below));
        let ports = or_other(&self.ports);
        let addresses = or_other(&self.addresses);
        let pairs = addresses.iter().flat_map(|a| ports.iter().map(|p| Of::Connection(*a, *p)));
        Ok([
            files(Action::Read),
            files(Action::Write),
            Table::new(Action::Run, or_other(&self.programs).into_iter().map(Of::Program)),
            Table::new(Action::Connect, pairs),
        ])
    }
}

fn paths_of(condition: &Condition, out: &mut BTreeSet<String>) {
    let mut listed = Listed::default();
    listed.collect(condition);
    out.extend(listed.paths.iter().chain(&listed.programs).map(|path| (*path).to_owned()));
}

fn is_path(value: &str) -> Result<(), String> {
    if value.len() > MAX_PATH {
        return Err(format!("{value:?} is longer than {MAX_PATH} bytes"));
    }
    let mut steps = value.split('/').skip(1);
    let is_normal = value.starts_with('/')
        && (value == "/" || !steps.any(|step| matches!(step, "" | "." | "..")))
        && !value.contains('\0');
    if is_normal {
        return Ok(());
    }
    Err(format!("{value:?} is not a full path, and the kernel knows no other name"))
}

/// Whether `path` is this folder or in it.
fn is_within(path: &str, folder: &str) -> bool {
    folder == "/" || path.strip_prefix(folder).is_some_and(|r| r.is_empty() || r.starts_with('/'))
}

/// Only what an address looks like once it is connected to. Any address of this
/// machine without a number of its own ends up at the loopback address, and an
/// IPv4 address in IPv6 form is that IPv4 address.
fn is_address(value: &str) -> Result<(), String> {
    let found = value.parse::<IpAddr>().map_err(|_| {
        format!("{value:?} is a name, and the kernel sees only the address it stands for")
    })?;
    let same = found.to_canonical();
    match (same.is_unspecified(), same.to_string()) {
        (false, text) if text == value => Ok(()),
        (false, text) => Err(format!("{value:?} is {text} for the kernel; write it like that")),
        (true, _) => Err(format!("{value:?} is the loopback address for the kernel; write that")),
    }
}

fn is_port(value: &str) -> Result<(), String> {
    match value.parse::<u16>() {
        Ok(port) if port.to_string() == value => Ok(()),
        _ => Err(format!("{value:?} is not a port")),
    }
}

/// Whether the condition holds for an action, or what about it the kernel
/// cannot know.
fn holds(when: &Condition, agent: &str, action: Action, of: &Of) -> Result<bool, String> {
    let unknown = |what: &str| Err(format!("the kernel does not know {what}"));
    // Settled by one part, even if another one is not known.
    let join = |parts: &[Condition], decisive: bool| {
        let mut open = None;
        for part in parts {
            match holds(part, agent, action, of) {
                Ok(value) if value == decisive => return Ok(decisive),
                Ok(_) => {}
                Err(reason) => open = open.or(Some(reason)),
            }
        }
        open.map_or(Ok(!decisive), Err)
    };
    // One of `values` is `matching`. A value that the kernel cannot compare may
    // be another name for the same thing.
    let among = |values: &[String], usable: Usable, matching: &dyn Fn(&str) -> bool| {
        if values.iter().any(|value| matching(value) && usable(value).is_ok()) {
            return Ok(true);
        }
        values.iter().try_for_each(|value| usable(value)).map(|()| false)
    };
    match when {
        Condition::Constant(value) => Ok(*value),
        Condition::Not(inner) => holds(inner, agent, action, of).map(|value| !value),
        Condition::All(parts) => join(parts, false),
        Condition::Any(parts) => join(parts, true),
        Condition::Agent(names) => Ok(names.iter().any(|name| name == agent)),
        Condition::Operation(kinds) => Ok(kinds.contains(&action.operation())),
        Condition::Fact(name) => unknown(&format!("`{name}`")),
        Condition::Tier(_) => unknown("the risk (`tier`)"),
        Condition::Target(_) => unknown("the `target`"),
        Condition::Part(..) => unknown("where the parts of an action came from"),
        Condition::Listed("paths", values) => match of {
            Of::Below(folder) => among(values, is_path, &|value| is_within(folder, value)),
            Of::Program(_) => unknown("the other paths of a command (its folder and arguments)"),
            Of::Connection(..) => unknown("the paths in a request"),
        },
        Condition::Listed("programs", values) => match of {
            Of::Program(program) => among(values, is_path, &|value| *program == Some(value)),
            // Opening a file runs nothing.
            Of::Below(_) => Ok(false),
            Of::Connection(..) => unknown("the commands in a request"),
        },
        Condition::Listed("ports", values) => match of {
            Of::Connection(_, port) => among(values, is_port, &|value| *port == Some(value)),
            _ if action == Action::Read => Ok(false),
            _ => unknown("the ports that a command or a file's content names"),
        },
        Condition::Listed(name, _) => unknown(&format!("`{name}`")),
        // One address is `some` and `every` destination of a connection.
        Condition::Destinations { values, .. } => match of {
            Of::Connection(address, _) => {
                among(values, is_address, &|value| *address == Some(value))
            }
            _ if action == Action::Read => Ok(false),
            _ => unknown("the destinations that a command or a file's content names"),
        },
    }
}
