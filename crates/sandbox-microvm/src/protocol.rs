//! What the host and the guest say to each other: one JSON value per line, and
//! files in between.
//!
//! The guest waits on a few vsock ports. It says [`Hello`] to whoever connects,
//! takes one [`Order`] and never a second one. So a machine works for one agent
//! only, and one that has no order yet belongs to nobody. That is the only
//! state a snapshot is taken in.

use agent_os_contracts::{ContractVersion, SandboxSpec};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, Read, Write};

/// Ports the guest listens on.
pub(crate) const CONTROL: u32 = 1024;
pub(crate) const STDIN: u32 = 1025;
pub(crate) const STDOUT: u32 = 1026;
pub(crate) const STDERR: u32 = 1027;
/// The one port the host listens on, if the program may use the proxy.
pub(crate) const PROXY: u32 = 1028;

/// Two paths in hex, and some.
const MAX_LINE: u64 = 1 << 20;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Hello {
    pub contract_version: ContractVersion,
    /// After a restore, the kernel notices that it is a copy and draws new
    /// random numbers.
    pub knows_copies: bool,
}

/// Who a machine works for, and on what.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Order {
    pub nonce: String,
    /// Sandbox, agent and session. The sandboxed program sees the last two in
    /// nothing it could change.
    pub spec: SandboxSpec,
    /// The user the program runs as.
    pub uid: u32,
    pub gid: u32,
    /// A restored machine still has the time of its snapshot.
    pub time_ms: u64,
    pub entropy: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Answer {
    /// The process sandbox accepted the spec. The names are those of the
    /// order.
    Prepared {
        nonce: String,
        agent_id: String,
        session_id: String,
    },
    Unenforceable(String),
    Failed(String),
    /// The exit code of the process sandbox. The changed files follow.
    Ended {
        nonce: String,
        code: Option<i32>,
    },
}

/// Said once the host wants the program to start.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Start {
    Now,
}

pub(crate) fn write_line(out: &mut impl Write, value: &impl Serialize) -> io::Result<()> {
    let mut line = serde_json::to_vec(value)?;
    line.push(b'\n');
    out.write_all(&line)
}

/// `None` if the other side hung up before it said anything.
pub(crate) fn read_line<T: DeserializeOwned>(input: &mut impl BufRead) -> io::Result<Option<T>> {
    let mut line = Vec::new();
    input.by_ref().take(MAX_LINE).read_until(b'\n', &mut line)?;
    match line.last() {
        None => Ok(None),
        Some(b'\n') => Ok(Some(serde_json::from_slice(&line)?)),
        Some(_) => Err(io::Error::new(io::ErrorKind::InvalidData, "a line has no end")),
    }
}
