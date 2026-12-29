//! Where the checkpoints of the log go besides its folder.

use crate::config::{AnchoringConfig, Config, ConfigError};
use crate::mcp_http::Upstream;
use crate::{StartError, system_clock};
use agent_os_audit_log::{Anchor, AuditLog, Authority, Record, Timestamps, Witness};
use agent_os_contracts::AuditSink;
use std::io;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(10);
/// A timestamp with all its certificates takes much less.
const MAX_REPLY: u64 = 64 << 10;

fn ask(upstream: &Upstream, request: &[u8]) -> io::Result<Vec<u8>> {
    let socket = upstream.connect()?;
    // shortcut: limits each read and not the whole answer, add a deadline if an authority trickles.
    socket.set_read_timeout(Some(TIMEOUT))?;
    let headers = [
        ("content-type", "application/timestamp-query"),
        ("accept", "application/timestamp-reply"),
    ];
    let mut answer =
        upstream.send(socket, "POST", &headers, Some(request)).map_err(io::Error::other)?;
    if answer.status != 200 {
        return Err(io::Error::other(format!("the authority answered {}", answer.status)));
    }
    answer.body.read_all(MAX_REPLY).map_err(io::Error::other)
}

fn anchors(config: &AnchoringConfig) -> io::Result<Vec<Box<dyn Anchor>>> {
    let mut anchors: Vec<Box<dyn Anchor>> = Vec::new();
    if let Some(path) = &config.witness {
        anchors.push(Box::new(Witness::new(path.clone())));
    }
    if let Some(authority) = &config.timestamp_authority {
        let path = &authority.certificates;
        let named = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", path.display()));
        let roots = std::fs::read(path).and_then(|pem| Authority::from_pem(&pem)).map_err(named)?;
        let upstream = Upstream::new(authority.url.clone()).map_err(io::Error::other)?;
        let send = move |request: &[u8]| ask(&upstream, request);
        anchors.push(Box::new(Timestamps::new(roots, send)));
    }
    Ok(anchors)
}

/// Opens the audit log, with its anchors if there are any.
pub(crate) fn open_log(
    config: &Config,
    now_ms: u64,
    visit: impl FnMut(&Record),
) -> Result<AuditLog, StartError> {
    let anchors = config.anchoring.as_ref().map(anchors).transpose();
    let anchors = anchors.map_err(StartError::Anchoring)?.unwrap_or_default();
    let (path, key) = (&config.audit_log, config.log_key()?);
    Ok(AuditLog::open_anchored(path, key, config.checkpoint_every, now_ms, anchors, visit)?)
}

/// Anchors everything that is in the log and returns how many events that is.
/// No gateway can be using it.
pub fn anchor(config: &Config) -> Result<u64, StartError> {
    if config.anchoring.is_none() {
        return Err(ConfigError::NoAnchor.into());
    }
    Ok(open_log(config, system_clock(), |_| {})?.next_sequence())
}
