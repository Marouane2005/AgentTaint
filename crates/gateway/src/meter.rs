//! Counts the bytes of one released action while they pass, and stops them at
//! the limit.

use crate::budgets::Bill;
use crate::{McpFirewall, Permit};
use agent_os_capabilities::Step;
use agent_os_contracts::Usage;
use std::io::{self, ErrorKind, Read, Write};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

pub(crate) struct Meter {
    firewall: Arc<Mutex<McpFirewall>>,
    /// None if nothing is counted for this action.
    decision: Option<String>,
    count: Mutex<Count>,
}

struct Count {
    /// Network bytes that may pass without asking again.
    free: u64,
    used: Usage,
    /// Bytes that arrived did not fit, so what follows them must not either.
    is_cut: bool,
}

impl Meter {
    /// `reserved` is what the action was released with.
    pub fn new(firewall: &Arc<Mutex<McpFirewall>>, permit: &Permit, reserved: Usage) -> Self {
        let decision = permit.is_metered.then(|| permit.decision().decision_id.clone());
        let count = Count { free: reserved.network_bytes, used: Usage::default(), is_cut: false };
        Self { firewall: Arc::clone(firewall), decision, count: Mutex::new(count) }
    }

    pub fn is_on(&self) -> bool {
        self.decision.is_some()
    }

    fn count(&self) -> MutexGuard<'_, Count> {
        // Every change is a single step, so a panic leaves nothing half done.
        self.count.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sets what a model used, or may have used.
    pub fn set_model(&self, used: Usage) {
        let mut count = self.count();
        count.used = Usage { network_bytes: count.used.network_bytes, ..used };
    }

    fn charge(&self, step: Step) -> Option<u64> {
        let bill = Bill::Action { decision: self.decision.clone()?, step };
        let mut firewall = self.firewall.lock().ok()?;
        let session = firewall.session_id().to_owned();
        firewall.gateway().charge(&session, &bill).ok()
    }

    /// Counts `wanted` more bytes, or as many as there are left. An error if
    /// there are none, or if it could not be put on record.
    fn take(&self, wanted: usize) -> io::Result<usize> {
        if !self.is_on() || wanted == 0 {
            return Ok(wanted);
        }
        let mut count = self.count();
        let bytes = u64::try_from(wanted).unwrap_or(u64::MAX);
        if count.free < bytes {
            count.free += self.charge(Step::Extend(bytes - count.free)).unwrap_or(0);
        }
        let taken = bytes.min(count.free);
        count.free -= taken;
        count.used.network_bytes += taken;
        match taken {
            0 => Err(ErrorKind::QuotaExceeded.into()),
            _ => Ok(usize::try_from(taken).unwrap_or(wanted)),
        }
    }

    fn give_back(&self, bytes: usize) {
        let bytes = u64::try_from(bytes).unwrap_or(0);
        let mut count = self.count();
        count.free += bytes;
        count.used.network_bytes = count.used.network_bytes.saturating_sub(bytes);
    }
}

impl Drop for Meter {
    /// If this fails, everything that was reserved stays counted.
    fn drop(&mut self) {
        let used = self.count().used;
        self.charge(Step::Settle(used));
    }
}

/// The far end of a connection, with everything that passes counted.
pub(crate) struct Counted<'a, S> {
    pub stream: S,
    pub meter: &'a Meter,
}

impl<S: Read> Read for Counted<'_, S> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        // The end of the stream would look like the end of a whole answer.
        if self.meter.count().is_cut {
            return Err(ErrorKind::QuotaExceeded.into());
        }
        let read = self.stream.read(buffer)?;
        let taken = self.meter.take(read)?;
        self.meter.count().is_cut |= taken < read;
        Ok(taken)
    }
}

impl<S: Write> Write for Counted<'_, S> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let taken = self.meter.take(buffer.len())?;
        let written = self.stream.write(buffer.get(..taken).unwrap_or_default())?;
        self.meter.give_back(taken.saturating_sub(written));
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}
