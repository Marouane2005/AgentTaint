use agent_os_contracts::AgentMessage;
use std::collections::{HashMap, VecDeque};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// The recipient has not read its earlier messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Full;

/// Messages that wait for the agent they are addressed to, oldest first.
pub struct Mailboxes {
    waiting: Mutex<HashMap<String, VecDeque<AgentMessage>>>,
    arrived: Condvar,
    capacity: usize,
}

impl Mailboxes {
    /// `capacity` is per agent.
    pub fn new(capacity: usize) -> Self {
        Self { waiting: Mutex::default(), arrived: Condvar::new(), capacity }
    }

    fn waiting(&self) -> MutexGuard<'_, HashMap<String, VecDeque<AgentMessage>>> {
        // No change to the map can be interrupted half-way.
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Delivers the message `make` returns. It is only called when there is
    /// room, so what is refused here leaves no trace.
    pub fn deliver<E: From<Full>>(
        &self,
        to: &str,
        make: impl FnOnce() -> Result<AgentMessage, E>,
    ) -> Result<(), E> {
        let mut waiting = self.waiting();
        if waiting.get(to).map_or(0, VecDeque::len) >= self.capacity {
            return Err(Full.into());
        }
        let message = make()?;
        waiting.entry(to.to_owned()).or_default().push_back(message);
        self.arrived.notify_all();
        Ok(())
    }

    /// Takes the oldest message for `agent`, waiting up to `patience` for one.
    pub fn receive(&self, agent: &str, patience: Duration) -> Option<AgentMessage> {
        let deadline = Instant::now() + patience;
        let mut waiting = self.waiting();
        loop {
            if let Some(mailbox) = waiting.get_mut(agent) {
                let message = mailbox.pop_front();
                if mailbox.is_empty() {
                    waiting.remove(agent);
                }
                if message.is_some() {
                    return message;
                }
            }
            let left = deadline.checked_duration_since(Instant::now())?;
            let woken = self.arrived.wait_timeout(waiting, left);
            waiting = woken.unwrap_or_else(PoisonError::into_inner).0;
        }
    }
}
