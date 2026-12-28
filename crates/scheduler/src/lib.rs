//! Keeps the agents of a session within bounds: how many there can be, how
//! often one may repeat itself, and whose turn it is.
//!
//! Nothing here reads a clock or decides on an action. The caller passes the
//! time in and turns the answers into decisions, so the same calls always give
//! the same answers.

mod repeats;
mod swarm;
mod turns;

pub use repeats::Repeats;
pub use swarm::{Swarm, SwarmError};
pub use turns::{Busy, FairQueue, Turn, Turns};

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Bounds for all agents of a session together.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// Agents that can be started in one session.
    pub max_agents: usize,
    /// How far they can be from the operator: an agent started by the
    /// operator's own agent has depth 2.
    pub max_depth: usize,
    /// How often one agent may do exactly the same within `repeat_window_ms`.
    pub max_repeats: usize,
    pub repeat_window_ms: u64,
    /// Requests worked on at the same time.
    pub max_concurrent: usize,
    /// Share of the turns by agent name. An agent that is not listed, and each
    /// agent started by another one, has 1.
    pub weights: BTreeMap<String, u32>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_agents: 32,
            max_depth: 4,
            max_repeats: 10,
            repeat_window_ms: 60_000,
            max_concurrent: 8,
            weights: BTreeMap::new(),
        }
    }
}
