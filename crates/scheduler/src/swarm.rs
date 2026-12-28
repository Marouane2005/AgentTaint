use crate::Limits;
use std::collections::HashSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SwarmError {
    #[error("no more agents can be started in this session")]
    TooMany,
    #[error("the agent would be too far from the operator")]
    TooDeep,
}

impl SwarmError {
    /// The reason recorded with the decision.
    pub fn code(self) -> &'static str {
        match self {
            Self::TooMany => "agent-limit",
            Self::TooDeep => "agent-depth-limit",
        }
    }
}

/// The agents started in one session.
#[derive(Debug, Default)]
pub struct Swarm {
    started: HashSet<String>,
}

impl Swarm {
    /// Whether one more agent can be started at `depth`.
    pub fn check(&self, limits: &Limits, depth: usize) -> Result<(), SwarmError> {
        if depth > limits.max_depth {
            return Err(SwarmError::TooDeep);
        }
        if self.started.len() >= limits.max_agents {
            return Err(SwarmError::TooMany);
        }
        Ok(())
    }

    pub fn record(&mut self, id: &str) {
        self.started.insert(id.to_owned());
    }
}
