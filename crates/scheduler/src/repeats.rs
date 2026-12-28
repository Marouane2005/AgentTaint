use crate::Limits;
use std::collections::{HashMap, VecDeque};

/// Remembers when each action was released, to notice an agent that goes in
/// circles. A longer cycle is noticed as well, since each of its actions
/// repeats.
#[derive(Debug, Default)]
pub struct Repeats {
    released: HashMap<String, VecDeque<u64>>,
    /// Actions remembered when old ones were last dropped.
    kept: usize,
}

impl Repeats {
    /// Whether `action` was released as often as it may be.
    pub fn is_loop(&self, limits: &Limits, action: &str, now_ms: u64) -> bool {
        let recent = |time: &&u64| now_ms.saturating_sub(**time) < limits.repeat_window_ms;
        let times = self.released.get(action).into_iter().flatten().filter(recent);
        times.count() >= limits.max_repeats
    }

    pub fn record(&mut self, limits: &Limits, action: &str, now_ms: u64) {
        let times = self.released.entry(action.to_owned()).or_default();
        times.push_back(now_ms);
        if times.len() > limits.max_repeats {
            times.pop_front();
        }
        // Now and then, so that a long session does not keep every action.
        if self.released.len() > 2 * self.kept + 64 {
            let window = limits.repeat_window_ms;
            self.released.retain(|_, times| {
                times.back().is_some_and(|last| now_ms.saturating_sub(*last) < window)
            });
            self.kept = self.released.len();
        }
    }

    /// Starts to count again, after a person agreed to the repetition.
    pub fn forget(&mut self, action: &str) {
        self.released.remove(action);
    }
}
