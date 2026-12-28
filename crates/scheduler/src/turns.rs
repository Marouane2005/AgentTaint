use std::collections::{BTreeMap, VecDeque};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

/// One turn of weight 1. Divisible by every small weight.
const STRIDE: u64 = 1 << 20;

/// Members of a group, and what each of them got so far divided by its weight.
#[derive(Debug)]
struct Group<V> {
    members: BTreeMap<String, (u64, V)>,
    /// Usage of whoever was served last.
    now: u64,
}

impl<V> Default for Group<V> {
    fn default() -> Self {
        Self { members: BTreeMap::new(), now: 0 }
    }
}

impl<V: Default> Group<V> {
    /// Whoever was idle starts level with the others, so time spent idle cannot
    /// be saved up.
    fn member(&mut self, name: &str) -> &mut V {
        let (used, member) = self.members.entry(name.to_owned()).or_default();
        *used = self.now.max(*used);
        member
    }

    /// Serves the waiting member that got least.
    fn serve<T>(
        &mut self,
        waits: impl Fn(&V) -> bool,
        serve: impl FnOnce(&mut V) -> Option<(u32, T)>,
    ) -> Option<(u32, T)> {
        let waiting = self.members.iter().filter(|(_, (_, member))| waits(member));
        let (now, name) = waiting.map(|(name, (used, _))| (*used, name.clone())).min()?;
        let (used, member) = self.members.get_mut(&name)?;
        let (weight, item) = serve(member)?;
        *used = used.saturating_add(STRIDE / u64::from(weight.max(1)));
        self.now = now;
        // One that is ahead of the others is remembered until they caught up.
        self.members.retain(|_, (used, member)| waits(member) || *used > now);
        Some((weight, item))
    }
}

type Waiting<T> = VecDeque<(u32, T)>;

/// Serves whoever got least so far, first by family and then by agent. A
/// family is an agent of the operator with all that came from it, so starting
/// more agents brings no more turns. Nobody waits forever, whatever the
/// weights are.
#[derive(Debug)]
pub struct FairQueue<T> {
    families: Group<Group<Waiting<T>>>,
}

impl<T> Default for FairQueue<T> {
    fn default() -> Self {
        Self { families: Group::default() }
    }
}

impl<T> FairQueue<T> {
    pub fn push(&mut self, family: &str, agent: &str, weight: u32, item: T) {
        self.families.member(family).member(agent).push_back((weight, item));
    }

    pub fn pop(&mut self) -> Option<T> {
        let waits = |family: &Group<Waiting<T>>| family.members.values().any(|m| !m.1.is_empty());
        let next = self
            .families
            .serve(waits, |family| family.serve(|agent| !agent.is_empty(), VecDeque::pop_front));
        next.map(|(_, item)| item)
    }

    /// Requests of this agent that wait.
    pub fn waiting(&self, family: &str, agent: &str) -> usize {
        let family = self.families.members.get(family);
        family.and_then(|(_, family)| family.members.get(agent)).map_or(0, |(_, own)| own.len())
    }
}

/// The agent already has as many requests waiting as it may.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("too many requests of this agent are waiting")]
pub struct Busy;

struct State {
    queue: FairQueue<u64>,
    next: u64,
    /// Tickets that were called and not picked up yet.
    called: Vec<u64>,
    free: usize,
}

/// Lets a limited number of threads work at the same time, in the order of a
/// [`FairQueue`].
pub struct Turns {
    state: Mutex<State>,
    changed: Condvar,
    max_waiting: usize,
}

/// The right to work. Ends when it is dropped.
pub struct Turn<'a>(&'a Turns);

impl Turns {
    /// `max_waiting` is per agent.
    pub fn new(at_once: usize, max_waiting: usize) -> Self {
        let state = State {
            queue: FairQueue::default(),
            next: 0,
            called: Vec::new(),
            free: at_once.max(1),
        };
        Self { state: Mutex::new(state), changed: Condvar::new(), max_waiting }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        // Every change to the state is complete before anything can panic.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits for a turn.
    pub fn enter(&self, family: &str, agent: &str, weight: u32) -> Result<Turn<'_>, Busy> {
        let mut state = self.state();
        if state.queue.waiting(family, agent) >= self.max_waiting {
            return Err(Busy);
        }
        let ticket = state.next;
        state.next += 1;
        state.queue.push(family, agent, weight, ticket);
        self.call(&mut state);
        loop {
            if let Some(at) = state.called.iter().position(|called| *called == ticket) {
                state.called.swap_remove(at);
                return Ok(Turn(self));
            }
            state = self.changed.wait(state).unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn call(&self, state: &mut State) {
        while state.free > 0 {
            let Some(ticket) = state.queue.pop() else { return };
            state.free -= 1;
            state.called.push(ticket);
            self.changed.notify_all();
        }
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let mut state = self.0.state();
        state.free += 1;
        self.0.call(&mut state);
    }
}
