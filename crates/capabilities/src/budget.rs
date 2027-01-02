//! What was used of the budgets for tokens, money and network bytes.
//!
//! An action reserves what it needs with its decision, before anything is
//! sent. Later charges replace that by what it came to. Whatever was never
//! settled, because the gateway stopped, stays counted as reserved.

use agent_os_contracts::{
    BudgetCharge, BudgetKind, BudgetShortage, CapabilityBudget, CapabilityToken, Usage,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// The most that a transfer reserves ahead, so that not every piece of it needs
/// an event. Close to a limit it is less.
const AHEAD: u64 = 4 << 20;
/// Bytes that an action may use at least if a person approved it.
const APPROVED: u64 = 16 << 20;

/// How the use of a budget goes on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    /// A transfer needs this many more bytes and will go on.
    Extend(u64),
    /// This many more bytes were the last.
    Finish(u64),
    /// This is what it came to, all in all.
    Settle(Usage),
}

/// An action that is not settled yet.
struct Open {
    now: Usage,
    /// With the limits of each. After a restart these are not known, and
    /// nothing can be extended any more.
    links: Vec<(String, CapabilityBudget)>,
    /// A person agreed to more network bytes than there are.
    is_approved: bool,
}

#[derive(Default)]
pub struct Budgets {
    used: HashMap<String, Usage>,
    open: HashMap<String, Open>,
    /// Held decisions that showed a shortage to whoever answers them.
    shown: HashSet<String>,
}

fn links(chain: &[CapabilityToken]) -> Vec<(String, CapabilityBudget)> {
    let link = |t: &CapabilityToken| (t.claims.revocation_id.clone(), t.claims.budget.clone());
    chain.iter().map(link).collect()
}

/// Whether anything in `chain` has a limit on what is counted here.
pub fn is_metered(chain: &[CapabilityToken]) -> bool {
    let limits = |t: &CapabilityToken| {
        BudgetKind::ALL.into_iter().any(|kind| t.claims.budget.limit(kind).is_some())
    };
    chain.iter().any(limits)
}

impl Budgets {
    /// Used or reserved so far under a capability and all that came from it.
    pub fn used(&self, id: &str) -> Usage {
        self.used.get(id).copied().unwrap_or_default()
    }

    /// The budgets in `chain` that are used up or have less left than `wanted`.
    pub fn shortages(&self, chain: &[CapabilityToken], wanted: &Usage) -> Vec<BudgetShortage> {
        let budgets = chain.iter().flat_map(|t| BudgetKind::ALL.map(|kind| (&t.claims, kind)));
        budgets
            .filter_map(|(claims, budget)| {
                let limit = claims.budget.limit(budget)?;
                let used = self.used(&claims.revocation_id).of(budget);
                let wanted = wanted.of(budget);
                // One of zero forbids to use any, and is not used up by that.
                let is_short = wanted > limit.saturating_sub(used) || (limit > 0 && used >= limit);
                let capability = claims.revocation_id.clone();
                is_short.then_some(BudgetShortage { capability, budget, limit, used, wanted })
            })
            .collect()
    }

    /// What an action that is not settled yet has reserved.
    pub fn reserved(&self, decision: &str) -> Option<Usage> {
        self.open.get(decision).map(|open| open.now)
    }

    /// How much of `kind` everyone in `chain` still has, if any has a limit.
    pub fn left(&self, chain: &[CapabilityToken], kind: BudgetKind) -> Option<u64> {
        self.left_of(&links(chain), kind)
    }

    /// Notes that a held decision named its shortages. Only an approval of such
    /// a decision reaches beyond a budget.
    pub fn show(&mut self, decision: &str) {
        self.shown.insert(decision.to_owned());
    }

    pub fn was_shown(&self, decision: &str) -> bool {
        self.shown.contains(decision)
    }

    /// Counts what a released action reserved. `chain` is empty if that was
    /// before a restart.
    pub fn reserve(
        &mut self,
        decision: &str,
        ids: &[String],
        amount: Usage,
        chain: &[CapabilityToken],
        is_approved: bool,
    ) {
        self.replace(ids, Usage::default(), amount);
        let nothing = CapabilityBudget { max_network_bytes: Some(0), ..Default::default() };
        let (links, is_approved) = match chain {
            [] => (ids.iter().map(|id| (id.clone(), nothing.clone())).collect(), false),
            chain => (links(chain), is_approved),
        };
        self.open.insert(decision.to_owned(), Open { now: amount, links, is_approved });
    }

    /// What `step` of an open action leads to, and how many bytes more it may
    /// use. Counts nothing: that happens with [`Self::apply`] once the charge is
    /// on record. None if the action is not open.
    pub fn plan(&self, decision: &str, step: Step) -> Option<(BudgetCharge, u64)> {
        let open = self.open.get(decision)?;
        let mut left = self.bytes_left(&open.links);
        if open.is_approved {
            left = left.max(APPROVED.saturating_sub(open.now.network_bytes));
        }
        let more = |bytes: u64| {
            let network_bytes = open.now.network_bytes.saturating_add(bytes);
            Usage { network_bytes, ..open.now }
        };
        let (used, settled, granted) = match step {
            Step::Extend(bytes) => {
                let granted = bytes.max(AHEAD.min(left / 8)).min(left);
                (more(granted), false, granted)
            }
            Step::Finish(bytes) => (more(bytes.min(left)), true, bytes.min(left)),
            Step::Settle(used) => (used, true, 0),
        };
        let capabilities = open.links.iter().map(|(id, _)| id.clone()).collect();
        Some((BudgetCharge { capabilities, used, settled }, granted))
    }

    /// The same for bytes that no decision was about.
    pub fn plan_unasked(&self, chain: &[CapabilityToken], bytes: u64) -> (BudgetCharge, u64) {
        let links = links(chain);
        let granted = bytes.min(self.bytes_left(&links));
        let used = Usage { network_bytes: granted, ..Usage::default() };
        let capabilities = links.into_iter().map(|(id, _)| id).collect();
        (BudgetCharge { capabilities, used, settled: true }, granted)
    }

    /// Counts a charge that is on record.
    pub fn apply(&mut self, decision: Option<&str>, charge: &BudgetCharge) {
        let open = decision.and_then(|id| self.open.get_mut(id));
        let before = open.map(|open| std::mem::replace(&mut open.now, charge.used));
        self.replace(&charge.capabilities, before.unwrap_or_default(), charge.used);
        if let Some(id) = decision.filter(|_| charge.settled) {
            self.open.remove(id);
        }
    }

    fn left_of(&self, links: &[(String, CapabilityBudget)], kind: BudgetKind) -> Option<u64> {
        let left = links.iter().filter_map(|(id, budget)| {
            Some(budget.limit(kind)?.saturating_sub(self.used(id).of(kind)))
        });
        left.min()
    }

    fn bytes_left(&self, links: &[(String, CapabilityBudget)]) -> u64 {
        self.left_of(links, BudgetKind::NetworkBytes).unwrap_or(u64::MAX)
    }

    fn replace(&mut self, ids: &[String], before: Usage, after: Usage) {
        for id in ids {
            let used = self.used.entry(id.clone()).or_default();
            let change = |used: u64, before: u64, after: u64| {
                used.saturating_sub(before).saturating_add(after)
            };
            *used = Usage {
                tokens: change(used.tokens, before.tokens, after.tokens),
                cost_micros: change(used.cost_micros, before.cost_micros, after.cost_micros),
                network_bytes: change(
                    used.network_bytes,
                    before.network_bytes,
                    after.network_bytes,
                ),
            };
        }
    }
}
