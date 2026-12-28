#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic, clippy::unwrap_used)]

use agent_os_scheduler::*;
use proptest::prelude::*;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

fn limits() -> Limits {
    Limits { max_agents: 3, max_depth: 2, max_repeats: 3, ..Limits::default() }
}

#[test]
fn invariant_13_a_session_starts_only_so_many_agents() {
    let mut swarm = Swarm::default();
    assert_eq!(swarm.check(&limits(), 3), Err(SwarmError::TooDeep));
    for id in ["a", "b", "b", "c"] {
        assert_eq!(swarm.check(&limits(), 2), Ok(()));
        swarm.record(id);
    }
    assert_eq!(swarm.check(&limits(), 2), Err(SwarmError::TooMany));
}

#[test]
fn an_action_can_only_be_repeated_so_often_in_a_while() {
    let (limits, mut repeats) = (limits(), Repeats::default());
    for time in [0, 10, 20] {
        assert!(!repeats.is_loop(&limits, "a", time));
        repeats.record(&limits, "a", time);
        repeats.record(&limits, "b", time);
    }
    // Both actions of the cycle, and nothing else.
    assert!(repeats.is_loop(&limits, "a", 30) && repeats.is_loop(&limits, "b", 30));
    assert!(!repeats.is_loop(&limits, "c", 30));
    assert!(repeats.is_loop(&limits, "a", 59_999));
    assert!(!repeats.is_loop(&limits, "a", 60_000));
    repeats.forget("a");
    assert!(!repeats.is_loop(&limits, "a", 30) && repeats.is_loop(&limits, "b", 30));
}

#[test]
fn old_actions_are_forgotten_and_recent_ones_are_not() {
    let (limits, mut repeats) = (limits(), Repeats::default());
    for time in 0..100_000 {
        repeats.record(&limits, &format!("action {time}"), time * 100);
        if time % 100 == 0 {
            repeats.record(&limits, "again", time * 100);
        }
    }
    assert!(repeats.is_loop(&limits, "again", 9_990_100));
    assert!(format!("{repeats:?}").len() < 200_000);
}

/// Serves `turns` requests. Everybody asks again as soon as they were served,
/// but never has two requests waiting.
fn serve(who: &[(&str, &str, u32)], turns: usize) -> BTreeMap<String, usize> {
    let mut queue = FairQueue::default();
    for (family, agent, weight) in who {
        queue.push(family, agent, *weight, (*family, *agent, *weight));
    }
    let mut served = BTreeMap::new();
    for _ in 0..turns {
        let (family, agent, weight) = queue.pop().unwrap();
        *served.entry(agent.to_owned()).or_default() += 1;
        queue.push(family, agent, weight, (family, agent, weight));
    }
    served
}

#[test]
fn turns_follow_the_weights_and_starting_agents_brings_none() {
    let served = serve(&[("x", "x", 3), ("y", "y", 1)], 400);
    assert_eq!((served["x"], served["y"]), (300, 100));

    let bomb: Vec<String> = (0..30).map(|n| format!("bomb/{n}")).collect();
    let mut who: Vec<_> = bomb.iter().map(|name| ("bomb", name.as_str(), 1)).collect();
    who.push(("quiet", "quiet", 1));
    let served = serve(&who, 600);
    assert_eq!(served["quiet"], 300);
    assert!(bomb.iter().all(|name| served[name] == 10), "{served:?}");
}

#[test]
fn idle_time_is_not_saved_up() {
    let mut queue = FairQueue::default();
    for _ in 0..100 {
        queue.push("busy", "busy", 1, "busy");
    }
    for _ in 0..50 {
        queue.pop();
    }
    for _ in 0..50 {
        queue.push("late", "late", 1, "late");
    }
    let next: Vec<_> = (0..10).filter_map(|_| queue.pop()).collect();
    assert_eq!(next.iter().filter(|who| **who == "late").count(), 5, "{next:?}");
}

#[test]
fn only_so_many_work_at_once_and_everyone_gets_a_turn() {
    let turns = Arc::new(Turns::new(3, 100));
    let (working, most, done) = (AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0));
    std::thread::scope(|scope| {
        for agent in 0..100 {
            let (turns, working, most, done) = (&turns, &working, &most, &done);
            scope.spawn(move || {
                for _ in 0..3 {
                    let turn = turns.enter("f", &agent.to_string(), 1).unwrap();
                    most.fetch_max(working.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_micros(200));
                    working.fetch_sub(1, Ordering::SeqCst);
                    drop(turn);
                    done.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });
    assert_eq!((most.into_inner(), done.into_inner()), (3, 300));
}

#[test]
fn an_agent_cannot_queue_without_end() {
    let turns = Turns::new(1, 1);
    let first = turns.enter("f", "a", 1).unwrap();
    std::thread::scope(|scope| {
        let second = scope.spawn(|| turns.enter("f", "a", 1).map(drop));
        // Refused as soon as the second one waits.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        std::thread::sleep(Duration::from_millis(50));
        let third = scope.spawn(|| turns.enter("f", "a", 1).map(drop));
        while !second.is_finished() && !third.is_finished() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
        drop(first);
        let results = [second.join().unwrap(), third.join().unwrap()];
        assert!(results.contains(&Ok(())) && results.contains(&Err(Busy)), "{results:?}");
    });
}

proptest! {
    #[test]
    fn everything_that_waits_is_served_once_and_in_the_agents_order(
        asked in prop::collection::vec((0u8..3, 0u8..4, 0u32..5), 0..60),
    ) {
        let mut queue = FairQueue::default();
        for (n, (family, agent, weight)) in asked.iter().enumerate() {
            queue.push(&family.to_string(), &format!("{family}/{agent}"), *weight, n);
        }
        let mut served = Vec::new();
        while let Some(n) = queue.pop() {
            served.push(n);
        }
        for who in asked.iter().map(|(family, agent, _)| (family, agent)) {
            let own: Vec<_> =
                served.iter().filter(|n| (&asked[**n].0, &asked[**n].1) == who).collect();
            prop_assert!(own.is_sorted());
        }
        served.sort_unstable();
        prop_assert!(served.into_iter().eq(0..asked.len()));
    }
}
