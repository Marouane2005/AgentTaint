//! What the benchmarks of all crates share. Each includes this file, because
//! crates may only depend on the contracts.
#![allow(dead_code)]

use std::process::ExitCode;
use std::time::Duration;

/// Set for a quick run, as in CI: `AGENTTAINT_BENCH_SHORT=1`.
pub fn is_short() -> bool {
    std::env::var_os("AGENTTAINT_BENCH_SHORT").is_some()
}

/// Sorts, and takes the values at p50, p99 and the end.
pub fn summary(mut times: Vec<Duration>) -> [Duration; 3] {
    assert!(!times.is_empty(), "nothing was measured");
    times.sort_unstable();
    [50, 99, 100].map(|percent| times[(times.len() * percent / 100).min(times.len() - 1)])
}

/// Prints how a time compares with its target, and returns whether it is met.
pub fn at_most(metric: &str, measured: Duration, target: Duration) -> bool {
    let ms = |time: Duration| format!("{:.3} ms", time.as_secs_f64() * 1e3);
    print(metric, &ms(measured), &format!("<= {}", ms(target)), measured <= target)
}

/// [`at_most`] for a rate.
pub fn at_least(metric: &str, measured: f64, target: f64, unit: &str) -> bool {
    let rate = |value: f64| format!("{value:.0}{unit}");
    print(metric, &rate(measured), &format!(">= {}", rate(target)), measured >= target)
}

/// `scripts/bench.sh` collects these lines.
fn print(metric: &str, measured: &str, target: &str, is_met: bool) -> bool {
    let verdict = if is_met { "met" } else { "MISSED" };
    println!("target: {metric:<40}{measured:>16}{target:>18}  {verdict}");
    is_met
}

/// What a benchmark ends with: an error if a target was missed.
pub fn finish(all_met: bool) -> ExitCode {
    ExitCode::from(u8::from(!all_met))
}
