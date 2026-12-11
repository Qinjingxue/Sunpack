use super::AdaptiveWidth;
use std::time::{Duration, Instant};

#[test]
fn a_slower_single_worker_does_not_replace_two_faster_workers() {
    let mut width = AdaptiveWidth::new(2);
    // An entire wave on two workers completes 100 units per second. The
    // single-worker probe completes 75. Drive the clock without sleeping.
    for (workers, rate) in [(2, 100), (1, 75)] {
        assert_eq!(width.goal(), workers);
        let completions = workers * 2;
        width.since = Instant::now() - Duration::from_secs(completions as u64);
        for _ in 0..completions {
            width.record(rate, workers, || 2);
        }
    }
    assert_eq!(width.goal(), 2);
}
