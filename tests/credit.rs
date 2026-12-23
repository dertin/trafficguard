#[path = "../scripts/observations.rs"]
mod report;
use Admission::{Allowed, Wait};
use std::time::Duration;
use traffic_guard::credit::{Admission, Credit};

#[test]
fn bounded_spend() {
    // One nanosecond of missing credit still forbids dispatch.
    for (index, rate, seconds, base) in [
        (1, 1, 10, Duration::ZERO),
        (2, 1, 1, Duration::ZERO),
        (3, 900, 1, Duration::ZERO),
        (7, 900, 1, Duration::from_secs(99999)),
        (8, 900, 1, Duration::MAX),
    ] {
        let period = Duration::from_secs(seconds);
        let mut bucket = Credit::new(rate, period, 2, Duration::ZERO, true).unwrap();
        let first = (seconds * 1_000_000_000).div_ceil(u64::from(rate));
        let mut actual = Vec::new();
        let mut reference = Vec::new();
        for stamp in std::collections::BTreeSet::from([
            Duration::ZERO,
            Duration::from_secs(12345),
            base.max(Duration::from_secs(24690)),
            Duration::MAX,
        ]) {
            for _ in 0..3 {
                actual.push(bucket.admit(stamp));
            }
            reference.extend([Allowed, Allowed, Wait(Duration::from_nanos(first))]);
            if stamp != Duration::MAX {
                actual.push(bucket.admit(stamp + Duration::from_nanos(first - 1)));
                actual.push(bucket.admit(stamp + Duration::from_nanos(first)));
                reference.extend([Wait(Duration::from_nanos(1)), Allowed]);
            }
        }
        report::compare(
            &format!("T01.{index:03}"),
            "quota::bounded_spend",
            "core",
            &format!("{rate}/{seconds}s idle={base:?}"),
            reference,
            actual,
        );
    }
}
#[test]
fn pause_and_resize() {
    let ms = Duration::from_millis;
    let mut bucket = Credit::new(1, ms(1000), 2, ms(0), false).unwrap();
    bucket.resize(ms(500), 2, 3.try_into().unwrap());
    report::compare(
        "T01.004",
        "quota::pause_and_resize",
        "core",
        "raise",
        [Wait(ms(1)), Allowed],
        [bucket.admit(ms(749)), bucket.admit(ms(750))],
    );
    bucket.resize(ms(3000), 1, 1.try_into().unwrap());
    report::compare(
        "T01.005",
        "quota::pause_and_resize",
        "core",
        "reduce",
        [Allowed, Wait(ms(1000))],
        [bucket.admit(ms(3000)), bucket.admit(ms(3000))],
    );
    bucket.pause(ms(3600), ms(8000));
    report::compare(
        "T01.006",
        "quota::pause_and_resize",
        "core",
        "pause",
        [Wait(ms(1)), Allowed],
        [bucket.admit(ms(8999)), bucket.admit(ms(9000))],
    );
}
#[test]
fn coarse_clock_throughput() {
    let test = "timing::coarse_clock_throughput";
    let mut stalled = Vec::new();
    let mut expected = Vec::new();
    for step in [1, 2, 3] {
        for stall in [false, true] {
            let mut bucket =
                Credit::new(3435, Duration::from_secs(4), 4, Duration::ZERO, false).unwrap();
            let mut count = 0;
            let mut previous = 0;
            let mut reference = 0;
            let mut modeled = 0;
            for t in (step..=60000).step_by(step as usize) {
                if stall && (10000..30000).contains(&t) {
                    continue;
                }
                reference = (reference + 3435 * (t - previous)).min(16000);
                previous = t;
                let mut actual = 0;
                while bucket.admit(Duration::from_millis(t)) == Allowed {
                    actual += 1;
                    assert!(actual <= 4)
                }
                assert_eq!(actual, reference / 4000);
                modeled += reference / 4000;
                reference %= 4000;
                count += actual;
            }
            if !stall {
                report::compare(
                    &format!("T34.{step:03}"),
                    test,
                    "sim",
                    &format!("60 s at {step} ms"),
                    51525,
                    count,
                );
            } else {
                stalled.push(count);
                expected.push(modeled);
            }
        }
    }
    report::compare(
        "T34.004",
        test,
        "sim",
        "20s scheduler stall across three resolutions",
        expected,
        stalled,
    );
}

// GCRA reference: track virtual finish time instead of available credit.
// Time units are nanoseconds multiplied by the rate numerator.
#[test]
fn irregular_arrivals_match_virtual_finish_time() {
    let mut seed = 0x42b1_u64;
    for (rate, period) in [(1u32, 10u64), (1, 1), (900, 1), (3435, 4)] {
        for capacity in [1u32, 2, 7, 32] {
            let mut bucket = Credit::new(
                rate,
                Duration::from_secs(period),
                capacity,
                Duration::ZERO,
                true,
            )
            .unwrap();
            let cost = u128::from(period) * 1_000_000_000;
            let mut finish = 0u128;
            let mut accepted = 0u128;
            let mut now = 0u64;
            for i in 0..20000 {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                if i % 71 == 0 {
                    now += 100_000_000_000
                }
                now += (seed >> 16) % 1_500_000;
                let instant = u128::from(now) * u128::from(rate);
                let eligible = finish.saturating_sub(u128::from(capacity - 1) * cost);
                let expected = if instant >= eligible {
                    finish = finish.max(instant) + cost;
                    accepted += 1;
                    Allowed
                } else {
                    let nanos = (eligible - instant).div_ceil(u128::from(rate));
                    Wait(Duration::from_nanos(nanos.try_into().unwrap()))
                };
                assert_eq!(bucket.admit(Duration::from_nanos(now)), expected);
                assert!(accepted * cost <= u128::from(capacity) * cost + instant);
            }
        }
    }
}
#[test]
fn variable_rate_integral() {
    let ms = Duration::from_millis;
    let mut bucket = Credit::new(1, ms(1000), 4, ms(0), false).unwrap();
    let mut rate = 1u32;
    let mut earned = 0u64;
    let mut spent = 0u64;
    let mut t = 0;
    for i in 1..=10000 {
        let dt = i % 19;
        t += dt;
        earned += u64::from(rate) * dt;
        rate = ((i * 71) % 901) as u32;
        let burst = (i % 5 + 1) as u32;
        bucket.resize(ms(t), rate, burst.try_into().unwrap());
        let mut batch = 0;
        while bucket.admit(ms(t)) == Allowed {
            batch += 1;
            spent += 1000;
            assert!(batch <= burst && spent <= earned);
        }
        if rate == 0 {
            assert_eq!(bucket.admit(ms(t)), Admission::Suspended)
        }
    }
    assert!(spent > earned / 4);
}
#[test]
fn overlapping_pauses_do_not_refill() {
    let ms = Duration::from_millis;
    let mut bucket = Credit::new(10, ms(1000), 4, ms(0), true).unwrap();
    bucket.pause(ms(10), ms(2000));
    bucket.pause(ms(20), ms(300));
    bucket.resize(ms(400), 20, 4.try_into().unwrap());
    assert_eq!(bucket.admit(ms(1999)), Wait(ms(1)));
    assert_eq!(bucket.admit(ms(2000)), Wait(ms(50)));
    assert_eq!(bucket.admit(ms(2050)), Allowed);
    assert_eq!(bucket.admit(ms(2050)), Wait(ms(50)));
}
