#[path = "../scripts/observations.rs"]
mod report;
use std::time::Duration;
use traffic_guard::credit::{Admission, Credit};
use traffic_guard::fleet::{Demand, allocate, approach};
#[test]
fn fair_share() {
    let test = "fleet::fair_share";
    let mut bounds = Vec::new();
    let mut permutation_mismatches = 0;
    for n in 1..=32 {
        let mut peaks = (0, 0);
        for mut demand in [
            vec![0; n],
            vec![u32::MAX; n],
            (0..n as u32).collect(),
            vec![1; n],
        ] {
            for concentrated in [false, true] {
                if concentrated {
                    demand.fill(0);
                    demand[0] = 100
                }
                let shares = allocate(&demand, 900000, 37, 500).unwrap();
                peaks.0 = peaks.0.max(shares.iter().map(|s| s.milli_rps).sum::<u32>());
                peaks.1 = peaks
                    .1
                    .max(shares.iter().map(|s| s.burst.get()).sum::<u32>());
                assert!(shares.iter().map(|s| s.milli_rps).sum::<u32>() <= 900000);
                assert!(shares.iter().map(|s| s.burst.get()).sum::<u32>() <= 37);
                demand.reverse();
                let mut reversed = allocate(&demand, 900000, 37, 500).unwrap();
                reversed.reverse();
                permutation_mismatches += usize::from(shares != reversed);
            }
        }
        bounds.push((n, peaks.0 <= 900000, peaks.1 <= 37));
    }
    report::compare(
        "T02.001",
        test,
        "sim",
        "rate and burst bounds by size",
        (1..=32).map(|n| (n, true, true)).collect::<Vec<_>>(),
        bounds,
    );
    report::compare(
        "T02.005",
        test,
        "sim",
        "reversed member mismatches",
        0,
        permutation_mismatches,
    );
    let idle = allocate(&[0; 4], 900000, 16, 500).unwrap();
    report::compare(
        "T02.002",
        test,
        "sim",
        "idle shares in milli-RPS and burst",
        vec![(225000, 4); 4],
        idle.iter().map(|s| (s.milli_rps, s.burst.get())).collect(),
    );
    let mut local = Demand::new(1_000_000.try_into().unwrap());
    for _ in 0..10 {
        local.offer();
    }
    let base = local.publish(Duration::from_millis(250), 0);
    for _ in 0..100 {
        local.offer();
    }
    let old = allocate(&[local.published(), base], 900000, 16, 500).unwrap()[0].milli_rps;
    let new = local.publish(Duration::from_millis(250), 0);
    let changed = allocate(&[new, base], 900000, 16, 500).unwrap()[0].milli_rps;
    report::compare(
        "T02.006",
        test,
        "sim",
        "unpublished offers excluded until next tick",
        (450000, true),
        (old, changed > old),
    );
    let split = allocate(&[70, 10, 10, 10], 900000, 16, 500).unwrap();
    report::compare(
        "T02.004",
        test,
        "sim",
        "70/10/10/10 milli-RPS",
        vec![609750, 96750, 96750, 96750],
        split.iter().map(|s| s.milli_rps).collect(),
    );
    report::compare(
        "T02.003",
        test,
        "sim",
        "single sender with 5 percent floor",
        866250,
        allocate(&[1, 0, 0, 0], 900000, 16, 500).unwrap()[0].milli_rps,
    );
    assert!(allocate(&[1; 33], 900000, 40, 500).is_none());
    assert!(allocate(&[0; 4], 900000, 3, 500).is_none());
}
#[test]
fn demand_shift_without_windfall() {
    let ms = Duration::from_millis;
    let mut demand = Demand::new(1000000.try_into().unwrap());
    let mut reference = 0.0;
    let mut bucket = Credit::new(0, Duration::from_secs(1000), 1, ms(0), false).unwrap();
    let mut rate = 0;
    let mut now = 0;
    let test = "timing::demand_shift_without_windfall";
    let mut decay_samples = Vec::new();
    let mut expected_samples = Vec::new();
    for (dt, offers, backlog) in [
        (250, 120usize, 30),
        (250, 10, 90),
        (1500, 0, 0),
        (250, 0, 0),
        (250, 150, 20),
    ] {
        let old = demand.published();
        let (queue, pending) = std::sync::mpsc::sync_channel(30);
        let mut rejected = 0;
        for i in 0..offers {
            demand.offer();
            if queue.try_send(i).is_err() {
                rejected += 1;
            }
            for _ in 0..4 {
                assert_eq!(demand.published(), old)
            }
        }
        assert_eq!(pending.try_iter().count(), offers.min(30));
        if now == 0 {
            report::compare(
                "T34.008",
                test,
                "sim",
                "120 offers into 30 slots",
                90,
                rejected,
            );
        }
        assert_eq!(rejected, offers.saturating_sub(30));
        now += dt;
        let sample = demand.publish(ms(dt), backlog);
        let decay = (-(dt as f64) / 1000.).exp();
        reference = reference * decay
            + (1. - decay) * (offers as f64 * 1000. / dt as f64).max(f64::from(backlog)) * 1000.;
        if offers == 0 {
            decay_samples.push(sample);
            expected_samples.push(reference.round() as u32);
        }
        assert_eq!(sample, reference.round() as u32);
        let target = allocate(&[sample, 100000], 900000, 4, 500).unwrap()[0];
        let next = approach(rate, target.milli_rps);
        if target.milli_rps <= rate {
            assert_eq!(next, target.milli_rps)
        } else {
            assert_eq!(next - rate, ((target.milli_rps - rate) / 4).max(1))
        }
        bucket.resize(ms(now), next, target.burst);
        if now == 500 {
            bucket.pause(ms(now), ms(2500))
        }
        if now >= 500 {
            assert_ne!(bucket.admit(ms(now)), Admission::Allowed)
        }
        rate = next;
    }
    report::compare(
        "T34.009",
        test,
        "sim",
        "zero offers over skipped ticks",
        expected_samples,
        decay_samples,
    );
    report::compare(
        "T34.010",
        test,
        "sim",
        "no free credit at resume, then refill",
        (false, true),
        (
            bucket.admit(ms(2500)) == Admission::Allowed,
            bucket.admit(ms(2600)) == Admission::Allowed,
        ),
    );
    assert_eq!(approach(10, 11), 11);
}
#[cfg(feature = "config-toml")]
#[test]
fn weighted_fleet_burst() {
    #[derive(serde::Deserialize)]
    struct Scale {
        pods: Vec<u32>,
        fleet_burst: u32,
    }
    let path = std::env::var_os("SCALE").unwrap_or_else(|| "tests/fixtures/scale.toml".into());
    let scale: Scale = toml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let b = scale.fleet_burst;
    let mut observed = Vec::new();
    let mut model = Vec::new();
    for &n in &scale.pods {
        for concentrated in [false, true] {
            let mut demand = vec![1; n as usize];
            if concentrated {
                demand[1..].fill(0)
            }
            let shares = allocate(&demand, 900000, b, 500).unwrap();
            let mut total = 0;
            for (i, share) in shares.iter().enumerate() {
                let expected = if concentrated {
                    1 + (b - n) * (if i == 0 { 19 * n + 1 } else { 1 }) / (20 * n)
                } else {
                    1 + (b - n) / n
                };
                let mut credit = Credit::new(
                    share.milli_rps,
                    Duration::from_secs(1000),
                    share.burst.get(),
                    Duration::ZERO,
                    false,
                )
                .unwrap();
                let mut count = 0;
                while credit.admit(Duration::from_secs(u64::from(b))) == Admission::Allowed {
                    count += 1;
                    assert!(count <= expected)
                }
                observed.push((n, concentrated, i, count));
                model.push((n, concentrated, i, expected));
                assert_eq!(count, expected);
                total += count;
            }
            assert!(total <= b);
            println!("N={n} concentrated={concentrated} used={total}/{b}");
        }
    }
    for (id, stage) in [
        ("T34.005", scale.pods.iter().min()),
        ("T34.006", scale.pods.iter().max()),
        ("T34.007", None),
    ] {
        let select = |data: &[(u32, bool, usize, u32)]| {
            data.iter()
                .copied()
                .filter(|(n, dominant, _, _)| stage.map_or(*dominant, |goal| goal == n))
                .collect::<Vec<_>>()
        };
        report::compare(
            id,
            "timing::weighted_fleet_burst",
            "sim",
            "simultaneous admissions by pod",
            select(&model),
            select(&observed),
        );
    }
}
