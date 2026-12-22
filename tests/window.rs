#[path = "../scripts/observations.rs"]
mod report;
use std::time::Duration;
use traffic_guard::Quota;
use traffic_guard::window::{Outcome, Window};
fn quota(m: u32) -> Quota {
    Quota::StaticWindow {
        windows: vec![
            (1000, Duration::from_secs(1)),
            (1200, Duration::from_secs(2)),
        ],
        max_senders: m,
        headroom_bps: 0,
    }
}
#[test]
fn moving_limit() {
    let ms = Duration::from_millis;
    for m in [1, 3, 10, 12, 16, 999, 1000] {
        let mut window = Window::new(&quota(m), ms(0), m).unwrap();
        assert_eq!(window.admit(ms(1999), m), Outcome::Warming(ms(1)));
        let k = 1000 / m;
        for _ in 0..k {
            assert_eq!(window.admit(ms(2000), m), Outcome::Allowed)
        }
        assert!(matches!(window.admit(ms(2999), m), Outcome::Exhausted(_)));
        for _ in 0..k.min(1200 / m - k) {
            assert_eq!(window.admit(ms(3000), m), Outcome::Allowed)
        }
        assert_eq!(window.admit(ms(3999), m), Outcome::Exhausted(ms(1)));
        for _ in 0..k {
            assert_eq!(window.admit(ms(4000), m), Outcome::Allowed)
        }
    }
}
#[test]
fn migration() {
    let s = Duration::from_secs;
    assert!(Window::new(&quota(1001), s(0), 1001).is_err());
    let mut window = Window::new(&quota(3), s(0), 3).unwrap();
    assert_eq!(window.admit(s(2), 4), Outcome::SenderBoundViolated);
    assert_eq!(window.admit(s(3), 2), Outcome::SenderBoundViolated);
    let next = Quota::StaticWindow {
        windows: vec![(1000, s(1))],
        max_senders: 10,
        headroom_bps: 0,
    };
    assert!(window.migrate_after_drain(&next, s(3), 10).is_err());
    window.drain();
    window.migrate_after_drain(&next, s(3), 10).unwrap();
    assert_eq!(window.admit(s(4), 10), Outcome::Warming(s(1)));
    assert_eq!(window.admit(s(5), 10), Outcome::Allowed);
}

#[test]
fn delayed_delivery() {
    let s = Duration::from_secs;
    let q = Quota::StaticWindow {
        windows: vec![(1, s(1))],
        max_senders: 1,
        headroom_bps: 0,
    };
    let mut guard = Window::new(&q, s(0), 1).unwrap();
    let (transport, receiver) = std::sync::mpsc::channel();
    let mut admissions = Vec::new();
    for now in [s(1), s(2)] {
        assert_eq!(guard.admit(now, 1), Outcome::Allowed);
        admissions.push(now);
        transport.send(now).unwrap();
    }
    drop(transport);
    let delivery = s(2);
    let arrivals: Vec<_> = receiver
        .into_iter()
        .map(|stamp| {
            assert!(stamp <= delivery);
            delivery
        })
        .collect();
    println!("T16.009 admissions={admissions:?} arrivals={arrivals:?}");
    let peak = |times: &[Duration]| {
        times
            .iter()
            .map(|t| times.iter().filter(|v| *v <= t && *t - **v < s(1)).count())
            .max()
    };
    report::compare(
        "T16.009",
        "static_window::delayed_delivery",
        "sim",
        &format!("admissions={admissions:?} receipts={arrivals:?}"),
        [Some(1), Some(2)],
        [peak(&admissions), peak(&arrivals)],
    );
    assert_eq!(peak(&admissions), Some(1));
    assert_eq!(peak(&arrivals), Some(2));
}

#[cfg(feature = "config-toml")]
#[test]
fn scaled_fleet() {
    #[derive(serde::Deserialize)]
    struct Scale {
        pods: Vec<u32>,
        max_senders: u32,
    }
    let path = std::env::var_os("SCALE").unwrap_or_else(|| "tests/fixtures/scale.toml".into());
    let scale: Scale = toml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let minimum = *scale.pods.iter().min().unwrap();
    let s = Duration::from_secs;
    let ns = Duration::from_nanos(1);
    let mut measured = Vec::new();
    let mut reference = Vec::new();
    let mut restarted = Vec::new();
    let mut migrated = Vec::new();
    let mut stopped = Vec::new();
    for (index, m) in [minimum, scale.max_senders].into_iter().enumerate() {
        let k = 1000 / m;
        assert!(k > 0);
        for n in scale.pods.iter().copied().filter(|n| *n <= m).chain([m]) {
            for both in [false, true] {
                let mut windows = vec![(1000, s(1))];
                if both {
                    windows.push((1200, s(2)))
                }
                let q = Quota::StaticWindow {
                    windows,
                    max_senders: m,
                    headroom_bps: 0,
                };
                let mut fleet: Vec<_> = (0..n).map(|_| Window::new(&q, s(0), m).unwrap()).collect();
                let start = if both { s(2) } else { s(1) };
                let mut series = Vec::new();
                for t in [
                    start - ns,
                    start,
                    start + s(1) - ns,
                    start + s(1),
                    start + s(2),
                ] {
                    let mut count = 0;
                    for guard in &mut fleet {
                        while guard.admit(t, n) == Outcome::Allowed {
                            count += 1;
                            series.push(t);
                            assert!(count <= n * k);
                        }
                    }
                    let expected = if t < start || t == start + s(1) - ns {
                        0
                    } else if both && t == start + s(1) {
                        n * k.min(1200 / m - k)
                    } else {
                        n * k
                    };
                    measured.push((index, n, m, both, t, count));
                    reference.push((index, n, m, both, t, expected));
                    for (width, limit) in [(1, 1000), (2, 1200)] {
                        if width == 2 && !both {
                            continue;
                        }
                        let recent = series.iter().filter(|stamp| t - **stamp < s(width)).count();
                        assert!(recent <= (n * (limit / m)) as usize);
                    }
                }
                println!("static N={n} M={m} two={both} admitted={}", series.len());
            }
        }
        let mut old = Window::new(&quota(m), s(0), m).unwrap();
        for _ in 0..k {
            assert_eq!(old.admit(s(2), m), Outcome::Allowed)
        }
        let mut replacement = Window::new(&quota(m), s(2), m).unwrap();
        restarted.push([replacement.admit(s(4) - ns, m), replacement.admit(s(4), m)]);
        stopped.push([old.admit(s(3), m + 1), old.admit(s(4), m)]);
        assert!(
            old.migrate_after_drain(&quota(scale.max_senders), s(4), scale.max_senders)
                .is_err()
        );
        old.drain();
        old.migrate_after_drain(&quota(scale.max_senders), s(4), scale.max_senders)
            .unwrap();
        migrated.push([old.admit(s(6) - ns, minimum), old.admit(s(6), minimum)]);
    }
    for (id, label) in [
        (1, "minimum senders"),
        (2, "configured M"),
        (4, "both windows"),
        (6, "exact expiration"),
    ] {
        let pick = |rows: &[(usize, u32, u32, bool, Duration, u32)]| {
            rows.iter()
                .copied()
                .filter(|(i, _, _, two, t, _)| match id {
                    1 => *i == 0,
                    2 => *i == 1,
                    4 => *two,
                    _ => t.subsec_nanos() == 0,
                })
                .collect::<Vec<_>>()
        };
        report::compare(
            &format!("T16.{id:03}"),
            "static_window::moving_limit",
            "sim",
            label,
            pick(&reference),
            pick(&measured),
        );
    }
    let test = "static_window::safe_migration";
    let warm = || {
        (0..2)
            .map(|_| [Outcome::Warming(ns), Outcome::Allowed])
            .collect::<Vec<_>>()
    };
    report::compare(
        "T16.003",
        test,
        "sim",
        "replacement after full spend",
        warm(),
        restarted,
    );
    let m = scale.max_senders.max(2);
    let invalid = Quota::StaticWindow {
        windows: vec![(m - 1, s(1))],
        max_senders: m,
        headroom_bps: 0,
    };
    report::compare(
        "T16.005",
        test,
        "sim",
        "L=M-1",
        true,
        Window::new(&invalid, s(0), m).is_err(),
    );
    report::compare(
        "T16.007",
        test,
        "sim",
        "migrate minimum to M after drain",
        warm(),
        migrated,
    );
    report::compare(
        "T16.008",
        test,
        "sim",
        "extra sender during replacement latches closed",
        (0..2)
            .map(|_| [Outcome::SenderBoundViolated, Outcome::SenderBoundViolated])
            .collect::<Vec<_>>(),
        stopped,
    );
    assert_eq!(reference, measured);
}
