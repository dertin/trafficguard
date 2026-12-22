#![cfg(feature = "keyed-cluster")]
use std::{
    sync::{
        Barrier,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    time::Duration,
};
use traffic_guard::cluster::{fingerprint, owner::*};

fn key(subject: Subject<'_>) -> Pseudonym {
    IdentityKey::new(&[55; 32])
        .unwrap()
        .pseudonym(&Context {
            environment: "lab",
            cluster: "orders",
            direction: 1,
            policy: "read",
            issuer: "issuer",
            subject,
        })
        .unwrap()
}
fn counter(limit: usize, max: usize) -> Counter {
    Counter::new(
        limit,
        Duration::from_secs(1),
        max,
        Duration::from_secs(1),
        1024 * 1024,
    )
    .unwrap()
}
#[test]
fn canonical_identity() {
    let window = counter(1, 6);
    let mut grants = Vec::new();
    for subject in [
        Subject::TenantUser("a", "bc"),
        Subject::TenantUser("ab", "c"),
        Subject::TenantUser("A", "42"),
        Subject::TenantUser("B", "42"),
        Subject::ApiKeyId("id-1"),
        Subject::ApiKeyId("id-2"),
    ] {
        grants.push(window.decide(key(subject), Duration::ZERO) == Decision::Allow);
    }
    let rotated = key(Subject::ApiKeyId("id-1"));
    report::compare(
        "T25.043",
        "owner::canonical_identity",
        "owner",
        "length-prefixed tuples",
        &[true, true][..],
        &grants[..2],
    );
    report::compare(
        "T25.045",
        "owner::canonical_identity",
        "owner",
        "same subject, distinct tenants",
        &[true, true][..],
        &grants[2..4],
    );
    report::compare(
        "T25.044",
        "owner::canonical_identity",
        "owner",
        "two logical IDs and rotated credential",
        (
            &[true, true][..],
            Decision::Exhausted(Duration::from_secs(1)),
        ),
        (&grants[4..], window.decide(rotated, Duration::ZERO)),
    );
    let extra = key(Subject::ClientId("new"));
    assert_eq!(
        window.decide(extra, Duration::from_millis(999)),
        Decision::Unavailable
    );
    assert_eq!(
        window.decide(rotated, Duration::from_millis(999)),
        Decision::Exhausted(Duration::from_millis(1))
    );
    assert_eq!(
        window.decide(extra, Duration::from_secs(1)),
        Decision::Allow
    );
}
#[test]
fn rendezvous_assignment() {
    let mut members: Vec<_> = (0..8)
        .map(|i| fingerprint(format!("pod-{i}").as_bytes()))
        .collect();
    let new = fingerprint(b"joining");
    let mut moved = 0;
    let mut stable = 0;
    let mut removed = 0;
    for i in 0..1000 {
        let k = key(Subject::Tenant(&i.to_string()));
        let owner = responsible(k, &members).unwrap();
        members.rotate_left(1);
        assert_eq!(responsible(k, &members).unwrap(), owner);
        stable += usize::from(responsible(k, &members).unwrap() == owner);
        members.push(new);
        let next = responsible(k, &members).unwrap();
        assert!(next == owner || next == new);
        moved += usize::from(next == new);
        members.pop();
        assert_eq!(responsible(k, &members).unwrap(), owner);
        let remaining = &members[1..];
        if owner != members[0] {
            assert_eq!(responsible(k, remaining).unwrap(), owner);
        } else {
            removed += usize::from(responsible(k, remaining).unwrap() != owner);
        }
    }
    report::compare(
        "T25.047",
        "owner::rendezvous_assignment",
        "owner",
        "permutation stable",
        1000,
        stable,
    );
    report::compare(
        "T25.048",
        "owner::rendezvous_assignment",
        "owner",
        &format!("moved to added {moved}, from removed {removed}"),
        (true, true),
        (moved > 0 && moved < 1000, removed > 0 && removed < 1000),
    );
}
#[test]
fn shared_window() {
    let scale = std::env::var_os("SCALE").unwrap_or_else(|| "tests/fixtures/scale.toml".into());
    let table: toml::Table = toml::from_str(&std::fs::read_to_string(scale).unwrap()).unwrap();
    let k = key(Subject::TenantUser("A", "42"));
    let pods = table["pods"].as_array().unwrap();
    assert!(!pods.is_empty());
    let mut batches: [Vec<_>; 3] = Default::default();
    for size in pods {
        let n = usize::try_from(size.as_integer().unwrap()).unwrap();
        assert!((1..=32).contains(&n));
        let members: Vec<_> = (0..n)
            .map(|i| fingerprint(format!("pod-{i}").as_bytes()))
            .collect();
        let tables: Vec<_> = (0..n).map(|_| counter(10, 100)).collect();
        let handler = AtomicUsize::new(0);
        let reject = AtomicUsize::new(0);
        for (batch, (stamp, expected)) in [(0, 10), (999, 0), (1000, 10)].into_iter().enumerate() {
            let denied_before = reject.load(SeqCst);
            let before = handler.load(SeqCst);
            let barrier = Barrier::new(4 * n);
            std::thread::scope(|scope| {
                for worker in 0..4 * n {
                    let (barrier, tables, members, handler, reject) =
                        (&barrier, &tables, &members, &handler, &reject);
                    scope.spawn(move || {
                        let mut view = members.clone();
                        view.rotate_left(worker / 4);
                        barrier.wait();
                        for _ in (worker..100).step_by(4 * n) {
                            let owner = responsible(k, &view).unwrap();
                            let slot = members.iter().position(|id| *id == owner).unwrap();
                            match tables[slot].decide(k, Duration::from_millis(stamp)) {
                                Decision::Allow => {
                                    handler.fetch_add(1, SeqCst);
                                }
                                Decision::Exhausted(delay) => {
                                    assert_eq!(delay, Duration::from_millis(1000 - stamp % 1000));
                                    reject.fetch_add(1, SeqCst);
                                }
                                Decision::Unavailable => panic!("unavailable during stable view"),
                            }
                        }
                    });
                }
            });
            let count = handler.load(SeqCst) - before;
            eprintln!("N={n} t={stamp} allow={count} exhausted={}", 100 - count);
            batches[batch].push((n, count, reject.load(SeqCst) - denied_before));
            assert_eq!(count, expected);
        }
        assert_eq!((handler.load(SeqCst), reject.load(SeqCst)), (20, 280));
    }

    for (i, seen) in batches.into_iter().enumerate() {
        let allowed = if i == 1 { 0 } else { 10 };
        let expected = pods
            .iter()
            .map(|v| (v.as_integer().unwrap() as usize, allowed, 100 - allowed))
            .collect::<Vec<_>>();
        report::compare(
            &format!("T24.{:03}", i + 1),
            "owner::shared_window",
            "sim",
            &format!("pods, handlers and rejections at {} ms", [0, 999, 1000][i]),
            expected,
            seen,
        );
    }
}
#[path = "../scripts/observations.rs"]
mod report;
