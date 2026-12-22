use std::time::Duration;
use traffic_guard::{Config, InboundPolicy, Quota, inbound::InboundHandle};

#[path = "../../scripts/observations.rs"]
pub mod report;

pub fn pair() -> InboundHandle {
    let mut config = Config::builder();
    for name in ["orders", "payments"] {
        config = config.inbound(InboundPolicy::new(name).quota(Quota::Local {
            requests: 10,
            period: Duration::from_secs(1),
            burst: 10,
        }));
    }
    InboundHandle::with_clock(config.build().unwrap(), || Duration::ZERO).unwrap()
}

pub fn shared(profile: &str, counts: [usize; 3]) {
    let start = if profile == "axum" { 1 } else { 5 };
    for (n, scenario) in [
        "shared state across clones",
        "four workers or tasks",
        "100 simultaneous connections",
    ]
    .iter()
    .enumerate()
    {
        report::compare(
            &format!("T18.{:03}", start + n),
            "middleware::quota_shared",
            profile,
            scenario,
            [10, 10, 80],
            counts,
        );
    }
}

pub fn duplicate(profile: &str, counts: [usize; 3]) {
    report::compare(
        if profile == "axum" {
            "T18.004"
        } else {
            "T18.008"
        },
        "middleware::duplicate_layer",
        profile,
        "double installation and distinct policy on resource",
        [10, 10, 10],
        counts,
    );
}

#[derive(Default)]
pub struct Burst {
    statuses: [usize; 4],
    problems: usize,
    retry: usize,
    cache: usize,
}
impl Burst {
    pub fn observe(&mut self, index: usize, status: u16) {
        let slot = usize::from(index >= 100) * 2 + usize::from(status == 429);
        assert!(matches!(status, 200 | 429));
        self.statuses[slot] += 1;
    }
    pub fn headers(&mut self, problem: bool, retry: bool, cache: bool) {
        self.problems += usize::from(problem);
        self.retry += usize::from(retry);
        self.cache += usize::from(cache);
    }
    pub fn finish(self, profile: &str, calls: usize) {
        let start = if profile == "axum" { 1 } else { 7 };
        let [a, b, c, d] = self.statuses;
        for (i, (label, expect, observed)) in [
            ("initial 100", [10, 90], [a, b]),
            ("two at 100 ms", [1, 1], [c, d]),
            ("body alarm and handler calls", [91, 11], [b + d, calls]),
            ("Problem Details checked", [91, 91], [self.problems, b + d]),
            ("Retry-After 1", [91, 91], [self.retry, b + d]),
            ("no-store", [91, 91], [self.cache, b + d]),
        ]
        .into_iter()
        .enumerate()
        {
            report::compare(
                &format!("T17.{:03}", i + start),
                "middleware::local_quota",
                profile,
                label,
                expect,
                observed,
            );
        }
    }
}

pub fn route(profile: &str, url: &str, method: &str, status: u16, guard: &InboundHandle) {
    let (number, expected) = match (method, url) {
        ("GET", "/api/orders") => (3, [200, 1, 1, 1]),
        ("GET", "/api/another") => (2, [200, 2, 2, 1]),
        ("GET", "/healthz") => (6, [200, 2, 2, 1]),
        ("OPTIONS", "/external") => (7, [405, 2, 2, 1]),
        ("GET", "/outside") => (8, [404, 3, 2, 1]),
        ("GET", "/external") => (9, [405, 4, 2, 1]),
        _ => panic!("unexpected route"),
    };
    let [global, group, endpoint] =
        ["global", "group", "endpoint"].map(|id| guard.metrics(id).unwrap().allowed);
    let offset = if profile == "axum" { 0 } else { 12 };
    report::compare(
        &format!("T19.{:03}", offset + number),
        "middleware::route_scope",
        profile,
        &format!("{method} {url} status and cumulative grants"),
        expected,
        [u64::from(status), global, group, endpoint],
    );
    if number == 9 {
        report::compare(
            &format!("T19.{:03}", offset + 1),
            "middleware::route_scope",
            profile,
            "global grants after six requests",
            4,
            global,
        );
    }
}
pub fn trusted(profile: &str, i: usize, status: u16, handle: &InboundHandle) {
    let user = handle.metrics("user").unwrap();
    let ip = handle.metrics("ip").unwrap();
    let (number, label, expected) = match i {
        0 => (4, "unauthenticated", [401, 0, 0, 0, 0]),
        1 => (5, "authenticated", [200, 1, 1, 0, 0]),
        2 => {
            assert_eq!(user.rejected, 1);
            return;
        }
        3 => (11, "direct peer", [200, 1, 1, 1, 1]),
        4 => (12, "spoofed forwarding headers", [429, 1, 1, 1, 1]),
        _ => unreachable!(),
    };
    let offset = if profile == "axum" { 0 } else { 12 };
    report::compare(
        &format!("T19.{:03}", offset + number),
        "middleware::trusted_identity",
        profile,
        label,
        expected,
        [
            u64::from(status),
            user.allowed,
            user.keys_active as u64,
            ip.allowed,
            ip.keys_active as u64,
        ],
    );
}
pub fn keys(
    profile: &str,
    key: Option<u8>,
    status: u16,
    calls: usize,
    m: traffic_guard::inbound::Metrics,
) {
    let (number, label, expected) = match (key, calls) {
        (None, _) => (5, "failed extractor", [503, 0, 0, 0]),
        (Some(1), 1) => {
            assert_eq!(m.keys_active, 1);
            return;
        }
        (Some(2), 3) => {
            assert_eq!((m.keys_active, m.allowed), (2, 3));
            return;
        }
        (Some(2), _) => (4, "A and B served", [200, 2, 2, 2]),
        (Some(3), 2) => (3, "C at capacity", [503, 2, 2, 2]),
        (Some(1), _) => (1, "A still in debt", [429, 2, 2, 2]),
        (Some(3), _) => (2, "C after refill and TTL", [200, 4, 4, 2]),
        _ => unreachable!(),
    };
    let offset = if profile == "axum" { 0 } else { 6 };
    let test = if number == 5 {
        "middleware::extractor_failure"
    } else {
        "middleware::bounded_keys"
    };
    report::compare(
        &format!("T20.{:03}", offset + number),
        test,
        profile,
        label,
        expected,
        [
            u64::from(status),
            calls as u64,
            m.allowed,
            m.keys_active as u64,
        ],
    );
}
