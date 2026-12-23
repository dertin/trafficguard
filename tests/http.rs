#![cfg(feature = "outbound")]
#[path = "../scripts/observations.rs"]
mod report;
use std::time::Duration;
use traffic_guard::outbound::http::{Hint, Pause, Receipt};
fn receipt() -> Receipt {
    Receipt {
        utc: time::macros::datetime!(1994-11-06 08:49:37 UTC),
        monotonic: Duration::from_secs(100),
        horizon: Duration::from_secs(86400),
    }
}
#[test]
fn respect_server_time() {
    let r = receipt();
    let s = Duration::from_secs;
    let test = "http::respect_server_time";
    for (id, text, date, expected) in [
        ("T03.001", " 10\t", None, 110),
        ("T03.002", "Sun, 06 Nov 1994 08:49:47 GMT", None, 110),
        ("T03.004", "Sun Nov  6 08:49:47 1994", None, 110),
        (
            "T03.005",
            "Sun, 06 Nov 1994 08:49:47 GMT",
            Some("Sun, 06 Nov 1994 08:49:27 GMT"),
            120,
        ),
        ("T03.006", "Sun, 06 Nov 1994 08:49:36 GMT", None, 100),
        ("T03.008", "0", None, 100),
    ] {
        let (hint, discrepant) = r.retry_after(&[text], date);
        let mut pause = Pause::default();
        pause.apply(r.monotonic, hint, None, true);
        report::compare(
            id,
            test,
            "outbound",
            text,
            (
                Hint::Until(s(expected)),
                date.is_some(),
                expected > 100,
                None,
            ),
            (
                hint,
                discrepant,
                pause
                    .active((s(expected) - Duration::from_nanos(1)).max(r.monotonic))
                    .is_some(),
                pause.active(s(expected)),
            ),
        );
        pause.apply(r.monotonic, Hint::Until(s(130)), None, false);
        pause.apply(r.monotonic, hint, None, true);
        assert_eq!(pause.active(s(129)), Some(Hint::Until(s(130))));
    }
    let frozen = r.retry_after(&["10"], None).0;
    let mut shifted = r;
    shifted.utc += time::Duration::days(1);
    report::compare(
        "T03.007",
        test,
        "outbound",
        "UTC advanced by one day",
        Hint::Until(shifted.monotonic + s(10)),
        frozen,
    );
    let boundary = Receipt {
        utc: time::macros::datetime!(2000-01-01 00:00 UTC),
        horizon: Duration::MAX,
        ..r
    };
    report::compare(
        "T03.003",
        test,
        "outbound",
        "RFC 850 at and just after 50 years",
        [
            Hint::Until(s(110)),
            Hint::Until(s(1577923200 + 100)),
            Hint::Until(s(100)),
        ],
        [
            r.retry_after(&["Sunday, 06-Nov-94 08:49:47 GMT"], None).0,
            boundary
                .retry_after(&["Saturday, 01-Jan-50 00:00:00 GMT"], None)
                .0,
            boundary
                .retry_after(&["Sunday, 01-Jan-50 00:00:01 GMT"], None)
                .0,
        ],
    );
}
#[test]
fn invalid_retry_hints() {
    let r = receipt();
    let test = "http::invalid_retry_hints";
    for (id, lines) in [
        ("T03.009", &["1", "2"][..]),
        ("T03.010", &["1.5"]),
        ("T03.011", &["-1"]),
        ("", &["+1"]),
        ("T03.012", &["10s"]),
        ("", &[""]),
        ("T03.013", &[]),
    ] {
        let hint = r.retry_after(lines, None).0;
        assert_eq!(
            hint,
            if lines.is_empty() {
                Hint::Missing
            } else {
                Hint::Invalid
            }
        );
        let mut pause = Pause::default();
        pause.apply(r.monotonic, hint, None, true);
        if !id.is_empty() {
            report::compare(
                id,
                test,
                "outbound",
                "invalid or missing 429 fallback boundary",
                (Some(Hint::Until(Duration::from_secs(101))), None),
                (
                    pause.active(r.monotonic),
                    pause.active(Duration::from_secs(101)),
                ),
            );
        }
        pause.apply(r.monotonic + Duration::from_millis(250), hint, None, true);
        assert_eq!(
            pause.active(r.monotonic),
            Some(Hint::Until(Duration::from_secs(101)))
        );
    }
    for (id, text) in [("T03.015", "86401"), ("T03.014", "18446744073709551616")] {
        let hint = r.retry_after(&[text], None).0;
        assert_eq!(hint, Hint::TooLong);
        let mut pause = Pause::default();
        pause.apply(r.monotonic, hint, None, true);
        report::compare(
            id,
            test,
            "outbound",
            "manual review required, other group clear",
            (Some(Hint::TooLong), None),
            (
                pause.active(Duration::MAX),
                Pause::default().active(r.monotonic),
            ),
        );
        assert_eq!(Pause::default().active(r.monotonic), None);
    }
}
#[cfg(feature = "quota-headers")]
#[test]
fn trust_structured_quota() {
    use traffic_guard::outbound::http::quota::{Discard, Fields};
    let known = ["burst", "daily"];
    let base = Fields {
        policy: &["burst;q=100;w=60, \"daily\";q=1000;w=86400"],
        remaining: &["\"BURST\";a=20;w=4;unknown=\"x,y\"", "daily;a=600;w=60"],
        partition: &[],
        age: Duration::ZERO,
        trailer: false,
    };
    let test = "http::trust_structured_quota";
    let samples = base.samples(&known).unwrap();
    report::compare(
        "T03.016",
        test,
        "quota",
        "multi policy list",
        2,
        samples.len(),
    );
    report::compare(
        "T03.017",
        test,
        "quota",
        "two field lines",
        vec![20, 600],
        samples.iter().map(|x| x.available).collect(),
    );
    report::compare(
        "T03.018",
        test,
        "quota",
        "token and quoted strings normalized",
        vec!["burst", "daily"],
        samples.iter().map(|x| x.policy.as_str()).collect(),
    );
    let plain = Fields {
        remaining: &["burst;a=20;w=4", "daily;a=600;w=60"],
        ..base
    }
    .samples(&known)
    .unwrap();
    report::compare(
        "T03.024",
        test,
        "quota",
        "quoted unknown parameter ignored",
        plain,
        samples,
    );
    let check = |id: &str, fields: Fields<'_>, why: Discard| {
        report::compare(
            id,
            test,
            "quota",
            "discard without any sample",
            Err(why),
            fields.samples(&known),
        );
    };
    for (id, value, why) in [
        ("T03.020", "burst;a=10;w=3;pk=:YWJj:", Discard::Partition),
        ("T03.021", "burst;a=10;w=3;c=2", Discard::Cost),
        ("T03.025", "burst;a=1;w=0", Discard::Window),
        ("T03.026", "burst;a=-1;w=1", Discard::Syntax),
        ("T03.030", "burst;a=\"", Discard::Syntax),
    ] {
        check(
            id,
            Fields {
                remaining: &[value],
                ..base
            },
            why,
        );
    }
    assert_eq!(
        Fields {
            remaining: &["burst;a=1;w=1, \"BURST\";a=2;w=1"],
            ..base
        }
        .samples(&known),
        Err(Discard::Duplicate)
    );
    for (id, unit) in [
        ("T03.022", "content-bytes"),
        ("T03.023", "concurrent-requests"),
    ] {
        let field = format!("burst;q=10;qu=\"{unit}\"");
        check(
            id,
            Fields {
                policy: &[&field],
                ..base
            },
            Discard::Units,
        );
    }
    check(
        "T03.028",
        Fields {
            age: Duration::from_secs(30),
            ..base
        },
        Discard::Stale,
    );
    check(
        "T03.019",
        Fields {
            partition: &["burst;user"],
            ..base
        },
        Discard::Partition,
    );
    check(
        "T03.027",
        Fields {
            trailer: true,
            ..base
        },
        Discard::Trailer,
    );
    report::compare(
        "T03.029",
        test,
        "quota",
        "bytes and item caps",
        [Err(Discard::Size), Err(Discard::Size)],
        [
            Fields {
                remaining: &[&"x".repeat(8193)],
                ..base
            }
            .samples(&known),
            Fields {
                remaining: &["x;a=0;w=1"; 17],
                ..base
            }
            .samples(&known),
        ],
    );
}

#[cfg(feature = "quota-headers")]
#[test]
fn resolve_quota_conflicts() {
    use traffic_guard::outbound::http::{
        Circuit, Scope, classify,
        quota::{Feedback, Problem, Sample, problem},
    };
    let r = receipt();
    let s = Duration::from_secs;
    let m = 8.try_into().unwrap();
    let sample = |available, window| Sample {
        available,
        window: s(window),
        policy: "burst".into(),
    };
    let test = "http::resolve_quota_conflicts";
    let mut old = Vec::new();
    for (id, wait, reset) in [("T03.031", 3, 60), ("T03.032", 30, 5)] {
        let mut state = Feedback::default();
        let hint = Hint::Until(s(100 + wait));
        state.observe(r, hint, true, &[sample(0, reset)], m);
        report::compare(
            id,
            test,
            "quota",
            "Retry-After wins over reset",
            Some(hint),
            state.pause.active(s(100)),
        );
        state.observe(r, Hint::Until(s(101)), true, &[], m);
        old.push(state.pause.active(s(100)));
    }
    report::compare(
        "T03.035",
        test,
        "quota",
        "late response cannot shorten pauses",
        vec![Some(Hint::Until(s(103))), Some(Hint::Until(s(130)))],
        old,
    );
    let mut state = Feedback::default();
    state.observe(r, Hint::Missing, false, &[sample(0, 8)], m);
    report::compare(
        "T03.033",
        test,
        "quota",
        "success with no remaining credit",
        Some(Hint::Until(s(108))),
        state.pause.active(s(100)),
    );
    state.observe(
        r,
        Hint::Missing,
        false,
        &[sample(20, 4), sample(600, 60)],
        m,
    );
    report::compare(
        "T03.034",
        test,
        "quota",
        "success with two concurrent ceilings and M=8",
        [Some(5000), Some(10000), None],
        [100, 104, 160].map(|t| state.milli_rps(s(t))),
    );
    assert_eq!(state.milli_rps(s(104)), Some(10000));
    assert_eq!(state.milli_rps(s(160)), None);
    let mime = "application/problem+json";
    for (name, expected) in [
        ("quota-exceeded", Problem::Exceeded),
        ("temporary-reduced-capacity", Problem::Reduced),
        ("abnormal-usage-detected", Problem::Abnormal),
    ] {
        let json = format!(
            r#"{{"type":"https://iana.org/assignments/http-problem-types#{name}","status":429}}"#
        );
        let observed = problem(mime, json.as_bytes());
        assert_eq!(observed.as_ref(), Some(&expected));
        let abnormal = observed == Some(Problem::Abnormal);
        assert!(!classify(400, false, Hint::Missing, abnormal).candidate);
        assert_eq!(
            classify(429, false, Hint::Missing, abnormal).candidate,
            !abnormal
        );
    }
    assert_eq!(problem(mime, b"{"), None);
    assert_eq!(
        classify(503, false, Hint::Until(s(101)), false).scope,
        Scope::Destination
    );
    assert_eq!(
        classify(429, false, Hint::Missing, false).circuit,
        Circuit::Neutral
    );
    assert_eq!(
        classify(403, false, Hint::Missing, false).scope,
        Scope::None
    );
    assert_eq!(
        classify(403, true, Hint::Missing, false).scope,
        Scope::Group
    );
}

#[cfg(feature = "legacy-headers")]
#[test]
fn provider_profiles() {
    use traffic_guard::outbound::http::legacy::{Profile, Unit, exhausted_reset};
    let r = receipt();
    let expected = Hint::Until(Duration::from_secs(110));
    let test = "http::provider_profiles";
    for (id, profile) in [
        ("T03.041", Profile::Draft09("\"burst\";r=0;t=10")),
        (
            "T03.042",
            Profile::Draft07("limit=100, remaining=0, reset=10"),
        ),
    ] {
        report::compare(
            id,
            test,
            "legacy",
            "draft reset",
            expected,
            exhausted_reset(r, profile),
        );
    }
    let mut multi = Vec::new();
    for (id, unit, reset) in [
        ("T03.044", Unit::Delta, "10"),
        ("T03.045", Unit::UnixSeconds, "784111787"),
        ("T03.046", Unit::UnixMillis, "784111787000"),
        ("T03.047", Unit::HttpDate, "Sun, 06 Nov 1994 08:49:47 GMT"),
    ] {
        let read = |limits| {
            exhausted_reset(
                r,
                Profile::Triplet {
                    unit,
                    limits,
                    remaining: "0",
                    reset,
                },
            )
        };
        report::compare(
            id,
            test,
            "legacy",
            "explicit reset unit",
            expected,
            read("100"),
        );
        multi.push(read("100, 100;w=60, 1000;w=86400"));
    }
    report::compare(
        "T03.043",
        test,
        "legacy",
        "multiple policies across units",
        vec![expected; 4],
        multi,
    );
    assert_eq!(
        exhausted_reset(
            r,
            Profile::Triplet {
                unit: Unit::Delta,
                limits: "100",
                remaining: "0",
                reset: "784111787"
            }
        ),
        Hint::TooLong
    );
    assert_eq!(
        exhausted_reset(r, Profile::Draft09("burst;a=0;w=10")),
        Hint::Invalid
    );
}

#[cfg(feature = "quota-headers")]
#[test]
fn retain_concurrent_ceilings() {
    use traffic_guard::outbound::http::quota::{Feedback, Sample};
    let s = Duration::from_secs;
    let add = |f: &mut Feedback, rate: u64, seconds: u64| {
        f.observe(
            receipt(),
            Hint::Missing,
            false,
            &[Sample {
                available: rate * seconds,
                window: s(seconds),
                policy: "burst".into(),
            }],
            1.try_into().unwrap(),
        )
    };
    let mut f = Feedback::default();
    for (r, w) in [(1, 1), (2, 10), (5, 3)] {
        add(&mut f, r, w);
    }
    let read = |f: &Feedback| [100, 101, 102, 109, 110].map(|time| f.milli_rps(s(time)));
    let before = read(&f);
    report::compare(
        "T35.001",
        "feedback::overlapping_caps",
        "quota",
        "1@1s 2@10s 5@3s",
        [Some(1000), Some(2000), Some(2000), Some(2000), None],
        before,
    );
    add(&mut f, 2, 10);
    report::compare(
        "T35.004",
        "feedback::overlapping_caps",
        "quota",
        "same expiry repeated",
        before,
        read(&f),
    );
    report::compare(
        "T35.005",
        "feedback::overlapping_caps",
        "quota",
        "expiry without renewal",
        None,
        f.current(s(110)),
    );
    assert_eq!(f.current(s(100)), Some((1000, s(101))));
    assert_eq!(f.current(s(102)), Some((2000, s(110))));
    assert_eq!(f.current(s(110)), None);
    assert_eq!(f.merges, 0);
    let mut f = Feedback::default();
    for i in 1..=20 {
        add(&mut f, i, i);
    }
    report::compare(
        "T35.002",
        "feedback::overlapping_caps",
        "quota",
        "20 non-dominated samples in 16 slots, unlimited model upper bound",
        (4, true),
        (
            f.merges,
            (0..20).all(|i| f.milli_rps(s(100 + i)).unwrap() <= (i + 1) * 1000),
        ),
    );
    for i in 0..20 {
        assert!(f.milli_rps(s(100 + i)).unwrap() <= (i + 1) * 1000);
    }
    assert_eq!(f.milli_rps(s(120)), None);
}
