#![cfg(feature = "cluster")]
use std::{net::IpAddr, time::Duration};
use traffic_guard::{Credentials, PeerConfig, cluster::*};
#[path = "../scripts/observations.rs"]
mod report;
fn addr(i: u8) -> IpAddr {
    [127, 0, 0, i].into()
}
fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}
fn key() -> Key {
    Key::new(7, &[17; 32]).unwrap()
}
fn sender() -> Channel {
    Channel {
        cluster: fingerprint(b"lab"),
        local: addr(1),
        keys: Keys::new(key()),
        skew_ms: 500,
    }
}
fn data() -> Snapshot {
    Snapshot {
        uid: fingerprint(b"pod-a"),
        session: [5; 16],
        sequence: 1,
        utc_ms: 10000,
        view: [0; 16],
        records: vec![Record {
            id: policy_id(2, "read"),
            policy: fingerprint(b"v1"),
            direction: 2,
            demand: 1000,
            suspended: false,
            pause_ms: 500,
            ceiling: 0,
            valid_ms: 0,
            generation: 0,
        }],
    }
}
fn config() -> PeerConfig {
    PeerConfig {
        cluster_id: "lab".into(),
        dns_name: "lab.example.".into(),
        confirmation_dns_name: None,
        udp_port: 7946,
        max_senders: 10,
        min_expected: 2,
        tick_ms: 100,
        dns_refresh_ms: 500,
        peer_stale_ms: 400,
        stable_ms: 800,
        dns_stale_ms: 2000,
        max_clock_skew_ms: 500,
        credentials: Some(Credentials::new("pod-b".into(), addr(2), vec![17; 32]).unwrap()),
    }
}
fn receiver() -> Membership {
    let mut m = Membership::new(config(), [2; 16], 7).unwrap();
    m.discover([addr(1), addr(2), addr(2)], ms(0)).unwrap();
    m
}
#[test]
fn reject_untrusted_snapshots() {
    let s = sender();
    let mut m = receiver();
    let mut msg = data();
    let valid = s.encode(addr(2), &msg).unwrap();
    assert_eq!(valid, include_bytes!("../docs/fixtures/control-v1.bin"));
    let mut bad = valid.clone();
    bad[154] ^= 1;
    let wrong = s.encode(addr(3), &msg).unwrap();
    let mut extra = valid.clone();
    extra.push(0);
    m.register(&msg.records).unwrap();
    let test = "cluster::reject_untrusted_snapshots";
    let record = msg.records[0].clone();
    for (i, reason, bytes, origin, utc, expected) in [
        (1, "signature", &bad[..], 1, 10000, Error::Authentication),
        (10, "destination", &wrong, 1, 10000, Error::Origin),
        (7, "extra byte", &extra, 1, 10000, Error::Invalid),
        (6, "truncated", &valid[..239], 1, 10000, Error::Invalid),
        (
            8,
            "unknown version",
            include_bytes!("../docs/fixtures/control-v2.bin"),
            1,
            10000,
            Error::Invalid,
        ),
        (3, "outside membership", &valid, 3, 10000, Error::Origin),
        (9, "expired", &valid, 1, 10501, Error::Expired),
    ] {
        let view = m.view(ms(1));
        let outcome = m.receive(addr(origin), bytes, ms(1), utc);
        report::compare(
            &format!("T09.{i:03}"),
            test,
            "cluster",
            reason,
            (Err(expected), true, true, Ok(Restriction::Clear)),
            (
                outcome,
                m.sample(addr(1)).is_none(),
                view == m.view(ms(1)),
                m.restriction(&record, ms(1)),
            ),
        );
    }
    m.receive(addr(1), &valid, ms(2), 10000).unwrap();
    for (n, description, packet, t) in [
        (4, "duplicate", valid.clone(), 3),
        (
            5,
            "out of order",
            {
                let mut prior = data();
                prior.sequence = 2;
                s.encode(addr(2), &prior).unwrap()
            },
            5,
        ),
        (2, "retired session", valid.clone(), 7),
    ] {
        if n == 5 {
            msg.sequence = 3;
        }
        if n == 2 {
            msg.session = [6; 16];
            msg.sequence = 1;
        }
        if n != 4 {
            m.receive(addr(1), &s.encode(addr(2), &msg).unwrap(), ms(t - 1), 10000)
                .unwrap();
        }
        let before = m.restriction(&record, ms(t));
        let outcome = m.receive(addr(1), &packet, ms(t), 10000);
        report::compare(
            &format!("T09.{n:03}"),
            test,
            "cluster",
            description,
            (Err(Error::Replay), Some((&msg, ms(t - 1))), before),
            (outcome, m.sample(addr(1)), m.restriction(&record, ms(t))),
        );
    }
    msg.sequence += 1;
    m.receive(addr(1), &s.encode(addr(2), &msg).unwrap(), ms(8), 10000)
        .unwrap();
    msg.records.push(record);
    report::compare(
        "T09.011",
        test,
        "cluster",
        "duplicate policy ID at registration",
        Err(Error::Invalid),
        receiver().register(&msg.records),
    );
    assert_eq!(validate(&msg.records), Err(Error::Invalid));
}
#[test]
fn bounded_complete_updates() {
    let mut m = receiver();
    let s = sender();
    let mut msg = data();
    for i in 1..16 {
        let mut r = msg.records[0].clone();
        r.id = [i; 16];
        msg.records.push(r);
    }
    let mut full = s.encode(addr(2), &msg).unwrap();
    assert_eq!(full.len(), 1200);
    let mut rejected = 0;
    for end in 0..1200 {
        if m.receive(addr(1), &full[..end], ms(1), 10000).is_err() {
            rejected += 1;
        }
        assert!(m.sample(addr(1)).is_none());
    }
    report::compare(
        "T38.003",
        "cluster::bounded_complete_updates",
        "cluster",
        "all truncation points",
        1200,
        rejected,
    );
    full.push(0);
    assert_eq!(m.receive(addr(1), &full, ms(2), 10000), Err(Error::Invalid));
    assert!(m.sample(addr(1)).is_none());
    m.receive(addr(1), &full[..1200], ms(3), 10000).unwrap();
    assert_eq!(m.sample(addr(1)).unwrap().0.records.len(), 16);
    msg.records.push(data().records.remove(0));
    report::compare(
        "T38.004",
        "cluster::bounded_complete_updates",
        "cluster",
        "1200 bytes accepted, 1201 rejected, no paging",
        (1201, 16, Err(Error::Capacity)),
        (
            full.len(),
            m.sample(addr(1)).unwrap().0.records.len(),
            s.encode(addr(2), &msg),
        ),
    );
}
#[test]
fn roll_transport_key() {
    let mut s = sender();
    let mut m = receiver();
    let mut msg = data();
    m.register(&msg.records).unwrap();
    let mut seen = vec![];
    let new = || Key::new(8, &[22; 32]).unwrap();
    for keys in [&mut s.keys, m.keys()] {
        keys.stage(new(), ms(100)).unwrap();
    }
    for i in 1..=4 {
        msg.sequence = i;
        msg.records[0].pause_ms = 501 - i as u32;
        if i == 2 {
            s.keys.promote(ms(i)).unwrap();
        }
        if i == 3 {
            m.keys().promote(ms(i)).unwrap();
        }
        if i == 4 {
            m.keys().retire();
        }
        m.receive(addr(1), &s.encode(addr(2), &msg).unwrap(), ms(i), 10000)
            .unwrap();
        seen.push((
            m.sample(addr(1)).unwrap().0.sequence,
            m.restriction(&msg.records[0], ms(i)),
        ));
    }
    let test = "cluster::roll_transport_key";
    for (index, range, label) in [(12, 1..=2, "staged"), (13, 3..=4, "promoted")] {
        let reference = range
            .clone()
            .map(|i| (i, Ok(Restriction::Until(ms(501)))))
            .collect::<Vec<_>>();
        report::compare(
            &format!("T09.{index:03}"),
            test,
            "cluster",
            label,
            reference,
            seen.drain(..2).collect(),
        );
    }
    msg.sequence = 5;
    assert_eq!(
        m.receive(
            addr(1),
            &sender().encode(addr(2), &msg).unwrap(),
            ms(5),
            10000
        ),
        Err(Error::Authentication)
    );
    report::compare(
        "T09.014",
        test,
        "cluster",
        "old key rejected, pause intact",
        (4, Ok(Restriction::Until(ms(501))), Ok(Restriction::Clear)),
        (
            m.sample(addr(1)).unwrap().0.sequence,
            m.restriction(&msg.records[0], ms(500)),
            m.restriction(&msg.records[0], ms(501)),
        ),
    );
}
#[test]
fn membership_loss() {
    let mut m = receiver();
    let s = sender();
    let mut msg = data();
    msg.records[0].pause_ms = 5000;
    m.register(&msg.records).unwrap();
    for i in 0..=9 {
        msg.sequence = i + 1;
        msg.view = m.view(ms(i * 100));
        m.receive(
            addr(1),
            &s.encode(addr(2), &msg).unwrap(),
            ms(i * 100),
            10000,
        )
        .unwrap();
        assert_eq!(
            m.mode(ms(i * 100)),
            match i {
                0 => Mode::Degraded,
                9 => Mode::Healthy,
                _ => Mode::WarmingUp,
            }
        );
    }
    assert_eq!(m.mode(ms(1299)), Mode::Healthy);
    assert_ne!(m.view(ms(1299)), [0; 16]);
    assert_eq!(m.view(ms(1300)), [0; 16]);
    assert_eq!(m.limit(ms(1300), 30, 900, 900), 30);
    assert_eq!(m.limit(ms(2099), 30, 900, 900), 30);
    assert_eq!(m.limit(ms(2100), 30, 900, 900), 90);
    assert_eq!(m.targets(ms(2100)).count(), 0);
    assert!(m.discover([], ms(2200)).is_err());
    m.force_static(true);
    report::compare(
        "T38.007",
        "cluster::safe_degradation",
        "cluster",
        "forced static after loss, rate and preserved pause",
        (90, Ok(Restriction::Until(ms(5900)))),
        (
            m.limit(ms(2200), 700, 900, 900),
            m.restriction(&msg.records[0], ms(2200)),
        ),
    );
    assert_eq!(
        m.discover((1..=11).map(addr), ms(2300)),
        Err(Error::Capacity)
    );
    assert_eq!(m.mode(ms(2300)), Mode::UnsafeTopology);
    m.force_static(true);
    report::compare(
        "T38.008",
        "cluster::safe_degradation",
        "cluster",
        "unsafe even with forced static",
        (Mode::UnsafeTopology, 0),
        (m.mode(ms(2300)), m.limit(ms(2300), 90, 900, 900)),
    );
}

fn split_windows(min_expected: u32, left: usize, confirm: bool) -> [u32; 5] {
    use std::num::NonZeroU32;
    use traffic_guard::{
        credit::{Admission, Credit},
        fleet::allocate,
    };
    let mut nodes: Vec<_> = (1..=4)
        .map(|i| {
            let mut cfg = config();
            cfg.min_expected = min_expected;
            cfg.confirmation_dns_name = confirm.then(|| "reference.example.".into());
            cfg.credentials =
                Some(Credentials::new(format!("pod-{i}"), addr(i), vec![17; 32]).unwrap());
            Membership::new(cfg, [i; 16], 7).unwrap()
        })
        .collect();
    let mut rates = [0; 4];
    let mut buckets: Vec<_> = (0..4)
        .map(|_| Credit::new(0, ms(1000), 1, ms(0), false).unwrap())
        .collect();
    let mut windows = [0u32; 5];
    for t in 0..500u64 {
        let phase = t as usize / 100;
        let now = ms(t * 100);
        let split = phase == 1;
        for (i, node) in nodes.iter_mut().enumerate() {
            node.discover_with_confirmation(
                (0..4)
                    .filter(|j| !split || (i < left) == (*j < left))
                    .map(|j| addr(j as u8 + 1)),
                (1..=4).rev().map(addr),
                now,
            )
            .unwrap();
        }
        let mut packets = Vec::new();
        for (i, node) in nodes.iter().enumerate() {
            let index = i as u8 + 1;
            let mut channel = sender();
            channel.local = addr(index);
            let mut msg = data();
            msg.uid = fingerprint(format!("pod-{index}").as_bytes());
            msg.session = [index; 16];
            msg.sequence = t + 1;
            msg.utc_ms = t * 100;
            msg.view = node.view(now);
            msg.records[0].pause_ms = 0;
            for target in node.targets(now) {
                for j in 0..4 {
                    if target != addr(j + 1) {
                        continue;
                    }
                    if (phase == 3 && i / 2 != usize::from(j / 2))
                        || (phase == 4 && index == 1 && j == 1)
                    {
                        continue;
                    }
                    packets.push((j, channel.local, channel.encode(target, &msg).unwrap()));
                }
            }
        }
        for (j, from, bytes) in packets {
            nodes[j as usize]
                .receive(from, &bytes, now, t * 100)
                .unwrap();
        }
        for (i, node) in nodes.iter_mut().enumerate() {
            let n = node.targets(now).count() + 1;
            let target = allocate(&vec![1000; n], 900000, 16, 1000).unwrap()[0].milli_rps / 1000;
            rates[i] = node.limit(now, rates[i], target, 900);
            buckets[i].resize(now, rates[i], NonZeroU32::MIN);
            if t % 100 >= 90 {
                if phase < 3 && n >= min_expected as usize && !(confirm && split) {
                    assert_eq!(node.mode(now), Mode::Healthy);
                } else {
                    assert_eq!(node.mode(now), Mode::Degraded);
                    assert!(rates[i] <= 90);
                }
            }
            let mut instant = now;
            while instant < now + ms(100) {
                match buckets[i].admit(instant) {
                    Admission::Allowed => {
                        if t % 100 >= 90 {
                            windows[phase] += 1;
                        }
                        assert_ne!(buckets[i].admit(instant), Admission::Allowed);
                    }
                    Admission::Wait(delay) => instant += delay,
                    Admission::Suspended => break,
                }
            }
        }
    }
    windows
}

#[test]
fn dns_confirmation() {
    for left in [1, 2, 3] {
        let windows = split_windows(2, left, true);
        assert!((896..=900).contains(&windows[0]));
        assert!((356..=360).contains(&windows[1]));
        assert!((896..=900).contains(&windows[2]));
    }

    for invalid in ["LAB.EXAMPLE.", "", "relative", "invalid..example."] {
        let mut cfg = config();
        cfg.confirmation_dns_name = Some(invalid.into());
        assert!(Membership::new(cfg, [2; 16], 7).is_err());
    }
    let mut cfg = config();
    cfg.min_expected = 1;
    cfg.confirmation_dns_name = Some("reference.example.".into());
    let mut m = Membership::new(cfg, [2; 16], 7).unwrap();
    m.discover([addr(2)], ms(0)).unwrap();
    assert_eq!(m.mode(ms(0)), Mode::Degraded);
    m.discover_with_confirmation([addr(2)], [addr(2), addr(2)], ms(1))
        .unwrap();
    assert_eq!(m.mode(ms(1)), Mode::WarmingUp);
    assert_eq!(m.mode(ms(801)), Mode::Healthy);
    m.discover_with_confirmation([addr(2)], [addr(3)], ms(802))
        .unwrap();
    assert_eq!(m.mode(ms(802)), Mode::Degraded);
    assert_eq!(m.targets(ms(802)).count(), 0);
    m.discover_with_confirmation([addr(2)], [addr(2)], ms(803))
        .unwrap();
    assert_eq!(m.mode(ms(803)), Mode::WarmingUp);
    assert_eq!(
        m.discover_with_confirmation([addr(2)], (1..=11).map(addr), ms(804)),
        Err(Error::Capacity)
    );
    assert_eq!(m.mode(ms(804)), Mode::UnsafeTopology);
    // An incomplete lookup cannot clear a known excess of senders.
    let _ = m.discover([addr(2)], ms(805));
    assert_eq!(m.mode(ms(805)), Mode::UnsafeTopology);
    m.discover_with_confirmation([addr(2)], [addr(2)], ms(806))
        .unwrap();
    assert_eq!(m.mode(ms(806)), Mode::WarmingUp);
    assert_eq!(
        m.discover_with_confirmation((1..=6).map(addr), (6..=11).map(addr), ms(807)),
        Err(Error::Capacity)
    );
    assert_eq!(m.mode(ms(807)), Mode::UnsafeTopology);
}

#[test]
fn split_view() {
    // A fixed four-member deployment must not spend a second quota
    // even when a three-member subset still has a majority.
    for left in [1, 2, 3] {
        let fixed = split_windows(4, left, false);
        assert!((896..=900).contains(&fixed[0]));
        assert!((356..=360).contains(&fixed[1]));
        assert!((896..=900).contains(&fixed[2]));
    }
    let windows = split_windows(2, 2, false);
    eprintln!("one-second admissions normal/split/rejoined/symmetric/asymmetric {windows:?}");
    assert!((896..=900).contains(&windows[0]));
    assert!((1796..=1800).contains(&windows[1]));
    assert!((896..=900).contains(&windows[2]));
    assert!(windows[3] <= 360 && windows[4] <= 360);
    report::compare(
        "T10.015",
        "sim::split_view",
        "sim",
        &format!("normal/split/rejoined/symmetric/asymmetric {windows:?}"),
        [true, true, true],
        [
            (896..=900).contains(&windows[0]),
            (1796..=1800).contains(&windows[1]),
            (896..=900).contains(&windows[2]),
        ],
    );
}

#[test]
fn pause_survives_rotation_and_replacement() {
    let mut m = receiver();
    let mut s = sender();
    let mut msg = data();
    let first = msg.records[0].clone();
    // A replacement at the same address cannot inherit the previous view.
    assert_eq!(m.view(ms(0)), [0; 16]);
    m.register(&msg.records).unwrap();
    m.receive(addr(1), &s.encode(addr(2), &msg).unwrap(), ms(100), 10000)
        .unwrap();
    let previous = m.view(ms(100));
    assert_ne!(previous, [0; 16]);
    for keys in [&mut s.keys, m.keys()] {
        keys.stage(Key::new(8, &[22; 32]).unwrap(), ms(1000))
            .unwrap();
        keys.promote(ms(110)).unwrap();
        keys.retire();
    }
    msg.session = [9; 16];
    msg.uid = fingerprint(b"new-pod");
    msg.records[0].pause_ms = 0;
    m.receive(addr(1), &s.encode(addr(2), &msg).unwrap(), ms(120), 10020)
        .unwrap();
    let replacement = m.view(ms(120));
    assert_ne!(replacement, previous);
    assert_ne!(replacement, [0; 16]);
    m.discover([addr(2)], ms(200)).unwrap();
    let alone = m.view(ms(200));
    assert_ne!(alone, replacement);
    assert_ne!(alone, [0; 16]);
    assert_eq!(
        m.restriction(&first, ms(599)),
        Ok(Restriction::Until(ms(600)))
    );
    assert_eq!(m.restriction(&first, ms(600)), Ok(Restriction::Clear));
    m.discover([addr(1), addr(2)], ms(1500)).unwrap();
    assert_eq!(m.view(ms(1500)), [0; 16]);
    for i in 1..=10 {
        let now = ms(1500 + 100 * i);
        msg.sequence += 1;
        msg.view = m.view(now);
        m.receive(addr(1), &s.encode(addr(2), &msg).unwrap(), now, 10000)
            .unwrap();
        if i < 10 {
            assert_ne!(m.mode(now), Mode::Healthy);
        } else {
            assert_eq!(m.mode(now), Mode::Healthy);
        }
    }
}

#[test]
fn direction_isolation_and_review() {
    let mut m = receiver();
    let s = sender();
    let mut msg = data();
    let output = msg.records[0].clone();
    let mut input = output.clone();
    input.id = policy_id(1, "read");
    input.direction = 1;
    input.pause_ms = 0;
    msg.records.push(input.clone());
    m.register(&msg.records).unwrap();
    for (i, changed) in [1, 0, 1].into_iter().enumerate() {
        msg.sequence = i as u64 + 1;
        msg.records = vec![output.clone(), input.clone()];
        msg.records[changed].policy = fingerprint(b"other");
        msg.records[changed].pause_ms = 9000;
        msg.records[0].suspended = true;
        m.receive(
            addr(1),
            &s.encode(addr(2), &msg).unwrap(),
            ms(i as u64),
            10000,
        )
        .unwrap();
        assert_eq!(m.restriction(&input, ms(5)), Ok(Restriction::Clear));
        assert_eq!(
            m.restriction(&output, ms(86400001)),
            Ok(Restriction::Review)
        );
    }
    msg.records[0].suspended = false;
    msg.records[0].pause_ms = 0;
    for generation in [0, 1] {
        msg.sequence += 1;
        msg.records[0].generation = generation;
        m.receive(
            addr(1),
            &s.encode(addr(2), &msg).unwrap(),
            ms(1000 + generation),
            10000,
        )
        .unwrap();
        assert_eq!(
            m.restriction(&output, ms(2000)),
            Ok(if generation == 0 {
                Restriction::Review
            } else {
                Restriction::Clear
            })
        );
    }
}

/// Two real codecs and virtual time. The last valid peer and DNS observations
/// are known exactly, so a late degradation cannot hide behind polling jitter.
#[test]
fn detection_and_recovery() {
    for (case, reason) in [
        (1, "empty DNS"),
        (2, "stale DNS"),
        (3, "absent peer"),
        (4, "lost datagrams"),
        (5, "symmetric partition"),
        (6, "asymmetric partition"),
        (7, "IP reused"),
    ] {
        let mut nodes = [receiver(), {
            let mut cfg = config();
            cfg.credentials =
                Some(Credentials::new("pod-a".into(), addr(1), vec![17; 32]).unwrap());
            let mut node = Membership::new(cfg, [5; 16], 7).unwrap();
            node.discover([addr(1), addr(2)], ms(0)).unwrap();
            node
        }];
        let mut channels = [sender(), sender()];
        channels[1].local = addr(2);
        let mut record = data().records.remove(0);
        record.pause_ms = 10000;
        for node in &mut nodes {
            node.register(std::slice::from_ref(&record)).unwrap();
        }
        let mut detected = None;
        let mut restored = None;
        let mut old_packet = vec![];
        let mut peak = 0;
        let mut previous = 30;
        for tick in 0..=80u64 {
            let t = tick * 100;
            let now = ms(t);
            let broken = (20..50).contains(&tick);
            if case == 7 && tick == 20 {
                // Replace the sender itself: its local view must use the same
                // new UID and session that it advertises on the wire.
                let mut cfg = config();
                cfg.credentials =
                    Some(Credentials::new("replacement".into(), addr(1), vec![17; 32]).unwrap());
                nodes[1] = Membership::new(cfg, [8; 16], 7).unwrap();
                nodes[1].register(std::slice::from_ref(&record)).unwrap();
            }
            for (i, node) in nodes.iter_mut().enumerate() {
                match (case, broken, i) {
                    (1, true, 0) => assert!(node.discover([], now).is_err()),
                    (2, true, 0) => {}
                    (3, true, 0) => node.discover([addr(2)], now).unwrap(),
                    _ => node.discover([addr(1), addr(2)], now).unwrap(),
                }
            }
            let views = [nodes[0].view(now), nodes[1].view(now)];
            for i in 0..2 {
                let target = addr(2 - i as u8);
                let from = channels[i].local;
                let mut packet = data();
                packet.uid = fingerprint(if i == 0 { b"pod-a" } else { b"pod-b" });
                packet.session = if i == 0 { [5; 16] } else { [2; 16] };
                if case == 7 && i == 0 && tick >= 20 {
                    packet.uid = fingerprint(b"replacement");
                    packet.session = [8; 16];
                }
                packet.sequence = tick + 1;
                packet.utc_ms = t;
                packet.view = views[1 - i];
                packet.records[0].pause_ms = if tick == 19 { 10000 } else { 0 };
                let bytes = channels[i].encode(target, &packet).unwrap();
                if i == 0 && tick == 19 {
                    old_packet = bytes.clone();
                }
                let drop = broken
                    && (case == 5 || case == 6 && i == 0 || case == 4 && i == 0 && tick % 10 != 9);
                if !drop && nodes[i].targets(now).any(|a| a == from) {
                    nodes[i].receive(from, &bytes, now, t).unwrap();
                }
                if i == 0 && tick == 20 && case == 7 {
                    assert_eq!(
                        nodes[0].receive(from, &old_packet, now, t),
                        Err(Error::Replay)
                    );
                }
            }
            let mode = nodes[0].mode(now);
            if tick == 19 {
                assert_eq!(mode, Mode::Healthy);
            }
            if tick >= 20 {
                assert_eq!(
                    nodes[0].restriction(&record, now),
                    Ok(Restriction::Until(ms(11900)))
                );
                if mode != Mode::Healthy {
                    let start = *detected.get_or_insert(t);
                    let rate = nodes[0].limit(now, previous, 450, 900);
                    if t < start + 800 {
                        assert!(rate <= previous);
                    }
                    previous = rate;
                    peak = peak.max(rate);
                } else if tick >= 50 {
                    restored.get_or_insert(t);
                }
            }
        }
        let latest = match case {
            2 => 3900,
            4..=6 => 2500,
            _ => 2000,
        };
        if case == 2 || case == 6 {
            report::compare(
                if case == 2 { "T38.006" } else { "T38.005" },
                "cluster::safe_degradation",
                "cluster",
                &format!("{reason}, peak {peak}, restore {restored:?}"),
                (true, true, true, Mode::Healthy),
                (
                    detected.is_some_and(|t| t <= latest),
                    peak <= 90,
                    restored.is_some_and(|t| t <= 6000),
                    nodes[0].mode(ms(8000)),
                ),
            );
        }
        report::compare(
            &format!("T10.{case:03}"),
            "sim::membership_loss",
            "sim",
            &format!("{reason}: detected {detected:?} restored {restored:?} peak {peak}"),
            [true; 4],
            [
                detected.is_some_and(|t| t <= latest),
                restored.is_some_and(|t| t <= 6000),
                peak <= 90,
                nodes[0].mode(ms(8000)) == Mode::Healthy,
            ],
        );
    }
}
