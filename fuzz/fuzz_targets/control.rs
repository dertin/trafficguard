#![no_main]
use std::{net::IpAddr, time::Duration};
use traffic_guard::cluster::*;
fn addr(i: u8) -> IpAddr {
    [127, 0, 0, i].into()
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
libfuzzer_sys::fuzz_target!(|bytes: &[u8]| {
    let tx = sender();
    let mut rx = sender();
    rx.local = addr(2);
    let valid = tx.encode(rx.local, &data()).unwrap();
    let decode = |input: &[u8]| rx.decode(tx.local, input, Duration::ZERO, 10000);
    let _ = decode(bytes);
    let mut changed = valid.clone();
    for (dst, src) in changed.iter_mut().zip(bytes) {
        *dst ^= *src;
    }
    if changed != valid {
        assert!(decode(&changed).is_err());
    }
    assert_eq!(decode(&valid).unwrap(), data());
});
