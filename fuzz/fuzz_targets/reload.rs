#![no_main]
use std::time::Duration;
use traffic_guard::{
    Config, InboundPolicy, Quota,
    inbound::{Decision, InboundHandle},
};
libfuzzer_sys::fuzz_target!(|bytes: &[u8]| {
    let config = || {
        Config::builder()
            .inbound(InboundPolicy::new("orders").quota(Quota::local_per_second(1)))
            .build()
            .unwrap()
    };
    let guard = InboundHandle::with_clock(config(), || Duration::ZERO).unwrap();
    assert_eq!(guard.check("orders"), Decision::Allow);
    if let Ok(input) = std::str::from_utf8(bytes) {
        let outcome = Config::from_toml_str(input).and_then(|c| guard.reload(c));
        if outcome.is_err() {
            assert_eq!(guard.generation(), Some(1));
        }
    }
    assert!(matches!(guard.check("orders"), Decision::Reject { .. }));
    guard.reload(config()).unwrap();
});
