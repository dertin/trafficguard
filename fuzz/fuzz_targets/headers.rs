#![no_main]
use std::time::{Duration, SystemTime};
use traffic_guard::outbound::http::{Hint, Pause, Receipt, quota};
libfuzzer_sys::fuzz_target!(|bytes: &[u8]| {
    let text = String::from_utf8_lossy(bytes);
    let r = Receipt {
        utc: SystemTime::UNIX_EPOCH.into(),
        monotonic: Duration::ZERO,
        horizon: Duration::from_secs(86400),
    };
    let mut pause = Pause::default();
    pause.apply(
        Duration::ZERO,
        Hint::Until(Duration::from_secs(10)),
        None,
        true,
    );
    let (hint, _) = r.retry_after(&[&text], Some(&text));
    pause.apply(Duration::ZERO, hint, None, true);
    assert!(pause.active(Duration::from_secs(9)).is_some());
    let _ = quota::Fields {
        policy: &[&text],
        remaining: &[&text],
        partition: &[],
        age: Duration::ZERO,
        trailer: false,
    }
    .samples(&["default"]);
    let _ = quota::problem("application/problem+json", bytes);
    assert_eq!(
        r.retry_after(&["20"], None).0,
        Hint::Until(Duration::from_secs(20))
    );
});
