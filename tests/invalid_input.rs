#![cfg(all(feature = "inbound", feature = "config-toml", feature = "cluster"))]
#[path = "../scripts/observations.rs"]
mod report;
use std::time::Duration;
fn evidence(id: &str, actual: ConfigError, expected: ConfigError) {
    // The no-outbound profile owns only the missing-feature observation.
    if cfg!(feature = "outbound") != (id == "T22.009") {
        report::compare(
            id,
            "config::invalid_input",
            "config",
            "failed reload, generation and debt preserved",
            expected,
            actual,
        );
    } else {
        assert_eq!(expected, actual);
    }
}
use traffic_guard::inbound::{Decision, InboundHandle};
use traffic_guard::{Config, ConfigError, InboundPolicy, Quota};
const TEXT: &str = include_str!("../examples/fixtures/inbound.toml");

// Each failed replacement must preserve both generation and existing debt.
fn rejected(load: impl FnOnce() -> Result<Config, ConfigError>) -> ConfigError {
    let handle =
        InboundHandle::with_clock(Config::from_toml_str(TEXT).unwrap(), || Duration::ZERO).unwrap();
    for _ in 0..10 {
        assert_eq!(handle.check("orders_read"), Decision::Allow)
    }
    let result = load().and_then(|cfg| handle.reload(cfg)).unwrap_err();
    assert_eq!(handle.generation(), Some(1));
    assert_eq!(
        handle.check("orders_read"),
        Decision::Reject {
            policy: "orders_read",
            retry_after: Duration::from_millis(10)
        }
    );
    assert!(!format!("{result:?} {result}").contains("secret-marker"));
    result
}
fn from_disk(bytes: Option<&[u8]>) -> ConfigError {
    let dir = std::env::temp_dir().join(format!(
        "tg-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("input");
    if let Some(data) = bytes {
        std::fs::write(&path, data).unwrap()
    }
    let error = rejected(|| Config::from_toml_file(&path));
    if bytes.is_some() {
        std::fs::remove_file(path).unwrap()
    }
    std::fs::remove_dir(dir).unwrap();
    error
}
#[test]
fn t22_005() {
    evidence(
        "T22.005",
        from_disk(None),
        ConfigError::Io(std::io::ErrorKind::NotFound),
    )
}
#[test]
fn t22_006() {
    let error = rejected(|| Config::from_toml_str(&format!("{TEXT}burst = 99\n")));
    let located = matches!(error, ConfigError::Syntax(Some(_)));
    if cfg!(feature = "outbound") {
        report::compare(
            "T22.006",
            "config::invalid_input",
            "config",
            "syntax location",
            true,
            located,
        );
    }
    assert!(located);
}
#[test]
fn t22_007() {
    evidence(
        "T22.007",
        from_disk(Some(b"abc\xff")),
        ConfigError::Syntax(Some(3)),
    )
}
#[test]
fn t22_008() {
    let error = rejected(|| Config::from_toml_str(&format!("{TEXT}typo = 'secret-marker'\n")));
    let located = matches!(error, ConfigError::Syntax(Some(_)));
    if cfg!(feature = "outbound") {
        report::compare(
            "T22.008",
            "config::invalid_input",
            "config",
            "syntax location",
            true,
            located,
        );
    }
    assert!(located);
}
#[test]
#[cfg(not(feature = "outbound"))]
fn t22_009() {
    evidence(
        "T22.009",
        rejected(|| Config::from_toml_str(include_str!("../examples/fixtures/outbound.toml"))),
        ConfigError::MissingFeature("outbound"),
    );
    assert_eq!(
        rejected(|| Config::builder()
            .outbound(traffic_guard::OutboundPolicy::new(
                "partner",
                "https://example.invalid"
            ))
            .build()),
        ConfigError::MissingFeature("outbound")
    );
}
fn rust_local(period: Duration, requests: u32) -> Result<Config, ConfigError> {
    Config::builder()
        .inbound(InboundPolicy::new("orders_read").quota(Quota::Local {
            period,
            requests,
            burst: 10,
        }))
        .build()
}
#[test]
fn t22_010() {
    evidence(
        "T22.010",
        rejected(|| {
            Config::from_toml_str(&TEXT.replace("seconds = 1", "seconds = 9223372036854775807"))
        }),
        ConfigError::Invalid("period"),
    );
    assert_eq!(
        rejected(|| rust_local(Duration::MAX, 100)),
        ConfigError::Invalid("period")
    )
}
#[test]
fn t22_011() {
    evidence(
        "T22.011",
        from_disk(Some(&vec![b' '; 1048577])),
        ConfigError::Invalid("document size"),
    )
}
#[test]
fn t22_012() {
    evidence(
        "T22.012",
        rejected(|| Config::from_toml_str(include_str!("../examples/fixtures/peer.toml"))),
        ConfigError::Invalid("cluster credentials"),
    );
    assert_eq!(
        traffic_guard::Credentials::new("pod".into(), "127.0.0.1".parse().unwrap(), vec![]),
        Err(ConfigError::Invalid("cluster key"))
    );
}
#[test]
fn t22_013() {
    evidence(
        "T22.013",
        rejected(|| Config::from_toml_str(&TEXT.replace("requests = 100", "requests = 0"))),
        ConfigError::Invalid("requests"),
    );
    assert_eq!(
        rejected(|| rust_local(Duration::from_secs(1), 0)),
        ConfigError::Invalid("requests")
    )
}
