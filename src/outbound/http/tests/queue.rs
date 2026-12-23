use super::{Call, Client, Config, Error, ORIGIN, OutboundPolicy, Quota, deadline};
use crate::outbound::{Phase, Signer};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::task::{Context, Waker};
use std::time::Duration;
use tokio::time::Instant;

#[derive(Default)]
struct Signatures(AtomicUsize);

impl Signer for Signatures {
    fn authorize(&self, _: u8, _: &Call<'_>) -> Result<String, Error> {
        self.0.fetch_add(1, Relaxed);
        Ok("fixture".to_owned())
    }
}

fn local_queue(adaptive: bool, rate: u32) -> Client {
    let policy = OutboundPolicy::new("test", ORIGIN)
        .adaptive_queue(adaptive)
        .max_in_flight(1)
        .shared_quota("a", Quota::local_per_second(rate))
        .get("a", "read", "/orders/{id}");
    let config = Config::builder().outbound(policy).build().unwrap();
    Client::new(config, None).unwrap()
}

#[tokio::test(start_paused = true)]
async fn forecast_rejects_before_signing_and_cancellation_frees_capacity() {
    // Hold the first real confirmation before transport, still using network capacity.
    // Credit is available at 0, 100, 200, 300 and 400 ms, never at the deadline.
    let client = local_queue(true, 10);
    client.0.suspend_dispatch.store(true, Relaxed);
    let signatures = Signatures::default();
    let send = || {
        let mut call = Call::new("read", "/orders/1");
        call.signer = Some(&signatures);
        Box::pin(client.execute(call, deadline()))
    };
    let mut cx = Context::from_waker(Waker::noop());
    let mut waiting: Vec<_> = (0..5).map(|_| send()).collect();
    for f in &mut waiting {
        assert!(f.as_mut().poll(&mut cx).is_pending());
    }
    let failure = send().await.unwrap_err();
    assert_eq!(failure.kind, Error::QuotaDeferred);
    assert_eq!(failure.phase, Phase::Quota);
    assert_eq!(failure.attempts_sent, 0);
    assert_eq!(signatures.0.load(Relaxed), 5);
    let s = client.snapshot().unwrap();
    assert_eq!(
        (s.outstanding, s.metrics.offered, s.metrics.confirmed),
        (5, 6, 1)
    );
    drop(waiting.remove(2));
    let mut replacement = send();
    assert!(replacement.as_mut().poll(&mut cx).is_pending());
    assert_eq!(signatures.0.load(Relaxed), 6);
    drop((replacement, waiting));
    assert_eq!(client.snapshot().unwrap().outstanding, 0);
    assert!(client.shutdown(Duration::ZERO).await);
}

#[tokio::test(start_paused = true)]
async fn forecast_respects_deadlines_live_restriction_and_fixed_mode() {
    for adaptive in [true, false] {
        let client = local_queue(adaptive, 100);
        client.0.suspend_dispatch.store(true, Relaxed);
        let send = |end| Box::pin(client.execute(Call::new("read", "/orders/1"), end));
        let mut cx = Context::from_waker(Waker::noop());
        let mut active = send(deadline());
        assert!(active.as_mut().poll(&mut cx).is_pending());
        let mut head = send(deadline());
        assert!(head.as_mut().poll(&mut cx).is_pending());
        let mut short = send(Instant::now() + Duration::from_millis(20));
        let result = short.as_mut().poll(&mut cx);
        if adaptive {
            assert!(
                matches!(result, std::task::Poll::Ready(Err(f)) if f.kind == Error::QuotaDeferred)
            );
        } else {
            assert!(result.is_pending());
        }
        drop(short);
        let mut second = send(deadline());
        assert!(second.as_mut().poll(&mut cx).is_pending());
        client
            .restrict("a", Quota::local_per_second(1), false)
            .unwrap();
        let mut third = send(deadline());
        let result = third.as_mut().poll(&mut cx);
        if adaptive {
            assert!(
                matches!(result, std::task::Poll::Ready(Err(f)) if f.kind == Error::QuotaDeferred)
            );
        } else {
            assert!(result.is_pending());
        }
        drop((active, head, second, third));
        let s = client.snapshot().unwrap();
        assert_eq!((s.outstanding, s.metrics.confirmed), (0, 1));
    }
}

#[cfg(feature = "cluster")]
#[test]
fn peer_forecast_uses_fractional_shares_and_rounds_down() {
    use crate::outbound::peer_slots;
    let window = Duration::from_millis(500);
    assert_eq!(peer_slots(300_000, window, 35), 52);
    assert_eq!(peer_slots(112_500, window, 35), 19);
    assert_eq!(peer_slots(112_500, window, 100), 56);
    assert_eq!(peer_slots(1, window, 35), 1);
    assert_eq!(peer_slots(0, window, 35), 1);
    assert_eq!(peer_slots(300_000, Duration::from_millis(100), 35), 10);
}

#[cfg(all(
    feature = "cluster",
    feature = "retry",
    feature = "config-toml",
    feature = "breaker",
    feature = "quota-headers"
))]
#[tokio::test(start_paused = true)]
async fn peer_forecast_preserves_turn_budget_and_hard_capacity() {
    use crate::{ConfigError, Credentials, cluster::Guard};
    let input = include_str!("../../../../examples/fixtures/distributed.toml").replace(
        "orders-egress.apps.svc.cluster.local.",
        "control.loopback.invalid.",
    );
    let config = |settings: &str| {
        let text = input
            .replace(
                "max_in_flight = 32",
                &format!("max_in_flight = 32\n{settings}"),
            )
            .replace(
                "udp_port = 7946",
                &format!("udp_port = {}", crate::cluster::test_port()),
            );
        Config::from_toml_with_credentials(&text, |_| {
            Credentials::new("pod-1".into(), [127, 0, 0, 1].into(), vec![17; 32]).ok()
        })
    };
    for invalid in [0, 101] {
        assert_eq!(
            config(&format!("peer_queue_percent = {invalid}")),
            Err(ConfigError::Invalid("peer_queue_percent"))
        );
    }
    // Initial degraded share is 90/s for 500 ms. Hold the turn to avoid I/O.
    for (settings, limit) in [
        ("", 15),
        ("peer_queue_percent = 50", 22),
        ("adaptive_queue = false", 96),
    ] {
        let guard = Guard::start(config(settings).unwrap(), 7).await.unwrap();
        let client = guard.outbound.as_ref().unwrap();
        let group = &client.0.groups["partner_a"];
        let turn = group.turn.try_acquire().unwrap();
        let signatures = Signatures::default();
        let read = || {
            let mut call = Call::new("read_order", "/orders/1");
            call.signer = Some(&signatures);
            call
        };
        let mut cx = Context::from_waker(Waker::noop());
        let mut waiting: Vec<_> = (0..limit)
            .map(|_| Box::pin(client.execute(read(), deadline())))
            .collect();
        for f in &mut waiting {
            assert!(f.as_mut().poll(&mut cx).is_pending());
        }
        let full = client.execute(read(), deadline()).await.unwrap_err();
        assert_eq!((full.kind, full.attempts_sent), (Error::QueueFull, 0));
        assert_eq!(signatures.0.load(Relaxed), limit);
        let snapshot = client.snapshot().unwrap();
        assert_eq!(snapshot.outstanding, limit);
        assert_eq!(snapshot.metrics.offered, limit as u64 + 1);
        assert_eq!(snapshot.metrics.confirmed, 0);
        assert_eq!(snapshot.scopes["partner_a"].retry_credit, 10_000);
        drop(waiting.pop());
        if limit < 96 {
            // A short caller deadline tightens the estimate even before the group fills.
            let short = client
                .execute(read(), Instant::now() + Duration::from_millis(20))
                .await
                .unwrap_err();
            assert_eq!(short.kind, Error::QueueFull);
        }
        let mut next = Box::pin(client.execute(read(), deadline()));
        assert!(next.as_mut().poll(&mut cx).is_pending());
        if limit < 96 {
            let immediate = client.try_execute(read(), deadline()).await.unwrap_err();
            assert_eq!(immediate.phase, Phase::Turn);
            let mut post =
                std::pin::pin!(client.execute(Call::new("create_order", "/orders"), deadline()));
            assert!(post.as_mut().poll(&mut cx).is_pending());
            client.disable_retries().unwrap();
            let mut extra = std::pin::pin!(client.execute(read(), deadline()));
            assert!(extra.as_mut().poll(&mut cx).is_pending());
        }
        drop((next, turn));
        drop(waiting);
        assert_eq!(client.snapshot().unwrap().outstanding, 0);
        assert!(guard.shutdown(Duration::ZERO).await);
    }
}
