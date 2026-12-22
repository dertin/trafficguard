use super::*;
use std::sync::atomic::Ordering::Relaxed;
use std::task::{Context, Waker};

const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
fn pause(client: &Client, ms: u64) {
    let mut state = client.0.state.lock().unwrap();
    let now = client.0.start.elapsed();
    state.destination.apply(
        now,
        super::super::Hint::Until(now + Duration::from_millis(ms)),
        None,
        false,
    );
    drop(state);
    client.0.changes.send_modify(|v| *v += 1);
}
fn drained(c: &Client) {
    let s = c.snapshot().unwrap();
    assert_eq!(
        (s.outstanding, s.in_flight, s.metrics.pending_dispatch),
        (0, 0, 0)
    );
    assert_eq!(c.0.groups["a"].turn.available_permits(), 1);
    assert_eq!(c.0.network.available_permits(), 1);
    assert_eq!(c.0.process.available_permits(), c.0.limits.process);
}
#[tokio::test]
async fn cancel_in_flight() {
    let second = Server::start("second.invalid", b"").await;
    for (id, stage) in [
        ("T07.008", "turn"),
        ("T07.009", "quota"),
        ("T07.010", "network"),
        ("T07.014", "confirmed"),
    ] {
        let first = Server::start("first.invalid", OK).await;
        let c = configured(
            &first,
            &second,
            OutboundPolicy::new("test", ORIGIN)
                .max_in_flight(1)
                .shared_quota(
                    "a",
                    Quota::Local {
                        requests: 1,
                        period: Duration::from_secs(60),
                        burst: 1,
                    },
                )
                .shared_quota("b", Quota::local_per_second(100))
                .get("a", "read", "/orders/{id}")
                .get("b", "other", "/orders/{id}"),
        );
        let held = match stage {
            "turn" => Some(c.0.groups["a"].turn.clone().acquire_owned().await.unwrap()),
            "network" => Some(c.0.network.clone().acquire_owned().await.unwrap()),
            "quota" => {
                pause(&c, 40);
                None
            }
            _ => {
                c.0.suspend_dispatch.store(true, Relaxed);
                None
            }
        };
        let send = || c.execute(Call::new("read", "/orders/1"), deadline());
        let mut pending = Box::pin(send());
        assert!(
            pending
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        let spent = u64::from(stage == "confirmed");
        assert_eq!(c.snapshot().unwrap().metrics.confirmed, spent);
        drop(pending);
        drop(held);
        drained(&c);
        if spent == 1 {
            assert_eq!(send().await.unwrap_err().kind, Error::QuotaDeferred);
            assert_eq!(
                c.execute(Call::new("other", "/orders/2"), deadline())
                    .await
                    .unwrap()
                    .status,
                200
            );
        } else {
            assert_eq!(send().await.unwrap().status, 200);
        }
        drained(&c);
        let m = c.snapshot().unwrap().metrics;
        report::compare(
            id,
            "outbound::cancel_in_flight",
            "full",
            stage,
            (1 + spent, spent, 1, 1),
            (
                m.confirmed,
                m.confirmed_not_sent,
                m.transport_started,
                first.log.lock().unwrap().receipts.len(),
            ),
        );
    }
}

#[tokio::test]
async fn commit_revalidates_policy() {
    let second = Server::start("second.invalid", b"").await;
    for close in [false, true] {
        let mut results = vec![];
        for early in [true, false] {
            let first = Server::start("first.invalid", OK).await;
            let c = local(&first, &second);
            let held = c.0.network.clone().acquire_owned().await.unwrap();
            let mut send = Box::pin(c.execute(Call::new("read", "/orders/1"), deadline()));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(send.as_mut().poll(&mut cx).is_pending());
            drop(held);
            if !early {
                assert!(send.as_mut().poll(&mut cx).is_pending());
                assert_eq!(c.snapshot().unwrap().metrics.confirmed, 1);
            }
            if close {
                c.begin_drain(Duration::from_secs(1));
            } else {
                pause(&c, 5000);
            }
            let result = send.await;
            if early {
                assert_eq!(
                    result.unwrap_err().kind,
                    if close {
                        Error::ShuttingDown
                    } else {
                        Error::QuotaDeferred
                    }
                );
            } else {
                assert_eq!(result.unwrap().status, 200);
            }
            drained(&c);
            let m = c.snapshot().unwrap().metrics;
            results.push((
                m.confirmed,
                m.transport_started,
                first.log.lock().unwrap().receipts.len(),
            ));
        }
        report::compare(
            if close { "T33.002" } else { "T33.001" },
            "races::commit_revalidates_policy",
            "full",
            "before and after commit",
            vec![(0, 0, 0), (1, 1, 1)],
            results,
        );
    }
}

#[tokio::test]
async fn zero_grace_after_dispatch() {
    let first = Server::start("first.invalid", OK).await;
    let second = Server::start("second.invalid", b"").await;
    let c = local(&first, &second);
    let mut send = Box::pin(c.execute(Call::new("read", "/orders/1"), deadline()));
    assert!(
        send.as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert_eq!(c.snapshot().unwrap().metrics.transport_started, 1);
    c.close();
    let e = send.await.unwrap_err();
    assert_eq!(
        (e.kind, e.confirmed, e.attempts_sent),
        (Error::ShuttingDown, 1, 1)
    );
    drained(&c);
}

#[tokio::test]
async fn waiters_make_progress() {
    let second = Server::start("second.invalid", b"").await;
    for (id, scenario) in [
        ("T33.005", "head"),
        ("T33.006", "network"),
        ("T33.007", "registration"),
    ] {
        let mut results = vec![];
        for reverse in [false, true] {
            let first=Server::start("first.invalid",b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\n1NEXTHTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\n2").await;
            let c = local(&first, &second);
            let mut network = Some(c.0.network.clone().acquire_owned().await.unwrap());
            let request = || Box::pin(c.execute(Call::new("read", "/orders/1"), deadline()));
            let (mut head, mut a, mut b) = (request(), request(), request());
            let mut cx = Context::from_waker(Waker::noop());
            assert!(head.as_mut().poll(&mut cx).is_pending());
            if scenario == "head" && reverse {
                drop(network.take());
            }
            for f in [&mut a, &mut b] {
                assert!(f.as_mut().poll(&mut cx).is_pending());
            }
            drop(head);
            if scenario == "registration" {
                pause(&c, 15);
                c.0.suspend_wait.store(!reverse, Relaxed);
                assert!(a.as_mut().poll(&mut cx).is_pending());
                assert!(!c.0.suspend_wait.load(Relaxed));
            } else if scenario == "network" {
                assert!(a.as_mut().poll(&mut cx).is_pending());
                if reverse {
                    drop(network.take());
                }
            }
            let started = Instant::now();
            pause(&c, 40);
            drop(network);
            assert!(a.as_mut().poll(&mut cx).is_pending());
            assert_eq!(c.snapshot().unwrap().metrics.confirmed, 0);
            assert_eq!(c.0.network.available_permits(), 1);
            let (last, next) = tokio::join!(biased;b,a);
            assert_eq!(next.unwrap().body, "1");
            assert_eq!(last.unwrap().body, "2");
            drained(&c);
            let log = first.log.lock().unwrap();
            let m = c.snapshot().unwrap().metrics;
            results.push((
                log.receipts.len(),
                m.confirmed,
                m.transport_started,
                started.elapsed() >= Duration::from_millis(40),
                log.receipts[0].0 >= Duration::from_millis(40),
            ));
        }
        report::compare(
            id,
            "races::waiters_make_progress",
            "full",
            scenario,
            vec![(2, 2, 2, true, true); 2],
            results,
        );
    }
}

#[cfg(all(feature = "keyed-cluster", feature = "retry", feature = "inbound"))]
#[tokio::test]
async fn identity_validity() {
    use crate::cluster::{
        fingerprint,
        owner::{Pseudonym, responsible},
    };
    use tokio::time::{advance, pause, resume};
    let ms = Duration::from_millis;
    let second = Server::start("second.invalid", b"").await;
    let first = Server::start("first.invalid", OK).await;
    let (nodes, mut c, _, _, _) = identity_nodes(&first, &second, ms(15)).await;
    Arc::get_mut(&mut c.0)
        .unwrap()
        .groups
        .get_mut("scope")
        .unwrap()
        .admission = ms(505);
    tokio::time::sleep(ms(1600)).await;
    let peers = [fingerprint(b"pod-1"), fingerprint(b"pod-2")];
    let mut keys = (0..=255)
        .map(|i| Pseudonym::from_bytes([i; 32]))
        .filter(|k| responsible(*k, &peers).unwrap() == peers[1]);
    let metrics = || nodes[0].owner_metrics().unwrap().unwrap();
    for (id, delay) in [("T31.005", 500), ("T31.007", 200)] {
        let held = c.0.network.clone().acquire_owned().await.unwrap();
        let before = metrics();
        let key = keys.next().unwrap();
        pause();
        let mut call = Box::pin(c.execute(
            Call::new("read", "/orders/1").with_identity(key),
            deadline(),
        ));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(call.as_mut().poll(&mut cx).is_pending());
        assert_eq!(metrics().pending, 1);
        advance(ms(5)).await;
        let limit = Instant::now() + ms(1000);
        while metrics().pending > 0 {
            assert!(Instant::now() < limit);
            tokio::task::yield_now().await;
        }
        assert!(call.as_mut().poll(&mut cx).is_pending());
        assert_eq!(
            metrics().remote_latency.bins[5],
            before.remote_latency.bins[5] + 1
        );
        for _ in 0..9 {
            advance(ms(delay / 10)).await;
            c.0.changes.send_modify(|v| *v += 1);
            assert!(call.as_mut().poll(&mut cx).is_pending());
        }
        advance(ms(delay / 10)).await;
        drop(held);
        if delay == 500 {
            assert_eq!(call.await.unwrap_err().kind, Error::DeadlineExceeded);
            resume();
        } else {
            assert!(call.as_mut().poll(&mut cx).is_pending());
            assert_eq!(c.snapshot().unwrap().metrics.confirmed, 1);
            resume();
            assert_eq!(call.await.unwrap().status, 200);
        }
        let after = metrics();
        let s = c.snapshot().unwrap();
        let sent = u64::from(delay == 200);
        assert_eq!((s.outstanding, s.in_flight, after.pending), (0, 0, 0));
        report::compare(
            id,
            "outbound::identity_validity",
            "full",
            "5ms RPC, 15ms timeout, W=1s, 500ms remaining, nine wakeups",
            (1, 0, sent, sent, 1, sent as usize),
            (
                after.remote - before.remote,
                after.local - before.local,
                s.metrics.confirmed,
                s.metrics.transport_started,
                s.wasted_identity,
                first.log.lock().unwrap().receipts.len(),
            ),
        );
    }
}

#[cfg(all(feature = "keyed-cluster", feature = "retry", feature = "inbound"))]
#[tokio::test]
async fn generation_at_signature() {
    use crate::cluster::{Control, owner::Pseudonym};
    struct Sign<'a> {
        control: &'a Control,
        early: bool,
        calls: std::sync::atomic::AtomicUsize,
    }
    impl crate::outbound::Signer for Sign<'_> {
        fn authorize(&self, _: u8, _: &Call<'_>) -> Result<String, Error> {
            self.calls.fetch_add(1, Relaxed);
            if self.early {
                self.control.force_static(true).unwrap();
            }
            Ok("Bearer fixture".into())
        }
    }
    let second = Server::start("second.invalid", b"").await;
    let mut results = Vec::new();
    for early in [true, false] {
        let first = Server::start("first.invalid", OK).await;
        let (nodes, c, _, _, _) = identity_nodes(&first, &second, Duration::from_millis(100)).await;
        tokio::time::sleep(Duration::from_millis(1600)).await;
        let signer = Sign {
            control: &nodes[0].control,
            early,
            calls: Default::default(),
        };
        let mut read = Call::new("read", "/orders/1").with_identity(Pseudonym::from_bytes([1; 32]));
        read.signer = Some(&signer);
        let mut request = Box::pin(c.execute(read, deadline()));
        if early {
            assert!(matches!(
                request.await.unwrap_err().kind,
                Error::IdentityUnavailable { .. }
            ));
        } else {
            std::future::poll_fn(|cx| {
                assert!(request.as_mut().poll(cx).is_pending());
                if c.snapshot().unwrap().metrics.confirmed == 1 {
                    std::task::Poll::Ready(())
                } else {
                    std::task::Poll::Pending
                }
            })
            .await;
            nodes[0].control.force_static(true).unwrap();
            assert_eq!(request.await.unwrap().status, 200);
        }
        let owner = nodes[0].owner_metrics().unwrap().unwrap();
        let s = c.snapshot().unwrap();
        assert_eq!((s.in_flight, s.outstanding, owner.pending), (0, 0, 0));
        results.push((
            signer.calls.load(Relaxed),
            owner.remote + owner.local,
            s.metrics.confirmed,
            s.metrics.transport_started,
            first.log.lock().unwrap().receipts.len(),
        ));
    }
    report::compare(
        "T33.009",
        "races::commit_revalidates_policy",
        "full",
        "view change inside signer or after signed commit",
        vec![(1, 0, 0, 0, 0), (1, 1, 1, 1, 1)],
        results,
    );
}
