use super::*;
use std::{
    future::{pending, ready},
    task::{Context, Waker},
};

fn addresses(last: u8) -> Vec<SocketAddr> {
    vec![([127, 0, 0, last], 0).into()]
}

fn poll_pending(future: &mut Resolving) {
    assert!(
        future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
}

#[tokio::test]
async fn grouping_is_per_transport_and_only_while_pending() {
    let first = Resolver::new("first", true);
    let second = Resolver::new("second", true);
    let leader = first.resolve_with(ready(Ok(addresses(1))));
    let joined = first.resolve_with(async { panic!("duplicate lookup") });
    assert_eq!(
        second
            .resolve_with(ready(Ok(addresses(2))))
            .await
            .unwrap()
            .collect::<Vec<_>>(),
        addresses(2)
    );
    assert_eq!(leader.await.unwrap().collect::<Vec<_>>(), addresses(1));
    // An existing waiter still owns the answer, but a later request must refresh.
    let next = first.resolve_with(ready(Ok(addresses(3))));
    assert_eq!(next.await.unwrap().collect::<Vec<_>>(), addresses(3));
    assert_eq!(joined.await.unwrap().collect::<Vec<_>>(), addresses(1));
    assert!(
        first
            .current
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .upgrade()
            .is_none()
    );
}

#[tokio::test]
async fn independent_lookups_do_not_share_results() {
    let resolver = Resolver::new("partner", false);
    let mut slow = resolver.resolve_with(pending());
    poll_pending(&mut slow);
    let fast = resolver.resolve_with(ready(Ok(addresses(2))));
    assert_eq!(fast.await.unwrap().collect::<Vec<_>>(), addresses(2));
}

#[tokio::test]
async fn cancellation_releases_the_initializer_but_not_other_waiters() {
    let resolver = Resolver::new("partner", true);
    let mut leader = resolver.resolve_with(pending());
    let mut cancelled = resolver.resolve_with(pending());
    let mut waiting = resolver.resolve_with(ready(Ok(addresses(1))));
    poll_pending(&mut leader);
    poll_pending(&mut cancelled);
    poll_pending(&mut waiting);
    drop(cancelled);
    poll_pending(&mut waiting);
    drop(leader);
    assert_eq!(waiting.await.unwrap().collect::<Vec<_>>(), addresses(1));
}

#[tokio::test(start_paused = true)]
async fn waiter_deadline_does_not_extend_or_cancel_the_lookup() {
    use tokio::time::{Duration, sleep, timeout};
    let resolver = Resolver::new("partner", true);
    let mut leader = resolver.resolve_with(async {
        sleep(Duration::from_millis(50)).await;
        Ok(addresses(1))
    });
    poll_pending(&mut leader);
    let waiter = resolver.resolve_with(async { panic!("duplicate lookup") });
    assert!(timeout(Duration::from_millis(10), waiter).await.is_err());
    assert_eq!(leader.await.unwrap().collect::<Vec<_>>(), addresses(1));
}

#[tokio::test]
async fn error_ends_the_group_without_an_implicit_retry() {
    let resolver = Resolver::new("partner", true);
    let leader = resolver.resolve_with(ready(Err(io::ErrorKind::NotFound.into())));
    let joined = resolver.resolve_with(async { panic!("unexpected retry") });
    assert!(leader.await.is_err());
    assert!(joined.await.is_err());
    assert_eq!(
        resolver
            .resolve_with(ready(Ok(addresses(2))))
            .await
            .unwrap()
            .collect::<Vec<_>>(),
        addresses(2)
    );
}
