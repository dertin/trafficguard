//! Opt-in diagnostics for the synthetic lab. No identity or credential data.
use super::Decision;
use crate::cluster::Id;
use std::{cell::Cell, future::Future, time::Duration};

#[derive(Clone, Copy)]
pub struct OwnerEvent {
    pub query: u128,
    pub elapsed: Duration,
    pub decision: Decision,
}

tokio::task_local! {
    pub(super) static QUERY: Cell<Option<Id>>;
}

/// Associate one lab check with the randomly generated protocol query.
/// This never supplies or replaces the protocol's random nonce.
pub async fn observed_query<F: Future>(check: F) -> (F::Output, Option<u128>) {
    QUERY
        .scope(Cell::new(None), async move {
            let result = check.await;
            (result, QUERY.with(Cell::get).map(u128::from_be_bytes))
        })
        .await
}
