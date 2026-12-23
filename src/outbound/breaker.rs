use super::{Error, http::Circuit};
use failsafe::{Instrument, StateMachine, backoff, failure_policy};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

#[derive(Default)]
struct Signals {
    generation: AtomicU64,
    probing: AtomicBool,
}
struct Events(Arc<Signals>);
impl Events {
    fn transition(&self, probing: bool) {
        self.0.probing.store(probing, Relaxed);
        self.0.generation.fetch_add(1, Relaxed);
    }
}
impl Instrument for Events {
    fn on_call_rejected(&self) {}
    fn on_open(&self) {
        self.transition(false)
    }
    fn on_half_open(&self) {
        self.transition(true)
    }
    fn on_closed(&self) {
        self.transition(false)
    }
}
pub(super) struct Breaker {
    machine: StateMachine<failure_policy::ConsecutiveFailures<backoff::Constant>, Events>,
    signals: Arc<Signals>,
    probe: Arc<Semaphore>,
}
pub(super) struct Ticket {
    generation: u64,
    _probe: Option<OwnedSemaphorePermit>,
}
impl Breaker {
    pub fn new((count, open): (u32, Duration)) -> Result<Self, Error> {
        if std::time::Instant::now().checked_add(open).is_none() {
            return Err(Error::InvalidConfig);
        }
        let signals = Arc::new(Signals::default());
        let machine = failsafe::Config::new()
            .failure_policy(failure_policy::consecutive_failures(
                count,
                backoff::constant(open),
            ))
            .instrument(Events(signals.clone()))
            .build();
        Ok(Self {
            machine,
            signals,
            probe: Arc::new(Semaphore::new(1)),
        })
    }
    // Both methods run under the destination state lock. Instrument callbacks
    // only publish signals synchronously and never acquire that lock.
    pub fn permit(&self) -> Result<Ticket, Error> {
        if !self.machine.is_call_permitted() {
            return Err(Error::CircuitOpen);
        }
        let probe = if self.signals.probing.load(Relaxed) {
            Some(
                self.probe
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| Error::CircuitOpen)?,
            )
        } else {
            None
        };
        Ok(Ticket {
            generation: self.signals.generation.load(Relaxed),
            _probe: probe,
        })
    }
    pub fn report(&self, ticket: Ticket, effect: Circuit) {
        if ticket.generation != self.signals.generation.load(Relaxed) {
            return;
        }
        match effect {
            Circuit::Healthy => self.machine.on_success(),
            Circuit::Failure => self.machine.on_error(),
            Circuit::Neutral => {}
        }
    }
}
