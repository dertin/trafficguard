//! Optional synthetic lab timing. No peer addresses or identity keys are exported.
use super::{Control, Error, Id, Snapshot, fingerprint};
use std::time::{SystemTime, UNIX_EPOCH};

const LIMIT: usize = 16384;
#[derive(Default)]
pub(super) struct Timing {
    active: bool,
    events: Vec<[u64; 6]>,
}

impl Timing {
    pub(super) fn packet(&mut self, kind: u64, sample: &Snapshot) {
        if !self.active {
            return;
        }
        let remaining = sample.records.iter().map(|r| r.pause_ms).max().unwrap_or(0);
        self.record(kind, sample.session, sample.sequence, remaining.into(), 0);
    }

    pub(super) fn record(
        &mut self,
        kind: u64,
        session: Id,
        seq: u64,
        remaining: u64,
        in_flight: u64,
    ) {
        if !self.active || self.events.len() > LIMIT {
            return;
        }
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_micros() as u64;
        let source = u64::from_be_bytes(fingerprint(&session)[..8].try_into().unwrap());
        self.events
            .push([kind, at, source, seq, remaining, in_flight]);
    }
}

impl Control {
    /// Drain the previous trace and optionally begin another. Each row is
    /// [event (0 local, 1 publish, 2 receive), UNIX us, session digest,
    /// sequence, pause ms, in-flight at local publication]. Fail on overflow.
    #[doc(hidden)]
    pub fn lab_timing(&self, active: bool) -> Result<Vec<[u64; 6]>, Error> {
        let mut state = self.shared.lock().map_err(|_| Error::Io)?;
        let timing = &mut state.timing;
        timing.active = active;
        let rows = std::mem::take(&mut timing.events);
        if rows.len() > LIMIT {
            return Err(Error::Capacity);
        }
        Ok(rows)
    }
}
