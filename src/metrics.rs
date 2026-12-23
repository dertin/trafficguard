//! Non-cumulative histogram bins. Exporters can accumulate the bins without
//! ever receiving an identity, URL, header, or request body.
use std::time::Duration;

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Latency {
    pub bins: [u64; 12],
}
impl Latency {
    pub const UPPER_US: [u64; 11] = [
        10, 50, 100, 500, 1000, 5000, 15000, 50000, 100000, 500000, 1000000,
    ];
    pub(crate) fn record(&mut self, d: Duration) {
        let index = Self::UPPER_US.partition_point(|us| Duration::from_micros(*us) < d);
        self.bins[index] = self.bins[index].saturating_add(1);
    }
}
