use backon::{BackoffBuilder, ConstantBuilder};
use std::time::Duration;

pub(super) fn delay(min: Duration, max: Duration, seed: Option<u64>) -> Duration {
    let builder = ConstantBuilder::default()
        .with_delay(min)
        .with_max_times(1)
        .with_jitter();
    let builder = match seed {
        Some(value) => builder.with_jitter_seed(value),
        None => builder,
    };
    builder
        .build()
        .next()
        .expect("one configured delay")
        .min(max)
}

#[cfg(test)]
mod report {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/scripts/observations.rs"
    ));
}
#[cfg(test)]
mod tests {
    use super::delay;
    use std::time::Duration;
    #[test]
    fn jitter_is_bounded_after_sampling() {
        let ms = Duration::from_millis;
        let values: Vec<_> = (0..64)
            .map(|seed| delay(ms(100), ms(120), Some(seed)))
            .collect();
        let repeated: Vec<_> = (0..64)
            .map(|seed| delay(ms(100), ms(120), Some(seed)))
            .collect();
        super::report::compare(
            "T36.001",
            "retry::respect_http_minimum",
            "retry",
            "seeded BackON delays",
            &values,
            &repeated,
        );
        let high = (0..64)
            .filter(|seed| delay(ms(100), ms(200), Some(*seed)) > ms(120))
            .count();
        super::report::compare(
            "T36.002",
            "retry::respect_http_minimum",
            "retry",
            "samples exceeding cap before clipping and maximum after",
            (true, Some(ms(120))),
            (high > 0, values.iter().max().copied()),
        );
        assert!(values.iter().all(|v| *v >= ms(100) && *v <= ms(120)));
        assert!(values.contains(&ms(120)));
        assert!(values.iter().any(|v| *v < ms(120)));
    }
}

pub(super) struct Episodes {
    delays: backon::ExponentialBackoff,
    healthy_since: Option<Duration>,
}
impl Default for Episodes {
    fn default() -> Self {
        Self {
            delays: backon::ExponentialBuilder::default()
                .with_min_delay(Duration::from_secs(1))
                .with_max_delay(Duration::from_secs(30))
                .with_factor(2.)
                .without_max_times()
                .build(),
            healthy_since: None,
        }
    }
}
impl Episodes {
    pub fn observe(
        &mut self,
        now: Duration,
        status: u16,
        unpaused_without_hint: bool,
    ) -> Option<Duration> {
        if status == 429 {
            self.healthy_since = None;
            if unpaused_without_hint {
                return self.delays.next();
            }
        } else if (200..300).contains(&status) {
            let since = *self.healthy_since.get_or_insert(now);
            if now.saturating_sub(since) >= Duration::from_secs(30) {
                *self = Self::default()
            }
        } else {
            self.healthy_since = None
        }
        None
    }
}
#[test]
fn quota_episode_reset() {
    let s = Duration::from_secs;
    let mut state = Episodes::default();
    let mut t = 0;
    let mut episodes = Vec::new();
    for expected in [1, 2, 4, 8, 16, 30, 30] {
        episodes.push(state.observe(s(t), 429, true).unwrap().as_secs());
        assert_eq!(state.observe(s(t), 429, false), None);
        t += expected;
    }
    report::compare(
        "T36.008",
        "retry::quota_episode_reset",
        "retry",
        "coalesced bursts",
        vec![1, 2, 4, 8, 16, 30, 30],
        episodes,
    );
    state.observe(s(t), 200, false);
    state.observe(s(t + 29), 200, false);
    let brief = state.observe(s(t + 29), 429, true);
    state.observe(s(t + 60), 200, false);
    state.observe(s(t + 90), 200, false);
    report::compare(
        "T36.009",
        "retry::quota_episode_reset",
        "retry",
        "29 and 30 seconds healthy",
        (Some(s(30)), Some(s(1))),
        (brief, state.observe(s(t + 90), 429, true)),
    );
}
