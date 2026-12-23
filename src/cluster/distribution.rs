use super::{Control, Error, Id, Membership, Mode, Record, Restriction, fingerprint, policy_id};
use crate::{
    Config, Quota,
    credit::{Admission, Credit},
    fleet::{self, Demand},
};
use std::{collections::BTreeMap, num::NonZeroU32, sync::Arc, time::Duration};

pub(super) struct Flow {
    pub(super) record: Record,
    base: u32,
    burst: u32,
    floor: u16,
    demand: Demand,
    rate: u32,
    pub(super) credit: Credit,
    last: Duration,
    #[cfg(all(feature = "quota-headers", feature = "outbound"))]
    feedback: crate::outbound::http::quota::Feedback,
}
impl Flow {
    fn new(direction: u8, name: &str, q: &Quota, max: u32, floor: u16) -> Result<Self, Error> {
        let Quota::Peer {
            requests,
            period,
            fleet_burst,
            headroom_bps,
        } = q
        else {
            return Err(Error::Invalid);
        };
        let base = u32::try_from(
            u128::from(*requests) * 1_000_000_000_000 * u128::from(10000 - *headroom_bps)
                / (period.as_nanos() * 10000),
        )
        .map_err(|_| Error::Capacity)?;
        if base < max {
            return Err(Error::Capacity);
        }
        let mut bytes = Vec::from(policy_id(direction, name));
        bytes.extend(requests.to_be_bytes());
        bytes.extend(period.as_nanos().to_be_bytes());
        bytes.extend(fleet_burst.to_be_bytes());
        bytes.extend(headroom_bps.to_be_bytes());
        bytes.extend(max.to_be_bytes());
        bytes.extend(floor.to_be_bytes());
        let record = Record {
            id: policy_id(direction, name),
            policy: fingerprint(&bytes),
            direction,
            demand: 0,
            pause_ms: 0,
            suspended: false,
            ceiling: 0,
            valid_ms: 0,
            generation: 0,
        };
        Ok(Self {
            record,
            base,
            burst: *fleet_burst,
            floor,
            demand: Demand::new(NonZeroU32::MAX),
            rate: base / max,
            credit: Credit::new(
                base / max,
                Duration::from_secs(1000),
                1,
                Duration::ZERO,
                false,
            )
            .ok_or(Error::Invalid)?,
            last: Duration::ZERO,
            #[cfg(all(feature = "quota-headers", feature = "outbound"))]
            feedback: Default::default(),
        })
    }
}

// At high demand, quantize the wire sample at one offer per configured
// tick. Sub-tick noise should not move a nearly equal share across a burst
// boundary on every update. Keep low demand in milli-RPS to avoid starving
// slow senders. The EWMA retains full precision across publications.
fn wire_demand(sample: u32, tick_ms: u32) -> u32 {
    let quantum = 1_000_000u32.div_ceil(tick_ms);
    if sample < quantum.saturating_mul(16) {
        return sample;
    }
    let rounded =
        (u64::from(sample) + u64::from(quantum / 2)) / u64::from(quantum) * u64::from(quantum);
    rounded.min(u64::from(u32::MAX)) as u32
}

impl Membership {
    pub(super) fn distribute(&mut self, now: Duration, records: &mut [Record], tick: bool) {
        let mode = self.mode(now);
        let max = self.config.max_senders;
        for record in records {
            let Some(flow) = self.flows.get_mut(&record.id) else {
                continue;
            };
            if tick {
                let sample = flow.demand.publish(now.saturating_sub(flow.last), 0);
                flow.record.demand = wire_demand(sample, self.config.tick_ms);
                flow.last = now;
            }
            record.demand = flow.record.demand;
            #[cfg(all(feature = "quota-headers", feature = "outbound"))]
            if let Some((rate, until)) = flow.feedback.current(now) {
                record.ceiling = rate.min(u64::from(u32::MAX)) as u32;
                record.valid_ms = (until - now).as_nanos().div_ceil(1_000_000).min(86400000) as u32;
            }
            let mut demand = vec![record.demand];
            let mut ceiling = flow.base;
            if record.valid_ms > 0 {
                ceiling = ceiling.min(record.ceiling);
            }
            for (sample, seen) in self.peer_samples() {
                if let Some(other) = sample.records.iter().find(|r| {
                    r.id == record.id
                        && r.policy == record.policy
                        && r.direction == record.direction
                }) {
                    demand.push(other.demand);
                    if now.saturating_sub(seen) < Duration::from_millis(other.valid_ms.into()) {
                        ceiling = ceiling.min(other.ceiling);
                    }
                }
            }
            let complete = demand.len() == self.peer_count() + 1;
            let flow = self.flows.get_mut(&record.id).expect("configured flow");
            let mut burst = NonZeroU32::MIN;
            let rate = if mode == Mode::Healthy && complete {
                let Some(shares) = fleet::allocate(&demand, ceiling, flow.burst, flow.floor) else {
                    continue;
                };
                burst = shares[0].burst;
                if tick {
                    fleet::approach(flow.rate, shares[0].milli_rps)
                } else {
                    flow.rate.min(shares[0].milli_rps)
                }
            } else if matches!(mode, Mode::UnsafeTopology | Mode::Draining) {
                0
            } else if self.degraded.is_some_and(|t| {
                now.saturating_sub(t) < Duration::from_millis(self.config.stable_ms.into())
            }) {
                flow.rate.min(ceiling / max)
            } else {
                ceiling / max
            };
            flow.rate = rate;
            flow.credit.resize(now, rate, burst);
        }
    }
}
impl Control {
    /// Synthetic lab only. Capacity and unexpected credit at startup or resize.
    #[cfg(feature = "lab-observer")]
    pub fn lab_limits(&self, id: Id) -> Result<(u32, u64), Error> {
        let state = self.shared.lock().map_err(|_| Error::Io)?;
        Ok(state
            .flows
            .get(&id)
            .ok_or(Error::Invalid)?
            .credit
            .lab_limits())
    }
    #[cfg(all(feature = "quota-headers", feature = "outbound"))]
    pub(crate) fn feedback(
        &self,
        id: Id,
        hint: crate::outbound::http::Hint,
        exceeded: bool,
        samples: &[crate::outbound::http::quota::Sample],
        horizon: Duration,
    ) -> Result<u32, crate::outbound::Error> {
        use crate::outbound::{Error, http::Receipt};
        let mut state = self.shared.lock().map_err(|_| Error::ShuttingDown)?;
        let max = state.config.max_senders;
        let now = self.start.elapsed();
        let flow = state.flows.get_mut(&id).ok_or(Error::InvalidConfig)?;
        flow.feedback.observe(
            Receipt {
                monotonic: now,
                utc: std::time::SystemTime::now().into(),
                horizon,
            },
            hint,
            exceeded,
            samples,
            NonZeroU32::new(max).ok_or(Error::InvalidConfig)?,
        );
        let mut records = [flow.record.clone()];
        state.distribute(now, &mut records, false);
        Ok(max)
    }

    fn with_flow<T>(
        &self,
        id: Id,
        decide: impl FnOnce(&mut Flow, Duration) -> T,
    ) -> Result<T, Admission> {
        let Ok(mut state) = self.shared.lock() else {
            return Err(Admission::Suspended);
        };
        let now = self.start.elapsed();
        let mode = state.mode(now);
        if matches!(mode, Mode::Draining | Mode::UnsafeTopology) {
            return Err(Admission::Suspended);
        }
        let Some(flow) = state.flows.get(&id) else {
            return Err(Admission::Suspended);
        };
        if flow.record.direction == 2 {
            match state.destination_pause(now) {
                Restriction::Until(t) => return Err(Admission::Wait(t - now)),
                Restriction::Review => return Err(Admission::Suspended),
                Restriction::Clear => {}
            }
        }
        let pause = state.restriction(&flow.record, now);
        let max = state.config.max_senders;
        let flow = state.flows.get_mut(&id).expect("configured flow");
        match pause {
            Ok(Restriction::Until(t)) => flow.credit.pause(now, t),
            Ok(Restriction::Clear) => {}
            _ => return Err(Admission::Suspended),
        }
        if mode != Mode::Healthy {
            flow.rate = flow.rate.min(flow.base / max);
            flow.credit.resize(now, flow.rate, NonZeroU32::MIN);
        }
        Ok(decide(flow, now))
    }

    // Sample the effective share while recording demand, without spending credit.
    #[cfg(feature = "outbound")]
    pub(crate) fn record_demand(&self, id: Id) -> Option<u32> {
        self.with_flow(id, |flow, _| {
            flow.demand.offer();
            flow.rate
        })
        .ok()
    }

    #[cfg(feature = "inbound")]
    pub(crate) fn admit_with_demand(&self, id: Id) -> Admission {
        self.with_flow(id, |flow, now| {
            flow.demand.offer();
            flow.credit.admit(now)
        })
        .unwrap_or_else(|blocked| blocked)
    }

    #[cfg(feature = "outbound")]
    pub(crate) fn check_admission(&self, id: Id) -> Admission {
        self.with_flow(id, |flow, now| match flow.credit.wait(now) {
            Some(delay) if delay.is_zero() => Admission::Allowed,
            Some(delay) => Admission::Wait(delay),
            None => Admission::Suspended,
        })
        .unwrap_or_else(|blocked| blocked)
    }

    #[cfg(feature = "outbound")]
    pub(crate) fn confirm_admission(&self, id: Id) -> Admission {
        self.with_flow(id, |flow, now| flow.credit.admit(now))
            .unwrap_or_else(|blocked| blocked)
    }
}

/// All directions share one control socket. Each policy owns its own credit.
#[derive(Clone)]
pub struct Guard {
    #[cfg(feature = "keyed-cluster")]
    owner: Option<Arc<super::owner::Service>>,
    pub control: Arc<Control>,
    #[cfg(feature = "inbound")]
    pub inbound: Option<crate::inbound::InboundHandle>,
    #[cfg(feature = "outbound")]
    pub outbound: Option<crate::outbound::Client>,
}
impl Guard {
    /// Subscribe to synthetic owner decisions. A lagged receiver invalidates the trial.
    #[cfg(feature = "lab-observer")]
    pub fn observe_owner(
        &self,
    ) -> Result<tokio::sync::broadcast::Receiver<super::owner::OwnerEvent>, Error> {
        self.owner.as_ref().ok_or(Error::Invalid)?.observe_owner()
    }

    #[cfg(feature = "keyed-cluster")]
    pub fn owner_metrics(&self) -> Result<Option<super::owner::OwnerMetrics>, Error> {
        self.owner.as_ref().map(|s| s.metrics()).transpose()
    }

    /// Close admission in both directions and stop the two UDP channels.
    pub async fn shutdown(&self, grace: Duration) -> bool {
        #[cfg(feature = "inbound")]
        if let Some(inbound) = &self.inbound {
            inbound.close();
        }
        let http = async {
            #[cfg(feature = "outbound")]
            if let Some(client) = &self.outbound {
                return client.shutdown(grace).await;
            }
            let _ = grace;
            true
        };
        let rpc = async {
            #[cfg(feature = "keyed-cluster")]
            if let Some(service) = &self.owner {
                service.shutdown().await;
            }
        };
        let (drained, (), ()) = tokio::join!(biased;http,self.control.shutdown(),rpc);
        drained
    }

    pub async fn start(mut config: Config, key_id: u32) -> Result<Self, Error> {
        let peers = config.cluster.take().ok_or(Error::Invalid)?;
        let max = peers.max_senders;
        #[cfg(feature = "keyed-cluster")]
        let mut rules = Vec::new();
        let mut flows = BTreeMap::new();
        let mut records = Vec::new();
        let mut policies = config.inbound.iter().map(|(name, p)| (1, name, p)).chain(
            config
                .outbound
                .values()
                .flat_map(|d| d.identities.iter().map(|p| (2, &p.name, p))),
        );
        for (_direction, name, p) in &mut policies {
            #[cfg(feature = "keyed-cluster")]
            if let Some(Quota::KeyedOwner { requests, period }) = p.quota {
                use super::owner::{Counter, Rule};
                let settings = config.owner.as_ref().ok_or(Error::Invalid)?;
                let limits = p.keys.as_ref().ok_or(Error::Invalid)?;
                let schema = p.schema.as_ref().ok_or(Error::Invalid)?;
                let counter = Counter::new(
                    requests as usize,
                    period,
                    limits.max_keys,
                    limits.idle,
                    128 * 1024 * 1024,
                )?;
                let rule =
                    Rule::configured(_direction, name, schema, settings, p.observe, counter)?;
                records.push(rule.announcement());
                rules.push(rule);
            }
            if let Some(q @ Quota::Peer { .. }) = &p.quota {
                let flow = Flow::new(1, name, q, max, 1000)?;
                records.push(flow.record.clone());
                flows.insert(flow.record.id, flow);
            }
        }
        for p in config.outbound.values() {
            let mut shared = false;
            for (name, q) in &p.scopes {
                if matches!(q, Quota::Peer { .. }) {
                    shared = true;
                    let floor = p.scope_limits.get(name).map_or(1000, |l| l.floor_bps);
                    let mut flow = Flow::new(2, name, q, max, floor)?;
                    if p.defer_peer_start {
                        flow.credit.pause(
                            Duration::ZERO,
                            Duration::from_millis(peers.stable_ms.into()),
                        );
                    }
                    records.push(flow.record.clone());
                    flows.insert(flow.record.id, flow);
                }
            }
            if shared {
                records.push(Record {
                    id: policy_id(3, &p.name),
                    policy: fingerprint(p.origin.as_bytes()),
                    direction: 3,
                    demand: 0,
                    pause_ms: 0,
                    suspended: false,
                    ceiling: 0,
                    valid_ms: 0,
                    generation: 0,
                });
            }
        }
        let control = Arc::new(Control::start(peers, key_id, records).await?);
        control.shared.lock().map_err(|_| Error::Io)?.flows = flows;
        #[cfg(feature = "keyed-cluster")]
        let owner = if rules.is_empty() {
            None
        } else {
            let settings = config.owner.as_ref().ok_or(Error::Invalid)?;
            let service = super::owner::Service::start(
                control.clone(),
                rules,
                settings.port,
                settings.timeout,
                settings.pending,
            )
            .await;
            match service {
                Ok(service) => Some(Arc::new(service)),
                Err(error) => {
                    control.shutdown().await;
                    return Err(error);
                }
            }
        };
        #[cfg(feature = "inbound")]
        let inbound = if config.inbound.is_empty() {
            None
        } else {
            let input = Config {
                owner: config.owner.take(),
                cluster: None,
                inbound: std::mem::take(&mut config.inbound),
                outbound: BTreeMap::new(),
            };
            Some(
                crate::inbound::InboundHandle::distributed(
                    input,
                    control.clone(),
                    #[cfg(feature = "keyed-cluster")]
                    owner.clone(),
                )
                .map_err(|_| Error::Invalid)?,
            )
        };
        #[cfg(feature = "outbound")]
        let outbound = if config.outbound.is_empty() {
            None
        } else {
            Some(
                crate::outbound::Client::distributed(
                    config,
                    control.clone(),
                    max,
                    #[cfg(feature = "keyed-cluster")]
                    owner.clone(),
                )
                .map_err(|_| Error::Invalid)?,
            )
        };
        Ok(Self {
            #[cfg(feature = "keyed-cluster")]
            owner,
            control,
            #[cfg(feature = "inbound")]
            inbound,
            #[cfg(feature = "outbound")]
            outbound,
        })
    }
}

#[test]
fn demand_resolution() {
    assert_eq!(wire_demand(1, 250), 1);
    assert_eq!(wire_demand(100, 250), 100);
    for tick in [25, 100, 250, 500, 1000] {
        for value in [0, 1, 999, 12345, 75000, 225000, 800000, 1_800_000, u32::MAX] {
            let published = wire_demand(value, tick);
            assert!(published.abs_diff(value) <= 1_000_000u32.div_ceil(tick) / 2);
            assert!(published.abs_diff(value) <= value / 32);
        }
    }
    let samples = [
        224_201, 224_903, 225_044, 225_301, 225_100, 224_600, 225_410, 225_019,
    ];
    let published = samples.map(|x| wire_demand(x, 250));
    let shares = fleet::allocate(&published, 900000, 16, 500).unwrap();
    assert!(
        shares
            .iter()
            .all(|s| s.burst.get() == 2 && s.milli_rps == 112500)
    );
}

#[cfg(test)]
mod isolation {
    use super::*;
    use crate::{Credentials, PeerConfig, cluster::Snapshot};
    mod report {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/scripts/observations.rs"
        ));
    }
    fn trace(change: u8) -> Vec<[u32; 4]> {
        let address = |i| std::net::IpAddr::from([127, 0, 0, i]);
        let make = |i| {
            Membership::new(
                PeerConfig {
                    cluster_id: "lab".into(),
                    dns_name: "control.loopback.invalid.".into(),
                    confirmation_dns_name: None,
                    udp_port: 7946,
                    max_senders: 10,
                    min_expected: 2,
                    tick_ms: 100,
                    dns_refresh_ms: 500,
                    peer_stale_ms: 400,
                    stable_ms: 800,
                    dns_stale_ms: 2000,
                    max_clock_skew_ms: 500,
                    credentials: Some(
                        Credentials::new(format!("pod-{i}"), address(i), vec![17; 32]).unwrap(),
                    ),
                },
                [i; 16],
                7,
            )
            .unwrap()
        };
        let mut node = make(1);
        let other = make(2);
        let mut records = Vec::new();
        for direction in [1, 2] {
            let flow = Flow::new(
                direction,
                "orders",
                &Quota::Peer {
                    requests: 100,
                    period: Duration::from_secs(1),
                    fleet_burst: 16,
                    headroom_bps: 0,
                },
                10,
                500,
            )
            .unwrap();
            records.push(flow.record.clone());
            node.flows.insert(flow.record.id, flow);
        }
        node.register(&records).unwrap();
        let mut history = Vec::new();
        for tick in 0..45 {
            let now = Duration::from_millis(100 * tick);
            node.discover([address(1), address(2)], now).unwrap();
            let mut sent = records.clone();
            for record in &mut sent {
                record.demand = 100000;
                if tick >= 30 && record.direction == change {
                    record.policy = fingerprint(b"replacement");
                    record.pause_ms = 9000;
                }
            }
            let message = Snapshot {
                uid: other.uid,
                session: other.session,
                sequence: tick + 1,
                utc_ms: 100 * tick,
                view: node.view(now),
                records: sent,
            };
            let packet = other.channel.encode(address(1), &message).unwrap();
            node.receive(address(2), &packet, now, 100 * tick).unwrap();
            node.distribute(now, &mut records, true);
            if tick >= 20 {
                assert_eq!(node.mode(now), Mode::Healthy);
                assert_eq!(node.sample(address(2)).unwrap().1, now);
            }
            let mut sample = [0; 4];
            for (i, record) in records.iter().enumerate() {
                assert_eq!(node.restriction(record, now), Ok(Restriction::Clear));
                let flow = node.flows.get_mut(&record.id).unwrap();
                sample[i] = flow.rate;
                for _ in 0..10 {
                    flow.demand.offer();
                    sample[i + 2] +=
                        u32::from(matches!(flow.credit.admit(now), Admission::Allowed));
                }
            }
            history.push(sample);
        }
        history
    }
    #[test]
    fn direction_isolation() {
        let baseline = trace(0);
        for (id, change) in [("T38.001", 2), ("T38.002", 1)] {
            let actual = trace(change);
            let affected = usize::from(change - 1);
            let stable = 1 - affected;
            assert_eq!(&baseline[..30], &actual[..30]);
            let mut retained = 0;
            for (a, b) in actual[30..].iter().zip(&baseline[30..]) {
                assert_eq!((a[stable], a[stable + 2]), (b[stable], b[stable + 2]));
                assert!(b[affected] > 10_000);
                assert_eq!(a[affected], 10_000);
                retained += a[stable + 2];
            }
            report::compare(
                id,
                "cluster::direction_isolation",
                "cluster",
                &format!("only direction {change} changed, unchanged grants {retained}"),
                (10_000, true),
                (actual.last().unwrap()[affected], retained > 0),
            );
        }
    }
}

#[cfg(all(test, any(feature = "axum", feature = "actix-web")))]
mod middleware;
