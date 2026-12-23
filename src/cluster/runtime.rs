use super::{Error, Membership, Mode, Record, Snapshot, validate};
use crate::PeerConfig;
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::UdpSocket,
    sync::watch,
    task::{JoinHandle, JoinSet},
    time::{Instant, MissedTickBehavior, interval, sleep},
};

mod dns;

type Shared = Arc<Mutex<Membership>>;
pub struct Control {
    pub(super) start: Instant,
    pub(super) shared: Shared,
    updates: watch::Sender<(Vec<Record>, Instant)>,
    task: JoinHandle<()>,
    stop: watch::Sender<bool>,
    #[cfg(test)]
    workers: [tokio::task::AbortHandle; 2],
}
pub(super) fn utc() -> Result<u64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Expired)?
        .as_millis()
        .try_into()
        .map_err(|_| Error::Expired)
}
impl Control {
    pub async fn start(
        config: PeerConfig,
        key_id: u32,
        records: Vec<Record>,
    ) -> Result<Self, Error> {
        validate(&records)?;
        let mut session = [0; 16];
        SystemRandom::new()
            .fill(&mut session)
            .map_err(|_| Error::Io)?;
        let mut membership = Membership::new(config, session, key_id)?;
        membership.register(&records)?;
        let port = membership.config.udp_port;
        let socket = Arc::new(
            UdpSocket::bind((membership.channel.local, port))
                .await
                .map_err(|_| Error::Io)?,
        );
        let start = Instant::now();
        let cfg = &membership.config;
        let discovery = Arc::new(Discovery {
            primary: dns::Resolver::new(cfg.dns_name.clone(), port),
            confirmation: cfg
                .confirmation_dns_name
                .clone()
                .map(|name| dns::Resolver::new(name, port)),
            period: Duration::from_millis(cfg.dns_refresh_ms.into()),
        });
        let shared = Arc::new(Mutex::new(membership));
        let (updates, rx) = watch::channel((records, start));
        let supervised = shared.clone();
        let (stop, mut shutdown) = watch::channel(false);
        let mut tasks = JoinSet::new();
        let launch = move |tasks: &mut JoinSet<Result<(), Error>>| {
            let receiver = tasks.spawn(receive(supervised.clone(), socket.clone(), start, port));
            let resolver = tasks.spawn(refresh(supervised.clone(), start, discovery.clone()));
            tasks.spawn(publish(
                supervised.clone(),
                socket.clone(),
                start,
                port,
                rx.clone(),
            ));
            [receiver, resolver]
        };
        let _workers = launch(&mut tasks);
        let supervisor = shared.clone();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _=shutdown.changed()=>break,
                    _=tasks.join_next()=>{}
                }
                if let Ok(mut state) = supervisor.lock() {
                    state.failed = true;
                    state.metrics.restarts += 1;
                    state.mode(start.elapsed());
                } else {
                    break;
                }
                tasks.shutdown().await;
                tokio::select! {
                    _=shutdown.changed()=>break,
                    _=sleep(Duration::from_millis(100))=>{}
                }
                launch(&mut tasks);
                if let Ok(mut state) = supervisor.lock() {
                    state.failed = false;
                } else {
                    break;
                }
            }
            tasks.shutdown().await;
            drop(launch);
            drop(shutdown);
        });
        Ok(Self {
            start,
            shared,
            updates,
            task,
            stop,
            #[cfg(test)]
            workers: _workers,
        })
    }
    pub fn metrics(&self) -> Result<super::ControlMetrics, Error> {
        Ok(self
            .shared
            .lock()
            .map_err(|_| Error::Io)?
            .observation(self.start.elapsed()))
    }
    pub fn mode(&self) -> Result<Mode, Error> {
        Ok(self
            .shared
            .lock()
            .map_err(|_| Error::Io)?
            .mode(self.start.elapsed()))
    }
    pub fn update(&self, records: Vec<Record>) -> Result<(), Error> {
        validate(&records)?;
        let compatible = {
            let current = self.updates.borrow();
            records.len() == current.0.len()
                && records.iter().all(|r| {
                    current
                        .0
                        .iter()
                        .any(|c| c.id == r.id && c.policy == r.policy && c.direction == r.direction)
                })
        };
        if !compatible {
            return Err(Error::Invalid);
        }
        self.updates
            .send((records, Instant::now()))
            .map_err(|_| Error::Io)
    }
    pub fn stage_key(&self, key: super::Key, window: Duration) -> Result<(), Error> {
        if window.is_zero() {
            return Err(Error::Invalid);
        }
        let until = self
            .start
            .elapsed()
            .checked_add(window)
            .ok_or(Error::Invalid)?;
        self.shared
            .lock()
            .map_err(|_| Error::Io)?
            .keys()
            .stage(key, until)
    }
    pub fn promote_key(&self) -> Result<(), Error> {
        self.shared
            .lock()
            .map_err(|_| Error::Io)?
            .keys()
            .promote(self.start.elapsed())
    }
    pub fn retire_key(&self) -> Result<(), Error> {
        self.shared.lock().map_err(|_| Error::Io)?.keys().retire();
        Ok(())
    }
    pub fn force_static(&self, enabled: bool) -> Result<(), Error> {
        self.shared
            .lock()
            .map_err(|_| Error::Io)?
            .force_static(enabled);
        Ok(())
    }
    pub async fn shutdown(&self) {
        if let Ok(mut state) = self.shared.lock() {
            state.stopped = true;
        }
        self.stop.send_replace(true);
        self.stop.closed().await;
    }
}
impl Drop for Control {
    fn drop(&mut self) {
        self.task.abort();
    }
}
async fn receive(
    shared: Shared,
    socket: Arc<UdpSocket>,
    start: Instant,
    port: u16,
) -> Result<(), Error> {
    let mut buffer = [0; 1201];
    loop {
        let (n, from) = socket.recv_from(&mut buffer).await.map_err(|_| Error::Io)?;
        let mut state = shared.lock().map_err(|_| Error::Io)?;
        state.metrics.bytes_received += n as u64;
        if n > 1200 || from.port() != port {
            state.metrics.dropped += 1;
            continue;
        }
        if let Err(e) = state.receive(from.ip(), &buffer[..n], start.elapsed(), utc()?) {
            state.metrics.dropped += 1;
            if e == Error::Authentication {
                state.metrics.invalid_signatures += 1;
            }
        }
    }
}

struct Discovery {
    primary: dns::Resolver,
    confirmation: Option<dns::Resolver>,
    period: Duration,
}

async fn refresh(shared: Shared, start: Instant, dns: Arc<Discovery>) -> Result<(), Error> {
    let period = dns.period;
    #[cfg(test)]
    let name = dns.primary.name();
    loop {
        #[cfg(test)]
        let fixed = if name == "control.loopback.invalid." {
            Some(2)
        } else {
            name.strip_suffix(".loopback.invalid.")
                .and_then(|n| n.parse::<u8>().ok())
                .filter(|n| (1..=32).contains(n))
        };
        #[cfg(not(test))]
        let fixed: Option<u8> = None;
        if let Some(count) = fixed {
            shared
                .lock()
                .map_err(|_| Error::Io)?
                .discover((1..=count).map(|i| [127, 0, 0, i].into()), start.elapsed())?;
        } else {
            let (primary, secondary) = match &dns.confirmation {
                Some(reference) => {
                    tokio::try_join!(dns.primary.resolve(period), reference.resolve(period))?
                }
                None => (dns.primary.resolve(period).await?, None),
            };
            let mut state = shared.lock().map_err(|_| Error::Io)?;
            let reference = secondary.into_iter().flatten();
            if let Some(addresses) = primary {
                let _ = state.discover_with_confirmation(addresses, reference, start.elapsed());
            } else if dns.confirmation.is_some() {
                let _ = state.check_confirmation(&Default::default(), reference);
            }
        }
        let mut jitter = [0; 1];
        SystemRandom::new()
            .fill(&mut jitter)
            .map_err(|_| Error::Io)?;
        sleep(period.mul_f64(0.9 + f64::from(jitter[0]) / 1275.)).await;
    }
}
fn remaining(ms: u32, age: Duration) -> u32 {
    ms.saturating_sub(age.as_millis().min(u128::from(u32::MAX)) as u32)
}
async fn publish(
    shared: Shared,
    socket: Arc<UdpSocket>,
    start: Instant,
    port: u16,
    mut updates: watch::Receiver<(Vec<Record>, Instant)>,
) -> Result<(), Error> {
    let period = shared.lock().map_err(|_| Error::Io)?.config.tick_ms;
    let mut tick = interval(Duration::from_millis(period.into()));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

    let mut urgent = true;
    loop {
        tokio::select! {
            _=tick.tick()=>urgent=true,
            change=updates.changed(),if urgent=>{
                change.map_err(|_|Error::Io)?;
                if !updates.borrow().0.iter().any(|r|r.pause_ms>0||r.suspended){continue;}
                urgent=false;
            }
        }

        let (mut records, observed) = updates.borrow_and_update().clone();
        let age = observed.elapsed();
        for r in &mut records {
            r.pause_ms = remaining(r.pause_ms, age);
            r.valid_ms = remaining(r.valid_ms, age);
            if r.valid_ms == 0 {
                r.ceiling = 0;
            }
        }
        let packets = {
            let mut state = shared.lock().map_err(|_| Error::Io)?;
            let now = start.elapsed();
            #[cfg(any(feature = "inbound", feature = "outbound"))]
            state.distribute(now, &mut records, urgent);
            #[cfg(not(any(feature = "inbound", feature = "outbound")))]
            state.mode(now);
            state.sent_sequence = state.sent_sequence.checked_add(1).ok_or(Error::Capacity)?;
            let sample = Snapshot {
                sequence: state.sent_sequence,
                uid: state.uid,
                session: state.session,
                view: state.view(now),
                utc_ms: utc()?,
                records,
            };
            #[cfg(feature = "lab-observer")]
            state.timing.packet(1, &sample);
            state
                .targets(now)
                .map(|target| state.channel.encode(target, &sample).map(|b| (target, b)))
                .collect::<Result<Vec<_>, _>>()?
        };
        for (target, packet) in packets {
            let n = socket
                .send_to(&packet, (target, port))
                .await
                .map_err(|_| Error::Io)?;
            shared.lock().map_err(|_| Error::Io)?.metrics.bytes_sent += n as u64;
        }
    }
}

#[cfg(feature = "outbound")]
impl Control {
    pub(crate) fn review(&self, scope: Option<super::Id>, generation: u64) -> Result<(), Error> {
        let mut state = self.shared.lock().map_err(|_| Error::Io)?;
        let mut changed = false;
        self.updates.send_if_modified(|(records, _)| {
            if let Some(r) = records
                .iter_mut()
                .find(|r| scope.map_or(r.direction == 3, |id| id == r.id))
                && generation > r.generation
            {
                r.suspended = false;
                r.generation = generation;
                let mut signal = r.clone();
                signal.pause_ms = 0;
                state.learn(&signal, self.start.elapsed());
                changed = true;
            }
            changed
        });
        if changed { Ok(()) } else { Err(Error::Invalid) }
    }
    pub(crate) fn publish_pause(
        &self,
        scope: Option<super::Id>,
        delay: Option<Duration>,
        _in_flight: impl Fn() -> usize,
    ) {
        let Ok(mut state) = self.shared.lock() else {
            return;
        };
        let now = Instant::now();
        self.updates.send_modify(|(records, at)| {
            let age = now.saturating_duration_since(*at);
            for record in records {
                record.pause_ms = remaining(record.pause_ms, age);
                record.valid_ms = remaining(record.valid_ms, age);
                if record.valid_ms == 0 {
                    record.ceiling = 0;
                }
                if !scope.map_or(record.direction == 3, |id| id == record.id) {
                    continue;
                }
                if let Some(delay) = delay {
                    let ms = delay.as_nanos().div_ceil(1_000_000);
                    if ms <= 86400000 {
                        record.pause_ms = record.pause_ms.max(ms as u32);
                    } else {
                        record.suspended = true;
                    }
                } else {
                    record.suspended = true;
                }
                state.learn(record, now - self.start);
            }
            #[cfg(feature = "lab-observer")]
            if let Some(duration) = delay {
                let (session, sequence) = (state.session, state.sent_sequence);
                state.timing.record(
                    0,
                    session,
                    sequence,
                    duration.as_millis() as u64,
                    _in_flight() as u64,
                );
            }
            *at = now;
        });
    }
}
#[cfg(test)]
mod tests {
    mod report {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/scripts/observations.rs"
        ));
    }
    use super::*;
    use crate::{
        Credentials,
        cluster::{fingerprint, policy_id},
    };
    use std::process::Command;
    use tokio::time::timeout;
    #[tokio::test]
    async fn two_processes() {
        if let Ok(port) = std::env::var("TG_TEST_UDP_PORT") {
            let node = std::env::var("TG_TEST_NODE")
                .unwrap()
                .parse::<u8>()
                .unwrap();
            let config = PeerConfig {
                cluster_id: "lab".into(),
                dns_name: "control.loopback.invalid.".into(),
                confirmation_dns_name: None,
                udp_port: port.parse().unwrap(),
                max_senders: 4,
                min_expected: 2,
                tick_ms: 25,
                dns_refresh_ms: 100,
                peer_stale_ms: 250,
                stable_ms: 300,
                dns_stale_ms: 500,
                max_clock_skew_ms: 500,
                credentials: Some(
                    Credentials::new(format!("pod-{node}"), [127, 0, 0, node].into(), vec![9; 32])
                        .unwrap(),
                ),
            };
            let record = Record {
                id: policy_id(2, "read"),
                policy: fingerprint(b"v1"),
                direction: 2,
                demand: node.into(),
                suspended: false,
                pause_ms: 10000,
                ceiling: 0,
                valid_ms: 0,
                generation: 0,
            };
            let guard = Control::start(config, 7, vec![record]).await.unwrap();
            timeout(Duration::from_secs(5), async {
                while guard.mode().unwrap() != Mode::Healthy {
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            {
                let state = guard.shared.lock().unwrap();
                let (sample, _) = state.sample([127, 0, 0, 3 - node].into()).unwrap();
                let r = &sample.records[0];
                assert_eq!(r.demand, u32::from(3 - node));
                assert!((1..10000).contains(&r.pause_ms));
            }
            sleep(Duration::from_millis(200)).await;
            if node == 2 {
                guard.workers[0].abort();
                timeout(Duration::from_secs(1), async {
                    while guard.mode().unwrap() != Mode::Degraded {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();
                let degraded = guard.mode().unwrap();
                timeout(Duration::from_secs(2), async {
                    while guard.mode().unwrap() != Mode::Healthy {
                        sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .unwrap();
                report::compare(
                    "T14.005",
                    "guard::startup_and_supervision",
                    "full",
                    "receiver aborted, protected until reconvergence",
                    (Mode::Degraded, 1, Mode::Healthy),
                    (
                        degraded,
                        guard.metrics().unwrap().restarts,
                        guard.mode().unwrap(),
                    ),
                );
            }
            if node == 1 {
                timeout(Duration::from_secs(2), async {
                    while guard.mode().unwrap() != Mode::Degraded {
                        sleep(Duration::from_millis(20)).await;
                    }
                })
                .await
                .unwrap();
            }
            if node == 1 {
                guard.workers[1].abort();
                timeout(Duration::from_secs(1), async {
                    while !guard.shared.lock().unwrap().failed {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();
                let last = guard.shared.lock().unwrap().sent_sequence;
                timeout(Duration::from_secs(2), async {
                    loop {
                        {
                            let state = guard.shared.lock().unwrap();
                            if !state.failed && state.sent_sequence > last {
                                break;
                            }
                        }
                        sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .unwrap();
            }
            guard.shutdown().await;
            let _rebound = UdpSocket::bind((
                std::net::Ipv4Addr::new(127, 0, 0, node),
                port.parse::<u16>().unwrap(),
            ))
            .await
            .unwrap();
            return;
        }
        let port = crate::cluster::test_port();
        let children: Vec<_> = (1..=2)
            .map(|n| {
                Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "cluster::runtime::tests::two_processes"])
                    .env("TG_TEST_UDP_PORT", port.to_string())
                    .env("TG_TEST_NODE", n.to_string())
                    .spawn()
                    .unwrap()
            })
            .collect();
        let results: Vec<_> = children
            .into_iter()
            .map(|mut c| c.wait().unwrap())
            .collect();
        assert!(results.iter().all(|r| r.success()));
    }
}
