use super::{
    Counter, Decision, IdentityKey, Pseudonym, responsible,
    rpc::{Binding, Packet, Replay},
};
use crate::cluster::{Control, Error, Id, Membership, Mode, Record, fingerprint, runtime::utc};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::oneshot,
    task::JoinHandle,
    time::{Instant, MissedTickBehavior, interval, timeout_at},
};

pub struct Rule {
    record: Record,
    generation: u64,
    shadow: bool,
    counter: Counter,
}
impl Rule {
    #[cfg(any(feature = "inbound", feature = "outbound"))]
    pub(crate) fn configured(
        direction: u8,
        name: &str,
        schema: &str,
        settings: &crate::OwnerConfig,
        shadow: bool,
        counter: Counter,
    ) -> Result<Self, Error> {
        // The protocol generation is an equality tag. The signed policy
        // additionally binds the full version, schema and key proof.
        let version = fingerprint(settings.version.as_bytes());
        let generation = u64::from_be_bytes(version[..8].try_into().expect("eight bytes"));
        let mut rule = Self::new(
            crate::cluster::policy_id(direction, name),
            format!("{}:{}", settings.version, schema).as_bytes(),
            &IdentityKey::new(&settings.secret)?,
            generation,
            shadow,
            counter,
        );
        rule.record.direction = direction;
        Ok(rule)
    }

    pub fn new(
        id: Id,
        config: &[u8],
        identity: &IdentityKey,
        generation: u64,
        shadow: bool,
        counter: Counter,
    ) -> Self {
        let proof = hmac::sign(&identity.0, b"TGID/config/v1");
        let policy = fingerprint(
            &[
                proof.as_ref(),
                &generation.to_be_bytes(),
                &counter.window.to_be_bytes(),
                &(counter.limit as u64).to_be_bytes(),
                &[shadow as u8],
                config,
            ]
            .concat(),
        );
        let record = Record {
            demand: 0,
            id,
            policy,
            direction: 1,
            suspended: false,
            pause_ms: 0,
            ceiling: 0,
            valid_ms: 0,
            generation,
        };
        Self {
            record,
            generation,
            shadow,
            counter,
        }
    }
    pub fn announcement(&self) -> Record {
        self.record.clone()
    }
}
type Members = BTreeMap<Id, (Id, IpAddr)>;
#[derive(Default)]
struct Routing {
    active: Members,
    previous: Members,
    view: Id,
    activated: Duration,
    ready: bool,
}
impl Routing {
    fn refresh(&mut self, m: &Membership, rule: &Rule, now: Duration, healthy: bool) {
        self.ready = false;
        if !healthy {
            return;
        }
        // Rules are immutable. Even on the same route, check every peer announcement.
        let mut unchanged = self.active.len() == 1 + m.peers.len()
            && self.active.get(&m.uid) == Some(&(m.session, m.channel.local));
        for (addr, p) in &m.peers {
            if !p.sample.records.iter().any(|r| {
                r.id == rule.record.id
                    && r.policy == rule.record.policy
                    && r.generation == rule.generation
            }) {
                return;
            }
            unchanged &= self.active.get(&p.sample.uid) == Some(&(p.sample.session, *addr));
        }
        if unchanged {
            self.ready = true;
            return;
        }
        let mut current = Members::from([(m.uid, (m.session, m.channel.local))]);
        for (addr, p) in &m.peers {
            current.insert(p.sample.uid, (p.sample.session, *addr));
        }
        let view = fingerprint(&[&m.view(now)[..], &rule.record.policy].concat());
        self.activate(current, view, rule, now);
    }
    fn activate(&mut self, current: Members, view: Id, rule: &Rule, now: Duration) {
        if current != self.active || self.view != view {
            let elapsed = now.saturating_sub(self.activated);
            self.previous = if elapsed >= Duration::from_nanos(rule.counter.window) {
                std::mem::take(&mut self.active)
            } else {
                Members::new()
            };
            self.active = current;
            self.activated = now;
            self.view = view;
        }
        self.ready = true;
    }
    fn route(&self, key: Pseudonym, now: Duration, window: u64) -> Option<(Id, IpAddr)> {
        if !self.ready {
            return None;
        }
        let select =
            |members: &Members| responsible(key, &members.keys().copied().collect::<Vec<_>>()).ok();
        let uid = select(&self.active)?;
        let target = *self.active.get(&uid)?;
        if now.saturating_sub(self.activated) < Duration::from_nanos(window)
            && (select(&self.previous) != Some(uid) || self.previous.get(&uid) != Some(&target))
        {
            return None;
        }
        Some(target)
    }
}
struct Pending {
    expected: Id,
    binding: Binding,
    end: Instant,
    answer: oneshot::Sender<Decision>,
}
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerMetrics {
    pub pending: usize,
    pub replay_maps: usize,
    pub active_keys: usize,
    pub pending_overflow: u64,
    pub replay_overflow: u64,
    pub datagrams: u64,
    pub over_budget: u64,
    pub local: u64,
    pub remote: u64,
    pub exhausted: u64,
    pub unavailable: u64,
    pub local_latency: crate::metrics::Latency,
    pub remote_latency: crate::metrics::Latency,
}
struct State {
    #[cfg(feature = "lab-observer")]
    observer: Option<tokio::sync::broadcast::Sender<super::OwnerEvent>>,
    metrics: OwnerMetrics,
    socket: Option<Arc<UdpSocket>>,
    control: Arc<Control>,
    rules: BTreeMap<Id, (Rule, Routing)>,
    pending: BTreeMap<Id, Pending>,
    replay: BTreeMap<(Id, bool), Replay>,
    sequences: BTreeMap<(Id, bool), u64>,
    max: usize,
    port: u16,
}
impl State {
    #[cfg(feature = "lab-observer")]
    fn observe(&self, query: Id, elapsed: Duration, decision: Decision) {
        if let Some(tx) = &self.observer {
            let _ = tx.send(super::OwnerEvent {
                query: u128::from_be_bytes(query),
                elapsed,
                decision,
            });
        }
    }
    fn next(&mut self, session: Id, response: bool) -> Option<u64> {
        if self.sequences.len() >= 256 && !self.sequences.contains_key(&(session, response)) {
            return None;
        }
        let seq = self.sequences.entry((session, response)).or_default();
        *seq = seq.checked_add(1)?;
        Some(*seq)
    }
    fn maintain(&mut self) {
        let Ok(mut m) = self.control.shared.lock() else {
            return;
        };
        let now = self.control.start.elapsed();
        let healthy = m.mode(now) == Mode::Healthy;
        for (rule, routing) in self.rules.values_mut() {
            routing.refresh(&m, rule, now, healthy);
        }
        self.pending.retain(|_, p| {
            !p.answer.is_closed()
                && Instant::now() < p.end
                && self
                    .rules
                    .get(&p.binding.policy)
                    .is_some_and(|(_, r)| r.ready && r.view == p.binding.view)
        });
    }
    fn incoming(&mut self, bytes: &[u8], origin: SocketAddr) -> Option<(Vec<u8>, SocketAddr)> {
        if self.socket.is_none() || origin.port() != self.port {
            return None;
        }
        let control = self.control.clone();
        let now = control.start.elapsed();
        let mut m = control.shared.lock().ok()?;
        let peer = m.sample(origin.ip())?.0.session;
        let mut packet = Packet::decode(bytes, &m.channel, m.session, now, utc().ok()?).ok()?;
        if packet.from != peer || m.mode(now) != Mode::Healthy {
            return None;
        }
        let response = packet.answer.is_some();
        let flow = (peer, response);
        if self.replay.len() >= 256 && !self.replay.contains_key(&flow) {
            self.metrics.replay_overflow += 1;
            return None;
        }
        if !self.replay.entry(flow).or_default().claim(packet.seq) {
            return None;
        }
        let b = &packet.binding;
        let (rule, routing) = self.rules.get_mut(&b.policy)?;
        routing.refresh(&m, rule, now, true);
        if b.generation != rule.generation
            || b.schema != rule.record.policy
            || b.shadow != rule.shadow
            || b.view != routing.view
        {
            return None;
        }
        let (owner, _) = routing.route(b.key, now, rule.counter.window)?;
        if let Some(decision) = packet.answer {
            let pending = self.pending.get(&b.query)?;
            if owner != peer
                || pending.expected != peer
                || pending.binding != *b
                || Instant::now() >= pending.end
            {
                return None;
            }
            let _ = self.pending.remove(&b.query)?.answer.send(decision);
            return None;
        }
        if owner != m.session {
            return None;
        }
        let decision = rule.counter.decide(b.key, now);
        #[cfg(feature = "lab-observer")]
        self.observe(b.query, now, decision);
        packet.answer = Some(decision);
        packet.to = peer;
        packet.from = m.session;
        packet.seq = self.next(peer, true)?;
        Some((
            packet.encode(&m.channel, origin.ip(), utc().ok()?).ok()?,
            origin,
        ))
    }
}
pub struct Service {
    state: Arc<Mutex<State>>,
    task: JoinHandle<()>,
    timeout: Duration,
}
struct Cleanup<'a>(&'a Mutex<State>, Id);
impl Drop for Cleanup<'_> {
    fn drop(&mut self) {
        if let Ok(mut s) = self.0.lock() {
            s.pending.remove(&self.1);
        }
    }
}
impl Drop for Service {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Service {
    pub async fn start(
        control: Arc<Control>,
        rules: Vec<Rule>,
        port: u16,
        timeout: Duration,
        max: usize,
    ) -> Result<Self, Error> {
        if port == 0
            || timeout.is_zero()
            || timeout > Duration::from_secs(60)
            || !(1..=65536).contains(&max)
            || !(1..=16).contains(&rules.len())
        {
            return Err(Error::Invalid);
        }
        let local = {
            let m = control.shared.lock().map_err(|_| Error::Io)?;
            if m.config.udp_port == port {
                return Err(Error::Invalid);
            }
            for rule in &rules {
                m.restriction(&rule.record, Duration::ZERO)?;
            }
            m.channel.local
        };
        let mut policies = BTreeMap::new();
        for rule in rules {
            if policies
                .insert(rule.record.id, (rule, Routing::default()))
                .is_some()
            {
                return Err(Error::Invalid);
            }
        }
        let socket = Arc::new(
            UdpSocket::bind((local, port))
                .await
                .map_err(|_| Error::Io)?,
        );
        socket.writable().await.map_err(|_| Error::Io)?;
        let state = Arc::new(Mutex::new(State {
            #[cfg(feature = "lab-observer")]
            observer: None,
            metrics: OwnerMetrics::default(),
            socket: Some(socket.clone()),
            control,
            rules: policies,
            pending: BTreeMap::new(),
            replay: BTreeMap::new(),
            sequences: BTreeMap::new(),
            max,
            port,
        }));
        let task = tokio::spawn(serve(socket, state.clone()));
        Ok(Self {
            state,
            task,
            timeout,
        })
    }
    #[cfg(feature = "lab-observer")]
    pub(crate) fn observe_owner(
        &self,
    ) -> Result<tokio::sync::broadcast::Receiver<super::OwnerEvent>, Error> {
        let mut s = self.state.lock().map_err(|_| Error::Io)?;
        Ok(s.observer
            .get_or_insert_with(|| tokio::sync::broadcast::channel(2048).0)
            .subscribe())
    }
    pub async fn shutdown(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.socket.take();
            state.pending.clear();
        }
        self.task.abort();
        while !self.task.is_finished() {
            tokio::task::yield_now().await;
        }
    }
    pub async fn check_async(&self, policy: Id, key: Pseudonym, deadline: Instant) -> Decision {
        let start = Instant::now();
        let mut remote = false;
        let result = self
            .attempt(policy, key, deadline, &mut remote)
            .await
            .unwrap_or(Decision::Unavailable);
        if let Ok(mut state) = self.state.lock() {
            let m = &mut state.metrics;
            if remote {
                m.remote_latency.record(start.elapsed());
            } else if result != Decision::Unavailable {
                m.local_latency.record(start.elapsed());
            }
            match result {
                Decision::Unavailable => m.unavailable += 1,
                Decision::Exhausted(_) => m.exhausted += 1,
                Decision::Allow => {}
            }
        }
        result
    }
    pub fn metrics(&self) -> Result<OwnerMetrics, Error> {
        let s = self.state.lock().map_err(|_| Error::Io)?;
        let mut keys = 0;
        for (rule, _) in s.rules.values() {
            keys += rule
                .counter
                .table
                .lock()
                .map_err(|_| Error::Io)?
                .identities
                .len();
        }
        Ok(OwnerMetrics {
            pending: s.pending.len(),
            replay_maps: s.replay.len(),
            active_keys: keys,
            ..s.metrics
        })
    }
    async fn attempt(
        &self,
        policy: Id,
        key: Pseudonym,
        deadline: Instant,
        remote: &mut bool,
    ) -> Option<Decision> {
        let end = deadline.min(Instant::now() + self.timeout);
        if Instant::now() >= end || self.task.is_finished() {
            return None;
        }
        let mut query = [0; 16];
        SystemRandom::new().fill(&mut query).ok()?;
        #[cfg(feature = "lab-observer")]
        let _ = super::observation::QUERY.try_with(|slot| slot.set(Some(query)));
        let rx = {
            let mut s = self.state.lock().ok()?;
            s.socket.as_ref()?;
            let control = s.control.clone();
            let mut m = control.shared.lock().ok()?;
            let now = control.start.elapsed();
            let healthy = m.mode(now) == Mode::Healthy;
            let (rule, routing) = s.rules.get_mut(&policy)?;
            routing.refresh(&m, rule, now, healthy);
            let (owner, addr) = routing.route(key, now, rule.counter.window)?;
            if Instant::now() >= end {
                return None;
            }
            if owner == m.session {
                let decision = rule.counter.decide(key, now);
                #[cfg(feature = "lab-observer")]
                s.observe(query, now, decision);
                s.metrics.local += 1;
                return Some(decision);
            }
            let binding = Binding {
                view: routing.view,
                policy,
                schema: rule.record.policy,
                query,
                generation: rule.generation,
                key,
                shadow: rule.shadow,
            };
            if s.pending.len() >= s.max || s.pending.contains_key(&query) {
                s.metrics.pending_overflow += 1;
                return None;
            }
            let packet = Packet {
                from: m.session,
                to: owner,
                seq: s.next(owner, false)?,
                binding: binding.clone(),
                answer: None,
            };
            let data = packet.encode(&m.channel, addr, utc().ok()?).ok()?;
            let (answer, rx) = oneshot::channel();
            if Instant::now() >= end {
                return None;
            }
            s.socket
                .as_ref()?
                .try_send_to(&data, (addr, s.port).into())
                .ok()?;
            *remote = true;
            s.metrics.remote += 1;
            s.pending.insert(
                query,
                Pending {
                    expected: owner,
                    binding,
                    end,
                    answer,
                },
            );
            rx
        };
        let _cleanup = Cleanup(&self.state, query);
        let decision = timeout_at(end, rx).await.ok()?.ok()?;
        (Instant::now() < end).then_some(decision)
    }
}
async fn serve(socket: Arc<UdpSocket>, state: Arc<Mutex<State>>) {
    let mut buf = [0; 241];
    let mut tick = interval(Duration::from_millis(10));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut budget = 0usize;
    loop {
        tokio::select! {
            _=tick.tick()=>{
                budget=512;
                let Ok(mut s)=state.lock()else{break;};
                s.maintain();
            }
            result=socket.recv_from(&mut buf)=>{
                let Ok((n,addr))=result else{break;};
                let response={
                    let Ok(mut s)=state.lock()else{break;};
                    s.metrics.datagrams+=1;
                    if budget==0 {s.metrics.over_budget+=1;continue;}
                    budget-=1;
                    if n!=240{continue;}
                    s.incoming(&buf[..n],addr)
                };
                if let Some((data,dst))=response{let _=socket.try_send_to(&data,dst);}
            }
        }
    }
}

#[cfg(feature = "outbound")]
pub(crate) struct Grant {
    view: Id,
    policy: Id,
    until: Instant,
}
#[cfg(feature = "outbound")]
impl Grant {
    fn valid_at(&self, now: Instant) -> bool {
        now < self.until
    }
}
#[cfg(feature = "outbound")]
impl Service {
    pub(crate) fn grant(&self, policy: Id, start: Instant, deadline: Instant) -> Option<Grant> {
        let mut state = self.state.lock().ok()?;
        state.socket.as_ref()?;
        state.maintain();
        let (rule, routing) = state.rules.get(&policy)?;
        if !routing.ready {
            return None;
        }
        Some(Grant {
            policy,
            view: routing.view,
            until: deadline.min(start.checked_add(Duration::from_nanos(rule.counter.window))?),
        })
    }
    pub(crate) fn current(&self, grant: &Grant) -> bool {
        if self.task.is_finished() || !grant.valid_at(Instant::now()) {
            return false;
        }
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        if state.socket.is_none() {
            return false;
        }
        state.maintain();
        state
            .rules
            .get(&grant.policy)
            .is_some_and(|(_, r)| r.ready && r.view == grant.view)
            && grant.valid_at(Instant::now())
    }
}
#[cfg(test)]
mod tests {
    use super::super::report;
    use super::*;
    use crate::{Credentials, PeerConfig, cluster::policy_id};
    fn port() -> u16 {
        crate::cluster::test_port()
    }
    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }
    async fn node(i: u8, control_port: u16, rpc_port: u16, secret: u8) -> Service {
        let cfg = PeerConfig {
            cluster_id: "lab".into(),
            dns_name: "control.loopback.invalid.".into(),
            confirmation_dns_name: None,
            udp_port: control_port,
            max_senders: 4,
            min_expected: 2,
            tick_ms: 25,
            dns_refresh_ms: 100,
            peer_stale_ms: 250,
            stable_ms: 300,
            dns_stale_ms: 500,
            max_clock_skew_ms: 500,
            credentials: Some(
                Credentials::new(format!("pod-{i}"), [127, 0, 0, i].into(), vec![9; 32]).unwrap(),
            ),
        };
        let rule = Rule::new(
            policy_id(1, "orders"),
            b"user",
            &IdentityKey::new(&[secret; 32]).unwrap(),
            1,
            false,
            Counter::new(1, ms(500), 100, ms(500), 256000).unwrap(),
        );
        let control = Arc::new(
            Control::start(cfg, 7, vec![rule.announcement()])
                .await
                .unwrap(),
        );
        Service::start(control, vec![rule], rpc_port, ms(100), 64)
            .await
            .unwrap()
    }
    fn target() -> Vec<Pseudonym> {
        let uids = [fingerprint(b"pod-1"), fingerprint(b"pod-2")];
        (0..=255)
            .map(|i| Pseudonym([i; 32]))
            .filter(|k| responsible(*k, &uids).unwrap() == uids[1])
            .take(6)
            .collect()
    }
    async fn pair(same: bool) -> (Service, Service) {
        let cp = port();
        let mut rp = port();
        while rp == cp {
            rp = port();
        }
        pair_on(same, cp, rp).await
    }
    async fn pair_on(same: bool, cp: u16, rp: u16) -> (Service, Service) {
        let a = node(1, cp, rp, 17).await;
        let b = node(2, cp, rp, if same { 17 } else { 18 }).await;
        let control = |s: &Service| s.state.lock().unwrap().control.clone();
        tokio::time::timeout(ms(3000), async {
            while control(&a).mode().unwrap() != Mode::Healthy
                || control(&b).mode().unwrap() != Mode::Healthy
            {
                tokio::time::sleep(ms(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            a.check_async(
                policy_id(1, "orders"),
                target()[0],
                Instant::now() + ms(200)
            )
            .await,
            Decision::Unavailable
        );
        tokio::time::sleep(ms(550)).await;
        (a, b)
    }
    #[cfg(feature = "outbound")]
    #[tokio::test(start_paused = true)]
    async fn grant_expires_at_admission_boundary() {
        let start = Instant::now();
        let rpc_timeout = start + ms(15);
        let deadline = start + ms(505);
        let grant = Grant {
            policy: policy_id(2, "orders"),
            view: [1; 16],
            until: deadline.min(start + ms(1000)),
        };
        tokio::time::advance(ms(5)).await;
        assert!(Instant::now() < rpc_timeout);
        tokio::time::advance(ms(200)).await;
        assert!(grant.valid_at(Instant::now()));
        tokio::time::advance(ms(300)).await;
        assert!(!grant.valid_at(Instant::now()));
    }
    #[tokio::test]
    async fn authenticated_owner() {
        let (a, b) = pair(true).await;
        let id = policy_id(1, "orders");
        let keys = target();
        assert_eq!(
            a.check_async(id, keys[0], Instant::now() + ms(200)).await,
            Decision::Allow
        );
        assert!(matches!(
            b.check_async(id, keys[0], Instant::now() + ms(200)).await,
            Decision::Exhausted(_)
        ));
        assert_eq!(
            b.check_async(id, keys[1], Instant::now() + ms(200)).await,
            Decision::Allow
        );
        assert!(matches!(
            a.check_async(id, keys[1], Instant::now() + ms(200)).await,
            Decision::Exhausted(_)
        ));
        let mut state = a.state.lock().unwrap();
        assert!(state.pending.is_empty());
        // The same members can stop agreeing on a generation.
        state.rules.get_mut(&id).unwrap().0.generation += 1;
        state.maintain();
        assert!(!state.rules[&id].1.ready);
        state.rules.get_mut(&id).unwrap().0.generation -= 1;
        state.maintain();
        assert!(state.rules[&id].1.ready);
    }
    #[tokio::test]
    async fn incompatible_identity_secret() {
        let (a, _b) = pair(false).await;
        assert_eq!(
            a.check_async(
                policy_id(1, "orders"),
                target()[0],
                Instant::now() + ms(200)
            )
            .await,
            Decision::Unavailable
        );
        assert!(a.state.lock().unwrap().sequences.is_empty());
    }
    #[tokio::test]
    async fn channel_capacity() {
        let (a, b) = pair_on(true, 7946, 7947).await;
        let id = policy_id(1, "orders");
        let control = b.state.lock().unwrap().control.clone();
        let socket = b.state.lock().unwrap().socket.clone().unwrap();
        let addr = socket.local_addr().unwrap();
        let source = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // A finite local burst tests the receive budget with invalid frames.
        for _ in 0..2048 {
            source.send_to(&[0; 240], addr).await.unwrap();
        }
        tokio::time::sleep(ms(40)).await;
        let load = b.metrics().unwrap();
        println!(
            "owner received={} over_budget={}",
            load.datagrams, load.over_budget
        );
        report::compare(
            "T29.005",
            "owner::channel_capacity",
            "owner-load",
            &format!("UDP 7947, {} datagrams over budget", load.over_budget),
            (true, 0, Mode::Healthy),
            (
                load.over_budget > 0,
                load.active_keys,
                control.mode().unwrap(),
            ),
        );
        assert_eq!(load.active_keys, 0);
        assert_eq!(control.mode().unwrap(), Mode::Healthy);
        {
            let mut state = b.state.lock().unwrap();
            for i in 0..=255 {
                state.replay.insert(([i; 16], false), Replay::default());
            }
        }
        let key = target()[0];
        assert_eq!(
            a.check_async(id, key, Instant::now() + ms(200)).await,
            Decision::Unavailable
        );
        assert_eq!(b.metrics().unwrap().replay_overflow, 1);
        assert_eq!(b.metrics().unwrap().active_keys, 0);
        let mut calls = Vec::new();
        for _ in 0..64 {
            let mut work = Box::pin(a.check_async(id, key, Instant::now() + ms(200)));
            assert!(
                std::future::Future::poll(
                    work.as_mut(),
                    &mut std::task::Context::from_waker(std::task::Waker::noop())
                )
                .is_pending()
            );
            calls.push(work);
        }
        assert_eq!(a.metrics().unwrap().pending, 64);
        assert_eq!(
            a.check_async(id, key, Instant::now() + ms(200)).await,
            Decision::Unavailable
        );
        assert_eq!(a.metrics().unwrap().pending_overflow, 1);
        drop(calls);
        assert_eq!(a.metrics().unwrap().pending, 0);
        tokio::time::sleep(ms(100)).await;
        let sender = a.metrics().unwrap();
        let receiver = b.metrics().unwrap();
        report::compare(
            "T29.003",
            "owner::channel_capacity",
            "owner-load",
            "overflow and pending after drain",
            (1, 0, Mode::Healthy),
            (
                sender.pending_overflow,
                sender.pending,
                control.mode().unwrap(),
            ),
        );
        report::compare(
            "T29.004",
            "owner::channel_capacity",
            "owner-load",
            "bitmap capacity, grants and control",
            (256, 0, Mode::Healthy),
            (
                receiver.replay_maps,
                receiver.active_keys,
                control.mode().unwrap(),
            ),
        );
        assert_eq!(b.metrics().unwrap().active_keys, 0);
        assert_eq!(control.mode().unwrap(), Mode::Healthy);
    }
    #[tokio::test]
    async fn transport_rotation() {
        let (a, b) = pair(true).await;
        let control = |s: &Service| s.state.lock().unwrap().control.clone();
        let (caller, owner) = (control(&a), control(&b));
        let keys = target();
        let call =
            |i: usize| a.check_async(policy_id(1, "orders"), keys[i], Instant::now() + ms(200));
        let mut seen = vec![];
        seen.push(call(0).await);
        for node in [&caller, &owner] {
            node.stage_key(crate::cluster::Key::new(8, &[22; 32]).unwrap(), ms(5000))
                .unwrap();
        }
        owner.promote_key().unwrap();
        seen.push(call(1).await);
        assert!(matches!(call(0).await, Decision::Exhausted(_)));
        owner.retire_key().unwrap();
        seen.push(call(2).await);
        caller.promote_key().unwrap();
        caller.retire_key().unwrap();
        seen.push(call(2).await);
        assert!(matches!(call(0).await, Decision::Exhausted(_)));
        assert_eq!(a.metrics().unwrap().pending, 0);
        report::compare(
            "T39.005",
            "deployment::network_and_rotation",
            "full",
            "mixed signing keys, revoked sender, fresh signature and preserved quota",
            vec![
                Decision::Allow,
                Decision::Allow,
                Decision::Unavailable,
                Decision::Allow,
            ],
            seen,
        );
    }
    #[tokio::test]
    async fn rpc_lost_reply() {
        let (a, b) = pair(true).await;
        let id = policy_id(1, "orders");
        let socket = b.state.lock().unwrap().socket.clone().unwrap();
        b.task.abort();
        tokio::task::yield_now().await;
        for (i, k) in target().into_iter().take(3).enumerate() {
            let mut pending = Box::pin(a.check_async(id, k, Instant::now() + ms(200)));
            let mut bytes = [0u8; 241];
            let (n, addr) = tokio::select! {
                _=&mut pending=>panic!("caller completed before dispatch"),
                recv=socket.recv_from(&mut bytes)=>recv.unwrap()
            };
            let (answer, dst) = {
                let mut state = b.state.lock().unwrap();
                let response = state.incoming(&bytes[..n], addr).unwrap();
                assert!(state.incoming(&bytes[..n], addr).is_none());
                let counter = &state.rules[&id].0.counter;
                assert!(matches!(
                    counter.decide(k, state.control.start.elapsed()),
                    Decision::Exhausted(_)
                ));
                response
            };
            if i == 2 {
                drop(pending);
            } else {
                assert_eq!(pending.await, Decision::Unavailable);
            }
            if i > 0 {
                socket.send_to(&answer, dst).await.unwrap();
            }
            tokio::task::yield_now().await;
            assert!(a.state.lock().unwrap().pending.is_empty());
            let state = a.state.lock().unwrap();
            report::compare(
                ["T27.005", "T27.009", "T27.010"][i],
                "owner::rpc_lost_reply",
                "owner",
                ["lost", "late", "cancelled"][i],
                (i as u64 + 1, 0),
                (state.sequences.values().sum::<u64>(), state.pending.len()),
            );
        }
        let mut next = Box::pin(a.check_async(id, target()[3], Instant::now() + ms(200)));
        let mut bytes = [0u8; 241];
        let (n, addr) = tokio::select! {
            _=&mut next=>panic!("successor never dispatched"),
            recv=socket.recv_from(&mut bytes)=>recv.unwrap()
        };
        let (answer, dst) = b.state.lock().unwrap().incoming(&bytes[..n], addr).unwrap();
        socket.send_to(&answer, dst).await.unwrap();
        let decision = next.await;
        let state = a.state.lock().unwrap();
        report::compare(
            "T07.012",
            "outbound::cancel_in_flight",
            "full",
            "fresh RPC after cancelled request and late reply",
            (Decision::Allow, 4, 0),
            (
                decision,
                state.sequences.values().sum::<u64>(),
                state.pending.len(),
            ),
        );
    }
    #[tokio::test]
    async fn private_packets() {
        use crate::cluster::{
            Snapshot,
            owner::{Context, Subject},
        };
        let (a, b) = pair(true).await;
        let secret = IdentityKey::new(&[17; 32]).unwrap();
        let peers = [fingerprint(b"pod-1"), fingerprint(b"pod-2")];
        let (subject, key) = (0..256)
            .find_map(|i| {
                let subject = format!("tg-sensitive-user-{i}");
                let key = secret
                    .pseudonym(&Context {
                        environment: "lab",
                        cluster: "lab",
                        direction: 1,
                        policy: "orders",
                        issuer: "issuer",
                        subject: Subject::User(&subject),
                    })
                    .unwrap();
                (responsible(key, &peers).unwrap() == peers[1]).then_some((subject, key))
            })
            .unwrap();
        let socket = b.state.lock().unwrap().socket.clone().unwrap();
        b.task.abort();
        tokio::task::yield_now().await;
        let id = policy_id(1, "orders");
        let mut query = Box::pin(a.check_async(id, key, Instant::now() + ms(200)));
        let mut buf = [0; 241];
        let (n, addr) = tokio::select! {
            _=&mut query=>panic!("early return"),
            recv=socket.recv_from(&mut buf)=>recv.unwrap()
        };
        let (answer, dst) = b.state.lock().unwrap().incoming(&buf[..n], addr).unwrap();
        socket.send_to(&answer, dst).await.unwrap();
        assert_eq!(query.await, Decision::Allow);
        let control = {
            let state = b.state.lock().unwrap();
            let m = state.control.shared.lock().unwrap();
            let message = Snapshot {
                view: m.view(state.control.start.elapsed()),
                uid: m.uid,
                session: m.session,
                sequence: 1,
                utc_ms: utc().unwrap(),
                records: vec![state.rules[&id].0.announcement()],
            };
            m.channel.encode(addr.ip(), &message).unwrap()
        };
        let packets = [&buf[..n], answer.as_slice(), control.as_slice()];
        for p in packets {
            assert!(!p.windows(subject.len()).any(|v| v == subject.as_bytes()));
            assert!(!p.windows(32).any(|v| v == [17; 32] || v == [9; 32]));
        }
        let offsets = packets.map(|p| {
            p.windows(32)
                .enumerate()
                .filter_map(|(i, v)| (v == key.0).then_some(i))
                .collect::<Vec<_>>()
        });
        report::compare(
            "T12.004",
            "privacy::redact_identity",
            "full",
            "pseudonym offsets in query, reply, membership",
            [vec![160], vec![160], vec![]],
            offsets,
        );
    }
    #[tokio::test]
    async fn replay_balance() {
        let (a, b) = pair(true).await;
        let socket = b.state.lock().unwrap().socket.clone().unwrap();
        b.task.abort();
        tokio::task::yield_now().await;
        let id = policy_id(1, "orders");
        let keys = target();
        let mut pending = Box::pin(a.check_async(id, keys[0], Instant::now() + ms(200)));
        let mut buf = [0; 241];
        let (n, addr) = tokio::select! {
            _=&mut pending=>panic!("early return"),
            recv=socket.recv_from(&mut buf)=>recv.unwrap()
        };
        drop(pending);
        let mut owner = b.state.lock().unwrap();
        let origin = a.state.lock().unwrap().control.clone();
        let mut packet = {
            let m = owner.control.shared.lock().unwrap();
            Packet::decode(
                &buf[..n],
                &m.channel,
                m.session,
                owner.control.start.elapsed(),
                utc().unwrap(),
            )
            .unwrap()
        };
        let source = socket.local_addr().unwrap();
        let mut submit = |seq: u64, key: usize| {
            packet.seq = seq;
            packet.binding.key = keys[key];
            packet.binding.query[..8].copy_from_slice(&seq.to_be_bytes());
            let bytes = packet
                .encode(
                    &origin.shared.lock().unwrap().channel,
                    source.ip(),
                    utc().unwrap(),
                )
                .unwrap();
            owner.incoming(&bytes, addr).map(|(response, _)| {
                let m = origin.shared.lock().unwrap();
                let decoded = Packet::decode(
                    &response,
                    &m.channel,
                    m.session,
                    origin.start.elapsed(),
                    utc().unwrap(),
                )
                .unwrap();
                match decoded.answer.unwrap() {
                    Decision::Allow => 200,
                    Decision::Exhausted(_) => 429,
                    Decision::Unavailable => 503,
                }
            })
        };
        assert_eq!(submit(1, 0), Some(200));
        assert_eq!(submit(4, 1), Some(200));
        let duplicate = submit(4, 1);
        let reordered = submit(2, 2);
        assert_eq!(submit(257, 3), Some(200));
        let retired = submit(1, 0);
        let outside = submit(129, 4);
        for (vid, label, result, balance, expected) in [
            (
                "T27.001",
                "duplicate",
                duplicate,
                submit(258, 1),
                (None, Some(429)),
            ),
            (
                "T27.002",
                "retired",
                retired,
                submit(259, 0),
                (None, Some(429)),
            ),
            (
                "T27.003",
                "in window",
                reordered,
                submit(260, 2),
                (Some(200), Some(429)),
            ),
            (
                "T27.004",
                "outside",
                outside,
                submit(261, 4),
                (None, Some(200)),
            ),
        ] {
            report::compare(
                vid,
                "owner::rpc_replay",
                "owner",
                label,
                expected,
                (result, balance),
            );
        }
    }

    #[tokio::test]
    async fn correlation_timeout() {
        let (a, b) = pair(true).await;
        let socket = b.state.lock().unwrap().socket.clone().unwrap();
        b.task.abort();
        tokio::task::yield_now().await;
        for (i, vid) in ["T27.006", "T27.007", "T27.008", "T27.011"]
            .into_iter()
            .enumerate()
        {
            let mut pending = Box::pin(a.check_async(
                policy_id(1, "orders"),
                target()[i],
                Instant::now() + ms(200),
            ));
            let mut buf = [0; 241];
            let (n, addr) = tokio::select! {
                _=&mut pending=>panic!("early return"),
                recv=socket.recv_from(&mut buf)=>recv.unwrap()
            };
            let (data, _) = b.state.lock().unwrap().incoming(&buf[..n], addr).unwrap();
            let mut packet = {
                let origin = a.state.lock().unwrap().control.clone();
                let m = origin.shared.lock().unwrap();
                Packet::decode(
                    &data,
                    &m.channel,
                    m.session,
                    origin.start.elapsed(),
                    utc().unwrap(),
                )
                .unwrap()
            };
            match i {
                0 => packet.to = [0; 16],
                1 => packet.from = [0; 16],
                2 => packet.binding.view = [0; 16],
                _ => packet.binding.shadow = true,
            }
            let bytes = packet
                .encode(
                    &b.state
                        .lock()
                        .unwrap()
                        .control
                        .shared
                        .lock()
                        .unwrap()
                        .channel,
                    addr.ip(),
                    utc().unwrap(),
                )
                .unwrap();
            socket.send_to(&bytes, addr).await.unwrap();
            let decision = pending.await;
            let state = a.state.lock().unwrap();
            report::compare(
                vid,
                "owner::rpc_correlation",
                "owner",
                [
                    "previous session",
                    "wrong sender",
                    "different view",
                    "shadow decision",
                ][i],
                (Decision::Unavailable, 0, i as u64 + 1),
                (
                    decision,
                    state.pending.len(),
                    state.sequences.values().sum::<u64>(),
                ),
            );
        }
    }
    #[tokio::test]
    async fn reject_mismatched_replies() {
        let (a, b) = pair(true).await;
        let socket = b.state.lock().unwrap().socket.clone().unwrap();
        b.task.abort();
        tokio::task::yield_now().await;
        let id = policy_id(1, "orders");
        let key = target()[0];
        let mut pending = Box::pin(a.check_async(id, key, Instant::now() + ms(200)));
        let mut buf = [0; 241];
        let (n, addr) = tokio::select! {
            _=&mut pending=>panic!("early return"),
            recv=socket.recv_from(&mut buf)=>recv.unwrap()
        };
        let mut state = a.state.lock().unwrap();
        let mut service = b.state.lock().unwrap();
        let src = socket.local_addr().unwrap();
        let (data, _) = service.incoming(&buf[..n], addr).unwrap();
        let origin = state.control.clone();
        let m = origin.shared.lock().unwrap();
        let mut packet = Packet::decode(
            &data,
            &m.channel,
            m.session,
            origin.start.elapsed(),
            utc().unwrap(),
        )
        .unwrap();
        drop(m);
        let good = packet.binding.clone();
        let peer = packet.from;
        for i in 0..6 {
            packet.binding = good.clone();
            packet.from = peer;
            packet.seq += 1;
            match i {
                0 => packet.from = [0; 16],
                1 => packet.binding.shadow = true,
                2 => packet.binding.view = [0; 16],
                3 => packet.binding.policy = [0; 16],
                4 => packet.binding.generation += 1,
                _ => {}
            }
            let data = packet
                .encode(
                    &service.control.shared.lock().unwrap().channel,
                    addr.ip(),
                    utc().unwrap(),
                )
                .unwrap();
            state.incoming(&data, if i == 5 { addr } else { src });
            assert_eq!(state.pending.len(), 1);
        }
        state.incoming(&data, src);
        assert!(state.pending.is_empty());
    }
    #[test]
    fn simulated_transition() {
        let rule = Rule::new(
            [1; 16],
            b"orders",
            &IdentityKey::new(&[55; 32]).unwrap(),
            1,
            false,
            Counter::new(1, ms(500), 100, ms(500), 256000).unwrap(),
        );
        let members = |ids: &[u8]| {
            ids.iter()
                .map(|i| {
                    (
                        fingerprint(format!("pod-{i}").as_bytes()),
                        ([*i; 16], IpAddr::from([127, 0, 0, *i])),
                    )
                })
                .collect::<Members>()
        };
        let mut r = Routing::default();
        let k = target()[0];
        let w = rule.counter.window;
        r.activate(members(&[1, 2]), [1; 16], &rule, ms(100));
        assert!(r.route(k, ms(599), w).is_none());
        assert_eq!(r.route(k, ms(600), w).unwrap().0, [2; 16]);
        assert_eq!(rule.counter.decide(k, ms(610)), Decision::Allow);
        r.activate(members(&[2]), [2; 16], &rule, ms(620));
        assert!(r.route(k, ms(620), w).is_some());
        assert_eq!(
            rule.counter.decide(k, ms(620)),
            Decision::Exhausted(ms(490))
        );
        r.activate(members(&[1]), [3; 16], &rule, ms(640));
        assert!(r.route(k, ms(1139), w).is_none());
        assert_eq!(r.route(k, ms(1140), w).unwrap().0, [1; 16]);
        let mut reboot = members(&[1]);
        reboot.values_mut().next().unwrap().0 = [9; 16];
        r.activate(reboot, [4; 16], &rule, ms(1200));
        assert!(r.route(k, ms(1699), w).is_none());
        assert_eq!(r.route(k, ms(1700), w).unwrap().0, [9; 16]);
        r.ready = false;
        assert!(r.route(k, ms(2000), w).is_none());
    }
    #[test]
    fn transition_edges() {
        let members = |ids: &[u8]| {
            ids.iter()
                .map(|i| {
                    (
                        fingerprint(format!("pod-{i}").as_bytes()),
                        ([*i; 16], IpAddr::from([127, 0, 0, *i])),
                    )
                })
                .collect::<Members>()
        };
        let make = |secret| {
            Rule::new(
                [1; 16],
                b"orders",
                &IdentityKey::new(&[secret; 32]).unwrap(),
                1,
                false,
                Counter::new(1, ms(500), 100, ms(500), 256000).unwrap(),
            )
        };
        let key = target()[0];
        for (i, label) in [
            "restart",
            "candidate wins",
            "owner leaves",
            "drain and rotate",
            "two changes",
            "same owner",
        ]
        .iter()
        .enumerate()
        {
            let mut r = Routing::default();
            let mut rule = make(55);
            let w = rule.counter.window;
            let initial = if i == 1 {
                members(&[1])
            } else {
                members(&[1, 2])
            };
            r.activate(initial.clone(), [1; 16], &rule, ms(0));
            let prior = r.route(key, ms(999), w).unwrap();
            assert_eq!(rule.counter.decide(key, ms(999)), Decision::Allow);
            assert!(matches!(
                rule.counter.decide(key, ms(999)),
                Decision::Exhausted(_)
            ));
            r.ready = false;
            assert!(r.route(key, ms(1000), w).is_none());
            let mut next = members(&[1, 2]);
            match i {
                0 => next.get_mut(&fingerprint(b"pod-2")).unwrap().0 = [9; 16],
                1 => assert_eq!(prior.0, [1; 16]),
                2 => next = members(&[1]),
                3 => {
                    assert!(r.route(key, ms(1499), w).is_none());
                    rule = make(56);
                    r = Routing::default();
                }
                4 => {
                    r.activate(members(&[1]), [2; 16], &rule, ms(1001));
                    assert!(r.route(key, ms(1099), w).is_none());
                }
                _ => assert_eq!(prior.0, [2; 16]),
            }
            let t = match i {
                3 => 1500,
                4 => 1100,
                _ => 1001,
            };
            r.activate(next, [3; 16], &rule, ms(t));
            let at = r.route(key, ms(t), w);
            if i == 5 {
                assert_eq!(at, Some(prior));
                assert_eq!(
                    rule.counter.decide(key, ms(t)),
                    Decision::Exhausted(ms(498))
                );
            }
            let after = r.route(key, ms(t + 500), w).unwrap();
            let expected = match i {
                0 => 9,
                2 => 1,
                _ => 2,
            };
            report::compare(
                &format!("T28.{:03}", i + 1),
                "owner::simulated_transition",
                "sim",
                label,
                (i == 5, i == 5, [expected; 16], true),
                (
                    at.is_some(),
                    r.route(key, ms(t + 499), w).is_some(),
                    after.0,
                    r.route(target()[1], ms(t + 500), w).is_some(),
                ),
            );
        }
    }
    #[test]
    fn split_identity_view() {
        let members = |base: u8| {
            [base, base + 1]
                .map(|n| (fingerprint(&[n]), ([n; 16], IpAddr::from([127, 0, 0, n]))))
                .into_iter()
                .collect::<Members>()
        };
        let make = || {
            Rule::new(
                [1; 16],
                b"user",
                &IdentityKey::new(&[17; 32]).unwrap(),
                1,
                false,
                Counter::new(10, ms(1000), 20, ms(1000), 65536).unwrap(),
            )
        };
        let key = Pseudonym([42; 32]);
        let mut owners = Vec::new();
        let mut grants = Vec::new();
        let mut restored = Vec::new();
        let mut joined = members(1);
        joined.extend(members(3));
        let mut admitted = 0;
        for i in [1, 3] {
            let mut r = Routing::default();
            let rule = make();
            r.activate(members(i), [i; 16], &rule, ms(100));
            owners.push(r.route(key, ms(1100), rule.counter.window).unwrap());
            for _ in 0..100 {
                admitted += usize::from(rule.counter.decide(key, ms(1100)) == Decision::Allow);
            }
            grants.push(admitted - grants.iter().sum::<usize>());
            r.ready = false;
            assert!(r.route(key, ms(2200), rule.counter.window).is_none());
            r.activate(joined.clone(), [5; 16], &rule, ms(2201));
            restored.push(r.route(key, ms(3201), rule.counter.window).unwrap());
        }
        assert_ne!(owners[0], owners[1]);
        assert_eq!(admitted, 20);
        report::compare(
            "T28.007",
            "owner::split_view",
            "sim",
            "grants per view, global excess, common owner after DNS restoration",
            (vec![10, 10], 10, true),
            (grants, admitted - 10, restored[0] == restored[1]),
        );
    }

    #[cfg(all(feature = "inbound", feature = "config-toml"))]
    #[tokio::test]
    async fn identity_modes() {
        use crate::{
            Config, Guard, InboundPolicy, KeyLimits, OwnerConfig, Quota,
            inbound::{Decision as Inbound, Identity},
        };
        let mut observed = Vec::new();
        for compatible in [true, false] {
            let cp = port();
            let mut rp = port();
            while rp == cp {
                rp = port();
            }
            let source = format!(
                r#"
[cluster]
mode="peer"
cluster_id="lab"
dns_name="control.loopback.invalid."
udp_port={cp}
max_senders=4
min_expected=2
tick_ms=25
dns_refresh_ms=100
peer_stale_ms=250
stable_ms=300
dns_stale_ms=500
max_clock_skew_ms=500
key_file="transport"
[cluster.owner]
udp_port={rp}
timeout_ms=100
max_pending=64
identity_key_version="v1"
identity_key_file="identity"
[inbound.policies.orders]
mode="keyed_owner"
key="tenant_user"
requests=1
seconds=1
idle_ttl_seconds=10
max_keys=10
"#
            );
            let mut policies = Vec::new();
            for i in 1..=2 {
                let secret = if compatible || i == 1 { 17 } else { 18 };
                let cred = || {
                    Credentials::new(format!("pod-{i}"), [127, 0, 0, i].into(), vec![9; 32])
                        .unwrap()
                };
                let parse = |s: &str| {
                    Config::from_toml_with_secrets(s, |_| Some(cred()), |_| Some(vec![secret; 32]))
                };
                let cfg = PeerConfig {
                    cluster_id: "lab".into(),
                    dns_name: "control.loopback.invalid.".into(),
                    confirmation_dns_name: None,
                    udp_port: cp,
                    max_senders: 4,
                    min_expected: 2,
                    tick_ms: 25,
                    dns_refresh_ms: 100,
                    peer_stale_ms: 250,
                    stable_ms: 300,
                    dns_stale_ms: 500,
                    max_clock_skew_ms: 500,
                    credentials: Some(cred()),
                };
                let rust = Config::builder()
                    .cluster(cfg)
                    .owner(
                        OwnerConfig::new(vec![secret; 32], "v1")
                            .udp_port(rp)
                            .max_pending(64)
                            .timeout(ms(100)),
                    )
                    .inbound(
                        InboundPolicy::new("orders")
                            .key_by(
                                "tenant_user",
                                KeyLimits {
                                    max_keys: 10,
                                    idle: ms(10000),
                                },
                            )
                            .quota(Quota::keyed_owner(1, ms(1000))),
                    )
                    .build()
                    .unwrap();
                let toml = parse(&source).unwrap();
                assert_eq!(toml, rust);
                assert!(parse(&format!("{source}burst=1")).is_err());
                assert!(parse(&source.replace("seconds=1\n", "seconds=11\n")).is_err());
                let guard = Guard::start(if i == 1 { toml } else { rust }, 7)
                    .await
                    .unwrap();
                policies.push(guard.inbound.unwrap().policy("orders").unwrap());
            }
            tokio::time::sleep(ms(1600)).await;
            let id = Some(Identity(target()[0].0));
            let deadline = || std::time::Instant::now() + ms(200);
            assert_eq!(policies[0].check(id), Inbound::Unavailable);
            let mut decisions = Vec::new();
            for policy in policies {
                decisions.push(match policy.check_async(id, deadline()).await {
                    Inbound::Allow => 200,
                    Inbound::Reject { .. } => 429,
                    Inbound::Unavailable => 503,
                });
            }
            if compatible {
                report::compare(
                    "T30.003",
                    "config::identity_modes",
                    "config",
                    "sync unavailable then async across TOML and Rust",
                    vec![200, 429],
                    decisions.clone(),
                );
            }
            observed.extend(decisions);
        }
        report::compare(
            "T30.004",
            "config::identity_secret_mismatch",
            "config",
            "matching transport, matching then mismatched identity secrets",
            vec![200, 429, 503, 503],
            observed,
        );
    }
}

#[cfg(all(test, any(feature = "inbound", feature = "outbound")))]
#[test]
fn direction_and_generation_are_bound() {
    let make = |direction, version, byte| {
        let config = crate::OwnerConfig::new(vec![byte; 32], version);
        let counter = Counter::new(
            10,
            Duration::from_secs(1),
            10,
            Duration::from_secs(2),
            1024 * 1024,
        )
        .unwrap();
        Rule::configured(direction, "orders", "user", &config, false, counter)
            .unwrap()
            .announcement()
    };
    let incoming = make(1, "v1", 44);
    let outgoing = make(2, "v1", 44);
    let rotated = make(1, "v2", 45);
    assert_eq!((incoming.direction, outgoing.direction), (1, 2));
    assert_ne!(incoming.id, outgoing.id);
    assert_ne!(incoming.generation, rotated.generation);
    assert_ne!(incoming.policy, make(1, "v1", 45).policy);
    assert_eq!(incoming.policy, make(1, "v1", 44).policy);
}
