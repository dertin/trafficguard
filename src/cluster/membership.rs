use super::{Channel, Error, Id, Key, Keys, Snapshot, fingerprint, ip};
use crate::PeerConfig;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    sync::OnceLock,
    time::Duration,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    WarmingUp,
    Healthy,
    Degraded,
    UnsafeTopology,
    Draining,
}
pub(super) struct Peer {
    pub(super) sample: Snapshot,
    seen: Duration,
}
#[derive(Default)]
struct Learned {
    until: Duration,
    review: Option<u64>,
    generation: u64,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Restriction {
    Clear,
    Until(Duration),
    Review,
}
#[derive(Debug, Default, Clone, Copy)]
pub struct ControlMetrics {
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub dropped: u64,
    pub invalid_signatures: u64,
    pub restarts: u64,
    #[cfg(feature = "lab-observer")]
    pub session_changes: u64,
    #[cfg(feature = "lab-observer")]
    pub retired_rejections: u64,
    /// The configured confirmation lookup failed or returned a different set.
    pub dns_unconfirmed: bool,
    pub static_safe: bool,
    pub peers_expected: usize,
    pub peers_fresh: usize,
    pub degraded_for: Duration,
    /// Age of the oldest retained peer sample and of the last valid DNS view.
    pub oldest_peer_age: Option<Duration>,
    pub dns_age: Option<Duration>,
    /// Time with fresh peers and a matching membership view.
    pub common_for: Option<Duration>,
}
pub struct Membership {
    #[cfg(feature = "lab-observer")]
    pub(super) timing: super::timing::Timing,
    pub(super) metrics: ControlMetrics,
    #[cfg(any(feature = "inbound", feature = "outbound"))]
    pub(super) flows: BTreeMap<Id, super::distribution::Flow>,
    learned: BTreeMap<(Id, Id, u8), Learned>,
    pub(super) channel: Channel,
    pub(super) config: PeerConfig,
    pub(super) uid: Id,
    pub(super) session: Id,
    members: BTreeSet<IpAddr>,
    // Only addresses, UIDs and sessions enter the digest. Freshness is checked on every read.
    cached_view: OnceLock<Id>,
    pub(super) peers: BTreeMap<IpAddr, Peer>,
    retired: BTreeMap<Id, Duration>,
    dns: Option<Duration>,
    unsafe_view: bool,
    dns_unconfirmed: bool,
    stable_since: Option<Duration>,
    pub(super) stopped: bool,
    pub(super) failed: bool,
    pub(super) sent_sequence: u64,
    pub(super) static_safe: bool,
    pub(super) degraded: Option<Duration>,
}
fn ms(n: u32) -> Duration {
    Duration::from_millis(n.into())
}
impl Membership {
    pub fn new(config: PeerConfig, session: Id, key_id: u32) -> Result<Self, Error> {
        config.validate().map_err(|_| Error::Invalid)?;
        if session == [0; 16] {
            return Err(Error::Invalid);
        }
        let credentials = config.credentials.as_ref().ok_or(Error::Invalid)?;
        let channel = Channel {
            cluster: fingerprint(config.cluster_id.as_bytes()),
            local: credentials.address,
            keys: Keys::new(Key::new(key_id, &credentials.key)?),
            skew_ms: config.max_clock_skew_ms,
        };
        Ok(Self {
            channel,
            uid: fingerprint(credentials.uid.as_bytes()),
            session,
            dns_unconfirmed: config.confirmation_dns_name.is_some(),
            config,
            members: BTreeSet::new(),
            cached_view: OnceLock::new(),
            learned: BTreeMap::new(),
            #[cfg(any(feature = "inbound", feature = "outbound"))]
            flows: BTreeMap::new(),
            peers: BTreeMap::new(),
            retired: BTreeMap::new(),
            dns: None,
            unsafe_view: false,
            stable_since: None,
            stopped: false,
            failed: false,
            #[cfg(feature = "lab-observer")]
            timing: Default::default(),
            sent_sequence: 0,
            metrics: ControlMetrics::default(),
            static_safe: false,
            degraded: None,
        })
    }
    pub(super) fn observation(&self, now: Duration) -> ControlMetrics {
        ControlMetrics {
            static_safe: self.static_safe,
            dns_unconfirmed: self.dns_unconfirmed,
            peers_expected: self.members.len().saturating_sub(1),
            peers_fresh: self
                .peers
                .values()
                .filter(|p| now.saturating_sub(p.seen) < ms(self.config.peer_stale_ms))
                .count(),
            degraded_for: self
                .degraded
                .map_or(Duration::ZERO, |t| now.saturating_sub(t)),
            oldest_peer_age: self
                .peers
                .values()
                .map(|p| now.saturating_sub(p.seen))
                .max(),
            dns_age: self.dns.map(|at| now.saturating_sub(at)),
            common_for: self.stable_since.map(|at| now.saturating_sub(at)),
            ..self.metrics
        }
    }
    pub fn register(&mut self, records: &[super::Record]) -> Result<(), Error> {
        super::validate(records)?;
        if !self.learned.is_empty() || !self.peers.is_empty() {
            return Err(Error::Invalid);
        }
        for r in records {
            self.learned
                .insert((r.id, r.policy, r.direction), Learned::default());
        }
        Ok(())
    }
    pub fn restriction(&self, r: &super::Record, now: Duration) -> Result<Restriction, Error> {
        let signal = self
            .learned
            .get(&(r.id, r.policy, r.direction))
            .ok_or(Error::Invalid)?;
        Ok(if signal.review.is_some() {
            Restriction::Review
        } else if signal.until > now {
            Restriction::Until(signal.until)
        } else {
            Restriction::Clear
        })
    }
    pub fn keys(&mut self) -> &mut Keys {
        &mut self.channel.keys
    }
    pub(super) fn check_confirmation(
        &mut self,
        primary: &BTreeSet<IpAddr>,
        confirmation: impl IntoIterator<Item = IpAddr>,
    ) -> Result<(), Error> {
        let mut reference = BTreeSet::new();
        let mut total = primary.len();
        for address in confirmation {
            if reference.insert(address) && !primary.contains(&address) {
                total += 1;
                if total > self.config.max_senders as usize {
                    self.unsafe_view = true;
                    self.stable_since = None;
                    self.dns_unconfirmed = true;
                    return Err(Error::Capacity);
                }
            }
        }
        self.dns_unconfirmed = primary.is_empty() || *primary != reference;
        if self.dns_unconfirmed {
            self.stable_since = None;
            if self.unsafe_view {
                return Err(Error::Capacity);
            }
        }
        Ok(())
    }

    pub fn discover(
        &mut self,
        addresses: impl IntoIterator<Item = IpAddr>,
        now: Duration,
    ) -> Result<(), Error> {
        self.discover_with_confirmation(addresses, std::iter::empty(), now)
    }

    /// The second set only corroborates the primary view. It never adds peers.
    pub fn discover_with_confirmation(
        &mut self,
        addresses: impl IntoIterator<Item = IpAddr>,
        confirmation: impl IntoIterator<Item = IpAddr>,
        now: Duration,
    ) -> Result<(), Error> {
        let mut members = BTreeSet::new();
        for address in addresses {
            if address.is_ipv4() != self.channel.local.is_ipv4()
                || address.is_unspecified()
                || address.is_multicast()
            {
                self.dns = None;
                self.stable_since = None;
                return Err(Error::Origin);
            }
            members.insert(address);
            if members.len() > self.config.max_senders as usize {
                self.unsafe_view = true;
                self.stable_since = None;
                return Err(Error::Capacity);
            }
        }
        if self.config.confirmation_dns_name.is_some() {
            self.check_confirmation(&members, confirmation)?;
        }
        if !members.contains(&self.channel.local) {
            self.dns = None;
            self.stable_since = None;
            return Err(Error::Origin);
        }
        if members != self.members || self.unsafe_view {
            self.stable_since = None;
            self.retired.retain(|_, until| *until >= now);
            let removed = self
                .peers
                .iter()
                .filter(|(addr, _)| !members.contains(*addr))
                .map(|(_, p)| p.sample.session)
                .collect::<Vec<_>>();
            if self.retired.len() + removed.len() > 128 {
                self.unsafe_view = true;
                return Err(Error::Capacity);
            }
            for id in removed {
                self.retired
                    .insert(id, now.saturating_add(ms(self.channel.skew_ms) * 2));
            }
            self.peers.retain(|addr, _| members.contains(addr));
            self.members = members;
            self.cached_view.take();
        }
        self.unsafe_view = false;
        self.dns = Some(now);
        Ok(())
    }
    pub fn targets(&self, now: Duration) -> impl Iterator<Item = IpAddr> + '_ {
        let valid = self
            .dns
            .is_some_and(|t| now.saturating_sub(t) < ms(self.config.dns_stale_ms));
        self.members.iter().copied().filter(move |a| {
            valid && !self.static_safe && !self.unsafe_view && *a != self.channel.local
        })
    }
    pub fn receive(
        &mut self,
        from: IpAddr,
        packet: &[u8],
        now: Duration,
        utc_ms: u64,
    ) -> Result<(), Error> {
        if self.stopped || !self.targets(now).any(|a| a == from) {
            return Err(Error::Origin);
        }
        let next = self.channel.decode(from, packet, now, utc_ms)?;
        self.validate_session(from, &next, now)?;
        #[cfg(feature = "lab-observer")]
        let old_session = self
            .peers
            .get(&from)
            .filter(|p| p.sample.session != next.session)
            .map(|p| p.sample.clone());
        if let Some(old) = self.peers.get(&from) {
            if old.sample.session == next.session {
                if old.sample.uid != next.uid || next.sequence <= old.sample.sequence {
                    return Err(Error::Replay);
                }
            } else {
                self.retired.retain(|_, until| *until >= now);
                if self.retired.len() >= 128 {
                    return Err(Error::Capacity);
                }
                self.retired.insert(
                    old.sample.session,
                    now.saturating_add(ms(self.channel.skew_ms) * 2),
                );
                self.stable_since = None;
                self.cached_view.take();
            }
            if old.sample.view != next.view
                || now.saturating_sub(old.seen) >= ms(self.config.peer_stale_ms)
            {
                self.stable_since = None;
            }
        } else {
            self.cached_view.take();
        }
        for record in &next.records {
            self.learn(record, now);
        }
        #[cfg(feature = "lab-observer")]
        self.timing.packet(2, &next);
        self.peers.insert(
            from,
            Peer {
                sample: next,
                seen: now,
            },
        );
        #[cfg(feature = "lab-observer")]
        if let Some(previous) = old_session {
            // Exercise the same post-authentication check with the last
            // authenticated sample for this address after a session change.
            self.metrics.session_changes += 1;
            if self.validate_session(from, &previous, now) == Err(Error::Replay) {
                self.metrics.retired_rejections += 1;
            }
        }
        Ok(())
    }
    fn validate_session(&self, from: IpAddr, next: &Snapshot, now: Duration) -> Result<(), Error> {
        if next.session == self.session
            || next.uid == self.uid
            || self
                .retired
                .get(&next.session)
                .is_some_and(|until| *until >= now)
            || self.peers.iter().any(|(a, p)| {
                *a != from && (p.sample.uid == next.uid || p.sample.session == next.session)
            })
        {
            return Err(Error::Replay);
        }
        Ok(())
    }
    pub(super) fn learn(&mut self, record: &super::Record, now: Duration) {
        // Only locally configured policies may create a restriction. Keep these
        // deadlines independently of membership so removing a peer cannot lift them.

        if let Some(signal) = self
            .learned
            .get_mut(&(record.id, record.policy, record.direction))
        {
            signal.until = signal.until.max(now.saturating_add(ms(record.pause_ms)));
            if record.generation > signal.generation {
                signal.generation = record.generation;
                signal.review = None;
            }
            if record.suspended && record.generation == signal.generation {
                signal.review = Some(record.generation);
            }
        }

        #[cfg(any(feature = "inbound", feature = "outbound"))]
        if record.pause_ms > 0
            && let Some(flow) = self.flows.get_mut(&record.id)
            && flow.record.policy == record.policy
        {
            flow.credit
                .pause(now, now.saturating_add(ms(record.pause_ms)));
        }
    }
    #[cfg(any(feature = "inbound", feature = "outbound"))]
    pub(super) fn destination_pause(&self, now: Duration) -> Restriction {
        let mut until = now;
        for ((_, _, direction), signal) in &self.learned {
            if *direction != 3 {
                continue;
            }
            if signal.review.is_some() {
                return Restriction::Review;
            }
            until = until.max(signal.until);
        }
        if until > now {
            Restriction::Until(until)
        } else {
            Restriction::Clear
        }
    }
    pub fn view(&self, now: Duration) -> Id {
        if self
            .peers
            .values()
            .any(|peer| now.saturating_sub(peer.seen) >= ms(self.config.peer_stale_ms))
        {
            return [0; 16];
        }
        *self.cached_view.get_or_init(|| self.compute_view())
    }
    fn compute_view(&self) -> Id {
        let mut bytes = Vec::with_capacity(48 * self.members.len());
        for addr in &self.members {
            bytes.extend(ip(*addr));
            let (uid, session) = if *addr == self.channel.local {
                (self.uid, self.session)
            } else if let Some(peer) = self.peers.get(addr) {
                (peer.sample.uid, peer.sample.session)
            } else {
                return [0; 16];
            };
            bytes.extend(uid);
            bytes.extend(session);
        }
        fingerprint(&bytes)
    }
    pub fn sample(&self, from: IpAddr) -> Option<(&Snapshot, Duration)> {
        self.peers.get(&from).map(|p| (&p.sample, p.seen))
    }
    pub fn force_static(&mut self, enabled: bool) {
        self.static_safe = enabled;
    }
    pub fn mode(&mut self, now: Duration) -> Mode {
        if self.stopped {
            return Mode::Draining;
        }
        if self.unsafe_view {
            return Mode::UnsafeTopology;
        }
        let stale = self
            .dns
            .is_none_or(|t| now.saturating_sub(t) >= ms(self.config.dns_stale_ms));
        let view = self.view(now);
        if stale
            || self.dns_unconfirmed
            || self.failed
            || self.static_safe
            || self.members.len() < self.config.min_expected as usize
            || self.peers.len() + 1 != self.members.len()
            || self.peers.values().any(|p| {
                p.sample.view != view || now.saturating_sub(p.seen) >= ms(self.config.peer_stale_ms)
            })
        {
            self.stable_since = None;
            self.degraded.get_or_insert(now);
            return Mode::Degraded;
        }
        let since = *self.stable_since.get_or_insert(now);
        if now.saturating_sub(since) < ms(self.config.stable_ms) {
            return Mode::WarmingUp;
        }
        self.degraded = None;
        Mode::Healthy
    }
    pub fn limit(&mut self, now: Duration, previous: u32, target: u32, total: u32) -> u32 {
        let safe = total / self.config.max_senders;
        match self.mode(now) {
            Mode::Draining | Mode::UnsafeTopology => 0,
            Mode::Healthy => crate::fleet::approach(previous, target.min(total)),
            _ if self
                .degraded
                .is_some_and(|t| now.saturating_sub(t) < ms(self.config.stable_ms)) =>
            {
                previous.min(safe)
            }
            _ => safe,
        }
    }
}
#[cfg(any(feature = "inbound", feature = "outbound"))]
impl Membership {
    pub(super) fn peer_samples(&self) -> impl Iterator<Item = (&Snapshot, Duration)> {
        self.peers.values().map(|p| (&p.sample, p.seen))
    }
    pub(super) fn peer_count(&self) -> usize {
        self.peers.len()
    }
}
