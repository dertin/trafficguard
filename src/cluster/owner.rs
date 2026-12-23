//! Per-policy identity decisions. Raw identities never cross the control socket.
use super::{Error, Id};
use ring::{digest, hmac};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    net::IpAddr,
    sync::Mutex,
    time::Duration,
};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pseudonym(pub(super) [u8; 32]);

impl Pseudonym {
    pub fn from_bytes(value: [u8; 32]) -> Self {
        Self(value)
    }
    pub fn into_bytes(self) -> [u8; 32] {
        self.0
    }
}
pub struct IdentityKey(hmac::Key);
pub enum Subject<'a> {
    TenantUser(&'a str, &'a str),
    Tenant(&'a str),
    User(&'a str),
    ApiKeyId(&'a str),
    ClientId(&'a str),
    Ip(IpAddr),
    Registered(&'a str, &'a str),
}
pub struct Context<'a> {
    pub environment: &'a str,
    pub cluster: &'a str,
    pub direction: u8,
    pub policy: &'a str,
    pub issuer: &'a str,
    pub subject: Subject<'a>,
}
impl Context<'_> {
    fn canonical(&self) -> Result<Vec<u8>, Error> {
        if !matches!(self.direction, 1 | 2) {
            return Err(Error::Invalid);
        }
        let ip;
        let (schema, first, second) = match self.subject {
            Subject::TenantUser(a, b) => ("tenant_user", a, Some(b)),
            Subject::Tenant(a) => ("tenant", a, None),
            Subject::User(a) => ("user", a, None),
            Subject::ApiKeyId(a) => ("api_key_id", a, None),
            Subject::ClientId(a) => ("client_id", a, None),
            Subject::Ip(a) => {
                ip = a.to_canonical().to_string();
                ("ip", ip.as_str(), None)
            }
            Subject::Registered(alias, a) => ("registered", alias, Some(a)),
        };
        let mut bytes = b"TGID\x01".to_vec();
        let direction = [self.direction];
        let fields = [
            self.environment.as_bytes(),
            self.cluster.as_bytes(),
            &direction,
            self.policy.as_bytes(),
            schema.as_bytes(),
            self.issuer.as_bytes(),
            first.as_bytes(),
        ];
        for (i, field) in fields
            .into_iter()
            .chain(second.map(str::as_bytes))
            .enumerate()
        {
            if field.is_empty()
                || field.len() > 256
                || (i != 2 && field.iter().any(u8::is_ascii_control))
            {
                return Err(Error::Invalid);
            }
            bytes.push((i + 1) as u8);
            bytes.extend((field.len() as u16).to_be_bytes());
            bytes.extend(field);
        }
        Ok(bytes)
    }
}
impl IdentityKey {
    pub fn new(secret: &[u8]) -> Result<Self, Error> {
        if secret.len() < 32 {
            return Err(Error::Invalid);
        }
        Ok(Self(hmac::Key::new(hmac::HMAC_SHA256, secret)))
    }
    pub fn pseudonym(&self, context: &Context<'_>) -> Result<Pseudonym, Error> {
        let tag = hmac::sign(&self.0, &context.canonical()?);
        Ok(Pseudonym(tag.as_ref().try_into().expect("HMAC-SHA256")))
    }
}
pub fn responsible(key: Pseudonym, members: &[Id]) -> Result<Id, Error> {
    if !(1..=32).contains(&members.len()) {
        return Err(Error::Invalid);
    }
    let mut best = None;
    for (i, uid) in members.iter().enumerate() {
        if members[..i].contains(uid) {
            return Err(Error::Invalid);
        }
        let mut hash = digest::Context::new(&digest::SHA256);
        hash.update(b"TGHRW\x01");
        hash.update(&key.0);
        hash.update(uid);
        let score: [u8; 32] = hash.finish().as_ref().try_into().expect("SHA256");
        best = best.max(Some((score, *uid)));
    }
    best.map(|(_, id)| id).ok_or(Error::Invalid)
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Decision {
    Allow,
    Exhausted(Duration),
    Unavailable,
}
struct Entry {
    marks: VecDeque<u64>,
    last: u64,
}
#[derive(Default)]
struct Table {
    identities: BTreeMap<Pseudonym, Entry>,
    idle: BTreeSet<(u64, Pseudonym)>,
    last: u64,
}
pub struct Counter {
    limit: usize,
    window: u64,
    ttl: u64,
    max: usize,
    table: Mutex<Table>,
}
impl Counter {
    pub fn new(
        limit: usize,
        window: Duration,
        max: usize,
        ttl: Duration,
        byte_budget: usize,
    ) -> Result<Self, Error> {
        if limit == 0 || window.is_zero() || max == 0 || ttl < window {
            return Err(Error::Invalid);
        }
        // Include both B-tree indices in the conservative per-entry reservation.
        let bytes = limit
            .checked_mul(8)
            .and_then(|v| v.checked_add(1024))
            .and_then(|v| v.checked_mul(max))
            .ok_or(Error::Capacity)?;
        if bytes > byte_budget {
            return Err(Error::Capacity);
        }
        Ok(Self {
            limit,
            window: window.as_nanos().try_into().map_err(|_| Error::Invalid)?,
            ttl: ttl.as_nanos().try_into().map_err(|_| Error::Invalid)?,
            max,
            table: Mutex::default(),
        })
    }
    /// One monotonic time domain per counter. Denials never add a timestamp.
    pub fn decide(&self, key: Pseudonym, now: Duration) -> Decision {
        let Ok(mut guard) = self.table.lock() else {
            return Decision::Unavailable;
        };
        let Ok(stamp) = u64::try_from(now.as_nanos()) else {
            return Decision::Unavailable;
        };
        let now = guard.last.max(stamp);
        guard.last = now;
        let Table {
            identities, idle, ..
        } = &mut *guard;
        for _ in 0..16 {
            let Some(&(last, id)) = idle.first() else {
                break;
            };
            if now - last < self.ttl {
                break;
            }
            idle.pop_first();
            identities.remove(&id);
        }
        if let Some(entry) = identities.get(&key) {
            idle.remove(&(entry.last, key));
        } else if identities.len() >= self.max {
            return Decision::Unavailable;
        }
        let entry = identities.entry(key).or_insert_with(|| Entry {
            marks: VecDeque::with_capacity(self.limit),
            last: now,
        });
        entry.last = now;
        idle.insert((now, key));
        while entry.marks.front().is_some_and(|t| now - *t >= self.window) {
            entry.marks.pop_front();
        }
        if entry.marks.len() == self.limit {
            return Decision::Exhausted(Duration::from_nanos(self.window - (now - entry.marks[0])));
        }
        entry.marks.push_back(now);
        Decision::Allow
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_vectors() {
        let context = Context {
            environment: "lab",
            cluster: "orders",
            direction: 1,
            policy: "read",
            issuer: "issuer",
            subject: Subject::TenantUser("A", "42"),
        };
        assert_eq!(
            context.canonical().unwrap(),
            include_bytes!("../../docs/fixtures/identity.bin")
        );
        let key = IdentityKey::new(&[55; 32])
            .unwrap()
            .pseudonym(&context)
            .unwrap();
        assert!(key.0 == *include_bytes!("../../docs/fixtures/pseudonym.bin"));
        let members: Vec<_> = (0..4)
            .map(|i| super::super::fingerprint(format!("pod-{i}").as_bytes()))
            .collect();
        super::report::compare(
            "T25.046",
            "owner::rendezvous_assignment",
            "owner",
            "independent canonical, pseudonym and HRW vectors",
            *include_bytes!("../../docs/fixtures/winner.bin"),
            responsible(key, &members).unwrap(),
        );
    }
}
#[cfg(feature = "lab-observer")]
mod observation;
#[cfg(feature = "lab-observer")]
pub use observation::{OwnerEvent, observed_query};
mod rpc;
mod service;
#[cfg(feature = "outbound")]
pub(crate) use service::Grant;
pub use service::{OwnerMetrics, Rule, Service};

#[cfg(test)]
mod report {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/scripts/observations.rs"
    ));
}
#[cfg(test)]
#[test]
fn key_capacity() {
    let limit = 50_000;
    let second = Duration::from_secs(1);
    let budget = limit * (1024 + 80);
    assert!(Counter::new(10, second, limit, second, budget - 1).is_err());
    let c = Counter::new(10, second, limit, second, budget).unwrap();
    let key = |i: usize| {
        let mut bytes = [0; 32];
        bytes[..8].copy_from_slice(&(i as u64).to_be_bytes());
        Pseudonym(bytes)
    };
    for i in 0..limit {
        assert_eq!(c.decide(key(i), Duration::ZERO), Decision::Allow);
    }
    let before = Duration::from_millis(999);
    for _ in 0..9 {
        assert_eq!(c.decide(key(0), before), Decision::Allow);
    }
    assert!(matches!(c.decide(key(0), before), Decision::Exhausted(_)));
    report::compare(
        "T29.001",
        "owner::key_capacity",
        "owner-load",
        "new key at max_keys",
        Decision::Unavailable,
        c.decide(key(limit), before),
    );
    let mut us = Vec::new();
    for i in 0..limit.div_ceil(16) {
        let start = std::time::Instant::now();
        assert_eq!(c.decide(key(limit + i), second), Decision::Allow);
        us.push(start.elapsed().as_micros());
        let table = c.table.lock().unwrap();
        assert_eq!(table.identities.len(), table.idle.len());
        assert!(table.identities.len() <= limit);
    }
    assert_eq!(
        c.table.lock().unwrap().identities.len(),
        1 + limit.div_ceil(16)
    );
    assert_eq!(c.decide(key(0), second), Decision::Allow);
    report::compare(
        "T29.002",
        "owner::key_capacity",
        "owner-load",
        "active tenant retains debt after cleanup",
        Decision::Exhausted(before),
        c.decide(key(0), second),
    );
    us.sort_unstable();
    report::compare(
        "T29.006",
        "owner::key_capacity",
        "owner-load",
        &format!(
            "keys after mass expiry, p99 cleanup {} us",
            us[us.len() * 99 / 100]
        ),
        1 + limit.div_ceil(16),
        c.table.lock().unwrap().identities.len(),
    );
    println!(
        "keys={limit} reserved_bytes={budget} cleanup_us p50={} p95={} p99={} max={}",
        us[us.len() / 2],
        us[us.len() * 95 / 100],
        us[us.len() * 99 / 100],
        us.last().unwrap()
    );
}

#[cfg(fuzzing)]
pub fn exercise_decoder(bytes: &[u8]) {
    use super::{Channel, Key, Keys};
    let channel = Channel {
        local: [127, 0, 0, 1].into(),
        cluster: [1; 16],
        keys: Keys::new(Key::new(1, &[7; 32]).unwrap()),
        skew_ms: 100,
    };
    let binding = rpc::Binding {
        view: [2; 16],
        policy: [3; 16],
        schema: [4; 16],
        query: [5; 16],
        generation: 1,
        key: Pseudonym([6; 32]),
        shadow: false,
    };
    let packet = rpc::Packet {
        from: [8; 16],
        to: [9; 16],
        seq: 1,
        binding: binding.clone(),
        answer: None,
    };
    let valid = packet.encode(&channel, channel.local, 100).unwrap();
    let decode =
        |input: &[u8]| rpc::Packet::decode(input, &channel, packet.to, Duration::ZERO, 100);
    let _ = decode(bytes);
    let mut changed = valid.clone();
    for (dst, src) in changed.iter_mut().zip(bytes) {
        *dst ^= *src;
    }
    if changed != valid {
        assert!(decode(&changed).is_err());
    }
    assert!(decode(&valid).unwrap().binding == binding);
}
