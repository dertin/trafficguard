//! Authenticated single-page control snapshots. See docs/wire-v1.md.
use ring::{digest, hmac};
use std::{collections::BTreeSet, net::IpAddr, time::Duration};

pub type Id = [u8; 16];
pub fn fingerprint(input: &[u8]) -> Id {
    digest::digest(&digest::SHA256, input).as_ref()[..16]
        .try_into()
        .expect("SHA256 prefix")
}
pub fn policy_id(direction: u8, alias: &str) -> Id {
    fingerprint(&[&[direction], alias.as_bytes()].concat())
}
fn ip(address: IpAddr) -> Id {
    match address {
        IpAddr::V4(a) => a.to_ipv6_mapped().octets(),
        IpAddr::V6(a) => a.octets(),
    }
}
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Error {
    Invalid,
    Authentication,
    Expired,
    Origin,
    Replay,
    Capacity,
    Io,
}
pub struct Key {
    id: u32,
    key: hmac::Key,
}
impl Key {
    pub fn new(id: u32, secret: &[u8]) -> Result<Self, Error> {
        if secret.len() < 32 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            id,
            key: hmac::Key::new(hmac::HMAC_SHA256, secret),
        })
    }
}
pub struct Keys {
    active: Key,
    alternate: Option<(Key, Duration)>,
}
impl Keys {
    pub fn new(active: Key) -> Self {
        Self {
            active,
            alternate: None,
        }
    }
    pub fn stage(&mut self, key: Key, until: Duration) -> Result<(), Error> {
        if key.id == self.active.id || self.alternate.is_some() {
            return Err(Error::Invalid);
        }
        self.alternate = Some((key, until));
        Ok(())
    }
    pub fn promote(&mut self, now: Duration) -> Result<(), Error> {
        let Some((key, until)) = &mut self.alternate else {
            return Err(Error::Invalid);
        };
        if now >= *until {
            return Err(Error::Expired);
        }
        std::mem::swap(key, &mut self.active);
        Ok(())
    }
    pub fn retire(&mut self) {
        self.alternate = None;
    }
    fn verify(&self, id: u32, data: &[u8], tag: &[u8], now: Duration) -> Result<(), Error> {
        let signer = if id == self.active.id {
            &self.active
        } else if let Some((key, until)) = &self.alternate
            && now < *until
            && key.id == id
        {
            key
        } else {
            return Err(Error::Authentication);
        };
        hmac::verify(&signer.key, data, tag).map_err(|_| Error::Authentication)
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub id: Id,
    pub policy: Id,
    pub direction: u8,
    pub suspended: bool,
    pub demand: u32,
    pub pause_ms: u32,
    pub ceiling: u32,
    pub valid_ms: u32,
    pub generation: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub view: Id,
    pub uid: Id,
    pub session: Id,
    pub sequence: u64,
    pub utc_ms: u64,
    pub records: Vec<Record>,
}
pub fn validate(records: &[Record]) -> Result<(), Error> {
    if !(1..=16).contains(&records.len()) {
        return Err(Error::Capacity);
    }
    let mut ids = BTreeSet::new();
    for r in records {
        if !ids.insert(r.id)
            || !(1..=3).contains(&r.direction)
            || r.pause_ms > 86400000
            || r.valid_ms > 86400000
            || (r.valid_ms == 0 && r.ceiling != 0)
            || (r.direction == 3 && (r.demand != 0 || r.valid_ms != 0))
        {
            return Err(Error::Invalid);
        }
    }
    Ok(())
}

pub struct Channel {
    pub cluster: Id,
    pub local: IpAddr,
    pub keys: Keys,
    pub skew_ms: u32,
}
impl Channel {
    pub fn encode(&self, to: IpAddr, s: &Snapshot) -> Result<Vec<u8>, Error> {
        validate(&s.records)?;
        if s.sequence == 0 || s.session == [0; 16] {
            return Err(Error::Invalid);
        }
        let len = 176 + 64 * s.records.len();
        let mut b = Vec::with_capacity(len);
        b.extend(b"TGRD\x01\x01");
        b.extend((len as u16).to_be_bytes());
        b.extend(self.keys.active.id.to_be_bytes());
        b.extend((s.records.len() as u32).to_be_bytes());
        for value in [
            self.cluster,
            fingerprint(b"TGRD/1"),
            s.view,
            s.uid,
            s.session,
        ] {
            b.extend(value);
        }
        b.extend(s.sequence.to_be_bytes());
        b.extend(s.utc_ms.to_be_bytes());
        b.extend(ip(to));
        b.extend(ip(self.local));
        for r in &s.records {
            b.extend(r.id);
            b.extend(r.policy);
            b.extend([r.direction, u8::from(r.suspended), 0, 0]);
            for n in [r.demand, r.pause_ms, r.ceiling, r.valid_ms] {
                b.extend(n.to_be_bytes());
            }
            b.extend(r.generation.to_be_bytes());
            b.extend([0; 4]);
        }
        let tag = hmac::sign(&self.keys.active.key, &b);
        b.extend(tag.as_ref());
        Ok(b)
    }
    pub fn decode(
        &self,
        from: IpAddr,
        b: &[u8],
        now: Duration,
        utc_ms: u64,
    ) -> Result<Snapshot, Error> {
        if !(240..=1200).contains(&b.len())
            || b[..6] != *b"TGRD\x01\x01"
            || usize::from(u16::from_be_bytes(field(b, 6))) != b.len()
        {
            return Err(Error::Invalid);
        }
        let n = u32::from_be_bytes(field(b, 12));
        if !(1..=16).contains(&n) || b.len() != 176 + 64 * n as usize {
            return Err(Error::Invalid);
        }
        let (data, tag) = b.split_at(b.len() - 32);
        self.keys
            .verify(u32::from_be_bytes(field(b, 8)), data, tag, now)?;
        if b[16..32] != self.cluster
            || b[32..48] != fingerprint(b"TGRD/1")
            || b[112..128] != ip(self.local)
            || b[128..144] != ip(from)
        {
            return Err(Error::Origin);
        }
        let stamp = u64::from_be_bytes(field(b, 104));
        if stamp.abs_diff(utc_ms) > u64::from(self.skew_ms) {
            return Err(Error::Expired);
        }
        let sequence = u64::from_be_bytes(field(b, 96));
        let session = field(b, 80);
        if sequence == 0 || session == [0; 16] {
            return Err(Error::Invalid);
        }
        let mut records = Vec::with_capacity(n as usize);
        for r in data[144..].as_chunks::<64>().0 {
            if r[33] > 1 || r[34..36] != [0; 2] || r[60..] != [0; 4] {
                return Err(Error::Invalid);
            }
            records.push(Record {
                id: field(r, 0),
                policy: field(r, 16),
                direction: r[32],
                suspended: r[33] == 1,
                demand: u32::from_be_bytes(field(r, 36)),
                pause_ms: u32::from_be_bytes(field(r, 40)),
                ceiling: u32::from_be_bytes(field(r, 44)),
                valid_ms: u32::from_be_bytes(field(r, 48)),
                generation: u64::from_be_bytes(field(r, 52)),
            });
        }
        validate(&records)?;
        Ok(Snapshot {
            view: field(b, 48),
            uid: field(b, 64),
            session,
            sequence,
            utc_ms: stamp,
            records,
        })
    }
}
// Called only with a length-checked fixed-size header or record.
fn field<const N: usize>(input: &[u8], offset: usize) -> [u8; N] {
    input[offset..offset + N]
        .try_into()
        .expect("fixed wire field")
}

mod membership;
#[cfg(feature = "lab-observer")]
mod timing;
pub use membership::{ControlMetrics, Membership, Mode, Restriction};
mod runtime;
pub use runtime::Control;
#[cfg(any(feature = "inbound", feature = "outbound"))]
mod distribution;
#[cfg(any(feature = "inbound", feature = "outbound"))]
pub use distribution::Guard;
#[cfg(feature = "keyed-cluster")]
pub mod owner;

// The lab uses one port on both loopback addresses. A port returned and
// immediately dropped by bind(0) can otherwise be reused by another test.
#[cfg(test)]
pub(crate) fn test_port() -> u16 {
    use std::{net::UdpSocket, sync::Mutex};
    static ASSIGNED: Mutex<BTreeSet<u16>> = Mutex::new(BTreeSet::new());
    for _ in 0..128 {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        if !matches!(port, 7946 | 7947)
            && UdpSocket::bind(("127.0.0.2", port)).is_ok()
            && ASSIGNED.lock().unwrap().insert(port)
        {
            return port;
        }
    }
    panic!("could not allocate a distinct UDP test port")
}
