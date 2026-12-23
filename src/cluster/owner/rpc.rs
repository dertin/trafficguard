use super::{Decision, Pseudonym};
use crate::cluster::{Channel, Error, Id, field, ip};
use ring::hmac;
use std::{net::IpAddr, time::Duration};

#[derive(Default)]
pub(super) struct Replay {
    high: u64,
    bits: u128,
}
impl Replay {
    pub fn claim(&mut self, n: u64) -> bool {
        if n == 0 {
            return false;
        }
        if n > self.high {
            let shift = n - self.high;
            self.bits = if shift >= 128 { 0 } else { self.bits << shift };
            self.high = n;
        }
        let age = self.high - n;
        if age >= 128 || (self.bits >> age) & 1 != 0 {
            return false;
        }
        self.bits |= 1 << age;
        true
    }
}
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Binding {
    pub view: Id,
    pub policy: Id,
    pub schema: Id,
    pub query: Id,
    pub generation: u64,
    pub key: Pseudonym,
    pub shadow: bool,
}
pub(super) struct Packet {
    pub from: Id,
    pub to: Id,
    pub seq: u64,
    pub binding: Binding,
    pub answer: Option<Decision>,
}
impl Packet {
    pub fn encode(
        &self,
        channel: &Channel,
        destination: IpAddr,
        utc: u64,
    ) -> Result<Vec<u8>, Error> {
        let (code, delay) = match self.answer {
            None => (0, 0u64),
            Some(Decision::Allow) => (1, 0),
            Some(Decision::Exhausted(d)) => {
                (2, d.as_nanos().try_into().map_err(|_| Error::Invalid)?)
            }
            Some(Decision::Unavailable) => (3, 0),
        };
        let mut b = Vec::with_capacity(240);
        b.extend(b"TGRI\x01");
        b.extend([
            if code == 0 { 2 } else { 3 },
            u8::from(self.binding.shadow),
            code,
        ]);
        b.extend(channel.keys.active.id.to_be_bytes());
        b.extend([0; 4]);
        for id in [
            channel.cluster,
            self.from,
            self.to,
            self.binding.view,
            self.binding.policy,
            self.binding.schema,
            self.binding.query,
        ] {
            b.extend(id);
        }
        for n in [self.seq, utc, self.binding.generation, delay] {
            b.extend(n.to_be_bytes());
        }
        b.extend(self.binding.key.0);
        b.extend(ip(destination));
        let tag = hmac::sign(&channel.keys.active.key, &b);
        b.extend(tag.as_ref());
        Ok(b)
    }
    pub fn decode(
        b: &[u8],
        channel: &Channel,
        session: Id,
        now: Duration,
        utc: u64,
    ) -> Result<Self, Error> {
        if b.len() != 240 || &b[..5] != b"TGRI\x01" || b[6] > 1 || b[12..16] != [0; 4] {
            return Err(Error::Invalid);
        }
        channel
            .keys
            .verify(u32::from_be_bytes(field(b, 8)), &b[..208], &b[208..], now)?;
        if b[16..32] != channel.cluster || b[48..64] != session || b[192..208] != ip(channel.local)
        {
            return Err(Error::Origin);
        }
        if u64::from_be_bytes(field(b, 136)).abs_diff(utc) > u64::from(channel.skew_ms) {
            return Err(Error::Expired);
        }
        let delay = u64::from_be_bytes(field(b, 152));
        let answer = match (b[5], b[7], delay) {
            (2, 0, 0) => None,
            (3, 1, 0) => Some(Decision::Allow),
            (3, 2, n) if n > 0 => Some(Decision::Exhausted(Duration::from_nanos(n))),
            (3, 3, 0) => Some(Decision::Unavailable),
            _ => return Err(Error::Invalid),
        };
        Ok(Self {
            from: field(b, 32),
            to: session,
            seq: u64::from_be_bytes(field(b, 128)),
            binding: Binding {
                view: field(b, 64),
                policy: field(b, 80),
                schema: field(b, 96),
                query: field(b, 112),
                generation: u64::from_be_bytes(field(b, 144)),
                key: Pseudonym(field(b, 160)),
                shadow: b[6] == 1,
            },
            answer,
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn claim_only_once() {
        let mut replay = Replay::default();
        for (seq, accept) in [
            (0, false),
            (1, true),
            (1, false),
            (4, true),
            (2, true),
            (3, true),
            (2, false),
            (257, true),
            (129, false),
            (130, true),
            (130, false),
            (u64::MAX, true),
            (4, false),
        ] {
            assert_eq!(replay.claim(seq), accept);
        }
    }
}
