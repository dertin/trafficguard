//! Track the lifetime of full response buffers, including retained clones.
use bytes::Bytes;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering::SeqCst},
};
#[derive(Default)]
pub(super) struct Meter {
    pub current: AtomicUsize,
    pub peak: AtomicUsize,
}
struct OwnedBody(Bytes, Arc<Meter>);
impl AsRef<[u8]> for OwnedBody {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}
impl Drop for OwnedBody {
    fn drop(&mut self) {
        self.1.current.fetch_sub(self.0.len(), SeqCst);
    }
}
impl Meter {
    pub fn track(self: &Arc<Self>, body: Bytes) -> Bytes {
        let current = self.current.fetch_add(body.len(), SeqCst) + body.len();
        self.peak.fetch_max(current, SeqCst);
        Bytes::from_owner(OwnedBody(body, self.clone()))
    }
}
