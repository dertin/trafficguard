use super::Error;
use std::{
    net::{IpAddr, ToSocketAddrs},
    sync::{Mutex, mpsc},
    thread,
    time::Duration,
};
use tokio::{sync::oneshot, time::timeout};

type Addresses = <(String, u16) as ToSocketAddrs>::Iter;
type Reply = oneshot::Sender<Option<Addresses>>;

// Periodic lookups on Tokio's shared blocking pool can keep unrelated idle
// threads alive. Each discovery name has one worker across supervisor restarts.
pub(super) struct Resolver {
    address: (String, u16),
    worker: Mutex<Option<Worker>>,
}

struct Worker {
    requests: mpsc::SyncSender<Reply>,
    thread: thread::JoinHandle<()>,
}

impl Worker {
    fn start(address: (String, u16)) -> Result<Self, Error> {
        let (requests, rx) = mpsc::sync_channel::<Reply>(1);
        let thread = thread::Builder::new()
            .name("tg-discovery".into())
            .spawn(move || {
                // Closing the sender stops the worker after any OS lookup in progress.
                for reply in rx {
                    if !reply.is_closed() {
                        let _ = reply.send(address.to_socket_addrs().ok());
                    }
                }
            })
            .map_err(|_| Error::Io)?;
        Ok(Self { requests, thread })
    }
}

impl Resolver {
    pub(super) fn new(name: String, port: u16) -> Self {
        Self {
            address: (name, port),
            worker: Mutex::new(None),
        }
    }

    #[cfg(test)]
    pub(super) fn name(&self) -> &str {
        &self.address.0
    }

    pub(super) async fn resolve(
        &self,
        period: Duration,
    ) -> Result<Option<impl Iterator<Item = IpAddr> + use<>>, Error> {
        let (reply, answer) = oneshot::channel();
        {
            let mut slot = self.worker.lock().map_err(|_| Error::Io)?;
            let worker = match slot.as_ref() {
                Some(worker) if !worker.thread.is_finished() => worker,
                _ => slot.insert(Worker::start(self.address.clone())?),
            };
            match worker.requests.try_send(reply) {
                Ok(()) => {}
                Err(mpsc::TrySendError::Full(_)) => return Ok(None),
                Err(mpsc::TrySendError::Disconnected(_)) => return Err(Error::Io),
            }
        }
        // A late answer is tied to this request and cannot refresh the next view.
        match timeout(period, answer).await {
            Ok(Ok(addresses)) => Ok(addresses.map(|items| items.map(|a| a.ip()))),
            Ok(Err(_)) => Err(Error::Io),
            Err(_) => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reuses_one_worker_and_stops_on_disconnect() {
        let mut resolver = Resolver::new("127.0.0.1".into(), 7946);
        let mut id = None;
        for _ in 0..12 {
            let mut ips = resolver
                .resolve(Duration::from_secs(2))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(ips.next(), Some([127, 0, 0, 1].into()));
            let worker = resolver.worker.get_mut().unwrap().as_ref().unwrap();
            let current = worker.thread.thread().id();
            assert_eq!(*id.get_or_insert(current), current);
        }
        let Worker { requests, thread } = resolver.worker.get_mut().unwrap().take().unwrap();
        drop(requests);
        thread.join().unwrap();
    }

    #[tokio::test]
    async fn stalled_lookup_has_bounded_backlog_and_cannot_publish_late() {
        let mut resolver = Resolver::new("127.0.0.1".into(), 7946);
        let (requests, rx) = mpsc::sync_channel(1);
        let (release, wait) = mpsc::channel();
        let thread = thread::spawn(move || {
            let _ = wait.recv_timeout(Duration::from_secs(5));
        });
        *resolver.worker.get_mut().unwrap() = Some(Worker { requests, thread });
        let other = Resolver::new("127.0.0.2".into(), 7946);
        let (primary, reference) = tokio::try_join!(
            resolver.resolve(Duration::from_millis(10)),
            other.resolve(Duration::from_secs(2)),
        )
        .unwrap();
        assert!(primary.is_none());
        assert_eq!(reference.unwrap().next(), Some([127, 0, 0, 2].into()));
        let result = timeout(
            Duration::from_secs(1),
            resolver.resolve(Duration::from_secs(10)),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(result.is_none());
        let late = rx.try_recv().unwrap();
        assert!(late.send(None).is_err());
        assert!(rx.try_recv().is_err());
        release.send(()).unwrap();
        let worker = resolver.worker.get_mut().unwrap().take().unwrap();
        worker.thread.join().unwrap();
    }
}
