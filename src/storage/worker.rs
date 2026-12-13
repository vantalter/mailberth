//! The only writer. Never give a network stream to a database operation.
use super::{Error, Result, Store};
use std::sync::{Arc, atomic::AtomicUsize};
use tokio::sync::{mpsc, oneshot};

type Job = Box<dyn FnOnce(&mut Store) + Send>;

#[derive(Default)]
pub(crate) struct Metrics {
    pub tls: crate::smtp::tls::Live,
    pub stopping: tokio::sync::watch::Sender<bool>,
    pub relay_active: AtomicUsize,
    pub last_auth_failures: AtomicUsize,
    pub imap: AtomicUsize,
    pub inbound: AtomicUsize,
    pub submission: AtomicUsize,
    pub auth_failures: AtomicUsize,
    pub active: AtomicUsize,
    pub accepted: AtomicUsize,
    pub rejected: AtomicUsize,
    pub deferred: AtomicUsize,
}
impl Metrics {
    pub fn active_sessions(&self) -> usize {
        use std::sync::atomic::Ordering::Relaxed;
        self.inbound.load(Relaxed)
            + self.submission.load(Relaxed)
            + self.imap.load(Relaxed)
            + self.relay_active.load(Relaxed)
    }
}
#[derive(Clone)]
pub(crate) struct Writer(
    mpsc::Sender<Job>,
    pub Arc<Metrics>,
    tokio::sync::watch::Receiver<u64>,
);

impl Writer {
    pub fn start(mut store: Store) -> Result<Self> {
        let (changed, epochs) = tokio::sync::watch::channel(0);
        let metrics = store.metrics.clone();
        let (tx, mut rx) = mpsc::channel::<Job>(16);
        std::thread::Builder::new()
            .name("mail-sqlite".into())
            .spawn(move || {
                while let Some(job) = rx.blocking_recv() {
                    let previous = store.db.total_changes();
                    job(&mut store);
                    // Wake only after the writer has committed or rolled back.
                    // A wake is a hint. Sessions read the authoritative snapshot.
                    if previous != store.db.total_changes() {
                        changed.send_replace(store.db.total_changes());
                    }
                }
            })?;
        Ok(Self(tx, metrics, epochs))
    }

    // All producers have stopped before this barrier. Even a cancelled
    // network task can have a committed write waiting in the writer queue.
    pub fn drain(&self) -> Result<()> {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut barrier: Job = Box::new(move |store| {
            let _ = tx.send(
                store
                    .db
                    .execute_batch("PRAGMA wal_checkpoint(PASSIVE)")
                    .map_err(Error::from),
            );
        });
        loop {
            match self.0.try_send(barrier) {
                Ok(()) => break,
                Err(mpsc::error::TrySendError::Full(job))
                    if std::time::Instant::now() < deadline =>
                {
                    barrier = job;
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => return Err(Error::Busy),
            }
        }
        rx.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
            .map_err(|_| Error::Busy)?
    }
    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<u64> {
        self.2.clone()
    }
    pub fn enqueue<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&mut Store) -> Result<T> + Send + 'static,
    ) -> Result<oneshot::Receiver<Result<T>>> {
        let (reply, rx) = oneshot::channel();
        self.0
            .try_send(Box::new(move |store| {
                let _ = reply.send(operation(store));
            }))
            .map_err(|_| Error::Busy)?;
        Ok(rx)
    }

    // A single commit can wake every IDLE session at once. Wait briefly for
    // admission without growing the queue or retrying any database operation.
    pub async fn refresh<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&mut Store) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let slot = tokio::time::timeout(std::time::Duration::from_secs(2), self.0.reserve())
            .await
            .map_err(|_| Error::Busy)?
            .map_err(|_| Error::Busy)?;
        let (reply, rx) = oneshot::channel();
        slot.send(Box::new(move |store| {
            let _ = reply.send(operation(store));
        }));
        rx.await.map_err(|_| Error::Busy)?
    }

    pub async fn run<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&mut Store) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.enqueue(operation)?.await.map_err(|_| Error::Busy)?
    }
}
