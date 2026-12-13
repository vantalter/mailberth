//! The only writer. Enqueue without waiting for space, and never give a
//! network stream to a database operation.
use super::{Error, Result, Store};
use std::sync::{Arc, atomic::AtomicUsize};
use tokio::sync::{mpsc, oneshot};

type Job = Box<dyn FnOnce(&mut Store) + Send>;

#[derive(Default)]
pub(crate) struct Metrics {
    pub imap: AtomicUsize,
    pub inbound: AtomicUsize,
    pub submission: AtomicUsize,
    pub auth_failures: AtomicUsize,
    pub active: AtomicUsize,
    pub accepted: AtomicUsize,
    pub rejected: AtomicUsize,
    pub deferred: AtomicUsize,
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

    pub async fn run<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&mut Store) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        self.enqueue(operation)?.await.map_err(|_| Error::Busy)?
    }
}
