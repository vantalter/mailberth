//! The only writer. Enqueue without waiting for space, and never give a
//! network stream to a database operation.
use super::{Error, Result, Store};
use std::sync::{Arc, atomic::AtomicUsize};
use tokio::sync::{mpsc, oneshot};

type Job = Box<dyn FnOnce(&mut Store) + Send>;

#[derive(Default)]
pub(crate) struct Metrics {
    pub inbound: AtomicUsize,
    pub submission: AtomicUsize,
    pub auth_failures: AtomicUsize,
    pub active: AtomicUsize,
    pub accepted: AtomicUsize,
    pub rejected: AtomicUsize,
    pub deferred: AtomicUsize,
}
#[derive(Clone)]
pub(crate) struct Writer(mpsc::Sender<Job>, pub Arc<Metrics>);

impl Writer {
    pub fn start(mut store: Store) -> Result<Self> {
        let metrics = store.metrics.clone();
        let (tx, mut rx) = mpsc::channel::<Job>(16);
        std::thread::Builder::new()
            .name("mail-sqlite".into())
            .spawn(move || {
                while let Some(job) = rx.blocking_recv() {
                    job(&mut store);
                }
            })?;
        Ok(Self(tx, metrics))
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
