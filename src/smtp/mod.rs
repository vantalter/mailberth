//! SMTP receive only. No authentication, forwarding or outbound connections to MXs.
mod auth;
mod codec;
mod data;
mod session;
#[cfg(test)]
mod tests;
pub(crate) mod tls;

use crate::{
    Result,
    config::{Config, domain},
    storage::Writer,
};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{net::TcpListener, runtime::Runtime, sync::Semaphore};

struct Server {
    config: Config,
    hostname: String,
    tls: Option<tokio_rustls::TlsAcceptor>,
    verifier: Option<mail_auth::MessageAuthenticator>,
    writer: Writer,
    heavy: Arc<Semaphore>,
    clients: Mutex<HashMap<IpAddr, usize>>,
}

struct Slot(Arc<Server>, IpAddr);
impl Drop for Slot {
    fn drop(&mut self) {
        if let Ok(mut clients) = self.0.clients.lock()
            && let Some(count) = clients.get_mut(&self.1)
        {
            *count -= 1;
            if *count == 0 {
                clients.remove(&self.1);
            }
        }
    }
}

impl Server {
    fn reserve(self: &Arc<Self>, ip: IpAddr) -> Option<Slot> {
        let mut clients = self.clients.lock().ok()?;
        if clients.values().sum::<usize>() >= self.config.limits.max_inbound_connections
            || clients.get(&ip).copied().unwrap_or(0) >= self.config.limits.max_connections_per_ip
        {
            return None;
        }
        *clients.entry(ip).or_default() += 1;
        Some(Slot(self.clone(), ip))
    }
    async fn listen(self: Arc<Self>, listener: TcpListener) {
        loop {
            let Ok((socket, peer)) = listener.accept().await else {
                eprintln!("SMTP accept failed");
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
            };
            let ip = peer.ip().to_canonical();
            let Some(slot) = self.reserve(ip) else {
                let _ = socket.try_write(b"421 4.3.2 Too many connections\r\n");
                continue;
            };
            tokio::spawn(async move {
                let _ = session::serve(&slot.0, ip, socket).await;
            });
        }
    }
}

pub(crate) fn start(config: Config, writer: Writer) -> Result<Option<Runtime>> {
    let Some(smtp) = &config.smtp else {
        return Ok(None);
    };
    let tls = tls::load(&config)?;
    let hostname = domain(&config.server.hostname)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(4)
        .enable_all()
        .build()?;
    let guard = runtime.enter();
    let mut listeners = Vec::new();
    for addr in &smtp.inbound.listen {
        let socket = std::net::TcpListener::bind(addr)?;
        socket.set_nonblocking(true)?;
        listeners.push(TcpListener::from_std(socket)?);
    }
    let verifier = auth::resolver();
    if verifier.is_none() {
        eprintln!("SMTP DNS verifier unavailable, tagging temperror");
    }
    let server = Arc::new(Server {
        hostname,
        tls,
        verifier,
        writer,
        heavy: Arc::new(Semaphore::new(config.limits.max_active_message_operations)),
        clients: Mutex::new(HashMap::new()),
        config,
    });
    for listener in listeners {
        runtime.spawn(server.clone().listen(listener));
    }
    drop(guard);
    Ok(Some(runtime))
}
