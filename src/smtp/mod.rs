//! Shared transport limits for inbound SMTP, submission and IMAPS.
mod auth;
pub(crate) mod codec;
mod data;
#[cfg(feature = "fuzzing")]
pub mod fuzzing;
pub(crate) mod session;
pub(crate) mod submission;
#[cfg(test)]
pub(crate) mod tests;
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

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Mode {
    Imap,
    Inbound,
    Implicit,
    StartTls,
}

pub(crate) struct Server {
    pub(crate) config: Config,
    hostname: String,
    verifier: Option<mail_auth::MessageAuthenticator>,
    pub(crate) writer: Writer,
    pub(crate) heavy: Arc<Semaphore>,
    clients: Mutex<HashMap<(IpAddr, Mode), usize>>,
    auth: submission::Throttle,
}

struct Slot(Arc<Server>, (IpAddr, Mode));
impl Drop for Slot {
    fn drop(&mut self) {
        self.0
            .track(self.1.1)
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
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

/// The unit for per-client limits. One IPv6 host usually controls a whole /64,
/// so its addresses share one budget.
pub(crate) fn network(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & !(u128::MAX >> 64)).into()),
        v4 => v4,
    }
}

// Drop the watch borrow before the caller awaits any protocol writes.
pub(crate) async fn wait_for_stop(stop: &mut tokio::sync::watch::Receiver<bool>) {
    let _ = stop.wait_for(|value| *value).await;
}

impl Server {
    fn track(&self, protocol: Mode) -> &std::sync::atomic::AtomicUsize {
        if protocol == Mode::Imap {
            &self.writer.1.imap
        } else if protocol == Mode::Inbound {
            &self.writer.1.inbound
        } else {
            &self.writer.1.submission
        }
    }
    fn reserve(self: &Arc<Self>, ip: IpAddr, mode: Mode) -> Option<Slot> {
        let ip = network(ip);
        let mut clients = self.clients.lock().ok()?;
        let limits = &self.config.limits;
        let protocol = if mode == Mode::StartTls {
            Mode::Implicit
        } else {
            mode
        };
        let cap = if protocol == Mode::Imap {
            limits.max_imap_connections
        } else if protocol == Mode::Inbound {
            limits.max_inbound_connections
        } else {
            limits.max_submission_connections
        };
        if clients.values().sum::<usize>() >= limits.max_connections_total
            || clients
                .iter()
                .filter(|((_, kind), _)| *kind == protocol)
                .map(|(_, n)| n)
                .sum::<usize>()
                >= cap
            || clients
                .iter()
                .filter(|((addr, _), _)| *addr == ip)
                .map(|(_, n)| n)
                .sum::<usize>()
                >= limits.max_connections_per_ip
        {
            return None;
        }
        *clients.entry((ip, protocol)).or_default() += 1;
        self.track(protocol)
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Some(Slot(self.clone(), (ip, protocol)))
    }
    async fn listen(self: Arc<Self>, listener: TcpListener, mode: Mode) {
        let mut stopping = self.writer.1.stopping.subscribe();
        loop {
            let accepted = tokio::select! {
                biased;
                _ = wait_for_stop(&mut stopping) => return,
                v=listener.accept()=>v
            };
            let Ok((socket, peer)) = accepted else {
                crate::telemetry::event("error", "listener", "accept_failed");
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
            };
            let ip = peer.ip().to_canonical();
            let Some(slot) = self.reserve(ip, mode) else {
                if !matches!(mode, Mode::Implicit | Mode::Imap) {
                    let _ = socket.try_write(b"421 4.3.2 Too many connections\r\n");
                }
                continue;
            };
            tokio::spawn(async move {
                let started = std::time::Instant::now();
                let (component, ok) = if mode == Mode::Imap {
                    (
                        "imap",
                        crate::imap::serve(&slot.0, ip, socket).await.is_ok(),
                    )
                } else {
                    (
                        if mode == Mode::Inbound {
                            "smtp"
                        } else {
                            "submission"
                        },
                        session::serve(&slot.0, ip, socket, mode).await.is_ok(),
                    )
                };
                crate::telemetry::connection(component, started, ok);
            });
        }
    }
}

pub(crate) fn start(config: Config, writer: Writer) -> Result<Runtime> {
    let profiles = crate::relay::profiles(&config)?;
    writer.1.tls.replace(&config)?;
    let hostname = domain(&config.server.hostname)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(4)
        .enable_all()
        .build()?;
    let guard = runtime.enter();
    let mut listeners = Vec::new();
    let mut bind = |addrs: &[std::net::SocketAddr], mode: Mode| -> Result<()> {
        for addr in addrs {
            let socket = std::net::TcpListener::bind(addr)?;
            socket.set_nonblocking(true)?;
            listeners.push((TcpListener::from_std(socket)?, mode));
        }
        Ok(())
    };
    if let Some(smtp) = &config.smtp {
        if let Some(input) = &smtp.inbound {
            bind(&input.listen, Mode::Inbound)?;
        }
        if let Some(sub) = &smtp.submission {
            bind(&sub.implicit_tls_listen, Mode::Implicit)?;
            bind(&sub.starttls_listen, Mode::StartTls)?;
        }
    }
    if let Some(imap) = &config.imap {
        bind(&imap.listen, Mode::Imap)?;
    }
    runtime.spawn(crate::relay::worker(
        writer.clone(),
        profiles,
        hostname.clone(),
    ));
    let inbound = config.smtp.as_ref().is_some_and(|s| s.inbound.is_some());
    let verifier = inbound.then(auth::resolver).flatten();
    if inbound && verifier.is_none() {
        crate::telemetry::event("warn", "smtp", "dns_verifier_unavailable");
    }
    let server = Arc::new(Server {
        hostname,
        verifier,
        writer,
        heavy: Arc::new(Semaphore::new(config.limits.max_active_message_operations)),
        auth: Default::default(),
        clients: Mutex::new(HashMap::new()),
        config,
    });
    for (listener, mode) in listeners {
        runtime.spawn(server.clone().listen(listener, mode));
    }
    drop(guard);
    Ok(runtime)
}

pub(crate) fn check_dns(config: &Config, name: &str) -> Result<()> {
    use mail_auth::{DnsCache, NoCache};
    let name = domain(name)?;
    let host = domain(&config.server.hostname)?;
    Runtime::new()?.block_on(async {
        let dns = auth::resolver().ok_or(crate::Error::Busy)?;
        let (mx, a, aaaa) = tokio::join!(
            dns.mx_lookup(name.as_str(), NoCache.mx()),
            dns.ipv4_lookup(host.as_str(), NoCache.ipv4()),
            dns.ipv6_lookup(host.as_str(), NoCache.ipv6())
        );
        let found = mx.is_ok_and(|r| {
            r.records
                .iter()
                .flat_map(|m| m.exchanges.iter())
                .any(|v| v.trim_end_matches('.') == host)
        });
        let v4 = a.is_ok_and(|r| !r.records.is_empty());
        let v6 = aaaa.is_ok_and(|r| !r.records.is_empty());
        println!("MX for {name} includes {host} = {found}, A = {v4}, AAAA = {v6}");
        if !found || !(v4 || v6) {
            return Err(crate::Error::Invalid(
                "verify MX and hostname DNS records or resolver availability",
            ));
        }
        Ok(())
    })
}
