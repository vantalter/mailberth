//! Single outbound worker. Only the configured smarthost is ever dialed.
mod client;
use crate::{
    Error, Result,
    config::{Config, domain},
    smtp::tls,
    storage::{
        Writer,
        queue::{Job, now},
    },
};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use std::{collections::BTreeMap, path::Path, sync::Arc, time::Duration};
use tokio::{
    net::TcpStream,
    time::{sleep, timeout},
};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

pub(crate) struct Profile {
    host: String,
    port: u16,
    implicit: bool,
    deadline: Duration,
    user: Zeroizing<String>,
    password: Zeroizing<String>,
    connector: TlsConnector,
}
fn secret(path: &Path) -> Result<Zeroizing<String>> {
    let data = tls::read(path, true)?;
    let invalid = Error::Invalid("invalid relay credential");
    let raw =
        std::str::from_utf8(&data).map_err(|_| Error::Invalid("relay credential encoding"))?;
    let value = raw
        .strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))
        .unwrap_or(raw);
    if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
        return Err(invalid);
    }
    Ok(Zeroizing::new(value.into()))
}
pub(crate) fn profiles(config: &Config) -> Result<BTreeMap<String, Profile>> {
    let mut profiles = BTreeMap::new();
    for (id, p) in &config.relay {
        let (Some(user), Some(pass)) = (&p.username_file, &p.password_file) else {
            continue;
        };
        let mut roots = rustls::RootCertStore::empty();
        if let Some(path) = &p.ca_file {
            for cert in CertificateDer::pem_slice_iter(&tls::read(path, false)?) {
                roots
                    .add(cert.map_err(|_| Error::Invalid("relay CA file"))?)
                    .map_err(|_| Error::Invalid("relay CA"))?;
            }
            if roots.is_empty() {
                return Err(Error::Invalid("empty relay CA file"));
            }
        } else {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        let client = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::Invalid("TLS versions"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
        profiles.insert(
            id.clone(),
            Profile {
                host: domain(&p.host)?,
                port: p.port,
                implicit: p.tls == "implicit",
                deadline: Duration::from_secs(p.timeout_seconds),
                user: secret(user)?,
                password: secret(pass)?,
                connector: TlsConnector::from(Arc::new(client)),
            },
        );
    }
    Ok(profiles)
}

async fn attempt(writer: &Writer, job: &Job, profile: &Profile, hostname: &str) -> Result<()> {
    let result = timeout(profile.deadline, async {
        let socket = TcpStream::connect((profile.host.as_str(), profile.port)).await?;
        client::send(socket, profile, hostname, Some((job, writer))).await
    })
    .await
    .unwrap_or(Err(Error::Busy));
    finish(writer, job, result).await
}

async fn finish(writer: &Writer, job: &Job, result: Result<()>) -> Result<()> {
    let reason = match result {
        Ok(()) => return Ok(()),
        Err(Error::Auth) => Some("relay authentication failed"),
        Err(Error::Invalid(_)) => Some("relay TLS required or verification failed"),
        Err(Error::Integrity) => Some("queued payload integrity failure"),
        Err(_) => None,
    };
    if let Some(msg) = reason {
        crate::telemetry::event("error", "relay", msg);
    }
    let token = job.token.clone();
    writer
        .run(move |s| s.outcome(&token, None, "interrupted", None, None, reason))
        .await
}

pub(crate) async fn worker(writer: Writer, profiles: BTreeMap<String, Profile>, host: String) {
    use std::sync::atomic::Ordering::Relaxed;
    let mut stop = writer.1.stopping.subscribe();
    while !*stop.borrow() {
        let stopping = stop.clone();
        let next = writer
            .run(move |s| {
                let t = now();
                s.maintain(t)?;
                if *stopping.borrow() {
                    return Ok(None);
                }
                s.claim(t)
            })
            .await;
        match next {
            Ok(Some(job)) => {
                if *stop.borrow() {
                    break;
                }
                writer.1.relay_active.store(1, Relaxed);
                let started = std::time::Instant::now();
                if let Some(profile) = profiles.get(&job.relay) {
                    let saved = attempt(&writer, &job, profile, &host).await.is_ok();
                    if !saved {
                        crate::telemetry::event("error", "relay", "lease_recovery_required");
                    }
                    if let Some((id, _)) = job.recipients.first() {
                        crate::telemetry::transfer(
                            "relay",
                            *id,
                            if saved {
                                "attempt_recorded"
                            } else {
                                "result_unavailable"
                            },
                            job.length,
                            started,
                        );
                    }
                }
                writer.1.relay_active.store(0, Relaxed);
            }
            other => {
                let delay = if other.is_err() {
                    crate::telemetry::event("warn", "relay", "maintenance_unavailable");
                    15
                } else {
                    5
                };
                tokio::select! {_=stop.changed()=>break,_=sleep(Duration::from_secs(delay))=>{}}
            }
        }
    }
}

pub(crate) fn probe(cfg: &Config, id: &str) -> Result<()> {
    let profiles = profiles(cfg)?;
    let profile = profiles.get(id).ok_or(Error::Missing)?;
    let host = domain(&cfg.server.hostname)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            timeout(profile.deadline, async {
                let socket = TcpStream::connect((profile.host.as_str(), profile.port)).await?;
                client::send(socket, profile, &host, None).await
            })
            .await
            .map_err(|_| Error::Busy)?
        })
}

#[cfg(test)]
pub(crate) async fn test_attempt(
    socket: tokio::net::UnixStream,
    config: &Config,
    writer: &Writer,
) -> Result<()> {
    let job = writer
        .run(|s| s.claim(now()))
        .await?
        .ok_or(Error::Missing)?;
    let profiles = profiles(config)?;
    let p = &profiles[&job.relay];
    let result = client::send(socket, p, &config.server.hostname, Some((&job, writer))).await;
    finish(writer, &job, result).await
}
