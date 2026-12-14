//! One bounded request per local connection. No network socket or remote auth.
use crate::{
    Error, Result,
    config::Config,
    storage::{Store, Writer},
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{Read, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::Path,
    time::Duration,
};
use zeroize::Zeroizing;

const REQUEST_LIMIT: usize = 8192;
const RESPONSE_LIMIT: usize = 512 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Action {
    Status,
    ReloadTls,
    Jobs {
        state: Option<String>,
        id: Option<i64>,
        after: i64,
    },
    Retry {
        i: i64,
    },
    Resolve {
        i: i64,
        retry: bool,
        confirm: bool,
    },
    Resume {
        relay: String,
    },
    AddDomain {
        domain: String,
        relay: String,
    },
    Domains,
    AddUser {
        login: String,
    },
    Passwd {
        login: String,
    },
    Disable {
        login: String,
    },
    Users,
    Alias {
        alias: String,
        login: String,
        allow_send: bool,
    },
}
#[derive(Serialize, Deserialize)]
pub struct Reply {
    pub version: u8,
    pub code: u8,
    pub message: String,
}

fn authorize(socket: &UnixStream) -> Result<()> {
    #[cfg(target_os = "linux")]
    if rustix::net::sockopt::socket_peercred(socket)
        .map_err(|_| Error::Auth)?
        .uid
        != rustix::process::geteuid()
    {
        return Err(Error::Auth);
    }
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    socket.set_write_timeout(Some(Duration::from_secs(5)))?;
    Ok(())
}

fn read_frame(socket: &mut UnixStream, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut header = [0; 4];
    socket.read_exact(&mut header)?;
    let len = u32::from_be_bytes(header) as usize;
    if len > limit {
        return Err(Error::Invalid("admin frame too large"));
    }
    let mut bytes = Zeroizing::new(vec![0; len]);
    socket.read_exact(&mut bytes)?;
    Ok(bytes)
}
fn write_frame(socket: &mut UnixStream, bytes: &[u8], limit: usize) -> Result<()> {
    if bytes.len() > limit {
        return Err(Error::Invalid("admin frame too large"));
    }
    socket.write_all(&(bytes.len() as u32).to_be_bytes())?;
    socket.write_all(bytes)?;
    Ok(())
}

fn check_socket(path: &Path) -> Result<()> {
    let meta = path.symlink_metadata()?;
    if !meta.file_type().is_socket()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o077 != 0
    {
        return Err(Error::Invalid("expected private owned admin socket"));
    }
    Ok(())
}

pub fn request(config: &Config, action: Action, password: &str) -> Result<Reply> {
    config.paths(false)?;
    let path = &config.server.admin_socket;
    check_socket(path)?;
    exchange(UnixStream::connect(path)?, action, password)
}

fn exchange(mut socket: UnixStream, action: Action, password: &str) -> Result<Reply> {
    authorize(&socket)?;
    let bytes = serde_json::to_vec(&action).map_err(|_| Error::Invalid("admin request"))?;
    write_frame(&mut socket, &bytes, REQUEST_LIMIT)?;
    write_frame(&mut socket, password.as_bytes(), 1024)?;
    let reply: Reply = serde_json::from_slice(&read_frame(&mut socket, RESPONSE_LIMIT)?)
        .map_err(|_| Error::Invalid("admin reply"))?;
    if reply.version != 1 {
        return Err(Error::Invalid("admin version"));
    }
    Ok(reply)
}
fn execute(store: &Writer, socket: &mut UnixStream) -> Result<String> {
    let action: Action = serde_json::from_slice(&read_frame(socket, REQUEST_LIMIT)?)
        .map_err(|_| Error::Invalid("admin request"))?;
    let secret = read_frame(socket, 1024)?;
    store
        .enqueue(move |store| {
            let password =
                std::str::from_utf8(&secret).map_err(|_| Error::Invalid("password encoding"))?;
            match action {
                Action::ReloadTls => store.reload_tls()?,
                Action::Status => return store.status(),
                Action::Jobs { state, id, after } => {
                    return store.queue_list(state.as_deref(), id, after);
                }
                Action::Retry { i } => store.decide(i, false, true)?,
                Action::Resolve { i, retry, confirm } => {
                    if !retry && !confirm {
                        return Err(Error::Invalid("confirm discard"));
                    }
                    store.decide(i, true, retry)?;
                }
                Action::Resume { relay } => store.resume(&relay)?,
                Action::AddDomain { domain, relay } => store.add_domain(&domain, &relay)?,
                Action::Domains => return store.list(false),
                Action::AddUser { login } => store.add_user(&login, password)?,
                Action::Passwd { login } => store.change_password(&login, password)?,
                Action::Disable { login } => store.disable(&login)?,
                Action::Users => return store.list(true),
                Action::Alias {
                    alias,
                    login,
                    allow_send,
                } => store.add_alias(&alias, &login, allow_send)?,
            }
            Ok("ok\n".into())
        })?
        .blocking_recv()
        .map_err(|_| Error::Busy)?
}

fn handle(store: &Writer, mut socket: UnixStream) -> Result<()> {
    authorize(&socket)?;
    let reply = match execute(store, &mut socket) {
        Ok(message) => Reply {
            version: 1,
            code: 0,
            message,
        },
        Err(e) => Reply {
            version: 1,
            code: e.code(),
            message: e.to_string(),
        },
    };
    write_frame(
        &mut socket,
        &serde_json::to_vec(&reply).map_err(|_| Error::Integrity)?,
        RESPONSE_LIMIT,
    )
}
pub fn doctor(
    config: &Config,
    domain: Option<&str>,
    relay: Option<&str>,
    listeners: bool,
) -> Result<()> {
    Store::check(config)?;
    println!("Config, disk reserve, file permissions and database checks passed");
    println!(
        "Limits allow {} connections, {} active message operations and {} bytes per message. Disk reserve is {} bytes.",
        config.limits.max_connections_total,
        config.limits.max_active_message_operations,
        config.limits.max_message_bytes,
        config.storage.min_free_disk_bytes
    );
    if let Some(expiry) = crate::smtp::tls::expiration(config)? {
        let days = (expiry - chrono::Utc::now().timestamp()) / 86400;
        println!("TLS hostname and key verified, {days} days to earliest certificate expiry");
        if days <= 14 {
            eprintln!("Renew the TLS certificate soon");
        }
    }
    if listeners {
        let mut addrs = Vec::new();
        if let Some(imap) = &config.imap {
            addrs.extend_from_slice(&imap.listen);
        }
        if let Some(s) = &config.smtp {
            if let Some(i) = &s.inbound {
                addrs.extend_from_slice(&i.listen);
            }
            if let Some(sub) = &s.submission {
                addrs.extend_from_slice(&sub.implicit_tls_listen);
                addrs.extend_from_slice(&sub.starttls_listen);
            }
        }
        for mut addr in addrs {
            if addr.ip().is_unspecified() {
                addr.set_ip(if addr.is_ipv4() {
                    std::net::Ipv4Addr::LOCALHOST.into()
                } else {
                    std::net::Ipv6Addr::LOCALHOST.into()
                });
            }
            std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
            println!("Local TCP connection to {addr} succeeded, external reachability unverified");
        }
    }
    if let Some(domain) = domain {
        crate::smtp::check_dns(config, domain)?;
    }
    if let Some(id) = relay {
        crate::relay::probe(config, id)?;
        println!("Relay TLS and login passed, no message submitted");
    }
    Ok(())
}

pub fn serve(config: Config) -> Result<()> {
    // Install the process-wide SIGHUP handler before slow startup work
    // (integrity check, migration, recovery). Otherwise an early reload
    // request hits the default action and terminates the daemon.
    {
        let early = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()?;
        let _guard = early.enter();
        drop(tokio::signal::unix::signal(
            tokio::signal::unix::SignalKind::hangup(),
        )?);
    }
    let path = config.server.admin_socket.clone();
    let store = Writer::start(Store::open(config.clone())?)?;
    if path.try_exists()? {
        check_socket(&path)?;
        match UnixStream::connect(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => fs::remove_file(&path)?,
            _ => return Err(Error::Conflict),
        }
    }
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    let runtime = crate::smtp::start(config, store.clone())?;
    let result = runtime.block_on(supervise(listener, store.clone()));
    store.1.stopping.send_replace(true);
    // Gracefully close readers and let active protocol writes complete.
    // A remaining relay task can be aborted safely at the durable barrier.
    let until = std::time::Instant::now() + Duration::from_secs(12);
    while std::time::Instant::now() < until && store.1.active_sessions() != 0 {
        std::thread::sleep(Duration::from_millis(20));
    }
    runtime.shutdown_timeout(Duration::from_secs(8));
    store.drain()?;
    if check_socket(&path).is_ok() {
        fs::remove_file(&path)?;
    }
    crate::telemetry::event("info", "daemon", "stopped");
    result
}

async fn supervise(listener: UnixListener, store: Writer) -> Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let listener = tokio::net::UnixListener::from_std(listener)?;
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut hup = signal(SignalKind::hangup())?;
    let mut timer = tokio::time::interval(Duration::from_secs(60));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut requests = tokio::task::JoinSet::new();
    crate::telemetry::event("info", "daemon", "ready");
    loop {
        tokio::select! {
            biased;
            _ = term.recv() => break,
            _ = interrupt.recv() => break,
            _ = hup.recv() => {
                // Let the writer serialize the swap with admin reloads. A
                // slow disk must not prevent the supervisor receiving TERM.
                if store.enqueue(|s| {
                    if s.reload_tls().is_err() {
                        crate::telemetry::event("error", "tls", "reload_failed");
                    }
                    Ok(())
                }).is_err() {
                    crate::telemetry::event("error", "tls", "reload_busy");
                }
            }
            _ = timer.tick() => {
                if store.enqueue(|s| {
                    if s.alerts().is_err() {
                        crate::telemetry::event("warn", "storage", "status_unavailable");
                    }
                    Ok(())
                }).is_err() {
                    crate::telemetry::event("warn", "storage", "status_busy");
                }
            }
            result = requests.join_next(), if !requests.is_empty() => {
                if !matches!(result, Some(Ok(Ok(())))) {
                    crate::telemetry::event("warn", "admin", "request_failed");
                }
            }
            socket = listener.accept(), if requests.is_empty() => {
                let socket = socket?.0.into_std()?;
                socket.set_nonblocking(false)?;
                let owner = store.clone();
                requests.spawn_blocking(move || handle(&owner, socket));
            }
        }
    }
    store.1.stopping.send_replace(true);
    crate::telemetry::event("info", "daemon", "draining");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn call(store: &Writer, action: Action, pass: &str) -> Reply {
        let (server, client) = UnixStream::pair().unwrap();
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| handle(store, server));
            let reply = exchange(client, action, pass).unwrap();
            worker.join().unwrap().unwrap();
            reply
        })
    }
    #[test]
    fn local_socket_frames_and_commands() {
        let dir = tempfile::tempdir().unwrap();
        let mut c: Config = toml::from_str(include_str!("../config/example.toml")).unwrap();
        c.server.data_dir = dir.path().join("data");
        c.server.admin_socket = dir.path().join("run/admin.sock");
        Store::init(&c).unwrap();
        let store = Writer::start(Store::open(c).unwrap()).unwrap();
        let (server, mut client) = UnixStream::pair().unwrap();
        client.write_all(&u32::MAX.to_be_bytes()).unwrap();
        handle(&store, server).unwrap();
        let rejected: Reply =
            serde_json::from_slice(&read_frame(&mut client, RESPONSE_LIMIT).unwrap()).unwrap();
        assert_eq!(rejected.code, 2);
        assert_eq!(
            call(
                &store,
                Action::AddDomain {
                    domain: "one.test".into(),
                    relay: "lab".into()
                },
                ""
            )
            .code,
            0
        );
        let login = "a@one.test";
        let action = || Action::AddUser {
            login: login.into(),
        };
        assert_eq!(call(&store, action(), "fixture").code, 0);
        let duplicate = call(&store, action(), "private-value");
        assert_eq!(duplicate.code, 4);
        assert!(!duplicate.message.contains("private-value"));
        assert_eq!(
            call(&store, Action::Users, "").message,
            "a@one.test\tenabled\n"
        );
        assert_eq!(
            call(
                &store,
                Action::Alias {
                    alias: "info@one.test".into(),
                    login: login.into(),
                    allow_send: true
                },
                ""
            )
            .code,
            0
        );
        assert_eq!(
            call(
                &store,
                Action::Passwd {
                    login: login.into()
                },
                "rotated"
            )
            .code,
            0
        );
        assert!(
            store
                .enqueue(|s| s.authenticate("a@one.test", "rotated"))
                .unwrap()
                .blocking_recv()
                .unwrap()
                .unwrap()
                .is_some()
        );
        assert_eq!(
            call(
                &store,
                Action::Disable {
                    login: login.into()
                },
                ""
            )
            .code,
            0
        );
        assert_eq!(
            call(&store, Action::Users, "").message,
            "a@one.test\tdisabled\n"
        );
    }
}
