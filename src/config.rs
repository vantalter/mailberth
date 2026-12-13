use crate::{Error, Result};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
};

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub imap: Option<Imap>,
    pub smtp: Option<Smtp>,
    pub tls: Option<Tls>,
    pub server: Server,
    pub storage: Storage,
    pub limits: Limits,
    pub relay: BTreeMap<String, Relay>,
}
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Imap {
    pub listen: Vec<std::net::SocketAddr>,
}
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Smtp {
    pub inbound: Option<Inbound>,
    pub submission: Option<SubmissionListeners>,
}
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct SubmissionListeners {
    #[serde(default)]
    pub implicit_tls_listen: Vec<std::net::SocketAddr>,
    #[serde(default)]
    pub starttls_listen: Vec<std::net::SocketAddr>,
}
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Inbound {
    pub listen: Vec<std::net::SocketAddr>,
    pub starttls: bool,
}
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
}
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Server {
    pub hostname: String,
    pub data_dir: PathBuf,
    pub admin_socket: PathBuf,
}
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Storage {
    #[serde(default = "queue_bytes")]
    pub max_queue_bytes: i64,
    #[serde(default = "queue_count")]
    pub max_queue_recipients: i64,
    #[serde(default = "history_days")]
    pub queue_history_days: i64,
    pub mailbox_quota_bytes: i64,
    pub min_free_disk_bytes: u64,
}
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    #[serde(default = "imap_connections")]
    pub max_imap_connections: usize,
    #[serde(default = "imap_command")]
    pub max_imap_command_bytes: usize,
    #[serde(default = "total_limit")]
    pub max_connections_total: usize,
    #[serde(default = "ip_limit")]
    pub max_submission_connections: usize,
    #[serde(default = "sender_limit")]
    pub max_sender_recipients_per_minute: i64,
    #[serde(default = "header_limit")]
    pub max_header_bytes: usize,
    #[serde(default = "connection_limit")]
    pub max_inbound_connections: usize,
    #[serde(default = "ip_limit")]
    pub max_connections_per_ip: usize,
    #[serde(default = "heavy_limit")]
    pub max_active_message_operations: usize,
    #[serde(default = "one")]
    pub max_parallel_relay_jobs: usize,
    #[serde(default = "one")]
    pub max_parallel_password_hashes: usize,
    pub max_message_bytes: u64,
    pub max_recipients_per_message: usize,
}
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Relay {
    pub host: String,
    pub port: u16,
    pub tls: String,
    #[serde(default = "relay_timeout")]
    pub timeout_seconds: u64,
    pub ca_file: Option<PathBuf>,
    pub username_file: Option<PathBuf>,
    pub password_file: Option<PathBuf>,
    #[serde(default = "sender_limit")]
    pub max_recipients_per_minute: i64,
    #[serde(default = "day_limit")]
    pub max_recipients_per_day: i64,
}

fn imap_connections() -> usize {
    28
}
fn imap_command() -> usize {
    65536
}
fn one() -> usize {
    1
}
fn relay_timeout() -> u64 {
    180
}
fn total_limit() -> usize {
    48
}
fn history_days() -> i64 {
    30
}
fn queue_count() -> i64 {
    1000
}
fn queue_bytes() -> i64 {
    268435456
}
fn sender_limit() -> i64 {
    10
}
fn day_limit() -> i64 {
    250
}

fn header_limit() -> usize {
    262144
}
fn connection_limit() -> usize {
    12
}
fn ip_limit() -> usize {
    8
}
fn heavy_limit() -> usize {
    2
}

pub fn domain(name: &str) -> Result<String> {
    let invalid = || Error::Invalid("expected a DNS name");
    if name.len() > 1024 {
        return Err(invalid());
    }
    let name = name.strip_suffix('.').unwrap_or(name);
    let canonical = idna::domain_to_ascii_strict(name).map_err(|_| invalid())?;
    if !canonical.contains('.')
        || canonical.split('.').any(str::is_empty)
        || canonical.parse::<std::net::IpAddr>().is_ok()
    {
        return Err(invalid());
    }
    Ok(canonical)
}

/// Provisioning subset only. Never use this as an SMTP or header parser.
pub fn address(value: &str) -> Result<String> {
    let invalid = || Error::Invalid("unsupported local address");
    let (local, host) = value.split_once('@').ok_or_else(invalid)?;
    if local.len() > 64
        || local.split('.').any(|part| {
            part.is_empty()
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        })
    {
        return Err(invalid());
    }
    let address = format!("{}@{}", local.to_ascii_lowercase(), domain(host)?);
    if address.len() > 254 {
        return Err(invalid());
    }
    Ok(address)
}

pub(crate) fn private_dir(path: &Path, create: bool) -> Result<()> {
    if create && !path.try_exists()? {
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(path)?;
    }
    let meta = path.symlink_metadata()?;
    if !meta.is_dir()
        || meta.mode() & 0o077 != 0
        || meta.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(Error::Invalid("use an owned private directory (0700)"));
    }
    Ok(())
}
impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(flags.bits() as i32)
            .open(path)?;
        if !file.metadata()?.is_file() || file.metadata()?.mode() & 0o022 != 0 {
            return Err(Error::Invalid(
                "config must be a regular file without group/other write access",
            ));
        }
        let mut s = String::new();
        file.take(65537).read_to_string(&mut s)?;
        if s.len() > 65536 {
            return Err(Error::Invalid("config exceeds 64 KiB"));
        }
        let config: Self = toml::from_str(&s)
            .map_err(|_| Error::Invalid("check TOML keys and types against config/example.toml"))?;
        config.validate()?;
        Ok(config)
    }
    pub fn validate(&self) -> Result<()> {
        domain(&self.server.hostname)?;
        let mut binds = Vec::<std::net::SocketAddr>::new();
        let mut tls = false;
        if let Some(smtp) = &self.smtp {
            if let Some(inbound) = &smtp.inbound {
                if inbound.listen.is_empty()
                    || inbound
                        .listen
                        .iter()
                        .any(|a| !a.ip().is_loopback() && !inbound.starttls)
                {
                    return Err(Error::Invalid(
                        "invalid inbound listener or missing STARTTLS",
                    ));
                }
                tls = inbound.starttls;
                binds.extend(&inbound.listen);
            }
            if let Some(sub) = &smtp.submission {
                if sub.implicit_tls_listen.is_empty() && sub.starttls_listen.is_empty()
                    || sub
                        .implicit_tls_listen
                        .iter()
                        .chain(&sub.starttls_listen)
                        .any(|a| a.port() == 25)
                {
                    return Err(Error::Invalid(
                        "submission requires separate TLS listeners away from port 25",
                    ));
                }
                tls = true;
                binds.extend(&sub.implicit_tls_listen);
                binds.extend(&sub.starttls_listen);
            }
            if binds.is_empty() {
                return Err(Error::Invalid("empty SMTP listeners"));
            }
        }
        if let Some(imap) = &self.imap {
            if imap.listen.is_empty()
                || imap
                    .listen
                    .iter()
                    .any(|a| matches!(a.port(), 25 | 143 | 465 | 587))
            {
                return Err(Error::Invalid(
                    "IMAP requires separate implicit TLS listeners",
                ));
            }
            tls = true;
            binds.extend(&imap.listen);
        }
        if binds.len() > 8
            || binds.iter().enumerate().any(|(i, a)| {
                a.port() == 0
                    || binds[..i].iter().any(|b| {
                        a.port() == b.port()
                            && (a.ip() == b.ip()
                                || a.ip().is_unspecified()
                                || b.ip().is_unspecified())
                    })
            })
        {
            return Err(Error::Invalid("invalid or conflicting SMTP listeners"));
        }
        if tls != self.tls.is_some() {
            return Err(Error::Invalid(
                "configure TLS files for encrypted listeners",
            ));
        }
        if !(1..=48).contains(&self.limits.max_imap_connections)
            || !(1024..=65536).contains(&self.limits.max_imap_command_bytes)
            || !(1..=48).contains(&self.limits.max_connections_total)
            || !(1..=48).contains(&self.limits.max_submission_connections)
            || !(1..=100000).contains(&self.limits.max_sender_recipients_per_minute)
            || !(1..=100000).contains(&self.storage.max_queue_recipients)
            || self.storage.max_queue_bytes < 1
            || !(1..=3650).contains(&self.storage.queue_history_days)
        {
            return Err(Error::Invalid(
                "invalid queue, submission or connection limit",
            ));
        }
        if self.limits.max_parallel_password_hashes != 1
            || self.limits.max_parallel_relay_jobs != 1
            || !(1..=262144).contains(&self.limits.max_header_bytes)
            || !(1..=48).contains(&self.limits.max_inbound_connections)
            || !(1..=48).contains(&self.limits.max_connections_per_ip)
            || !(1..=2).contains(&self.limits.max_active_message_operations)
        {
            return Err(Error::Invalid("invalid SMTP limits"));
        }
        for path in [&self.server.data_dir, &self.server.admin_socket] {
            if !path.is_absolute()
                || path.file_name().is_none()
                || path
                    .components()
                    .any(|p| p == std::path::Component::ParentDir)
            {
                return Err(Error::Invalid(
                    "expected absolute paths without parent traversal",
                ));
            }
        }
        if self.server.admin_socket.as_os_str().len() > 103
            || self.server.admin_socket == self.server.data_dir
        {
            return Err(Error::Invalid(
                "choose a distinct admin socket path of at most 103 bytes",
            ));
        }
        if self.server.admin_socket.parent() == Some(self.server.data_dir.as_path())
            && matches!(
                self.server
                    .admin_socket
                    .file_name()
                    .and_then(|s| s.to_str()),
                Some(
                    "last-backup"
                        | "instance.lock"
                        | "snapshot.lock"
                        | "mail.sqlite3"
                        | "mail.sqlite3-wal"
                        | "mail.sqlite3-shm"
                        | "mail.sqlite3-journal"
                )
            )
        {
            return Err(Error::Invalid("admin socket conflicts with a storage file"));
        }
        if self.storage.mailbox_quota_bytes <= 0
            || self.storage.min_free_disk_bytes == 0
            || !(1..=15 * 1024 * 1024).contains(&self.limits.max_message_bytes)
            || !(1..=50).contains(&self.limits.max_recipients_per_message)
        {
            return Err(Error::Invalid(
                "positive storage limits required, at most 15 MiB and 50 recipients",
            ));
        }
        for (id, relay) in &self.relay {
            domain(&relay.host)?;
            if id.is_empty()
                || id.len() > 64
                || !id
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
                || !(5..=240).contains(&relay.timeout_seconds)
                || matches!(relay.port, 0 | 25)
                || relay.username_file.is_some() != relay.password_file.is_some()
                || !(1..=1000000).contains(&relay.max_recipients_per_day)
                || !(1..=100000).contains(&relay.max_recipients_per_minute)
                || !matches!(relay.tls.as_str(), "implicit" | "starttls-required")
            {
                return Err(Error::Invalid(
                    "invalid relay ID, port or mandatory TLS mode",
                ));
            }
        }
        Ok(())
    }
    pub fn database(&self) -> PathBuf {
        self.server.data_dir.join("mail.sqlite3")
    }
    pub(crate) fn paths(&self, create: bool) -> Result<()> {
        self.validate()?;
        private_dir(&self.server.data_dir, create)?;
        private_dir(
            self.server
                .admin_socket
                .parent()
                .ok_or(Error::Invalid("admin socket path"))?,
            create,
        )
    }
    pub(crate) fn space(&self, additional: u64) -> Result<()> {
        let fs = rustix::fs::statvfs(&self.server.data_dir).map_err(|_| Error::Space)?;
        if fs
            .f_bavail
            .saturating_mul(fs.f_frsize)
            .saturating_sub(additional)
            < self.storage.min_free_disk_bytes
        {
            return Err(Error::Space);
        }
        Ok(())
    }
}
