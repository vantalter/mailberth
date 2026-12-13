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
    pub smtp: Option<Smtp>,
    pub tls: Option<Tls>,
    pub server: Server,
    pub storage: Storage,
    pub limits: Limits,
    pub relay: BTreeMap<String, Relay>,
}
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Smtp {
    pub inbound: Inbound,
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
    pub mailbox_quota_bytes: i64,
    pub min_free_disk_bytes: u64,
}
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    #[serde(default = "header_limit")]
    pub max_header_bytes: usize,
    #[serde(default = "connection_limit")]
    pub max_inbound_connections: usize,
    #[serde(default = "ip_limit")]
    pub max_connections_per_ip: usize,
    #[serde(default = "heavy_limit")]
    pub max_active_message_operations: usize,
    pub max_message_bytes: u64,
    pub max_recipients_per_message: usize,
}
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Relay {
    host: String,
    port: u16,
    tls: String,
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
        let file = fs::File::open(path)?;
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
        if let Some(smtp) = &self.smtp {
            let inbound = &smtp.inbound;
            if inbound.listen.is_empty()
                || inbound.listen.len() > 8
                || inbound.listen.iter().enumerate().any(|(i, a)| {
                    a.port() == 0
                        || (!a.ip().is_loopback() && !inbound.starttls)
                        || inbound.listen[..i].iter().any(|b| {
                            a.port() == b.port()
                                && (a.ip() == b.ip()
                                    || a.ip().is_unspecified()
                                    || b.ip().is_unspecified())
                        })
                })
            {
                return Err(Error::Invalid(
                    "invalid or conflicting SMTP bind, STARTTLS required outside loopback",
                ));
            }
            if inbound.starttls != self.tls.is_some() {
                return Err(Error::Invalid(
                    "configure TLS certificate and key exactly when STARTTLS is enabled",
                ));
            }
        } else if self.tls.is_some() {
            return Err(Error::Invalid("TLS requires SMTP configuration"));
        }
        if !(1..=262144).contains(&self.limits.max_header_bytes)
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
                    "instance.lock"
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
                || matches!(relay.port, 0 | 25)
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
