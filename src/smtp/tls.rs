use crate::{
    Error, Result,
    config::{Config, domain},
};
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
};
use std::{fs, io::Read, os::unix::fs::MetadataExt, path::Path, sync::Arc};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

pub(crate) fn read(path: &Path, secret: bool) -> Result<Zeroizing<Vec<u8>>> {
    use std::os::unix::fs::OpenOptionsExt;
    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits() as i32)
        .open(path)?;
    let info = file.metadata()?;
    if !path.is_absolute()
        || !info.is_file()
        || (secret && info.uid() != rustix::process::geteuid().as_raw())
        || info.mode() & if secret { 0o077 } else { 0o022 } != 0
    {
        return Err(Error::Invalid(
            "use absolute regular file paths and owned 0600 secrets",
        ));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(262145).read_to_end(&mut bytes)?;
    if bytes.len() > 262144 {
        return Err(Error::Invalid("TLS file too large"));
    }
    Ok(bytes)
}

struct Identity {
    acceptor: TlsAcceptor,
    expires: i64,
}

#[derive(Default)]
pub(crate) struct Live(std::sync::RwLock<Option<Identity>>);
impl Live {
    pub fn replace(&self, cfg: &Config) -> Result<()> {
        // Parse and verify both files before publishing anything.
        let next = identity(cfg)?;
        *self.0.write().map_err(|_| Error::Busy)? = next;
        Ok(())
    }
    pub fn acceptor(&self) -> Option<TlsAcceptor> {
        let g = self.0.read().ok()?;
        let loaded = g.as_ref()?;
        (loaded.expires > chrono::Utc::now().timestamp()).then(|| loaded.acceptor.clone())
    }
    pub fn expiration(&self) -> Option<i64> {
        self.0.read().ok()?.as_ref().map(|v| v.expires)
    }
}

pub(crate) fn load(config: &Config) -> Result<Option<TlsAcceptor>> {
    Ok(identity(config)?.map(|v| v.acceptor))
}
fn identity(config: &Config) -> Result<Option<Identity>> {
    let Some(files) = &config.tls else {
        return Ok(None);
    };
    let invalid = || Error::Invalid("invalid TLS chain, validity dates, hostname or key pair");
    let chain = CertificateDer::pem_slice_iter(&read(&files.cert_file, false)?)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| invalid())?;
    let key =
        PrivateKeyDer::from_pem_slice(&read(&files.key_file, true)?).map_err(|_| invalid())?;
    let mut expires = i64::MAX;
    for der in &chain {
        let (_, cert) = x509_parser::parse_x509_certificate(der).map_err(|_| invalid())?;
        expires = expires.min(cert.validity().not_after.timestamp());
        if !cert.validity().is_valid() {
            return Err(invalid());
        }
    }
    let leaf = rustls::server::ParsedCertificate::try_from(chain.first().ok_or_else(invalid)?)
        .map_err(|_| invalid())?;
    let name = ServerName::try_from(domain(&config.server.hostname)?).map_err(|_| invalid())?;
    rustls::client::verify_server_name(&leaf, &name).map_err(|_| invalid())?;
    let server = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| invalid())?
    .with_no_client_auth()
    .with_single_cert(chain, key)
    .map_err(|_| invalid())?;
    Ok(Some(Identity {
        acceptor: TlsAcceptor::from(Arc::new(server)),
        expires,
    }))
}

pub(crate) fn expiration(config: &Config) -> Result<Option<i64>> {
    Ok(identity(config)?.map(|v| v.expires))
}
