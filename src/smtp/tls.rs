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

fn read(path: &Path, secret: bool) -> Result<Zeroizing<Vec<u8>>> {
    let info = path.symlink_metadata()?;
    if !path.is_absolute()
        || !info.is_file()
        || info.mode() & if secret { 0o077 } else { 0o022 } != 0
    {
        return Err(Error::Invalid(
            "use absolute TLS paths to regular files, private key mode 0600",
        ));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    fs::File::open(path)?.take(262145).read_to_end(&mut bytes)?;
    if bytes.len() > 262144 {
        return Err(Error::Invalid("TLS file too large"));
    }
    Ok(bytes)
}

pub(crate) fn load(config: &Config) -> Result<Option<TlsAcceptor>> {
    let Some(files) = &config.tls else {
        return Ok(None);
    };
    let invalid = || Error::Invalid("invalid TLS chain, validity dates, hostname or key pair");
    let chain = CertificateDer::pem_slice_iter(&read(&files.cert_file, false)?)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| invalid())?;
    let key =
        PrivateKeyDer::from_pem_slice(&read(&files.key_file, true)?).map_err(|_| invalid())?;
    for der in &chain {
        let (_, cert) = x509_parser::parse_x509_certificate(der).map_err(|_| invalid())?;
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
    Ok(Some(TlsAcceptor::from(Arc::new(server))))
}
