//! Small isolated workloads for comparing hosts, never opens a TCP socket.
use minimaild::CHUNK_BYTES;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use std::{error::Error, sync::Arc, time::Instant};
type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn handshake(host: &'static str) -> Result<()> {
    let key = rcgen::generate_simple_self_signed(vec!["mail.test".into()])?;
    let cert = key.cert.der().clone();
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone())?;
    let client = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let server = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(
        vec![cert],
        rustls::pki_types::PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()).into(),
    )?;
    let mut c = ClientConnection::new(Arc::new(client), host.try_into()?)?;
    let mut s = ServerConnection::new(Arc::new(server))?;
    for _ in 0..10 {
        let mut wire = Vec::new();
        c.write_tls(&mut wire)?;
        s.read_tls(&mut wire.as_slice())?;
        s.process_new_packets()?;
        wire.clear();
        s.write_tls(&mut wire)?;
        c.read_tls(&mut wire.as_slice())?;
        c.process_new_packets()?;
        if !c.is_handshaking() && !s.is_handshaking() {
            return Ok(());
        }
    }
    Err("handshake stalled".into())
}

fn sqlite() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut db = rusqlite::Connection::open(dir.path().join("bench"))?;
    db.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA cache_size=-2048;
        CREATE TABLE chunks(id INTEGER, n INTEGER, bytes BLOB, PRIMARY KEY(id,n)) WITHOUT ROWID;",
    )?;
    let chunk = vec![b'x'; CHUNK_BYTES];
    println!("SQLite {}", rusqlite::version());
    for (id, size) in [1024, 102400, 15 * 1024 * 1024].into_iter().enumerate() {
        let start = Instant::now();
        let tx = db.transaction()?;
        for (n, offset) in (0..size).step_by(CHUNK_BYTES).enumerate() {
            tx.execute(
                "INSERT INTO chunks VALUES (?,?,?)",
                (
                    id as i64,
                    n as i64,
                    &chunk[..(size - offset).min(CHUNK_BYTES)],
                ),
            )?;
        }
        tx.commit()?;
        let elapsed = start.elapsed();
        let count: i64 = db.query_row(
            "SELECT sum(length(bytes)) FROM chunks WHERE id=?",
            [id as i64],
            |r| r.get(0),
        )?;
        assert_eq!(count, size as i64);
        println!(
            "{size} bytes commit {elapsed:?} WAL {} bytes",
            dir.path().join("bench-wal").metadata()?.len()
        );
    }
    Ok(())
}

fn auth() -> Result<()> {
    use argon2::{
        Argon2,
        password_hash::{PasswordHasher, PasswordVerifier},
    };
    let hasher = Argon2::default();
    let start = Instant::now();
    for _ in 0..5 {
        let hash = hasher
            .hash_password(b"synthetic test password")?
            .to_string();
        hasher.verify_password(b"synthetic test password", hash.as_str())?;
    }
    println!(
        "5 Argon2id hashes and 5 verifications {:?}",
        start.elapsed()
    );
    Ok(())
}

fn main() -> Result<()> {
    match std::env::args().nth(1).as_deref() {
        Some("sqlite") => sqlite(),
        Some("auth") => auth(),
        Some("tls") => {
            let start = Instant::now();
            for _ in 0..100 {
                handshake("mail.test")?;
            }
            println!("100 fresh certs and handshakes {:?}", start.elapsed());
            assert!(handshake("wrong.test").is_err());
            Ok(())
        }
        _ => Err("expected sqlite, tls or auth".into()),
    }
}
