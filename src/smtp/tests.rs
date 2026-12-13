use super::*;
use crate::{
    config::{Inbound, Smtp, Tls},
    storage::Store,
};
use rusqlite::Connection;
use std::{fs, os::unix::fs::PermissionsExt};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    time::timeout,
};
use tokio_rustls::TlsConnector;

const PEER: &str = "192.0.2.1";
const HOST: &str = "mail.example.test";
const EHLO: &[u8] = b"EHLO remote.test\r\n";
const MAIL: &[u8] = b"MAIL FROM:<> BODY=8BITMIME\r\n";
const A: &[u8] = b"RCPT TO:<a@one.test>\r\n";
const B: &[u8] = b"RCPT TO:<b@one.test>\r\n";
const DATA: &[u8] = b"DATA\r\n";
const MSG: &[u8] = b"From: postmaster@remote.test\r\nSubject: test\r\n\r\nhi\r\n.\r\n";

struct Lab {
    server: Arc<Server>,
    db: Connection,
    _dir: tempfile::TempDir,
}

impl Lab {
    fn new() -> Self {
        Self::in_dir(tempfile::tempdir().unwrap())
    }
    fn in_dir(dir: tempfile::TempDir) -> Self {
        let mut config: Config = toml::from_str(include_str!("../../config/example.toml")).unwrap();
        config.server.data_dir = dir.path().join("data");
        config.server.admin_socket = dir.path().join("run/admin.sock");
        Store::init(&config).unwrap();
        let mut store = Store::open(config.clone()).unwrap();
        store.add_domain("one.test", "lab").unwrap();
        store.add_user("a@one.test", "synthetic").unwrap();
        store.add_user("b@one.test", "synthetic").unwrap();
        store
            .add_alias("alias@one.test", "a@one.test", false)
            .unwrap();
        let db = Connection::open(config.database()).unwrap();
        let server = Arc::new(Server {
            config,
            hostname: HOST.into(),
            tls: None,
            verifier: None,
            writer: Writer::start(store).unwrap(),
            heavy: Arc::new(Semaphore::new(2)),
            clients: Mutex::new(HashMap::new()),
        });
        Self {
            server,
            db,
            _dir: dir,
        }
    }
    fn settings(&mut self) -> &mut Server {
        Arc::get_mut(&mut self.server).unwrap()
    }
    fn enable_tls(&mut self) -> TlsConnector {
        let server = self.settings();
        let cfg = &mut server.config;
        let pair = rcgen::generate_simple_self_signed(vec![HOST.into()]).unwrap();
        let cert_file = cfg.server.data_dir.join("chain.pem");
        let key_file = cfg.server.data_dir.join("key.pem");
        fs::write(&cert_file, pair.cert.pem()).unwrap();
        fs::write(&key_file, pair.signing_key.serialize_pem()).unwrap();
        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600)).unwrap();
        cfg.tls = Some(Tls {
            cert_file,
            key_file,
        });
        cfg.smtp = Some(Smtp {
            inbound: Inbound {
                listen: vec!["127.0.0.1:2525".parse().unwrap()],
                starttls: true,
            },
        });
        Store::check(cfg).unwrap();
        server.tls = tls::load(cfg).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(pair.cert.der().clone()).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        TlsConnector::from(Arc::new(client))
    }
    async fn connect(&self) -> Client {
        let (client, server) = UnixStream::pair().unwrap();
        let service = self.server.clone();
        tokio::spawn(async move {
            let _ = session::serve(&service, PEER.parse().unwrap(), server).await;
        });
        let mut client = Client(BufReader::new(Box::new(client)));
        client.send(b"", 220).await;
        client
    }
    fn count(&self, table: &str) -> i64 {
        self.db
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .unwrap()
    }
    fn bytes(&self) -> Vec<u8> {
        self.db
            .prepare("SELECT data FROM message_chunks WHERE message_id=1 ORDER BY chunk_no")
            .unwrap()
            .query_map([], |r| r.get::<_, Vec<u8>>(0))
            .unwrap()
            .flat_map(|v| v.unwrap())
            .collect()
    }
}

struct Client(session::Channel);
impl Client {
    async fn send(&mut self, command: &[u8], code: u16) -> String {
        timeout(Duration::from_secs(5), async {
            self.0.get_mut().write_all(command).await.unwrap();
            self.0.get_mut().flush().await.unwrap();
            let mut text = String::new();
            loop {
                let mut line = String::new();
                self.0.read_line(&mut line).await.unwrap();
                assert!(
                    line.starts_with(&code.to_string()) && line.ends_with("\r\n"),
                    "command {command:?}, expected {code}, got {line:?}"
                );
                text.push_str(&line);
                if line.as_bytes()[3] != b'-' {
                    return text;
                }
            }
        })
        .await
        .expect("SMTP reply timeout")
    }
    async fn start(&mut self) {
        self.send(EHLO, 250).await;
        self.send(MAIL, 250).await;
        self.send(A, 250).await;
    }
    async fn closed(&mut self) {
        let mut line = String::new();
        assert_eq!(
            timeout(Duration::from_secs(1), self.0.read_line(&mut line))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }
}

#[tokio::test]
async fn ordering_extensions_and_open_relay() {
    let lab = Lab::new();
    let mut c = lab.connect().await;
    c.send(MAIL, 503).await;
    c.send(A, 503).await;
    c.send(DATA, 503).await;
    c.send(b"HELO remote.test\r\n", 250).await;
    c.send(MAIL, 555).await;
    let caps = c.send(EHLO, 250).await;
    assert_eq!(
        caps,
        "250-mail.example.test\r\n250-SIZE 15728640\r\n250 8BITMIME\r\n"
    );
    c.send(b"AUTH PLAIN\r\n", 500).await;
    c.send(b"VRFY a@one.test\r\n", 252).await;
    c.send(b"EXPN list\r\n", 252).await;
    c.send(b"MAIL FROM:<> SMTPUTF8\r\n", 555).await;
    c.send(b"MAIL FROM:<> SIZE=17000000\r\n", 552).await;
    c.send(b"MAIL FROM:<\"outside user\"@remote.test> SIZE=80\r\n", 250)
        .await;
    c.send(MAIL, 503).await;
    c.send(b"RCPT TO:<nobody@one.test>\r\n", 550).await;
    let reject = c.send(b"RCPT TO:<b@other.test>\r\n", 550).await;
    assert!(reject.contains("5.7.1"));
    c.send(DATA, 503).await;
    c.send(A, 250).await;
    c.send(b"RSET\r\n", 250).await;
    c.send(DATA, 503).await;
    c.send(b"NOOP\r\n", 250).await;
    c.send(b"QUIT\r\n", 221).await;
    assert_eq!(lab.count("messages"), 0);
}

#[tokio::test]
async fn durable_multi_recipient_dot_transparency_and_trust_boundary() {
    let lab = Lab::new();
    let mut c = lab.connect().await;
    c.start().await;
    c.send(b"RCPT TO:<ALIAS@ONE.test>\r\n", 250).await;
    c.send(B, 250).await;
    c.send(DATA, 354).await;
    let prefix =
        b"From: author@remote.test\r\nAuthentication-Results: MAIL.EXAMPLE.TEST;\r\n\tspf=pass\r\n";
    let suffix =
        b"Authentication-Results: upstream.test; spf=none\r\nSubject: original\r\n folded\r\n\r\n";
    c.0.get_mut().write_all(prefix).await.unwrap();
    c.0.get_mut().write_all(suffix).await.unwrap();
    c.0.get_mut()
        .write_all(b"..\xff\r\n...two\r\n.\r")
        .await
        .unwrap();
    let reply = c.send(b"\n", 250).await;
    let id = reply.split_whitespace().last().unwrap();
    assert_eq!(id.len(), 32);
    assert_eq!(lab.count("messages"), 1);
    assert_eq!(lab.count("mailbox_messages"), 2);
    let bytes = lab.bytes();
    assert!(bytes.starts_with(b"Received: from remote.test ([192.0.2.1])\r\n"));
    let text = String::from_utf8_lossy(&bytes);
    assert!(text.contains(id));
    assert!(text.contains("Authentication-Results: mail.example.test; spf=temperror"));
    assert!(!text.contains("spf=pass"));
    assert!(
        bytes.ends_with(
            &[
                b"From: author@remote.test\r\n".as_slice(),
                suffix,
                b".\xff\r\n..two\r\n"
            ]
            .concat()
        )
    );
    c.send(A, 503).await;
    c.send(b"QUIT\r\n", 221).await;
}

#[tokio::test]
async fn storage_errors_reject_every_recipient() {
    let lab = Lab::new();
    let mut c = lab.connect().await;
    for (sql, status) in [
        ("UPDATE accounts SET quota_bytes=1 WHERE id=2", 452),
        (
            "UPDATE accounts SET quota_bytes=1000,enabled=0 WHERE id=2",
            451,
        ),
        (
            "CREATE TRIGGER fault BEFORE INSERT ON mailbox_messages WHEN NEW.mailbox_id>6 BEGIN SELECT raise(ABORT,'injected'); END;",
            451,
        ),
    ] {
        c.start().await;
        c.send(B, 250).await;
        c.send(DATA, 354).await;
        lab.db.execute_batch(sql).unwrap();
        let response = c.send(MSG, status).await;
        assert!(!response.contains("injected"));
        assert_eq!(lab.count("messages"), 0);
        assert_eq!(lab.count("message_chunks"), 0);
        assert_eq!(lab.count("mailbox_messages"), 0);
        lab.db
            .execute_batch("UPDATE accounts SET enabled=1,quota_bytes=1000")
            .unwrap();
    }
}

#[tokio::test]
async fn size_header_line_and_disconnect_limits() {
    let mut lab = Lab::new();
    let limits = &mut lab.settings().config.limits;
    limits.max_message_bytes = 1100;
    limits.max_header_bytes = 32;
    limits.max_recipients_per_message = 1;
    for (wire, status) in [
        (format!("Subject: {}\r\n\r\n.\r\n", "x".repeat(30)), 552),
        (format!("X: x\r\n\r\n{}\r\n.\r\n", "x".repeat(999)), 554),
        (
            format!(
                "X: x\r\n\r\n{}\r\n{}\r\n.\r\n",
                "x".repeat(600),
                "y".repeat(600)
            ),
            552,
        ),
        ("X: x\r\n\r\nabc\n.\r\n".into(), 554),
    ] {
        let mut c = lab.connect().await;
        c.start().await;
        c.send(B, 452).await;
        c.send(DATA, 354).await;
        c.send(format!("{wire}NOOP\r\n").as_bytes(), status).await;
        c.closed().await;
    }
    let mut c = lab.connect().await;
    c.start().await;
    c.send(DATA, 354).await;
    c.0.get_mut()
        .write_all(b"X: x\r\n\r\npartial")
        .await
        .unwrap();
    c.0.get_mut().shutdown().await.unwrap();
    c.send(b"", 554).await;
    assert_eq!(lab.count("messages"), 0);
}

#[tokio::test]
async fn tls_upgrade_requires_fresh_greeting_and_no_pipelining() {
    let mut lab = Lab::new();
    let connector = lab.enable_tls();
    let mut bad = lab.connect().await;
    bad.send(EHLO, 250).await;
    bad.send(b"STARTTLS\r\nMAIL FROM:<>\r\n", 554).await;
    bad.closed().await;
    let mut c = lab.connect().await;
    assert!(c.send(EHLO, 250).await.contains("STARTTLS"));
    c.send(b"STARTTLS\r\n", 220).await;
    let stream = connector
        .connect(HOST.try_into().unwrap(), c.0.into_inner())
        .await
        .unwrap();
    let mut secure = Client(BufReader::new(Box::new(stream)));
    secure.send(b"MAIL FROM:<>\r\n", 503).await;
    assert!(!secure.send(EHLO, 250).await.contains("STARTTLS"));
    secure.send(MAIL, 250).await;
    secure.send(A, 250).await;
    secure.send(DATA, 354).await;
    secure.send(MSG, 250).await;
    assert!(String::from_utf8_lossy(&lab.bytes()).contains("with ESMTPS"));
    secure.send(b"QUIT\r\n", 221).await;
}

#[tokio::test]
async fn limits_release_and_low_disk() {
    let mut lab = Lab::new();
    let cfg = &mut lab.settings().config;
    cfg.limits.max_connections_per_ip = 1;
    cfg.limits.max_inbound_connections = 2;
    cfg.storage.min_free_disk_bytes = u64::MAX;
    let ip = PEER.parse().unwrap();
    let first = lab.server.reserve(ip).unwrap();
    assert!(lab.server.reserve(ip).is_none());
    let other = lab.server.reserve("192.0.2.2".parse().unwrap()).unwrap();
    assert!(lab.server.reserve("192.0.2.3".parse().unwrap()).is_none());
    drop((first, other));
    assert!(lab.server.clients.lock().unwrap().is_empty());
    let mut c = lab.connect().await;
    c.start().await;
    let permits = lab.server.heavy.try_acquire_many(2).unwrap();
    assert!(c.send(DATA, 452).await.contains("4.3.2"));
    drop(permits);
    c.start().await;
    assert!(c.send(DATA, 452).await.contains("4.3.1"));
    assert_eq!(lab.count("messages"), 0);
}

#[tokio::test]
#[ignore = "requires loopback TCP bind, mandatory in CI"]
async fn tcp_listener_round_trip() {
    let lab = Lab::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(lab.server.clone().listen(listener));
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut c = Client(BufReader::new(Box::new(tcp)));
    c.send(b"", 220).await;
    c.start().await;
    c.send(DATA, 354).await;
    c.send(MSG, 250).await;
    c.send(b"QUIT\r\n", 221).await;
    assert_eq!(lab.count("messages"), 1);
    task.abort();
}

mod authentication {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use mail_auth::{
        DnsCache, MessageAuthenticator, NoCache, ResolverCache, TxtRecord,
        crypto::Ed25519Key,
        dkim::{DkimSigner, DomainKey},
        dmarc::DmarcRecord,
        dns::TxtRecordParser,
        headers::HeaderWriter,
        hickory_resolver::config::ResolverConfig,
        spf::SpfRecord,
        stream::MessageStream,
    };
    use std::{borrow::Borrow, hash::Hash, time::Instant};

    struct Zone(HashMap<Box<str>, TxtRecord>);
    impl ResolverCache<Box<str>, TxtRecord> for Zone {
        fn get<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> Option<TxtRecord>
        where
            Box<str>: Borrow<Q>,
        {
            self.0.get(key).cloned()
        }
        fn remove<Q: Hash + Eq + ?Sized>(&self, _: &Q) -> Option<TxtRecord>
        where
            Box<str>: Borrow<Q>,
        {
            None
        }
        fn insert(&self, _: Box<str>, _: TxtRecord, _: Instant) {}
    }
    impl DnsCache for Zone {
        type Txt = Self;
        type Mx = NoCache;
        type Ipv4 = NoCache;
        type Ipv6 = NoCache;
        type Ptr = NoCache;
        fn txt(&self) -> Option<&Self> {
            Some(self)
        }
        fn mx(&self) -> Option<&NoCache> {
            None
        }
        fn ipv4(&self) -> Option<&NoCache> {
            None
        }
        fn ipv6(&self) -> Option<&NoCache> {
            None
        }
        fn ptr(&self) -> Option<&NoCache> {
            None
        }
    }
    #[tokio::test]
    async fn signed_and_tampered_with_offline_dns() {
        // No nameservers and no system configuration.
        let verifier = MessageAuthenticator::new(
            ResolverConfig::from_name_servers(vec![]),
            Default::default(),
        )
        .unwrap();
        let key = Ed25519Key::from_pkcs8_der(&Ed25519Key::generate_pkcs8().unwrap()).unwrap();
        let record = format!(
            "v=DKIM1; k=ed25519; p={}",
            STANDARD.encode(key.public_key())
        );
        let zone = Zone(HashMap::from([
            (
                "s._domainkey.remote.test.".into(),
                DomainKey::parse(record.as_bytes()).unwrap().into(),
            ),
            (
                "remote.test.".into(),
                SpfRecord::parse(b"v=spf1 ip4:192.0.2.1 -all")
                    .unwrap()
                    .into(),
            ),
            (
                "_dmarc.remote.test.".into(),
                DmarcRecord::parse(b"v=DMARC1; p=reject; psd=n; adkim=s; aspf=s")
                    .unwrap()
                    .into(),
            ),
        ]));
        let raw = b"From: a@remote.test\r\nSubject: signed\r\n\r\nbody\r\n";
        let sig = DkimSigner::from_key(key)
            .domain("remote.test")
            .selector("s")
            .headers(["From", "Subject"])
            .sign(raw)
            .unwrap()
            .to_header();
        for valid in [true, false] {
            let mut stream = MessageStream::new();
            stream.write(sig.as_bytes());
            for chunk in raw.chunks(3) {
                stream.write(chunk);
            }
            if !valid {
                stream.write(b"changed\r\n");
            }
            let trace = auth::Trace {
                from: if valid {
                    "a@remote.test".into()
                } else {
                    String::new()
                },
                helo: "remote.test".into(),
                protocol: "ESMTP",
                peer: if valid { PEER } else { "192.0.2.2" }.parse().unwrap(),
            };
            let header = trace.results(HOST, Some(&verifier), stream, &zone).await;
            if valid {
                for value in ["spf=pass", "dkim=pass", "dmarc=pass", "smtp.mailfrom="] {
                    assert!(header.contains(value), "{header}");
                }
            } else {
                for value in ["spf=fail", "smtp.helo=", "dmarc=fail"] {
                    assert!(header.contains(value), "{header}");
                }
                assert!(!header.contains("dkim=pass"));
            }
        }
    }
}

#[tokio::test]
async fn config_tls_and_untrusted_inputs() {
    let mut lab = Lab::new();
    let _client = lab.enable_tls();
    let mut config = lab.server.config.clone();
    config.server.hostname = "wrong.test".into();
    assert!(Store::check(&config).is_err());
    config.server.hostname = HOST.into();
    let duplicate = "127.0.0.1:2525".parse().unwrap();
    config.smtp.as_mut().unwrap().inbound.listen.push(duplicate);
    assert!(config.validate().is_err());
    config.smtp.as_mut().unwrap().inbound.listen = vec!["0.0.0.0:2525".parse().unwrap()];
    config.smtp.as_mut().unwrap().inbound.starttls = false;
    config.tls = None;
    assert!(config.validate().is_err());
    let key = &lab.server.config.tls.as_ref().unwrap().key_file;
    fs::set_permissions(key, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(Store::check(&lab.server.config).is_err());
    let mut c = lab.connect().await;
    c.send(EHLO, 250).await;
    for cmd in [
        "MAIL FROM:<x@remote.test> BODY=BINARYMIME",
        "MAIL FROM:<> SIZE=1 SIZE=2",
        "MAIL FROM:<> BODY=7BIT BODY=8BITMIME",
    ] {
        c.send(format!("{cmd}\r\n").as_bytes(), 555).await;
    }
    c.send(b"MAIL FROM:<x@remote.test>\r\n", 250).await;
    c.send(A, 250).await;
    c.send(DATA, 354).await;
    c.send(b"From: a@one.test\r\n\r\n\xff\r\n.\r\n", 554).await;
    c.closed().await;
    let mut invalid = lab.connect().await;
    invalid.send(&[b'x'; 553], 500).await;
    invalid.closed().await;
    assert_eq!(lab.count("messages"), 0);
}

#[tokio::test]
async fn acknowledged_bytes_survive_process_kill() {
    const ENV: &str = "MINIMAIL_SMTP_KILL_TEST_DIR";
    let mut wire = b"From: a@remote.test\r\nSubject: across chunks\r\n\r\n".to_vec();
    // 1000 bytes per line after dot transparency, including CRLF.
    let line = format!(".{}\r\n", "x".repeat(997));
    let body = line.repeat(150);
    wire.extend_from_slice(body.as_bytes());
    if let Some(root) = std::env::var_os(ENV) {
        let root = std::path::PathBuf::from(root);
        let lab = Lab::in_dir(tempfile::tempdir_in(&root).unwrap());
        let mut c = lab.connect().await;
        c.start().await;
        c.send(B, 250).await;
        c.send(DATA, 354).await;
        let escaped = String::from_utf8(wire).unwrap().replace("\r\n.", "\r\n..");
        c.send(format!("{escaped}.\r\n").as_bytes(), 250).await;
        fs::write(
            root.join("ack"),
            lab.server.config.database().to_str().unwrap(),
        )
        .unwrap();
        tokio::time::sleep(Duration::from_secs(60)).await;
        panic!("parent failed to kill child");
    }
    let root = tempfile::tempdir().unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "smtp::tests::acknowledged_bytes_survive_process_kill",
        ])
        .env(ENV, root.path())
        .spawn()
        .unwrap();
    let ack = root.path().join("ack");
    let start = std::time::Instant::now();
    let path = loop {
        if let Ok(path) = fs::read_to_string(&ack)
            && !path.is_empty()
        {
            break path;
        }
        assert!(child.try_wait().unwrap().is_none());
        if start.elapsed() > Duration::from_secs(30) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("SMTP child stalled");
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    child.kill().unwrap();
    assert!(!child.wait().unwrap().success());
    let db = Connection::open(path).unwrap();
    let count: i64 = db
        .query_row("SELECT count(*) FROM mailbox_messages", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 2);
    let persisted: Vec<u8> = db
        .prepare("SELECT data FROM message_chunks ORDER BY chunk_no")
        .unwrap()
        .query_map([], |r| r.get::<_, Vec<u8>>(0))
        .unwrap()
        .flat_map(|v| v.unwrap())
        .collect();
    assert!(persisted.ends_with(&wire));
}

#[tokio::test]
async fn bounded_header_count_and_signature_budget() {
    let lab = Lab::new();
    for headers in ["X: a\r\n".repeat(1001), "DKIM-Signature: v=1\r\n".repeat(9)] {
        let mut c = lab.connect().await;
        c.start().await;
        c.send(DATA, 354).await;
        c.send(format!("{headers}\r\n.\r\n").as_bytes(), 552).await;
        c.closed().await;
    }
    assert_eq!(lab.count("messages"), 0);
}
