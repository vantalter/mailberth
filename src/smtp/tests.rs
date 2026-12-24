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

pub(crate) struct Lab {
    pub(crate) server: Arc<Server>,
    pub(crate) db: Connection,
    _dir: tempfile::TempDir,
}

impl Lab {
    pub(crate) fn new() -> Self {
        Self::in_dir(tempfile::tempdir().unwrap())
    }
    fn in_dir(dir: tempfile::TempDir) -> Self {
        let mut config: Config = toml::from_str(include_str!("../../config/example.toml")).unwrap();
        config.server.data_dir = dir.path().join("data");
        config.server.admin_socket = dir.path().join("run/admin.sock");
        let credential = dir.path().join("fake-credential");
        fs::write(&credential, b"synthetic").unwrap();
        fs::set_permissions(&credential, fs::Permissions::from_mode(0o600)).unwrap();
        let relay = config.relay.get_mut("lab").unwrap();
        relay.username_file = Some(credential.clone());
        relay.password_file = Some(credential);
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
            verifier: None,
            writer: Writer::start(store).unwrap(),
            heavy: Arc::new(Semaphore::new(2)),
            auth: Default::default(),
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
    pub(crate) fn enable_tls(&mut self) -> TlsConnector {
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
            submission: None,
            inbound: Some(Inbound {
                listen: vec!["127.0.0.1:2525".parse().unwrap()],
                starttls: true,
            }),
        });
        Store::check(cfg).unwrap();
        server.writer.1.tls.replace(cfg).unwrap();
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
            let _ = session::serve(&service, PEER.parse().unwrap(), server, Mode::Inbound).await;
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
    let first = lab.server.reserve(ip, Mode::Inbound).unwrap();
    assert!(lab.server.reserve(ip, Mode::Inbound).is_none());
    let other = lab
        .server
        .reserve("192.0.2.2".parse().unwrap(), Mode::Inbound)
        .unwrap();
    assert!(
        lab.server
            .reserve("192.0.2.3".parse().unwrap(), Mode::Inbound)
            .is_none()
    );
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
    let task = tokio::spawn(lab.server.clone().listen(listener, Mode::Inbound));
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut c = Client(BufReader::new(Box::new(tcp)));
    c.send(b"", 220).await;
    c.start().await;
    c.send(DATA, 354).await;
    c.send(MSG, 250).await;
    c.send(b"QUIT\r\n", 221).await;
    assert_eq!(lab.count("messages"), 1);
    task.abort();
    let mut lab = Lab::new();
    let connector = lab.enable_tls();
    for mode in [Mode::Implicit, Mode::StartTls] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(lab.server.clone().listen(listener, mode));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut c = Client(BufReader::new(Box::new(tcp)));
        if mode == Mode::StartTls {
            c.send(b"", 220).await;
            c.send(EHLO, 250).await;
            c.send(b"STARTTLS\r\n", 220).await;
        }
        let tls = connector
            .connect(HOST.try_into().unwrap(), c.0.into_inner())
            .await
            .unwrap();
        let mut c = Client(BufReader::new(Box::new(tls)));
        if mode == Mode::Implicit {
            c.send(b"", 220).await;
        }
        c.send(EHLO, 250).await;
        plain(&mut c).await;
        c.send(b"QUIT\r\n", 221).await;
        task.abort();
    }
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
    config
        .smtp
        .as_mut()
        .unwrap()
        .inbound
        .as_mut()
        .unwrap()
        .listen
        .push(duplicate);
    assert!(config.validate().is_err());
    config
        .smtp
        .as_mut()
        .unwrap()
        .inbound
        .as_mut()
        .unwrap()
        .listen = vec!["0.0.0.0:2525".parse().unwrap()];
    config
        .smtp
        .as_mut()
        .unwrap()
        .inbound
        .as_mut()
        .unwrap()
        .starttls = false;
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

const SEND: &[u8] = b"MAIL FROM:<a@one.test>\r\n";
const REMOTE: &[u8] = b"RCPT TO:<Case+tag@EXTERNAL.test>\r\n";
const SUBMITTED:&[u8]=b"From: \"Test, User\"\r\n <a@one.test>\r\nBcc: secret@one.test,\r\n hidden@one.test\r\nbCc: secret@external.test\r\nSubject: hello\r\n\r\n..dot\r\n.\r\n";

impl Lab {
    async fn submission(&self, connector: &TlsConnector, mode: Mode) -> Client {
        let (client, server) = UnixStream::pair().unwrap();
        let service = self.server.clone();
        tokio::spawn(async move {
            let _ = session::serve(&service, PEER.parse().unwrap(), server, mode).await;
        });
        let mut client = Client(BufReader::new(Box::new(client)));
        if mode == Mode::StartTls {
            client.send(b"", 220).await;
            let caps = client.send(EHLO, 250).await;
            assert!(caps.contains("STARTTLS") && !caps.contains("AUTH"));
            client.send(b"AUTH LOGIN\r\n", 538).await;
            client.send(SEND, 530).await;
            client.send(b"STARTTLS\r\n", 220).await;
        }
        let tls = connector
            .connect(HOST.try_into().unwrap(), client.0.into_inner())
            .await
            .unwrap();
        let mut secure = Client(BufReader::new(Box::new(tls)));
        if mode == Mode::Implicit {
            secure.send(b"", 220).await;
        }
        secure.send(b"AUTH LOGIN\r\n", 503).await;
        assert!(secure.send(EHLO, 250).await.contains("AUTH PLAIN LOGIN"));
        secure.send(SEND, 530).await;
        secure
    }
}
async fn plain(c: &mut Client) {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let data = STANDARD.encode(b"\0a@one.test\0synthetic");
    c.send(format!("AUTH PLAIN {data}\r\n").as_bytes(), 235)
        .await;
}

#[tokio::test]
async fn submission_mixed_atomic_and_private() {
    let mut lab = Lab::new();
    let connector = lab.enable_tls();
    let mut c = lab.submission(&connector, Mode::Implicit).await;
    plain(&mut c).await;
    for sender in ["b@one.test", "alias@one.test", "nobody@external.test", ""] {
        c.send(format!("MAIL FROM:<{sender}>\r\n").as_bytes(), 553)
            .await;
    }
    for headers in [
        "From: b@one.test",
        "From: a@one.test\r\nSender: b@one.test",
        "From: a@one.test, b@one.test",
        "From: a@one.test\r\nFrom: a@one.test",
        "From: a@one.test\r\nResent-To: b@one.test",
        "From: a@one.test\r\nDate: invalid",
        "From: a@one.test\r\nMessage-ID: <broken>",
        "Subject: no author",
    ] {
        c.send(SEND, 250).await;
        c.send(B, 250).await;
        c.send(REMOTE, 250).await;
        c.send(DATA, 354).await;
        c.send(format!("{headers}\r\n\r\nx\r\n.\r\n").as_bytes(), 554)
            .await;
    }
    assert_eq!(lab.count("messages"), 0);
    c.send(SEND, 250).await;
    c.send(b"RCPT TO:<missing@one.test>\r\n", 550).await;
    c.send(B, 250).await;
    c.send(REMOTE, 250).await;
    c.send(REMOTE, 250).await;
    c.send(DATA, 354).await;
    c.send(SUBMITTED, 250).await;
    assert_eq!(lab.count("messages"), 1);
    assert_eq!(lab.count("mailbox_messages"), 1);
    assert_eq!(
        lab.count("queue_recipients WHERE recipient='Case+tag@external.test' AND state='pending'"),
        1
    );
    let bytes = String::from_utf8(lab.bytes()).unwrap();
    for needle in ["Date: ", "Message-ID: <", "ESMTPSA", "\r\n\r\n.dot\r\n"] {
        assert!(bytes.contains(needle), "{bytes}");
    }
    for needle in ["bcc", "secret", "hidden", "external.test"] {
        assert!(!bytes.to_lowercase().contains(needle));
    }
    lab.db
        .execute(
            "UPDATE accounts SET quota_bytes=1 WHERE login='b@one.test'",
            [],
        )
        .unwrap();
    c.send(SEND, 250).await;
    c.send(B, 250).await;
    c.send(REMOTE, 250).await;
    c.send(DATA, 354).await;
    c.send(SUBMITTED, 452).await;
    assert_eq!(lab.count("queue_recipients"), 1);
    lab.server
        .writer
        .run(|s| s.disable("a@one.test"))
        .await
        .unwrap();
    c.send(SEND, 421).await;
}

#[tokio::test]
async fn submission_starttls_login_and_send_alias() {
    let mut lab = Lab::new();
    let connector = lab.enable_tls();
    lab.server
        .writer
        .run(|s| s.add_alias("send@one.test", "a@one.test", true))
        .await
        .unwrap();
    let mut c = lab.submission(&connector, Mode::StartTls).await;
    c.send(b"AUTH PLAIN\r\n", 334).await;
    c.send(b"*\r\n", 501).await;
    c.send(b"AUTH LOGIN\r\n", 334).await;
    c.send(b"YUBvbmUudGVzdA==\r\n", 334).await;
    c.send(b"c3ludGhldGlj\r\n", 235).await;
    c.send(b"MAIL FROM:<send@one.test>\r\n", 250).await;
    c.send(REMOTE, 250).await;
    c.send(DATA, 354).await;
    c.send(b"From: send@one.test\r\nSender: a@one.test\r\nMessage-ID: <id@one.test>\r\nDate: Wed, 1 Jan 2025 00:00:00 +0000\r\n\r\nx\r\n.\r\n",250).await;
    assert_eq!(lab.count("mailbox_messages"), 0);
    assert_eq!(
        lab.count("submissions WHERE envelope_from='send@one.test' AND header_id='<id@one.test>'"),
        1
    );
}

async fn expect(io: &mut session::Channel, expected: &str) {
    let mut line = String::new();
    io.read_line(&mut line).await.unwrap();
    assert_eq!(line, format!("{expected}\r\n"));
}

async fn fake_relay(
    socket: UnixStream,
    acceptor: tokio_rustls::TlsAcceptor,
    implicit: bool,
    final_reply: Option<&'static str>,
    original: Vec<u8>,
) {
    let mut io: session::Channel = BufReader::new(Box::new(socket));
    if !implicit {
        session::reply(&mut io, "220 upstream.test").await.unwrap();
        expect(&mut io, "EHLO mail.example.test").await;
        session::reply(
            &mut io,
            "250-upstream.test\r\n250-AUTH LOGIN\r\n250 STARTTLS",
        )
        .await
        .unwrap();
        expect(&mut io, "STARTTLS").await;
        session::reply(&mut io, "220 ready").await.unwrap();
    }
    let tls = acceptor.accept(io.into_inner()).await.unwrap();
    let mut io: session::Channel = BufReader::new(Box::new(tls));
    if implicit {
        session::reply(&mut io, "220 upstream.test").await.unwrap();
    }
    expect(&mut io, "EHLO mail.example.test").await;
    session::reply(&mut io, "250-upstream.test\r\n250 AUTH PLAIN")
        .await
        .unwrap();
    expect(&mut io, "AUTH PLAIN AHN5bnRoZXRpYwBzeW50aGV0aWM=").await;
    session::reply(&mut io, "235 ok").await.unwrap();
    expect(&mut io, "MAIL FROM:<a@one.test>").await;
    session::reply(&mut io, "250 ok").await.unwrap();
    for _ in 0..3 {
        let mut rcpt = String::new();
        io.read_line(&mut rcpt).await.unwrap();
        let code = match rcpt.trim_end() {
            "RCPT TO:<Case+tag@external.test>" => "250 2.1.5 ok",
            "RCPT TO:<later@external.test>" => "450 4.2.0 busy",
            "RCPT TO:<never@external.test>" => "550 5.1.1 PRIVATE PROVIDER TEXT",
            _ => panic!("unexpected recipient"),
        };
        session::reply(&mut io, code).await.unwrap();
    }
    expect(&mut io, "DATA").await;
    session::reply(&mut io, "354 send").await.unwrap();
    let mut body = Vec::new();
    loop {
        let mut line = Vec::new();
        assert_ne!(io.read_until(b'\n', &mut line).await.unwrap(), 0);
        if line == b".\r\n" {
            break;
        }
        if line.starts_with(b".") {
            assert!(line.starts_with(b".."));
            line.remove(0);
        }
        body.extend_from_slice(&line);
    }
    assert_eq!(body, original);
    if let Some(r) = final_reply {
        session::reply(&mut io, r).await.unwrap();
    }
}

async fn relay_lab(implicit: bool) -> Lab {
    let mut lab = Lab::new();
    let connector = lab.enable_tls();
    let cfg = &mut lab.settings().config;
    let profile = cfg.relay.get_mut("lab").unwrap();
    profile.host = HOST.into();
    profile.ca_file = Some(cfg.tls.as_ref().unwrap().cert_file.clone());
    if !implicit {
        profile.tls = "starttls-required".into();
    }
    let mut c = lab.submission(&connector, Mode::Implicit).await;
    plain(&mut c).await;
    c.send(SEND, 250).await;
    c.send(REMOTE, 250).await;
    c.send(b"RCPT TO:<later@external.test>\r\n", 250).await;
    c.send(b"RCPT TO:<never@external.test>\r\n", 250).await;
    c.send(DATA, 354).await;
    let mut message = SUBMITTED[..SUBMITTED.len() - 3].to_vec();
    for _ in 0..100 {
        message.extend_from_slice(format!("..{}\r\n", "x".repeat(810)).as_bytes());
    }
    message.extend_from_slice(b".\r\n");
    c.send(&message, 250).await;
    c.send(b"QUIT\r\n", 221).await;
    lab
}

#[tokio::test]
async fn relay_mixed_results_and_ambiguous_terminator() {
    for (implicit, reply, state) in [
        (false, Some("250 2.0.0 queued"), "accepted_by_relay"),
        (true, None, "uncertain"),
        (true, Some("451 4.3.0 busy"), "deferred"),
        (false, Some("552 5.3.4 too big"), "permanent_failure"),
    ] {
        let lab = relay_lab(implicit).await;
        let (client, server) = UnixStream::pair().unwrap();
        let peer = fake_relay(
            server,
            lab.server.writer.1.tls.acceptor().unwrap(),
            implicit,
            reply,
            lab.bytes(),
        );
        let writer = &lab.server.writer;
        let send = crate::relay::test_attempt(client, &lab.server.config, writer);
        let (_, outcome) = timeout(Duration::from_secs(10), async { tokio::join!(peer, send) })
            .await
            .unwrap();
        outcome.unwrap();
        assert_eq!(lab.count(&format!("queue_recipients WHERE recipient LIKE 'Case%' AND rcpt_code=250 AND state='{state}'")),1);
        assert_eq!(lab.count("queue_recipients WHERE recipient LIKE 'later%' AND state='deferred' AND last_code=450 AND next_attempt_at>updated_at"),1);
        assert_eq!(lab.count("queue_recipients WHERE recipient LIKE 'never%' AND state='permanent_failure' AND enhanced_code='5.1.1'"),1);
        let report = writer.run(|s| s.queue_list(None, None, 0)).await.unwrap();
        assert!(!report.contains("PRIVATE"));
        let n = if matches!(state, "uncertain" | "permanent_failure") {
            2
        } else {
            1
        };
        for _ in 0..2 {
            writer
                .run(|s| s.maintain(crate::storage::queue::now()))
                .await
                .unwrap();
            assert_eq!(lab.count("local_notices WHERE delivered_at IS NOT NULL"), n);
            assert_eq!(lab.count("mailbox_messages"), n);
        }
        let retry = writer
            .run(|s| s.claim(crate::storage::queue::now() + 360000))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            retry.recipients.len(),
            if state == "deferred" { 2 } else { 1 }
        );
        assert!(
            retry
                .recipients
                .iter()
                .all(|(_, a)| !a.starts_with("never"))
        );
        if state == "uncertain" {
            assert!(writer.run(|s| s.decide(1, false, true)).await.is_err());
            writer.run(|s| s.decide(1, true, false)).await.unwrap();
            assert_eq!(lab.count("queue_recipients WHERE state='resolved'"), 1);
        }
    }
}

#[tokio::test]
async fn relay_forbids_downgrade_and_untrusted_certificate() {
    for implicit in [true, false] {
        let lab = relay_lab(implicit).await;
        let mut config = lab.server.config.clone();
        config.relay.get_mut("lab").unwrap().ca_file = None;
        let (client, server) = UnixStream::pair().unwrap();
        let peer = async {
            if implicit {
                assert!(
                    lab.server
                        .writer
                        .1
                        .tls
                        .acceptor()
                        .unwrap()
                        .accept(server)
                        .await
                        .is_err()
                );
            } else {
                let mut io: session::Channel = BufReader::new(Box::new(server));
                session::reply(&mut io, "220 ready").await.unwrap();
                expect(&mut io, "EHLO mail.example.test").await;
                session::reply(&mut io, "250-fake.test\r\n250 AUTH PLAIN")
                    .await
                    .unwrap();
                assert_eq!(io.read_line(&mut String::new()).await.unwrap(), 0);
            }
        };
        let writer = &lab.server.writer;
        let send = crate::relay::test_attempt(client, &config, writer);
        let (_, result) = timeout(Duration::from_secs(10), async { tokio::join!(peer, send) })
            .await
            .unwrap();
        result.unwrap();
        assert_eq!(lab.count("paused_relays"), 1);
        assert_eq!(lab.count("queue_recipients WHERE state='deferred'"), 3);
        assert!(
            writer
                .run(|s| s.claim(crate::storage::queue::now() + 360000))
                .await
                .unwrap()
                .is_none()
        );
        writer.run(|s| s.resume("lab")).await.unwrap();
    }
}

#[tokio::test]
async fn submission_bad_password_and_throttle() {
    let mut lab = Lab::new();
    let connector = lab.enable_tls();
    let mut c = lab.submission(&connector, Mode::Implicit).await;
    c.send(b"AUTH PLAIN AGFAb25lLnRlc3QAd3Jvbmc=\r\n", 535)
        .await;
    c.send(b"AUTH PLAIN AGFAb25lLnRlc3QAd3Jvbmc=\r\n", 454)
        .await;
    c.send(SEND, 530).await;
    assert_eq!(lab.count("messages"), 0);
}

#[tokio::test]
async fn relay_rejected_login_pauses_before_mail() {
    let lab = relay_lab(true).await;
    let (client, server) = UnixStream::pair().unwrap();
    let peer = async {
        let tls = lab
            .server
            .writer
            .1
            .tls
            .acceptor()
            .unwrap()
            .accept(server)
            .await
            .unwrap();
        let mut io: session::Channel = BufReader::new(Box::new(tls));
        session::reply(&mut io, "220 ready").await.unwrap();
        expect(&mut io, "EHLO mail.example.test").await;
        session::reply(&mut io, "250-fake.test\r\n250 AUTH LOGIN")
            .await
            .unwrap();
        expect(&mut io, "AUTH LOGIN").await;
        session::reply(&mut io, "334 username").await.unwrap();
        expect(&mut io, "c3ludGhldGlj").await;
        session::reply(&mut io, "334 password").await.unwrap();
        expect(&mut io, "c3ludGhldGlj").await;
        session::reply(&mut io, "535 authentication failed")
            .await
            .unwrap();
    };
    let send = crate::relay::test_attempt(client, &lab.server.config, &lab.server.writer);
    let (_, result) = timeout(Duration::from_secs(10), async { tokio::join!(peer, send) })
        .await
        .unwrap();
    result.unwrap();
    assert_eq!(
        lab.count("paused_relays WHERE reason='relay authentication failed'"),
        1
    );
    assert_eq!(lab.count("queue_recipients WHERE state='deferred'"), 3);
}

#[tokio::test]
async fn shutdown_closes_idle_smtp_and_shares_connection_limits() {
    let mut lab = Lab::new();
    lab.settings().config.limits.max_connections_total = 2;
    let ip = PEER.parse().unwrap();
    let _smtp = lab.server.reserve(ip, Mode::Inbound).unwrap();
    let _imap = lab.server.reserve(ip, Mode::Imap).unwrap();
    assert!(lab.server.reserve(ip, Mode::StartTls).is_none());
    let mut c = lab.connect().await;
    lab.server.writer.1.stopping.send_replace(true);
    c.send(b"", 421).await;
    c.closed().await;
}

#[test]
fn ipv6_clients_share_limits_per_64() {
    let parse = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
    assert_eq!(network(parse("192.0.2.7")), parse("192.0.2.7"));
    assert_eq!(network(parse("::ffff:192.0.2.7")), parse("192.0.2.7"));
    assert_eq!(
        network(parse("2001:db8:0:1:aaaa::1")),
        parse("2001:db8:0:1::")
    );
    let mut lab = Lab::new();
    lab.settings().config.limits.max_connections_per_ip = 1;
    let _first = lab
        .server
        .reserve(parse("2001:db8::1"), Mode::Implicit)
        .unwrap();
    assert!(
        lab.server
            .reserve(parse("2001:db8::2"), Mode::Implicit)
            .is_none()
    );
    assert!(
        lab.server
            .reserve(parse("2001:db8:0:1::1"), Mode::Implicit)
            .is_some()
    );
}

#[tokio::test]
async fn auth_backoff_follows_the_client_network() {
    use zeroize::Zeroizing;
    let lab = Lab::new();
    let guess = |peer: &str, user: &str| {
        submission::verify(
            &lab.server,
            peer.parse().unwrap(),
            Zeroizing::new(user.into()),
            Zeroizing::new("wrong".into()),
        )
    };
    assert!(matches!(guess("2001:db8::1", "a@one.test").await, Ok(None)));
    // Another address in the same /64, guessing another account, still waits.
    assert!(guess("2001:db8::2", "b@one.test").await.is_err());
    assert!(matches!(
        guess("2001:db8:0:1::1", "b@one.test").await,
        Ok(None)
    ));
}
