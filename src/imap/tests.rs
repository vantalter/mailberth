use super::*;
use crate::smtp::tests::Lab;
use tokio::{io::AsyncBufReadExt, net::UnixStream};
use tokio_rustls::TlsConnector;
const HOST: &str = "mail.example.test";
const MAIL: &str = "From: Alice <alice@sender.test>\r\nTo: Bob <b@example.test>\r\nDate: Wed, 1 Jan 2025 12:00:00 +0000\r\nSubject: Folded\r\n subject\r\nMessage-ID: <unique@example.test>\r\n\r\nhello world\r\n";

struct Client(BufReader<tokio_rustls::client::TlsStream<UnixStream>>);
fn peer(lab: &Lab) -> UnixStream {
    let (a, b) = UnixStream::pair().unwrap();
    let server = lab.server.clone();
    tokio::spawn(async move {
        let _ = serve(&server, "192.0.2.1".parse().unwrap(), a).await;
    });
    b
}
impl Client {
    async fn new(lab: &Lab, connector: &TlsConnector) -> Self {
        let socket = connector
            .connect(HOST.try_into().unwrap(), peer(lab))
            .await
            .unwrap();
        let mut c = Self(BufReader::new(socket));
        let banner = c.line().await;
        assert!(banner.starts_with("* OK [CAPABILITY IMAP4rev1") && banner.contains("AUTH=PLAIN"));
        c
    }
    async fn login(lab: &Lab, connector: &TlsConnector) -> Self {
        let mut c = Self::new(lab, connector).await;
        c.ok("LOGIN a@one.test synthetic").await;
        c
    }
    async fn write(&mut self, s: &str) {
        self.0.get_mut().write_all(s.as_bytes()).await.unwrap();
        self.0.get_mut().flush().await.unwrap();
    }
    async fn line(&mut self) -> String {
        let mut line = String::new();
        timeout(Duration::from_secs(6), self.0.read_line(&mut line))
            .await
            .expect("reply timeout")
            .unwrap();
        assert!(line.ends_with("\r\n"), "truncated {line:?}");
        line
    }
    async fn response(&mut self, status: &str) -> String {
        let mut output = String::new();
        loop {
            let line = self.line().await;
            output.push_str(&line);
            if line.starts_with("x ") {
                assert!(line.starts_with(&format!("x {status} ")), "{output:?}");
                return output;
            }
            assert!(!line.starts_with("+ "), "{output}");
        }
    }
    async fn cmd(&mut self, command: &str, status: &str) -> String {
        self.write(&format!("x {command}\r\n")).await;
        self.response(status).await
    }
    async fn ok(&mut self, command: &str) -> String {
        self.cmd(command, "OK").await
    }
    async fn append(&mut self, mailbox: &str, body: &str) -> String {
        self.write(&format!("x APPEND {mailbox} {{{}}}\r\n", body.len()))
            .await;
        assert!(self.line().await.starts_with("+ "));
        self.write(&body[..1]).await;
        self.write(&body[1..]).await;
        self.write("\r\n").await;
        let response = self.response("OK").await;
        assert!(response.contains("[APPENDUID "));
        response
    }
}

#[tokio::test]
async fn authentication_folders_and_unicode() {
    let mut lab = Lab::new();
    let tls = lab.enable_tls();
    let mut c = Client::new(&lab, &tls).await;
    c.cmd("SELECT INBOX", "BAD").await;
    c.write("x AUTHENTICATE PLAIN\r\n").await;
    assert!(c.line().await.starts_with('+'));
    c.write("*\r\n").await;
    c.response("BAD").await;
    c.write("x AUTHENTICATE PLAIN\r\n").await;
    assert!(c.line().await.starts_with('+'));
    c.write(&format!(
        "{}\r\n",
        STANDARD.encode(b"\0a@one.test\0synthetic")
    ))
    .await;
    c.response("OK").await;
    assert!(!c.ok("CAPABILITY").await.contains("AUTH=PLAIN"));
    assert!(c.ok("NAMESPACE").await.contains("((\"\" \"/\")) NIL NIL"));
    c.cmd("LOGIN a@one.test synthetic", "BAD").await;
    c.cmd("DELETE INBOX", "NO").await;
    c.ok("CREATE Work/&U,BTFw-").await;
    let root = c.ok("LIST \"\" %").await;
    assert!(
        root.contains("(\\Noselect) \"/\" \"Work\"")
            && root.contains("\\Sent")
            && !root.contains("U,BTFw"),
        "{root}"
    );
    assert!(c.ok("LIST \"\" Work/%").await.contains("Work/&U,BTFw-"));
    c.ok("SUBSCRIBE missing").await;
    assert!(c.ok("LSUB \"\" *").await.contains("missing"));
    c.ok("UNSUBSCRIBE missing").await;
    c.ok("CREATE Work").await;
    c.ok("RENAME Work Projects").await;
    c.ok("DELETE Projects").await;
    assert!(c.ok("LIST \"\" *").await.contains("Projects/&U,BTFw-"));
    c.cmd("CREATE &AGE-", "BAD").await;
    c.cmd("UID FETCH 1 FLAGS", "BAD").await;
    c.cmd("ENABLE CONDSTORE", "BAD").await;
    c.ok("LOGOUT").await;
}

#[tokio::test]
async fn append_wire_search_and_seen() {
    let mut lab = Lab::new();
    let tls = lab.enable_tls();
    let mut c = Client::login(&lab, &tls).await;
    c.cmd("APPEND INBOX {99999999}", "NO").await;
    c.cmd("APPEND missing {3}", "NO").await;
    c.append("INBOX (\\Flagged Key) \"01-Jan-2025 01:10:00 +0500\"", MAIL)
        .await;
    let status = c
        .ok("STATUS INBOX (MESSAGES RECENT UIDNEXT UIDVALIDITY UNSEEN)")
        .await;
    assert!(status.contains("MESSAGES 1 RECENT 1 UIDNEXT 2"), "{status}");
    let selected = c.ok("SELECT inbox").await;
    assert!(
        selected.contains("1 EXISTS")
            && selected.contains("1 RECENT")
            && selected.contains("READ-WRITE")
    );
    let data=c.ok("UID FETCH 1:* (FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[] ENVELOPE BODY BODYSTRUCTURE)").await;
    assert!(
        data.contains(&format!("BODY[] {{{}}}\r\n{MAIL}", MAIL.len()))
            && data.contains("UID 1")
            && !data.contains("\\Seen")
            && data.contains("01-Jan-2025 01:10:00 +0500")
            && data.contains("\"alice\" \"sender.test\""),
        "{data}"
    );
    let header = c.ok("FETCH 1 BODY.PEEK[HEADER.FIELDS (SUBJECT)]").await;
    assert!(
        header.contains("Subject: Folded\r\n subject\r\n\r\n") && !header.contains("Alice"),
        "{header}"
    );
    let header = c.ok("FETCH 1 BODY.PEEK[HEADER.FIELDS.NOT (SUBJECT)]").await;
    assert!(header.contains("Alice") && !header.contains("Folded"));
    for command in [
        "SEARCH NEW",
        "SEARCH OR UNSEEN DELETED",
        "SEARCH CHARSET UTF-8 NOT (SEEN FLAGGED)",
        "UID SEARCH UID 1:* KEYWORD key",
        "SEARCH ON 1-Jan-2025 SENTON 1-Jan-2025",
        "SEARCH LARGER 10 SMALLER 1024",
        "SEARCH FROM Alice HEADER Subject folded",
        "SEARCH TEXT world BODY hello",
        "SEARCH 1:* NOT DELETED",
    ] {
        let r = c.ok(command).await;
        assert!(r.contains("* SEARCH 1\r\n"), "{command} {r}");
    }
    let partial = c.ok("FETCH 1 BODY[TEXT]<1.4>").await;
    assert!(
        partial.contains("BODY[TEXT]<1> {4}\r\nello") && partial.contains("\\Seen"),
        "{partial}"
    );
    assert!(c.ok("SEARCH UNSEEN").await.contains("* SEARCH\r\n"));
    assert!(
        c.ok("FETCH 1 (RFC822 RFC822.HEADER RFC822.TEXT)")
            .await
            .contains(MAIL)
    );
    c.ok("UNSELECT").await;
    assert!(c.ok("EXAMINE INBOX").await.contains("READ-ONLY"));
    c.cmd("STORE 1 +FLAGS (\\Deleted)", "NO").await;
    c.cmd("EXPUNGE", "NO").await;
    c.ok("CLOSE").await;
}

#[tokio::test]
async fn two_sessions_idle_uid_move_and_expunge() {
    let mut lab = Lab::new();
    let tls = lab.enable_tls();
    let mut a = Client::login(&lab, &tls).await;
    let mut b = Client::login(&lab, &tls).await;
    a.ok("SELECT INBOX").await;
    b.ok("SELECT INBOX").await;
    b.write("x IDLE\r\n").await;
    assert!(b.line().await.starts_with('+'));
    a.append("INBOX", MAIL).await;
    assert_eq!(b.line().await, "* 1 EXISTS\r\n");
    assert!(
        a.ok("STORE 1 +FLAGS.SILENT (\\Flagged)")
            .await
            .starts_with("x OK")
    );
    let mut line = b.line().await;
    if line.contains("RECENT") {
        line = b.line().await;
    }
    assert!(
        line.contains("1 FETCH") && line.contains("\\Flagged"),
        "{line}"
    );
    a.append("INBOX", MAIL).await;
    assert_eq!(b.line().await, "* 2 EXISTS\r\n");
    assert!(a.ok("UID COPY 2 Archive").await.contains("COPYUID"));
    let moved = a.ok("UID MOVE 1 Trash").await;
    assert!(
        moved.contains("COPYUID") && moved.contains("1 EXPUNGE"),
        "{moved}"
    );
    let mut line = b.line().await;
    while line.contains("RECENT") {
        line = b.line().await;
    }
    assert_eq!(line, "* 1 EXPUNGE\r\n");
    b.write("DONE\r\n").await;
    b.response("OK").await;
    assert!(b.ok("UID SEARCH ALL").await.contains("SEARCH 2\r\n"));
    a.append("INBOX", MAIL).await;
    a.ok("UID STORE 2:3 +FLAGS (\\Deleted)").await;
    assert!(a.ok("UID EXPUNGE 2").await.contains("1 EXPUNGE"));
    // B has not consumed the expunge. Its old sequence 1 is UID 2.
    b.ok("STORE 1 +FLAGS (\\Answered)").await;
    assert!(b.ok("NOOP").await.contains("1 EXPUNGE"));
    let r = b.ok("FETCH 1 (UID FLAGS)").await;
    assert!(r.contains("UID 3") && !r.contains("\\Answered"), "{r}");
    assert!(!a.ok("CLOSE").await.contains("EXPUNGE"));
    assert!(b.ok("CHECK").await.contains("1 EXPUNGE"));
    assert_eq!(
        lab.db
            .query_row(
                "SELECT message_count FROM account_usage WHERE account_id=1",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
}

#[tokio::test]
async fn multipart_sections_and_nested_message() {
    let mut lab = Lab::new();
    let tls = lab.enable_tls();
    let mut c = Client::login(&lab, &tls).await;
    let body = format!(
        "From: a@one.test\r\nContent-Type: multipart/mixed; boundary=xyz\r\n\r\n--xyz\r\nContent-Type: text/plain\r\n\r\nfirst\r\n--xyz\r\nContent-Type: message/rfc822\r\n\r\n{MAIL}\r\n--xyz--\r\n"
    );
    c.append("INBOX", &body).await;
    c.ok("SELECT INBOX").await;
    let r=c.ok("FETCH 1 (BODYSTRUCTURE BODY.PEEK[1] BODY.PEEK[2.MIME] BODY.PEEK[2.HEADER] BODY.PEEK[2.1])").await;
    assert!(
        r.contains("BODY[1] {5}\r\nfirst")
            && r.contains("Content-Type: message/rfc822")
            && r.contains("Subject: Folded")
            && r.contains("hello world")
            && r.contains("\"MIXED\""),
        "{r}"
    );
}

#[tokio::test]
async fn independent_python_client() {
    let mut lab = Lab::new();
    lab.enable_tls();
    let cert = lab.server.config.tls.as_ref().unwrap().cert_file.clone();
    let socket = peer(&lab).into_std().unwrap();
    socket.set_nonblocking(false).unwrap();
    let fd = std::os::fd::OwnedFd::from(socket);
    let result = tokio::task::spawn_blocking(move || {
        let python = ["python3", "/usr/bin/python3"]
            .into_iter()
            .find(|p| {
                std::process::Command::new(p)
                    .args(["-I", "-c", "import ssl, imaplib"])
                    .output()
                    .is_ok_and(|v| v.status.success())
            })
            .expect("Python 3 with ssl and imaplib");
        std::process::Command::new(python)
            .args(["-I", "tests/imap_client.py"])
            .arg(cert)
            .stdin(std::process::Stdio::from(fd))
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[tokio::test]
async fn isolation_literals_limits_and_revocation() {
    let mut lab = Lab::new();
    let tls = lab.enable_tls();
    let mut a = Client::new(&lab, &tls).await;
    a.write("x LOGIN {10}\r\n").await;
    assert!(a.line().await.starts_with('+'));
    a.write("a@one.test {9}\r\n").await;
    assert!(a.line().await.starts_with('+'));
    a.write("synthetic\r\n").await;
    a.response("OK").await;
    a.append("INBOX", MAIL).await;
    let mut other = Client::new(&lab, &tls).await;
    other.ok("LOGIN b@one.test synthetic").await;
    assert!(other.ok("SELECT INBOX").await.contains("0 EXISTS"));
    assert!(other.ok("UID FETCH 1:* BODY[]").await.starts_with("x OK"));
    lab.db
        .execute(
            "UPDATE accounts SET quota_bytes=? WHERE id=1",
            [MAIL.len() as i64],
        )
        .unwrap();
    a.cmd("APPEND INBOX {1}", "NO").await;
    a.ok("SELECT INBOX").await;
    a.cmd("COPY 1 Sent", "NO").await;
    a.ok("MOVE 1 Sent").await;
    assert!(a.ok("SELECT Sent").await.contains("1 EXISTS"));
    a.write("x IDLE\r\n").await;
    assert!(a.line().await.starts_with('+'));
    lab.server
        .writer
        .run(|s| s.disable("a@one.test"))
        .await
        .unwrap();
    assert!(a.line().await.starts_with("* BYE"));
    other.write("x APPEND INBOX {4+}\r\nmail\r\n").await;
    other.response("BAD").await;
}

#[tokio::test]
async fn inbox_rename_recreate_and_uid_persistence() {
    let mut lab = Lab::new();
    let tls = lab.enable_tls();
    let mut a = Client::login(&lab, &tls).await;
    a.append("INBOX", MAIL).await;
    a.ok("CREATE INBOX/child").await;
    a.ok("RENAME INBOX Old").await;
    assert!(a.ok("LIST \"\" *").await.contains("INBOX/child"));
    let empty = a.ok("SELECT INBOX").await;
    assert!(empty.contains("0 EXISTS") && empty.contains("UIDNEXT 2"));
    let old = a.ok("STATUS Old (UIDVALIDITY)").await;
    a.ok("DELETE Old").await;
    a.ok("CREATE Old").await;
    assert_ne!(old, a.ok("STATUS Old (UIDVALIDITY)").await);
    a.append("INBOX", MAIL).await;
    a.ok("LOGOUT").await;
    let mut b = Client::login(&lab, &tls).await;
    assert!(b.ok("SELECT INBOX").await.contains("UIDNEXT 3"));
    assert!(b.ok("FETCH 1 UID").await.contains("UID 2"));
}

#[tokio::test]
async fn idle_arrival_from_smtp_and_rollback() {
    let mut lab = Lab::new();
    let tls = lab.enable_tls();
    let mut c = Client::login(&lab, &tls).await;
    c.ok("SELECT INBOX").await;
    c.write("x IDLE\r\n").await;
    assert!(c.line().await.starts_with('+'));
    let w = &lab.server.writer;
    assert!(
        w.run(|s| s.accept_local(&["a@one.test", "absent@one.test"], MAIL.as_bytes()))
            .await
            .is_err()
    );
    w.run(|s| s.accept_local(&["a@one.test"], MAIL.as_bytes()))
        .await
        .unwrap();
    assert_eq!(c.line().await, "* 1 EXISTS\r\n");
    assert_eq!(c.line().await, "* 1 RECENT\r\n");
    c.write("DONE\r\n").await;
    c.response("OK").await;
    assert!(c.ok("FETCH 1 RFC822").await.contains(MAIL));
}

#[tokio::test]
async fn concurrent_flags_and_atomic_rollback() {
    let mut lab = Lab::new();
    let tls = lab.enable_tls();
    let mut a = Client::login(&lab, &tls).await;
    let mut b = Client::login(&lab, &tls).await;
    a.append("INBOX", MAIL).await;
    a.append("INBOX", MAIL).await;
    a.ok("SELECT INBOX").await;
    b.ok("SELECT INBOX").await;
    a.ok("UID STORE 2 FLAGS.SILENT (\\Seen)").await;
    let updated = b.ok("SEARCH SEEN").await;
    assert!(
        updated.contains("2 FETCH") && updated.contains("* SEARCH 2\r\n"),
        "{updated}"
    );
    a.ok("STORE 1 +FLAGS (\\Deleted)").await;
    a.ok("EXPUNGE").await;
    let pending = b.ok("FETCH 2 FLAGS").await;
    assert!(
        !pending.contains("EXPUNGE") && pending.contains("2 FETCH"),
        "{pending}"
    );
    assert!(b.ok("NOOP").await.contains("* 1 EXPUNGE"));
    a.append("INBOX", MAIL).await;
    lab.db
        .execute_batch(
            "CREATE TRIGGER reject_second BEFORE INSERT ON mailbox_messages WHEN NEW.uid=2
        BEGIN SELECT RAISE(ABORT,'synthetic insert failure'); END;",
        )
        .unwrap();
    a.cmd("MOVE 1:2 Trash", "NO").await;
    a.cmd("COPY 1:2 Trash", "NO").await;
    assert!(
        a.ok("STATUS Trash (MESSAGES UIDNEXT)")
            .await
            .contains("MESSAGES 0 UIDNEXT 1")
    );
    assert!(a.ok("UID SEARCH ALL").await.contains("SEARCH 2 3"));
    assert_eq!(
        lab.db
            .query_row(
                "SELECT message_count FROM account_usage WHERE account_id=1",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
    a.cmd("UID SEARCH CHARSET unknown ALL", "NO").await;
    a.cmd("FETCH 1 BODY.PEEK[HEADER.FIELDS ()]", "BAD").await;
    a.cmd("FETCH 0 FLAGS", "BAD").await;
    a.cmd("FETCH 3 FLAGS", "BAD").await;
    a.ok("NOOP").await;
}

#[tokio::test]
async fn imap_config_tls_and_limits() {
    let mut lab = Lab::new();
    lab.enable_tls();
    let mut cfg = lab.server.config.clone();
    cfg.smtp = None;
    cfg.imap = Some(crate::config::Imap {
        listen: vec!["127.0.0.1:993".parse().unwrap()],
    });
    cfg.validate().unwrap();
    cfg.imap
        .as_mut()
        .unwrap()
        .listen
        .push("0.0.0.0:993".parse().unwrap());
    assert!(cfg.validate().is_err());
    cfg.imap.as_mut().unwrap().listen.pop();
    cfg.tls = None;
    assert!(cfg.validate().is_err());
    let mut socket = peer(&lab);
    socket
        .write_all(b"x LOGIN a@one.test synthetic\r\n")
        .await
        .unwrap();
    let mut buf = [0; 64];
    let n = timeout(Duration::from_secs(3), socket.read(&mut buf))
        .await
        .unwrap()
        .unwrap_or(0);
    assert!(!buf[..n].starts_with(b"* "));
}

#[tokio::test]
#[ignore = "requires a loopback TCP listener, mandatory in CI"]
async fn imaps_loopback() {
    let mut lab = Lab::new();
    let tls = lab.enable_tls();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = lab.server.clone();
    tokio::spawn(async move {
        let (s, peer) = listener.accept().await.unwrap();
        serve(&server, peer.ip(), s).await.unwrap();
    });
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut client = BufReader::new(tls.connect(HOST.try_into().unwrap(), tcp).await.unwrap());
    let mut greeting = String::new();
    client.read_line(&mut greeting).await.unwrap();
    assert!(greeting.starts_with("* OK [CAPABILITY IMAP4rev1"));
    client.get_mut().write_all(b"x LOGOUT\r\n").await.unwrap();
    client.get_mut().flush().await.unwrap();
    let mut line = String::new();
    client.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("* BYE"));
}

#[tokio::test]
async fn fetch_macros_encoded_text_and_malformed_mime() {
    let mut lab = Lab::new();
    let tls = lab.enable_tls();
    let mut c = Client::login(&lab, &tls).await;
    let encoded = "Subject: =?UTF-8?B?Q2Fmw6k=?=\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\nbWVzc2FnZQ==\r\n";
    c.append("INBOX", encoded).await;
    c.append(
        "INBOX",
        "Content-Type: multipart/mixed; boundary=missing\r\n\r\ninvalid\r\n",
    )
    .await;
    c.ok("SELECT INBOX").await;
    for command in ["FETCH 1 FAST", "FETCH 1 ALL", "FETCH 1 FULL"] {
        let data = c.ok(command).await;
        assert!(
            data.contains("INTERNALDATE") && data.contains("RFC822.SIZE") && data.contains("FLAGS")
        );
    }
    assert!(
        c.ok("FETCH 2 BODYSTRUCTURE")
            .await
            .contains("BODYSTRUCTURE (")
    );
    assert!(c.ok("SEARCH BODY message").await.contains("* SEARCH 1\r\n"));
    assert!(c.ok("FETCH 1 BODY.PEEK[1]").await.contains("bWVzc2FnZQ=="));
    assert!(c.ok("FETCH 1 BODY.PEEK[42]").await.contains("BODY[42] NIL"));
    assert!(
        c.ok("FETCH 1 BODY.PEEK[]<9999.2>")
            .await
            .contains("<9999> {0}")
    );
    c.write("x SEARCH CHARSET UTF-8 SUBJECT {5}\r\n").await;
    assert!(c.line().await.starts_with('+'));
    c.write("Café\r\n").await;
    assert!(c.response("OK").await.contains("* SEARCH 1\r\n"));
}

#[tokio::test]
async fn renewal_retains_old_identity_on_failure_and_drains_idle() {
    let mut lab = Lab::new();
    let old = lab.enable_tls();
    let files = lab.server.config.tls.as_ref().unwrap();
    let live = &lab.server.writer.1.tls;
    let original = live.expiration().unwrap();
    let mut current = Client::login(&lab, &old).await;
    let new = rcgen::generate_simple_self_signed(vec![HOST.into()]).unwrap();
    std::fs::write(&files.cert_file, new.cert.pem()).unwrap();
    assert!(live.replace(&lab.server.config).is_err());
    assert_eq!(live.expiration(), Some(original));
    let mut before = Client::new(&lab, &old).await;
    std::fs::write(&files.key_file, new.signing_key.serialize_pem()).unwrap();
    live.replace(&lab.server.config).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(new.cert.der().clone()).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let new = TlsConnector::from(std::sync::Arc::new(client));
    let mut after = Client::new(&lab, &new).await;
    assert!(
        old.connect(HOST.try_into().unwrap(), peer(&lab))
            .await
            .is_err()
    );
    current.ok("NOOP").await;
    current.write("x IDLE\r\n").await;
    assert!(current.line().await.starts_with('+'));
    lab.server.writer.1.stopping.send_replace(true);
    for c in [&mut current, &mut before, &mut after] {
        assert!(c.line().await.starts_with("* BYE"));
    }
}

// Use real TLS over socket pairs. Listener admission and OS limits are
// separate deployment tests. Keep the regular test run small.
#[tokio::test]
async fn load_idle_search_and_append() {
    use std::{os::unix::fs::PermissionsExt, time::Instant};
    let extended = std::env::var_os("MINIMAIL_LOAD").is_some();
    let (clients, count) = if extended { (20, 10000) } else { (3, 100) };
    let mut lab = Lab::new();
    let tls = lab.enable_tls();
    let mut sessions = Vec::new();
    for _ in 0..clients {
        let mut c = Client::login(&lab, &tls).await;
        c.ok("SELECT INBOX").await;
        c.write("x IDLE\r\n").await;
        assert!(c.line().await.starts_with('+'));
        sessions.push(c);
    }
    let start = Instant::now();
    lab.server
        .writer
        .run(|s| s.accept_local(&["a@one.test"], MAIL.as_bytes()))
        .await
        .unwrap();
    for c in &mut sessions {
        assert_eq!(c.line().await, "* 1 EXISTS\r\n");
    }
    println!(
        "delivery to all {clients} IDLE clients including commit {:?}",
        start.elapsed()
    );
    for c in &mut sessions {
        c.write("DONE\r\n").await;
        c.response("OK").await;
        c.ok("LOGOUT").await;
    }
    drop(sessions);

    // Model repeated COPYs, so the full mailbox shares one immutable body.
    lab.db.execute_batch(&format!("BEGIN IMMEDIATE;
        WITH RECURSIVE copies(n) AS (VALUES(2) UNION ALL SELECT n+1 FROM copies WHERE n<{count})
        INSERT INTO mailbox_messages(mailbox_id,uid,message_id,internal_date,change_version)
        SELECT 1,n,1,1700000000,n FROM copies;
        UPDATE mailboxes SET uidnext={count}+1, change_version={count} WHERE id=1;
        UPDATE account_usage SET message_count={count},logical_bytes=logical_bytes*{count} WHERE account_id=1;
        COMMIT;")).unwrap();
    let mut a = Client::login(&lab, &tls).await;
    let start = Instant::now();
    assert!(
        a.ok("SELECT INBOX")
            .await
            .contains(&format!("* {count} EXISTS"))
    );
    println!("SELECT {count} {:?}", start.elapsed());
    let mut times = vec![];
    for _ in 0..20 {
        let start = Instant::now();
        let result = a.ok("UID SEARCH ALL").await;
        times.push(start.elapsed());
        assert_eq!(
            result.lines().next().unwrap().split_whitespace().count(),
            count + 2
        );
    }
    times.sort_unstable();
    println!("UID SEARCH ALL n=20 p50={:?} p95={:?}", times[9], times[18]);
    let mut b = Client::login(&lab, &tls).await;
    let dest = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dest.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut sizes = vec![1024, 102400];
    if extended {
        sizes.push(15 * 1024 * 1024);
    }
    for size in sizes {
        let mut body = String::from("Subject: load\r\n\r\n");
        while body.len() + 998 <= size - 2 {
            body.push_str(&format!("{:996}\r\n", "a"));
        }
        body.push_str(&"a".repeat(size - body.len() - 2));
        body.push_str("\r\n");
        let cfg = lab.server.config.clone();
        let path = dest.path().join(format!("snapshot-{size}"));
        let start = Instant::now();
        let snapshot = tokio::task::spawn_blocking(move || {
            crate::storage::backup::create(&cfg, &path).unwrap();
            crate::storage::backup::verify(&path).unwrap();
        });
        tokio::join!(a.append("Sent", &body), b.append("Drafts", &body));
        snapshot.await.unwrap();
        println!(
            "two {size} byte APPENDs + backup and verification {:?}",
            start.elapsed()
        );
    }
    for mailbox in ["Sent", "Drafts"] {
        let result = b.ok(&format!("STATUS {mailbox} (MESSAGES)")).await;
        assert!(result.contains(if extended { "MESSAGES 3" } else { "MESSAGES 2" }));
    }
}

#[tokio::test]
async fn slow_append_clients_release_capacity_on_disconnect() {
    let mut lab = Lab::new();
    let tls = lab.enable_tls();
    let mut stalled = vec![];
    for _ in 0..2 {
        let mut c = Client::login(&lab, &tls).await;
        c.write("x APPEND INBOX {4096}\r\n").await;
        assert!(c.line().await.starts_with('+'));
        c.write("partial").await;
        stalled.push(c);
    }
    let mut other = Client::login(&lab, &tls).await;
    other.cmd("APPEND INBOX {4096}", "NO").await;
    other.ok("NOOP").await;
    drop(stalled);
    let permits = timeout(Duration::from_secs(3), lab.server.heavy.acquire_many(2))
        .await
        .unwrap()
        .unwrap();
    drop(permits);
    other.append("INBOX", MAIL).await;
    assert!(other.ok("SELECT INBOX").await.contains("* 1 EXISTS"));
}

#[test]
fn inspect_ignores_colons_in_body_text() {
    let mut raw = String::from("Subject: log\r\n\r\n");
    for _ in 0..40_000 {
        raw.push_str("a:\r\n");
    }
    assert!(mime::inspect(raw.as_bytes(), 65536).is_ok());
    let mut headers =
        String::from("Subject: x\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n");
    for _ in 0..40_000 {
        headers.push_str("X-A: 1\r\n");
    }
    assert!(mime::inspect(headers.as_bytes(), 65536).is_err());
}

#[tokio::test]
async fn bodystructure_message_global_is_basic() {
    let mut lab = Lab::new();
    let tls = lab.enable_tls();
    let mut c = Client::login(&lab, &tls).await;
    let body = format!(
        "From: a@one.test\r\nContent-Type: multipart/mixed; boundary=xyz\r\n\r\n--xyz\r\nContent-Type: message/global\r\n\r\n{MAIL}\r\n--xyz--\r\n"
    );
    c.append("INBOX", &body).await;
    c.ok("SELECT INBOX").await;
    let r = c.ok("FETCH 1 BODYSTRUCTURE").await;
    assert!(
        r.contains("\"MESSAGE\" \"GLOBAL\"") && !r.contains("Folded"),
        "{r}"
    );
}

#[tokio::test]
async fn fetch_and_search_skip_messages_expunged_elsewhere() {
    let mut lab = Lab::new();
    let tls = lab.enable_tls();
    let mut a = Client::login(&lab, &tls).await;
    let mut b = Client::login(&lab, &tls).await;
    a.append("INBOX", MAIL).await;
    a.append("INBOX", MAIL).await;
    a.ok("SELECT INBOX").await;
    b.ok("SELECT INBOX").await;
    a.ok("STORE 1 +FLAGS.SILENT (\\Deleted)").await;
    a.ok("EXPUNGE").await;
    // B has not been told about the expunge; sequence 1 is still UID 1.
    let r = b.ok("FETCH 1:2 (UID BODY.PEEK[HEADER])").await;
    assert!(r.contains("* 2 FETCH") && !r.contains("* 1 FETCH"), "{r}");
    let r = b.ok("FETCH 1:2 BODY[TEXT]").await;
    assert!(r.contains("* 2 FETCH") && !r.contains("* 1 FETCH"), "{r}");
    assert!(b.ok("SEARCH TEXT hello").await.contains("* SEARCH 2\r\n"));
}
