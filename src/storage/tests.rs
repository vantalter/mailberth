use super::*;
use crate::config::{address, domain};
use std::{fs, io::Read, process::Command, thread, time::Instant};
use tempfile::TempDir;

const A: &str = "a@one.test";
const B: &str = "b@two.test";
const ALIAS: &str = "info@two.test";
const MESSAGE: &[u8] = b"From: sender@source.test\r\nSubject: fixture\r\n\r\n..\xff\r\n";

fn config(root: &Path) -> Config {
    let mut c: Config = toml::from_str(include_str!("../../config/example.toml")).unwrap();
    c.server.data_dir = root.join("db");
    c.server.admin_socket = root.join("run/a.sock");
    c
}
fn setup() -> (TempDir, Store) {
    let root = tempfile::tempdir().unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let c = config(root.path());
    Store::init(&c).unwrap();
    let mut store = Store::open(c).unwrap();
    store.add_domain("ONE.test.", "lab").unwrap();
    store.add_domain("two.test", "lab").unwrap();
    store.add_user(A, "synthetic").unwrap();
    store.add_user(B, "synthetic").unwrap();
    store.add_alias(ALIAS, A, false).unwrap();
    (root, store)
}
fn number(db: &Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |r| r.get(0)).unwrap()
}
fn assert_mail(db: &Connection, count: i64, len: i64) {
    assert_eq!(number(db, "SELECT count(*) FROM messages"), count);
    assert_eq!(
        number(db, "SELECT count(*) FROM mailbox_messages"),
        count * 2
    );
    assert_eq!(
        number(db, "SELECT sum(logical_bytes) FROM account_usage"),
        count * 2 * len
    );
    assert_eq!(
        number(db, "SELECT sum(message_count) FROM account_usage"),
        count * 2
    );
    assert_eq!(
        number(db, "SELECT sum(uidnext-1) FROM mailboxes"),
        count * 2
    );
    assert_eq!(
        number(db, "SELECT sum(change_version) FROM mailboxes"),
        count * 2
    );
    assert_eq!(
        number(
            db,
            "SELECT coalesce(sum(length(data)),0) FROM message_chunks"
        ),
        count * len
    );
}

#[test]
fn strict_config_and_provisioning() {
    let input = include_str!("../../config/example.toml");
    for bad in ["extra=true", "password='secret'", "host='duplicate.test'"] {
        assert!(toml::from_str::<Config>(&format!("{input}\n{bad}")).is_err());
    }
    for bad in [
        input.replace("465", "25"),
        input.replace("implicit", "plaintext"),
        input.replace("15728640", "0"),
    ] {
        assert!(toml::from_str::<Config>(&bad).unwrap().validate().is_err());
    }
    assert_eq!(domain("BÜCHER.test.").unwrap(), "xn--bcher-kva.test");
    assert_eq!(address("A.b@ONE.test.").unwrap(), "a.b@one.test");
    for bad in [
        "a+b@one.test",
        "a..b@one.test",
        "a@foo@one.test",
        " a@one.test",
        "*@one.test",
        "a@127.0.0.1",
        "a@one.test..",
        "../a@one.test",
        "a@one.test\r\n",
    ] {
        assert!(address(bad).is_err(), "{bad}");
    }
}

#[test]
fn migration_lock_and_relay_guards() {
    let (_dir, s) = setup();
    assert!(matches!(
        Store::open(s.config.clone()),
        Err(Error::Conflict)
    ));
    assert!(matches!(Store::init(&s.config), Err(Error::Conflict)));
    assert_eq!(number(&s.db, "PRAGMA synchronous"), 2);
    assert_eq!(number(&s.db, "PRAGMA foreign_keys"), 1);
    assert_eq!(number(&s.db, "SELECT count(*) FROM mailboxes"), 12);
    assert_eq!(
        number(&s.db, "SELECT count(DISTINCT uidvalidity) FROM mailboxes"),
        12
    );
    let mut c = s.config.clone();
    c.relay.clear();
    assert!(Store::check(&c).is_err());
    s.db.execute("UPDATE schema_migrations SET checksum=zeroblob(32)", [])
        .unwrap();
    assert!(matches!(Store::check(&s.config), Err(Error::Integrity)));
}

#[test]
fn login_salts_sender_acl_and_revocation() {
    let (_dir, mut s) = setup();
    assert_eq!(
        number(&s.db, "SELECT count(DISTINCT password_phc) FROM accounts"),
        2
    );
    assert!(s.authenticate(ALIAS, "synthetic").unwrap().is_none());
    assert!(s.authenticate(A, "incorrect").unwrap().is_none());
    let session = s.authenticate(A, "synthetic").unwrap().unwrap();
    assert!(s.can_send(session, A).unwrap());
    assert!(!s.can_send(session, B).unwrap());
    assert!(!s.can_send(session, ALIAS).unwrap());
    s.add_alias("sales@two.test", A, true).unwrap();
    assert!(s.can_send(session, "sales@two.test").unwrap());
    assert!(s.add_alias("chain@one.test", ALIAS, true).is_err());
    assert!(s.add_user(ALIAS, "collision").is_err());
    assert_eq!(number(&s.db, "SELECT count(*) FROM accounts"), 2);
    s.change_password(A, "replacement").unwrap();
    assert!(!s.can_send(session, A).unwrap());
    let renewed = s.authenticate(A, "replacement").unwrap().unwrap();
    s.disable(A).unwrap();
    assert!(!s.can_send(renewed, A).unwrap());
    assert!(s.authenticate(A, "replacement").unwrap().is_none());
    assert!(s.accept_local(&[ALIAS, B], MESSAGE).is_err());
    assert_mail(&s.db, 0, 0);
}

#[test]
fn byte_exact_chunking_and_per_transaction_dedup() {
    let (_dir, mut s) = setup();
    let mut wire = vec![0xff; crate::CHUNK_BYTES * 2];
    wire.extend_from_slice(MESSAGE);
    for _ in 0..2 {
        let result = s.accept_local(&[ALIAS, A, B, A], wire.as_slice()).unwrap();
        assert_eq!(result.delivered_local, 2);
        let mut actual = Vec::<u8>::new();
        let mut query =
            s.db.prepare("SELECT data FROM message_chunks WHERE message_id=? ORDER BY chunk_no")
                .unwrap();
        for data in query
            .query_map([result.message_id], |r| r.get::<_, Vec<u8>>(0))
            .unwrap()
        {
            actual.extend(data.unwrap());
        }
        assert_eq!(actual, wire);
    }
    assert_mail(&s.db, 2, wire.len() as i64);
    assert_eq!(number(&s.db, "SELECT count(*) FROM message_chunks"), 6);
}

#[test]
fn quota_and_late_uid_failure_roll_back_every_recipient() {
    let (_dir, mut s) = setup();
    s.db.execute("UPDATE accounts SET quota_bytes=1 WHERE login=?", [B])
        .unwrap();
    assert!(matches!(
        s.accept_local(&[A, B], MESSAGE),
        Err(Error::Quota)
    ));
    assert_mail(&s.db, 0, 0);
    s.db.execute("UPDATE accounts SET quota_bytes=1000", [])
        .unwrap();
    s.db.execute(
        "UPDATE mailboxes SET uidnext=4294967295 WHERE account_id=2 AND name='INBOX'",
        [],
    )
    .unwrap();
    assert!(matches!(
        s.accept_local(&[A, B], MESSAGE),
        Err(Error::Integrity)
    ));
    s.db.execute("UPDATE mailboxes SET uidnext=1 WHERE account_id=2", [])
        .unwrap();
    assert_mail(&s.db, 0, 0);
}

#[test]
fn bounds_and_sqlite_full_fail_closed() {
    let (_dir, mut s) = setup();
    assert!(s.accept_local(&[A, "unknown@two.test"], MESSAGE).is_err());
    assert!(s.accept_local(&[A; 51], MESSAGE).is_err());
    let pages = number(&s.db, "PRAGMA page_count");
    s.db.pragma_update(None, "max_page_count", pages).unwrap();
    let err = s
        .accept_local(&[A, B], vec![0; 300_000].as_slice())
        .unwrap_err();
    assert!(
        matches!(err,Error::Database(rusqlite::Error::SqliteFailure(e,_)) if e.extended_code.get()==rusqlite::ffi::SQLITE_FULL)
    );
    s.config.limits.max_message_bytes = 32;
    let mut source = std::io::repeat(1).take(100);
    assert!(s.accept_local(&[A], &mut source).is_err());
    assert_eq!(source.limit(), 67);
    s.config.storage.min_free_disk_bytes = u64::MAX;
    assert!(matches!(s.accept_local(&[A], MESSAGE), Err(Error::Space)));
    assert_mail(&s.db, 0, 0);
}

#[test]
fn live_backup_offline_restore_and_repeated_rotation() {
    let (dir, mut s) = setup();
    let c = s.config.clone();
    let path = dir.path().join("snapshot");
    s.accept_local(&[A, B], MESSAGE).unwrap();
    backup::create(&c, &path).unwrap();
    assert!(backup::create(&c, &path).is_err());
    backup::verify(&path).unwrap();
    assert!(matches!(backup::restore(&c, &path), Err(Error::Conflict)));
    s.accept_local(&[A, B], MESSAGE).unwrap();
    let mut high = number(&s.db, "SELECT high FROM uid_counter");
    drop(s);
    for n in [2, 1] {
        let old = backup::restore(&c, &path).unwrap().unwrap();
        assert_mail(&connect(&old, false).unwrap(), n, MESSAGE.len() as i64);
        let restored = Store::open(c.clone()).unwrap();
        assert_mail(&restored.db, 1, MESSAGE.len() as i64);
        assert!(number(&restored.db, "SELECT min(uidvalidity) FROM mailboxes") > high);
        high = number(&restored.db, "SELECT high FROM uid_counter");
    }
    fs::write(&path, b"corrupt").unwrap();
    assert!(backup::verify(&path).is_err());
    assert!(backup::restore(&c, &path).is_err());
    assert_mail(&Store::open(c).unwrap().db, 1, MESSAGE.len() as i64);
}

pub(super) fn crash_point(phase: &str) {
    if std::env::var("MINIMAIL_TEST_PHASE").as_deref() == Ok(phase) {
        let root = std::env::var("MINIMAIL_TEST_DIR").unwrap();
        fs::write(Path::new(&root).join(phase), b"ready").unwrap();
        thread::sleep(Duration::from_secs(30));
        panic!("parent did not kill test worker");
    }
}
#[test]
fn kill_before_and_after_commit() {
    if let Ok(root) = std::env::var("MINIMAIL_TEST_DIR") {
        let mut s = Store::open(config(Path::new(&root))).unwrap();
        s.accept_local(&[A, B], vec![1u8; 3 * 1024 * 1024].as_slice())
            .unwrap();
        panic!("crash hook missed");
    }
    let (dir, s) = setup();
    drop(s);
    for (phase, expected) in [("before", 0), ("after", 1)] {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "storage::tests::kill_before_and_after_commit"])
            .env("MINIMAIL_TEST_DIR", dir.path())
            .env("MINIMAIL_TEST_PHASE", phase)
            .spawn()
            .unwrap();
        let start = Instant::now();
        while !dir.path().join(phase).exists() {
            assert!(child.try_wait().unwrap().is_none());
            assert!(start.elapsed() < Duration::from_secs(15));
            thread::sleep(Duration::from_millis(10));
        }
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success());
        let recovered = Store::open(config(dir.path())).unwrap();
        assert_mail(&recovered.db, expected, 3 * 1024 * 1024);
    }
}

#[test]
fn altered_schema_and_database_symlink_are_rejected() {
    let (_dir, s) = setup();
    let c = s.config.clone();
    s.db.execute("DROP INDEX message_refs", []).unwrap();
    assert!(matches!(Store::check(&c), Err(Error::Integrity)));
    drop(s);
    let other = c.server.data_dir.join("other");
    fs::rename(c.database(), &other).unwrap();
    std::os::unix::fs::symlink(other, c.database()).unwrap();
    assert!(matches!(Store::open(c), Err(Error::Invalid(_))));
}

#[test]
fn competing_deliveries_cannot_both_spend_the_last_quota() {
    use std::sync::{Barrier, Mutex};
    let (_dir, s) = setup();
    s.db.execute("UPDATE accounts SET quota_bytes=?", [MESSAGE.len() as i64])
        .unwrap();
    let store = Mutex::new(s);
    let ready = Barrier::new(2);
    let deliver = || {
        ready.wait();
        store.lock().unwrap().accept_local(&[A, B], MESSAGE)
    };
    let (a, b) = thread::scope(|scope| {
        let t = scope.spawn(deliver);
        (deliver(), t.join().unwrap())
    });
    assert!(matches!(
        (a, b),
        (Ok(_), Err(Error::Quota)) | (Err(Error::Quota), Ok(_))
    ));
    assert_mail(&store.into_inner().unwrap().db, 1, MESSAGE.len() as i64);
}
