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
    {
        use std::os::unix::fs::DirBuilderExt;
        let inner = c.server.data_dir.join("snaps");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&inner)
            .unwrap();
        let nested = backup::create(&c, &inner.join("snapshot"));
        assert!(matches!(nested, Err(Error::Conflict)), "{nested:?}");
        std::fs::remove_dir(&inner).unwrap();
        let mut tight = c.clone();
        tight.storage.min_free_disk_bytes = u64::MAX;
        let reserve = backup::create(&tight, &dir.path().join("tight"));
        assert!(matches!(reserve, Err(Error::Space)), "{reserve:?}");
    }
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

fn submit(s: &mut Store, local: bool) -> Result<()> {
    let file = tempfile::tempfile_in(&s.config.server.data_dir)?;
    let session = s.db.query_row(
        "SELECT id,auth_generation FROM accounts WHERE login=?",
        [A],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let sub = Submission {
        session,
        from: A.into(),
        authors: vec![A.into()],
        header_id: "<fixture@one.test>".into(),
        remote: vec!["remote@elsewhere.test".into()],
        eight_bit: true,
    };
    let recipients = if local { vec![B.into()] } else { vec![] };
    s.accept_staged(recipients, MESSAGE.to_vec(), file, Some(sub))?;
    Ok(())
}
fn enable_relay(s: &mut Store) {
    let p = s.config.relay.get_mut("lab").unwrap();
    let path = s.config.server.data_dir.join("synthetic");
    p.username_file = Some(path.clone());
    p.password_file = Some(path);
}

#[test]
fn queue_capacity_rate_and_attempt_budget_are_atomic() {
    let (_dir, mut s) = setup();
    assert!(matches!(submit(&mut s, true), Err(Error::Busy)));
    enable_relay(&mut s);
    s.config.storage.max_queue_bytes = 1;
    assert!(matches!(submit(&mut s, true), Err(Error::Busy)));
    s.config.storage.max_queue_bytes = 1024;
    s.config.limits.max_sender_recipients_per_minute = 1;
    assert!(matches!(submit(&mut s, true), Err(Error::Busy)));
    assert_eq!(number(&s.db, "SELECT count(*) FROM relay_budget"), 0);
    assert_mail(&s.db, 0, 0);
    s.config.limits.max_sender_recipients_per_minute = 10;
    s.config.storage.max_queue_recipients = 1;
    submit(&mut s, true).unwrap();
    assert!(matches!(submit(&mut s, true), Err(Error::Busy)));
    assert_eq!(number(&s.db, "SELECT count(*) FROM mailbox_messages"), 1);
    s.config.storage.max_queue_recipients = 2;
    submit(&mut s, false).unwrap();
    s.config
        .relay
        .get_mut("lab")
        .unwrap()
        .max_recipients_per_day = 1;
    let t = queue::now();
    let job = s.claim(t).unwrap().unwrap();
    assert_eq!(job.recipients.len(), 1);
    assert!(s.claim(t).unwrap().is_none());
    let cfg = s.config.clone();
    drop(s);
    let mut s = Store::open(cfg).unwrap();
    assert!(s.claim(t).unwrap().is_none());
    assert!(s.barrier(&job.token, 1).is_err());
    let status: serde_json::Value = serde_json::from_str(&s.status().unwrap()).unwrap();
    assert_eq!(status["relays"]["lab"]["remaining_day"], 0);
    assert_eq!(status["queue"]["pending"], 2);
    assert!(s.claim(t + 86_400_000).unwrap().is_some());
}

#[test]
fn queue_restart_fencing_notice_reserve_and_gc() {
    let (_dir, mut s) = setup();
    enable_relay(&mut s);
    submit(&mut s, false).unwrap();
    let job = s.claim(queue::now()).unwrap().unwrap();
    assert!(s.barrier(&job.token, 1).is_err());
    s.outcome(&job.token, Some(1), "rcpt", Some(250), None, None)
        .unwrap();
    s.barrier(&job.token, 1).unwrap();
    let cfg = s.config.clone();
    drop(s);
    let mut s = Store::open(cfg).unwrap();
    assert_eq!(
        number(
            &s.db,
            "SELECT count(*) FROM queue_recipients WHERE state='uncertain'"
        ),
        1
    );
    assert!(
        s.outcome(&job.token, None, "final", Some(250), None, None)
            .is_err()
    );
    let t = queue::now();
    assert!(s.claim(t).unwrap().is_none());
    s.db.execute("UPDATE accounts SET quota_bytes=1", [])
        .unwrap();
    s.db.execute("UPDATE account_usage SET logical_bytes=65536", [])
        .unwrap();
    s.maintain(t).unwrap();
    assert_eq!(
        number(
            &s.db,
            "SELECT count(*) FROM local_notices WHERE delivered_at IS NULL"
        ),
        1
    );
    s.db.execute("UPDATE account_usage SET logical_bytes=0", [])
        .unwrap();
    s.maintain(t).unwrap();
    s.maintain(t).unwrap();
    assert_eq!(number(&s.db, "SELECT count(*) FROM mailbox_messages"), 1);
    s.decide(1, true, true).unwrap();
    let job = s.claim(queue::now()).unwrap().unwrap();
    s.outcome(&job.token, None, "mail", Some(451), None, None)
        .unwrap();
    s.maintain(t + 5 * 86_400_000).unwrap();
    assert_eq!(
        number(
            &s.db,
            "SELECT count(*) FROM queue_recipients WHERE state='expired'"
        ),
        1
    );
    assert_eq!(
        number(
            &s.db,
            "SELECT count(*) FROM local_notices WHERE delivered_at IS NOT NULL"
        ),
        2
    );
    assert_eq!(number(&s.db, "SELECT count(*) FROM messages"), 2);
    assert_eq!(
        number(
            &s.db,
            "SELECT count(*) FROM submissions WHERE message_id IS NULL"
        ),
        1
    );
    s.maintain(t + 36 * 86_400_000).unwrap();
    assert_eq!(number(&s.db, "SELECT count(*) FROM submissions"), 0);
    assert_eq!(number(&s.db, "SELECT count(*) FROM mailbox_messages"), 2);
}

#[test]
fn disabled_account_stops_relay_and_releases_queue() {
    let (_dir, mut s) = setup();
    enable_relay(&mut s);
    submit(&mut s, false).unwrap();
    submit(&mut s, false).unwrap();
    // A failed recipient whose notice is still pending when the account is disabled.
    let job = s.claim(queue::now()).unwrap().unwrap();
    s.outcome(&job.token, None, "rcpt", Some(550), None, None)
        .unwrap();
    s.disable(A).unwrap();
    let t = queue::now();
    assert!(s.claim(t).unwrap().is_none());
    s.maintain(t).unwrap();
    assert!(s.claim(t).unwrap().is_none());
    assert_eq!(
        number(
            &s.db,
            "SELECT count(*) FROM queue_recipients WHERE state IN ('pending','deferred')"
        ),
        0
    );
    assert_eq!(
        number(
            &s.db,
            "SELECT count(*) FROM local_notices WHERE delivered_at IS NULL"
        ),
        0
    );
    assert_eq!(
        number(
            &s.db,
            "SELECT count(*) FROM submissions WHERE completed_at IS NULL OR message_id IS NOT NULL"
        ),
        0
    );
    assert_eq!(number(&s.db, "SELECT count(*) FROM messages"), 0);
}

#[test]
fn queue_restore_holds_unfinished_jobs() {
    let (dir, mut s) = setup();
    enable_relay(&mut s);
    submit(&mut s, true).unwrap();
    let cfg = s.config.clone();
    let path = dir.path().join("snapshot");
    backup::create(&cfg, &path).unwrap();
    drop(s);
    backup::restore(&cfg, &path).unwrap();
    let mut s = Store::open(cfg).unwrap();
    assert_eq!(
        number(
            &s.db,
            "SELECT count(*) FROM queue_recipients WHERE state='held'"
        ),
        1
    );
    s.resume("lab").unwrap();
    assert!(s.claim(queue::now()).unwrap().is_none());
    assert!(s.decide(1, false, true).is_err());
    s.decide(1, true, false).unwrap();
    s.maintain(queue::now()).unwrap();
    assert_eq!(number(&s.db, "SELECT count(*) FROM messages"), 1);
}

#[test]
fn v1_upgrades_once_on_exclusive_open() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path());
    cfg.paths(true).unwrap();
    let file = tempfile::NamedTempFile::new_in(&cfg.server.data_dir).unwrap();
    let db = connect(file.path(), true).unwrap();
    db.execute_batch(MIGRATIONS[0]).unwrap();
    db.execute(
        "INSERT INTO schema_migrations VALUES(1,?,0)",
        [Sha256::digest(MIGRATIONS[0].as_bytes()).as_slice()],
    )
    .unwrap();
    drop(db);
    file.persist(cfg.database()).unwrap();
    Store::check(&cfg).unwrap();
    assert_eq!(
        schema(&connect(&cfg.database(), false).unwrap()).unwrap(),
        1
    );
    for _ in 0..2 {
        let s = Store::open(cfg.clone()).unwrap();
        assert_eq!(schema(&s.db).unwrap(), 3);
    }
}

#[test]
fn kill_during_relay_handoff() {
    if let Ok(root) = std::env::var("MINIMAIL_TEST_DIR") {
        let mut s = Store::open(config(Path::new(&root))).unwrap();
        enable_relay(&mut s);
        let job = s.claim(queue::now()).unwrap().unwrap();
        s.outcome(&job.token, Some(1), "rcpt", Some(250), None, None)
            .unwrap();
        crash_point("leased");
        s.barrier(&job.token, 1).unwrap();
        crash_point("transmitting");
        panic!("crash hook missed");
    }
    let (dir, mut s) = setup();
    enable_relay(&mut s);
    submit(&mut s, true).unwrap();
    drop(s);
    for (phase, state) in [("leased", "pending"), ("transmitting", "uncertain")] {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "storage::tests::kill_during_relay_handoff"])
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
        let s = Store::open(config(dir.path())).unwrap();
        assert_eq!(
            number(
                &s.db,
                &format!("SELECT count(*) FROM queue_recipients WHERE state='{state}'")
            ),
            1
        );
        assert_eq!(number(&s.db, "SELECT count(*) FROM mailbox_messages"), 1);
    }
}

#[test]
fn v2_mailbox_memberships_and_subscriptions_survive_upgrade() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path());
    config.paths(true).unwrap();
    let file = tempfile::NamedTempFile::new_in(&config.server.data_dir).unwrap();
    let db = connect(file.path(), true).unwrap();
    for (index, sql) in MIGRATIONS[..2].iter().enumerate() {
        db.execute_batch(sql).unwrap();
        db.execute(
            "INSERT INTO schema_migrations VALUES(?,?,0)",
            (index as i64 + 1, Sha256::digest(sql.as_bytes()).as_slice()),
        )
        .unwrap();
    }
    db.execute_batch(
        "INSERT INTO domains VALUES(1,'one.test','lab',1,50000,0);
      INSERT INTO accounts VALUES(1,1,'a@one.test','unused',1,50000,1,0,0);
      INSERT INTO identities VALUES(1,1,1,'a@one.test',1,1,1);
      INSERT INTO account_usage VALUES(1,0,0);
      UPDATE uid_counter SET high=25;
      INSERT INTO mailboxes VALUES(1,1,'INBOX','INBOX',NULL,1,25,8,1);",
    )
    .unwrap();
    let size = MESSAGE.len() as i64;
    db.execute(
        "UPDATE account_usage SET logical_bytes=?,message_count=1",
        [size],
    )
    .unwrap();
    db.execute(
        "INSERT INTO messages VALUES(1,?,1,?,0)",
        (size, Sha256::digest(MESSAGE).as_slice()),
    )
    .unwrap();
    db.execute("INSERT INTO message_chunks VALUES(1,0,?)", [MESSAGE])
        .unwrap();
    db.execute("INSERT INTO mailbox_messages VALUES(1,7,1,0,1,'',1)", [])
        .unwrap();
    drop(db);
    file.persist(config.database()).unwrap();
    let mut s = Store::open(config.clone()).unwrap();
    assert_eq!(schema(&s.db).unwrap(), 3);
    let snap = s.select_imap((1, 1), "INBOX", true).unwrap();
    assert_eq!(
        (snap.key.validity, snap.next, snap.entries[0].uid),
        (25, 8, 7)
    );
    assert_eq!(s.imap_bytes((1, 1), snap.key, 7).unwrap(), MESSAGE);
    assert!(s.folders((1, 1)).unwrap()[0].subscribed);
    assert_eq!(number(&s.db, "SELECT members FROM mailbox_counts"), 1);
    assert!(!s.select_imap((1, 1), "INBOX", true).unwrap().entries[0].recent);
}

#[test]
fn imap_expunge_respects_live_relay_reference() {
    let (_dir, mut s) = setup();
    enable_relay(&mut s);
    submit(&mut s, true).unwrap();
    let auth = s.authenticate(B, "synthetic").unwrap().unwrap();
    let k = s.select_imap(auth, "INBOX", true).unwrap().key;
    s.flags_imap(
        auth,
        k,
        vec![1],
        imap::Flags {
            bits: imap::DELETED,
            words: String::new(),
        },
        1,
    )
    .unwrap();
    s.expunge_imap(auth, k, None).unwrap();
    assert_eq!(number(&s.db, "SELECT count(*) FROM messages"), 1);
    assert_eq!(
        number(&s.db, "SELECT sum(logical_bytes) FROM account_usage"),
        0
    );
    let job = s.claim(queue::now()).unwrap().unwrap();
    assert_eq!(s.chunk(job.message, 0).unwrap(), MESSAGE);
    s.outcome(&job.token, Some(1), "rcpt", Some(250), None, None)
        .unwrap();
    s.barrier(&job.token, 1).unwrap();
    s.outcome(&job.token, None, "final", Some(250), None, None)
        .unwrap();
    s.maintain(queue::now()).unwrap();
    assert_eq!(number(&s.db, "SELECT count(*) FROM messages"), 0);
}

#[test]
fn recovery_drill_export_and_original_retention() {
    let (root, mut s) = setup();
    enable_relay(&mut s);
    let cfg = s.config.clone();
    let auth = s.authenticate(B, "synthetic").unwrap().unwrap();
    let snapshot = root.path().join("drill.sqlite3");
    let export_dir = root.path().join("maildir");
    submit(&mut s, true).unwrap();
    let k = s.select_imap(auth, "INBOX", true).unwrap().key;
    s.flags_imap(
        auth,
        k,
        vec![1],
        imap::Flags {
            bits: 31,
            words: "important".into(),
        },
        0,
    )
    .unwrap();
    backup::create(&cfg, &snapshot).unwrap();
    backup::verify(&snapshot).unwrap();
    s.expunge_imap(auth, k, None).unwrap();
    let job = s.claim(queue::now()).unwrap().unwrap();
    s.outcome(&job.token, Some(1), "rcpt", Some(250), None, None)
        .unwrap();
    s.barrier(&job.token, 1).unwrap();
    s.outcome(&job.token, None, "final", Some(250), None, None)
        .unwrap();
    s.maintain(queue::now()).unwrap();
    assert_eq!(number(&s.db, "SELECT count(*) FROM messages"), 0);
    assert!(matches!(
        export::maildir(&cfg, B, None),
        Err(Error::Conflict)
    ));
    drop(s);
    let saved = backup::restore(&cfg, &snapshot).unwrap().unwrap();
    assert_eq!(
        number(
            &connect(&saved, false).unwrap(),
            "SELECT count(*) FROM messages"
        ),
        0
    );
    let mut restored = Store::open(cfg.clone()).unwrap();
    let snap = restored.select_imap(auth, "INBOX", false).unwrap();
    assert_ne!(snap.key.validity, k.validity);
    assert_eq!(snap.entries[0].flags.bits, 31);
    assert_eq!(restored.imap_bytes(auth, snap.key, 1).unwrap(), MESSAGE);
    assert_eq!(
        number(
            &restored.db,
            "SELECT count(*) FROM queue_recipients WHERE state='held'"
        ),
        1
    );
    assert!(restored.claim(queue::now()).unwrap().is_none());
    drop(restored);
    let expected = export::maildir(&cfg, B, None).unwrap();
    assert_eq!(
        export::maildir(&cfg, B, Some(&export_dir)).unwrap(),
        expected
    );
    let file = fs::read_dir(export_dir.join("cur"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert!(file.to_str().unwrap().ends_with(":2,DFRST"));
    assert_eq!(fs::read(file).unwrap(), MESSAGE);
    let manifest = fs::read_to_string(export_dir.join("manifest.jsonl")).unwrap();
    assert!(manifest.contains("important") && manifest.contains("sha256"));
    assert_eq!(manifest.lines().last().unwrap(), expected);
    assert!(export::maildir(&cfg, B, Some(&export_dir)).is_err());
    let link = root.path().join("link");
    std::os::unix::fs::symlink(&export_dir, &link).unwrap();
    assert!(export::maildir(&cfg, B, Some(&link)).is_err());
}

#[test]
fn outage_and_busy_writer_leave_budgets_and_bytes_intact() {
    let (_root, mut s) = setup();
    enable_relay(&mut s);
    let other = Connection::open(s.config.database()).unwrap();
    other.execute_batch("BEGIN IMMEDIATE").unwrap();
    s.db.busy_timeout(Duration::from_millis(10)).unwrap();
    assert!(submit(&mut s, true).is_err());
    other.execute_batch("ROLLBACK").unwrap();
    assert_eq!(number(&s.db, "SELECT count(*) FROM messages"), 0);
    assert_eq!(number(&s.db, "SELECT count(*) FROM queue_recipients"), 0);
    submit(&mut s, true).unwrap();
    let start = queue::now();
    let job = s.claim(start).unwrap().unwrap();
    s.outcome(&job.token, None, "connect", None, None, Some("offline"))
        .unwrap();
    let later = start + 24 * 60 * 60 * 1000;
    s.maintain(later).unwrap();
    assert!(s.claim(later).unwrap().is_none());
    assert_eq!(s.chunk(job.message, 0).unwrap(), MESSAGE);
    s.resume("lab").unwrap();
    let next = s.claim(later).unwrap().unwrap();
    assert_eq!(next.recipients, job.recipients);
    assert_ne!(next.token, job.token);
    assert!(s.barrier(&job.token, 1).is_err());
}

#[test]
fn shutdown_drains_an_accepted_write_after_caller_disconnect() {
    let (_dir, s) = setup();
    let cfg = s.config.clone();
    let writer = Writer::start(s).unwrap();
    let wait = writer
        .enqueue(|s| s.accept_local(&[A, B], MESSAGE))
        .unwrap();
    drop(wait);
    writer.1.stopping.send_replace(true);
    writer.drain().unwrap();
    assert_mail(
        &connect(&cfg.database(), false).unwrap(),
        1,
        MESSAGE.len() as i64,
    );
}

#[test]
fn kill_during_mixed_acceptance() {
    if let Ok(root) = std::env::var("MINIMAIL_TEST_DIR") {
        let mut s = Store::open(config(Path::new(&root))).unwrap();
        enable_relay(&mut s);
        submit(&mut s, true).unwrap();
        panic!("missing crash hook");
    }
    let (root, s) = setup();
    drop(s);
    for (phase, n) in [("before", 0), ("after", 1)] {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "storage::tests::kill_during_mixed_acceptance"])
            .env("MINIMAIL_TEST_DIR", root.path())
            .env("MINIMAIL_TEST_PHASE", phase)
            .spawn()
            .unwrap();
        let start = Instant::now();
        while !root.path().join(phase).exists() {
            assert!(child.try_wait().unwrap().is_none());
            assert!(start.elapsed() < Duration::from_secs(15));
            thread::sleep(Duration::from_millis(10));
        }
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success());
        let s = Store::open(config(root.path())).unwrap();
        for table in [
            "messages",
            "submissions",
            "queue_recipients",
            "mailbox_messages",
        ] {
            assert_eq!(number(&s.db, &format!("SELECT count(*) FROM {table}")), n);
        }
        assert_eq!(
            number(&s.db, "SELECT sum(message_count) FROM account_usage"),
            n
        );
        if n == 1 {
            assert_eq!(s.chunk(1, 0).unwrap(), MESSAGE);
        }
    }
}

#[test]
fn status_and_alert_queries_work_before_and_after_backup() {
    let (root, mut store) = setup();
    let read = |s: &Store| serde_json::from_str::<serde_json::Value>(&s.status().unwrap()).unwrap();
    assert!(read(&store)["last_backup_at"].is_null());
    store
        .metrics
        .auth_failures
        .store(10, std::sync::atomic::Ordering::Relaxed);
    store.alerts().unwrap();
    assert_eq!(
        store
            .metrics
            .last_auth_failures
            .load(std::sync::atomic::Ordering::Relaxed),
        10
    );
    enable_relay(&mut store);
    submit(&mut store, true).unwrap();
    backup::create(&store.config, &root.path().join("alert-test")).unwrap();
    store.alerts().unwrap();
    let status = read(&store);
    assert!(status["last_backup_at"].is_number());
    assert_eq!(status["auth_failures"], 10);
    assert!(!status.to_string().contains("synthetic"));
}
