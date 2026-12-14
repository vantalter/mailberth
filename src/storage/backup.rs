//! SQLite online backup to a standalone database and SHA-256 sidecar.
use super::{
    Config, Connection, Error, File, Result, connect, health, lock, next_validity, private_file,
    schema,
};
use crate::config::private_dir;
use rusqlite::backup::{Backup, StepResult};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tempfile::NamedTempFile;

fn suffix(path: &Path, tail: &str) -> PathBuf {
    let mut buf = path.as_os_str().to_owned();
    buf.push(tail);
    buf.into()
}
pub(super) fn no_sidecars(path: &Path) -> Result<()> {
    for ext in ["-wal", "-shm", "-journal"] {
        match suffix(path, ext).symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
            Ok(_) => return Err(Error::Conflict),
        }
    }
    Ok(())
}
fn digest(path: &Path) -> Result<String> {
    let mut hash = Sha256::new();
    let mut file = File::open(path)?;
    let mut buf = vec![0; crate::CHUNK_BYTES];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    let mut out = String::with_capacity(65);
    for byte in hash.finalize() {
        use std::fmt::Write;
        write!(out, "{byte:02x}").unwrap();
    }
    out.push('\n');
    Ok(out)
}

fn verify_content(db: &Connection) -> Result<()> {
    if schema(db)? >=3 && db.prepare("SELECT 1 FROM mailboxes m LEFT JOIN mailbox_counts c ON m.id=c.mailbox_id
        WHERE coalesce(c.members,0)<>(SELECT count(*) FROM mailbox_messages mm WHERE mm.mailbox_id=m.id)")?.exists([])?{
        return Err(Error::Integrity);
    }
    let ok: String = db.query_row("PRAGMA integrity_check(1)", [], |r| r.get(0))?;
    if ok != "ok" {
        return Err(Error::Integrity);
    }
    let checks=[
        "PRAGMA foreign_key_check",
        "SELECT 1 FROM mailboxes b JOIN mailbox_messages m ON m.mailbox_id=b.id
         WHERE m.uid>=b.uidnext OR m.change_version>b.change_version",
        "SELECT 1 WHERE coalesce((SELECT high FROM uid_counter WHERE singleton=1),-1)
            < coalesce((SELECT max(uidvalidity) FROM mailboxes),0)",
        "SELECT 1 FROM accounts a LEFT JOIN identities i ON a.id=i.account_id AND i.is_primary=1
            LEFT JOIN account_usage u ON u.account_id=a.id
            WHERE u.account_id IS NULL OR i.id IS NULL OR i.address<>a.login OR i.domain_id<>a.domain_id",
        "SELECT 1 FROM account_usage u LEFT JOIN (
            SELECT b.account_id, count(*) n, sum(m.wire_len) bytes FROM mailboxes b
            JOIN mailbox_messages mm ON mm.mailbox_id=b.id JOIN messages m ON m.id=mm.message_id GROUP BY b.account_id
            ) x ON u.account_id=x.account_id WHERE u.message_count!=coalesce(x.n,0) OR u.logical_bytes!=coalesce(x.bytes,0)",
    ];
    for sql in checks {
        if db.prepare(sql)?.exists([])? {
            return Err(Error::Integrity);
        }
    }
    let mut messages = db.prepare("SELECT id,wire_len,chunk_count,sha256 FROM messages")?;
    let mut chunks = db
        .prepare("SELECT chunk_no,data FROM message_chunks WHERE message_id=? ORDER BY chunk_no")?;
    let mut rows = messages.query([])?;
    while let Some(row) = rows.next()? {
        let mut hash = Sha256::new();
        let (mut count, mut size) = (0i64, 0i64);
        let mut data = chunks.query([row.get::<_, i64>(0)?])?;
        while let Some(chunk) = data.next()? {
            if chunk.get::<_, i64>(0)? != count {
                return Err(Error::Integrity);
            }
            let bytes: Vec<u8> = chunk.get(1)?;
            size += bytes.len() as i64;
            hash.update(bytes);
            count += 1;
        }
        if row.get::<_, i64>(1)? != size
            || row.get::<_, i64>(2)? != count
            || row.get::<_, Vec<u8>>(3)? != hash.finalize().as_slice()
        {
            return Err(Error::Integrity);
        }
    }
    Ok(())
}
fn standalone(db: &Connection) -> Result<()> {
    let mode: String = db.query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0))?;
    if mode != "delete" {
        return Err(Error::Conflict);
    }
    Ok(())
}
pub fn create(config: &Config, output: &Path) -> Result<()> {
    config.paths(false)?;
    let dir = output.parent().ok_or(Error::Invalid("output path"))?;
    private_dir(dir, false)?;
    let manifest = suffix(output, ".sha256");
    if fs::canonicalize(dir)?.starts_with(fs::canonicalize(&config.server.data_dir)?)
        || output.try_exists()?
        || manifest.try_exists()?
    {
        return Err(Error::Conflict);
    }
    no_sidecars(output)?;
    let temp = NamedTempFile::new_in(dir)?;
    let mut dest = connect(temp.path(), true)?;
    {
        let _reader = super::snapshot_lock(config, false)?;
        let source = connect(&config.database(), false)?;
        schema(&source)?;
        // A snapshot on the data filesystem must not consume the reserve
        // that live deliveries depend on.
        {
            use std::os::unix::fs::MetadataExt;
            if fs::metadata(dir)?.dev() == fs::metadata(&config.server.data_dir)?.dev() {
                let size: i64 = source.query_row(
                    "SELECT page_count*page_size FROM pragma_page_count(), pragma_page_size()",
                    [],
                    |r| r.get(0),
                )?;
                config.space(u64::try_from(size).unwrap_or(u64::MAX))?;
            }
        }
        let backup = Backup::new(&source, &mut dest)?;
        let start = Instant::now();
        loop {
            match backup.step(128)? {
                StepResult::Done => break,
                StepResult::More => std::thread::yield_now(),
                _ => std::thread::sleep(Duration::from_millis(20)),
            }
            if start.elapsed() > Duration::from_secs(300) {
                return Err(Error::Conflict);
            }
        }
    }
    standalone(&dest)?;
    verify_content(&dest)?;
    dest.close().map_err(|(_, e)| e)?;
    temp.as_file().sync_all()?;
    let mut sum = NamedTempFile::new_in(dir)?;
    sum.write_all(digest(temp.path())?.as_bytes())?;
    sum.as_file().sync_all()?;
    temp.persist_noclobber(output).map_err(|e| e.error)?;
    sum.persist_noclobber(manifest).map_err(|e| e.error)?;
    File::open(dir)?.sync_all()?;
    // Advisory timestamp only. Never invalidate a completed snapshot if
    // the status marker cannot be refreshed.
    if NamedTempFile::new_in(&config.server.data_dir)
        .and_then(|f| {
            f.persist(config.server.data_dir.join("last-backup"))
                .map_err(|e| e.error)
        })
        .is_err()
    {
        eprintln!("Backup completed, timestamp unavailable");
    }
    Ok(())
}
fn expected(input: &Path) -> Result<String> {
    private_file(input)?;
    no_sidecars(input)?;
    let manifest = suffix(input, ".sha256");
    private_file(&manifest)?;
    let mut sum = String::new();
    File::open(manifest)?.take(66).read_to_string(&mut sum)?;
    if sum.len() != 65 {
        return Err(Error::Integrity);
    }
    Ok(sum)
}
pub fn verify(input: &Path) -> Result<()> {
    if expected(input)? != digest(input)? {
        return Err(Error::Integrity);
    }
    verify_content(&connect(input, false)?)
}

/// Caller confirms offline replacement. Preserve the previous file in a private directory.
pub fn restore(config: &Config, input: &Path) -> Result<Option<PathBuf>> {
    config.paths(true)?;
    let _guard = lock(config)?;
    let _exclusive = super::snapshot_lock(config, true)?;
    let dir = &config.server.data_dir;
    let live = config.database();
    let sum = expected(input)?;
    config.space(input.metadata()?.len())?;
    let mut temp = NamedTempFile::new_in(dir)?;
    std::io::copy(&mut File::open(input)?, &mut temp)?;
    if digest(temp.path())? != sum {
        return Err(Error::Integrity);
    }
    let mut db = connect(temp.path(), true)?;
    verify_content(&db)?;
    let applied = schema(&db)?;
    super::migrate(&mut db, applied)?;
    health(&db, config)?;
    let previous = if live.try_exists()? {
        let old = connect(&live, true)?;
        schema(&old)?;
        let high: i64 = old.query_row("SELECT high FROM uid_counter", [], |r| r.get(0))?;
        // Checkpoint and detach WAL before touching the live pathname.
        standalone(&old)?;
        old.close().map_err(|(_, e)| e)?;
        Some(high)
    } else {
        None
    };
    no_sidecars(&live)?;
    let tx = db.transaction()?;
    tx.execute_batch("UPDATE queue_recipients SET state='held',lease_token=NULL,lease_until=NULL,smtp_phase='restored'
        WHERE state IN ('pending','leased','transmitting','deferred','uncertain');
        INSERT OR REPLACE INTO paused_relays SELECT DISTINCT relay_id,'restore: reconcile provider budget',
        CAST(unixepoch('subsec')*1000 AS INTEGER) FROM submissions WHERE completed_at IS NULL;")?;
    // Start above both known high-water marks and the current epoch in seconds.
    tx.execute(
        "UPDATE uid_counter SET high=max(high,?,unixepoch())",
        [previous.unwrap_or(0)],
    )?;
    let mut last = 0i64;
    while let Some(id) = tx.query_row("SELECT min(id) FROM mailboxes WHERE id>?", [last], |r| {
        r.get::<_, Option<i64>>(0)
    })? {
        tx.execute(
            "UPDATE mailboxes SET uidvalidity=? WHERE id=?",
            (next_validity(&tx)?, id),
        )?;
        last = id;
    }
    tx.commit()?;
    verify_content(&db)?;
    db.close().map_err(|(_, e)| e)?;
    temp.as_file().sync_all()?;
    let retained = if previous.is_some() {
        let saved = tempfile::Builder::new()
            .permissions(<fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700))
            .prefix("before-restore-")
            .tempdir_in(dir)?
            .keep();
        let path = saved.join("mail.sqlite3");
        fs::hard_link(&live, &path)?;
        File::open(saved)?.sync_all()?;
        File::open(dir)?.sync_all()?;
        Some(path)
    } else {
        None
    };
    temp.persist(live).map_err(|e| e.error)?;
    File::open(dir)?.sync_all()?;
    Ok(retained)
}
