mod accounts;
pub(crate) mod imap;
pub(crate) mod queue;
pub(crate) use delivery::Submission;
mod worker;
pub(crate) use worker::Writer;
pub mod backup;
mod delivery;
pub mod export;
#[cfg(test)]
mod tests;

use crate::{Error, Result, config::Config};
use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::Duration,
};

const MIGRATIONS: [&str; 3] = [
    include_str!("../../migrations/001-core.sql"),
    include_str!("../../migrations/002-relay.sql"),
    include_str!("../../migrations/003-imap.sql"),
];

pub struct Store {
    metrics: std::sync::Arc<worker::Metrics>,
    started: std::time::Instant,
    db: Connection,
    config: Config,
    _lock: File,
}

fn lock(config: &Config) -> Result<File> {
    let file = lock_file(config, "instance.lock")?;
    file.try_lock().map_err(|_| Error::Conflict)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o077 != 0
    {
        return Err(Error::Invalid("expected private owned lock file"));
    }
    Ok(file)
}
fn snapshot_lock(config: &Config, exclusive: bool) -> Result<File> {
    let file = lock_file(config, "snapshot.lock")?;
    if exclusive {
        file.try_lock()
    } else {
        file.try_lock_shared()
    }
    .map_err(|_| Error::Conflict)?;
    Ok(file)
}
fn lock_file(config: &Config, name: &str) -> Result<File> {
    let path = config.server.data_dir.join(name);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .mode(0o600)
        .open(path)?;
    Ok(file)
}

fn private_file(path: &Path) -> Result<()> {
    let meta = path.symlink_metadata()?;
    if !meta.is_file()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o077 != 0
    {
        return Err(Error::Invalid("expected owned private regular file (0600)"));
    }
    Ok(())
}

fn connect(path: &Path, write: bool) -> Result<Connection> {
    // Resolve trusted ancestors (e.g. macOS /var), never a database symlink.
    let path = std::path::absolute(path)?;
    let parent = path
        .parent()
        .ok_or(Error::Invalid("database parent"))?
        .canonicalize()?;
    let path = parent.join(path.file_name().ok_or(Error::Invalid("database name"))?);
    private_file(&path)?;
    let flags = if write {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    } else {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    };
    let db = Connection::open_with_flags(path, flags | OpenFlags::SQLITE_OPEN_NOFOLLOW)?;
    db.busy_timeout(Duration::from_secs(5))?;
    db.execute_batch(
        "PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; PRAGMA cache_size=-2048;
        PRAGMA temp_store=FILE; PRAGMA mmap_size=0; PRAGMA synchronous=FULL;",
    )?;
    Ok(db)
}
fn wal(db: &Connection) -> Result<()> {
    let mode: String = db.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
    if mode != "wal" {
        return Err(Error::Integrity);
    }
    db.execute_batch("PRAGMA synchronous=FULL; PRAGMA wal_autocheckpoint=1000;")?;
    Ok(())
}
fn schema(db: &Connection) -> Result<usize> {
    let expected = Connection::open_in_memory()?;
    let mut versions =
        db.prepare("SELECT version, checksum FROM schema_migrations ORDER BY version")?;
    let mut log = versions.query([])?;
    let mut applied = 0;
    while let Some(row) = log.next()? {
        let sql = MIGRATIONS.get(applied).ok_or(Error::Integrity)?;
        if row.get::<_, i64>(0)? != applied as i64 + 1
            || row.get::<_, Vec<u8>>(1)? != Sha256::digest(sql.as_bytes()).as_slice()
        {
            return Err(Error::Integrity);
        }
        expected.execute_batch(sql)?;
        applied += 1;
    }
    let sql = "SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY type,name";
    let mut live = db.prepare(sql)?;
    let mut reference = expected.prepare(sql)?;
    let mut rows = live.query([])?;
    let mut definitions = reference.query([])?;
    while let Some(row) = definitions.next()? {
        let actual = rows.next()?.ok_or(Error::Integrity)?;
        if actual.get_ref(0)? != row.get_ref(0)? {
            return Err(Error::Integrity);
        }
    }
    if applied == 0 || rows.next()?.is_some() {
        return Err(Error::Integrity);
    }
    Ok(applied)
}
fn migrate(db: &mut Connection, applied: usize) -> Result<()> {
    if applied == MIGRATIONS.len() {
        return Ok(());
    }
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    for (index, sql) in MIGRATIONS.iter().enumerate().skip(applied) {
        tx.execute_batch(sql)?;
        tx.execute(
            "INSERT INTO schema_migrations VALUES(?,?,CAST(unixepoch('subsec')*1000 AS INTEGER))",
            (index as i64 + 1, Sha256::digest(sql.as_bytes()).as_slice()),
        )?;
    }
    schema(&tx)?;
    tx.commit()?;
    Ok(())
}
fn health(db: &Connection, config: &Config) -> Result<()> {
    if schema(db)? >= 2 {
        let mut ids =
            db.prepare("SELECT DISTINCT relay_id FROM submissions WHERE completed_at IS NULL")?;
        for id in ids.query_map([], |r| r.get::<_, String>(0))? {
            if !config.relay.contains_key(&id?) {
                return Err(Error::Invalid("unresolved queue references missing relay"));
            }
        }
    }
    let check: String = db.query_row("PRAGMA quick_check(1)", [], |r| r.get(0))?;
    if check != "ok" || db.prepare("PRAGMA foreign_key_check")?.exists([])? {
        return Err(Error::Integrity);
    }
    let mut profiles = db.prepare("SELECT DISTINCT relay_id FROM domains WHERE enabled=1")?;
    for id in profiles.query_map([], |r| r.get::<_, String>(0))? {
        if !config.relay.contains_key(&id?) {
            return Err(Error::Invalid("active domain references undefined relay"));
        }
    }
    Ok(())
}
impl Store {
    pub(crate) fn reload_tls(&self) -> Result<()> {
        if self.config.tls.is_none() {
            return Err(Error::Invalid("TLS is not configured"));
        }
        self.metrics.tls.replace(&self.config)?;
        crate::telemetry::event("info", "tls", "identity_reloaded");
        Ok(())
    }
    pub fn init(config: &Config) -> Result<()> {
        config.paths(true)?;
        let _lock = lock(config)?;
        if config.database().try_exists()? {
            return Err(Error::Conflict);
        }
        backup::no_sidecars(&config.database())?;
        config.space(1024 * 1024)?;
        let temp = tempfile::NamedTempFile::new_in(&config.server.data_dir)?;
        let mut db = connect(temp.path(), true)?;
        migrate(&mut db, 0)?;
        health(&db, config)?;
        wal(&db)?;
        db.close().map_err(|(_, e)| e)?;
        temp.persist_noclobber(config.database())
            .map_err(|e| e.error)?
            .sync_all()?;
        File::open(&config.server.data_dir)?.sync_all()?;
        Ok(())
    }
    pub fn check(config: &Config) -> Result<()> {
        config.paths(false)?;
        config.space(0)?;
        crate::smtp::tls::load(config)?;
        crate::relay::profiles(config)?;
        let _reader = snapshot_lock(config, false)?;
        health(&connect(&config.database(), false)?, config)
    }
    pub fn open(config: Config) -> Result<Self> {
        config.paths(false)?;
        let guard = lock(&config)?;
        let mut db = connect(&config.database(), true)?;
        health(&db, &config)?;
        wal(&db)?;
        let applied = schema(&db)?;
        migrate(&mut db, applied)?;
        queue::recover(&mut db, queue::now(), true)?;
        Ok(Self {
            metrics: Default::default(),
            started: std::time::Instant::now(),
            db,
            config,
            _lock: guard,
        })
    }
}

fn next_validity(db: &Connection) -> Result<i64> {
    db.query_row(
        "UPDATE uid_counter SET high=high+1 WHERE singleton=1 AND high<4294967295 RETURNING high",
        [],
        |r| r.get(0),
    )
    .map_err(|e| match e {
        // The 32-bit UIDVALIDITY counter is exhausted.
        rusqlite::Error::QueryReturnedNoRows => Error::Integrity,
        e => e.into(),
    })
}
