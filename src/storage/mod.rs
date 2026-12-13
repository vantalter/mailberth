mod accounts;
mod worker;
pub(crate) use worker::Writer;
pub mod backup;
mod delivery;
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

const MIGRATION: &str = include_str!("../../migrations/001-core.sql");

pub struct Store {
    db: Connection,
    config: Config,
    _lock: File,
}

fn lock(config: &Config) -> Result<File> {
    let file = lock_file(config, "instance.lock")?;
    file.try_lock().map_err(|_| Error::Conflict)?;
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
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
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
fn schema(db: &Connection) -> Result<()> {
    let valid: bool = db.query_row(
        "SELECT count(*)=1 AND coalesce(min(version=1 AND checksum=?),0) FROM schema_migrations",
        [Sha256::digest(MIGRATION).as_slice()],
        |r| r.get(0),
    )?;
    // The migration log alone cannot detect a dropped index or a changed table.
    let expected = Connection::open_in_memory()?;
    expected.execute_batch(MIGRATION)?;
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
    if !valid || rows.next()?.is_some() {
        return Err(Error::Integrity);
    }
    Ok(())
}
fn health(db: &Connection, config: &Config) -> Result<()> {
    schema(db)?;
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
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(MIGRATION)?;
        tx.execute(
            "INSERT INTO schema_migrations VALUES(1,?,CAST(unixepoch('subsec')*1000 AS INTEGER))",
            [Sha256::digest(MIGRATION).as_slice()],
        )?;
        tx.commit()?;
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
        let _reader = snapshot_lock(config, false)?;
        health(&connect(&config.database(), false)?, config)
    }
    pub fn open(config: Config) -> Result<Self> {
        config.paths(false)?;
        let guard = lock(&config)?;
        let db = connect(&config.database(), true)?;
        health(&db, &config)?;
        wal(&db)?;
        Ok(Self {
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
    .map_err(|_| Error::Integrity)
}
