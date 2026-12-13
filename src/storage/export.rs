//! Exclusive export into a new private Maildir tree. The final manifest is
//! the completion marker. No folder or address text becomes a path component.
use super::{Error, Result, connect, health, lock, schema};
use crate::config::{Config, address, private_dir};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, DirBuilder, File},
    io::Write,
    os::unix::fs::DirBuilderExt,
    path::Path,
    time::{Duration, SystemTime},
};
use tempfile::NamedTempFile;

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(64);
    for b in bytes {
        write!(out, "{b:02x}").unwrap();
    }
    out
}
fn create(path: &Path) -> Result<()> {
    DirBuilder::new().mode(0o700).create(path)?;
    Ok(())
}
fn letters(bits: i64) -> String {
    [(16, 'D'), (4, 'F'), (2, 'R'), (1, 'S'), (8, 'T')]
        .into_iter()
        .filter_map(|(mask, ch)| (bits & mask != 0).then_some(ch))
        .collect()
}

pub fn maildir(config: &Config, user: &str, output: Option<&Path>) -> Result<String> {
    config.paths(false)?;
    let _guard = lock(config)?;
    let db = connect(&config.database(), false)?;
    health(&db, config)?;
    if schema(&db)? != super::MIGRATIONS.len() {
        return Err(Error::Invalid("upgrade the database before export"));
    }
    let account: i64 = db.query_row(
        "SELECT id FROM accounts WHERE login=?",
        [address(user)?],
        |r| r.get(0),
    )?;
    let mut manifest = if let Some(root) = output {
        let parent = root.parent().ok_or(Error::Invalid("export directory"))?;
        private_dir(parent, false)?;
        if fs::canonicalize(parent)?.starts_with(fs::canonicalize(&config.server.data_dir)?) {
            return Err(Error::Invalid("export outside data directory"));
        }
        create(root)?;
        Some(NamedTempFile::new_in(root)?)
    } else {
        None
    };
    let mut folders =
        db.prepare("SELECT id,name,uidvalidity FROM mailboxes WHERE account_id=? ORDER BY id")?;
    let mut rows = folders.query([account])?;
    let mut items=db.prepare("SELECT uid,flags,keywords,internal_date,message_id,wire_len,sha256,zone_seconds FROM mailbox_messages JOIN messages ON messages.id=message_id WHERE mailbox_id=? ORDER BY uid")?;
    let mut chunks = db
        .prepare("SELECT chunk_no,data FROM message_chunks WHERE message_id=? ORDER BY chunk_no")?;
    let (mut boxes, mut count, mut total, mut custom) = (0i64, 0i64, 0i64, 0i64);
    while let Some(folder) = rows.next()? {
        boxes += 1;
        let (id, name, validity): (i64, String, i64) =
            (folder.get(0)?, folder.get(1)?, folder.get(2)?);
        let relative = if name == "INBOX" {
            String::new()
        } else {
            format!(".folder-{id}")
        };
        let dir = output.map(|o| o.join(&relative));
        if let Some(root) = &dir {
            if !relative.is_empty() {
                create(root)?;
            }
            for sub in ["tmp", "new", "cur"] {
                create(&root.join(sub))?;
            }
        }
        let mut messages = items.query([id])?;
        let mut folder_total = 0i64;
        while let Some(msg) = messages.next()? {
            let (uid, bits, keywords, time, mid, len, expected, zone): (
                i64,
                i64,
                String,
                i64,
                i64,
                i64,
                Vec<u8>,
                i32,
            ) = (
                msg.get(0)?,
                msg.get(1)?,
                msg.get(2)?,
                msg.get(3)?,
                msg.get(4)?,
                msg.get(5)?,
                msg.get(6)?,
                msg.get(7)?,
            );
            let mut file = dir
                .as_ref()
                .map(|p| NamedTempFile::new_in(p.join("tmp")))
                .transpose()?;
            let mut parts = chunks.query([mid])?;
            let (mut hash, mut written, mut index) = (Sha256::new(), 0i64, 0i64);
            while let Some(part) = parts.next()? {
                if part.get::<_, i64>(0)? != index {
                    return Err(Error::Integrity);
                }
                let data = part.get_ref(1)?.as_blob().map_err(|_| Error::Integrity)?;
                hash.update(data);
                if let Some(f) = file.as_mut() {
                    f.write_all(data)?;
                }
                index += 1;
                written += data.len() as i64;
            }
            let digest = hash.finalize();
            if written != len || digest.as_slice() != expected {
                return Err(Error::Integrity);
            }
            if let (Some(f), Some(dir), Some(m)) = (file, &dir, &mut manifest) {
                let delta = Duration::from_millis(time.unsigned_abs());
                let epoch = SystemTime::UNIX_EPOCH;
                let timestamp = if time >= 0 {
                    epoch.checked_add(delta)
                } else {
                    epoch.checked_sub(delta)
                }
                .ok_or(Error::Integrity)?;
                f.as_file().set_modified(timestamp)?;
                f.as_file().sync_all()?;
                let filename = format!("{validity}.{uid}.minimaild:2,{}", letters(bits));
                f.persist_noclobber(dir.join("cur").join(&filename))
                    .map_err(|e| e.error)?;
                writeln!(
                    m,
                    "{}",
                    json!({"folder":id,"uid":uid,"file":filename,"bytes":len,
                    "sha256":hex(&digest),"internal_date_ms":time,"zone_seconds":zone,"keywords":keywords})
                )?;
            }
            if !keywords.is_empty() {
                custom += 1;
            }
            count += 1;
            total += len;
            folder_total += 1;
        }
        if let (Some(dir), Some(m)) = (dir, &mut manifest) {
            writeln!(
                m,
                "{}",
                json!({"folder":id,"mailbox":name,"directory":relative,"messages":folder_total,"uidvalidity":validity})
            )?;
            for sub in ["cur", "tmp", "new", ""] {
                File::open(dir.join(sub))?.sync_all()?;
            }
        }
    }
    let summary = json!({"version":1,"folders":boxes,"messages":count,"bytes":total,"messages_with_manifest_only_keywords":custom});
    if let (Some(mut m), Some(root)) = (manifest, output) {
        writeln!(m, "{summary}")?;
        m.as_file().sync_all()?;
        m.persist_noclobber(root.join("manifest.jsonl"))
            .map_err(|e| e.error)?;
        File::open(root)?.sync_all()?;
        File::open(root.parent().ok_or(Error::Integrity)?)?.sync_all()?;
    }
    Ok(summary.to_string())
}
