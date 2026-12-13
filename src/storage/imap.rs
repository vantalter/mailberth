//! IMAP operations run on the single writer. A mailbox incarnation is always
//! checked along with the authenticated owner, even for previously selected IDs.
use super::{
    Store,
    delivery::{insert_message, membership, room, staged_hash},
    next_validity,
};
use crate::{Error, Result};
use rusqlite::{Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fs::File};

pub(crate) type Auth = (i64, i64);
pub(crate) const FLAGS: [&str; 5] = ["\\Seen", "\\Answered", "\\Flagged", "\\Deleted", "\\Draft"];
pub(crate) const DELETED: i64 = 8;
const MAX_ROWS: usize = 10000;
const MAX_FOLDERS: usize = 1024;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Flags {
    pub bits: i64,
    pub words: String,
}
impl Flags {
    pub fn update(&mut self, delta: &Self, op: i8) -> Result<()> {
        let a = self.words.split_whitespace().collect::<BTreeSet<_>>();
        let b = delta.words.split_whitespace().collect::<BTreeSet<_>>();
        let (bits, words) = match op {
            1 => (self.bits | delta.bits, &a | &b),
            -1 => (self.bits & !delta.bits, &a - &b),
            _ => (delta.bits, b),
        };
        if words.len() > 16 {
            return Err(Error::Quota);
        }
        self.bits = bits;
        self.words = words.into_iter().collect::<Vec<_>>().join(" ");
        if self.words.len() > 256 {
            return Err(Error::Quota);
        }
        Ok(())
    }
}

#[derive(Clone)]
pub(crate) struct Entry {
    pub uid: u32,
    pub flags: Flags,
    pub date: i64,
    pub zone: i32,
    pub size: i64,
    pub recent: bool,
}
impl Entry {
    pub fn internal_date(&self) -> Result<chrono::DateTime<chrono::FixedOffset>> {
        let zone = chrono::FixedOffset::east_opt(self.zone).ok_or(Error::Integrity)?;
        Ok(chrono::DateTime::from_timestamp_millis(self.date)
            .ok_or(Error::Integrity)?
            .with_timezone(&zone))
    }
}
#[derive(Clone, Copy)]
pub(crate) struct Key {
    pub id: i64,
    pub validity: i64,
}
pub(crate) struct Snapshot {
    pub key: Key,
    pub next: i64,
    pub version: i64,
    pub entries: Vec<Entry>,
}
pub(crate) enum FolderOp {
    Create,
    Delete,
    Rename(String),
    Subscribe(bool),
}
pub(crate) struct Folder {
    pub name: String,
    pub special: Option<String>,
    pub exists: bool,
    pub subscribed: bool,
}

fn key(db: &Connection, account: i64, name: &str) -> Result<Key> {
    Ok(db.query_row(
        "SELECT id,uidvalidity FROM mailboxes WHERE account_id=? AND name_key=?",
        (account, name),
        |r| {
            Ok(Key {
                id: r.get(0)?,
                validity: r.get(1)?,
            })
        },
    )?)
}
fn create(db: &Connection, account: i64, name: &str) -> Result<Key> {
    if db.query_row(
        "SELECT count(*) FROM mailboxes WHERE account_id=?",
        [account],
        |r| r.get::<_, i64>(0),
    )? >= MAX_FOLDERS as i64
    {
        return Err(Error::Quota);
    }
    db.execute("INSERT INTO mailboxes(account_id,name,name_key,uidvalidity,subscribed) VALUES(?1,?2,?2,?3,0)",(account,name,next_validity(db)?))?;
    key(db, account, name)
}
fn check(db: &Connection, account: i64, k: Key) -> Result<(i64, i64)> {
    db.query_row("SELECT uidnext,change_version FROM mailboxes WHERE account_id=? AND id=? AND uidvalidity=?",(account,k.id,k.validity),|r|Ok((r.get(0)?,r.get(1)?))).optional()?.ok_or(Error::Auth)
}

fn charge(db: &Connection, account: i64, size: i64, n: i64) -> Result<()> {
    if db.execute("UPDATE account_usage SET logical_bytes=logical_bytes+?1,message_count=message_count+?2
    WHERE account_id=?3 AND (?1<=0 OR logical_bytes <= (SELECT quota_bytes FROM accounts WHERE id=?3)-?1)",(size,n,account))?!=1{return Err(Error::Quota);}
    Ok(())
}

fn remove(db: &Connection, account: i64, mailbox: i64, uid: u32) -> Result<()> {
    let message: i64 = db.query_row(
        "DELETE FROM mailbox_messages WHERE mailbox_id=? AND uid=? RETURNING message_id",
        (mailbox, uid),
        |r| r.get(0),
    )?;
    let size: i64 = db.query_row("SELECT wire_len FROM messages WHERE id=?", [message], |r| {
        r.get(0)
    })?;
    charge(db, account, -size, -1)?;
    db.execute(
        "UPDATE mailboxes SET change_version=change_version+1 WHERE id=?",
        [mailbox],
    )?;
    db.execute("DELETE FROM messages WHERE id=?1 AND NOT EXISTS(SELECT 1 FROM mailbox_messages WHERE message_id=?1) AND NOT EXISTS(SELECT 1 FROM submissions WHERE message_id=?1)",[message])?;
    Ok(())
}
fn set(db: &Connection, mailbox: i64, uid: u32, flags: &Flags) -> Result<()> {
    db.execute(
        "UPDATE mailboxes SET change_version=change_version+1 WHERE id=?",
        [mailbox],
    )?;
    db.execute("UPDATE mailbox_messages SET flags=?1,keywords=?2,change_version=(SELECT change_version FROM mailboxes WHERE id=?3) WHERE mailbox_id=?3 AND uid=?4",(flags.bits,&flags.words,mailbox,uid))?;
    Ok(())
}
fn initialize(db: &Connection, mailbox: i64, uid: i64, flags: &Flags, zone: i32) -> Result<()> {
    db.execute("UPDATE mailbox_messages SET flags=?,keywords=?,zone_seconds=? WHERE mailbox_id=? AND uid=?",
        (flags.bits,&flags.words,zone,mailbox,uid))?;
    Ok(())
}
fn transfer(
    db: &Connection,
    account: i64,
    source: Key,
    dest: Key,
    uids: &[u32],
    moving: bool,
) -> Result<Vec<(u32, i64)>> {
    if source.id == dest.id && moving {
        return Err(Error::Conflict);
    }
    let mut map = Vec::new();
    for &uid in uids {
        let Some((message,date,size,flags,zone))=db.query_row("SELECT message_id,internal_date,wire_len,flags,keywords,zone_seconds FROM mailbox_messages mm JOIN messages m ON m.id=message_id WHERE mailbox_id=? AND uid=?",
        (source.id,uid),|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,i64>(2)?,Flags{bits:r.get(3)?,words:r.get(4)?},r.get::<_,i32>(5)?))).optional()? else{continue};
        if !moving {
            charge(db, account, size, 1)?;
        }
        let new_uid = membership(db, dest.id, message, date)?;
        initialize(db, dest.id, new_uid, &flags, zone)?;
        map.push((uid, new_uid));
        if moving {
            db.execute(
                "DELETE FROM mailbox_messages WHERE mailbox_id=? AND uid=?",
                (source.id, uid),
            )?;
            db.execute(
                "UPDATE mailboxes SET change_version=change_version+1 WHERE id=?",
                [source.id],
            )?;
        }
    }
    Ok(map)
}
fn all(db: &Connection, k: Key) -> Result<Vec<u32>> {
    let ids = db
        .prepare("SELECT uid FROM mailbox_messages WHERE mailbox_id=? ORDER BY uid LIMIT 10001")?
        .query_map([k.id], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if ids.len() > MAX_ROWS {
        return Err(Error::Busy);
    }
    Ok(ids)
}
impl Store {
    pub(crate) fn guard_imap(&self, auth: Auth) -> Result<()> {
        if !self.session_valid(auth)? {
            return Err(Error::Auth);
        }
        Ok(())
    }
    pub(crate) fn folders(&self, auth: Auth) -> Result<Vec<Folder>> {
        self.guard_imap(auth)?;
        let folders=self.db.prepare("WITH names(n) AS (SELECT name FROM mailboxes WHERE account_id=?1 UNION SELECT name FROM subscriptions WHERE account_id=?1)
        SELECT n,m.special_use,m.id IS NOT NULL,s.name IS NOT NULL FROM names LEFT JOIN mailboxes m ON m.account_id=?1 AND m.name_key=n
        LEFT JOIN subscriptions s ON s.account_id=?1 AND s.name=n ORDER BY n LIMIT 2049")?.query_map([auth.0],|r|Ok(Folder{name:r.get(0)?,special:r.get(1)?,exists:r.get(2)?,subscribed:r.get(3)?}))?.collect::<rusqlite::Result<Vec<_>>>()?;
        if folders.len() > 2 * MAX_FOLDERS {
            return Err(Error::Busy);
        }
        Ok(folders)
    }
    pub(crate) fn folder_op(&mut self, auth: Auth, name: String, op: FolderOp) -> Result<()> {
        self.guard_imap(auth)?;
        let a = auth.0;
        let tx = self.db.transaction()?;
        match op {
            FolderOp::Create => {
                create(&tx, a, &name)?;
            }
            FolderOp::Subscribe(true) => {
                tx.execute("INSERT OR IGNORE INTO subscriptions VALUES(?,?)", (a, name))?;
                if tx.query_row(
                    "SELECT count(*) FROM subscriptions WHERE account_id=?",
                    [a],
                    |r| r.get::<_, i64>(0),
                )? > MAX_FOLDERS as i64
                {
                    return Err(Error::Quota);
                }
            }
            FolderOp::Subscribe(false) => {
                tx.execute(
                    "DELETE FROM subscriptions WHERE account_id=? AND name=?",
                    (a, name),
                )?;
            }
            FolderOp::Delete => {
                if name == "INBOX" {
                    return Err(Error::Conflict);
                }
                let k = key(&tx, a, &name)?;
                for uid in all(&tx, k)? {
                    remove(&tx, a, k.id, uid)?;
                }
                tx.execute("DELETE FROM mailboxes WHERE id=?", [k.id])?;
            }
            FolderOp::Rename(to) => {
                let k = key(&tx, a, &name)?;
                if name == "INBOX" {
                    let dest = create(&tx, a, &to)?;
                    transfer(&tx, a, k, dest, &all(&tx, k)?, true)?;
                } else {
                    let prefix = format!("{name}/");
                    if to.starts_with(&prefix) || name == to {
                        return Err(Error::Conflict);
                    }
                    let rows=tx.prepare("SELECT id,name FROM mailboxes WHERE account_id=? AND (name=? OR instr(name,?)=1)")?
                        .query_map((a,&name,&prefix),|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
                    for (id, old) in rows {
                        let new = format!("{to}{}", &old[name.len()..]);
                        if new.len() > 255 || new.split('/').count() > 16 {
                            return Err(Error::Invalid("folder length"));
                        }
                        tx.execute(
                            "UPDATE mailboxes SET name=?1,name_key=?1 WHERE id=?2",
                            (new, id),
                        )?;
                    }
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn select_imap(&mut self, auth: Auth, name: &str, claim: bool) -> Result<Snapshot> {
        self.guard_imap(auth)?;
        let k = key(&self.db, auth.0, name)?;
        self.snapshot(auth, k, claim, None)?.ok_or(Error::Missing)
    }
    pub(crate) fn snapshot(
        &mut self,
        auth: Auth,
        k: Key,
        claim: bool,
        version: Option<i64>,
    ) -> Result<Option<Snapshot>> {
        self.guard_imap(auth)?;
        let (next, current) = check(&self.db, auth.0, k)?;
        if Some(current) == version {
            return Ok(None);
        }
        let floor: i64 = self
            .db
            .query_row(
                "SELECT last_uid FROM recent_cursor WHERE mailbox_id=?",
                [k.id],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_default();
        let entries=self.db.prepare("SELECT uid,flags,keywords,internal_date,wire_len,uid>?,zone_seconds FROM mailbox_messages JOIN messages ON messages.id=message_id WHERE mailbox_id=? ORDER BY uid LIMIT 10001")?
        .query_map((floor,k.id),|r|Ok(Entry{uid:r.get(0)?,flags:Flags{bits:r.get(1)?,words:r.get(2)?},date:r.get(3)?,size:r.get(4)?,recent:r.get(5)?,zone:r.get(6)?}))?.collect::<rusqlite::Result<Vec<_>>>()?;
        if entries.len() > MAX_ROWS {
            return Err(Error::Busy);
        }
        if claim && next - 1 > floor {
            self.db.execute("INSERT INTO recent_cursor VALUES(?,?) ON CONFLICT(mailbox_id) DO UPDATE SET last_uid=excluded.last_uid",(k.id,next-1))?;
        }
        Ok(Some(Snapshot {
            key: k,
            next,
            version: current,
            entries,
        }))
    }

    pub(crate) fn append_check(&self, auth: Auth, name: &str, size: i64) -> Result<Key> {
        self.guard_imap(auth)?;
        let k = key(&self.db, auth.0, name)?;
        room(&self.db, k.id)?;
        if size < 1 || size > self.config.limits.max_message_bytes as i64 {
            return Err(Error::Quota);
        }
        self.config.space(size as u64 * 3 + 1048576)?;
        if !self.db.prepare("SELECT 1 FROM accounts a JOIN account_usage u ON a.id=u.account_id WHERE a.id=? AND a.quota_bytes-u.logical_bytes>=?")?.exists((auth.0,size))?{return Err(Error::Quota);}
        Ok(k)
    }
    pub(crate) fn append_imap(
        &mut self,
        auth: Auth,
        k: Key,
        mut file: File,
        date: Option<chrono::DateTime<chrono::FixedOffset>>,
        flags: Flags,
    ) -> Result<i64> {
        self.guard_imap(auth)?;
        check(&self.db, auth.0, k)?;
        let len = file.metadata()?.len();
        if len == 0 || len > self.config.limits.max_message_bytes {
            return Err(Error::Quota);
        }
        self.config.space(len * 2 + 1048576)?;
        let hash = staged_hash(&[], &mut file)?;
        let tx = self.db.transaction()?;
        charge(&tx, auth.0, len as i64, 1)?;
        let (id, arrival) = insert_message(&tx, file, len, &hash)?;
        let (time, zone) = date
            .map(|d| (d.timestamp_millis(), d.offset().local_minus_utc()))
            .unwrap_or((arrival, 0));
        let uid = membership(&tx, k.id, id, time)?;
        initialize(&tx, k.id, uid, &flags, zone)?;
        tx.commit()?;
        Ok(uid)
    }
    pub(crate) fn imap_bytes(&self, auth: Auth, k: Key, uid: u32) -> Result<Vec<u8>> {
        self.guard_imap(auth)?;
        check(&self.db, auth.0, k)?;
        let (message,size,hash):(i64,i64,Vec<u8>)=self.db.query_row("SELECT message_id,wire_len,sha256 FROM mailbox_messages JOIN messages ON messages.id=message_id WHERE mailbox_id=? AND uid=?",(k.id,uid),|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
        if !(1..=15736832).contains(&size) {
            return Err(Error::Integrity);
        }
        let mut bytes = Vec::with_capacity(size as usize);
        let mut query = self
            .db
            .prepare("SELECT data FROM message_chunks WHERE message_id=? ORDER BY chunk_no")?;
        let mut rows = query.query([message])?;
        while let Some(row) = rows.next()? {
            let chunk = row.get_ref(0)?.as_blob().map_err(|_| Error::Integrity)?;
            if bytes.len() + chunk.len() > size as usize {
                return Err(Error::Integrity);
            }
            bytes.extend_from_slice(chunk);
        }
        if bytes.len() != size as usize || Sha256::digest(&bytes).as_slice() != hash {
            return Err(Error::Integrity);
        }
        Ok(bytes)
    }
    pub(crate) fn flags_imap(
        &mut self,
        auth: Auth,
        k: Key,
        uids: Vec<u32>,
        delta: Flags,
        op: i8,
    ) -> Result<Vec<(u32, Flags)>> {
        self.guard_imap(auth)?;
        check(&self.db, auth.0, k)?;
        let tx = self.db.transaction()?;
        let mut changed = Vec::new();
        for uid in uids {
            if let Some(mut flags) = tx
                .query_row(
                    "SELECT flags,keywords FROM mailbox_messages WHERE mailbox_id=? AND uid=?",
                    (k.id, uid),
                    |r| {
                        Ok(Flags {
                            bits: r.get(0)?,
                            words: r.get(1)?,
                        })
                    },
                )
                .optional()?
            {
                let old = flags.clone();
                flags.update(&delta, op)?;
                if old != flags {
                    set(&tx, k.id, uid, &flags)?;
                }
                changed.push((uid, flags));
            }
        }
        tx.commit()?;
        Ok(changed)
    }
    pub(crate) fn expunge_imap(
        &mut self,
        auth: Auth,
        k: Key,
        filter: Option<BTreeSet<u32>>,
    ) -> Result<()> {
        self.guard_imap(auth)?;
        check(&self.db, auth.0, k)?;
        let tx = self.db.transaction()?;
        let ids=tx.prepare("SELECT uid FROM mailbox_messages WHERE mailbox_id=? AND flags & ? != 0 ORDER BY uid LIMIT 10001")?
            .query_map((k.id,DELETED),|r|r.get(0))?.collect::<rusqlite::Result<Vec<u32>>>()?;
        if ids.len() > MAX_ROWS {
            return Err(Error::Busy);
        }
        for uid in ids {
            if filter.as_ref().is_none_or(|f| f.contains(&uid)) {
                remove(&tx, auth.0, k.id, uid)?;
            }
        }
        tx.commit()?;
        Ok(())
    }
    pub(crate) fn transfer_imap(
        &mut self,
        auth: Auth,
        k: Key,
        to: String,
        ids: Vec<u32>,
        moving: bool,
    ) -> Result<(i64, Vec<(u32, i64)>)> {
        self.guard_imap(auth)?;
        check(&self.db, auth.0, k)?;
        let tx = self.db.transaction()?;
        let dest = key(&tx, auth.0, &to)?;
        let map = transfer(&tx, auth.0, k, dest, &ids, moving)?;
        tx.commit()?;
        Ok((dest.validity, map))
    }
}
