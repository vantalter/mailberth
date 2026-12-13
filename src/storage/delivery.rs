use super::Store;
use crate::{CHUNK_BYTES, Error, Result, config::address};
use rusqlite::{Connection, TransactionBehavior};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{Read, Seek, Write},
};

pub(crate) struct Submission {
    pub session: (i64, i64),
    pub from: String,
    pub authors: Vec<String>,
    pub header_id: String,
    pub remote: Vec<String>,
    pub eight_bit: bool,
}

#[derive(Debug)]
pub struct Delivery {
    pub message_id: i64,
    pub delivered_local: usize,
}

fn destination(db: &Connection, recipient: &str) -> Result<(i64, i64)> {
    Ok(db.query_row(
        "SELECT a.id,m.id FROM identities i
                JOIN domains d ON d.id=i.domain_id JOIN accounts a ON a.id=i.account_id
                JOIN domains home ON home.id=a.domain_id JOIN mailboxes m ON m.account_id=a.id
                WHERE i.address=? AND i.receive_enabled=1 AND d.enabled=1 AND a.enabled=1
                AND home.enabled=1 AND m.name_key='INBOX'",
        [recipient],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?)
}
impl Store {
    pub(crate) fn recipient(&self, recipient: &str) -> Result<bool> {
        match destination(&self.db, recipient) {
            Ok(_) => Ok(true),
            Err(Error::Missing) => {
                let host = recipient.rsplit_once('@').ok_or(Error::Missing)?.1;
                if self
                    .db
                    .prepare("SELECT 1 FROM domains WHERE name=?")?
                    .exists([host])?
                {
                    Ok(false)
                } else {
                    Err(Error::Missing)
                }
            }
            Err(e) => Err(e),
        }
    }
    /// Internal acceptance primitive for already framed message bytes.
    /// Read to EOF and stage before taking the SQLite writer lock.
    pub fn accept_local(&mut self, recipients: &[&str], mut wire: impl Read) -> Result<Delivery> {
        if recipients.is_empty() || recipients.len() > self.config.limits.max_recipients_per_message
        {
            return Err(Error::Invalid("recipient count"));
        }
        let recipients = recipients
            .iter()
            .map(|v| address(v))
            .collect::<Result<Vec<_>>>()?;
        let limit = self.config.limits.max_message_bytes;
        self.config.space(limit)?;
        let mut stage = tempfile::tempfile_in(&self.config.server.data_dir)?;
        let mut buf = vec![0u8; CHUNK_BYTES];

        let mut size = 0u64;
        loop {
            let bound = (limit - size + 1).min(CHUNK_BYTES as u64) as usize;
            let n = wire.read(&mut buf[..bound])?;
            if n == 0 {
                break;
            }
            size += n as u64;
            if size > limit {
                return Err(Error::Invalid("message too large"));
            }
            stage.write_all(&buf[..n])?;
        }
        if size == 0 {
            return Err(Error::Invalid("empty message"));
        }
        self.accept_staged(recipients, Vec::new(), stage, None)
    }

    /// Only privately staged files may reach the writer. The prefix contains
    /// sanitized headers and a separately bounded allowance for local trace.
    pub(crate) fn accept_staged(
        &mut self,
        recipients: Vec<String>,
        prefix: Vec<u8>,
        mut body: std::fs::File,
        submission: Option<Submission>,
    ) -> Result<Delivery> {
        let started = std::time::Instant::now();
        let component = if submission.is_some() {
            "submission"
        } else {
            "smtp"
        };
        let count = recipients.len() + submission.as_ref().map_or(0, |s| s.remote.len());
        if count == 0 || count > self.config.limits.max_recipients_per_message {
            return Err(Error::Invalid("recipient count"));
        }
        let size = body
            .metadata()?
            .len()
            .checked_add(prefix.len() as u64)
            .ok_or(Error::Integrity)?;
        if size == 0 || size > self.config.limits.max_message_bytes + 8192 {
            return Err(Error::Invalid("message size"));
        }
        self.config.space(2 * size + 1024 * 1024)?;
        let hash = staged_hash(&prefix, &mut body)?;
        let stage = prefix.as_slice().chain(body);
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut targets = BTreeMap::<i64, i64>::new();
        for recipient in recipients {
            let (account, mailbox) = destination(&tx, &recipient)?;
            targets.insert(account, mailbox);
        }
        for account in targets.keys() {
            let updated=tx.execute("UPDATE account_usage SET logical_bytes=logical_bytes+?1,message_count=message_count+1
                WHERE account_id=?2 AND logical_bytes <= (SELECT quota_bytes FROM accounts WHERE id=?2)-?1",
                (size as i64,account))?;
            if updated != 1 {
                return Err(Error::Quota);
            }
        }
        let (message_id, date) = insert_message(&tx, stage, size, &hash)?;
        for mailbox in targets.values() {
            membership(&tx, *mailbox, message_id, date)?;
        }
        if let Some(sub) = submission {
            super::queue::enqueue(
                &tx,
                &self.config,
                sub,
                message_id,
                size as i64,
                count as i64,
            )?;
        }
        #[cfg(test)]
        super::tests::crash_point("before");
        tx.commit()?;
        #[cfg(test)]
        super::tests::crash_point("after");
        crate::telemetry::transfer(component, message_id, "committed", size as i64, started);
        Ok(Delivery {
            message_id,
            delivered_local: targets.len(),
        })
    }
}

pub(super) fn staged_hash(prefix: &[u8], body: &mut std::fs::File) -> Result<[u8; 32]> {
    let mut buf = vec![0u8; CHUNK_BYTES];
    let mut sha = Sha256::new();
    sha.update(prefix);
    body.rewind()?;
    loop {
        let n = body.read(&mut buf)?;
        if n == 0 {
            break;
        }
        sha.update(&buf[..n]);
    }
    body.rewind()?;

    Ok(sha.finalize().into())
}
pub(super) fn insert_message(
    tx: &Connection,
    mut stage: impl Read,
    size: u64,
    hash: &[u8; 32],
) -> Result<(i64, i64)> {
    let mut buf = vec![0; CHUNK_BYTES];
    let chunks = size.div_ceil(CHUNK_BYTES as u64);
    let (message_id, date): (i64, i64) = tx.query_row(
        "INSERT INTO messages(wire_len,chunk_count,sha256,created_at)
            VALUES(?,?,?,CAST(unixepoch('subsec')*1000 AS INTEGER)) RETURNING id,created_at",
        (size as i64, chunks as i64, hash.as_slice()),
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let mut remaining = size;
    for n in 0..chunks {
        let len = remaining.min(CHUNK_BYTES as u64) as usize;
        stage.read_exact(&mut buf[..len])?;
        tx.prepare_cached("INSERT INTO message_chunks VALUES(?,?,?)")?
            .execute((message_id, n as i64, &buf[..len]))?;
        remaining -= len as u64;
    }

    Ok((message_id, date))
}
pub(super) fn room(tx: &Connection, mailbox: i64) -> Result<()> {
    if tx
        .prepare_cached("SELECT 1 FROM mailbox_counts WHERE mailbox_id=? AND members>=10000")?
        .exists([mailbox])?
    {
        return Err(Error::Quota);
    }
    Ok(())
}

pub(super) fn membership(tx: &Connection, mailbox: i64, message_id: i64, date: i64) -> Result<i64> {
    room(tx, mailbox)?;
    let (uid, version): (i64, i64) = tx
        .query_row(
            "UPDATE mailboxes SET uidnext=uidnext+1,change_version=change_version+1
                WHERE id=? AND uidnext<4294967295 RETURNING uidnext-1,change_version",
            [mailbox],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| {
            if matches!(e, rusqlite::Error::QueryReturnedNoRows) {
                Error::Integrity
            } else {
                e.into()
            }
        })?;
    tx.execute(
        "INSERT INTO mailbox_messages(mailbox_id,uid,message_id,internal_date,change_version)
                VALUES(?,?,?,?,?)",
        (mailbox, uid, message_id, date, version),
    )?;
    Ok(uid)
}
