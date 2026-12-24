//! All state changes run on the single writer. No transaction spans network I/O.
use super::{Store, Submission, delivery::membership};
use crate::{Error, Result, config::Config};
use rusqlite::{Connection, OptionalExtension};
use sha2::{Digest, Sha256};

const MINUTE: i64 = 60_000;
const DAY: i64 = 1440 * MINUTE;
const LIFETIME: i64 = 4 * DAY;
pub(crate) fn now() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn used(db: &Connection, scope: &str, bucket: i64) -> Result<i64> {
    Ok(db
        .query_row(
            "SELECT used FROM relay_budget WHERE scope=? AND bucket=?",
            (scope, bucket),
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0))
}
fn reserve(db: &Connection, scope: &str, bucket: i64, n: i64) -> Result<()> {
    db.execute("INSERT INTO relay_budget VALUES(?,?,?) ON CONFLICT(scope,bucket) DO UPDATE SET used=used+excluded.used",(scope,bucket,n))?;
    Ok(())
}

pub(super) fn enqueue(
    tx: &Connection,
    cfg: &Config,
    sub: Submission,
    message: i64,
    size: i64,
    count: i64,
) -> Result<()> {
    let (account, generation) = sub.session;
    let identity = |address: &str| -> Result<(i64, String)> {
        tx.query_row(
            "SELECT i.id,d.relay_id FROM identities i JOIN accounts a ON i.account_id=a.id
        JOIN domains d ON d.id=i.domain_id JOIN domains home ON home.id=a.domain_id
        WHERE a.id=? AND a.auth_generation=? AND i.address=? AND i.send_enabled=1
        AND a.enabled=1 AND d.enabled=1 AND home.enabled=1",
            (account, generation, address),
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
        .ok_or(Error::Auth)
    };
    let (sender, relay) = identity(&sub.from)?;
    if sub.authors.is_empty() {
        return Err(Error::Auth);
    }
    for author in &sub.authors {
        identity(author)?;
    }
    let t = now();
    let scope = format!("account/{account}");
    if used(tx, &scope, t / MINUTE)? + count > cfg.limits.max_sender_recipients_per_minute {
        return Err(Error::Busy);
    }
    reserve(tx, &scope, t / MINUTE, count)?;
    if sub.remote.is_empty() {
        return Ok(());
    }
    if cfg
        .relay
        .get(&relay)
        .and_then(|p| p.username_file.as_ref())
        .is_none()
    {
        return Err(Error::Busy);
    }
    let items:i64=tx.query_row("SELECT count(*) FROM queue_recipients WHERE state IN ('pending','deferred','leased','transmitting','uncertain','held')",[],|r|r.get(0))?;
    let bytes: i64 = tx.query_row(
        "SELECT coalesce(sum(wire_len),0) FROM submissions s JOIN messages m ON m.id=s.message_id",
        [],
        |r| r.get(0),
    )?;
    if items + sub.remote.len() as i64 > cfg.storage.max_queue_recipients
        || bytes > cfg.storage.max_queue_bytes - size
    {
        return Err(Error::Busy);
    }
    tx.execute("INSERT INTO submissions(account_id,identity_id,message_id,envelope_from,header_id,relay_id,eight_bit,created_at) VALUES(?,?,?,?,?,?,?,?)",
        (account,sender,message,sub.from,sub.header_id,relay,sub.eight_bit,t))?;
    let id = tx.last_insert_rowid();
    for address in sub.remote {
        let host = address.rsplit_once('@').ok_or(Error::Auth)?.1;
        if tx
            .prepare_cached("SELECT 1 FROM domains WHERE name=?")?
            .exists([host])?
        {
            return Err(Error::Busy);
        }
        tx.execute("INSERT INTO queue_recipients(submission_id,recipient,state,next_attempt_at,expires_at,updated_at) VALUES(?,?,'pending',?,?,?)",(id,address,t,t+LIFETIME,t))?;
    }
    Ok(())
}

#[derive(Clone)]
pub(crate) struct Job {
    pub token: String,
    pub from: String,
    pub relay: String,
    pub message: i64,
    pub eight_bit: bool,
    pub recipients: Vec<(i64, String)>,
    pub length: i64,
    pub hash: Vec<u8>,
}

pub(super) fn recover(db: &mut Connection, t: i64, startup: bool) -> Result<()> {
    let tx = db.transaction()?;
    tx.execute("UPDATE queue_recipients SET state=CASE WHEN state='transmitting' THEN 'uncertain' ELSE 'pending' END,
      lease_token=NULL,lease_until=NULL,updated_at=?,diagnostic='interrupted attempt'
      WHERE lease_until IS NOT NULL AND (? OR lease_until<=?)",(t,startup,t))?;
    tx.execute("UPDATE queue_recipients SET state='expired',updated_at=?,diagnostic='retry lifetime exceeded' WHERE state IN ('pending','deferred') AND expires_at<=?",(t,t))?;

    tx.commit()?;
    Ok(())
}

fn budget(db: &Connection, id: &str, p: &crate::config::Relay, t: i64) -> Result<(i64, i64)> {
    Ok((
        (p.max_recipients_per_minute - used(db, &format!("minute/{id}"), t / MINUTE)?).max(0),
        (p.max_recipients_per_day - used(db, &format!("day/{id}"), t / DAY)?).max(0),
    ))
}

impl Store {
    pub(crate) fn claim(&mut self, t: i64) -> Result<Option<Job>> {
        let tx = self.db.transaction()?;
        let mut candidate = None;
        for (id, p) in &self.config.relay {
            if p.username_file.is_none()
                || tx
                    .prepare("SELECT 1 FROM paused_relays WHERE relay_id=?")?
                    .exists([id])?
            {
                continue;
            }
            let (minute, day) = budget(&tx, id, p, t)?;
            let limit = minute.min(day);
            if limit == 0 {
                continue;
            }
            let row=tx.query_row("SELECT q.next_attempt_at,q.submission_id FROM queue_recipients q JOIN submissions s ON q.submission_id=s.id
              JOIN accounts a ON a.id=s.account_id JOIN domains d ON d.id=a.domain_id
              WHERE state IN ('pending','deferred') AND a.enabled=1 AND d.enabled=1 AND s.relay_id=? AND next_attempt_at<=? AND expires_at>? ORDER BY next_attempt_at,q.id LIMIT 1",(id,t,t),|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?))).optional()?;
            if let Some((time, sid)) = row
                && candidate
                    .as_ref()
                    .is_none_or(|&(best, _, _, _)| time < best)
            {
                candidate = Some((time, sid, id, limit));
            }
        }
        let Some((_, sid, id, limit)) = candidate else {
            return Ok(None);
        };
        let mut job = tx.query_row(
            "SELECT lower(hex(randomblob(16))),envelope_from,message_id,eight_bit,wire_len,sha256
            FROM submissions s JOIN messages m ON m.id=s.message_id WHERE s.id=?",
            [sid],
            |r| {
                Ok(Job {
                    token: r.get(0)?,
                    from: r.get(1)?,
                    message: r.get(2)?,
                    eight_bit: r.get(3)?,
                    length: r.get(4)?,
                    hash: r.get(5)?,
                    relay: id.clone(),
                    recipients: vec![],
                })
            },
        )?;
        job.recipients=tx.prepare("UPDATE queue_recipients SET state='leased',attempts=attempts+1,lease_token=?,lease_until=?,smtp_phase='connect',rcpt_code=NULL,rcpt_enhanced=NULL,updated_at=?,last_code=NULL,enhanced_code=NULL,diagnostic=NULL
        WHERE id IN (SELECT id FROM queue_recipients WHERE submission_id=? AND state IN ('pending','deferred') AND next_attempt_at<=? AND expires_at>? ORDER BY id LIMIT ?) RETURNING id,recipient")?
        .query_map((&job.token,t+5*MINUTE,t,sid,t,t,limit),|r|Ok((r.get(0)?,r.get(1)?)))?.collect::<rusqlite::Result<_>>()?;
        let n = job.recipients.len() as i64;
        reserve(&tx, &format!("minute/{id}"), t / MINUTE, n)?;
        reserve(&tx, &format!("day/{id}"), t / DAY, n)?;
        tx.commit()?;
        Ok(Some(job))
    }

    pub(crate) fn chunk(&self, message: i64, index: i64) -> Result<Vec<u8>> {
        Ok(self.db.query_row(
            "SELECT data FROM message_chunks WHERE message_id=? AND chunk_no=?",
            (message, index),
            |r| r.get(0),
        )?)
    }

    pub(crate) fn barrier(&mut self, token: &str, count: usize) -> Result<()> {
        let tx = self.db.transaction()?;
        let t = now();
        if count==0 || tx.execute("UPDATE queue_recipients SET state='transmitting',smtp_phase='terminator',updated_at=?
            WHERE state='leased' AND smtp_phase='rcpt' AND lease_token=? AND lease_until>?",(t,token,t))?!=count{return Err(Error::Conflict);}
        tx.commit()?;
        Ok(())
    }

    // Only successful RCPT retains the lease. A missing reply after the barrier
    // can never return a recipient to the automatic retry pool.
    pub(crate) fn outcome(
        &mut self,
        token: &str,
        id: Option<i64>,
        phase: &str,
        code: Option<u16>,
        enhanced: Option<&str>,
        pause: Option<&str>,
    ) -> Result<()> {
        let tx = self.db.transaction()?;
        let t = now();
        let rows=tx.prepare("SELECT q.id,q.state,q.attempts,s.relay_id FROM queue_recipients q JOIN submissions s ON s.id=q.submission_id
             WHERE q.lease_token=?1 AND (?2 IS NULL OR q.id=?2)")?.query_map((token,id),|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,i64>(2)?,r.get::<_,String>(3)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
        if rows.is_empty() {
            return Err(Error::Conflict);
        }
        for (row, prior, attempts, relay) in rows {
            let state = match (code.map(|v| v / 100), phase, prior.as_str()) {
                (Some(2), "rcpt", "leased") => "leased",
                (Some(2), "final", "transmitting") => "accepted_by_relay",
                (Some(5), _, _) => "permanent_failure",
                (Some(4), _, _) => "deferred",
                (None, _, "transmitting") => "uncertain",
                (None, _, _) => "deferred",
                _ => return Err(Error::Integrity),
            };
            let delay = [5, 15, 60, 240][(attempts - 1).min(3) as usize] * MINUTE;
            tx.execute("UPDATE queue_recipients SET state=?1,rcpt_code=CASE WHEN ?2='rcpt' THEN ?3 ELSE rcpt_code END,rcpt_enhanced=CASE WHEN ?2='rcpt' THEN ?4 ELSE rcpt_enhanced END,smtp_phase=?2,last_code=?3,enhanced_code=?4,diagnostic=?5,updated_at=?6,
              lease_token=CASE WHEN ?1='leased' THEN lease_token END,lease_until=CASE WHEN ?1='leased' THEN lease_until END,
              next_attempt_at=CASE WHEN ?1='deferred' THEN ?6+?7-abs(random()% (?7/10)) ELSE next_attempt_at END WHERE id=?8 AND lease_token=?9",
              (state,phase,code,enhanced,pause.or(if code.is_none(){Some("connection interrupted")}else{None}),t,delay,row,token))?;
            if let Some(reason) = pause {
                tx.execute(
                    "INSERT OR IGNORE INTO paused_relays VALUES(?,?,?)",
                    (&relay, reason, t),
                )?;
            }
        }

        tx.commit()?;
        Ok(())
    }
}

impl Store {
    pub(crate) fn maintain(&mut self, t: i64) -> Result<()> {
        recover(&mut self.db, t, false)?;
        // Disabling is permanent: drop the account's unsent mail and skip its notices,
        // so the relay stops sending and the submissions can complete.
        let tx = self.db.transaction()?;
        tx.execute("UPDATE queue_recipients SET state='expired',updated_at=?,diagnostic='account disabled'
            WHERE state IN ('pending','deferred') AND submission_id IN (SELECT s.id FROM submissions s
            JOIN accounts a ON a.id=s.account_id JOIN domains d ON d.id=a.domain_id WHERE a.enabled=0 OR d.enabled=0)",[t])?;
        tx.execute("UPDATE local_notices SET delivered_at=? WHERE delivered_at IS NULL AND recipient_id IN (SELECT q.id
            FROM queue_recipients q JOIN submissions s ON s.id=q.submission_id JOIN accounts a ON a.id=s.account_id WHERE a.enabled=0)",[t])?;
        tx.commit()?;
        // A quota-blocked account must not prevent notices to other accounts.
        let pending=self.db.prepare("SELECT n.recipient_id,n.kind,n.reason,n.created_at,s.header_id,q.recipient,a.login,a.id,m.id
            FROM local_notices n JOIN queue_recipients q ON q.id=n.recipient_id JOIN submissions s ON s.id=q.submission_id
            JOIN accounts a ON a.id=s.account_id JOIN account_usage u ON u.account_id=a.id
            JOIN mailboxes m ON m.account_id=a.id AND m.name_key='INBOX'
            WHERE n.delivered_at IS NULL AND a.enabled=1 AND u.logical_bytes-a.quota_bytes<=61440
            AND m.uidnext<4294967295 AND NOT EXISTS(SELECT 1 FROM mailbox_counts c WHERE c.mailbox_id=m.id AND c.members>=10000) ORDER BY n.created_at LIMIT 8")?
            .query_map([],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,i64>(3)?,r.get::<_,String>(4)?,r.get::<_,String>(5)?,r.get::<_,String>(6)?,r.get::<_,i64>(7)?,r.get::<_,i64>(8)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let host = crate::config::domain(&self.config.server.hostname)?;
        for (id, kind, reason, created, original, recipient, login, account, mailbox) in pending {
            if self.config.space(65536).is_err() {
                break;
            }
            let date = chrono::DateTime::from_timestamp_millis(created)
                .ok_or(Error::Integrity)?
                .to_rfc2822();
            let note = if kind == "uncertain" {
                "The relay may have accepted this message. Check with the operator before resending."
            } else {
                "Delivery through the configured relay failed."
            };
            let data = format!(
                "From: Mail system <postmaster@{host}>\r\nTo: {login}\r\nDate: {date}\r\nMessage-ID: <notice-{id}-{kind}@{host}>\r\nAuto-Submitted: auto-generated\r\nSubject: Relay status {kind}\r\n\r\n{note}\r\nQueue ID: {id}\r\nOriginal Message-ID: {original}\r\nRecipient: {recipient}\r\nTime: {date}\r\nDiagnostic: {reason}\r\n"
            );
            if data.len() > 4096 {
                return Err(Error::Integrity);
            }
            if super::delivery::room(&self.db, mailbox).is_err() {
                continue;
            }
            let tx = self.db.transaction()?;
            tx.execute("UPDATE account_usage SET logical_bytes=logical_bytes+?,message_count=message_count+1 WHERE account_id=?",(data.len() as i64,account))?;
            tx.execute(
                "INSERT INTO messages(wire_len,chunk_count,sha256,created_at) VALUES(?,1,?,?)",
                (
                    data.len() as i64,
                    Sha256::digest(data.as_bytes()).as_slice(),
                    t,
                ),
            )?;
            let message = tx.last_insert_rowid();
            tx.execute(
                "INSERT INTO message_chunks VALUES(?,0,?)",
                (message, data.as_bytes()),
            )?;
            let uid = membership(&tx, mailbox, message, t)?;
            tx.execute("UPDATE local_notices SET mailbox_id=?,uid=?,delivered_at=? WHERE recipient_id=? AND kind=?",(mailbox,uid,t,id,kind))?;
            tx.commit()?;
        }
        let tx = self.db.transaction()?;
        let done=tx.prepare("SELECT id,message_id FROM submissions s WHERE completed_at IS NULL AND NOT EXISTS(
            SELECT 1 FROM queue_recipients q WHERE q.submission_id=s.id AND (state NOT IN ('permanent_failure','accepted_by_relay','resolved','expired')
            OR EXISTS(SELECT 1 FROM local_notices n WHERE n.recipient_id=q.id AND delivered_at IS NULL))) LIMIT 64")?
            .query_map([],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
        for (id, message) in done {
            tx.execute(
                "UPDATE submissions SET message_id=NULL,completed_at=? WHERE id=?",
                (t, id),
            )?;
            tx.execute("DELETE FROM messages WHERE id=?1 AND NOT EXISTS(SELECT 1 FROM mailbox_messages WHERE message_id=?1) AND NOT EXISTS(SELECT 1 FROM submissions WHERE message_id=?1)",[message])?;
        }
        tx.execute("DELETE FROM submissions WHERE id IN (SELECT id FROM submissions WHERE completed_at<? LIMIT 128)",[t-self.config.storage.queue_history_days*DAY])?;
        tx.execute(
            "DELETE FROM relay_budget WHERE bucket<CASE WHEN scope LIKE 'day/%' THEN ? ELSE ? END",
            (t / DAY - 2, t / MINUTE - 1440),
        )?;
        tx.commit()?;
        Ok(())
    }
}

impl Store {
    pub(crate) fn queue_list(
        &self,
        state: Option<&str>,
        id: Option<i64>,
        after: i64,
    ) -> Result<String> {
        let mut query=self.db.prepare("SELECT q.id,q.state,q.recipient,s.relay_id,s.header_id,q.attempts,q.next_attempt_at,q.expires_at,q.smtp_phase,q.rcpt_code,q.rcpt_enhanced,q.last_code,q.enhanced_code,q.diagnostic,s.created_at
         FROM queue_recipients q JOIN submissions s ON s.id=q.submission_id WHERE (?1 IS NULL OR q.state=?1) AND (?2 IS NULL OR q.id=?2) AND q.id>?3 ORDER BY q.id LIMIT 100")?;
        let mut rows = query.query((state, id, after))?;
        let mut jobs = Vec::new();
        while let Some(row) = rows.next()? {
            let mut job = serde_json::Map::new();
            for (i, name) in row.as_ref().column_names().enumerate() {
                let value = match row.get_ref(i)? {
                    rusqlite::types::ValueRef::Null => serde_json::Value::Null,
                    rusqlite::types::ValueRef::Integer(n) => n.into(),
                    _ => row.get::<_, String>(i)?.into(),
                };
                job.insert(name.to_string(), value);
            }
            jobs.push(job);
        }
        if id.is_some() && jobs.is_empty() {
            return Err(Error::Missing);
        }
        Ok(format!(
            "{}\n",
            serde_json::json!({"version":1,"jobs":jobs})
        ))
    }
    pub(crate) fn decide(&mut self, id: i64, resolve: bool, retry: bool) -> Result<()> {
        let t = now();
        let n = if resolve {
            self.db.execute("UPDATE queue_recipients SET state=CASE WHEN ? THEN 'pending' ELSE 'resolved' END,
                next_attempt_at=?,updated_at=?,smtp_phase='operator',diagnostic='manual resolution' WHERE id=? AND state IN ('uncertain','held') AND (?=0 OR expires_at>?)",(retry,t,t,id,retry,t))?
        } else {
            self.db.execute("UPDATE queue_recipients SET next_attempt_at=?1,state='pending',updated_at=?1 WHERE id=?2 AND state='deferred' AND expires_at>?1",(t,id))?
        };
        if n != 1 {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    pub(crate) fn resume(&mut self, relay: &str) -> Result<()> {
        if self
            .db
            .execute("DELETE FROM paused_relays WHERE relay_id=?", [relay])?
            != 1
        {
            return Err(Error::Missing);
        }
        Ok(())
    }
    pub(crate) fn status(&self) -> Result<String> {
        use serde_json::json;
        use std::sync::atomic::Ordering::Relaxed;
        let t = now();
        let mut states = serde_json::Map::new();
        let mut query = self
            .db
            .prepare("SELECT state,count(*) FROM queue_recipients GROUP BY state")?;
        let mut rows = query.query([])?;
        while let Some(r) = rows.next()? {
            states.insert(r.get(0)?, r.get::<_, i64>(1)?.into());
        }
        let mut relays = serde_json::Map::new();
        for (id, p) in &self.config.relay {
            let (minute, day) = budget(&self.db, id, p, t)?;
            let pause: Option<String> = self
                .db
                .query_row(
                    "SELECT reason FROM paused_relays WHERE relay_id=?",
                    [id],
                    |r| r.get(0),
                )
                .optional()?;
            relays.insert(id.clone(),json!({"enabled":p.username_file.is_some(),"paused":pause,"remaining_minute":minute,"remaining_day":day}));
        }
        let oldest: i64 = self.db.query_row(
            "SELECT coalesce(?-min(created_at),0) FROM submissions WHERE completed_at IS NULL",
            [t],
            |r| r.get(0),
        )?;
        let pending: i64 = self.db.query_row(
            "SELECT count(*) FROM local_notices WHERE delivered_at IS NULL",
            [],
            |r| r.get(0),
        )?;
        let fs = rustix::fs::statvfs(&self.config.server.data_dir).map_err(|_| Error::Space)?;
        let wal = self
            .config
            .server
            .data_dir
            .join("mail.sqlite3-wal")
            .metadata()
            .map(|m| m.len())
            .unwrap_or_default();
        let m = &self.metrics;
        let memory = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|text| {
                text.lines().find_map(|line| {
                    line.strip_prefix("VmRSS:")?
                        .split_whitespace()
                        .next()?
                        .parse::<u64>()
                        .ok()
                })
            })
            .map(|kb| kb * 1024);
        let backup = self
            .config
            .server
            .data_dir
            .join("last-backup")
            .symlink_metadata()
            .ok()
            .filter(|m| m.is_file())
            .and_then(|m| m.modified().ok())
            .and_then(|ts| ts.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs());
        let report = json!({"version":1,"daemon":env!("CARGO_PKG_VERSION"),"schema":super::MIGRATIONS.len(),"uptime_seconds":self.started.elapsed().as_secs(),
          "free_bytes":fs.f_bavail.saturating_mul(fs.f_frsize),"wal_bytes":wal,"queue":states,"oldest_seconds":oldest.max(0)/1000,"pending_notices":pending,"relays":relays,
          "sessions":{"imap":m.imap.load(Relaxed),"inbound":m.inbound.load(Relaxed),"submission":m.submission.load(Relaxed)},"active_messages":m.active.load(Relaxed),"auth_failures":m.auth_failures.load(Relaxed),
          "inbound_data":{"accepted":m.accepted.load(Relaxed),"rejected":m.rejected.load(Relaxed),"deferred":m.deferred.load(Relaxed)},
          "rss_bytes":memory,"last_backup_at":backup,"certificate_expires_at":m.tls.expiration()});
        Ok(format!("{report}\n"))
    }
}

impl Store {
    pub(crate) fn alerts(&self) -> Result<()> {
        use crate::telemetry::event;
        use std::sync::atomic::Ordering::Relaxed;
        let timestamp = now();
        if self.config.space(0).is_err() {
            event("error", "storage", "low_space");
        }
        if let Some(expiry) = self.metrics.tls.expiration() {
            let left = expiry * 1000 - timestamp;
            if left <= 7 * DAY {
                event("error", "tls", "expires_within_week");
            } else if left <= 14 * DAY {
                event("warn", "tls", "expires_within_fortnight");
            }
        }
        let failures = self.metrics.auth_failures.load(Relaxed);
        if failures.saturating_sub(self.metrics.last_auth_failures.swap(failures, Relaxed)) >= 10 {
            event("warn", "authentication", "repeated_failures");
        }
        for (sql, state) in [
            ("SELECT 1 FROM paused_relays", "paused"),
            (
                "SELECT 1 FROM queue_recipients WHERE state IN ('held','uncertain')",
                "review_required",
            ),
            (
                "SELECT 1 FROM local_notices WHERE delivered_at IS NULL",
                "notices_pending",
            ),
        ] {
            if self.db.prepare(sql)?.exists([])? {
                event("warn", "relay", state);
            }
        }
        if self
            .db
            .prepare("SELECT 1 FROM submissions WHERE completed_at IS NULL AND created_at<?")?
            .exists([timestamp - 60 * MINUTE])?
        {
            event("warn", "relay", "queue_older_than_hour");
        }
        let fresh = self
            .config
            .server
            .data_dir
            .join("last-backup")
            .symlink_metadata()
            .ok()
            .filter(|m| m.is_file())
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age.as_secs() < 26 * 3600);
        if !fresh {
            event("warn", "storage", "backup_stale_or_missing");
        }
        Ok(())
    }
}
