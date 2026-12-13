CREATE TABLE submissions(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 account_id INTEGER NOT NULL REFERENCES accounts,
 identity_id INTEGER NOT NULL REFERENCES identities,
 message_id INTEGER REFERENCES messages,
 envelope_from TEXT NOT NULL, header_id TEXT NOT NULL, relay_id TEXT NOT NULL,
 eight_bit INTEGER NOT NULL CHECK(eight_bit IN (0,1)),
 created_at INTEGER NOT NULL, completed_at INTEGER
) STRICT;
CREATE INDEX submission_account ON submissions(account_id,created_at);
CREATE INDEX submission_ref ON submissions(message_id);
CREATE TABLE queue_recipients(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 submission_id INTEGER NOT NULL REFERENCES submissions ON DELETE CASCADE,
 recipient TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('pending','leased','transmitting','accepted_by_relay',
    'deferred','permanent_failure','uncertain','expired','held','resolved')),
 attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts>=0),
 next_attempt_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
 lease_token TEXT, lease_until INTEGER,
 rcpt_code INTEGER, rcpt_enhanced TEXT, smtp_phase TEXT NOT NULL DEFAULT 'queued', last_code INTEGER CHECK(last_code BETWEEN 200 AND 599),
 enhanced_code TEXT, diagnostic TEXT, updated_at INTEGER NOT NULL,
 CHECK((state IN ('leased','transmitting'))=(lease_token IS NOT NULL)),
 CHECK((lease_token IS NULL)=(lease_until IS NULL)),
 UNIQUE(submission_id,recipient)
) STRICT;
CREATE INDEX queue_ready ON queue_recipients(state,next_attempt_at);
CREATE INDEX queue_leases ON queue_recipients(lease_until);
CREATE TABLE relay_budget(
 scope TEXT NOT NULL, bucket INTEGER NOT NULL, used INTEGER NOT NULL CHECK(used>=0),
 PRIMARY KEY(scope,bucket)
) STRICT, WITHOUT ROWID;
CREATE TABLE paused_relays(
 relay_id TEXT PRIMARY KEY, reason TEXT NOT NULL, paused_at INTEGER NOT NULL
) STRICT;
CREATE TABLE local_notices(
 recipient_id INTEGER NOT NULL REFERENCES queue_recipients ON DELETE CASCADE,
 kind TEXT NOT NULL, reason TEXT NOT NULL, created_at INTEGER NOT NULL, mailbox_id INTEGER, uid INTEGER, delivered_at INTEGER,
 PRIMARY KEY(recipient_id,kind),
 FOREIGN KEY(mailbox_id,uid) REFERENCES mailbox_messages(mailbox_id,uid) ON DELETE SET NULL
) STRICT;
CREATE INDEX pending_notices ON local_notices(created_at) WHERE delivered_at IS NULL;
CREATE INDEX submission_completion ON submissions(completed_at);
CREATE TRIGGER enqueue_notice AFTER UPDATE OF state ON queue_recipients
WHEN NEW.state IN ('permanent_failure','expired','uncertain')
BEGIN
 INSERT OR IGNORE INTO local_notices(recipient_id,kind,reason,created_at)
 VALUES(NEW.id,NEW.state,NEW.smtp_phase || ' ' || coalesce(NEW.last_code,'') || ' ' ||
        coalesce(NEW.enhanced_code,'') || ' ' || coalesce(NEW.diagnostic,''), NEW.updated_at);
END;
