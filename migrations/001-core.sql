CREATE TABLE schema_migrations(
 version INTEGER PRIMARY KEY, checksum BLOB NOT NULL CHECK(length(checksum)=32), applied_at INTEGER NOT NULL
) STRICT;
CREATE TABLE domains(
 id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, relay_id TEXT NOT NULL,
 enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN(0,1)),
 quota_default_bytes INTEGER NOT NULL CHECK(quota_default_bytes>0), created_at INTEGER NOT NULL
) STRICT;
CREATE TABLE accounts(
 id INTEGER PRIMARY KEY, domain_id INTEGER NOT NULL REFERENCES domains,
 login TEXT NOT NULL UNIQUE, password_phc TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN(0,1)),
 quota_bytes INTEGER NOT NULL CHECK(quota_bytes>0), auth_generation INTEGER NOT NULL DEFAULT 1 CHECK(auth_generation>0),
 created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
) STRICT;
CREATE TABLE identities(
 id INTEGER PRIMARY KEY, domain_id INTEGER NOT NULL REFERENCES domains, account_id INTEGER NOT NULL REFERENCES accounts,
 address TEXT NOT NULL UNIQUE, receive_enabled INTEGER NOT NULL CHECK(receive_enabled IN(0,1)),
 send_enabled INTEGER NOT NULL CHECK(send_enabled IN(0,1)), is_primary INTEGER NOT NULL CHECK(is_primary IN(0,1))
) STRICT;
CREATE UNIQUE INDEX one_primary ON identities(account_id) WHERE is_primary=1;
CREATE TABLE account_usage(
 account_id INTEGER PRIMARY KEY REFERENCES accounts, logical_bytes INTEGER NOT NULL DEFAULT 0 CHECK(logical_bytes>=0),
 message_count INTEGER NOT NULL DEFAULT 0 CHECK(message_count>=0)
) STRICT;
CREATE TABLE uid_counter(
 singleton INTEGER PRIMARY KEY CHECK(singleton=1), high INTEGER NOT NULL CHECK(high BETWEEN 0 AND 4294967295)
) STRICT;
INSERT INTO uid_counter VALUES(1,0);
CREATE TABLE mailboxes(
 id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL REFERENCES accounts,
 name TEXT NOT NULL, name_key TEXT NOT NULL, special_use TEXT,
 subscribed INTEGER NOT NULL DEFAULT 1 CHECK(subscribed IN(0,1)),
 uidvalidity INTEGER NOT NULL UNIQUE CHECK(uidvalidity BETWEEN 1 AND 4294967295),
 uidnext INTEGER NOT NULL DEFAULT 1 CHECK(uidnext BETWEEN 1 AND 4294967295),
 change_version INTEGER NOT NULL DEFAULT 0 CHECK(change_version>=0),
 UNIQUE(account_id,name_key)
) STRICT;
CREATE TABLE messages(
 id INTEGER PRIMARY KEY, wire_len INTEGER NOT NULL CHECK(wire_len>0),
 chunk_count INTEGER NOT NULL CHECK(chunk_count=(wire_len+65535)/65536),
 sha256 BLOB NOT NULL CHECK(length(sha256)=32), created_at INTEGER NOT NULL
) STRICT;
CREATE TABLE message_chunks(
 message_id INTEGER NOT NULL REFERENCES messages ON DELETE CASCADE, chunk_no INTEGER NOT NULL CHECK(chunk_no>=0),
 data BLOB NOT NULL CHECK(length(data) BETWEEN 1 AND 65536), PRIMARY KEY(message_id,chunk_no)
) STRICT, WITHOUT ROWID;
CREATE TABLE mailbox_messages(
 mailbox_id INTEGER NOT NULL REFERENCES mailboxes, uid INTEGER NOT NULL CHECK(uid BETWEEN 1 AND 4294967295),
 message_id INTEGER NOT NULL REFERENCES messages, internal_date INTEGER NOT NULL,
 flags INTEGER NOT NULL DEFAULT 0 CHECK(flags BETWEEN 0 AND 31), keywords TEXT NOT NULL DEFAULT '',
 change_version INTEGER NOT NULL CHECK(change_version>0), PRIMARY KEY(mailbox_id,uid)
) STRICT, WITHOUT ROWID;
CREATE INDEX message_refs ON mailbox_messages(message_id);
