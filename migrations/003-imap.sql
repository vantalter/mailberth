-- Subscriptions survive deletion or rename of the referenced name.
CREATE TABLE subscriptions(
 account_id INTEGER NOT NULL REFERENCES accounts, name TEXT NOT NULL,
 PRIMARY KEY(account_id,name)
) STRICT, WITHOUT ROWID;
INSERT INTO subscriptions SELECT account_id,name FROM mailboxes WHERE subscribed=1;
-- The first read-write session observing an arrival claims its Recent flag.
CREATE TABLE recent_cursor(
 mailbox_id INTEGER PRIMARY KEY REFERENCES mailboxes ON DELETE CASCADE,
 last_uid INTEGER NOT NULL CHECK(last_uid BETWEEN 1 AND 4294967295)
) STRICT;
-- Enforce the bounded selected-view size on every delivery path.
CREATE TABLE mailbox_counts(
 mailbox_id INTEGER PRIMARY KEY REFERENCES mailboxes ON DELETE CASCADE,
 members INTEGER NOT NULL CHECK(members>=0)
) STRICT;
INSERT INTO mailbox_counts SELECT mailbox_id,count(*) FROM mailbox_messages GROUP BY mailbox_id;
CREATE TRIGGER member_inserted AFTER INSERT ON mailbox_messages
BEGIN
 INSERT INTO mailbox_counts VALUES(NEW.mailbox_id,1)
 ON CONFLICT(mailbox_id) DO UPDATE SET members=members+1;
END;
CREATE TRIGGER member_deleted AFTER DELETE ON mailbox_messages
BEGIN
 UPDATE mailbox_counts SET members=members-1 WHERE mailbox_id=OLD.mailbox_id;
END;
-- Preserve the client's calendar date for SEARCH ON even across UTC midnight.
ALTER TABLE mailbox_messages ADD COLUMN zone_seconds INTEGER NOT NULL DEFAULT 0
 CHECK(zone_seconds BETWEEN -86399 AND 86399);
