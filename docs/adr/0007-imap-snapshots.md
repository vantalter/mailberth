# 0007 Selected mailbox views and notifications

Accepted for the isolated M4 preview. Each SELECT builds a bounded ordered
view keyed by mailbox incarnation. The existing serialized writer performs
all membership, quota, flag, UID and recent-cursor updates. A transactional
count limits mailbox growth. Per-name subscriptions survive deletion.
The first writable snapshot claims recent arrivals for its own session.

A watch channel signals possible changes after each database operation
that changed SQLite rows. Notifications carry no addresses or message
content. A session entering IDLE subscribes before checking its current
version. Coalesced wakeups are safe because snapshots come from SQLite
and UIDs increase monotonically within the same incarnation. A rollback
can produce a redundant wakeup. Only committed state reaches clients.

For commands that forbid unsolicited expunges, retain client positions
and reconcile flags for matching UIDs only. On a permitted refresh, emit
expunges at the shifted positions, then new counts and flag updates.
A failed IDLE refresh closes the session to force a fresh selection.
Account revocation and mailbox recreation invalidate stale operations.
The main costs are bounded per-session memory and a full snapshot on
version changes. Measure 10,000-entry views and notification fan-out
under load before enabling public service.
