# 0008 Shutdown, saturation and TLS rotation

Accepted for the preview. A Tokio watch channel carries process shutdown.
The listener stops admitting sessions and the relay worker stops claiming
jobs. Sessions can finish the current operation. Waiting SMTP and IMAP
readers receive a closing reply where possible. Allow 12 seconds for
sessions, eight for runtime shutdown and ten for a final database queue
barrier with a passive WAL checkpoint. The service manager allows 45
seconds in total. A kernel stall or hard kill still requires SQLite and
lease recovery. The durable relay phase determines ambiguity. Timeout or
client disconnect alone cannot establish whether a transaction committed.

A commit can wake all 28 IMAP sessions simultaneously. A test with 20
waiters exceeded the 16 pending writer slots and disconnected clients.
Refresh and generation checks now wait up to two seconds for admission.
The session limit bounds these waiters. Other operations retain immediate
backpressure. The deadline covers admission only. Never replay a write
to cope with an impatient caller.

Use one shared server identity for all protocols. Parse both files, check
chain dates, leaf hostname and key match, then swap the acceptor and
earliest expiry under one short lock. Existing TLS sessions keep their
original context. Invalid replacements leave the current identity intact.
After expiry, refuse new implicit TLS sessions and suppress STARTTLS.
Client authentication always requires TLS. Reload leaves listener
addresses, relay credentials, client trust roots and policy unchanged.
