# 0006 Inbound acceptance and tagging

Accepted for M2. Tokio handles bounded streams. A single SQLite owner
serializes admin mutations, recipient lookups and final deliveries through
a bounded channel. Overload returns a temporary error. No socket or DNS
wait occurs in a database transaction.

Hold bounded headers in memory and spool the body to an anonymous file.
Authenticate the unstuffed original before stripping untrusted local
Authentication-Results fields and adding server trace. Pass only the
prepared prefix and private file to storage. Re-resolve each destination
and check quotas in the acceptance transaction. Publish success only
after commit. Separate SIZE accounting for the incoming wire and stored
bytes allows up to 8 KiB of local trace growth, charged to mailbox usage.

Use tag-only policy for the preview. An unavailable verifier produces
temperror. This permits receipt during DNS problems and leaves spam
handling to future policy. A rejection during DATA closes the connection
when residual message bytes could otherwise be interpreted as commands.
