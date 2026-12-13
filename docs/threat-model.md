# Threat model

The OS and operator are trusted. Mail and backup files expose content
to anyone who can read them. Use private local directories and encrypted
off-host backups. A snapshot rollback can reuse identifiers or duplicate
outbound deliveries. Rotate UIDVALIDITY and hold unfinished work.

Future untrusted inputs include internet SMTP envelopes, MIME, DNS replies,
client literals and upstream replies. Enforce bounded framing and deadlines,
exact account ACLs, no third-party relay, and sanitized diagnostics. A TLS
relay can read content. No E2E protection, antivirus or HA is provided.

## M1 boundaries

One operator UID controls the local socket, filesystem and backup inputs.
There is no group delegation. The CLI sets umask 0077. The service uses
private directories, mode 0600 for the socket and same-UID Linux peer
checks. Local processes under that UID remain fully trusted. The admin
protocol has one length-prefixed action, a separate bounded password
frame and a versioned response. Clients can occupy the serial worker.
The five-second socket timeouts are per operation.

Use [Argon2id](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
with 19 MiB, two iterations, one lane, random salts and PHC strings.
Only the current parameter set is accepted. Public login, throttling,
hash upgrades and live session termination remain deferred. A backup
can restore disabled credentials. Keep a separate account change log.

## M2 inbound trust boundary

Use the socket peer address for SPF. Never trust a proxy header. Reject
unconfigured domains, disabled identities and nonlocal destinations.
STARTTLS discards previous SMTP knowledge. Bound command and DATA reads
even when a peer omits a terminator. Per-IP accounting tracks only live
connections. Log no message, subject, reverse path or raw remote errors.

Verify the original stream before editing headers. Remove local or
ambiguous Authentication-Results fields and their continuations. Preserve
unambiguous foreign results as untrusted trace. Add a Received line with
the actual peer IP, hostname, protocol and fresh random ID. A successful
authentication result does not establish that content is safe. DNS queries
disclose sender domains to the configured system resolver. Rate controls
beyond concurrent connections, automated certificate renewal, fuzzing,
power-loss and production load testing remain open.

## M3 submission and relay

A valid login grants submission only. Recheck identity ownership and
account generation when committing the entire local and remote transaction.
Treat hosted unknown addresses as permanent local failures. A relay can
see message content and envelope recipients. Restrict the profile host,
trusted roots and secret files to the operator. Diagnostic storage keeps
the phase, numeric and enhanced codes and fixed local reasons. Never store
raw provider text or credentials. Queue inspection is sensitive.

A crash after the durable DATA barrier can leave a message unsent or
accepted upstream. Hold it for manual review. Restoring a snapshot also
rolls back provider counters and state. Reconcile usage and prior sends
before releasing work. The authorization generation invalidates sessions
on the next command and blocks a submission during a concurrent reset.

## M4 IMAP

The IMAP socket starts with TLS and shares the SMTP login throttle,
connection limits and password verifier. Recheck account generation
and ownership at the writer. A selected mailbox is identified by owner,
database ID and UIDVALIDITY. Session sequence numbers resolve against the
client's ordered UID snapshot. A deleted membership cannot redirect a
stale command to its successor. Other sessions reconcile against committed
snapshots following a writer notification. Losing a selected mailbox or
authorization closes the affected session on refresh.

Treat mailbox names, literals, MIME metadata and search expressions as
untrusted. Modified UTF-7 names stay in SQLite. APPEND can import historical
sender headers without granting any right to send as those addresses.
Reject unsupported non-synchronizing literal framing and close the stream.
Keep credentials and message bytes out of transcripts shared outside
the lab. Parser fuzzing and resource exhaustion testing remain open.

## M5 operational boundaries

Trusted operators control the entire config path, renewal inputs and export
parent. Secret files use owned private modes. The daemon opens final
components without following symlinks, checks descriptor metadata and
bounds reads. A privileged parent-directory replacement, root compromise
or compromise of the daemon UID remains outside this boundary. Keep the
ACME client separate and its installation tree root-controlled.

Export holds the instance lock and writes to a fresh directory. User and
folder strings never determine filesystem paths. Treat the result and its
manifest as sensitive. A checksum detects corruption only when its source
is trusted. Store backups encrypted off-host and test access after host
loss. Do not share journals, queue output or snapshots without review.
The [M5 review](m5-evidence.md#security-review) lists outstanding risks.
