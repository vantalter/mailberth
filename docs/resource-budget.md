# Resource budget

Run scripts/baseline.sh with Python 3. One release run on Darwin 27.2
arm64, rustc 1.100.1, local temp disk, 2026-12-13 follows.

| Probe | Time | Peak RSS | CPU |
|---|---|---|---|
| SQLite 3.55.0 WAL FULL, 2 MiB cache, 64 KiB chunks | 1 KiB 0.211 ms, 100 KiB 0.387 ms, 15 MiB 86.294 ms | 6.61 MiB | 0.0937 s |
| 100 fresh rcgen certs and verified in-memory rustls handshakes | 119.374 ms | 5.31 MiB | 0.1227 s |

WAL grew to 16,100,992 bytes. RSS and CPU include process setup and checks.
The TLS process also rejected an incorrect name. These isolated samples do
not measure a running server. Repeat on a 1 GiB Linux VPS with disk details,
cgroup memory, PSS, p50/p95 and 24-hour traffic. Targets are 50 MiB idle,
150 MiB normal RSS, 48 connections and two heavy operations. No VPS claims.

## M1

On the same development host, five Argon2id hashes and five verifications
in the release harness took 139.76 ms total, 0.1424 s CPU and 21.31 MiB
peak process RSS. One local request runs at a time. Admin frames are
limited to 8 KiB for the action, 1 KiB for the password and 512 KiB for
the reply. Lists stop with an explicit error above 1,000 rows. A single
writer uses a 2 MiB SQLite cache and an anonymous private staging file.
The size gate reads at most one excess byte. Disk estimates reserve the
configured floor, a full staging allowance, then double payload size plus
1 MiB for the write. Filesystem free-space checks cannot prevent concurrent
disk consumption. SQLite errors still abort acceptance.

## M2 server limits

Two Tokio runtime threads, up to four blocking workers, a dedicated
SQLite owner and 16 pending database operations. The admin loop remains
serial. At most eight configured addresses share the same inbound limits.
Default limits are 12 connections total, eight per IP, two active message
operations, 50 recipients, 15 MiB incoming and 256 KiB of headers. No
other TCP protocols run. The inbound cap cannot exceed 48.

Commands are limited to 512 octets with 40 more available for ESMTP MAIL
extensions. DATA lines allow 1000 octets including CRLF after unstuffing.
Reject after 1000 header fields or eight DKIM signatures. The body is
spooled and hashed in 64 KiB buffers. MIME trees are never constructed.
A session allows 1000 commands and 20 command errors. Timeouts are 300 s
per command, 180 s per DATA line, 600 s total DATA input, 60 s per reply
and 30 s per TLS handshake. These are preview limits.

System DNS uses a 256-response Hickory cache, one attempt, two seconds per
query and up to 16 active requests. Authentication has an eight-second
aggregate deadline. The library limits SPF to ten DNS-querying terms
and DMARC to eight queries per tree walk. These are protocol bounds,
not an exact cap on DNS packets. No load or VPS measurements for M2 yet.

## M3 budgets

The default connection caps are 48 total, 12 inbound and 8 submission,
with 8 per IP shared across listeners. Two simultaneous DATA operations,
one password hash and one relay job bound expensive work. Authentication
responses are capped at 2048 wire bytes. The throttle retains up to
4096 IP and login entries for ten minutes with increasing delays.

Defaults allow ten envelope recipients per account per UTC minute, 1000
active remote recipients and 256 MiB of referenced queue data. Each
message counts once toward queue bytes. Each relay reserves ten recipient
attempts per UTC minute and 250 per UTC day by default. Provider windows
may differ. Reservations survive restarts and are never refunded.
A job has a five-minute lease and a 180-second total timeout, configurable
from 5 to 240 seconds. Retry delays are 5, 15, 60 and 240 minutes with
up to 10 percent downward jitter. Automatic retry ends after four days.
Metadata retention defaults to 30 days after completion. Pending notices
hold the payload until safe, with 64 KiB of extra space per account for
notice delivery. The worker reads 64 KiB chunks and bounds reply lines
to 512 bytes with at most 64 lines per reply. VPS load testing remains open.

## M4 IMAP preview

The default limit is 28 IMAP sessions inside the shared 48-connection
and 8-per-IP limits. The authenticated command and IDLE inactivity
timeout is 30 minutes. Unauthenticated commands have a 120-second
deadline. Command framing defaults to 64 KiB, with a separate ten-minute
APPEND transfer deadline. The maximum APPEND literal uses the configured
raw message limit. APPEND preflights the target, quota and disk space and
streams the literal through a 64 KiB buffer to private staging.

The preview caps each account at 1,024 mailbox names and 1,024
subscriptions. Each selected view holds up to 10,000 entries ordered by UID.
A membership can store 16 keywords within 256 bytes. The same mailbox
limit applies to SMTP arrival, APPEND, COPY, MOVE and local notices.
If a folder fills, make room by expunging unwanted messages. Pending
notices remain visible through status.

Message FETCH, SEARCH and APPEND share the existing heavy-operation
semaphore with SMTP. FETCH reads one immutable message at a time from
ordered chunks and verifies its digest before writing a literal. The
buffer remains valid across concurrent expunges. SEARCH evaluates
metadata locally and limits a content scan to 256 MiB weighted by query
complexity. MIME parsing is limited to 512 parts, depth 16 and four
encoded nesting levels. Large header blocks or excessive field-like
lines can cause metadata processing to return NO. Raw BODY[] remains
available without MIME parsing.

Run `scripts/imap-baseline.sh` with Python 3 and the locked toolchain.
One release test run on Darwin 27.2.0 arm64 with rustc 1.100.1 follows.

| Isolated TLS workload | Peak RSS | Elapsed |
|---|---:|---:|
| Two sessions, IDLE, flags, UID MOVE and expunge | 33.92 MiB | 0.533 s |
| Python imaplib, 144 KB APPEND and verified FETCH | 33.72 MiB | 0.434 s |

The harness measures the Rust test process with wait4, including fixture
setup, temporary storage, password hashing and TLS. These short lab runs
leave sustained 10k-mailbox, maximum-message, slow-client and VPS load
measurements open.

## M5 load and saturation

On Darwin 27.2.0 arm64 with rustc 1.100.1, the optimized test process
peaked at 55.95 MiB and used 0.785 CPU seconds in the combined workload.
The process includes fixture setup, both sides of verified TLS streams,
SQLite, test buffers, and backup verification. An earlier run peaked at
56.20 MiB. See the [measurement table](m5-evidence.md#load-and-recovery).
These are short test processes. Measure steady-state memory, cgroup
pressure, FD use and the full 24-hour workload separately on the VPS.

A commit previously woke more IDLE sessions than the queue could hold.
The 16-job queue remains bounded. Session refreshes wait up to two seconds
for space. New writes receive immediate backpressure. Test coverage also
includes two partial APPENDs exhausting heavy permits, cleanup on disconnect
and 48 synthetic authentication requests against a held hash permit.
