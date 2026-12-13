# Protocol support

M4 adds an experimental native IMAP listener to the isolated SMTP lab.
See the [IMAP test matrix](imap.md) for scope and client evidence.

## Inbound SMTP

| SMTP feature | Behavior | Local evidence |
|---|---|---|
| HELO, EHLO, MAIL, RCPT, DATA | Require greeting and command ordering. Null reverse path allowed. Only explicit active local identities receive. | Socket transcripts, unknown recipient and relay denial |
| RSET, NOOP, QUIT | Reset transaction, retain greeting, or close | Session tests |
| VRFY, EXPN | Generic 252 without address disclosure | Session tests |
| SIZE | Check declaration and count actual unstuffed bytes independently | Declaration and DATA rejection tests |
| 8BITMIME | Preserve high-bit body bytes with BODY=8BITMIME. Reject NUL and invalid framing. | Dot and octet comparisons against SQLite |
| STARTTLS | Offer with loaded certificate. Reject buffered plaintext across upgrade, reset state, require greeting. | Verified Rust TLS handshake on an OS socket pair |
| Inbound authentication | Tag only. SPF, DKIM and DMARC with bounded DNS work and no enforcement. | Offline signed and modified message tests |
| Final DATA reply | One 250 after durable commit. Transaction failures return 4xx for all recipients. | Injected SQL failure, quota and process kill tests |

No PIPELINING, SMTPUTF8, DSN, CHUNKING, BINARYMIME or AUTH is advertised.
The parser accepts a conservative SMTP path subset. Obsolete source routes
are unsupported. Local recipient names use the narrower provisioning syntax.
Unqualified postmaster maps to postmaster at the server hostname and needs
explicit provisioning. No full SMTP conformance or public interoperability
claim. MIME bodies are opaque and never rendered or decoded.

The implementation follows [SMTP framing](https://www.rfc-editor.org/rfc/rfc5321),
[SIZE](https://www.rfc-editor.org/rfc/rfc1870),
[8BITMIME](https://www.rfc-editor.org/rfc/rfc6152),
[STARTTLS reset](https://www.rfc-editor.org/rfc/rfc3207) and the
[Authentication-Results trust boundary](https://www.rfc-editor.org/rfc/rfc8601).
The listener test requires a loopback bind. CI includes it with the private
admin listener test.

## M3 submission and upstream SMTP

The submission listeners follow [RFC 6409](https://www.rfc-editor.org/rfc/rfc6409),
[RFC 8314](https://www.rfc-editor.org/rfc/rfc8314) and
[SMTP AUTH](https://www.rfc-editor.org/rfc/rfc4954) for the supported subset.
[PLAIN](https://www.rfc-editor.org/rfc/rfc4616) with empty authorization
identity and compatibility LOGIN require TLS and a fresh EHLO. No OAuth.
Inbound listeners never advertise AUTH. Only an authenticated account
can originate a submission. The account, generation, envelope sender,
From and optional Sender must pass the transaction's send ACLs.

A single bare mailbox or a simple display name with angle address is
supported for each author field. Complex comments, group syntax, Resent
fields, multiple authors, malformed or duplicate identity fields, invalid
Date or Message-ID, and raw non-ASCII header bytes are rejected. Use MIME
encoded words for international display names. Missing Date and Message-ID
are generated. All Bcc fields and folds, Return-Path and untrusted
Authentication-Results are removed. Routing uses only the envelope.
The same sanitized bytes are stored for local and remote destinations.
Clients manage their own Sent copies independently of SMTP acceptance.
An IMAP APPEND can fail separately.

The relay client requires verified TLS, a post-upgrade EHLO and PLAIN or
LOGIN. Eight-bit submissions require upstream 8BITMIME. Payloads stream
from SQLite with dot transparency and a digest check before the terminator.
The client connects only to the selected profile and never resolves
recipients' MX records for delivery.

## M5 lifecycle

The advertised command set is unchanged. TLS rotation affects subsequent
handshakes. Idle clients can receive SMTP 421 or IMAP BYE during a planned
stop. A missing final response can leave the sender uncertain about
acceptance. Reconnect and check durable state before any manual retry.
See [shutdown and rotation](adr/0008-shutdown-and-reload.md).
