# Protocol support

M2 is an experimental receiver for isolated test domains. SMTP is disabled
unless configured. No native IMAP, submission, relay delivery or user AUTH
is available. The private CLI still supports init, check-config, serve,
domains, users, aliases, backup and offline restore.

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

M4 should exercise exact transcripts, Python imaplib, independent
[Dovecot ImapTest](https://github.com/dovecot/imaptest) in a separate lab,
Thunderbird and actual macOS/iOS. Record versions and extension results.
