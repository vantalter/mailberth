# Protocol support

| Interface | Runtime | Evidence |
|---|---|---|
| SMTP 25 | Disabled | Null path and SIZE parser probe only |
| Submission 465/587 | Disabled | No AUTH, listener or capabilities |
| IMAPS 993 | Disabled | APPEND synchronizing literal parser probe only |
| Outbound SMTP | Disabled | In-memory mixed RCPT and final DATA probe |
| TLS | Lab only | Local ephemeral certificate and hostname mismatch |

M4 should exercise exact transcripts, Python imaplib, independent
[Dovecot ImapTest](https://github.com/dovecot/imaptest) in a separate lab
(review licensing before distribution), Thunderbird and actual macOS/iOS.
Record versions and extension-specific results. No interoperability claims.

## M1 local interface

Unix admin only. The CLI supports init, check-config, serve, domain add/list,
user add/passwd/list/disable, alias add, backup create/verify and offline
restore. The database receives already framed bytes through Store::accept_local.
It does no SMTP parsing, message sanitation or external delivery. Public
capabilities remain empty.
