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
