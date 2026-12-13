# Threat model

The OS and operator are trusted. Mail and backup files expose content
to anyone who can read them. Use private local directories and encrypted
off-host backups. A snapshot rollback can reuse identifiers or duplicate
outbound deliveries. Rotate UIDVALIDITY and hold unfinished work.

Future untrusted inputs include internet SMTP envelopes, MIME, DNS replies,
client literals and upstream replies. Enforce bounded framing and deadlines,
exact account ACLs, no third-party relay, and sanitized diagnostics. A TLS
relay can read content. No E2E protection, antivirus or HA is provided.
