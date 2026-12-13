# M4 native IMAP preview

This is an experimental [IMAP4rev1](https://www.rfc-editor.org/rfc/rfc3501)
implementation. The greeting includes IMAP4rev1 for client negotiation.
Conformance, interoperability and production readiness remain open gates.
The listener is off by default and accepts implicit TLS only.

## Test matrix

Tests in [the TLS harness](../src/imap/tests.rs) use synthetic accounts
and verified certificates over connected sockets. Each test checks wire
responses, persistent state or both.

| Surface | Supported behavior | Evidence |
|---|---|---|
| Greeting, CAPABILITY, LOGIN, AUTHENTICATE PLAIN, NOOP, LOGOUT | TLS before greeting, fresh capabilities after login, empty SASL authorization identity, cancellation, revocation and BYE | authentication_folders_and_unicode, isolation_literals_limits_and_revocation, imap_config_tls_and_limits |
| CREATE, DELETE, RENAME, SUBSCRIBE, UNSUBSCRIBE, LIST, LSUB | Modified UTF-7, slash hierarchy, parent placeholders, percent and star wildcards, independent subscriptions and INBOX rename | authentication_folders_and_unicode, inbox_rename_recreate_and_uid_persistence, unicode_and_patterns |
| [NAMESPACE](https://www.rfc-editor.org/rfc/rfc2342), STATUS, SELECT, EXAMINE | Personal namespace, mailbox counters, UIDVALIDITY, UIDNEXT, recent ownership and read-only mode | append_wire_search_and_seen, authentication_folders_and_unicode |
| APPEND, [UIDPLUS](https://www.rfc-editor.org/rfc/rfc4315) | Preflight before continuation, staged octets, flags, date and original timezone, APPENDUID, COPYUID and UID EXPUNGE | append_wire_search_and_seen, two_sessions_idle_uid_move_and_expunge, independent_python_client |
| FETCH, UID FETCH | FAST, ALL, FULL, flags, UID, internal date, envelope, size, RFC822 variants, BODY, BODYSTRUCTURE, PEEK, header filters, nested parts, MIME and partial ranges | append_wire_search_and_seen, multipart_sections_and_nested_message, fetch_macros_encoded_text_and_malformed_mime, independent_python_client |
| SEARCH, UID SEARCH | Rev1 key families, AND lists, OR, NOT, sequence and UID filters, flags, keywords, dates, size, header and content scans, US-ASCII and UTF-8 | append_wire_search_and_seen, fetch_macros_encoded_text_and_malformed_mime, concurrent_flags_and_atomic_rollback |
| STORE, UID STORE | Replace, add and remove, silent updates, five system flags and bounded case-insensitive keywords | two_sessions_idle_uid_move_and_expunge, concurrent_flags_and_atomic_rollback |
| COPY, UID COPY, [MOVE](https://www.rfc-editor.org/rfc/rfc6851), UID MOVE | Transactional UID mapping, quota-neutral move, rollback on injected failure | concurrent_flags_and_atomic_rollback, isolation_literals_limits_and_revocation, two_sessions_idle_uid_move_and_expunge |
| CHECK, CLOSE, [UNSELECT](https://www.rfc-editor.org/rfc/rfc3691), EXPUNGE | Reconcile changes, expunge on writable CLOSE without untagged expunges, preserve on UNSELECT | two_sessions_idle_uid_move_and_expunge, append_wire_search_and_seen |
| [IDLE](https://www.rfc-editor.org/rfc/rfc2177) | Continuation, DONE, committed arrival, flag updates, expunge shifts and revocation | idle_arrival_from_smtp_and_rollback, two_sessions_idle_uid_move_and_expunge, isolation_literals_limits_and_revocation |

The [storage tests](../src/storage/tests.rs) cover migration from a populated
v2 mailbox, quota accounting and preservation of a queued payload when its
last mailbox membership is removed.

## Compatibility limits

* INBOX is case-insensitive. Other names are case-sensitive. Names are
  limited to 255 UTF-8 bytes and 16 levels. Controls, empty components,
  single-dot and double-dot components are rejected.
* Ordinary LIST returns [special-use attributes](https://www.rfc-editor.org/rfc/rfc6154)
  for the five standard non-INBOX folders. Extended LIST selection and
  return options are unavailable. The server omits the SPECIAL-USE
  capability. It also omits IMAP4rev2, LITERAL+, LITERAL-, SASL-IR, ID,
  ENABLE, UTF8=ACCEPT, CONDSTORE, QRESYNC and STARTTLS.
* Only synchronizing literals are accepted. Empty APPEND messages and
  embedded NULs are rejected. Clients must wait for continuation. A
  framing error can close the stream.
* Complex address groups, unusual MIME parameters, malformed messages
  and internationalized search normalization need further interoperability
  coverage. Text search combines case-insensitive wire and decoded text
  matching. BODYSTRUCTURE can fall back to an opaque binary part.
  Resource limits can refuse a command. See [budgets](resource-budget.md).
* IDLE reports changes to a selected folder. Client background fetch,
  mobile notifications and push timing depend on client behavior.

## Client evidence

| Client | Result |
|---|---|
| Rust TLS clients | Two concurrent sessions on the same account exercised IDLE, flags, move, expunge and stale sequence handling. Separate accounts were isolated. |
| Python 3.9.6 imaplib on macOS arm64 | Passed over an inherited socket with TLS hostname verification. The [script](../tests/imap_client.py) checks LOGIN, LIST, APPEND, SELECT, UID SEARCH, full and partial FETCH, STORE, EXPUNGE, CLOSE and LOGOUT. |
| Loopback TCP | The sandbox denied bind. The opt-in test runs with the CI listener suite. |
| Apple Mail on macOS and iOS, Thunderbird | Unverified. No desktop or device transcripts collected. |
| Independent conformance suite | Open. Evaluate [ImapTest](https://github.com/dovecot/imaptest) on a separate lab host. |

For each outstanding client record the OS and client version, date, TLS
hostname and negotiated capabilities. Capture a redacted synthetic
transcript for folder discovery, Sent APPEND, nested attachment retrieval,
two-device IDLE and flag changes, MOVE, expunge, reconnect, and a restore
with UIDVALIDITY rotation. Never record LOGIN or SASL credentials.
