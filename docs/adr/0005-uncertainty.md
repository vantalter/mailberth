# 0005 Ambiguous relay handoff

Accepted. Persist per-recipient results under a fenced lease and commit the
irreversible phase before transmitting the DATA terminator. If the final
reply is lost, hold for operator review and notify locally. Automatic retry
can duplicate mail. Snapshot restore also holds all unfinished jobs.
