# 0002 One durable SQLite store

Accepted. Stage privately, then insert immutable 64 KiB chunks, references,
UIDs, logical usage and eventually queue recipients in one immediate
transaction. Acknowledge only after FULL synchronous WAL commit. This costs
WAL writes but removes the split commit of a separate Maildir. Back up with
the SQLite API. Test on the target disk before any deployment.
