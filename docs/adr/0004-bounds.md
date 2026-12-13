# 0004 Bounded work and TLS

Accepted. Start with a serial local store. Future sockets use 1–2 Tokio
threads. Acquire connection, global heavy-work permit, class permit and
bounded blocking worker slot in that order. No nested reacquisition or
network waits inside transactions. Refuse overload. Use explicit rustls
AWS-LC provider, TLS 1.2/1.3, hostname verification and fresh protocol
state after STARTTLS. Budget for the native build dependency.
