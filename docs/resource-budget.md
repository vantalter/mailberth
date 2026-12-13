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
