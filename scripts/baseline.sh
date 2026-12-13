#!/bin/sh
set -eu
uname -srm
rustc -Vv
cargo build --locked --release --example baseline
for workload in sqlite tls auth; do
    python3 - "${CARGO_TARGET_DIR:-target}/release/examples/baseline" "$workload" <<'PY'
import resource, subprocess, sys
subprocess.run(sys.argv[1:], check=True)
usage = resource.getrusage(resource.RUSAGE_CHILDREN)
rss = usage.ru_maxrss / (1024**2 if sys.platform == "darwin" else 1024)
print(f"peak RSS {rss:.2f} MiB, CPU {usage.ru_utime + usage.ru_stime:.4f} s")
PY
done
