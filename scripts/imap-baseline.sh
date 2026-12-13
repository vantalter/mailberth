#!/bin/sh
set -eu
uname -srm
rustc -V
cargo test --locked --release --lib --no-run --message-format=json | python3 -c '
import json, os, subprocess, sys, time
binaries = [item["executable"] for item in map(json.loads, sys.stdin)
            if item.get("executable") and item.get("profile", {}).get("test")]
assert len(binaries) == 1
for case in ("two_sessions_idle_uid_move_and_expunge", "independent_python_client"):
    start = time.monotonic()
    result = subprocess.Popen([binaries[0], "--exact", "imap::tests::" + case])
    _, status, usage = os.wait4(result.pid, 0)
    result.returncode = os.waitstatus_to_exitcode(status)
    if result.returncode:
        sys.exit(result.returncode)
    mib = usage.ru_maxrss / (1024**2 if sys.platform == "darwin" else 1024)
    print(f"{case} peak RSS {mib:.2f} MiB, elapsed {time.monotonic()-start:.3f} seconds", flush=True)
'
