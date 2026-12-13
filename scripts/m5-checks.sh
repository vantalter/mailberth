#!/bin/sh
# Execute release-mode tests in separate processes for per-case RSS and CPU.
set -eu
uname -srm
rustc -V
export MINIMAIL_LOAD=1 MINIMAIL_CASES=${MINIMAIL_CASES:-4096}
cargo test --locked --release --lib --no-run --message-format=json | python3 -c '
import json, os, subprocess, sys, time
binaries = [item["executable"] for item in map(json.loads, sys.stdin)
            if item.get("executable") and item.get("profile", {}).get("test")]
assert len(binaries) == 1
print("mutation iterations per test",os.environ["MINIMAIL_CASES"],flush=True)
for case in ("load_idle_search_and_append", "fuzz_smoke", "recovery_drill", "kill_"):
    args = [binaries[0], case, "--test-threads=1"]
    tests = subprocess.check_output(args + ["--list"], text=True)
    if ": test" not in tests:
        sys.exit("missing test for " + case)
    start = time.monotonic()
    result = subprocess.Popen(args + ["--nocapture"])
    _, status, usage = os.wait4(result.pid, 0)
    result.returncode = os.waitstatus_to_exitcode(status)
    if result.returncode:
        sys.exit(result.returncode)
    mib = usage.ru_maxrss / (1024**2 if sys.platform == "darwin" else 1024)
    print(f"{case} peak RSS {mib:.2f} MiB, CPU {usage.ru_utime+usage.ru_stime:.3f}s, elapsed {time.monotonic()-start:.3f}s", flush=True)
'
