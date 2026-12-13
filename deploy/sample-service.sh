#!/bin/sh
# Read-only Linux cgroup v2 sample. Run as the service UID.
set -eu
unit=minimaild.service
pid=$(systemctl show -p MainPID --value "$unit")
[ "$pid" -gt 0 ] || exit 1
cg=/sys/fs/cgroup$(systemctl show -p ControlGroup --value "$unit")
date -u +%FT%TZ
systemctl show "$unit" -p MainPID -p NRestarts -p MemoryCurrent -p MemoryPeak -p CPUUsageNSec -p TasksCurrent
awk '/^(Rss|Pss):/' "/proc/$pid/smaps_rollup"
printf 'OpenFDs='
find "/proc/$pid/fd" -mindepth 1 -maxdepth 1 -type l | wc -l
cat "$cg/memory.events"
cat "$cg/cpu.stat"
test ! -e "$cg/io.stat" || cat "$cg/io.stat"
/usr/local/bin/minimaild status --json
