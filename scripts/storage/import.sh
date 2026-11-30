#!/bin/sh
# Storage scorecard axes "import" and "writeamp" for a state-bloat dump:
# init-from-binary-dump into a fresh datadir (docs/ARCHITECTURE.md, "Storage
# scorecard").
#   scripts/storage/import.sh <impl> <dataset>
#   COLD=1 MEM_CAP=<size> scripts/storage/import.sh ...   (scripts/storage/cold.sh)
# init runs first, unmeasured; then init-from-binary-dump runs in its own
# cgroup. Metrics: wall_s, cpu_s, entries_per_s (dump entries over wall),
# peak_rss_bytes (process tree), cgroup_peak_bytes (RSS + page cache charged),
# device_write_bytes (the datadir's block device, after sync), write_amp
# (device writes over the dump's bytes: what the import writes for each byte
# of state it is given), write_amp_datadir (device writes over the datadir it
# left), proc_write_bytes (the process tree's own write_bytes: the device
# delta also counts any other writer on the host, so on a shared host compare
# the two; write_amp falls back to it when the device is unknown), datadir_bytes, ok (exit 0), oom (the cap's OOM killer fired).
# The datadir stays for disk.sh and startup.sh.
set -eu
. "$(dirname "$0")/lib.sh"; . "$(dirname "$0")/impl.sh"
impl=$1; ds=$2
dd=$(impl_datadir "$impl" "$ds"); bin=$(impl_bin "$impl")
[ "$ds" != mainnet ] || sb_die "import: mainnet has no dump (the import axis is init-from-binary-dump)"
SB_IMPL_VERSION=$(sb_impl_version "$impl" "$bin")
sb_counts "$SD/$ds"
impl_cli "$impl" || { sb_emit import "$impl" "$ds" supported 0 bool; exit 0; }
chain=$(impl_chain "$ds"); dump=$SD/$ds/state_bloat.bin
[ -f "$dump" ] || sb_die "import: no $dump (scripts/storage/setup.sh)"
rm -rf "$dd"; mkdir -p "$dd" "$SD/logs"
log=$SD/logs/import-$impl-$ds-$(date +%s).log
# tempolang's front (a STATE_FILES=disk3 bundle, pack.sh's default) makes a datadir v2
"$bin" init --chain "$chain" --datadir "$dd" > "$log.init" 2>&1 || { cat "$log.init" >&2; sb_die "import: $impl init failed"; }
SB_DIR=$dd sb_run "$log" "$bin" init-from-binary-dump --chain "$chain" --datadir "$dd" "$dump"
ok=1; [ "$SB_STATUS" = 0 ] || ok=0
[ $ok = 1 ] || { echo "storage: import $impl $ds exit $SB_STATUS (log $log):" >&2; tail -5 "$log" >&2; }
size=$(sb_du "$dd")
sb_emit import "$impl" "$ds" ok $ok bool
sb_emit import "$impl" "$ds" oom "$SB_OOM" bool
sb_emit import "$impl" "$ds" wall_s "$(sb_div "$SB_WALL_MS" 1000)" s
sb_emit import "$impl" "$ds" cpu_s "$(sb_div "$SB_CPU_MS" 1000)" s
[ $ok = 1 ] && sb_emit import "$impl" "$ds" entries_per_s "$(sb_div "$ENTRIES" "$(sb_div "$SB_WALL_MS" 1000)" 0)" 1/s
sb_emit import "$impl" "$ds" peak_rss_bytes "$SB_PEAK_RSS" B
sb_emit import "$impl" "$ds" cgroup_peak_bytes "$SB_CG_PEAK" B
sb_emit writeamp "$impl" "$ds" device_write_bytes "$SB_WDEV" B
sb_emit writeamp "$impl" "$ds" cgroup_write_bytes "$SB_WCG" B
sb_emit writeamp "$impl" "$ds" proc_write_bytes "$SB_WPROC" B
w=${SB_WDEV:-$SB_WPROC}
sb_emit writeamp "$impl" "$ds" write_amp "$(sb_div "$w" "$DUMP_BYTES" 2)" x
sb_emit writeamp "$impl" "$ds" write_amp_datadir "$(sb_div "$w" "$size" 2)" x
sb_emit import "$impl" "$ds" datadir_bytes "$size" B
