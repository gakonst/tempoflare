#!/bin/sh
# Datadir v2's crash points enumerated (store/drivers/v2_dst.tl mode E,
# tests/store/crashmc.sh; docs/DISK_NODE.md "Crash points, enumerated"):
# every disk op of the default workload on the plain, the given-root
# (disk3) and the kept-layer (disk3's commit path) paths, each pending write lost, whole or torn at every sector,
# recovered in a fresh process and checked against the committed prefix.
# The meter is the crash points checked; the run must pass (exit 0).
# Ratchet: "Crash points ratchet: crashmc_points >= N".
set -eu
out=$METER_DIR/crashmc.out
s=$(date +%s)
rc=0
TL0C=$TL0C sh tests/store/crashmc.sh > "$out" 2>&1 || rc=$?
if [ "$rc" != 0 ]; then
    # The FAIL lines when the enumerator printed any, else its exit status
    # and last lines (a lane killed or a run cut short prints no FAIL).
    why=$(grep -m 3 'FAIL' "$out" | tr '\n' ' ' | cut -c1-300 || :)
    [ -n "$why" ] || why="exit $rc, no FAIL line; last lines: $(tail -n 3 "$out" | tr '\n' ' ' | cut -c1-300)"
    echo "crashmc: the enumerator failed: $why" >&2
    exit 1
fi
l=$(grep '^meter: crashmc ' "$out" | tail -1)
r=$(echo "$l" | sed -n 's/^meter: crashmc points \([0-9]*\) of \([0-9]*\) checked (exhaustive \([0-9]*\), sampled \([0-9]*\)), outcomes \([0-9]*\), recoveries \([0-9]*\), \(P<=[0-9]*\).*/\1 \2 \3 \4 \5 \6 \7/p')
[ -n "$r" ] || { echo "crashmc: unreadable meter line: $l" >&2; exit 1; }
set -- $r
[ "$1" = "$2" ] || { echo "crashmc: $1 of $2 crash points checked" >&2; exit 1; }
echo "meter crashmc_points $1 points of $2 crash points, $3 exhaustive ($7) and $4 sampled, $5 outcomes, $6 recoveries ($(( $(date +%s) - s )) s)"
