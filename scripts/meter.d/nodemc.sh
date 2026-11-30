#!/bin/sh
# Node-level consensus properties model-checked over the real node code
# (src-tl/drivers/node_mc.tl, tests/node_mc/run.sh; docs/ARCHITECTURE.md,
# after sx_mc): P1 certify only for a block this incarnation verified (#119),
# P2 the catch-up run commits only on a passing finalization and refuses only
# failing ones (#192, cons_fuzz part D), P3 every block the journal voted for
# is held after a restart at every crash point (the W3 restart), P4 the F
# line after the durable commit (#159, node/val_fin.tl's node_finalized
# over a block-store seam). The meter is the
# properties checked; the run must pass. The note gives the known findings
# on main that strict mode (parts 4) still fails. Ratchet: "Node consensus
# ratchet: nodemc_properties >= N".
set -eu
out=$METER_DIR/nodemc.out
s=$(date +%s)
if ! sh tests/node_mc/run.sh "$TL0C" > "$out" 2>&1; then
    echo "nodemc: the model check failed: $(grep -m 3 'violated\|failed' "$out" | tr '\n' ' ' | cut -c1-300)" >&2
    exit 1
fi
l=$(grep '^meter: nodemc ' "$out" | tail -1)
r=$(echo "$l" | sed -n 's/^meter: nodemc properties \([0-9]*\) of \([0-9]*\) checked, crash points \([0-9]*\), cases \([0-9]*\).*/\1 \2 \3 \4/p')
[ -n "$r" ] || { echo "nodemc: unreadable meter line: $l" >&2; exit 1; }
set -- $r
known=$(sed -n 's/.* known \([0-9]*\) .*/\1/p' "$out" | tail -1)
echo "meter nodemc_properties $1 properties of $2, $3 crash points, $4 cases, ${known:-0} known findings on main ($(( $(date +%s) - s )) s)"
