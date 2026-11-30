#!/bin/sh
# The Simplex voter model checker (src-tl/drivers/sx_mc.tl; docs/ARCHITECTURE.md,
# Verification, sx_mc): its default suite (tests/sx_mc.run: n=4 with a
# byzantine node; views <= 1 with one drop, one crash, hooks pending and two
# byzantine votes; views <= 2 with a certificate; bounded GST liveness) run
# over the real consensus/simplex.tl, refined per step against
# proto/simplex.tl. The meter is the number of the voter's transitions
# (sx_mc's coverage table) the search exercised and refined; the run must
# exit 0 (no safety, refinement, journal or liveness violation, every SXM_*
# mutant caught, the lint clean). Ratchet: "Consensus model ratchet:
# sxmc_transitions >= N".
set -eu
out=$METER_DIR/sxmc.out
s=$(date +%s)
if ! sh scripts/sx_mc.sh "$TL0C" 1 > "$out" 2>&1; then
    echo "sxmc: the model checker failed: $(tail -n 3 "$out" | tr '\n' ' ' | cut -c1-300)" >&2
    exit 1
fi
l=$(grep '^meter: sxmc ' "$out" | tail -1)
[ -n "$l" ] || { echo "sxmc: no meter line" >&2; exit 1; }
r=$(echo "$l" | sed -n 's/^meter: sxmc transitions \([0-9]*\) of \([0-9]*\) refined, \([0-9]*\) states, \(bound [^,]*\), liveness \([0-9]*\).*/\1 \2 \3 \5 \4/p')
[ -n "$r" ] || { echo "sxmc: unreadable meter line: $l" >&2; exit 1; }
set -- $r
shift 4
echo "meter sxmc_transitions $(echo "$r" | cut -d' ' -f1) transitions of $(echo "$r" | cut -d' ' -f2) refined over $(echo "$r" | cut -d' ' -f3) states, $*, GST liveness within $(echo "$r" | cut -d' ' -f4) rounds ($(( $(date +%s) - s )) s)"
