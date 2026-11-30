#!/bin/sh
# Datadir v2's WAL ring guard (src-tl/store/v2_wal.tl v2b_log): a record is
# refused when it would reach the live records, and what was acknowledged
# survives a power loss and the WAL's recovery. store/drivers/v2_ring.tl
# over simdisk, a 1 MiB ring, one process per scenario: records that wrap to
# 0 with the ring wrapped or not, at low water 0, with nothing live, and
# records that end at the low water exactly, each refused at its block and
# no other (scenarios 1-6); then 80 blocks of 16-208 KiB records through
# many wraps and in-line merges, none refused (7). Every placed record must
# miss the records not merged yet, and the reopen after a power loss must be
# at the last acknowledged block with every slot as the model has it.
# Usage: sh tests/store/v2_ring.sh
set -u
cd "$(dirname "$0")/../.."
TLC=${TLC:-tests/store/tlc}
T=${TMPDIR:-/tmp}/tl-store-v2ring.$$
mkdir -p "$T"
trap 'rm -rf "$T"' EXIT
S=src-tl/store
"$TLC" build0 src-tl/rt.tl src-tl/lib/layout.tl src-tl/crypto/keccak.tl src-tl/crypto/keccak_f.tl src-tl/rlp.tl $S/mpt.tl $S/lines.tl $S/kv_rng.tl $S/simdisk.tl $S/mpt_mem.tl $S/pages.tl $S/v2_index.tl $S/v2.tl $S/v2_root.tl $S/v2_delta.tl $S/v2_wal.tl $S/v2_merge.tl $S/v2_sim.tl $S/v2_wal_sim.tl $S/drivers/v2_ring.tl -o "$T/v2_ring" >/dev/null || { echo "v2_ring build FAILED"; exit 1; }
fail=0
for s in 1 2 3 4 5 6 7 8; do
    out=$("$T/v2_ring" $s 2>&1); rc=$?
    echo "$out" | grep -v '^v2_ring scenarios='
    case "$out" in
        *"v2_ring scenarios=1 fail=0") [ $rc -eq 0 ] || { echo "v2_ring FAIL scenario $s rc=$rc"; fail=1; } ;;
        *) echo "v2_ring FAIL scenario $s rc=$rc: $(echo "$out" | tail -n 1)"; fail=1 ;;
    esac
done
[ $fail -eq 0 ] && echo "v2_ring PASS"
exit $fail
