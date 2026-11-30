#!/usr/bin/env bash
# tests/node/state_disk3/xe_nst.sh: xe's node-state journal accessors
# (xn_jn, xn_jmark, xn_jent: what TL_XE=3's arena invalidation reads) over
# STATE_FILES=full (src-tl/xe/xe_nst.tl, store/state.tl's undo journal) and
# disk3 (src-tl/xe/xe_nst_d3.tl, store/v3_rt.tl's journal of the open
# block): drivers/xe_nst_j.tl's blocks of writes, checkpoints and reverts on
# the same store, every key a block still changes listed from the mark on
# in both modes, every block root alike, and the canary (the last journal
# entry ignored) caught in both.
# Usage: bash tests/node/state_disk3/xe_nst.sh [seeds (default 3)] [blocks (default 300)]
set -euo pipefail
cd "$(dirname "$0")/../../.."
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
SEEDS=${1:-3}
BLOCKS=${2:-300}
PASS=0
FAIL=0
ok() { echo "ok   $1"; PASS=$((PASS + 1)); }
bad() { echo "FAIL $1"; FAIL=$((FAIL + 1)); }
DRV=src-tl/drivers/xe_nst_j.tl
# each build step must succeed and leave its output, or the test stops here
# with the step's name (never a "roots differ" from a binary that is missing)
step() { # step <name> <output> <command...>
  local n=$1 o=$2; shift 2
  if ! "$@" > "$W/step.log" 2>&1 || [ ! -s "$o" ]; then
    echo "FAIL build failed: $n"; tail -n 5 "$W/step.log"; echo "xe_nst journal: 0 passed, 1 failed"; exit 1
  fi
}
step "the full-mode driver (tests/node/state_disk/build.sh full)" "$W/jf" env DRIVER=$DRV XSHIM="src-tl/xe/xe_nst_c.tl src-tl/xe/xe_nst.tl" nice sh tests/node/state_disk/build.sh full "$W/jf"
step "the disk3 driver (tests/node/state_disk/build.sh disk3)" "$W/j3" env DRIVER=$DRV XSHIM="src-tl/xe/xe_nst_c.tl src-tl/xe/xe_nst_d3.tl src-tl/tests/xnj_d3.tl" nice sh tests/node/state_disk/build.sh disk3 "$W/j3"
step "the datadir v2 tool (scripts/harness/build-datadir.sh)" "$W/dt2" env V2=1 nice sh scripts/harness/build-datadir.sh "$W/dt2"
step "the genesis lines (src-tl/node/genesis.sh)" "$W/g.lines" sh -c 'sh src-tl/node/genesis.sh tests/store/vectors/tempo_dev.json - > "$1"' _ "$W/g.lines"
P0=0x20c0000000000000000000000000000000000000
P1=0x20c0000000000000000000000000000000000001
FE=0xfeec000000000000000000000000000000000000
step "the dump (tests/store/temposb_gen.py)" "$W/d1.bin" python3 -I tests/store/temposb_gen.py "$W/d1.bin" "$P0,$P1,$FE" 1500 --blocks-per-addr 2 --seed 7 --zero-every 7 --dup-every 11
step "the datadir v2 import" "$W/a.v2" env TL_V2_PREIMAGES=1 TL_V2_BUCKET=16 "$W/dt2" import "$W/a.v2" "$W/d1.bin" < "$W/g.lines"
d3run() { # out seed [canary]
  cp --sparse=always "$W/a.v2" "$W/p.v2"; rm -f "$W/p.v2.wal"
  TL_D3_R3=1 "$W/j3" "$BLOCKS" "$2" "$W/p.v2" ${3:-} < "$W/g.lines" > "$1" 2> "$1.err"
}
for s in $(seq 1 "$SEEDS"); do
  rf=0; "$W/jf" "$BLOCKS" "$s" "$W/d1.bin" < "$W/g.lines" > "$W/f.out" || rf=$?
  rd=0; d3run "$W/d.out" "$s" || rd=$?
  t="seed $s"
  [ "$rf" = 0 ] && ok "$t full: $(tail -1 "$W/f.out")" || bad "$t full: exit $rf: $(tail -1 "$W/f.out")"
  [ "$rd" = 0 ] && ok "$t disk3: $(tail -1 "$W/d.out")" || bad "$t disk3: exit $rd: $(tail -1 "$W/d.out") $(tail -1 "$W/d.out.err")"
  # roots compared only when both runs ran through (an exit is its own FAIL above)
  if [ "$rf" != 0 ] || [ "$rd" != 0 ]; then bad "$t: roots not compared (a run stopped)"
  elif [ "$(grep -c '^R ' "$W/f.out")" = "$BLOCKS" ] && diff <(grep '^R ' "$W/f.out") <(grep '^R ' "$W/d.out") > /dev/null; then ok "$t: $BLOCKS roots alike"
  else bad "$t: roots differ"; fi
done
rf=0; "$W/jf" "$BLOCKS" 1 "$W/d1.bin" 1 < "$W/g.lines" > "$W/f.out" || rf=$?
rd=0; d3run "$W/d.out" 1 1 || rd=$?
[ "$rf" = 1 ] && ok "canary caught (full)" || bad "canary not caught (full): exit $rf"
[ "$rd" = 1 ] && ok "canary caught (disk3)" || bad "canary not caught (disk3): exit $rd"
echo "xe_nst journal: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
