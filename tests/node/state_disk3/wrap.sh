#!/usr/bin/env bash
# tests/node/state_disk3/wrap.sh: disk3's counters and ring offsets driven
# past their wrap with small sizes, each against STATE_FILES=full (the
# runs' G, E, R and C lines alike) and its own checks:
#   nonce  the expiring-nonce tables (node/state_disk3_hot.tl) over a ring
#          that wraps as a pre-T11 ring does (the driver's wrap argument;
#          TL_D3H_CAP0 the same smaller capacity), several blocks' marks
#          between two syncs (TL_D3_EVK=4), so the ring comes round between
#          them: every answer the store's (TL_D3H_CHECK=1, exit 75), laps
#          synced whole, no walk that misses the pointer (drift 0).
#   ringidx  ring slots read ahead of the pointer with their index offered,
#          as xe's ring fill reads them (xe/xe_nst_d3.tl xn_ring_rd: the
#          driver's ahead, marks and hint arguments), a block's reads more
#          than a lap of the small ring above, and across the T11 ring's
#          own wrap at 3,000,000 (nonce_dump.py's START: the ring and the
#          pointer placed just below it), with the index offered and
#          without it (the tables' prediction past the feeder's window),
#          the feeder off and on, a 1 MiB budget: every answer the store's
#          and every offered index the slot's (TL_D3H_CHECK=1, exit 75),
#          misses answered at the offered index (hinted), and the canary
#          (the next index offered) caught.
#   r3     r3's bucket records ring (node/state_disk3_r3.tl d3s_bk_keep)
#          made a few records long (TL_D3S_BKR) under the pipelined phase's
#          kept slots: it fills exactly and wraps (bkfull, bkwrap), and every
#          merge checks the records it installs (TL_V2_RECHECK=1).
#   codes  the forked reader's private code area (node/state_disk3_rd.tl):
#          src-tl/tests/d3rs_front.tl's TL_D3RS_T=2 child sets codes over
#          several blocks (more than the area holds in all) and then more
#          codes in one block than it holds: every code set in a block is
#          found until the area is full, which stops the reader (95).
#   hmax   the stager's ring write end (node/state_disk3_stx.tl D3X_HMAX)
#          under the pipelined phase's cuts: it never moves back (d3x_cw
#          halts on one that would, 95).
# Usage: bash tests/node/state_disk3/wrap.sh [nonce|ringidx|r3|codes|hmax ...]
# (default all). SF, S3, DT2: built binaries to reuse (tests/node/state_disk3/run.sh
# passes its own), else built here.
set -euo pipefail
cd "$(dirname "$0")/../../.."
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
SECS=${*:-nonce ringidx r3 codes hmax}
PASS=0
FAIL=0
ok() { echo "ok   $1"; PASS=$((PASS + 1)); }
bad() { echo "FAIL $1"; FAIL=$((FAIL + 1)); }
export TL_D3_R3=0
SF=${SF:-}; S3=${S3:-}; DT2=${DT2:-}
[ -n "$SF" ] || { SF=$W/sf; nice sh tests/node/state_disk/build.sh full "$SF" > /dev/null; }
[ -n "$S3" ] || { S3=$W/s3; nice sh tests/node/state_disk/build.sh disk3 "$S3" > /dev/null; }
[ -n "$DT2" ] || { DT2=$W/dt2; V2=1 nice sh scripts/harness/build-datadir.sh "$DT2" > /dev/null; }
sh src-tl/node/genesis.sh tests/store/vectors/tempo_dev.json - > "$W/g.lines"
P0=0x20c0000000000000000000000000000000000000
P1=0x20c0000000000000000000000000000000000001
FE=0xfeec000000000000000000000000000000000000
python3 -I tests/store/temposb_gen.py "$W/d1.bin" "$P0,$P1,$FE" 1500 --blocks-per-addr 2 --seed 7 --zero-every 7 --dup-every 11
cmp_runs() { # tag full.out disk.out
  if [ "$(grep -c '^[RC] ' "$2" || :)" -gt 0 ] && diff <(grep '^[GERC] ' "$2") <(grep '^[GERC] ' "$3") > "$W/diff"; then
    ok "$1: $(grep -c '^R ' "$2" || :) roots, $(grep -c '^C ' "$2" || :) commits alike"
  else
    bad "$1: full and disk3 differ: $(head -3 "$W/diff" | tr '\n' ' ')"
  fi
}
for sec in $SECS; do
case $sec in
nonce)
  cp "$W/d1.bin" "$W/d2.bin"
  python3 -I tests/node/state_disk3/nonce_dump.py "$W/d2.bin" 400 3
  TL_V2_BUCKET=16 "$DT2" import "$W/h.v2" "$W/d2.bin" < "$W/g.lines" > /dev/null
  # driver arguments: print 1, nonce 1, 400 ring slots, no pipe, kills,
  # stray roots; the pointer wrapping at 64 (41 marks a block)
  NA="1 1 400 0 0 0 64"
  for s in 1 3; do
    fd=0; [ "$s" = 3 ] && fd=1
    cp --sparse=always "$W/h.v2" "$W/i.v2"; rm -f "$W/i.v2.wal"
    rf=0; rh=0
    # shellcheck disable=SC2086
    "$SF" 600 "$s" 0 16 "$W/d2.bin" $NA < "$W/g.lines" > "$W/f.out" || rf=$?
    # shellcheck disable=SC2086
    TL_D3H_CAP0=64 TL_D3_EVK=4 TL_D3H_WAIT=1 TL_D3H_FEED=$fd TL_V3_RT_MIB=1 TL_D3H_CHECK=1 "$S3" 600 "$s" 0 16 "$W/i.v2" $NA < "$W/g.lines" > "$W/h.out" 2>&1 || rh=$?
    nl=$(grep '^state_disk3: nonce ring ' "$W/h.out" | tail -n 1 || :)
    laps=$(echo "$nl" | sed -n 's/.* laps \([0-9]*\) drift \([0-9]*\).*/\1/p')
    drift=$(echo "$nl" | sed -n 's/.* laps \([0-9]*\) drift \([0-9]*\).*/\2/p')
    ar=$(echo "$nl" | sed -n 's/.* answers ring\/seen\/absent \([0-9]*\) .*/\1/p')
    if [ "$rf/$rh" = 0/0 ] && [ "${laps:-0}" -ge 1 ] && [ "${drift:-1}" = 0 ]; then
      cmp_runs "nonce wrap seed $s (feeder $fd: ring of 64 came round $laps times between syncs, $ar ring answers)" "$W/f.out" "$W/h.out"
    else bad "nonce wrap seed $s: exit full=$rf disk3=$rh laps=${laps:-} drift=${drift:-}: $(grep -m1 'nonce answer differs\|hinted\|feeder differs' "$W/h.out" || :) $nl"; fi
  done ;;
ringidx)
  # runs: tag dump store "driver arguments" seed env...; driver arguments:
  # print 1, nonce 1, 400 ring slots, no pipe, kills, stray roots, then
  # wrap, ahead, marks, hint
  [ -f "$W/h.v2" ] || {
    cp "$W/d1.bin" "$W/d2.bin"
    python3 -I tests/node/state_disk3/nonce_dump.py "$W/d2.bin" 400 3
    TL_V2_BUCKET=16 "$DT2" import "$W/h.v2" "$W/d2.bin" < "$W/g.lines" > /dev/null
  }
  cp "$W/d1.bin" "$W/d3.bin"
  python3 -I tests/node/state_disk3/nonce_dump.py "$W/d3.bin" 400 4 1 2999800
  TL_V2_BUCKET=16 "$DT2" import "$W/t.v2" "$W/d3.bin" < "$W/g.lines" > /dev/null
  ri_run() {
    local t=$1 d=$2 v=$3 a=$4 s=$5; shift 5
    cp --sparse=always "$v" "$W/i.v2"; rm -f "$W/i.v2.wal"
    rf=0; rh=0
    # shellcheck disable=SC2086
    "$SF" 600 "$s" 0 16 "$d" $a < "$W/g.lines" > "$W/f.out" || rf=$?
    # shellcheck disable=SC2086
    env TL_D3H_WAIT=1 TL_V3_RT_MIB=1 TL_D3H_CHECK=1 "$@" "$S3" 600 "$s" 0 16 "$W/i.v2" $a < "$W/g.lines" > "$W/h.out" 2>&1 || rh=$?
    nl=$(grep '^state_disk3: nonce ring ' "$W/h.out" | tail -n 1 || :)
    nw=$(sed -n 's/^N //p' "$W/h.out")
    hn=$(echo "$nl" | sed -n 's/.* hinted \([0-9]*\).*/\1/p')
    ar=$(echo "$nl" | sed -n 's/.* answers ring\/seen\/absent \([0-9]*\) .*/\1/p')
    case $a in *" 2") want="${ar:-0} -ge 1 -a ${hn:-1} -eq 0";; *) want="${hn:-0} -ge 1";; esac
    # the reads went past the ring's last index (to ring[0])
    want="$want -a ${nw:-0} -ge 1"
    # shellcheck disable=SC2086
    if [ "$rf/$rh" = 0/0 ] && [ $want ]; then cmp_runs "ringidx $t seed $s ($ar ring answers, $hn at the offered index, $nw reads past the last index)" "$W/f.out" "$W/h.out"
    else bad "ringidx $t seed $s: exit full=$rf disk3=$rh wrapped=${nw:-} hinted=${hn:-} ring=${ar:-}: $(grep -m1 'nonce answer differs\|ring hint differs\|hinted key\|feeder differs' "$W/h.out" || :) $nl"; fi
  }
  # a ring of 64 wrapping as a pre-T11 one (41 marks a block, 81 slots read
  # from the pointer: more than a lap), several blocks between syncs
  ri_run "ring of 64, index offered, feeder off" "$W/d2.bin" "$W/h.v2" "1 1 400 0 0 0 64 40 0 0" 1 TL_D3H_CAP0=64 TL_D3_EVK=4 TL_D3H_FEED=0
  ri_run "ring of 64, index offered, feeder on" "$W/d2.bin" "$W/h.v2" "1 1 400 0 0 0 64 40 0 0" 3 TL_D3H_CAP0=64 TL_D3_EVK=4 TL_D3H_FEED=1
  # the T11 ring across 3,000,000: 40 marks a block and 60 slots past them,
  # the pointer from 2,999,800 past the wrap in the sixth block
  ri_run "across 3,000,000, index offered, feeder on" "$W/d3.bin" "$W/t.v2" "1 1 400 0 0 0 3000000 60 40 0" 1 TL_D3H_FEED=1
  ri_run "across 3,000,000, index offered, feeder off" "$W/d3.bin" "$W/t.v2" "1 1 400 0 0 0 3000000 60 40 0" 2 TL_D3H_FEED=0
  ri_run "across 3,000,000, no index, feeder on" "$W/d3.bin" "$W/t.v2" "1 1 400 0 0 0 3000000 60 40 2" 3 TL_D3H_FEED=1
  # the canary: the next index offered with each slot
  cp --sparse=always "$W/t.v2" "$W/i.v2"; rm -f "$W/i.v2.wal"
  rh=0
  TL_D3H_WAIT=1 TL_V3_RT_MIB=1 TL_D3H_CHECK=1 TL_D3H_FEED=0 "$S3" 600 1 0 16 "$W/i.v2" 1 1 400 0 0 0 3000000 60 40 1 < "$W/g.lines" > "$W/h.out" 2>&1 || rh=$?
  if [ "$rh" = 75 ] && grep -q '^state_disk3: ring hint differs' "$W/h.out"; then ok "ringidx canary (the next index offered) caught: $(grep -m1 '^state_disk3: ring hint differs' "$W/h.out")"
  else bad "ringidx canary (the next index offered) not caught: exit $rh $(grep -m1 'nonce answer differs' "$W/h.out" || :)"; fi ;;
r3)
  [ -f "$W/a.v2" ] || TL_V2_PREIMAGES=1 TL_V2_BUCKET=16 "$DT2" import "$W/a.v2" "$W/d1.bin" < "$W/g.lines" > /dev/null
  # the placement against a model of the kept chain (src-tl/tests/
  # d3rs_front.tl TL_D3S_BKT): rings filled exactly and wrapped, no overlap
  cp --sparse=always "$W/a.v2" "$W/q.v2"; rm -f "$W/q.v2.wal"
  rq=0
  TL_D3S_BKT=300000 "$S3" 5 1 0 16 "$W/q.v2" 1 < "$W/g.lines" > "$W/q.out" 2>&1 || rq=$?
  l=$(grep '^state_disk3: r3 kept ring keeps' "$W/q.out" || :)
  full=$(echo "$l" | sed -n 's/.* full \([0-9]*\) wrapped \([0-9]*\) .*/\1/p')
  wr=$(echo "$l" | sed -n 's/.* full \([0-9]*\) wrapped \([0-9]*\) .*/\2/p')
  if [ "$rq" = 0 ] && [ "${full:-0}" -ge 1 ] && [ "${wr:-0}" -ge 1 ]; then ok "r3 kept ring placement: ${l#state_disk3: r3 kept ring }, no record over a live one"
  else bad "r3 kept ring placement: exit $rq: $(grep -m1 'kept ring' "$W/q.out" || :)"; fi
  # and the pipelined phase over a ring of 4 records, every merge checking
  # the records it installs
  PA="1 0 0 1 0 3"
  # shellcheck disable=SC2086
  "$SF" 300 2 0 16 "$W/d1.bin" $PA < "$W/g.lines" > "$W/pf.out" || :
  cp --sparse=always "$W/a.v2" "$W/p.v2"; rm -f "$W/p.v2.wal"
  rp=0
  # shellcheck disable=SC2086
  TL_PIPE=1 TL_D3_R3=1 TL_D3_R3_W=1 TL_D3_MERGE_K=1 TL_V2_RECHECK=1 TL_D3S_BKR=4 "$S3" 300 2 0 16 "$W/p.v2" $PA < "$W/g.lines" > "$W/pd.out" 2>&1 || rp=$?
  if [ "$rp" = 0 ]; then cmp_runs "r3 kept ring of 4 records, pipelined ($(grep '^r3 ' "$W/pd.out" | tail -1 | tr ' ' '\n' | grep -E '^(kept|bkrec|bkwrap|bkfull)=' | tr '\n' ' ' || :))" "$W/pf.out" "$W/pd.out"
  else bad "r3 kept ring of 4 records, pipelined: exit $rp: $(grep -m1 'state_disk3' "$W/pd.out" || :)"; fi ;;
codes)
  [ -f "$W/a.v2" ] || TL_V2_PREIMAGES=1 TL_V2_BUCKET=16 "$DT2" import "$W/a.v2" "$W/d1.bin" < "$W/g.lines" > /dev/null
  cp --sparse=always "$W/a.v2" "$W/c.v2"; rm -f "$W/c.v2.wal"
  rc=0
  TL_SPLITVAL=1 TL_D3RS_T=2 "$S3" 60 1 0 16 "$W/c.v2" 1 < "$W/g.lines" > "$W/c.out" 2>&1 || rc=$?
  # the reader is a child: its lines, once it is gone
  t=0; while pgrep -f "$W/c.v2" > /dev/null && [ $t -lt 600 ]; do sleep 0.1; t=$((t + 1)); done
  if [ "$rc" = 0 ] && grep -q '^state_disk3: rd codes kept 9000$' "$W/c.out" && grep -q '^state_disk3: rd codes full$' "$W/c.out" && ! grep -q 'rd codes dropped\|rd codes past full' "$W/c.out"; then
    ok "forked reader's codes: 9,000 over three blocks each found, a block past the area's 4,096 stops it"
  else bad "forked reader's codes: exit $rc: $(grep 'rd codes' "$W/c.out" | tr '\n' ' ' || :)"; fi ;;
hmax)
  [ -f "$W/a.v2" ] || TL_V2_PREIMAGES=1 TL_V2_BUCKET=16 "$DT2" import "$W/a.v2" "$W/d1.bin" < "$W/g.lines" > /dev/null
  # the stager's write end under the pipelined phase's cuts (popped kept
  # entries move the head back): it only grows (node/state_disk3_stx.tl
  # d3x_pub_end; d3x_cw halts, 95, on one that would move back)
  PA="1 0 0 1 0 3"
  # shellcheck disable=SC2086
  "$SF" 300 1 0 16 "$W/d1.bin" $PA < "$W/g.lines" > "$W/pf.out" || :
  cp --sparse=always "$W/a.v2" "$W/x.v2"; rm -f "$W/x.v2.wal"
  rx=0
  # shellcheck disable=SC2086
  TL_PIPE=1 TL_D3_R3=1 TL_D3_R3_W=2 TL_D3_STX=1 "$S3" 300 1 0 16 "$W/x.v2" $PA < "$W/g.lines" > "$W/x.out" 2>&1 || rx=$?
  cut=$(grep '^stx ' "$W/x.out" | tail -1 | tr ' ' '\n' | sed -n 's/^cut=//p' || :)
  if [ "$rx" = 0 ] && [ "${cut:-0}" -ge 1 ]; then cmp_runs "stager write end over $cut cut entries" "$W/pf.out" "$W/x.out"
  else bad "stager write end: exit $rx cut=${cut:-}: $(grep -m1 'state_disk3' "$W/x.out" || :)"; fi ;;
*) echo "wrap.sh: no section $sec" >&2; exit 2 ;;
esac
done
echo "state_disk3 wrap: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
