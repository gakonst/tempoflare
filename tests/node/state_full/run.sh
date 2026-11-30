#!/bin/sh
# Stateful node checks: src-tl/node/state_full.tl (full state from genesis
# over tl-store's state.tl, sources.sh STATE_FILES=full).
# usage: tests/node/state_full/run.sh <tlc> [blocks.txt]   (from the repository root)
#  1. drivers/node_state_full.tl over each genesis vector (presto, moderato):
#     the alloc's root through prestate_* (incremental = state_root_full),
#     500 seeded overlay steps (state_root_full every 50th), the stacked-block round
#     and one block of 1048576 writes (past tl-store's old journal cap of
#     524288 records, exit 82, which a devnet at 400 tx/s reached) sealed,
#     reopened and committed; 0 mismatches.
#     Canaries 1 (a sealed overlay loses a record) and 2 (a drop leaves
#     the dropped writes applied) must each be caught as a mismatch (an M line; the run may then trap
#     on the corrupted state).
#     The deferred root (store/state_r3.tl sr3_post / sr3_take), the same
#     driver's defer mode with TL_FULL_R3=1 at 2 and 4 workers, inline, with
#     TL_FULL_R3_MAXMB=1 (restarts for the memory cap) and with r3 off
#     (presto; moderato at 2 workers, 100 steps): each
#     sealed block's root posted, written past and taken, the aborted
#     blocks' mid-block streams, and a pipeline of stacked blocks, each one's
#     writes before the previous one's take, with dropped posted blocks,
#     commits and tries catch-ups; every root against state_root_full, 0
#     mismatches. Canaries 3 (a take that returns the previous root), 4 (an
#     undo of records r3 took mid-block whose marks a reposition drops: no
#     st_tgen bump in sr3_early) and 5 (a take that passes N's root off as
#     the tables' after N + 1's writes) are mutants of store/state_r3.tl
#     that must each be caught on presto (an M line, or exit 76: the
#     tries' root differs from r3's).
#     The wrap run (the driver's argument 6): 640 blocks, keys hot in one
#     block (r3's mid-block stream between their two writes) and written
#     again 255, 256, 257, 511 and 512 blocks later, every root posted,
#     taken after the next block's first writes and against
#     state_root_full, at 2 and 4 workers and inline; canary 6 (a mutant
#     of store/r3.tl: a leaf's count goes on from its 8-bit close number
#     alone) must be caught at block 259.
#     drivers/node_state_cc_full.tl: TIP-1108 config commitments in the
#     account leaves (roots against alloy-trie's, incremental and
#     state_root_full), the journal and overlay switches.
#  2. drivers/node_import.tl built with STATE_FILES=full over
#     presto_genesis: no prestate or witness lines are used after block 0,
#     every block's parent root (block 1: the genesis root) must match the
#     state (unavailable state=0). With [blocks.txt] (genesis.sh lines then
#     fetch.sh lines of blocks 1..N, no PRE) it imports that range too and
#     prints its summary and wall time, and the voter's.
# Exits 1 on any failure.
set -eu
TLC=$1
S=src-tl
D=tests/node
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
export STATE_FILES=full
# with the r3 engine linked (store/state_r3.tl; on at run time unless TL_FULL_R3=0)
export FULL_R3=${FULL_R3:-1}
. "$S/node/sources.sh" > /dev/null
T=${STORE_DIR:-$S/store}
if [ -f "$T/keccak.tl" ]; then K="$T/keccak.tl"; else K="$S/crypto/keccak.tl $S/crypto/keccak_f.tl"; fi
# The state driver links no exec seam: sources.sh's generated sf_exec.tl
# becomes a no-op there.
echo 'fn sf_exec_full() -> u64 { return 0; }' > "$OUT/sf_exec.tl"
# node/iface.tl's if_nohist, which node/state_full.tl reads (f60d20c9): this build links no iface.tl
echo 'var if_nohist: u64;' >> "$OUT/sf_exec.tl"
# and its if_root_here, which node/state_full.tl sets (TL_FULL_R3)
echo 'var if_root_here: u64;' >> "$OUT/sf_exec.tl"
# store/state_r3.tl's r3 (in $ST) needs the JIT keccak
K="$K $S/crypto/jit_map.tl $S/crypto/x86_jit.tl $S/crypto/keccak_jit.tl $JITCK"
# (with FULL_R3=1, sources.sh puts store/mpt.tl in $ST; it is linked below)
# (the driver sets sf_canary: src-tl/tests/sf_canary.tl in place of the
# node's no-op seam)
SF=$(echo " $ST " | sed "s| $S/node/state_full_canary_none.tl | $S/tests/sf_canary.tl |; s| $S/node/state_full.tl | |; s| $T/mpt.tl | |; s| [^ ]*/sf_exec.tl | $OUT/sf_exec.tl |")
"$TLC" build0 $S/rt.tl $S/node/hex.tl $S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/vectors.tl $K $T/mpt.tl $T/state_root.tl $SF \
  $S/node/state_full.tl $S/node/state_api.tl $S/sys.tl $S/drivers/node_state_full.tl -o "$OUT/sf" > /dev/null
fail=0
"$TLC" build0 $S/rt.tl $S/node/hex.tl $S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $K $T/mpt.tl $T/state_root.tl $SF \
  $S/node/state_full.tl $S/node/state_api.tl $S/drivers/node_state_cc_full.tl -o "$OUT/cc" > /dev/null
"$OUT/cc" < /dev/null || fail=1
for v in presto_genesis moderato_genesis; do
  gzip -dc $D/vectors/$v.txt.gz > "$OUT/$v.txt"
  if "$OUT/sf" 500 1 0 50 < "$OUT/$v.txt" > "$OUT/log"; then :; else fail=1; fi
  sed "s|^|$v: |" "$OUT/log"
  for c in 1 2; do
    "$OUT/sf" 500 1 $c 50 < "$OUT/$v.txt" > "$OUT/clog" || true
    if grep -q "^M " "$OUT/clog"; then echo "$v: canary $c caught"; else echo "$v: canary $c NOT caught"; fail=1; fi
  done
  # the deferred root (moderato's 17,091 genesis slots make each
  # state_root_full ~15 ms: 100 steps and one setting there)
  cfgs='TL_FULL_R3=1|TL_FULL_R3=1 TL_FULL_R3_W=4|TL_FULL_R3=1 TL_FULL_R3_W=0|TL_FULL_R3=1 TL_FULL_R3_MAXMB=1|TL_FULL_R3=0'
  n=500
  if [ $v = moderato_genesis ]; then cfgs='TL_FULL_R3=1'; n=100; fi
  oifs=$IFS; IFS='|'
  for cfg in $cfgs; do
    IFS=$oifs
    if env $cfg "$OUT/sf" $n 2 0 50 1 < "$OUT/$v.txt" > "$OUT/dlog"; then :; else fail=1; echo "$v defer $cfg: exit $?"; fi
    grep '^state_full defer' "$OUT/dlog" | sed "s|^|$v $cfg: |"
    grep -q 'mismatches=0 ' "$OUT/dlog" || { echo "$v defer $cfg: mismatches"; fail=1; }
    case $cfg in TL_FULL_R3=1*) grep -q 'r3_posted=[1-9]' "$OUT/dlog" || { echo "$v defer $cfg: no root posted"; fail=1; } ;; esac
  done
done
# The inline engine across the tries' catch-ups (sr3_mm_cur: a split or
# collapse at a storage trie's top gives it another root node, which
# xe/xe_r3p_mem.tl reads from the account record at each question): seeds
# 4, 5 and 6 failed (mismatches and exit 76, or the provider's halt) while
# it walked from the root nodes its index copied at its build.
for seed in 4 5 6; do
  rc=0
  TL_FULL_R3=1 TL_FULL_R3_W=0 "$OUT/sf" 500 $seed 0 50 1 < "$OUT/presto_genesis.txt" > "$OUT/dlog" 2>&1 || rc=$?
  grep '^state_full defer' "$OUT/dlog" | sed "s|^|presto_genesis inline seed $seed: |"
  if [ $rc = 0 ] && grep -q 'mismatches=0 ' "$OUT/dlog" && grep -q ' tries=[1-9]' "$OUT/dlog"; then :; else
    echo "presto_genesis inline seed $seed: exit $rc, $(grep -v '^state_full' "$OUT/dlog" | head -n 3 | tr '\n' ' ')"; fail=1
  fi
done
# the deferred root's canaries: mutants of store/state_r3.tl
SR3="$T/state_r3.tl"
mutant() {
  perl -0pe "$2" "$SR3" > "$OUT/m$1/state_r3.tl"
  if cmp -s "$SR3" "$OUT/m$1/state_r3.tl"; then echo "canary $1: mutant not applied"; fail=1; return; fi
  MSF=$(echo " $SF " | sed "s| $SR3 | $OUT/m$1/state_r3.tl |")
  "$TLC" build0 $S/rt.tl $S/node/hex.tl $S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/vectors.tl $K $T/mpt.tl $T/state_root.tl $MSF \
    $S/node/state_full.tl $S/node/state_api.tl $S/sys.tl $S/drivers/node_state_full.tl -o "$OUT/m$1/sf" > /dev/null || { echo "canary $1: build failed"; fail=1; return; }
  rc=0
  TL_FULL_R3=1 "$OUT/m$1/sf" 500 2 0 50 1 < "$OUT/presto_genesis.txt" > "$OUT/m$1/log" 2>&1 || rc=$?
  if grep -q "^M " "$OUT/m$1/log" || [ $rc = 76 ]; then echo "presto_genesis: canary $1 caught"; else echo "presto_genesis: canary $1 NOT caught"; fail=1; fi
}
mkdir -p "$OUT/m3" "$OUT/m4" "$OUT/m5"
mutant 3 's/(return sr3_fail\(R3Err\.Seq\);\n    \}\n)    if sr3_wait\(\) == 1 \{\n        sr3_cap\(\);\n    \}\n/$1/'
mutant 4 's/(    sr3_stream1\(1\);\n(    \/\/[^\n]*\n)*)    st_tgen = wadd\(st_tgen, 1\);\n/$1/'
mutant 5 's/    if st_root_ok == 2 \{\n        st_cp32\(bufaddr\(st_rootb\)/    if st_root_ok != 1 {\n        st_cp32(bufaddr(st_rootb)/'
# r3's leaf close numbers coming round (the driver's wrap run, argument 6:
# keys hot in one block, written twice with r3's mid-block stream between,
# then again 255, 256, 257, 511 and 512 blocks later; 640 blocks, each
# root posted, taken after the next block's first writes and checked
# against state_root_full, no r3 restart): at 2 and 4 workers (hash-ahead
# every 3 writes) and inline (no mid-block stream there, so no key is hot).
# Canary 6, a mutant of store/r3.tl (store/r3.tl canary 22: a leaf's count
# goes on from its 8-bit close number alone, the rule before R3_H_HL), must
# fail from the take of block 259 on (a group written again 256 blocks
# after its hot block) at 2 workers.
for cfg in 'TL_FULL_R3=1' 'TL_FULL_R3=1 TL_FULL_R3_W=4 TL_FULL_R3_FLUSH=3' 'TL_FULL_R3=1 TL_FULL_R3_W=0'; do
  rc=0
  env $cfg "$OUT/sf" 0 2 0 0 1 640 < "$OUT/presto_genesis.txt" > "$OUT/wlog" 2>&1 || rc=$?
  grep '^state_full wrap' "$OUT/wlog" | sed "s|^|presto_genesis $cfg: |"
  grep -q '^state_full wrap blocks=640 hot=26 gap=16 takes=640 mismatches=0 r3_starts=0$' "$OUT/wlog" && [ $rc = 0 ] || { echo "presto_genesis wrap $cfg: exit $rc, $(grep -v '^state_full: r3' "$OUT/wlog" | head -n 3 | tr '\n' ' ')"; fail=1; }
done
mkdir -p "$OUT/m6"
perl -0pe 's/r3_canary == 22\)/1 == 1)/g' "$T/r3.tl" > "$OUT/m6/r3.tl"
if [ "$(grep -c '|| 1 == 1)' "$OUT/m6/r3.tl")" != 2 ]; then echo "canary 6: mutant not applied"; fail=1; else
  MSF=$(echo " $SF " | sed "s| $T/r3.tl | $OUT/m6/r3.tl |")
  if "$TLC" build0 $S/rt.tl $S/node/hex.tl $S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/vectors.tl $K $T/mpt.tl $T/state_root.tl $MSF \
    $S/node/state_full.tl $S/node/state_api.tl $S/sys.tl $S/drivers/node_state_full.tl -o "$OUT/m6/sf" > /dev/null; then
    TL_FULL_R3=1 "$OUT/m6/sf" 0 2 0 0 1 300 < "$OUT/presto_genesis.txt" > "$OUT/m6/log" 2>&1 || true
    if [ "$(grep -m 1 '^M ' "$OUT/m6/log")" = "M W 260" ]; then echo "presto_genesis: canary 6 caught (the take of block 259)"; else echo "presto_genesis: canary 6 NOT caught at block 259: $(head -n 3 "$OUT/m6/log" | tr '\n' ' ')"; fail=1; fi
  else echo "canary 6: build failed"; fail=1; fi
fi
HEAD="$S/rt.tl $S/node/hex.tl"
CODEC="$S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/codec.tl $S/node/tempo.tl $S/node/sig.tl"
"$TLC" build0 $HEAD $CRYPTO $CODEC $S/node/vectors.tl $S/node/sighash.tl $S/node/authhash.tl \
  $S/node/iface.tl $HOOKS $TRIE $S/node/import.tl $S/drivers/node_import.tl -o "$OUT/import" > /dev/null
for v in presto_genesis moderato_genesis; do
  "$OUT/import" < "$OUT/$v.txt" | grep -E '^(blocks|unavailable)' | sed "s|^|$v import: |" > "$OUT/imp"
  cat "$OUT/imp"
  grep -q 'genesis_root=1' "$OUT/imp" && grep -q 'unavailable .*state=0 ' "$OUT/imp" || { echo "$v import: parent roots do not match the full state"; fail=1; }
done
# The voter hooks (node/voter.tl) on the full state: anchored on block 0
# (the genesis A/S lines load the alloc), each block verified and finalized
# from the state alone. Summary printed (block roots past genesis depend on
# the exec seam).
if [ -f scripts/node-witness/build-voter.sh ]; then
  sh scripts/node-witness/build-voter.sh "$TLC" "$OUT/voter" > /dev/null
  "$OUT/voter" < "$OUT/presto_genesis.txt" | grep '^voter ' | sed 's|^|presto_genesis |'
fi
if [ $# -ge 2 ]; then
  t0=$(date +%s%N)
  "$OUT/import" < "$2" | grep -E '^(blocks|unavailable)' | sed 's|^|range import: |'
  t1=$(date +%s%N)
  echo "range import: wall_ms=$(( (t1 - t0) / 1000000 ))"
  if [ -x "$OUT/voter" ]; then
    "$OUT/voter" < "$2" | grep '^voter ' | sed 's|^|range |'
    t2=$(date +%s%N)
    echo "range voter: wall_ms=$(( (t2 - t1) / 1000000 ))"
  fi
fi
if [ $fail = 0 ]; then echo "state_full: ok"; else echo "state_full: FAIL"; exit 1; fi
