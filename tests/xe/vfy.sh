#!/bin/bash
# The verifier's regression test (scripts/engine/xe_box.sh verify's path): a
# lone STATE_FILES=xe validator (TL_XE=3 with r3's roots, TL_FULL_R3=1, as
# the scoreboard runs it) on tests/node/pipe_devnet's one-validator genesis,
# its block store replayed by REF, a STATE_FILES=full validator built
# FULL_R3=0 (store/state_r3_none.tl: state.tl's own roots, no r3, as
# xe_box.sh's verifier), then two copies of that store with one block's
# state root corrupted (scripts/engine/bs_tool.py flip), each replayed by REF:
#  - clean: every block replayed, every root checked (pipe_devnet step 2);
#  - (a) the root flipped, the record's checksum redone: the block's header
#    no longer hashes to its stored digest (bs_tool.py check: hash bad), and
#    the replay stops at that block;
#  - (b) the root flipped and the record's digest redone as the edited
#    header's keccak, so the block is self-consistent (bs_tool.py check:
#    hash ok parent ok) and only executing it finds the wrong root: the
#    replay stops at that block with code 27 (node/import.tl E_STATE_ROOT).
# The corrupted block is the stored block with the largest body (the most
# transactions) below the last one.
# usage: bash tests/xe/vfy.sh   env: VAL (an xe validator ELF), REF (a
#        STATE_FILES=full FULL_R3=0 one; both built when unset), W (work
#        dir, kept with KEEP=1 or on failure)
set -euo pipefail
R=$(cd "$(dirname "$0")/../.." && pwd -P)
cd "$R"
W=${W:-$(mktemp -d "${TMPDIR:-/tmp}/xe_vfy.XXXXXX")}
mkdir -p "$W"
t0=$(date +%s)
fail=0
bad() { echo "xe_vfy: FAIL $*"; fail=1; }
build() { # build <state> <full_r3> <out>
  STATE_FILES=$1 FULL_R3=$2 sh scripts/node-devnet/build-validator.sh seed/tlc "$3" > "$3.log" 2>&1 || { tail -n 5 "$3.log"; echo "xe_vfy: FAIL build $1"; exit 1; }
}
[ -n "${VAL:-}" ] || { VAL=$W/val_xe; build xe 1 "$VAL"; }
[ -n "${REF:-}" ] || { REF=$W/val_full_nor3; build full 0 "$REF"; }
! grep -aq 'TL_FULL_R3_W=' "$REF" || { echo "xe_vfy: FAIL $REF links store/state_r3.tl"; exit 1; }
# REF's ports: pipe_devnet's (XPORT, XRPC; its replay input names XRPC)
XPORT=${XPORT:-18900}; export XPORT
KEEP=1 W=$W/run VAL=$VAL REF=$REF VAL_STATE=full VAL_ENV="TL_XE=3 TL_FULL_R3=1" STEPS="1 2" \
  bash tests/node/pipe_devnet/run.sh > "$W/run.log" 2>&1 || :
grep -E '^(ok  |FAIL)' "$W/run.log" | sed 's/^/xe_vfy: /'
grep -q '^pipe_devnet: ok' "$W/run.log" || bad "the xe run or its clean replay ($W/run.log)"
grep -q 'lone: REF replayed its block store.*every root checked' "$W/run.log" || bad "REF did not replay the clean store"
# the run's roots went through r3 (VAL), the replays' never (REF)
grep -q '^state_full: r3 roots' "$W/run/lone.out" || bad "VAL did not run r3's roots (no state_full: r3 roots line)"
! grep -q '^state_full: r3 roots' "$W/run/lone.store.vout" || bad "REF ran r3's roots"
st=$W/run/lone.store.vs/journal.blocks; vin=$W/run/lone.store.vin
[ -s "$st" ] && [ -s "$vin" ] || { echo "xe_vfy: FAIL no block store ($st) or replay input ($vin)"; exit 1; }
# the biggest block below the store's last
k=$(python3 -I scripts/engine/bs_tool.py sizes "$st" | sort -n | sed '$d' | sort -k2,2nr -k1,1n | awk '$1 > 1 { print $1; exit }')
[ -n "$k" ] || { echo "xe_vfy: FAIL no block to corrupt"; exit 1; }
c=$(python3 -I scripts/engine/bs_tool.py check "$st" "$k")
[ "$c" = "hash ok parent ok" ] || bad "bs_tool.py check on the clean block $k: $c"
replay() { # replay <case>: REF over a copy of the store with that case's block, as verify_store does
  local d=$W/$1.vs p end
  "$REF" "$XPORT" 1111111111111111111111111111111111111111111111111111111111111111 - "$W/run/genesis.json" 60 "$d/journal" \
    < "$vin" > "$W/$1.out" 2> "$W/$1.err" & p=$!
  end=$(( $(date +%s) + 180 ))
  while ! grep -q '^node: caught up to ' "$W/$1.out" && kill -0 $p 2> /dev/null && [ "$(date +%s)" -lt $end ]; do sleep 0.2; done
  kill -9 $p 2> /dev/null || :; wait $p 2> /dev/null || :
}
for cs in a b; do
  mkdir -p "$W/$cs.vs"
  python3 -I scripts/engine/bs_tool.py flip "$st" "$W/$cs.vs/journal.blocks" "$k" $([ $cs = b ] && echo rehash) | sed "s/^/xe_vfy: $cs: /"
  c=$(python3 -I scripts/engine/bs_tool.py check "$W/$cs.vs/journal.blocks" "$k")
  want="hash bad parent ok"; [ $cs = a ] || want="hash ok parent ok"
  [ "$c" = "$want" ] || bad "$cs: bs_tool.py check: $c, not $want"
  replay $cs
  s=$(sed -n 's/^node: block store replay stopped at \([0-9]*\) code \([0-9]*\).*/\1 \2/p' "$W/$cs.out" | head -n 1)
  m=$(sed -n 's/^node: caught up to \([0-9]*\) .*/\1/p' "$W/$cs.out" | tail -n 1)
  echo "xe_vfy: $cs: block $k corrupted: replay stopped at ${s% *} code ${s#* } ($c), caught up to ${m:-none}"
  [ "${s% *}" = "$k" ] && [ "${m:-}" = $((k - 1)) ] || bad "$cs: the replay did not stop at block $k: ${s:-no stop}, caught up to ${m:-none}"
  [ $cs = a ] || [ "${s#* }" = 27 ] || bad "b: code ${s#* }, not 27 (E_STATE_ROOT)"
done
echo "xe_vfy: $(( $(date +%s) - t0 )) s"
if [ $fail = 0 ]; then echo "xe_vfy: ok (clean replay all_ok; block $k's corrupted root stopped both replays there, the self-consistent one with E_STATE_ROOT)"; [ -n "${KEEP:-}" ] || rm -rf "$W"
else echo "xe_vfy: FAIL (work dir $W)"; fi
exit $fail
