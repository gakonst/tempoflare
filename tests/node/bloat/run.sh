#!/bin/sh
# A genesis state file (node input "F <path>", src-tl/node/val_glue.tl):
# tlnet's localnet (tests/node/tlnet: 5 of 7 slots, chain 1337, test keys)
# started from genesis with a state-bloat dump v1 loaded into every
# validator's alloc, as tempo init-from-binary-dump loads it.
# dump.py writes the dump (tempo-xtask generate-state-bloat's format: TIP-20
# balance slots of tokens 0x20c0..0000-0003 and an entry on each token's
# total supply slot, which the alloc also sets, so the merge rule runs).
#  1. a validator given another dump (one slot more) cannot complete the
#     others' quorum: its block 1 state differs, so blocks 1 it and they
#     build are rejected by the other side and nothing finalizes;
#  2. restarted with the same dump, every validator loads it ("node: state file ... ok <entries>
#     <slots> <ms> ms") and anchors block 0 with the genesis file's hash
#     (tempo's block 0: its header keeps the alloc-only state root);
#  3. all five finalize block 8 with the same digests: block 1 is built and
#     verified on alloc + dump, whose root is not block 0's header root
#     (node/state_full.tl's root alias);
#  4. bad dumps stop the validator before it starts (exit 1, "fail <code>",
#     node/state_full.tl SbErr): bad magic is no state-bloat dump
#     (SbErr.Format from the stub store loader), a bad version or flags, an
#     empty block, truncation, an account that is no genesis account, no file.
# usage: tests/node/bloat/run.sh <tlc>   (from the repository root)
# env: BLOAT_BIN (a validator already built from this tree), TLNET_LOCK
set -eu
TLC=$1
D=$(pwd)/tests/node/bloat
T=$(pwd)/tests/node/tlnet
OUT=$(mktemp -d)
PIDS=""
trap 'for p in $PIDS; do kill $p 2> /dev/null || :; done; rm -rf "$OUT"' EXIT
V=${BLOAT_BIN:-}
if [ -z "$V" ]; then V=$OUT/val; sh scripts/node-devnet/build-validator.sh "$TLC" "$V"; fi
. "$T/lock.sh"
tlnet_lock
gzip -dc $T/genesis.json.gz > "$OUT/genesis.json"
sh src-tl/node/genesis.sh "$OUT/genesis.json" - > "$OUT/node0.txt"
GH=$(gzip -dc $T/node0.txt.gz | awk '$1 == "B" && $2 == 0 { print substr($3, 3) }')
python3 -I $D/dump.py "$OUT/d.bin" 3000
python3 -I $D/dump.py "$OUT/d1.bin" 3001
# F after the alloc (the A/S lines), before the first block
inp() { cat "$OUT/node0.txt"; echo "F $1"; }
fail=0
GEN="2 3 4 5 6"
while read -r i k s; do
  echo "$k" > "$OUT/key$i"; echo "$s" > "$OUT/share$i"
  f=$OUT/d.bin; [ "$i" != 6 ] || f=$OUT/d1.bin
  inp "$f" > "$OUT/in$i"
done < $T/slots.txt
start() { "$V" "8${1}00" "$(cat "$OUT/key$1")" "$OUT/share$1" "$OUT/genesis.json" 1000 "$OUT/j$1" 2000 0 < "$OUT/in$1" >> "$OUT/o$1" 2>> "$OUT/e$1" & eval "P$1=$!"; PIDS="$PIDS $!"; }
fin() { awk '$1 == "F" { for (i = 4; i <= NF; i++) if ($i ~ /^n=/ && substr($i, 3) + 0 > m) m = substr($i, 3) + 0 } END { print m + 0 }' "$OUT/o$1" 2> /dev/null || echo 0; }
low() { m=; for i in $SLOTS; do f=$(fin $i); [ -z "$m" ] || [ "$f" -lt "$m" ] && m=$f; done; echo "$m"; }
reach() { t=0; while [ "$(low)" -lt "$1" ]; do [ $t -lt "$2" ] || return 1; sleep 1; t=$((t + 1)); done; echo $t; }
disagree() { cat "$@" | awk '$1 == "F" { n = ""; for (i = 4; i <= NF; i++) if ($i ~ /^n=/) n = substr($i, 3); if (n == "") next; if (n in d && d[n] != $3) bad++; d[n] = $3 } END { print bad + 0 }'; }
# 1: slots 2..5 are 4 of 7, slot 6 (the other dump) cannot make it 5
for i in $GEN; do start $i; done
SLOTS="2 3 4 5"
sleep 25
[ "$(fin 2)" = 0 ] && [ "$(fin 6)" = 0 ] && echo "another dump: no quorum, nothing finalizes: ok" || { echo "another dump: FAIL (finalized $(fin 2), slot 6 $(fin 6))"; fail=1; }
grep -q 'node: state file .*d1.bin ok 3006 ' "$OUT/o6" || { echo "slot 6 load: FAIL ($(grep 'state file' "$OUT/o6" || :))"; fail=1; }
for p in $PIDS; do kill $p 2> /dev/null || :; done
wait 2> /dev/null || :
# 2, 3: all five restarted from genesis, slot 6 with the others' dump
PIDS=""; inp "$OUT/d.bin" > "$OUT/in6"
for i in $GEN; do rm -f "$OUT/j$i" "$OUT/j$i.blocks"; mv "$OUT/o$i" "$OUT/o$i.1"; done
for i in $GEN; do start $i; done
sleep 2
n=0; for i in $GEN; do grep -q "^node: state file $OUT/d.bin ok 3005 " "$OUT/o$i" && n=$((n + 1)); done
[ $n = 5 ] && echo "dump loaded: 5 of 5" || { echo "dump loaded: FAIL ($n of 5)"; fail=1; }
ng=0; for i in $GEN; do grep -q "^node: anchored genesis $GH\$" "$OUT/o$i" && ng=$((ng + 1)); done
[ $ng = 5 ] && echo "block 0 is the genesis file's: 5 of 5" || { echo "block 0 is the genesis file's: FAIL ($ng of 5)"; fail=1; }
if x=$(reach 8 180); then echo "finalized 8 on the dump: ok"; echo "  took ${x}s" >&2; else echo "finalized 8 on the dump: FAIL (lowest $(low))"; fail=1; fi
bad=$(disagree "$OUT"/o[2-6]); [ "$bad" = 0 ] && echo "digests agree: ok" || { echo "digests agree: FAIL ($bad heights)"; fail=1; }
for p in $PIDS; do kill $p 2> /dev/null || :; done
wait 2> /dev/null || :
PIDS=""
# 4: bad dumps, each with the code it must fail with
bad() {
  python3 -I $D/dump.py "$OUT/b.bin" 10 "$1"
  inp "$OUT/b.bin" > "$OUT/inb"
  if "$V" 8200 "$(cat "$OUT/key2")" "$OUT/share2" "$OUT/genesis.json" 1000 "$OUT/jb" 2000 0 < "$OUT/inb" > "$OUT/ob" 2> "$OUT/eb"; then r=0; else r=$?; fi
  rm -f "$OUT/b.bin" "$OUT/jb" "$OUT/jb.blocks"
  if [ $r = 1 ] && grep -q "state file $OUT/b.bin fail $2\$" "$OUT/ob"; then echo "  $1: fail $2" >&2; else echo "bad dump $1: FAIL (exit $r, $(grep 'state file' "$OUT/ob" || :))"; fail=1; fi
}
bad magic 12; bad version 5; bad flags 6; bad empty 7; bad trunc 3; bad trunchdr 3; bad account 9; bad nofile 1
[ $fail = 0 ] && echo "bad dumps rejected: ok"
[ $fail = 0 ] && echo "bloat: ok" || echo "bloat: FAIL"
exit $fail
