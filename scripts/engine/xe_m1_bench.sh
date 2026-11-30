#!/bin/sh
# X-M1 bench (docs/engine/xe_m1.md): the offline builder (STATE_FILES=xe
# build of scripts/node-build/build.sh) with TL_XE unset (the generic path
# with the fast lanes) against TL_XE=1 (the xe kernel), on the bench's
# inputs: ACCOUNTS=1000 PER=48 FEED=4000 VALID=25, TXG=1 and MIX="0 0 0 0 1"
# (48,000 transfers in blocks of 4,000), signed once by bench.sh. Each
# round runs every config once, interleaved, with the builder's instruction
# counter (its tenth argument) on CPU A_CPU; then per config one line:
#   xe_m1 summary inp=txg xe=1 N=3 us_tx_med=.. range=..-.. ins_tx_med=..
#     range=..-.. g_ns=.. k_ns=.. w_ns=.. g_ins=.. k_ins=.. w_ins=..
# us_tx is the exec window (imp_execute less the roots, the microsecond
# timer exec_tx_s_f) a transaction; g/k/w are xe's gather, kernel and
# write-back (medians, ns and instructions a transaction xe ran).
# Times count only from the bench box; instruction counts are the gauge
# elsewhere.
# Env: N (3), A_CPU (the core, default 2), W (work dir, default
# ~/.cache/tl-xe-m1), INPUTS ("txg exp").
set -eu
cd "$(dirname "$0")/../.."
N=${N:-3}; A_CPU=${A_CPU:-2}; W=${W:-$HOME/.cache/tl-xe-m1}; INPUTS=${INPUTS:-txg exp}
mkdir -p "$W"
rm -f "$W"/r.*
for inp in $INPUTS; do
  mix="0 0 0 0 1"; txg=0; [ $inp = txg ] && txg=1
  W=$W/$inp ACCOUNTS=1000 PER=48 FEED=4000 VALID=25 SIGNERS=2 MIX="$mix" TXG=$txg XE=1 BLOCKS=1 TLC=tests/crypto/tlc.sh sh scripts/node-build/bench.sh > /dev/null
done
med() { sort -n | awk '{ v[NR] = $1 } END { if (NR == 0) { print "- -"; exit } printf "%s %s-%s\n", v[int((NR + 1) / 2)], v[1], v[NR] }'; }
kv() { tr ' ' '\n' | sed -n "s/^$1=//p"; }
r=0
while [ $r -lt $N ]; do
  r=$((r + 1))
  for inp in $INPUTS; do
    nb=$(ls -t "$W/$inp"/bin-*/nb-xe | head -1); in=$(ls -t "$W/$inp"/in-* | head -1)
    for xe in 0 1; do
      if [ $xe = 1 ]; then e="env TL_XE=1"; else e="env -u TL_XE"; fi
      $e taskset -c "$A_CPU" "$nb" 500 4000 0 0 0 0 0 1 0 1 < "$in" 2> /dev/null | grep '^RESULT' > "$W/r.$inp.$xe.$r"
      echo "xe_m1 run=$r inp=$inp xe=$xe $(cat "$W/r.$inp.$xe.$r" | tr ' ' '\n' | grep -E '^(exec_tx_s_f|exec_ins_tx|xe_tx|xe_pass|xe_runs|xe_[gkw]_(ns|ins))=' | tr '\n' ' ')"
    done
  done
done
for inp in $INPUTS; do
  for xe in 0 1; do
    f=$(ls "$W"/r.$inp.$xe.* | head -n "$N")
    us=$(for x in $f; do kv exec_tx_s_f < "$x" | awk '{ printf "%.3f\n", 1000000 / $1 }'; done | med)
    ins=$(for x in $f; do kv exec_ins_tx < "$x"; done | med)
    line="xe_m1 summary inp=$inp xe=$xe N=$N us_tx_med=${us% *} range=${us#* } ins_tx_med=${ins% *} range=${ins#* }"
    if [ $xe = 1 ]; then
      for k in g_ns k_ns w_ns g_ins k_ins w_ins; do line="$line $k=$(for x in $f; do kv xe_$k < "$x"; done | med | cut -d' ' -f1)"; done
    fi
    echo "$line"
  done
done
