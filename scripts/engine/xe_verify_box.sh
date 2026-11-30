#!/bin/bash
# xe_verify_box.sh: a follower's import through xe's verify path
# (TL_XE_VERIFY, src-tl/xe/xe_x3v.tl) against the generic import and the
# leader's rate, on an m4-metal-large bench box prepared by
# scripts/engine/xe_box.sh setup. One xe_box.sh load (its block store, kept
# by load.sh's LOAD_STORE) is replayed from the same datadir, every block
# executed and its roots checked (node/val_glue.tl vg_store_replay), N times
# by each arm, interleaved:
#   xe_vfy  the run's STATE_FILES=xe bundle, TL_XE=3 TL_XE_VERIFY=2: each
#           block's leading hot run on xe's kernel, xe's cache kept across
#           blocks (an XVB line a block: its phases)
#   xe_gen  the same bundle, TL_XE=3: the generic import (what a follower
#           verifies with today)
# No arm runs r3 (TL_FULL_R3 is left unset: each computes its roots with
# its own trie, independently of the leader's r3); TL_FULL_R3=1 is only an
# argument of the leader's xe_box.sh run below.
#   full    the STATE_FILES=full bundle, its defaults (xe_box.sh verify's)
# Each replay runs on CPUS (0-7, the node's cores in xe_box.sh run) with
# "U 1" and TL_STAGES=1 on its node input, so the catch-up's "vx summary"
# line gives the import's stage times summed over every block (decode,
# checks, senders, execution, roots: what verifying costs, without the
# process's start and the datadir's load).
# usage, from a checkout's root at 29a20b37 or later (its bundles built from
# it), as root (sudo -E):
#   STATE_FILES=xe bash scripts/engine/xe_box.sh pack $SD/bundle-xe
#   bash scripts/engine/xe_box.sh run vfy $SD/bundle-xe TL_XE=3 TL_FULL_R3=1 TL_XE_SRC=1
#   bash scripts/engine/xe_verify_box.sh vfy $SD/bundle-xe
# env: SD (/data/storage), DS (bloat1gf), N (3), CPUS (0-7), ARMS ("xe_vfy
# xe_gen full"), FULL (the full bundle, $SD/bundle-verify-full, packed when
# absent), TIMEOUT (s a replay may take, 7200).
# Prints one row per replay and a summary per arm:
#   xe_verify_box: <arm> rep <i>: blocks=<m> txs=<t> import_ms=<stages' sum>
#     import_tx_s=<t / import> wall_s=<start to caught up> all_ok=<0|1>
#   xe_verify_box: <arm>: import_tx_s min/median/max over N
#   xe_verify_box: leader: tps=<the load's tps metric> exec_tx_s=<sum of its
#     XP lines' n over their exe_us> (its own execution's rate)
# and writes them to $SD/results/TAG.verify.jsonl; every replay's logs stay
# in $SD/results/TAG.vbox.<arm>.<rep>.*. txs is the leader
# log's P lines' t= for the digests its F lines finalized up to the
# replayed height.
set -u
R=$(cd "$(dirname "$0")/../.." && pwd); cd "$R"
export SD=${SD:-/data/storage}
DS=${DS:-bloat1gf}
tag=${1:?usage: xe_verify_box.sh TAG XE_BUNDLE}; xe=${2:?usage: xe_verify_box.sh TAG XE_BUNDLE}
N=${N:-3}; CPUS=${CPUS:-0-7}; ARMS=${ARMS:-xe_vfy xe_gen full}
st=$SD/results/$tag.store; res=$SD/results/$tag.verify.jsonl
[ -s "$st" ] || { echo "xe_verify_box: no block store $st (xe_box.sh run $tag)" >&2; exit 1; }
[ -x "$xe" ] || { echo "xe_verify_box: no xe bundle $xe" >&2; exit 1; }
full=${FULL:-$SD/bundle-verify-full}
[ -x "$full" ] || STATE_FILES=full sh scripts/harness/pack.sh "$full" > "$SD/results/$tag.vbox.pack" 2>&1 ||
  { echo "xe_verify_box: packing the full bundle failed" >&2; exit 1; }
log=$(cat "$SD/results/$tag.logname" 2> /dev/null)
[ -s "$log" ] || { echo "xe_verify_box: no node log for $tag" >&2; exit 1; }
imp=$SD/dd/tempolang@mem-$DS; nd=$SD/$DS/node-devnet
[ -n "$(ls -A "$imp" 2> /dev/null)" ] || { echo "xe_verify_box: no imported datadir $imp" >&2; exit 1; }
sk=$(tr -d ' \n\r' < "$nd/127.0.0.1:8000/signing.key"); sk=${sk#0x}
# the leader: its finalized height, its transactions by digest, its rates
read -r n _ < <(awk '$1 == "F" { for (i = 4; i <= NF; i++) if ($i ~ /^n=/) { k = substr($i, 3) + 0; if (k >= m) { m = k; d = $3 } } } END { print m + 0, d }' "$log")
awk '$1 == "F" { for (i = 4; i <= NF; i++) if ($i ~ /^n=/) print "F", substr($i, 3) + 0, $3 }
     $1 == "P" { for (i = 5; i <= NF; i++) if ($i ~ /^t=/) print "P", $4, substr($i, 3) + 0 }' "$log" > "$SD/results/$tag.vbox.ft"
txs_to() { awk -v m="$1" '$1 == "P" { t[$2] = $3; next } $1 == "F" && $2 <= m && !($3 in s) { s[$3] = 1; n += t[$3] } END { print n + 0 }' "$SD/results/$tag.vbox.ft"; }
tps=$(grep -ho '"metric":"tps","value":[0-9.]*' "$SD/results/$tag.jsonl" 2> /dev/null | head -1 | sed 's/.*://')
lx=$(awk '$1 == "XP" { for (i = 1; i <= NF; i++) { split($i, f, "="); if (f[1] == "n") a += f[2]; if (f[1] == "exe_us") b += f[2] } } END { if (b > 0) printf "%.0f", a * 1e6 / b; else print 0 }' "$log")
echo "xe_verify_box: $tag: the leader finalized $n blocks, $(txs_to "$n") transactions; tps=${tps:-?} exec_tx_s=$lx"
replay() { # replay <arm> <rep>
  local arm=$1 rep=$2 b e vd vo in bin port g p t0 t1 m ms ok t its end
  case $arm in
    xe_vfy) b=$xe; e="TL_XE=3 TL_XE_VERIFY=2" ;;
    xe_gen) b=$xe; e="TL_XE=3" ;;
    full) b=$full; e= ;;
    *) echo "xe_verify_box: unknown arm $arm" >&2; return 1 ;;
  esac
  vd=$SD/dd/vbox-$tag; vo=$SD/results/$tag.vbox.$arm.$rep
  rm -rf "$vd"; cp -a "$imp" "$vd"
  "$b" regenesis --chain "$nd/genesis.json" --datadir "$vd" --sync-validator-config-v2 > "$vo.regenesis" 2>&1 ||
    { echo "xe_verify_box: $arm: regenesis failed ($vo.regenesis)" >&2; return 1; }
  "$b" node --datadir "$vd" --chain "$nd/genesis.json" --consensus.signing-key "$nd/127.0.0.1:8000/signing.key" \
    --consensus.listen-address 127.0.0.1:${VERIFY_PORT:-18990} --tl.dry-run > "$vo.dry" 2> "$vo.dryerr" ||
    { echo "xe_verify_box: $arm: dry run failed ($vo.dryerr)" >&2; return 1; }
  in=$(sed -n 's/.*node input \([^ ]*\) (.*/\1/p' "$vo.dryerr" | head -1)
  read -r bin port _ _ g _ < "$vo.dry"
  [ -s "$in" ] && [ -x "$bin" ] || { echo "xe_verify_box: $arm: no node input or validator ($vo.dry)" >&2; return 1; }
  rm -rf "$vo.vs"; mkdir -p "$vo.vs"; cp "$st" "$vo.vs/journal.blocks"
  { echo "U 1"; grep -v '^H ' "$in"; } > "$vo.in"
  t0=$(date +%s%3N)
  # shellcheck disable=SC2086
  env -u TL_FULL_R3 TL_STAGES=1 $e taskset -c "$CPUS" "$bin" "$port" "$sk" - "$g" 60 "$vo.vs/journal" < "$vo.in" > "$vo.out" 2> "$vo.err" & p=$!
  end=$(( $(date +%s) + ${TIMEOUT:-7200} ))
  while ! grep -q '^node: caught up to ' "$vo.out" && kill -0 $p 2> /dev/null && [ "$(date +%s)" -lt $end ]; do sleep 0.2; done
  t1=$(date +%s%3N)
  # (the vx summary line follows the caught-up line)
  sleep 1; kill -9 $p 2> /dev/null; wait $p 2> /dev/null
  rm -rf "$vd" "$vo.vs"
  m=$(sed -n 's/^node: caught up to \([0-9]*\) .*/\1/p' "$vo.out" | tail -n 1)
  ms=$(grep '^node: vx summary' "$vo.out" | tail -n 1 | tr ' ' '\n' | awk -F= '$1 ~ /^st_.*_ms$/ { s += $2 } END { print s + 0 }')
  ok=0; [ -n "$m" ] && [ "$m" -ge "$n" ] && ! grep -q '^node: block store replay stopped' "$vo.out" && ok=1
  t=$(txs_to "${m:-0}")
  its=0; [ "$ms" -gt 0 ] && its=$(( t * 1000 / ms ))
  echo "xe_verify_box: $arm rep $rep: blocks=${m:-0} txs=$t import_ms=$ms import_tx_s=$its wall_s=$(( (t1 - t0) / 1000 )) all_ok=$ok"
  printf '{"arm":"%s","rep":%d,"blocks":%s,"txs":%s,"import_ms":%s,"import_tx_s":%s,"wall_ms":%s,"all_ok":%s}\n' "$arm" "$rep" "${m:-0}" "$t" "$ms" "$its" $((t1 - t0)) "$ok" >> "$res"
}
: > "$res"
i=1
while [ $i -le "$N" ]; do
  for a in $ARMS; do replay "$a" "$i"; done
  i=$((i + 1))
done
for a in $ARMS; do
  v=$(grep "\"arm\":\"$a\"" "$res" | sed 's/.*"import_tx_s":\([0-9]*\).*/\1/' | sort -n | tr '\n' ' ')
  [ -n "$v" ] && echo "xe_verify_box: $a: import_tx_s $(echo $v | awk '{ printf "min %s median %s max %s over %d replays", $1, $(int((NF + 1) / 2)), $NF, NF }')"
done
echo "xe_verify_box: leader: tps=${tps:-?} exec_tx_s=$lx"
printf '{"arm":"leader","tps":%s,"exec_tx_s":%s}\n' "${tps:-0}" "$lx" >> "$res"
