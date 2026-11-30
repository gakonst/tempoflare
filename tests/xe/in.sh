#!/bin/bash
# xe intake on the node (src-tl/xe/xe_in.tl, docs/engine/xe_intake.md
# section 7): a lone STATE_FILES=xe validator (tests/node/pipe_devnet step 1
# on its one-validator genesis, nothing fed from the node input: NOFEED=1)
# taking eth_sendRawTransaction over HTTP (tests/xe/in_send.sh, the
# pipe_devnet LONE_HOOK): its front workers stage the hot transactions
# through xe_fe, its consensus process admits them with xe_adm and xe's
# pipeline proposes them from admission's pool (src-tl/xe/xe_src_adm.tl).
# Admission runs in the mempool process, the leader in the consensus process.
# The same calls to the STATE_FILES=full validator (today's path: pl_admit,
# the mempool, node/propose.tl) give the reference. Checks:
#  - both runs' answers are the same bytes, each transaction hash in place
#    of the other run's (the transactions are signed at each run's time):
#    the admitted ones' results, "already known" for the repeats, and the
#    balance and valid_before refusals (xe sends those on today's path, so
#    their messages are pl_admit's);
#  - every admitted transaction landed in a block in both runs (receipts),
#    but the underpriced hot ones (max fee below the base fee): pl_admit
#    queues them in both runs (the same answers), and in the xe runs
#    admission refused each of them (XAD_R_FEE, 7 on its stats line), so
#    none went to xe's ready queue;
#  - in every run, NM (8) hot transferWithMemo admitted at their first
#    verdict, at odd and at even calldata offsets of the raw bytes (walked
#    from their RLP), each with its receipt's memo topic the raw bytes'
#    (in_send.sh step 5c; the TL_XE=3 run reads the memo through admission's
#    record, and REF's import checks those receipts' root);
#  - the xe run took them through xe: its XP lines' transactions (xe's
#    pipeline, fed only by admission) cover them;
#  - the general records' footprints admission kept are interned on the
#    leader (xfp_n on the XP lines equals admission's fp count, > 0).
# Deterministic on a slow, loaded host: each run takes its own free ports
# (VPORT, VRPC, XPORT, XRPC, FPORT, FRPC from a free base), pipe_devnet's
# waits are IN_TIMEOUT (600) s, in_send.sh's waits follow progress, a killed
# in.sh stops its run (pipe_devnet's cleanup, in_send.sh's poller with it),
# answers whose class a block's timing decides are compared by class, and
# every failure says why (in_send.sh's .hookerr lines among them).
# usage: bash tests/xe/in.sh   env: VAL (an xe validator ELF), REF (a
#        STATE_FILES=full one; both built when unset), N (40), NG (30), W (work dir),
#        XE_ENV (more environment for the xe validator: TL_XE_ADM_PROC=0
#        keeps admission in the consensus process), IN_SEEN_SB (1: the xe
#        run's admission process keeps its seen cache in that many buckets
#        of 3 cells, so the included transactions' cells are overwritten
#        and the repeats after inclusion must reach today's path; the xe3
#        run keeps the full cache and answers them from it)
set -euo pipefail
R=$(cd "$(dirname "$0")/../.." && pwd -P)
cd "$R"
W=${W:-$(mktemp -d "${TMPDIR:-/tmp}/xe_in.XXXXXX")}
mkdir -p "$W"
N=${N:-40}; NG=${NG:-30}; NM=8; U=${U:-2}; export N NG NM U
fail=0
build() { # build <state> <out>
  STATE_FILES=$1 sh scripts/node-devnet/build-validator.sh seed/tlc "$2" > "$2.log" 2>&1 || { tail -n 5 "$2.log"; echo "xe_in: FAIL build $1"; exit 1; }
}
[ -n "${VAL:-}" ] || { VAL=$W/val_xe; build xe "$VAL"; }
[ -n "${REF:-}" ] || { REF=$W/val_full; build full "$REF"; }
# a free port base: six consecutive ports no TCP socket holds (any state,
# /proc/net/tcp and tcp6: a TIME_WAIT one blocks a listener's bind too),
# below the ephemeral range (the runs' own curl calls take ports there), from
# a spot that differs run to run
freebase() {
  local b n=0 lim
  lim=$(cut -f1 /proc/sys/net/ipv4/ip_local_port_range 2> /dev/null || :)
  lim=$(( ${lim:-32768} - 10 )); [ "$lim" -ge 20100 ] || lim=50000
  b=$(( 20000 + (($$ * 7919 + 10#$(date +%s%N | cut -c10-15)) % ((lim - 20000) / 10)) * 10 ))
  while [ $n -lt 300 ]; do
    if ! awk 'NR > 1 && $2 ~ /:/ { split($2, a, ":"); v = 0; for (i = 1; i <= 4; i++) v = v * 16 + index("0123456789ABCDEF", substr(a[2], i, 1)) - 1; print v }' /proc/net/tcp /proc/net/tcp6 2> /dev/null | grep -qx "$b\|$((b + 1))\|$((b + 2))\|$((b + 3))\|$((b + 4))\|$((b + 5))"; then echo "$b"; return; fi
    b=$((b + 10)); [ $b -lt "$lim" ] || b=20000; n=$((n + 1))
  done
  echo "$b"
}
# a killed in.sh stops its run: pipe_devnet and what it started, deepest
# first (in_send.sh and its curl and poller; the validators' own groups go
# with pipe_devnet's cleanup)
PD=
killtree() { local c; for c in $(pgrep -P "$1" 2> /dev/null); do killtree "$c"; done; kill -TERM "$1" 2> /dev/null; }
trap '[ -z "$PD" ] || { killtree "$PD"; wait "$PD" 2> /dev/null; }' EXIT
trap 'exit 1' INT TERM HUP
run() { # run <tag> <validator> <steps> [env]: pipe_devnet's step 1 (and 2: REF imports its chain, every root checked)
  local b; b=$(freebase)
  VPORT=$b VRPC=$((b + 1)) XPORT=$((b + 2)) XRPC=$((b + 3)) FPORT=$((b + 4)) FRPC=$((b + 5)) TIMEOUT=${IN_TIMEOUT:-600} \
  N=$N KEEP=1 W=$W/$1 VAL=$2 REF=$REF VAL_STATE=full STEPS=$3 VAL_ENV="${4:-}" ACCOUNTS=20 PER=1 EXP=0 NOFEED=1 \
    LONE_HOOK=tests/xe/in_send.sh bash tests/node/pipe_devnet/run.sh > "$W/$1.log" 2>&1 &
  PD=$!
  wait "$PD" || :
  PD=
  if grep -q '^pipe_devnet: ok' "$W/$1.log"; then echo "xe_in: $1 lone run (ports $b..$((b + 5))): ok"
  else echo "xe_in: FAIL $1 lone run (ports $b..$((b + 5))): $(grep '^FAIL' "$W/$1.log" | head -3 | tr '\n' ' ')"; fail=1; fi
  [ ! -s "$W/$1/lone.hookerr" ] || { echo "xe_in: FAIL $1: in_send.sh: $(head -n 3 "$W/$1/lone.hookerr" | tr '\n' ' ')"; fail=1; }
}
run xe "$VAL" "1 2" "TL_XE_SRC=1 TL_XE_SEEN_SB=${IN_SEEN_SB:-1}${XE_ENV:+ $XE_ENV}"
run full "$REF" 1
# the same calls through TL_XE=3's kernel (the scoreboard mode: it trusts
# the admitted records' gas and columns) with r3's roots (TL_FULL_R3=1)
run xe3 "$VAL" "1 2" "TL_XE_SRC=1 TL_XE=3 TL_FULL_R3=1"
grep -q 'REF imported its rpc chain' "$W/xe.log" && echo "xe_in: xe: $(grep -o 'REF imported its rpc chain[^(]*' "$W/xe.log" | head -1): ok" || { echo "xe_in: FAIL xe: REF did not import its chain"; fail=1; }
a1=$W/xe/lone.ans; a0=$W/full/lone.ans
n1=$(wc -l < "$a1" 2> /dev/null || echo 0); n0=$(wc -l < "$a0" 2> /dev/null || echo 0)
[ "$n1" = $((N + NG + 30 + NM + U)) ] && [ "$n0" = "$n1" ] || { echo "xe_in: FAIL answers: $n1 and $n0 of $((N + NG + 30 + NM + U))"; fail=1; }
# the underpriced ones' lines (in_send.sh's .under) left out of the count
noun() { awk -v l="$(tr '\n' ' ' < "$W/full/lone.under" 2> /dev/null)" 'BEGIN { n = split(l, x, " "); for (j = 1; j <= n; j++) u[x[j]] = 1 } !(FNR in u)' "$1"; }
# the admitted: N + NM hot and the general ones pl_admit takes in the full run
# (some of the mix's 2D nonces are refused there, the same in both runs)
A=$(noun "$a0" | grep -c '"result":"0x' || :)
H=$((N + NM))
[ "$A" -gt "$H" ] && echo "xe_in: the full run admitted $A ($H hot, $((A - H)) of $NG general): ok" || { echo "xe_in: FAIL the full run admitted $A, no general one"; fail=1; }
# each run's transaction hashes in its answers replaced by their line, and
# its times (valid_before, the head's) by T
norm() { awk '{ if (match($0, /"result":"0x[0-9a-f]+"/)) { $0 = substr($0, 1, RSTART - 1) "\"result\":\"H" NR "\"" substr($0, RSTART + RLENGTH) } print }' "$1" | sed -E 's/[0-9]{9,}/T/g'; }
# a repeat while its original is pending is "already known", one after a
# block took it "expiring nonce transaction already included": each run's
# repeats must be one or the other, and where the runs' timing differs the
# line is left out of the comparison
: > "$W/amb"
for id in $(cat "$W/xe/lone.dups" 2> /dev/null); do
  l1=$(sed -n "$id"p "$a1"); l0=$(sed -n "$id"p "$a0")
  for l in "$l1" "$l0"; do
    case $l in *'"already known"'*|*'"expiring nonce transaction already included"'*) ;; *) echo "xe_in: FAIL repeat $id answered: $l"; fail=1 ;; esac
  done
  [ "$l1" = "$l0" ] || echo "$id" >> "$W/amb"
done
namb=$(wc -l < "$W/amb")
amb() { awk -v l="$(tr '\n' ' ' < "$W/amb")" 'BEGIN { n = split(l, x, " "); for (i = 1; i <= n; i++) a[x[i]] = 1 } (FNR in a) { print "AMBIG"; next } { print }'; }
norm "$a1" | amb > "$W/xe.norm" 2> /dev/null || :; norm "$a0" | amb > "$W/full.norm" 2> /dev/null || :
if [ "$n1" -gt 0 ] && cmp -s "$W/xe.norm" "$W/full.norm"; then echo "xe_in: answers: ok ($n1, byte for byte but the hashes)"
else echo "xe_in: FAIL answers differ: $(diff "$W/xe.norm" "$W/full.norm" | head -4 | tr '\n' ' ')"; fail=1; fi
ok1=$(noun "$a1" | grep -c '"result":"0x' || :); kn=$(grep -c 'already known' "$a1" || :)
[ "$ok1" = "$A" ] && [ "$kn" -ge 0 ] && echo "xe_in: $ok1 admitted, $kn already known ($namb repeats timing-dependent): ok" || { echo "xe_in: FAIL admitted $ok1 known $kn ($namb timing-dependent)"; fail=1; }
# the classes of refusal, each the same in both runs (compared above): the
# repeats after their originals landed ("already included"), the expired and
# the not yet valid ones
for t in xe full; do
  a=$W/$t/lone.ans
  inc=$(tail -n 5 "$a" | grep -c 'expiring nonce transaction already included' || :)
  [ "$inc" = 5 ] && echo "xe_in: $t: 5 repeats after inclusion, already included: ok" || { echo "xe_in: FAIL $t: $inc of 5 repeats after inclusion answered already included: $(tail -n 1 "$a")"; fail=1; }
done
for t in xe full; do
  l=$(cat "$W/$t/lone.landed" 2> /dev/null || echo 0)
  [ "$l" = "$A" ] && echo "xe_in: $t: all $A admitted landed: ok" || { echo "xe_in: FAIL $t: $l of $A admitted landed"; fail=1; }
done
# admission's stats line: node: xin in/adm/rdy/fin/pool <drained>/<admitted>/<to the leader>/<freed>/<pooled> refused <code>:<n> ...
xst=$(cat "$W/xe/lone.out" "$W/xe/lone.err" 2> /dev/null | grep 'node: xin in/adm' | tail -n 1 || :)
echo "xe_in: xe: admission's last stats line: ${xst:-none}"
# the underpriced ones: the same answer in both runs as pl_admit gives
# (compared above, with the rest), and refused by admission for their fee in
# each xe run (XAD_R_FEE, 7:<count> among the refusals), never pooled hot
nu=$(wc -l < "$W/full/lone.under" 2> /dev/null || echo 0)
[ "$nu" = "$U" ] && [ "$(wc -l < "$W/xe/lone.under" 2> /dev/null || echo 0)" = "$U" ] || { echo "xe_in: FAIL underpriced: $nu sent of $U"; fail=1; }
for t in xe xe3; do
  s=$(cat "$W/$t/lone.out" "$W/$t/lone.err" 2> /dev/null | grep 'node: xin in/adm' | tail -n 1 || :)
  r7=$(echo "$s" | sed -n 's|.* refused.* 7:\([0-9]*\).*|\1|p')
  [ "${r7:-0}" -ge "$U" ] && echo "xe_in: $t: $U underpriced, refused for their fee (7:${r7:-0}) and answered as pl_admit: ok" || { echo "xe_in: FAIL $t: $U underpriced, admission refused ${r7:-0} for their fee (want $U): $s"; fail=1; }
done
adm=$(echo "$xst" | sed -n 's|.*fin/pool \([0-9]*\)/\([0-9]*\)/.*|\2|p')
# admission's own process with the small seen cache: cells were overwritten
# (ev) and records whose seen value it could not know went today's path (sx),
# the repeats after inclusion among them (their answers checked above)
case $xst in *' ap cpu/'*)
  evsx=$(echo "$xst" | sed -n 's|.* ap [a-z/]* \([0-9/]*\).*|\1|p' | awk -F/ '{ print $11 + 0, $12 + 0 }')
  set -- $evsx
  [ "${1:-0}" -gt 0 ] && [ "${2:-0}" -gt 0 ] && echo "xe_in: xe: seen cache in ${IN_SEEN_SB:-1} bucket(s): $1 cells overwritten, $2 records sent today's path for it: ok" || { echo "xe_in: FAIL xe: seen cache in ${IN_SEEN_SB:-1} bucket(s): ev ${1:-?} sx ${2:-?} (want both > 0)"; fail=1; } ;;
esac
xp=$(awk '$1 == "XP" { for (i = 4; i <= NF; i++) if ($i ~ /^n=/) s += substr($i, 3) } END { print s + 0 }' "$W/xe/lone.out" 2> /dev/null || echo 0)
[ "$xp" -ge "$A" ] && echo "xe_in: xe's pipeline proposed $xp (admitted ${adm:-?} hot by the stats line, $((A - H)) general): ok" || { echo "xe_in: FAIL xe's pipeline proposed $xp, admitted ${adm:-?} (want $A)"; fail=1; }
gen=$(echo "$xst" | sed -n 's|.* mp/big/fp \([0-9]*\)/.*|\1|p')
[ "${gen:-0}" -ge $((A - H)) ] && echo "xe_in: xe: $gen general records from the mempool: ok" || { echo "xe_in: FAIL xe: ${gen:-0} general records from the mempool (want $((A - H)))"; fail=1; }
# the memo leg (in_send.sh step 5c): NM hot transferWithMemo, odd and even
# calldata offsets, each receipt's memo the raw bytes' (TL_XE=3 reads it at
# the offset admission's record carries)
for t in xe full xe3; do
  read -r mc mo me mb < "$W/$t/lone.memo" 2> /dev/null || { mc=0; mo=0; me=0; mb=1; }
  if [ "$mc" = "$NM" ] && [ "$mo" -ge 1 ] && [ "$me" -ge 1 ] && [ "$mb" = 0 ]; then echo "xe_in: $t: $mc memo receipts ($mo at odd calldata offsets $(awk '$1 % 2 == 1 { print $1; exit }' "$W/$t/lone.cdo"), $me at even $(awk '$1 % 2 == 0 { print $1; exit }' "$W/$t/lone.cdo")), each memo the raw bytes': ok"
  else echo "xe_in: FAIL $t: memo leg: $mc checked, $mo odd, $me even, $mb bad: $(head -n 2 "$W/$t/lone.memobad" 2> /dev/null | tr '\n' ' ')"; fail=1; fi
done
# the RPC never reports a block it cannot serve (in_send.sh's poller)
for t in xe full; do
  read -r rc rb < "$W/$t/lone.rpc" 2> /dev/null || { rc=0; rb=0; }
  if [ "$t" = xe ]; then
    [ "${rc:-0}" -gt 0 ] && [ "${rb:-1}" = 0 ] && echo "xe_in: xe: every reported block readable with its receipts: ok ($rc checks)" || { echo "xe_in: FAIL xe: RPC reads: $rc checks, $rb failed: $(head -n 3 "$W/xe/lone.rpcbad" 2> /dev/null | tr '\n' ' ')"; fail=1; }
  else echo "xe_in: full (informational): RPC reads: $rc checks, $rb failed"; fi
done
# the RPC keeps every block back to 1, and the first block's receipts (the
# full validator's, informational: its mempool process's mirror may lag)
for t in xe full; do
  read -r kb km kr kmr < "$W/$t/lone.keep" 2> /dev/null || { kb=0; km=1; kr=0; kmr=1; }
  if [ "$km" = 0 ] && [ "$kmr" = 0 ] && [ "$kr" -gt 0 ]; then echo "xe_in: $t: blocks 1..$kb all served, the first block's $kr receipts: ok"
  elif [ "$t" = xe ]; then echo "xe_in: FAIL xe: of blocks 1..$kb $km missing, of the first block's $kr receipts $kmr missing: $(head -n 3 "$W/xe/lone.keepbad" 2> /dev/null | tr '\n' ' ')"; fail=1
  else echo "xe_in: full (informational): of blocks 1..$kb $km missing, of the first block's $kr receipts $kmr missing"; fi
done
# no mempool process: nothing mirrors the state in the xe validator (its
# stats line, node/spv.tl spv_child_line, never printed), and its processes'
# memory as measured (the consensus process holds the state once)
if cat "$W/xe/lone.out" "$W/xe/lone.err" 2> /dev/null | grep -q '^node: mpool '; then echo "xe_in: FAIL xe: a mempool process ran"; fail=1
else echo "xe_in: xe: no mempool process: ok"; fi
for t in xe full; do
  [ -s "$W/$t/lone.ps" ] && echo "xe_in: $t processes (pid ppid rss_kB name pss_kB): $(awk '{ printf "%s%s", s, $0; s = "; " }' "$W/$t/lone.ps")"
done
if [ -s "$W/xe/lone.ps" ]; then
  # the largest PSS but the validator's own under a quarter of it
  awk -v v="$(head -n 1 "$W/xe/lone.ps" | cut -d' ' -f1)" '$1 == v { m = $5 } $1 != v && $5 > o { o = $5 } END { exit !(m > 0 && o * 4 < m) }' "$W/xe/lone.ps" \
    && echo "xe_in: xe: one process holds the state: ok" || { echo "xe_in: FAIL xe: another process's PSS is a quarter of the validator's or more"; fail=1; }
fi
# the footprints (src-tl/xe/xe_fp.tl, docs/engine/xe_state_iface.md
# "Footprints"): the leader owns xe's key table here, so every general
# record admission kept a footprint for (mp/big/fp's fp) is interned
# (xfp_n, summed over the XP lines: equal), none is skipped, the table never
# fills, and each block's kids are freed at its seal (xfp_freed > 0)
fpk=$(echo "$xst" | sed -n 's|.*mp/big/fp [0-9]*/[0-9]*/\([0-9]*\).*|\1|p')
fps=$(cat "$W/xe/lone.out" "$W/xe/lone.err" 2> /dev/null | grep '^XP ' | grep -o 'xfp_[a-z]*=[0-9]*' | awk -F= '{ s[$1] += $2 } END { printf "%d %d %d %d %d", s["xfp_n"], s["xfp_keys"], s["xfp_skip"], s["xfp_full"], s["xfp_freed"] }')
set -- $fps
if [ "${1:-0}" -gt 0 ] && [ "$1" = "${fpk:-x}" ] && [ "${3:-1}" = 0 ] && [ "${4:-1}" = 0 ] && [ "${5:-0}" -gt 0 ]; then
  echo "xe_in: xe: footprints: $1 general records interned ($2 keys), as admission kept them, none skipped, freed at seal: ok"
else
  echo "xe_in: FAIL xe: footprints: kept ${fpk:-?}, interned ${1:-?} (keys ${2:-?} skip ${3:-?} full ${4:-?} freed ${5:-?})"; fail=1
fi
# the TL_XE=3 arm: REF imported its chain with every root checked, its
# answers the full run's (by class where a block's timing decides them),
# every admitted transaction landed
grep -q 'REF imported its rpc chain.*all_ok' "$W/xe3.log" && echo "xe_in: xe3: $(grep -o 'REF imported its rpc chain[^(]*' "$W/xe3.log" | head -1): ok" || { echo "xe_in: FAIL xe3 (TL_XE=3): REF did not import its chain: $(grep '^FAIL' "$W/xe3.log" | head -2 | tr '\n' ' ')"; fail=1; }
a3=$W/xe3/lone.ans
: > "$W/amb3"
for id in $(cat "$W/xe3/lone.dups" 2> /dev/null); do
  l3=$(sed -n "$id"p "$a3"); l0=$(sed -n "$id"p "$a0")
  case $l3 in *'"already known"'*|*'"expiring nonce transaction already included"'*) ;; *) echo "xe_in: FAIL xe3: repeat $id answered: $l3"; fail=1 ;; esac
  [ "$l3" = "$l0" ] || echo "$id" >> "$W/amb3"
done
amb3() { awk -v l="$(tr '\n' ' ' < "$W/amb3")" 'BEGIN { n = split(l, x, " "); for (i = 1; i <= n; i++) a[x[i]] = 1 } (FNR in a) { print "AMBIG"; next } { print }'; }
norm "$a3" | amb3 > "$W/xe3.norm" 2> /dev/null || :; norm "$a0" | amb3 > "$W/full3.norm" 2> /dev/null || :
if [ -s "$W/xe3.norm" ] && cmp -s "$W/xe3.norm" "$W/full3.norm"; then echo "xe_in: xe3: answers: ok ($(wc -l < "$a3"), the full run's but the hashes)"
else echo "xe_in: FAIL xe3: answers differ: $(diff "$W/xe3.norm" "$W/full3.norm" | head -4 | tr '\n' ' ')"; fail=1; fi
l=$(cat "$W/xe3/lone.landed" 2> /dev/null || echo 0)
[ "$l" = "$A" ] && echo "xe_in: xe3: all $A admitted landed: ok" || { echo "xe_in: FAIL xe3: $l of $A admitted landed"; fail=1; }
[ $fail = 0 ] && { echo "xe_in: ok"; [ -n "${KEEP:-}" ] || rm -rf "$W"; }
exit $fail
