#!/bin/sh
# The stage waterfall of a devnet ramp step from TL_TRACE lines: the tl
# validators' logs (TL_TRACE=n: "TA <hash> <us>" admitted, "TC <hash>
# <number> <us>" committed, "TB <event> <view> <us> <a>" per view: b build
# start, p proposal sent, v/w verify start/end (a = result), n/u/k notarize,
# nullify or finalize vote sent (k: the view's notarization is held), f
# finalization seen, c committed; "P" lines' s= and x=), the loaders'
# LOAD_DIR/trace ("L <hash> <us>" at send) and the step's blocks
# (ramp.sh's blk.d: "<number> <timestamp ms> <txs> <gas> <view> ...").
# Only blocks with a timestamp in [t0, t1) ms count. A block is a tl block
# when a tl validator logged its proposal (b/p), else a tempo block, whose
# origin is its timestamp. One line per kind and stage, in ms, over every
# (block, validator) pair (per transaction for tx_*):
#   trace kind=<tl|tempo> stage=<name> n=<samples> p50=<ms> p99=<ms>
# stages: sel, exec (the build's selection and execution, P s= x=), of
# them cls, lres, merge (the selection's classification, lane nonce reads
# and merge), root (the receipts and state roots) and seal, wait (what
# node_propose took on the validator's thread: the wait for a forked
# child's build, or the whole build) and send (the block's broadcast)
# (P cls_us= lres_us= merge_us= root_us= seal_us= wait_us= send_us=),
# lead (the proposer's notarization of view v - 1, k, to its build start
# b), view (k of view v - 1 to k of view v at each validator: the view's
# length, by its leader's kind),
# build (b to p), to_verify (origin, a tl block: p, to v), verify (v to w), vote (w to n),
# notarized (n to k; the proposer: p to k), finalized (k to f), commit
# (f to c), block_e2e (origin to c), tx_send_admit (L to the first TA),
# tx_pool (the first TA to its block's origin), tx_e2e (L to the first TC).
# usage: scripts/mixnet/trace.sh <blk.d> <t0 ms> <t1 ms> <log or trace file>...
set -eu
B=$1; T0=$2; T1=$3; shift 3
awk -v t0="$T0" -v t1="$T1" '
function put(k, v) { if (v >= 0 && v < 1e9) printf "%s %.3f\n", k, v / 1000 }
FNR == NR { if ($2 >= t0 && $2 < t1) { win[$5] = 1; ts[$5] = $2 * 1000; vn[$1] = $5 }; next }
$1 == "L" { if (!($2 in ld)) ld[$2] = $3; next }
$1 == "TA" { if (!($2 in ta) || $3 < ta[$2]) ta[$2] = $3; next }
$1 == "TC" { if (!($2 in tc) || $4 < tc[$2]) { tc[$2] = $4; tn[$2] = $3 }; next }
$1 == "P" && $3 ~ /^[0-9]+$/ { for (i = 4; i <= NF; i++) { if ($i ~ /^s=/) sel[$2] = substr($i, 3) * 1000; if ($i ~ /^x=/) exe[$2] = substr($i, 3) * 1000
    if ($i ~ /^[a-z]+_us=/) { j = index($i, "_us="); us[substr($i, 1, j - 1), $2] = substr($i, j + 4) } }; next }
$1 == "TB" { v = $3; k = v SUBSEP FILENAME
  if ($2 == "b") { tb[v] = $4; pf[v] = FILENAME }
  else if ($2 == "p") tp[v] = $4
  else if ($2 == "v") tv[k] = $4
  else if ($2 == "w") { if ($5 == 1) tw[k] = $4 }
  else if ($2 == "n") { if (!(k in tn2)) tn2[k] = $4 }
  else if ($2 == "k") { if (!(k in tk)) tk[k] = $4 }
  else if ($2 == "f") { if (!(k in tf)) tf[k] = $4 }
  else if ($2 == "c") { if (!(k in tcm)) tcm[k] = $4 }
  fs[FILENAME] = 1 }
END {
  ns = split("cls lres merge root seal wait send", sn, " ")
  for (v in win) {
    tl = (v in tp); kd = tl ? "tl" : "tempo"; o = tl ? tb[v] : ts[v]; org[v] = o
    if (tl) { put(kd " build", tp[v] - tb[v]); if (v in sel) put(kd " sel", sel[v]); if (v in exe) put(kd " exec", exe[v])
      for (j = 1; j <= ns; j++) if ((sn[j], v) in us) put(kd " " sn[j], us[sn[j], v])
      if (((v - 1) SUBSEP pf[v]) in tk) put(kd " lead", tb[v] - tk[(v - 1) SUBSEP pf[v]]) }
    for (f in fs) { k = v SUBSEP f; me = tl && pf[v] == f
      if (!me && (k in tv)) put(kd " to_verify", tv[k] - (tl ? tp[v] : o))
      if ((k in tv) && (k in tw)) put(kd " verify", tw[k] - tv[k])
      if ((k in tw) && (k in tn2)) put(kd " vote", tn2[k] - tw[k])
      if (me && (k in tk)) put(kd " notarized", tk[k] - tp[v]); else if ((k in tn2) && (k in tk)) put(kd " notarized", tk[k] - tn2[k])
      if ((k in tk) && (k in tf)) put(kd " finalized", tf[k] - tk[k])
      if ((k in tf) && (k in tcm)) put(kd " commit", tcm[k] - tf[k])
      if (k in tcm) put(kd " block_e2e", tcm[k] - o)
      if ((k in tk) && (((v - 1) SUBSEP f) in tk)) put(kd " view", tk[k] - tk[(v - 1) SUBSEP f]) } }
  for (h in tc) { v = vn[tn[h]]; if (!(v in win)) continue; kd = (v in tp) ? "tl" : "tempo"
    if ((h in ld) && (h in ta)) put(kd " tx_send_admit", ta[h] - ld[h])
    if (h in ta) put(kd " tx_pool", org[v] - ta[h])
    if (h in ld) put(kd " tx_e2e", tc[h] - ld[h]) } }' "$B" "$@" | sort -k1,1 -k2,2 -k3,3n | awk '
function out() { if (n) printf "trace kind=%s stage=%s n=%d p50=%.1f p99=%.1f\n", pk, ps, n, a[int((n - 1) * 0.5 + 0.5) + 1], a[int((n - 1) * 0.99 + 0.5) + 1] }
$1 != pk || $2 != ps { out(); pk = $1; ps = $2; n = 0 }
{ a[++n] = $3 }
END { out() }'
