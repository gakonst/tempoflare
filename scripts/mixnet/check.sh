#!/usr/bin/env bash
# Cross-client checker of the mixed devnet. One round reads every node in
# the registry (MIXNET/run, scripts/mixnet/node.sh) and compares what each
# says the chain is:
#   tempo, zempo   eth_getBlockByNumber("finalized") for the head (falls back
#                  to "latest" when "finalized" is refused, and says so:
#                  name=H(-lag,latest!)), and block hash + stateRoot at the
#                  sampled heights (JSON-RPC batches)
#   tl-follow      its log: "blk N 0xHASH ..." paired with the next line
#                  holding " state=" (debug output may sit between); state=ok
#                  means its own state root equals the header's; fin=ok (its
#                  own certificate verified) or fin=desc (finalized by a
#                  descendant's certificate over the parent-hash chain) with
#                  state=ok is checked, fin=na (no proof of finality) is
#                  unchecked, fin=bad a mismatch (FIN); the follower holds a
#                  block until it is proven, so its log is finalized blocks
#                  only; block 0 is skipped
#   tl-validator   its log: "F <view> <digest> ... n=<height>" per finalized
#                  block (an F line without n= is mapped to a height with
#                  eth_getBlockByHash on a reference node); with its own
#                  JSON-RPC (TL_HTTP=1) also the stateRoot it serves at that
#                  height, and a mismatch when the block it serves there has
#                  another hash (after "tl-validator-full: removed;
#                  following", the launcher's switch to an RPC follower: as
#                  tl-follow)
#   zempo-follow   its log (zempo-node.sh follower): "blk <n> 0x<hash>
#                  state_root=0x<root> ok" per verified block (hash and
#                  stateRoot both compared); "blk <n> FAIL <error>" is a
#                  state mismatch when the error names a mismatch, an
#                  invalid/bad block, root, hash, certificate or signature,
#                  and an infrastructure error otherwise (RpcError...:
#                  logged as ERROR, counted under unchecked, even when its
#                  note names the certificate the RPC refused)
# Sample per node: every height it finalized since its last round (newest
# CAP of them), its head, and the second-highest head of all nodes. The
# reference at a height is the majority (hash, stateRoot) of the RPC nodes
# that have it (at least one other than the node itself, or the only RPC
# node up); with no RPC node up (tempolang validators only) the majority
# hash, and stateRoot where they serve one, of the log nodes that have it
# (at least two); heights without a reference wait for the next round.
# Per round one line in MIXNET/check.log (and on stdout):
#   <ts> <node>=<head>(-<lag>[,stopped]) | <node>=down ... common=<min head
#   of up nodes> pairs=<compared (node,height)> hash_mm=.. state_mm=..
#   unchecked=<tl state=na or fin=na> live=yes(+blocks)|STALL(<s>s)
# a detail line per mismatch in MIXNET/mismatch.log, cumulative counters in
# MIXNET/metrics. live: the highest head passed last round's, or an up node
# at the highest head advanced past its own previous head (a lagging
# follower catching up doesn't count). A round with no progress is a stall
# only once STALL_S seconds passed since the last round that saw progress
# (two rounds a moment apart, as the soak's last ones, are no stall); the
# stall is counted from that round.
# usage: check.sh                one round; exit 1 on any mismatch in it
#        check.sh --watch SECS   a round every SECS until killed; exits 1 if
#                                any round had a mismatch
#        check.sh --summary      the metrics as a few lines
# env: MIXNET (~/mixnet), CAP (128), PEND_ROUNDS (5: rounds a tl-validator
#      digest may stay unknown to the reference before it is a mismatch),
#      RPC_TIMEOUT (5 s), LOOKUP_BATCH (100: tl-validator digests per
#      eth_getBlockByHash batch), STALL_S (10), QUIET=1 (no round line on
#      stdout)
set -u
export LC_ALL=C
D=$(cd "$(dirname "$0")" && pwd)
. "$D/reg.sh"
C=$MIXNET/chk; mkdir -p "$C"
CHECKLOG=$MIXNET/check.log; MMLOG=$MIXNET/mismatch.log; METRICS=$MIXNET/metrics
CAP=${CAP:-128}; PEND_ROUNDS=${PEND_ROUNDS:-5}; RPC_TIMEOUT=${RPC_TIMEOUT:-5}; LOOKUP_BATCH=${LOOKUP_BATCH:-100}
STALL_S=${STALL_S:-10}

rpc() { curl -s -m "$RPC_TIMEOUT" -H 'content-type: application/json' -d "$2" "$1"; }

# ---- per-kind plug points ----------------------------------------------------
# head_<kind> NAME   prints "height hash mode" (finalized | latest | log) or fails
# rows_<kind> NAME HEIGHTS...   prints "height hash stateRoot verdict" for the
#                    heights it knows (stateRoot "-" when it has none; verdict
#                    ok | bad | finbad | na for tl-follow, "-" otherwise)
head_rpc() {
  local u r m=finalized n h
  u=$(reg_get "$1" rpc) || return 1
  r=$(rpc "$u" '{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["finalized",false]}') || return 1
  if ! jq -e '.result.number' <<< "$r" > /dev/null 2>&1; then
    jq -e '.error' <<< "$r" > /dev/null 2>&1 || return 1
    m=latest
    r=$(rpc "$u" '{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["latest",false]}') || return 1
  fi
  read -r n h < <(jq -r '.result | "\(.number) \(.hash)"' <<< "$r" 2> /dev/null)
  [ -n "${n:-}" ] && [ "$n" != null ] || return 1
  echo "$((n)) $h $m"
}
rows_rpc() {
  local u req="" k=0 h x
  u=$(reg_get "$1" rpc) || return 0; shift
  for h in "$@"; do
    printf -v x 0x%x "$h"
    req="$req${req:+,}{\"jsonrpc\":\"2.0\",\"id\":$h,\"method\":\"eth_getBlockByNumber\",\"params\":[\"$x\",false]}"
    k=$((k + 1))
    if [ $k -ge 100 ]; then batch_rows "$u" "$req"; req=""; k=0; fi
  done
  [ -n "$req" ] && batch_rows "$u" "$req"
  return 0
}
batch_rows() { rpc "$1" "[$2]" | jq -r '.[]? | select(.result != null) | "\(.id) \(.result.hash) \(.result.stateRoot) -"' 2> /dev/null; }
head_tempo() { head_rpc "$1"; }
rows_tempo() { rows_rpc "$@"; }
head_zempo() { head_rpc "$1"; }
rows_zempo() { rows_rpc "$@"; }

# Log-derived kinds keep C/<name>.tbl ("height hash stateRoot verdict" per block)
# and the byte offset read so far in C/<name>.off; only whole lines and
# whole records are consumed, so a record split across rounds is read later.
log_new() { # NAME: sets LOGF, LOGOFF, LOGN (new bytes); resets on truncation
  local n=$1 off sz
  LOGN=0; LOGOFF=0
  LOGF=$(reg_get "$n" log) || return 1; [ -f "$LOGF" ] || return 1
  off=$(cat "$C/$n.off" 2> /dev/null || echo 0); sz=$(stat -c %s "$LOGF")
  if [ "$sz" -lt "$off" ]; then off=0; : > "$C/$n.tbl"; rm -f "$C/$n.pend"; fi
  LOGOFF=$off; LOGN=$((sz - off))
}
tbl_head() { [ -s "$C/$1.tbl" ] && awk 'BEGIN { m = -1 } $1 > m { m = $1; h = $2 } END { if (m >= 0) print m, h }' "$C/$1.tbl"; }
tbl_rows() { # NAME HEIGHTS...: the last record per asked height
  local n=$1; shift
  [ -s "$C/$n.tbl" ] || return 0
  printf '%s\n' "$@" | awk 'NR == FNR { want[$1] = 1; next } ($1 in want) { r[$1] = $0 } END { for (h in r) print r[h] }' - "$C/$n.tbl"
}

ingest_tl_follow() {
  local n=$1 used
  log_new "$n" || return 0
  [ "$LOGN" -gt 0 ] || return 0
  used=$(tail -c +$((LOGOFF + 1)) "$LOGF" | head -c "$LOGN" | awk -v tot="$LOGN" -v tbl="$C/$n.tbl" '
    function v(s, k,   i, t) { i = index(s, " " k "="); if (!i) return "na"; t = substr(s, i + length(k) + 2); sub(/[ \t].*$/, "", t); return t }
    function ver(s,   st, f) { st = v(s, "state"); f = v(s, "fin")
      if (st == "bad") return "bad"; if (f == "bad") return "finbad"
      return (st == "ok" && (f == "ok" || f == "desc")) ? "ok" : "na" }
    function emit(s) { if (ph > 0) print ph, phash, "-", ver(s) >> tbl; pend = 0 }
    { pos += length($0) + 1; if (pos > tot) exit }
    $1 == "blk" && $2 ~ /^[0-9]+$/ && $3 ~ /^0x[0-9a-f]+$/ {
      if (pend) emit("")
      ph = $2 + 0; phash = $3; pend = 1
      if (index($0, " state=")) { emit($0); last = pos }
      next }
    pend && index($0, " state=") { emit($0); last = pos; next }
    !pend { last = pos }
    END { print last + 0 }')
  echo $((LOGOFF + used)) > "$C/$n.off"
}
ingest_zempo_follow() {
  local n=$1 used
  log_new "$n" || return 0
  [ "$LOGN" -gt 0 ] || return 0
  used=$(tail -c +$((LOGOFF + 1)) "$LOGF" | head -c "$LOGN" | awk -v tot="$LOGN" -v tbl="$C/$n.tbl" -v vm="$C/vmm" -v n="$n" -v ts="$(now)" '
    { pos += length($0) + 1; if (pos > tot) exit; last = pos }
    $1 == "blk" && $2 ~ /^[0-9]+$/ && $3 == "FAIL" {
      c = ($0 ~ /[Mm]ismatch|[Ii]nvalid|[Bb]ad|[Rr]oot|[Hh]ash|[Cc]ert|[Ss]ignature|[Vv]erif/) ? "FAIL" : "ERROR"
      # an RPC failure (its note may name the refused certificate) checked nothing
      if ($0 ~ /RpcError|Transport|Connection|Timeout|retried later|EndOfStream/) c = "ERROR"
      print ts, n, "kind=zempo-follow height=" $2, c, $0 >> vm; next }
    $1 == "blk" && $2 ~ /^[0-9]+$/ && $3 ~ /^0x[0-9a-f]+$/ { r = "-"; if (index($4, "state_root=") == 1) r = substr($4, 12)
      print $2 + 0, $3, r, ($5 == "ok") ? "ok" : "na" >> tbl }
    END { print last + 0 }')
  echo $((LOGOFF + used)) > "$C/$n.off"
}
head_zempo-follow() { ingest_zempo_follow "$1"; local r; r=$(tbl_head "$1") || return 1; echo "$r log"; }
rows_zempo-follow() { tbl_rows "$@"; }
head_tl-follow() { ingest_tl_follow "$1"; local r; r=$(tbl_head "$1") || return 1; echo "$r log"; }
rows_tl-follow() { tbl_rows "$@"; }

ref_node() { # the up RPC node with the highest head, validators first on a tie
  # (a stalled reference would report every later tl digest as unknown)
  local n best="" bh=-2
  for n in $(reg_validators) $(reg_names); do
    reg_is_rpc "$n" && [ -n "${UP[$n]:-}" ] || continue
    [ "${HEAD[$n]:--1}" -gt "$bh" ] && { bh=${HEAD[$n]:--1}; best=$n; }
  done
  [ -n "$best" ] || return 1
  echo "$best"
}
# F lines -> C/<name>.pend ("0xdigest round"); digests the reference knows
# move to the table; one unknown for PEND_ROUNDS rounds is a mismatch
ingest_tl_validator() {
  local n=$1 used ref u req="" i=0 d r0 num
  if log_new "$n" && [ "$LOGN" -gt 0 ]; then
    used=$(tail -c +$((LOGOFF + 1)) "$LOGF" | head -c "$LOGN" | awk -v tot="$LOGN" -v r="$ROUND" -v pf="$C/$n.pend" -v tbl="$C/$n.tbl" '
      { pos += length($0) + 1; if (pos > tot) exit; last = pos }
      $1 == "F" && $2 ~ /^[0-9]+$/ { d = $3; sub(/^0x/, "", d)
        if (length(d) != 64 || d !~ /^[0-9a-f]+$/) next
        h = ""; for (i = 4; i <= NF; i++) if ($i ~ /^n=[0-9]+$/) h = substr($i, 3)
        if (h != "") print h + 0, "0x" d, "-", "-" >> tbl; else print "0x" d, r >> pf }
      END { print last + 0 }')
    echo $((LOGOFF + used)) > "$C/$n.off"
  fi
  [ -s "$C/$n.pend" ] || return 0
  ref=$(ref_node) || return 0
  u=$(reg_get "$ref" rpc)
  # LOOKUP_BATCH digests per request: after a long gap between rounds one
  # request for every pending digest is refused or times out
  : > "$C/$n.res"
  while read -r d r0; do
    req="$req${req:+,}{\"jsonrpc\":\"2.0\",\"id\":$i,\"method\":\"eth_getBlockByHash\",\"params\":[\"$d\",false]}"; i=$((i + 1))
    if [ $((i % LOOKUP_BATCH)) = 0 ]; then
      rpc "$u" "[$req]" | jq -r '.[]? | select(.result != null) | "\(.result.hash) \(.result.number)"' >> "$C/$n.res" 2> /dev/null || true
      req=""
    fi
  done < "$C/$n.pend"
  [ -z "$req" ] || rpc "$u" "[$req]" | jq -r '.[]? | select(.result != null) | "\(.result.hash) \(.result.number)"' >> "$C/$n.res" 2> /dev/null || true
  awk -v R="$ROUND" -v P="$PEND_ROUNDS" -v tbl="$C/$n.tbl" -v vm="$C/vmm" -v np="$C/$n.pend.new" -v n="$n" -v ref="$ref" -v ts="$(now)" '
    function dec(h,   i, v) { v = 0; h = tolower(h); sub(/^0x/, "", h)
      for (i = 1; i <= length(h); i++) v = v * 16 + index("0123456789abcdef", substr(h, i, 1)) - 1
      return v }
    BEGIN { printf "" > np }
    FILENAME == ARGV[1] { num[$1] = $2; next }
    ($1 in num) { printf "%d %s - -\n", dec(num[$1]), $1 >> tbl; next }
    R - $2 >= P { print ts, n, "kind=tl-validator digest=" $1, "finalized but unknown to reference " ref " after " P " rounds" >> vm; next }
    { print >> np }' "$C/$n.res" "$C/$n.pend"
  mv "$C/$n.pend.new" "$C/$n.pend"
}
# a removed tl validator that switched to following from an RPC
# (tl-validator-full.sh) logs as a tl follower from then on
head_tl-validator() {
  local r
  if [ -f "$C/$1.follow" ] || grep -q -m1 '^tl-validator-full: removed; following' "$(reg_get "$1" log)" 2> /dev/null; then
    : > "$C/$1.follow"; ingest_tl_follow "$1"
  else ingest_tl_validator "$1"; fi
  r=$(tbl_head "$1") || return 1; echo "$r log"
}
# with its own JSON-RPC (TL_HTTP=1: MIXNET/run/<name>/http) each row gets the
# stateRoot it serves at that height, or verdict rpcbad when the block it
# serves there has another hash than its F line
rows_tl-validator() {
  local n=$1 u req="" h x
  u=$(reg_get "$n" http) || { tbl_rows "$@"; return 0; }
  tbl_rows "$@" > "$C/$n.rows"
  [ -s "$C/$n.rows" ] || return 0
  while read -r h x; do printf -v x 0x%x "$h"; req="$req${req:+,}{\"jsonrpc\":\"2.0\",\"id\":$h,\"method\":\"eth_getBlockByNumber\",\"params\":[\"$x\",false]}"; done < "$C/$n.rows"
  rpc "$u" "[$req]" 2> /dev/null | jq -r '.[]? | select(.result != null) | "\(.id) \(.result.hash) \(.result.stateRoot)"' 2> /dev/null > "$C/$n.rpcrows" || :
  awk 'NR == FNR { hh[$1] = $2; sr[$1] = $3; next }
    !($1 in hh) { print; next }
    hh[$1] == $2 { print $1, $2, sr[$1], $4; next }
    { print $1, $2, "-", "rpcbad" }' "$C/$n.rpcrows" "$C/$n.rows"
}

# ---- metrics: "key value" lines (g.* global, n.<node>.* per node) -------------
declare -A M
load_metrics() {
  M=(); [ -f "$METRICS" ] || return 0
  local k v; while read -r k v; do [ -n "$k" ] && M[$k]=$v; done < "$METRICS"
}
save_metrics() { local k; for k in "${!M[@]}"; do echo "$k ${M[$k]}"; done | sort > "$METRICS.new" && mv "$METRICS.new" "$METRICS"; }

# ---- one round -----------------------------------------------------------------
round() {
  local ts tse n k h f m r pass T
  ts=$(now); tse=$(date +%s)
  load_metrics
  ROUND=$((${M[g.rounds]:-0} + 1))
  declare -gA UP=() HEAD=() MODE=() KIND=()
  local -a names=()
  mapfile -t names < <(reg_names)
  [ ${#names[@]} -gt 0 ] || { echo "check.sh: no nodes in $RUN" >&2; return 2; }
  for n in "${names[@]}"; do KIND[$n]=$(reg_get "$n" kind); done
  : > "$C/vmm"
  T=$(mktemp -d)
  # RPC heads first, all at once (one snapshot; tl-validator mapping needs a reference)
  for n in "${names[@]}"; do
    k=${KIND[$n]}
    reg_is_rpc "$n" && declare -F "head_$k" > /dev/null && { "head_$k" "$n" > "$T/h.$n" 2> /dev/null & }
  done
  wait
  for pass in rpc log; do
    for n in "${names[@]}"; do
      k=${KIND[$n]}
      declare -F "head_$k" > /dev/null || { MODE[$n]=unknown-kind; continue; }
      if reg_is_rpc "$n"; then [ $pass = rpc ] || continue
      else [ $pass = log ] || continue; "head_$k" "$n" > "$T/h.$n" 2> /dev/null; fi
      [ -s "$T/h.$n" ] || continue
      read -r h f m < "$T/h.$n"; HEAD[$n]=$h; MODE[$n]=$m
      if reg_is_rpc "$n" || reg_alive "$n" || ! reg_managed "$n"; then UP[$n]=1; fi
    done
  done
  local maxh=-1 second=-1 minh=-1
  for n in "${!HEAD[@]}"; do
    h=${HEAD[$n]}
    if [ "$h" -gt "$maxh" ]; then second=$maxh; maxh=$h; elif [ "$h" -gt "$second" ]; then second=$h; fi
    if [ -n "${UP[$n]:-}" ]; then { [ "$minh" -lt 0 ] || [ "$h" -lt "$minh" ]; } && minh=$h; fi
  done
  # samples
  : > "$T/U"
  for n in "${!HEAD[@]}"; do
    h=${HEAD[$n]}
    local last=${M[n.$n.last]:-$((h - CAP))}
    [ "$last" -ge "$h" ] && [ "${M[n.$n.prev]:-0}" -gt "$h" ] && last=$((h - 1))   # head went back (resync)
    if reg_is_rpc "$n"; then
      local lo=$((last + 1))
      [ $((h - CAP + 1)) -gt $lo ] && lo=$((h - CAP + 1)); [ $lo -lt 1 ] && lo=1
      { [ $lo -le "$h" ] && seq "$lo" "$h"; echo "$h"
        [ "$second" -ge 1 ] && [ "$second" -le "$h" ] && echo "$second"; } | sort -un > "$T/S.$n"
    else
      { awk -v a="$last" -v b="$h" '$1 > a && $1 <= b { print $1 }' "$C/$n.tbl" | sort -un | tail -n "$CAP"; echo "$h"
        [ "$second" -ge 1 ] && [ "$second" -le "$h" ] && echo "$second"; } | sort -un > "$T/S.$n"
    fi
    cat "$T/S.$n" >> "$T/U"
  done
  sort -un "$T/U" -o "$T/U"
  # values: RPC nodes give every height of U up to their head, the others their samples
  : > "$T/V"
  local nrpc=0
  for n in "${!HEAD[@]}"; do
    k=${KIND[$n]}
    if reg_is_rpc "$n"; then
      [ -n "${UP[$n]:-}" ] || continue
      nrpc=$((nrpc + 1))
      # shellcheck disable=SC2046
      { "rows_$k" "$n" $(awk -v b="${HEAD[$n]}" '$1 <= b' "$T/U") | awk -v n="$n" '{ print n, "rpc", $0 }' > "$T/V.$n"; } &
    else
      # shellcheck disable=SC2046
      # every sampled height (not only its own): with no RPC node up the log
      # nodes are each other's reference
      "rows_$k" "$n" $(cat "$T/U") | awk -v n="$n" -v k="$k" '{ print n, k, $0 }' > "$T/V.$n"
    fi
  done
  wait
  cat "$T"/V.* > "$T/V" 2> /dev/null
  for n in "${!HEAD[@]}"; do awk -v n="$n" '{ print n, $1 }' "$T/S.$n"; done > "$T/S"
  # compare every sampled (node, height) with the RPC majority at that height
  awk -v nrpc="$nrpc" -v ts="$ts" -v mm="$T/mm" '
    function pnd(x, h) { if (!(x in pend) || pend[x] > h) pend[x] = h }
    FILENAME ~ /\/V$/ {
      node = $1; kind = $2; h = $3; hash[node, h] = $4; sr[node, h] = $5; ver[node, h] = $6; has[node, h] = 1; kd[node] = kind
      if (kind == "rpc") { key = $4 " " $5; c = ++votes[h, key]; nv[h]++; if (c > best[h]) { best[h] = c; refk[h] = key } }
      else { c = ++lvotes[h, $4]; lnv[h]++; if (c > lbest[h]) { lbest[h] = c; lref[h] = $4 }
        if ($5 != "-") { c = ++svotes[h, $5]; snv[h]++; if (c > sbest[h]) { sbest[h] = c; sref[h] = $5 } } }
      next }
    { node = $1; h = $2; seen[node] = 1
      if (!((node, h) in has)) { pnd(node, h); next }
      own = (kd[node] == "rpc") ? 1 : 0
      # no RPC node up (a tempolang-only devnet, or its one tempo node down):
      # the majority of the log nodes holding the height is the reference
      if (nrpc == 0) {
        if (lnv[h] < 2) { pnd(node, h); next }
        pairs[node]++; if (h > done_[node]) done_[node] = h
        if (hash[node, h] != lref[h]) { hm[node]++; print ts, node, "height=" h, "HASH", "got=" hash[node, h], "want=" lref[h], "votes=" lbest[h] "/" lnv[h], "(log nodes)" >> mm }
        else if (ver[node, h] == "rpcbad") { hm[node]++; print ts, node, "height=" h, "HASH", "its RPC serves another block than its F line", "hash=" hash[node, h] >> mm }
        else if (sr[node, h] != "-" && snv[h] >= 2 && sr[node, h] != sref[h]) { sm[node]++; print ts, node, "height=" h, "STATEROOT", "got=" sr[node, h], "want=" sref[h], "votes=" sbest[h] "/" snv[h], "(log nodes)" >> mm }
        next }
      if (nv[h] - own < 1 && !(nrpc == 1 && own)) { pnd(node, h); next }
      pairs[node]++; if (h > done_[node]) done_[node] = h
      if (nrpc == 1 && own) next
      split(refk[h], R, " ")
      if (hash[node, h] != R[1]) { hm[node]++; print ts, node, "height=" h, "HASH", "got=" hash[node, h], "want=" R[1], "votes=" best[h] "/" nv[h] >> mm }
      if (kd[node] == "rpc") {
        if (sr[node, h] != R[2]) { sm[node]++; print ts, node, "height=" h, "STATEROOT", "got=" sr[node, h], "want=" R[2] >> mm } }
      else if (sr[node, h] != "-" && sr[node, h] != R[2]) { sm[node]++; print ts, node, "height=" h, "STATEROOT", "got=" sr[node, h], "want=" R[2] >> mm }
      else if (ver[node, h] == "bad") { sm[node]++; print ts, node, "height=" h, "STATE", "tl state=bad (its root differs from the header)", "hash=" hash[node, h] >> mm }
      else if (ver[node, h] == "finbad") { sm[node]++; print ts, node, "height=" h, "FIN", "tl fin=bad (its finalization certificate failed)", "hash=" hash[node, h] >> mm }
      else if (ver[node, h] == "rpcbad") { hm[node]++; print ts, node, "height=" h, "HASH", "its RPC serves another block than its F line", "hash=" hash[node, h] >> mm }
      else if (ver[node, h] == "na") un[node]++ }
    END { for (x in seen) print x, pairs[x] + 0, hm[x] + 0, sm[x] + 0, un[x] + 0, (x in pend) ? pend[x] : -1, done_[x] + 0 }
  ' "$T/V" "$T/S" > "$T/res"
  [ -f "$T/mm" ] && cat "$T/mm" >> "$MMLOG"
  [ -s "$C/vmm" ] && cat "$C/vmm" >> "$MMLOG"
  # bookkeeping
  local P=0 HM=0 SM=0 UN=0 line="" pr hm sm un pe dn vm tag
  for n in "${names[@]}"; do
    pr=0; hm=0; sm=0; un=0; pe=-1; dn=0
    read -r _ pr hm sm un pe dn < <(awk -v n="$n" '$1 == n' "$T/res") || true
    pr=${pr:-0}; hm=${hm:-0}; sm=${sm:-0}; un=${un:-0}; pe=${pe:--1}; dn=${dn:-0}
    vm=$(awk -v n="$n" '$2 == n && $5 == "FAIL"' "$C/vmm" | wc -l); sm=$((sm + vm))
    vm=$(awk -v n="$n" '$2 == n && $5 == "ERROR"' "$C/vmm" | wc -l); un=$((un + vm))
    vm=$(awk -v n="$n" '$2 == n && / kind=tl-validator /' "$C/vmm" | wc -l); hm=$((hm + vm))
    P=$((P + pr)); HM=$((HM + hm)); SM=$((SM + sm)); UN=$((UN + un))
    M[n.$n.pairs]=$((${M[n.$n.pairs]:-0} + pr)); M[n.$n.hash_mm]=$((${M[n.$n.hash_mm]:-0} + hm))
    M[n.$n.state_mm]=$((${M[n.$n.state_mm]:-0} + sm)); M[n.$n.unchecked]=$((${M[n.$n.unchecked]:-0} + un))
    M[n.$n.kind]=${KIND[$n]}
    if [ -n "${HEAD[$n]:-}" ]; then
      h=${HEAD[$n]}
      [ "$h" -gt "${M[n.$n.maxfin]:-0}" ] && M[n.$n.maxfin]=$h
      if [ "$pe" -ge 0 ]; then M[n.$n.last]=$((pe - 1))
      elif [ "$dn" -gt 0 ]; then M[n.$n.last]=$dn
      else M[n.$n.last]=${M[n.$n.last]:-$((h - CAP))}; fi
      tag=""
      [ "${MODE[$n]}" = latest ] && tag=",latest!"
      [ -z "${UP[$n]:-}" ] && tag="$tag,stopped"
      line="$line $n=$h(-$((maxh - h))$tag)"
    elif [ "${MODE[$n]:-}" = unknown-kind ]; then
      line="$line $n=n/a(${KIND[$n]})"
    else
      line="$line $n=down"
    fi
  done
  # liveness: the highest head passed last round's, or an up node at the
  # highest head moved past its own previous head (the old leader went down)
  local live=0 adv=0 prev d lv lastmax=${M[g.lastmax]:--1}
  if [ "$lastmax" -ge 0 ] && [ "$maxh" -gt "$lastmax" ]; then live=1; adv=$((maxh - lastmax)); fi
  M[g.lastmax]=$maxh
  for n in "${!HEAD[@]}"; do
    [ -n "${UP[$n]:-}" ] || continue
    prev=${M[n.$n.prev]:-}
    if [ "${HEAD[$n]}" -eq "$maxh" ] && [ -n "$prev" ] && [ "${HEAD[$n]}" -gt "$prev" ]; then
      live=1; [ "$adv" -eq 0 ] && adv=$((maxh - prev))
    fi
  done
  for n in "${!HEAD[@]}"; do M[n.$n.prev]=${HEAD[$n]}; done
  if [ -z "${M[g.last_ts]:-}" ]; then lv="live=first"; M[g.adv_ts]=$tse
  elif [ $live = 1 ]; then
    lv="live=yes(+$adv)"; M[g.adv_ts]=$tse
    if [ "${M[g.stall_since]:-0}" != 0 ]; then
      d=$((tse - M[g.stall_since])); [ $d -gt "${M[g.longest_stall_s]:-0}" ] && M[g.longest_stall_s]=$d
      M[g.stall_since]=0
    fi
  elif [ "${M[g.stall_since]:-0}" = 0 ] && [ $((tse - ${M[g.adv_ts]:-${M[g.last_ts]}})) -lt "$STALL_S" ]; then
    lv="live=same($((tse - ${M[g.adv_ts]:-${M[g.last_ts]}}))s)"
  else
    if [ "${M[g.stall_since]:-0}" = 0 ]; then M[g.stall_since]=${M[g.adv_ts]:-${M[g.last_ts]}}; M[g.stalls]=$((${M[g.stalls]:-0} + 1)); fi
    d=$((tse - M[g.stall_since])); [ $d -gt "${M[g.longest_stall_s]:-0}" ] && M[g.longest_stall_s]=$d
    lv="live=STALL(${d}s)"
  fi
  M[g.rounds]=$ROUND; M[g.last_ts]=$tse; M[g.pairs]=$((${M[g.pairs]:-0} + P))
  M[g.hash_mm]=$((${M[g.hash_mm]:-0} + HM)); M[g.state_mm]=$((${M[g.state_mm]:-0} + SM))
  M[g.unchecked]=$((${M[g.unchecked]:-0} + UN))
  [ "$maxh" -gt "${M[g.maxfin]:-0}" ] && M[g.maxfin]=$maxh
  [ -z "${M[g.first_ts]:-}" ] && M[g.first_ts]=$tse
  save_metrics
  rm -rf "$T"
  local out="$ts$line common=$minh pairs=$P hash_mm=$HM state_mm=$SM unchecked=$UN $lv"
  echo "$out" >> "$CHECKLOG"
  [ "${QUIET:-0}" = 1 ] || echo "$out"
  [ $((HM + SM)) -eq 0 ]
}

locked_round() {
  local rc
  exec 9> "$MIXNET/check.lock"
  flock -w 120 9 || { echo "check.sh: lock busy" >&2; return 2; }
  round; rc=$?
  flock -u 9
  return $rc
}

summary() {
  [ -f "$METRICS" ] || { echo "no metrics yet ($METRICS)"; return 0; }
  load_metrics
  local span=$((${M[g.last_ts]:-0} - ${M[g.first_ts]:-0})) cur="" k n
  [ "${M[g.stall_since]:-0}" != 0 ] && cur=" stalled_now_for=$(($(date +%s) - M[g.stall_since]))s"
  echo "rounds=${M[g.rounds]:-0} span=$((span / 3600))h$((span % 3600 / 60))m max_finalized=${M[g.maxfin]:-0} pairs=${M[g.pairs]:-0} hash_mm=${M[g.hash_mm]:-0} state_mm=${M[g.state_mm]:-0} unchecked=${M[g.unchecked]:-0} stalls=${M[g.stalls]:-0} longest_stall=${M[g.longest_stall_s]:-0}s$cur"
  for k in "${!M[@]}"; do case $k in n.*.kind) k=${k#n.}; echo "${k%.kind}" ;; esac; done | sort | while read -r n; do
    printf '  %-14s %-12s max_fin=%-8s pairs=%-7s hash_mm=%-4s state_mm=%-4s unchecked=%s\n' "$n" "${M[n.$n.kind]}" \
      "${M[n.$n.maxfin]:-0}" "${M[n.$n.pairs]:-0}" "${M[n.$n.hash_mm]:-0}" "${M[n.$n.state_mm]:-0}" "${M[n.$n.unchecked]:-0}"
  done
}

case ${1:-} in
"") locked_round ;;
--watch)
  S=${2:?seconds}; bad=0
  trap 'exit $bad' INT TERM
  while :; do
    locked_round; [ $? -eq 1 ] && bad=1
    sleep "$S" & wait $!
  done ;;
--summary) summary ;;
*) sed -n '2,38p' "$0" >&2; exit 2 ;;
esac
