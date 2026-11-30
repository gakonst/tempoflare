#!/usr/bin/env bash
# Transaction load on the mixed devnet at tens of tx/s, signed in tempolang:
# drivers/node_load.tl (built here once with the seed) signs each tick's
# transactions, a mix of EIP-1559 TIP-20 transfers and Tempo (0x76)
# transactions on the protocol nonce, reused and fresh 2D nonce keys, the
# expiring nonce key (valid_before now + VALID), a non-default fee token,
# signed by an access key (AccountKeychain; each sender's access key is
# keccak256 of its key, authorized by its first such transaction, and its
# state read from the chain at the start and every RESYNC) and sponsored (a
# fee payer signature by another sender, who pays the fee), from the
# generate-localnet mnemonic accounts FIRST..FIRST+ACCOUNTS-1.
# The first ACCOUNTS - MEMPOOL_ACCOUNTS senders go to the tempo RPC as one
# JSON batch of eth_sendRawTransaction per tick; the others never reach a
# tempo node: each of their transactions is appended as "T <hex>" to every
# file in MEMPOOL_OUT (the tl validators' mempools), so only tl-built blocks
# can carry them. Every BURST_EVERY seconds a burst of BURST more goes out
# at once; burst REV_BURST goes out in reverse order (each sender's nonces
# descending), and after half of burst HOOK_BURST the command HOOK runs in
# the background (such as a node.sh restart of a tl validator). Every
# RESYNC seconds each sender's protocol nonce and 2D key 1..4 nonces are read
# from the RPC: a counter ahead of a chain nonce that did not move since the
# last read (a transaction that was dropped) restarts from the chain's.
# A tick signs what keeps the average at RATE since the start, so slow
# ticks send more. Prints one line per tick ("load <unix> n= rpc= mp= err=") and a summary
# (with kinds=<count of kind 0>/../<kind 7>, node_load.tl's kinds)
# at the end (or on SIGINT/SIGTERM); RPC errors go to LOAD_DIR/errors,
# resyncs to LOAD_DIR/resyncs and, with KEEP=1, every transaction to
# LOAD_DIR/sent ("<unix> <r|m> <sender> <kind> <hex>").
# usage: scripts/mixnet/load.sh [rpc url] [seconds, 0 = forever]
# env: MIXNET (default ~/mixnet/net; the rpc defaults to its first tempo
#      validator), RATE (tx/s, default 20), ACCOUNTS (default 10), FIRST
#      (default 0), MIX (weights of 1559, 0x76 protocol nonce, 2D reused,
#      2D fresh, expiring, fee token, access key, sponsored; default
#      "2 3 2 1 1 1 1 1"; missing weights are 0), TOKEN (default
#      pathUSD), FEE_TOKEN (default 0x20c0..01), GAS (default 300000),
#      MAXFEE (default twice eth_gasPrice), VALID (default 60),
#      MEMPOOL_OUT (files, or "auto": every tl validator's
#      MIXNET/data/<name>.journal.mempool; default none), MEMPOOL_ACCOUNTS
#      (default ACCOUNTS / 2 with MEMPOOL_OUT), BURST_EVERY (default 0: none),
#      BURST (default 300), REV_BURST (default 2), HOOK_BURST, HOOK, RESYNC
#      (default 20), LOAD_DIR (default MIXNET/load), LOAD_BIN, MNEMONIC, KEEP,
#      TL_TRACE (n > 0: LOAD_DIR/trace gets "L <hash's first 8 bytes>
#      <unix us>" at the send of each transaction whose hash's first byte
#      has its low n bits clear, as the tl validators' TL_TRACE samples)
set -u
D=$(cd "$(dirname "$0")" && pwd); R=$(cd "$D/../.." && pwd)
MIXNET=${MIXNET:-$HOME/mixnet/net}
RPC=${1:-}; SECS=${2:-0}
if [ -z "$RPC" ]; then
  for d in "$MIXNET"/run/*; do [ -f "$d/rpc" ] && [ "$(cat "$d/kind")" = tempo ] && { RPC=$(cat "$d/rpc"); break; }; done
fi
[ -n "$RPC" ] || { echo "load.sh: no rpc" >&2; exit 2; }
RATE=${RATE:-20}; ACCOUNTS=${ACCOUNTS:-10}; FIRST=${FIRST:-0}; MIX=${MIX:-2 3 2 1 1 1 1 1}
# node_load's C line: the first six weights before the tokens, the rest after
set -- $MIX 0 0 0 0 0 0 0 0; MIX6="$1 $2 $3 $4 $5 $6"; MIXX="$7 $8"
TOKEN=${TOKEN:-0x20c0000000000000000000000000000000000000}
FEE_TOKEN=${FEE_TOKEN:-0x20c0000000000000000000000000000000000001}
GAS=${GAS:-300000}; VALID=${VALID:-60}; RESYNC=${RESYNC:-20}
BURST_EVERY=${BURST_EVERY:-0}; BURST=${BURST:-300}; REV_BURST=${REV_BURST:-2}
HOOK_BURST=${HOOK_BURST:-0}; HOOK=${HOOK:-}
MNEMONIC=${MNEMONIC:-test test test test test test test test test test test junk}
W=${LOAD_DIR:-$MIXNET/load}; mkdir -p "$W"
BIN=${LOAD_BIN:-$W/node_load}
if [ ! -x "$BIN" ]; then
  for x in rt.tl node/hex.tl crypto/keccak.tl crypto/keccak_f.tl crypto/sha256.tl crypto/secp256k1.tl \
    crypto/secp256k1_sign.tl drivers/node_load.tl; do cat "$R/src-tl/$x"; printf '\n\034'; done |
    nice -n 10 "$R/seed/tlc" build0 > "$BIN.tmp" && chmod +x "$BIN.tmp" && mv "$BIN.tmp" "$BIN" || { echo "load.sh: build failed" >&2; exit 1; }
fi
MP=${MEMPOOL_OUT:-}
if [ "$MP" = auto ]; then
  MP=""
  for d in "$MIXNET"/run/*; do [ "$(cat "$d/kind" 2> /dev/null)" = tl-validator ] && MP="$MP $MIXNET/data/$(basename "$d").journal.mempool"; done
fi
if [ -n "$MP" ]; then MPA=${MEMPOOL_ACCOUNTS:-$((ACCOUNTS / 2))}; else MPA=0; fi
NR=$((ACCOUNTS - MPA))
rpc() { curl -sf -m "${2:-10}" -X POST -H 'content-type: application/json' --data @"$1" "$RPC"; }
q1() { curl -sf -m 10 -X POST -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":[${2:-}]}" "$RPC" | jq -r .result; }
CID=$(printf '%d' "$(q1 eth_chainId)") || { echo "load.sh: rpc $RPC down" >&2; exit 1; }
MAXFEE=${MAXFEE:-$(( $(printf '%d' "$(q1 eth_gasPrice)") * 2 ))}
NM=0x4e4f4e4345000000000000000000000000000000
KC=0xaaaaaaaa00000000000000000000000000000000
# "<key> <address> <access key> <its address>"
: > "$W/keys"
i=0
while [ "$i" -lt "$ACCOUNTS" ]; do
  k=$(cast wallet private-key "$MNEMONIC" $((FIRST + i))); a=$(cast wallet address --private-key "$k")
  ak=$(cast keccak "$k"); aa=$(cast wallet address --private-key "$ak")
  echo "$k $a $ak $aa" >> "$W/keys"; i=$((i + 1))
done
# the chain's nonces: "<sender> <protocol> <key1> .. <key4> <access key>"
# (-1 unread; the access key 1 when AccountKeychain getKey has it, else 0)
chain_nonces() {
  awk -v nm="$NM" -v kc="$KC" 'BEGIN { printf "[" } {
    a = tolower(substr($2, 3)); id = (NR - 1) * 6
    printf "%s{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"eth_getTransactionCount\",\"params\":[\"%s\",\"latest\"]}", (NR > 1 ? "," : ""), id, $2
    for (j = 1; j <= 4; j++) printf ",{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"eth_call\",\"params\":[{\"to\":\"%s\",\"data\":\"0x89535803000000000000000000000000%s%064x\"},\"latest\"]}", id + j, nm, a, j
    printf ",{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"eth_call\",\"params\":[{\"to\":\"%s\",\"data\":\"0xbc298553000000000000000000000000%s000000000000000000000000%s\"},\"latest\"]}", id + 5, kc, a, tolower(substr($4, 3))
  } END { printf "]" }' "$W/keys" > "$W/nq.json"
  rpc "$W/nq.json" 20 | jq -r 'sort_by(.id) | .[] | "\(.id) \(.result // "x")"' |
    awk 'function hx(s,  i, v) { s = tolower(s); sub(/^0x/, "", s); v = 0
        for (i = 1; i <= length(s); i++) v = v * 16 + index("0123456789abcdef", substr(s, i, 1)) - 1
        return v }
      { k = int($1 / 6)
        # getKey: KeyInfo, its expiry (third word) nonzero for a live key
        if ($1 % 6 == 5) x = ($2 == "x" ? -1 : (substr($2, 3 + 128, 64) ~ /[1-9a-f]/ ? 1 : 0)); else x = ($2 == "x" ? -1 : hx($2))
        v[k] = v[k] " " x } END { for (k in v) print k v[k] }' | sort -n
}
chain_nonces > "$W/chain" || { echo "load.sh: cannot read nonces" >&2; exit 1; }
[ "$(wc -l < "$W/chain")" = "$ACCOUNTS" ] || { echo "load.sh: nonce read incomplete" >&2; cat "$W/chain" >&2; exit 1; }
FRESH=$(( $(date +%s) * 1000 ))
# the driver's per-sender state: "<nonce> <n1> <n2> <n3> <n4> <fresh> <access
# key: 0 not authorized, 1 authorization sent, 2 authorized>"
awk -v f="$FRESH" '{ print $2, $3, $4, $5, $6, f, ($7 == 1 ? 2 : 0) }' "$W/chain" > "$W/state"; cp "$W/state" "$W/lprev"
G=0; TOT=0; TR=0; TM=0; NB=0; ERRS=0; LASTN=; KINDS="0 0 0 0 0 0 0 0"
: > "$W/errors"; : > "$W/resyncs"
send() { # send <X lines>
  awk -v nr="$NR" -v rf="$W/r.json" -v mf="$W/m" 'BEGIN { printf "[" > rf; printf "" > mf }
    $2 < nr { printf "%s{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"eth_sendRawTransaction\",\"params\":[\"%s\"]}", (n++ ? "," : ""), NR, $4 > rf; next }
    { print "T " $4 > mf; m++ }
    END { printf "]" > rf; print n + 0, m + 0 }' "$1" > "$W/nm"
  read -r nr nm < "$W/nm"
  # whole lines under the file's lock: several load.sh may feed one mempool
  for f in $MP; do { flock 9; cat "$W/m" >> "$f"; } 9> "$f.lock"; done
  if [ "$nr" -gt 0 ]; then
    rpc "$W/r.json" 30 > "$W/resp" || echo '[{"error":{"message":"batch failed"}}]' > "$W/resp"
    e=$(jq -r '.[] | .error.message // empty' "$W/resp" 2> /dev/null | tee -a "$W/errors" | wc -l)
    ERRS=$((ERRS + e))
  fi
  TR=$((TR + nr)); TM=$((TM + nm)); LASTN="n=$((nr + nm)) rpc=$nr mp=$nm err=$ERRS"
}
gen() { # gen <count> <reverse 0|1> [hook after half]
  { echo "C $CID $MAXFEE $GAS $(date +%s) $1 $G $VALID $MIX6 $TOKEN $FEE_TOKEN $MIXX"
    paste -d ' ' "$W/keys" "$W/state" | awk '{ print "K", $1, $2, $5, $6, $7, $8, $9, $10, $3, $4, $11 }'; } > "$W/in"
  "$BIN" < "$W/in" > "$W/out" || { echo "load.sh: generator failed ($?)" >&2; return 1; }
  G=$((G + $1))
  awk '$1 == "S" { print $3, $4, $5, $6, $7, $8, $9 }' "$W/out" > "$W/state"
  KINDS=$(awk -v k="$KINDS" 'BEGIN { split(k, c, " ") } $1 == "X" { c[$3 + 1]++ } END { for (i = 1; i <= 8; i++) printf "%s%d", (i > 1 ? " " : ""), c[i] }' "$W/out")
  if [ "$2" = 1 ]; then awk '$1 == "X"' "$W/out" | tac > "$W/x"; else awk '$1 == "X"' "$W/out" > "$W/x"; fi
  if [ -n "${3:-}" ]; then
    h=$(( $(wc -l < "$W/x") / 2 ))
    head -n "$h" "$W/x" > "$W/x1"; tail -n +$((h + 1)) "$W/x" > "$W/x2"
    send "$W/x1"; echo "load $(date +%s) hook: $3"; (sh -c "$3" >> "$W/hook.out" 2>&1 &); send "$W/x2"
  else
    [ "${TL_TRACE:-0}" != 0 ] && tt=$(date +%s%6N)
    send "$W/x"
    [ "${TL_TRACE:-0}" != 0 ] && awk -v t="$tt" -v n="$TL_TRACE" 'function hv(c) { return index("0123456789abcdef", c) - 1 }
      $1 == "H" && (hv(substr($2, 1, 1)) * 16 + hv(substr($2, 2, 1))) % (2 ^ n) == 0 { print "L", $2, t }' "$W/out" >> "$W/trace"
  fi
  [ "${KEEP:-0}" = 1 ] && awk -v t="$(date +%s)" -v nr="$NR" '{ print t, ($2 < nr ? "r" : "m"), $2, $3, $4 }' "$W/x" >> "$W/sent"
  TOT=$((TOT + $1))
}
resync() {
  chain_nonces > "$W/chain.new" || return 0
  [ "$(wc -l < "$W/chain.new")" = "$ACCOUNTS" ] || return 0
  # per counter: the chain's nonce unchanged since the last read although the
  # transaction with that nonce was signed before it (the counter was ahead).
  # The access key: authorized once the chain has it; an authorization
  # still missing a resync period after it was sent is sent again.
  # (columns: chain 1..7, chain.new 8..14, state 15..21, lprev 22..28)
  paste -d ' ' "$W/chain" "$W/chain.new" "$W/state" "$W/lprev" | awk -v t="$(date +%s)" -v rf="$W/resyncs" '{
    out = ""
    for (j = 0; j < 5; j++) { o = $(2 + j); c = $(9 + j); l = $(15 + j); lp = $(22 + j)
      if (c >= 0 && c == o && lp > c && l > c) { printf "load %s resync sender %d key %d %d -> %d\n", t, $1, j, l, c >> rf; l = c }
      out = out l " " }
    a = $21
    if ($14 == 1) a = 2
    else if ($14 == 0 && (a == 2 || (a == 1 && $28 == 1))) { printf "load %s resync sender %d access key %d -> 0\n", t, $1, a >> rf; a = 0 }
    print out $20, a }' > "$W/state.new" && mv "$W/state.new" "$W/state"
  mv "$W/chain.new" "$W/chain"; cp "$W/state" "$W/lprev"
}
summary() {
  echo "load summary: secs=$(( $(date +%s) - T0 )) sent=$TOT rpc=$TR mempool=$TM bursts=$NB rpc_errors=$ERRS resyncs=$(wc -l < "$W/resyncs") kinds=$(echo $KINDS | tr ' ' /)"
  [ -s "$W/errors" ] && sed 's/[0-9][0-9]*/N/g' "$W/errors" | sort | uniq -c | sort -rn | head -10
}
trap 'summary; exit 0' INT TERM
T0=$(date +%s); STEADY=0; NEXTB=$((T0 + BURST_EVERY)); NEXTR=$((T0 + RESYNC))
echo "load: rpc=$RPC chain=$CID rate=$RATE senders=$ACCOUNTS (mempool $MPA:$MP) mix=[$MIX6 $MIXX] maxfee=$MAXFEE access_keys=$(awk '$7 == 2' "$W/state" | wc -l)"
while :; do
  ts=$(date +%s.%N); now=${ts%.*}
  [ "$SECS" -gt 0 ] && [ $((now - T0)) -ge "$SECS" ] && break
  # RATE a second on average however long a tick takes
  n=$(awk -v a="$ts" -v t="$T0" -v r="$RATE" -v s="$STEADY" 'BEGIN { n = int((a - t + 1) * r) - s; print (n < 0 ? 0 : n) }')
  STEADY=$((STEADY + n))
  [ "$n" -gt 0 ] && gen "$n" 0
  echo "load $now $LASTN"
  if [ "$BURST_EVERY" -gt 0 ] && [ "$now" -ge "$NEXTB" ]; then
    NB=$((NB + 1)); NEXTB=$((now + BURST_EVERY))
    rev=0; [ "$NB" = "$REV_BURST" ] && rev=1
    hk=; [ "$NB" = "$HOOK_BURST" ] && hk=$HOOK
    gen "$BURST" "$rev" "$hk"
    echo "load $now burst $NB rev=$rev $LASTN"
  fi
  if [ "$now" -ge "$NEXTR" ]; then resync; NEXTR=$((now + RESYNC)); fi
  sl=$(awk -v a="$ts" -v b="$(date +%s.%N)" 'BEGIN { s = 1 - (b - a); if (s < 0) s = 0; printf "%.3f", s }')
  sleep "$sl"
done
summary
