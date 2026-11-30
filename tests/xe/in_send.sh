#!/bin/bash
# tests/xe/in.sh's calls (tests/node/pipe_devnet/run.sh LONE_HOOK): to the
# lone validator's RPC on port $1, eth_sendRawTransaction requests as curl
# sends them, each answer one line in $2.ans, in order:
#   1. N txgen tip20 transactions (drivers/node_load.tl kind 8: 0x76 on the
#      expiring nonce, one TIP-20 transfer or transferWithMemo, pathUSD fees)
#      from the funded senders: hot, admitted;
#   2. the first 10 each again right after it: "already known", or
#      "expiring nonce transaction already included" when a block took the
#      original meanwhile (their ids in $2.dups);
#   2b. NG general transactions from other funded senders (node_load kinds
#      0, 1, 2, 3, 5 and 7: an EIP-1559 TIP-20 transfer, 0x76 transfers on
#      the protocol nonce, on 2D nonce keys and on a fresh 2D key, one
#      paying its fee in pathUSD, one sponsored by a fee payer): not xe's
#      hot shape, so pl_admit admits them and xe's pipeline takes them from
#      the mempool as general records;
#   3. 5 from senders the genesis does not fund: refused for their balance;
#   4. 5 whose valid_before passed: refused;
#   5. 5 not valid yet (valid_after an hour ahead): refused;
#   5b. U hot transfers from funded senders whose max fee (0.1 gwei) is
#      below every base fee the chain takes (T7's floor is 0.6 gwei):
#      pl_admit takes them into its queued subpool (their hash as the
#      result), and admission refuses them (XAD_R_FEE) to today's path, so
#      none reaches xe's ready queue; their ids in $2.under, their hashes
#      left out of the landing waits (they never land);
#   5c. once those landed, NM (8) hot transferWithMemo from senders of step 1
#      (their balances known to admission: admitted at the first verdict,
#      no refusal code before), half with the calldata at an even offset of
#      the raw bytes (a 1-byte priority fee), then half at an odd one: the
#      offsets walked from each one's RLP ($2.cdo: offset, selector, data
#      length, memo; both parities required), and once they landed each
#      receipt's TransferWithMemo memo topic checked against the 32 bytes at
#      offset + 68 ($2.memo: "<checked> <odd> <even> <bad>", the bad in
#      $2.memobad);
#   6. once every admitted one landed, the first 5 again: refused as included;
# while a poller checks that every block eth_blockNumber reports is readable at
# once with a receipt for each of its transactions ($2.rpc: checks failures);
# then waits for each admitted one's receipt (the count in $2.landed), reads
# every block from 1 to the head and the first block's receipts ($2.keep),
# and lists the validator's processes (pid ppid rss_kB name pss_kB) in $2.ps.
#
# Built for a slow, loaded host: no call's failure ends the script (each is
# reported in $2.hookerr, a line naming what failed); a request waits up to
# IN_REQ_S (600) s for its answer; the landing wait follows progress, giving
# up only after IN_STALL (180) s without a new receipt; the hot
# transactions' valid_before is IN_VB (270) s ahead (admission and pl_admit
# take at most 300), so the repeats after inclusion stay in their window;
# the script stops at once when the validator (pid $5) exits, and its
# poller ends with it (a trap), so nothing keeps polling the port.
# usage: in_send.sh <rpc port> <prefix> <node_keys> <node_load> [validator pid]   env: N (40), NG (30), NM (8), U (2)
set -u
PORT=$1; PFX=$2; KEYS=$3; LOAD=$4; VPID=${5:-}; N=${N:-40}; NG=${NG:-30}; NM=${NM:-8}; U=${U:-2}
REQ=${IN_REQ_S:-600}; STALL=${IN_STALL:-180}; VB=${IN_VB:-270}
P0=0x20c0000000000000000000000000000000000000; P1=0x20c0000000000000000000000000000000000001
NOW=$(date +%s); T0=$NOW
: > "$PFX.hookerr"
err() { echo "in_send: $*" >> "$PFX.hookerr"; echo "in_send: $*" >&2; }
PP=
cleanup() { touch "$PFX.stop"; [ -z "$PP" ] || kill "$PP" 2> /dev/null; }
trap cleanup EXIT
trap 'err "terminated"; exit 1' INT TERM HUP
# 1 while the validator runs (always 1 without its pid)
alive() { [ -z "$VPID" ] || kill -0 "$VPID" 2> /dev/null; }
gone() { alive && return 1; err "the validator (pid $VPID) exited $1"; exit 1; }
sign() { # sign <out> <count> <the C line past the count> <keys file> [a Z line: the payments mix]   env: MF (max fee, 40 gwei)
  { echo "C 1337 ${MF:-40000000000} 300000 $NOW $2 $3"; cat "$4"; [ -z "${5:-}" ] || echo "$5"; } | "$LOAD" | awk '$1 == "X" { print $4 }' > "$1"
  [ "$(wc -l < "$1")" = "$2" ] || { err "node_load signed $(wc -l < "$1") of $2 for $1"; exit 1; }
}
"$KEYS" 0 200 | awk '{ $4 = 1; print }' > "$PFX.k1"
"$KEYS" 5000 10 > "$PFX.k2"
"$KEYS" 300 40 | awk '{ $4 = 1; print }' > "$PFX.k3"
# C <chain> <max fee> <gas> <now> <count> <first> <valid secs> <w1559> <wproto> <w2d> <wfresh> <wexp> <wfee>
#   <token> <fee token> <wkey> <wsponsor> [<wexpfee> [<valid after> <prio> <value>]]
# the hot ones half transfer, half transferWithMemo (Z: seed 7, weights 1 1 0 0); every
# field ahead of kind 8's calldata has a fixed size here, so a transfer's calldata
# starts at byte 50 of the raw bytes and a memo's at 51 (step 5c covers both parities)
sign "$PFX.tx1" "$N" "0 $VB 0 0 0 0 0 0 $P1 $P0 0 0 1" "$PFX.k1" "Z 7 1 1 0 0 0 0"
sign "$PFX.tx2" "$NG" "1000 3600 1 1 1 1 0 1 $P1 $P0 0 1" "$PFX.k3"
sign "$PFX.tx3" 5 "0 $VB 0 0 0 0 0 0 $P1 $P0 0 0 1" "$PFX.k2"
NOW=$((T0 - 600)); sign "$PFX.tx4" 5 "0 $VB 0 0 0 0 0 0 $P1 $P0 0 0 1" "$PFX.k1"; NOW=$T0
sign "$PFX.tx5" 5 "2000 $VB 0 0 0 0 0 0 $P1 $P0 0 0 1 $((NOW + 3600)) 0 0" "$PFX.k1"
MF=100000000 sign "$PFX.txu" "$U" "180 $VB 0 0 0 0 0 0 $P1 $P0 0 0 1" "$PFX.k1"
: > "$PFX.dups"
: > "$PFX.under"
: > "$PFX.ans"
rpc() { curl -s -m 30 -X POST -H 'content-type: application/json' --data "$1" "http://127.0.0.1:$PORT" 2> /dev/null || :; }
# a JSON-RPC answer's result: 1 null, 0 not null, 2 no answer at all
isnull() { [ -n "$1" ] || { echo 2; return; }; case $(echo "$1" | jq -r '.result == null' 2> /dev/null) in true) echo 1 ;; false) echo 0 ;; *) echo 2 ;; esac; }
# meanwhile, the RPC's consistency while they arrive and land: each block
# eth_blockNumber reports readable at once (eth_getBlockByNumber not null),
# each of its transactions with a receipt; "<checks> <failures>" in
# $PFX.rpc, the failures in $PFX.rpcbad (a call with no answer counts as
# neither)
poll() {
  local c=0 b=0 bn blk h r me=$1
  : > "$PFX.rpcbad"
  echo "0 0" > "$PFX.rpc"
  while [ ! -e "$PFX.stop" ] && kill -0 "$me" 2> /dev/null && alive; do
    bn=$(rpc '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' | jq -r '.result // empty' 2> /dev/null)
    if [ -z "$bn" ]; then sleep 0.2; continue; fi
    blk=$(rpc "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"eth_getBlockByNumber\",\"params\":[\"$bn\",false]}")
    case $(isnull "$blk") in
    1) c=$((c + 1)); b=$((b + 1)); echo "block $bn: null" >> "$PFX.rpcbad" ;;
    0) c=$((c + 1))
       for h in $(echo "$blk" | jq -r '.result.transactions[]?' 2> /dev/null); do
         r=$(rpc "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"eth_getTransactionReceipt\",\"params\":[\"$h\"]}")
         case $(isnull "$r") in
         1) c=$((c + 1)); b=$((b + 1)); echo "block $bn tx $h: no receipt" >> "$PFX.rpcbad" ;;
         0) c=$((c + 1)) ;;
         esac
       done ;;
    esac
    echo "$c $b" > "$PFX.rpc"
    sleep 0.05
  done
}
rm -f "$PFX.stop"
poll $$ &
PP=$!
i=0
send() {
  i=$((i + 1))
  local a
  a=$(curl -s -m "$REQ" -X POST -H 'content-type: application/json' --data "{\"method\":\"eth_sendRawTransaction\",\"params\":[\"$1\"],\"id\":$i,\"jsonrpc\":\"2.0\"}" "http://127.0.0.1:$PORT" 2> /dev/null)
  if [ -z "$a" ]; then
    gone "before answering request $i"
    err "request $i: no answer within $REQ s"
    a='{"error":"no answer"}'
  fi
  echo "$a" >> "$PFX.ans"
}
# the first 10 each sent twice in a row (the repeat's answer is one of two
# classes, as the timing of a block makes it: in.sh compares by class)
k=0
while read -r t; do
  send "$t"
  k=$((k + 1))
  if [ "$k" -le 10 ]; then
    send "$t"
    echo "$i" >> "$PFX.dups"
  fi
done < "$PFX.tx1"
while read -r t; do send "$t"; done < "$PFX.tx2"
while read -r t; do send "$t"; done < "$PFX.tx3"
while read -r t; do send "$t"; done < "$PFX.tx4"
while read -r t; do send "$t"; done < "$PFX.tx5"
while read -r t; do send "$t"; echo "$i" >> "$PFX.under"; done < "$PFX.txu"
# every admitted transaction's receipt but the underpriced ones' (step 5b:
# they never land), waiting while they keep landing (the count in
# $PFX.landed)
land() {
  awk -v l="$(tr '\n' ' ' < "$PFX.under")" 'BEGIN { n = split(l, x, " "); for (j = 1; j <= n; j++) u[x[j]] = 1 } !(FNR in u)' "$PFX.ans" \
    | grep -o '"result":"0x[0-9a-f]*"' | cut -d'"' -f4 > "$PFX.hashes"
  total=$(wc -l < "$PFX.hashes"); got=0; last=-1; tp=$(date +%s)
  while :; do
    gone "while its transactions landed"
    got=0
    while read -r h; do
      case $(rpc "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getTransactionReceipt\",\"params\":[\"$h\"]}") in *'"blockNumber"'*) got=$((got + 1)) ;; esac
    done < "$PFX.hashes"
    [ "$got" -lt "$total" ] || break
    if [ "$got" -gt "$last" ]; then last=$got; tp=$(date +%s); fi
    if [ $(( $(date +%s) - tp )) -ge "$STALL" ]; then err "landing: $got of $total landed, none more in $STALL s"; break; fi
    sleep 1
  done
  echo "$got" > "$PFX.landed"
}
land
# 5c: hot transferWithMemo from step 1's first senders (global indexes 200..:
# senders 0.., their balances known to admission since their step 1 ones
# landed), signed now; the first half with a priority fee of 1 (a 1-byte
# item: the calldata at an even offset), the rest with the max fee (a 6-byte
# item: odd). (The leg's first one may still wait for its sender's balance,
# then carries the refusal code a verdict must drop: the odd ones come after.)
NOW=$(date +%s)
sign "$PFX.tx7a" $((NM / 2)) "200 $VB 0 0 0 0 0 0 $P1 $P0 0 0 1 0 2 0" "$PFX.k1" "Z 7 0 1 0 0 0 0"
sign "$PFX.tx7b" $((NM - NM / 2)) "$((200 + NM / 2)) $VB 0 0 0 0 0 0 $P1 $P0 0 0 1" "$PFX.k1" "Z 7 0 1 0 0 0 0"
NOW=$T0
cat "$PFX.tx7a" "$PFX.tx7b" > "$PFX.tx7"
# each one's calldata walked from its RLP (0x76, the list, chain id, priority
# fee, max fee, gas, the calls' list, the call's list, to, value, then the
# data): "<offset> <selector> <data bytes> <the 32 bytes at offset + 68>"
awk 'function b(i) { return (index(X, substr(h, 2 * i + 1, 1)) - 1) * 16 + index(X, substr(h, 2 * i + 2, 1)) - 1 }
function be(i, n,   v, j) { v = 0; for (j = 0; j < n; j++) v = v * 256 + b(i + j); return v }
function item(p,   x, l) { x = b(p); if (x < 128) { D = p; L = 1 } else if (x <= 183) { D = p + 1; L = 1 + x - 128 } else { l = x - 183; D = p + 1 + l; L = 1 + l + be(p + 1, l) } }
function list(p,   x) { x = b(p); return x <= 247 ? p + 1 : p + 1 + x - 247 }
BEGIN { X = "0123456789abcdef" }
{ h = tolower(substr($1, 3)); if (b(0) != 118) { print "-1 - 0 -"; next }
  p = list(1); for (k = 0; k < 4; k++) { item(p); p += L }
  p = list(list(p)); item(p); p += L; item(p); p += L; item(p)
  print D, substr(h, 2 * D + 1, 8), L - (D - p), substr(h, 2 * (D + 68) + 1, 64) }' "$PFX.tx7" > "$PFX.cdo"
odd=$(awk '$2 == "95777d59" && $3 == 100 && $1 % 2 == 1' "$PFX.cdo" | wc -l)
even=$(awk '$2 == "95777d59" && $3 == 100 && $1 % 2 == 0' "$PFX.cdo" | wc -l)
[ "$((odd + even))" = "$NM" ] && [ "$odd" -ge 1 ] && [ "$even" -ge 1 ] || err "the memo leg's calldata: $odd at odd offsets, $even at even ones, of $NM transferWithMemo ($(cut -d' ' -f1-3 "$PFX.cdo" | tr '\n' ','))"
s7=$i
while read -r t; do send "$t"; done < "$PFX.tx7"
land
# their receipts: success, and the TransferWithMemo memo topic the raw bytes'
: > "$PFX.memobad"
mc=0; mb=0; j=0
while read -r off sel dl memo; do
  j=$((j + 1))
  h=$(sed -n "$((s7 + j))p" "$PFX.ans" | grep -o '"result":"0x[0-9a-f]*"' | cut -d'"' -f4)
  mc=$((mc + 1))
  if [ -z "$h" ]; then mb=$((mb + 1)); echo "memo $j (offset $off): not admitted" >> "$PFX.memobad"; continue; fi
  r=$(rpc "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"eth_getTransactionReceipt\",\"params\":[\"$h\"]}")
  case $(echo "$r" | jq -r --arg m "0x$memo" '.result.status == "0x1" and ([.result.logs[]?.topics[]?] | index($m) != null)' 2> /dev/null) in
  true) ;;
  *) mb=$((mb + 1)); echo "memo $j (offset $off) $h: want 0x$memo, receipt topics $(echo "$r" | jq -c '[.result.status, [.result.logs[]?.topics[3]?]]' 2> /dev/null)" >> "$PFX.memobad" ;;
  esac
done < "$PFX.cdo"
echo "$mc $odd $even $mb" > "$PFX.memo"
# the first 5 again, now that they landed: refused as included in both runs,
# while still in their valid_before window
left=$((T0 + VB - $(date +%s)))
[ "$left" -ge 20 ] || err "the repeats after inclusion leave $left s of their valid_before window (the run took $(( $(date +%s) - T0 )) s of IN_VB=$VB): their answers will be expiry errors"
head -n 5 "$PFX.tx1" > "$PFX.tx6"
while read -r t; do send "$t"; done < "$PFX.tx6"
touch "$PFX.stop"
wait "$PP" 2> /dev/null
PP=
# the RPC keeps every block: each number from 1 to the head readable, and
# every transaction of the first block that holds some with a receipt
# ("<blocks> <missing blocks> <receipts> <missing receipts>" in $PFX.keep;
# a call with no answer is tried 3 times, then counted as missing)
get3() { local a j; for j in 1 2 3; do a=$(rpc "$1"); [ "$(isnull "$a")" = 2 ] || { echo "$a"; return; }; sleep 1; done; echo ""; }
: > "$PFX.keepbad"
hd=$(rpc '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' | jq -r '.result // "0x0"' 2> /dev/null)
hn=$(( ${hd:-0} )); mb=0; first=""
for b in $(seq 1 "$hn"); do
  blk=$(get3 "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"eth_getBlockByNumber\",\"params\":[\"$(printf '0x%x' "$b")\",false]}")
  v=$(isnull "$blk")
  if [ "$v" != 0 ]; then mb=$((mb + 1)); echo "block $b: $([ "$v" = 1 ] && echo null || echo 'no answer')" >> "$PFX.keepbad"; continue; fi
  if [ -z "$first" ] && [ "$(echo "$blk" | jq -r '.result.transactions | length' 2> /dev/null || echo 0)" -gt 0 ]; then first=$b; echo "$blk" | jq -r '.result.transactions[]' > "$PFX.first"; fi
done
nr=0; mr=0
if [ -n "$first" ]; then
  while read -r h; do
    nr=$((nr + 1))
    r=$(get3 "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"eth_getTransactionReceipt\",\"params\":[\"$h\"]}")
    if [ "$(isnull "$r")" != 0 ]; then mr=$((mr + 1)); echo "block $first tx $h: no receipt" >> "$PFX.keepbad"; fi
  done < "$PFX.first"
fi
echo "$hn $mb $nr $mr" > "$PFX.keep"
# the validator's processes (its session: setsid), each one's RSS and PSS
# (kB, /proc/<pid>/smaps_rollup) and name, into $PFX.ps
if [ -n "$VPID" ]; then
  for p in $(ps -o pid= --sid "$VPID" 2> /dev/null); do
    pss=$(awk '$1 == "Pss:" { print $2 }' "/proc/$p/smaps_rollup" 2> /dev/null)
    echo "$p $(ps -o ppid=,rss=,comm= -p "$p" 2> /dev/null | awk '{ print $1, $2, $3 }') ${pss:-0}"
  done > "$PFX.ps"
fi
echo "in_send: $(wc -l < "$PFX.ans") answers, $got of $total admitted landed in $(( $(date +%s) - T0 )) s"
exit 0
