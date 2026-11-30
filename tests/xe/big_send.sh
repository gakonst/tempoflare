#!/bin/bash
# tests/xe/big.sh's calls (tests/node/pipe_devnet/run.sh LONE_HOOK): blocks
# of 30,000+ transactions through xe's intake, then read back over the lone
# validator's RPC (port $1). The steps:
#   1. WARM + N_BIG (34,000) transfers signed ahead by node_load (kind 8: 0x76 on
#      the expiring nonce, one TIP-20 transfer, pathUSD fees: xe's hot shape,
#      valid 120 s, so signing does not expire them) from the 1000 senders
#      the genesis funds, in SIGNP (4) node_load runs at once;
#   2. WARM (500) sent first, until they land: xe's selection takes
#      at most PR_COLD (4,096) transactions until it measured their cost
#      (src-tl/xe/xe_pipe.tl xe_sel_take), then the build deadline (big.sh's
#      VAL_K) over that cost, up to PR_MAXTX (32,768);
#   3. right after a block is finalized (eth_blockNumber moves), the N_BIG
#      sent, one eth_sendRawTransaction request each (xe's front workers
#      take single requests; a JSON batch goes today's path), pipelined over
#      CONNS (16) keep-alive connections (tests/xe/big_post.py): with the
#      long cadence big.sh gives (VAL_T) most land in the next block; every
#      one must be admitted (a hash answered) by xe's admission (its stats
#      line in $2.err: all admitted, none general from today's mempool);
#   4. up to WAIT (120) s until the chain above that block holds them all;
#   5. every block 0..head read (eth_getBlockByNumber, hashes only): none
#      null; "<n> <txs> <hash>" per height in $2.blocks;
#   6. the biggest block (at least MIN_BIG, 30,000, transactions) read with
#      its transactions (eth_getBlockByNumber full, $2.bigb.json: the
#      result) and its receipts (eth_getBlockReceipts, $2.bigr.json): one
#      receipt a transaction, each naming its transaction's hash and index,
#      the block's hash and number, status 1, cumulativeGasUsed increasing
#      to the block's gasUsed; the same hashes as step 5's read;
#   7. the validator still alive and answering after those reads (a read
#      that halts it: exit 99).
# Prints one "big_send: ok"/"big_send: FAIL" line per check; exits 1 on any
# failure.
# usage: big_send.sh <rpc port> <prefix> <node_keys> <node_load> [validator pid]
#   env: N_BIG (34000), MIN_BIG (30000), WARM (500), CONNS (16), SIGNP (4), WAIT (120)
set -eu
PORT=$1; PFX=$2; KEYS=$3; LOAD=$4; VPID=${5:-}
N_BIG=${N_BIG:-34000}; MIN_BIG=${MIN_BIG:-30000}; WARM=${WARM:-500}; CONNS=${CONNS:-16}; SIGNP=${SIGNP:-4}; WAIT=${WAIT:-120}
P0=0x20c0000000000000000000000000000000000000; P1=0x20c0000000000000000000000000000000000001
fail=0
ok() { echo "big_send: ok   $*"; }
bad() { echo "big_send: FAIL $*"; fail=1; }
now_ms() { date +%s%3N; }
rpc() { curl -sf -m 120 -X POST -H 'content-type: application/json' --data-binary @- "http://127.0.0.1:$PORT"; }
call() { printf '{"jsonrpc":"2.0","id":1,"method":"%s","params":%s}' "$1" "$2" | rpc; }
head_n() { local h; h=$(call eth_blockNumber '[]' | jq -r '.result // empty' 2> /dev/null || :); [ -n "$h" ] && echo $((h)); }
alive() { [ -z "$VPID" ] || kill -0 "$VPID" 2> /dev/null; }
# blocks <from> <to>: "<n> <txs> <hash>" per height ("<n> null" when it answers none)
blocks() {
  local a=$1 b
  while [ "$a" -le "$2" ]; do
    b=$((a + 49)); [ $b -le "$2" ] || b=$2
    seq "$a" $b | awk '{ printf "%s{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"eth_getBlockByNumber\",\"params\":[\"0x%x\",false]}", (NR > 1 ? "," : "["), $1, $1 } END { print "]" }' |
      rpc | jq -r 'sort_by(.id)[] | if .result then "\(.id) \(.result.transactions | length) \(.result.hash)" else "\(.id) null" end' || return 1
    a=$((b + 1))
  done
}

# 1. sign
t=$(now_ms)
"$KEYS" 0 1000 | awk '{ $4 = 1; print }' > "$PFX.bk"
NT=$((N_BIG + WARM)); NOW=$(date +%s); per=$(( (NT + SIGNP - 1) / SIGNP )); i=0
while [ $i -lt "$SIGNP" ]; do
  f=$((i * per)); c=$per; [ $((f + c)) -le "$NT" ] || c=$((NT - f))
  { echo "C 1337 40000000000 300000 $NOW $c $f 120 0 0 0 0 0 0 $P1 $P0 0 0 1"; cat "$PFX.bk"; } | "$LOAD" | awk '$1 == "X" { print $4 }' > "$PFX.btx.$i" &
  i=$((i + 1))
done
wait
cat "$PFX".btx.[0-9]* > "$PFX.all"; rm -f "$PFX".btx.[0-9]*
[ "$(wc -l < "$PFX.all")" = "$NT" ] || { bad "node_load signed $(wc -l < "$PFX.all") of $NT"; exit 1; }
head -n "$WARM" "$PFX.all" > "$PFX.wtx"; tail -n +"$((WARM + 1))" "$PFX.all" > "$PFX.btx"; rm -f "$PFX.all"
echo "big_send: $NT transfers signed in $(( ($(now_ms) - t) / 1000 )) s"

# 2. the warm-up
if [ "$WARM" -gt 0 ]; then
  h0=$(head_n)
  python3 -I "$(dirname "$0")/big_post.py" "$PORT" "$PFX.wtx" "$PFX.wans" "$CONNS" 32 || :
  wa=$(grep -c '"result":"0x[0-9a-f]\{64\}"' "$PFX.wans" || :); end=$(( $(now_ms) + 60000 )); inc=0
  while [ "$inc" -lt "$wa" ] && [ "$(now_ms)" -lt $end ] && alive; do
    sleep 0.5; hd=$(head_n || echo "$h0")
    [ "$hd" -le "$h0" ] || inc=$(blocks $((h0 + 1)) "$hd" | awk '$2 != "null" { s += $2 } END { print s + 0 }' || echo 0)
  done
  [ "$wa" = "$WARM" ] && [ "$inc" -ge "$wa" ] && ok "warm-up: $WARM transfers admitted and included" || bad "warm-up: $wa of $WARM admitted, $inc included"
fi

# 3. send, right after a block
h0=$(head_n); end=$(( $(now_ms) + 30000 ))
while [ "$(head_n)" = "$h0" ] && [ "$(now_ms)" -lt $end ]; do sleep 0.02; done
h0=$(head_n); t=$(now_ms)
python3 -I "$(dirname "$0")/big_post.py" "$PORT" "$PFX.btx" "$PFX.bans" "$CONNS" 32 || :
sent_ms=$(( $(now_ms) - t ))
adm=$(grep -c '"result":"0x[0-9a-f]\{64\}"' "$PFX.bans" || :)
if [ "$adm" = "$N_BIG" ]; then ok "all $N_BIG transfers admitted in $sent_ms ms after block $h0 ($(( N_BIG * 1000 / (sent_ms + 1) )) tx/s)"
else bad "$adm of $N_BIG transfers admitted in $sent_ms ms: $(grep -v '"result":"0x' "$PFX.bans" | head -n 2 | tr '\n' ' ' | cut -c1-300)"; fi

# 4. until the chain above h0 holds them
end=$(( $(now_ms) + WAIT * 1000 )); inc=0
while :; do
  hd=$(head_n || :)
  if [ -n "$hd" ] && [ "$hd" -gt "$h0" ]; then
    inc=$(blocks $((h0 + 1)) "$hd" | awk '$2 != "null" { s += $2 } END { print s + 0 }' || echo 0)
  fi
  [ "$inc" -lt "$adm" ] && [ "$(now_ms)" -lt $end ] && alive || break
  sleep 0.5
done
[ "$inc" -ge "$adm" ] && [ "$adm" -gt 0 ] && ok "all $adm included by height $hd, $(( ($(now_ms) - t) / 1000 )) s after the first send" ||
  bad "$inc of $adm included by height ${hd:-?} after $WAIT s$(alive || echo ': the validator exited')"

# admission's stats line: node: xin in/adm/rdy/fin/pool <in>/<admitted>/... refused mp/big/fp <general from the mempool>/...
xa=$(grep -h 'node: xin in/adm' "$PFX.err" "$PFX.out" 2> /dev/null | sed -n 's|.*fin/pool [0-9]*/\([0-9]*\)/.* mp/big/fp \([0-9]*\)/.*|\1 \2|p' | sort -n | tail -n 1)
# (the first transactions, sent before the head's gas table is published to
# the front workers, take today's path and come back as general records:
# at most the warm-up's)
xh=$(echo "$xa" | cut -d' ' -f1); xg=$(echo "$xa" | cut -d' ' -f2)
[ $(( ${xh:-0} + ${xg:-0} )) -ge "$NT" ] 2> /dev/null && [ "${xg:-0}" -le "$WARM" ] &&
  ok "xe's admission took all $NT (admitted/general: $xa)" || bad "xe's admission: admitted/general ${xa:-none} of $NT (its stats line; general at most $WARM)"

# 5. every block
hd=$(head_n || echo 0)
if blocks 0 "$hd" > "$PFX.blocks"; then
  nn=$(grep -c ' null$' "$PFX.blocks" || :)
  [ "$nn" = 0 ] && [ "$(wc -l < "$PFX.blocks")" = $((hd + 1)) ] && ok "blocks 0..$hd all read over rpc, none null" ||
    bad "of blocks 0..$hd, $nn null: $(grep ' null$' "$PFX.blocks" | head -n 3 | awk '{ print $1 }' | tr '\n' ' ')"
else bad "blocks 0..$hd: rpc read failed$(alive || echo ': the validator exited')"; fi
read -r bn bt _ < <(awk '$2 != "null" && $2 + 0 > m { m = $2 + 0; l = $0 } END { print (l == "" ? "0 0 -" : l) }' "$PFX.blocks")
echo "big_send: transactions per block with any: $(awk '$2 != "null" && $2 > 0 { printf "%s%d:%d", s, $1, $2; s = " " }' "$PFX.blocks")"
[ "$bt" -ge "$MIN_BIG" ] && ok "the biggest block, $bn, holds $bt transactions (at least $MIN_BIG)" || bad "the biggest block, $bn, holds $bt transactions (want at least $MIN_BIG)"

# 6. the biggest block and its receipts
bx=$(printf '0x%x' "$bn")
call eth_getBlockByNumber "[\"$bx\",true]" | jq '.result' > "$PFX.bigb.json" || :
call eth_getBlockReceipts "[\"$bx\"]" | jq '.result' > "$PFX.bigr.json" || :
if [ "$(jq -r 'type' "$PFX.bigb.json" 2> /dev/null)" != object ]; then bad "eth_getBlockByNumber($bn, true): $(head -c 200 "$PFX.bigb.json")$(alive || echo '; the validator exited')"
elif [ "$(jq -r 'type' "$PFX.bigr.json" 2> /dev/null)" != array ]; then bad "eth_getBlockReceipts($bn): $(head -c 200 "$PFX.bigr.json")$(alive || echo '; the validator exited')"
else
  nb=$(jq '.transactions | length' "$PFX.bigb.json"); nr=$(jq 'length' "$PFX.bigr.json")
  [ "$nb" = "$bt" ] && [ "$nr" = "$nb" ] && ok "block $bn: $nb transactions with their bodies, $nr receipts" || bad "block $bn: $nb transactions with their bodies (hashes only: $bt), $nr receipts"
  # the hashes as step 5's call gives them
  call eth_getBlockByNumber "[\"$bx\",false]" | jq -r '.result.transactions[]' > "$PFX.bigh" || :
  jq -r '.transactions[].hash' "$PFX.bigb.json" | cmp -s - "$PFX.bigh" && ok "block $bn: the same transaction hashes with and without bodies" || bad "block $bn: its transaction hashes differ with and without bodies"
  # each receipt against its transaction, and the gas
  m=$(jq -n -r --slurpfile b "$PFX.bigb.json" --slurpfile r "$PFX.bigr.json" '
    def hx: ltrimstr("0x") | ascii_downcase | explode | reduce .[] as $c (0; . * 16 + (if $c >= 97 then $c - 87 else $c - 48 end));
    $b[0] as $B | $r[0] as $R |
    [range(0; [$R | length, ($B.transactions | length)] | min) | . as $i | $R[$i] as $x | $B.transactions[$i] as $t |
      select($x.transactionHash != $t.hash or ($x.transactionIndex | hx) != $i or ($t.transactionIndex | hx) != $i
        or $x.blockHash != $B.hash or $x.blockNumber != $B.number or $t.blockHash != $B.hash or $x.status != "0x1")] as $bad |
    [range(1; $R | length) | select(($R[.].cumulativeGasUsed | hx) <= ($R[. - 1].cumulativeGasUsed | hx))] as $dec |
    [range(0; $R | length) | select(((if . == 0 then 0 else $R[. - 1].cumulativeGasUsed | hx end) + ($R[.].gasUsed | hx)) != ($R[.].cumulativeGasUsed | hx))] as $gu |
    "\($bad | length) \($dec | length) \($gu | length) \($R[-1].cumulativeGasUsed | hx) \($B.gasUsed | hx) \($bad[0] // -1)"')
  set -- $m
  [ "$1" = 0 ] && ok "block $bn: every receipt names its transaction's hash and index, the block's hash and number, status 1" ||
    bad "block $bn: $1 receipts disagree with their transaction or the block (the first at index $6)"
  [ "$2" = 0 ] && [ "$3" = 0 ] && [ "$4" = "$5" ] && ok "block $bn: cumulativeGasUsed increases by each gasUsed to the block's gasUsed ($5)" ||
    bad "block $bn: cumulativeGasUsed: $2 not increasing, $3 not the sum of gasUsed, last $4, the block's gasUsed $5"
fi

# 7. still alive and answering
sleep 1
if alive && [ -n "$(head_n || :)" ]; then ok "the validator alive and answering after the reads"
else bad "the validator exited or stopped answering after the reads$(grep -h 'exit\|fatal' "$PFX.err" 2> /dev/null | tail -n 1 | sed 's/^/: /')"; fi
exit $fail
