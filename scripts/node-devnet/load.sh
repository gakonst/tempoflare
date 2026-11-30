#!/bin/sh
# Steady transaction load on the devnet: TIP-20 transfers of each token in
# TOKENS (default pathUSD) between the generate-localnet accounts (the
# default "test ... junk" mnemonic, indices FIRST..ACCOUNTS-1), round robin,
# one every 1/RATE seconds, sent with cast without waiting for receipts.
# Every NATIVE-th send is a zero-value call to another account instead, so
# blocks mix plain calls with precompile calls. The rpc url may be a
# comma-separated list: a failed send moves to the next one (a node a fault
# took down).
# Every account's nonce is counted here, from the RPC's at start: each
# transaction is signed locally (cast mktx, gas limit GAS, fee cap twice the
# node's gas price, priority fee 0) with the next nonce, so sends never race
# the node's pending count (with cast send, 16% of a soak's sends came back
# "replacement transaction underpriced"). A refused send ("nonce too low",
# "already known", "replacement transaction underpriced") moves the counter
# to the RPC's pending nonce (past the taken one); an account whose RPC nonce
# stops moving for MP_STALL of its sends (a transaction a killed node or the
# tl builder dropped, leaving a gap) restarts from it.
# With MEMPOOL_OUT (a tempolang validator's mempool file, JOURNAL.mempool
# of scripts/node-devnet/tl-validator-full.sh), the sends of the last
# MEMPOOL_ACCOUNTS accounts (default half of them) never reach a tempo
# node: they are signed here (cast mktx, nonces counted here from the
# RPC's at start, gas limit GAS) and appended to that file as "T <hex>"
# lines, as if submitted to the tl node, so only the tl validator's own
# blocks can carry them and the tempo validators must accept those blocks
# for them to land.
# usage: scripts/node-devnet/load.sh [rpc url[,rpc url...]] [count, 0 = forever]
# env: RATE (tx/s, default 2), ACCOUNTS (default 10), FIRST (first account,
#      default 0; 1 leaves the validator admin's nonces to other senders),
#      TOKENS, NATIVE (default 5), MNEMONIC, MEMPOOL_OUT, MEMPOOL_ACCOUNTS,
#      GAS (default 600000), MP_STALL (default 40)
# Prints "load: sent= mempool= failed= refused= restarts=" every 100 sends
# and at the end; refusals go to stderr as "load: refused ...".
set -eu
RPCS=${1:-http://127.0.0.1:8005}; COUNT=${2:-0}
RATE=${RATE:-2}; ACCOUNTS=${ACCOUNTS:-10}; FIRST=${FIRST:-0}; NATIVE=${NATIVE:-5}
TOKENS=${TOKENS:-0x20c0000000000000000000000000000000000000}
MNEMONIC=${MNEMONIC:-test test test test test test test test test test test junk}
M=$((ACCOUNTS - FIRST)); [ "$M" -ge 2 ] || { echo "load: need two accounts (FIRST < ACCOUNTS - 1)" >&2; exit 2; }
MP=${MEMPOOL_OUT:-}; MPA=${MEMPOOL_ACCOUNTS:-$((M / 2))}
GAS=${GAS:-600000}; MP_STALL=${MP_STALL:-40}
NR=$(echo "$RPCS" | tr ',' '\n' | wc -l); ri=1
RPC=$(echo "$RPCS" | cut -d, -f1)
K=$(mktemp -d); trap 'rm -rf "$K"' EXIT
i=0
while [ "$i" -lt "$M" ]; do
  cast wallet private-key "$MNEMONIC" $((FIRST + i)) > "$K/$i"
  cast wallet address --private-key "$(cat "$K/$i")" > "$K/a$i"
  i=$((i + 1))
done
CID=$(cast chain-id --rpc-url "$RPC")
# twice the node's gas price as the fee cap, priority fee 0
GP=$(( $(cast gas-price --rpc-url "$RPC") * 2 ))
# per account: n (next nonce), c (the RPC's nonce at the last look), s
# (sends since)
i=0
while [ "$i" -lt "$M" ]; do
  cast nonce --rpc-url "$RPC" "$(cat "$K/a$i")" > "$K/n$i"; cp "$K/n$i" "$K/c$i"; echo 0 > "$K/s$i"
  i=$((i + 1))
done
DELAY=$(awk -v r="$RATE" 'BEGIN { printf "%.3f", 1 / r }')
n=0; sent=0; failed=0; mp=0; refused=0; restarts=0
while [ "$COUNT" = 0 ] || [ "$n" -lt "$COUNT" ]; do
  f=$((n % M)); t=$(((n + 1 + n / M) % M)); [ "$t" != "$f" ] || t=$(((t + 1) % M))
  if [ $((n % NATIVE)) = $((NATIVE - 1)) ]; then
    set -- "$(cat "$K/a$t")"
  else
    tok=$(echo "$TOKENS" | tr ',' '\n' | sed -n "$(((n / M) % $(echo "$TOKENS" | tr ',' '\n' | wc -l) + 1))p")
    set -- "$tok" "transfer(address,uint256)" "$(cat "$K/a$t")" $((1000 + n % 997))
  fi
  nc=$(cat "$K/n$f"); s=$(($(cat "$K/s$f") + 1))
  if [ "$s" -ge "$MP_STALL" ]; then
    # the RPC's nonce did not move since the last look: restart from it
    c=$(cast nonce --rpc-url "$RPC" "$(cat "$K/a$f")" 2> /dev/null || cat "$K/c$f")
    if [ "$c" = "$(cat "$K/c$f")" ] && [ "$nc" -gt "$c" ]; then nc=$c; restarts=$((restarts + 1)); echo "load: account $((FIRST + f)) restarts at nonce $c" >&2; fi
    echo "$c" > "$K/c$f"; s=0
  fi
  echo "$s" > "$K/s$f"
  if x=$(cast mktx --private-key "$(cat "$K/$f")" --chain "$CID" --nonce "$nc" --gas-limit "$GAS" --gas-price "$GP" --priority-gas-price 0 "$@" 2> "$K/err"); then
    if [ -n "$MP" ] && [ "$f" -ge $((M - MPA)) ]; then
      echo "T $x" >> "$MP"; echo $((nc + 1)) > "$K/n$f"; mp=$((mp + 1))
    else
      # up to NR tries: an unreachable RPC moves to the next; a refusal
      # (the node answered) is final for this send
      try=0
      while :; do
        if cast publish --async --rpc-url "$RPC" "$x" > /dev/null 2> "$K/err"; then
          echo $((nc + 1)) > "$K/n$f"; sent=$((sent + 1)); break
        fi
        if grep -qiE 'error response|error code' "$K/err"; then
          refused=$((refused + 1)); [ "$refused" -gt 10 ] || sed "s/^/load: refused account $((FIRST + f)) nonce $nc: /" "$K/err" | head -n 1 >&2
          if grep -qiE 'nonce too low|already known|underpriced' "$K/err"; then
            p=$(cast nonce --block pending --rpc-url "$RPC" "$(cat "$K/a$f")" 2> /dev/null || echo "$nc")
            [ "$p" -gt "$nc" ] || p=$((nc + 1))
            echo "$p" > "$K/n$f"
          fi
          break
        fi
        failed=$((failed + 1)); [ "$failed" -gt 3 ] || sed 's/^/load: /' "$K/err" | head -n 2 >&2
        ri=$((ri % NR + 1)); RPC=$(echo "$RPCS" | cut -d, -f$ri)
        try=$((try + 1)); [ "$try" -lt "$NR" ] || break
      done
    fi
  else
    failed=$((failed + 1)); [ "$failed" -gt 3 ] || sed 's/^/load: /' "$K/err" >&2
  fi
  n=$((n + 1))
  [ $((n % 100)) != 0 ] || echo "load: sent=$sent mempool=$mp failed=$failed refused=$refused restarts=$restarts" >&2
  sleep "$DELAY"
done
echo "load: sent=$sent mempool=$mp failed=$failed refused=$refused restarts=$restarts" >&2
