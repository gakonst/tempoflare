#!/usr/bin/env bash
# A tl validator leaving and a fresh tl validator joining through reshares,
# under load and faults, on a running mixed devnet (up.sh):
#   1. scripts/node-devnet/load.sh against the tempo validator RPCs (RATE
#      tx/s, accounts 1.., so the admin's nonces stay free)
#   2. with SOAK_SEED, soak.sh over the nodes registered now (max-down
#      MAXD, default 1) for the whole run
#   3. deactivate-validator LEAVE (a registered tl validator) by its ed25519
#      key with the admin's wallet; waits for its "removed, following" line
#      and, once tempo's validators dropped it, for the switch to the RPC
#      follower ("tl-validator-full: removed; following") and its blk lines
#   4. a fresh plain signing key, add-validator at 127.0.0.1:JOIN_PORT, and a
#      registry node JOIN running tl-validator-full.sh with no share; waits
#      for its "E <epoch> <digest> share <index>" line, then for VOTES finalized
#      digests (F lines) after it and a "dealt in epoch" line
#   5. stops load and soak (soak heals, waits for convergence, reports),
#      then one check round and check.sh --summary
# Each step logs the finalized height of a tempo validator to
# MIXNET/join-leave.log; exits 1 when a step times out, the soak fails or
# any check round saw a mismatch.
# usage: scripts/mixnet/join-leave.sh <leave node> [join port]
# env: MIXNET (~/mixnet/net), TEMPO_BIN (~/devnet/bin/tempo), RATE (10),
#      SOAK_SEED (none: no faults), MAXD (1), SOAK_INTERVAL (60),
#      SOAK_NODES (the soak's fault targets, comma-separated; default all),
#      SOAK_COOL (the soak's --cool, default soak.sh's 30),
#      JOIN (v<n>-tljoin), JOIN_ACCOUNT (8: the new validator's address),
#      TL_VAL_BIN (a prebuilt full-state validator), VOTES (50),
#      STEP_TMO (seconds per step, default 1800), MNEMONIC
set -u
export LC_ALL=C
LEAVE=$1; JPORT=${2:-}
D=$(cd "$(dirname "$0")" && pwd); R=$(cd "$D/../.." && pwd)
export MIXNET=${MIXNET:-$HOME/mixnet/net}
. "$D/reg.sh"
T=${TEMPO_BIN:-$HOME/devnet/bin/tempo}; RATE=${RATE:-10}; MAXD=${MAXD:-1}
VOTES=${VOTES:-50}; TMO=${STEP_TMO:-1800}; JACC=${JOIN_ACCOUNT:-8}
MNEMONIC=${MNEMONIC:-test test test test test test test test test test test junk}
SECRET=${SECRET:-tempo-localnet-signing-key-secret}
L=$MIXNET/join-leave.log; W=$MIXNET/jl; mkdir -p "$W"
G=$(cat "$MIXNET/localnet")/genesis.json
RPCS=$(for n in $(reg_names); do [ "$(reg_get "$n" kind)" = tempo ] && [ "$(reg_get "$n" role)" = validator ] && reg_get "$n" rpc; done | paste -sd, -)
[ -n "$RPCS" ] || { echo "join-leave: no tempo validator RPC" >&2; exit 2; }
[ "$(reg_get "$LEAVE" kind)" = tl-validator ] || { echo "join-leave: $LEAVE is not a tl validator" >&2; exit 2; }
fin() { local u
  for u in $(tr , ' ' <<< "$RPCS"); do
    curl -s -m 5 -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["finalized",false]}' "$u" |
      jq -er '.result.number' 2> /dev/null | xargs -r printf '%d\n' | grep . && return 0
  done; echo 0; }
rpc0() { local u; for u in $(tr , ' ' <<< "$RPCS"); do
  curl -sf -m 5 -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' "$u" > /dev/null && { echo "$u"; return 0; }; done; return 1; }
log() { echo "$(now) fin=$(fin) $*" | tee -a "$L"; }
bad=0
fail() { log "FAIL: $*"; bad=1; }
# wait_log NAME REGEX [FROM_LINE]: until the node's log has a line matching
# REGEX after line FROM_LINE; sets K to its line number. It runs in this
# shell (no command substitution) and sleeps in the background, so a TERM
# reaches the trap at once.
wait_log() { local f t0 k
  f=$(reg_get "$1" log); t0=$(date +%s); K=
  while :; do
    k=$(tail -n +"$((${3:-0} + 1))" "$f" 2> /dev/null | grep -a -n -m1 -E "$2" | cut -d: -f1)
    [ -n "$k" ] && { K=$((${3:-0} + k)); return 0; }
    [ $(($(date +%s) - t0)) -ge "$TMO" ] && return 1
    sleep 5 & wait $!
  done; }
# the slot directory from the node's cmd (up.sh's tl branch)
slot_of() { grep -o 'tl-validator-full.sh [^ ]*' "$RUN/$1/cmd" | cut -d' ' -f2; }

LPID=; SPID=
cleanup() {
  local s
  [ -n "$LPID" ] && { kill "$LPID" 2> /dev/null; wait "$LPID" 2> /dev/null; LPID=; }
  if [ -n "$SPID" ]; then kill -TERM "$SPID" 2> /dev/null; wait "$SPID"; s=$?; SPID=
    [ "$s" = 0 ] || fail "soak exited $s"; log "soak: $(grep 'soak seed=' "$W/soak.out" | tail -1)"; fi
}
trap 'log interrupted; cleanup; exit 1' INT TERM

# tempo consensus reads --wallet-key as bare hex: no 0x, no newline
printf '%s' "$(cast wallet private-key "$MNEMONIC" 0 | sed 's/^0x//')" > "$W/admin.key"; chmod 600 "$W/admin.key"
log "start leave=$LEAVE rpcs=$RPCS rate=$RATE soak_seed=${SOAK_SEED:-none}"
FIRST=1 RATE=$RATE sh "$R/scripts/node-devnet/load.sh" "$RPCS" 0 > "$W/load.out" 2>&1 &
LPID=$!
if [ -n "${SOAK_SEED:-}" ]; then
  bash "$D/soak.sh" --seed "$SOAK_SEED" --hours 100 --max-down "$MAXD" --interval "${SOAK_INTERVAL:-60}" ${SOAK_NODES:+--nodes "$SOAK_NODES"} ${SOAK_COOL:+--cool "$SOAK_COOL"} > "$W/soak.out" 2>&1 &
  SPID=$!
fi

# leave
# its ed25519 key: the registry's pubkey (a node an earlier run joined),
# else from the slot's signing key
SL=$(slot_of "$LEAVE")
if [ -s "$RUN/$LEAVE/pubkey" ]; then PK=$(cat "$RUN/$LEAVE/pubkey")
elif head -c 2 "$SL/signing.key" | grep -q '^0x'; then PK=$("$T" consensus show-verification-key -p "$SL/signing.key" 2>&1)
else PK=$("$T" consensus show-verification-key -p "$SL/signing.key" --secret <(printf '%s\n' "$SECRET") 2>&1); fi
PK=$(grep -oE '[0-9a-f]{64}' <<< "$PK" | tail -1)
[ -n "$PK" ] || { fail "no verification key for $SL"; cleanup; exit 1; }
n0=$(wc -l < "$(reg_get "$LEAVE" log)")
out=$("$T" consensus deactivate-validator "0x$PK" --rpc-url "$(rpc0)" --wallet-key "$W/admin.key" -y 2>&1); st=$?
log "deactivate-validator 0x$PK exit $st: $(tail -2 <<< "$out" | tr '\n' ' ')"
[ $st = 0 ] || { fail "deactivate-validator"; cleanup; exit 1; }
LL=$(reg_get "$LEAVE" log)
if wait_log "$LEAVE" "; removed, following" "$n0"; then k=$K; log "$LEAVE: $(sed -n "${k}p" "$LL")"
  if wait_log "$LEAVE" "^tl-validator-full: removed; following" "$k" && wait_log "$LEAVE" "^blk [0-9]+ .* state=ok" "$K"; then k=$K;
    log "$LEAVE follows from the RPC: $(sed -n "${k}p" "$LL" | cut -c1-120)"
  else fail "$LEAVE did not switch to the RPC follower within ${TMO}s"; fi
else fail "$LEAVE not removed within ${TMO}s"; fi

# join
nv=$(reg_validators | wc -l)
JOIN=${JOIN:-v$nv-tljoin}
[ -n "$JPORT" ] || JPORT=$((8000 + 100 * nv))
JD=$W/$JOIN/127.0.0.1:$JPORT; mkdir -p "$JD"
out=$("$T" consensus generate-signing-key -o "$JD/signing.key" -f 2>&1)
JPK=$(sed -n 's/^public key: \([0-9a-f]*\)$/\1/p' <<< "$out")
JA=$(cast wallet address --private-key "$(cast wallet private-key "$MNEMONIC" "$JACC")")
out=$("$T" consensus add-validator --validator-address "$JA" --consensus.public-key "0x$JPK" --ingress "127.0.0.1:$JPORT" \
  --egress 127.0.0.1 --fee-recipient "$JA" --signing-key "$JD/signing.key" --wallet-key "$W/admin.key" --rpc-url "$(rpc0)" -y 2>&1); st=$?
log "add-validator 0x$JPK $JA 127.0.0.1:$JPORT exit $st: $(tail -2 <<< "$out" | tr '\n' ' ')"
[ $st = 0 ] || fail "add-validator"
"$D/node.sh" add "$JOIN" tl-validator validator - "$JPORT" - "exec env RPC=$RPCS BIN_DIR=$MIXNET/bin BIN=${TL_VAL_BIN:-} VERBOSE=${TL_VERBOSE:-2} sh $R/scripts/node-devnet/tl-validator-full.sh $JD $G $MIXNET/data/$JOIN.journal" > /dev/null
echo "$JPK" > "$RUN/$JOIN/pubkey"
"$D/node.sh" start "$JOIN" > /dev/null
log "started $JOIN"
JL=$(reg_get "$JOIN" log)
if wait_log "$JOIN" "^E [0-9]+ [0-9a-fx]+ share( |\$)"; then k=$K
  log "$JOIN took a share: $(sed -n "${k}p" "$JL")"
  t0=$(date +%s); v=0
  while :; do
    v=$(tail -n +"$k" "$JL" | grep -a -c '^F ')
    [ "$v" -ge "$VOTES" ] && break
    [ $(($(date +%s) - t0)) -ge "$TMO" ] && break
    sleep 10 & wait $!
  done
  if [ "$v" -ge "$VOTES" ]; then log "$JOIN: $v finalized digests since its share"; else fail "$JOIN: only $v finalized digests since its share"; fi
  if wait_log "$JOIN" "dealt in epoch" "$k"; then k2=$K; log "$JOIN: $(sed -n "${k2}p" "$JL")"; else fail "$JOIN never dealt"; fi
else fail "$JOIN took no share within ${TMO}s"; fi

cleanup
log "load: $(grep 'load: sent' "$W/load.out" | tail -1)"
bash "$D/check.sh" > /dev/null || fail "check round mismatch"
bash "$D/check.sh" --summary | tee -a "$L"
mm=$(awk '$1 == "g.hash_mm" || $1 == "g.state_mm" { s += $2 } END { print s + 0 }' "$MIXNET/metrics")
[ "$mm" = 0 ] || fail "$mm mismatches in the metrics"
log "result=$([ $bad = 0 ] && echo PASS || echo FAIL)"
exit $bad
