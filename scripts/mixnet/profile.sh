#!/bin/sh
# Devnet profiles for throughput: a block gas limit and block cadence other
# than generate-localnet's (500M gas, tempo's 550 ms target), on a localnet
# from scripts/mixnet/genesis.sh (funded with fund.sh before or after: both
# only rewrite genesis.json, so run them before any node starts on it).
#   profile.sh <localnet dir> [profile, default fast]
# sets the genesis gas limit (genesis.json .gasLimit; extraData, keys and
# slot directories stay valid, the genesis hash changes) and writes
#   <dir>/tempo-profile  a TEMPO_BIN wrapper: "tempo node ..." with the
#                        profile's flags (consensus flags on validators,
#                        those with --consensus.signing-key; txpool flags on
#                        every node), any other subcommand unchanged
#   <dir>/profile.env    TEMPO_BIN (the wrapper), TL_PAR and TL_BLOCK_MS
#                        (BLOCK_MS: the tl validators' cadence) for the shell
#                        that runs up.sh or ramp.sh: ". <dir>/profile.env"
# Every block keeps its parent's gas limit in tempo (no --builder.gaslimit)
# and in tl (node/propose.tl, node/import.tl), so the genesis value holds
# for the whole chain; the general (non-payment) limit stays 30M from T1.
# Profiles (each value can be overridden from the environment):
#   base  GAS_LIMIT=500000000 and no flags: what generate-localnet gives
#   fast  GAS_LIMIT=2000000000, BLOCK_MS=400 (--consensus.target-block-
#         time), NET_MS=50 and NET_MAX_MS=100 (--consensus.network-budget
#         and -max: the reservation before the block boundary, which tempo
#         lets grow to 300 ms, out of a build's share of the interval),
#         POOL=400000 (--txpool.pending-max-count, queued-max-count and
#         max-new-pending-txs-notifications) and POOL_MB=1000 (each
#         sub-pool's megabytes), TL_PAR=4 (in-block parallel execution in
#         the tl validators, which execute every block of up to 4x the gas)
# env: TEMPO_REAL (the tempo binary the wrapper runs; default TEMPO_BIN,
#      else ~/devnet/bin/tempo), EXTRA (more "tempo node" flags, validators)
set -eu
L=$(cd "${1:?usage: profile.sh <localnet dir> [base|fast]}" && pwd); P=${2:-fast}
G=$L/genesis.json; [ -f "$G" ] || { echo "profile.sh: no $G" >&2; exit 2; }
case $P in
base) : "${GAS_LIMIT:=500000000}" "${BLOCK_MS:=}" "${NET_MS:=}" "${NET_MAX_MS:=}" "${POOL:=}" "${POOL_MB:=}" "${TL_PAR:=}" ;;
fast) : "${GAS_LIMIT:=2000000000}" "${BLOCK_MS:=400}" "${NET_MS:=50}" "${NET_MAX_MS:=100}" "${POOL:=400000}" "${POOL_MB:=1000}" "${TL_PAR:=4}" ;;
*) echo "profile.sh: unknown profile $P (base, fast)" >&2; exit 2 ;;
esac
W=$L/tempo-profile
REAL=${TEMPO_REAL:-${TEMPO_BIN:-$HOME/devnet/bin/tempo}}
[ "$REAL" != "$W" ] || REAL=$(sed -n 's/^REAL=//p' "$W")
[ -x "$REAL" ] || { echo "profile.sh: no tempo binary at $REAL (TEMPO_REAL)" >&2; exit 2; }
# the gas limit: the header field only, in hex as generate-localnet writes it
gl=$(printf '0x%x' "$GAS_LIMIT")
T=$(mktemp); jq --arg g "$gl" '.gasLimit = $g' "$G" > "$T" && mv "$T" "$G"
V=""; A=""
[ -z "$BLOCK_MS" ] || V="$V --consensus.target-block-time ${BLOCK_MS}ms"
[ -z "$NET_MS" ] || V="$V --consensus.network-budget ${NET_MS}ms"
[ -z "$NET_MAX_MS" ] || V="$V --consensus.network-budget-max ${NET_MAX_MS}ms"
[ -z "${EXTRA:-}" ] || V="$V $EXTRA"
[ -z "$POOL" ] || A="$A --txpool.pending-max-count $POOL --txpool.queued-max-count $POOL --txpool.max-new-pending-txs-notifications $POOL"
[ -z "$POOL_MB" ] || A="$A --txpool.pending-max-size $POOL_MB --txpool.queued-max-size $POOL_MB --txpool.basefee-max-size $POOL_MB"
cat > "$W.new" << EOF
#!/bin/sh
# scripts/mixnet/profile.sh $P: tempo with the profile's node flags
REAL=$REAL
[ "\${1:-}" = node ] || exec "\$REAL" "\$@"
shift; v=
for a in "\$@"; do [ "\$a" != --consensus.signing-key ] || v="$V"; done
exec "\$REAL" node "\$@"$A \$v
EOF
chmod +x "$W.new"; mv "$W.new" "$W"
{ echo "export TEMPO_BIN=$W"; [ -z "$TL_PAR" ] || echo "export TL_PAR=$TL_PAR"; [ -z "$BLOCK_MS" ] || echo "export TL_BLOCK_MS=$BLOCK_MS"; } > "$L/profile.env"
echo "profile $P gasLimit=$gl ($GAS_LIMIT) validator flags:${V:- none} node flags:${A:- none}${TL_PAR:+ TL_PAR=$TL_PAR}"
