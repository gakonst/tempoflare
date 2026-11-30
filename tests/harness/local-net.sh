#!/usr/bin/env bash
# A 4-validator tempolang network on one host, driven only through the
# packed tempo front (scripts/harness/pack.sh) with the invocations the
# benchmark harness makes (terraform/templates/validator_user_data.sh.tftpl,
# state_snapshot_builder_user_data.sh.tftpl, scripts/run_benchmark.sh),
# ports moved apart so four fit on one host:
#   - tempo --version / regenesis --help / node --help probes
#   - tempo-xtask generate-devnet: the run genesis (127.0.0.1 ingress) and a
#     snapshot genesis (other IPs and keys), as run_benchmark.sh does
#   - nodes 0 and 1: tempo-setup init --chain RUN (the bloat 0 path)
#   - nodes 2 and 3: tempo init --chain SNAP (the snapshot builder), then
#     tempo-setup regenesis --chain RUN --sync-validator-config-v2
#   - tempo-setup -q db ... state --format json --limit N VCV2 on each
#   - consensus show-verification-key on each signing key
#   - tempo node with the template's TEMPO_ARGS, the extra args it adds
# then waits until every node's RPC reports finalized blocks.
#
#   XTASK=path/to/tempo-xtask bash tests/harness/local-net.sh TEMPO_BUNDLE [SECONDS]
set -euo pipefail
T=$(readlink -f "$1"); SECS=${2:-90}
X=${XTASK:?XTASK=path to tempo-xtask (cargo build -p tempo-xtask in tempoxyz/tempo)}
W=$(mktemp -d "${TMPDIR:-/tmp}/tl-harness.XXXXXX")
BIN=$W/opt/bin; mkdir -p "$BIN"
cp "$T" "$BIN/tempo"; ln -s tempo "$BIN/tempo-setup"
PIDS=()
# SIGINT as systemd's KillSignal, then the validators' worker processes
# (systemd's control group kill does that on the hosts)
cleanup() { for p in ${PIDS[@]+"${PIDS[@]}"}; do kill -INT "$p" 2> /dev/null || :; done; sleep 2
  pkill -9 -f "$W/" 2> /dev/null || :; }
trap cleanup EXIT
ok() { echo "ok   $*"; }
fail() { echo "FAIL $*"; exit 1; }

"$BIN/tempo" --version | awk -F': ' '$1 == "Store Format" && $2 ~ /^[0-9]+$/ { f = 1 } END { exit !f }' && ok "--version has Store Format" || fail "--version"
"$BIN/tempo-setup" regenesis --help 2>&1 | grep -q -- '--sync-validator-config-v2' && ok "regenesis --help" || fail "regenesis --help"
python3 -c 'import subprocess,sys; t=(lambda r: (r.stdout+r.stderr).split())(subprocess.run([sys.argv[1],"node","--help"],capture_output=True,text=True,check=True)); print("node --help tokens:", len(t), "verification-mode" , "--consensus.verification-mode" in t)' "$BIN/tempo" && ok "node --help exits 0"

V=127.0.0.1:8000,127.0.0.1:8100,127.0.0.1:8200,127.0.0.1:8300
common=(--force --image-tag x --genesis-url file:///opt/tempo/config/genesis.json --chain-id 42429
  --gas-limit 5000000000 --general-gas-limit 1500000000 --epoch-length 302400 --accounts 20)
"$X" generate-devnet --output "$W/run" "${common[@]}" --validators "$V" --seed 1 > "$W/xtask-run.log" 2>&1
"$X" generate-devnet --output "$W/snap" "${common[@]}" --validators 10.9.9.1:9999,10.9.9.2:9999,10.9.9.3:9999,10.9.9.4:9999 --seed 7 > "$W/xtask-snap.log" 2>&1
ok "generate-devnet run + snapshot genesis"
VCV2=0xCCCCCCCC00000000000000000000000000000001

for i in 0 1 2 3; do
  N=$W/n$i; D=$N/data; C=$N/config; mkdir -p "$C"
  cfg=$W/run/127.0.0.1:$((8000 + 100 * i)).json
  printf '%s' "$(jq -r '.consensus_on_disk_signing_key' "$cfg")" > "$C/signing.key"
  printf '%s' "$(jq -r '.consensus_on_disk_signing_share' "$cfg")" > "$C/signing.share"
  printf '%s' "$(jq -r '.execution_p2p_disc_key' "$cfg")" > "$C/enode.key"
  cp "$W/run/genesis.json" "$C/genesis.json"
  out=$("$BIN/tempo" consensus show-verification-key --private-key "$C/signing.key")
  [[ $(sed -n 's/^public key:[[:space:]]*//p' <<< "$out") =~ ^0x[0-9a-f]{64}$ ]] && ok "n$i show-verification-key" || fail "show-verification-key: $out"
  if [ $i -lt 2 ]; then
    "$BIN/tempo-setup" init --chain "$C/genesis.json" --datadir "$D" > "$N/init.log"
    ok "n$i init (bloat 0)"
  else
    "$BIN/tempo" init --chain "$W/snap/genesis.json" --datadir "$D" > "$N/init.log"
    "$BIN/tempo-setup" regenesis --chain "$C/genesis.json" --datadir "$D" --sync-validator-config-v2 > "$N/regenesis.log"
    ok "n$i init from snapshot genesis + regenesis --sync-validator-config-v2"
  fi
  "$BIN/tempo-setup" -q db --datadir "$D" --chain "$C/genesis.json" state --format json --limit 4096 "$VCV2" > "$N/db-state.json"
  want=$(jq '.alloc["0xcccccccc00000000000000000000000000000001"].storage | map(select(test("^0x0*$") | not)) | length' "$C/genesis.json")
  got=$(jq '.storage | length' "$N/db-state.json")
  [ "$want" = "$got" ] && ok "n$i db state: $got VCV2 slots match the run genesis" || fail "n$i db state $got != $want"
done

for i in 0 1 2 3; do
  N=$W/n$i; C=$N/config
  args=(--datadir "$N/data" --chain "$C/genesis.json"
    --consensus.signing-key "$C/signing.key" --consensus.signing-share "$C/signing.share"
    --consensus.listen-address 0.0.0.0:$((8000 + 100 * i)) --consensus.metrics-address 0.0.0.0:$((8002 + 100 * i))
    --consensus.wait-to-rebroadcast-nullify 5s --consensus.wait-before-peers-redial 500ms
    --consensus.wait-before-peers-reping 1s --consensus.wait-before-peers-discovery 5s
    --consensus.connection-per-peer-min-period 5s --consensus.handshake-per-ip-min-period 5s
    --consensus.use-local-defaults --consensus.bypass-ip-check
    --port $((8001 + 100 * i)) --discovery.port $((8001 + 100 * i)) --p2p-secret-key "$C/enode.key"
    --trusted-peers enode://00@127.0.0.1:8101
    --http --http.addr 0.0.0.0 --http.port $((18545 + 10 * i)) --http.api all
    --ws --ws.addr 0.0.0.0 --ws.port $((18546 + 10 * i)) --ws.api all
    --rpc-cache.max-cached-tx-hashes 3000000
    --faucet.enabled --faucet.private-key 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
    --faucet.amount 1000000000000
    --faucet.address 0x20c0000000000000000000000000000000000000 --faucet.address 0x20c0000000000000000000000000000000000001
    --faucet.address 0x20c0000000000000000000000000000000000002 --faucet.address 0x20c0000000000000000000000000000000000003
    --metrics 0.0.0.0:$((19000 + 10 * i))
    --rpc.max-connections 10000 --txpool.max-account-slots 150000)
  (cd "$N" && exec "$BIN/tempo" node "${args[@]}" > "$N/node.log" 2>&1) &
  PIDS+=($!)
done
ok "4 nodes started"

rpc() { curl -sf -m 3 -H 'content-type: application/json' --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":$3}" "http://127.0.0.1:$1"; }
deadline=$((SECONDS + SECS)); fin=()
while [ $SECONDS -lt $deadline ]; do
  sleep 5; fin=()
  for i in 0 1 2 3; do
    h=$(rpc $((18545 + 10 * i)) eth_getBlockByNumber '["finalized",false]' | jq -r '.result.number // "0x0"' 2> /dev/null || echo 0x0)
    fin+=($((h)))
  done
  echo "     finalized: ${fin[*]}"
  all=1; for f in "${fin[@]}"; do [ "$f" -ge 5 ] || all=0; done
  [ $all = 1 ] && break
done
for i in 0 1 2 3; do kill -0 "${PIDS[$i]}" 2> /dev/null || { tail -20 "$W/n$i/node.log"; fail "n$i exited"; }; done
chain=$(rpc 18545 eth_chainId '[]' | jq -r .result)
[ "$chain" = 0xa5bd ] && ok "eth_chainId $chain" || echo "warn eth_chainId $chain"
for f in "${fin[@]}"; do [ "$f" -ge 5 ] || { for i in 0 1 2 3; do echo "--- n$i"; tail -15 "$W/n$i/node.log"; done; fail "finalized heights ${fin[*]} (want >= 5 on every node)"; }; done
ok "all 4 nodes finalized >= 5 blocks: ${fin[*]} (logs in $W)"
