#!/bin/bash
# Live check of a generated mixed-set genesis on a boxctl box (not the Hand:
# it binds 8000-8606 and 9100-9205, which the shared devnet uses there).
# Generates the 7-validator EPOCH=120 localnet with genesis.sh gen (tempo-xtask
# cached by genesis.sh box), runs the 7 Rust validators with WS (p+6), a
# Rust --follow node (no keys) on 9100+, and a consensus node with an
# unregistered signing key on 9200+, prints heights every 15 s for SECS
# seconds (default 330), then the logs, and stops everything.
# usage (box job): files /tmp/mixnet-genesis.sh = scripts/mixnet/genesis.sh; bash rust-follow-check.sh
set -u
. "$HOME/.cargo/env" 2>/dev/null || true
W=$HOME/live; pkill -f "$W/" 2>/dev/null; sleep 1; rm -rf "$W"; mkdir -p "$W/bin"
cd "$W"
A=tempo-v1.18.3-x86_64-unknown-linux-gnu
curl -sfL "https://github.com/tempoxyz/tempo/releases/download/tempo%2Fv1.18.3/$A.tar.gz" | tar -xz -C bin && mv bin/$A bin/tempo
T=$W/bin/tempo; $T --version | head -2
XTASK=$HOME/xtask-cache/tempo-v1.18.3/target/release/tempo-xtask NV=7 BASE=8000 SEED=1 HF=T13 EPOCH=120 sh /tmp/mixnet-genesis.sh gen "$W/ln"
L=$W/ln; G=$L/genesis.json; echo "GENESIS_SHA $(sha256sum < $G | cut -c1-64)"
printf 'tempo-localnet-signing-key-secret\n' > secret
DIRS=$(ls -d $L/*:* | sort -t: -k2 -n)
PEERS=""; for d in $DIRS; do p=${d##*:}; PEERS="$PEERS${PEERS:+,}enode://$(cat $d/enode.identity)@127.0.0.1:$((p+1))"; done
for d in $DIRS; do p=${d##*:}
  $T init --chain $G --datadir $d/data > $W/$p.init.log 2>&1
  $T node --chain $G --datadir $d/data --consensus.signing-key $d/signing.key --consensus.secret $W/secret \
    --consensus.signing-share $d/signing.share --consensus.listen-address 127.0.0.1:$p --consensus.metrics-address 127.0.0.1:$((p+2)) \
    --trusted-peers $PEERS --port $((p+1)) --discovery.port $((p+1)) --discovery.v5.port $((p+4)) --p2p-secret-key $d/enode.key --authrpc.port $((p+3)) \
    --http --http.addr 127.0.0.1 --http.port $((p+5)) --http.api eth,net,web3,debug,txpool,consensus \
    --ws --ws.addr 127.0.0.1 --ws.port $((p+6)) --ws.api eth,net,web3,consensus \
    --consensus.use-local-defaults --consensus.bypass-ip-check --tempo.bootnodes-endpoint none > $W/$p.log 2>&1 &
done
# Rust follower: no signing key, no share; syncs finalized blocks + certificates from the upstream's consensus_* WS API
F=$W/follower; $T init --chain $G --datadir $F > $W/f.init.log 2>&1
$T node --chain $G --datadir $F --follow ws://127.0.0.1:8006 \
  --port 9101 --discovery.port 9101 --discovery.v5.port 9104 --authrpc.port 9103 --consensus.metrics-address 127.0.0.1:9102 \
  --trusted-peers $PEERS --http --http.addr 127.0.0.1 --http.port 9105 --http.api eth,net,web3,debug,consensus \
  --tempo.bootnodes-endpoint none > $W/f.log 2>&1 &
# unregistered consensus node: own ed25519 key, no share, full consensus stack
$T consensus generate-signing-key --help 2>&1 | sed -n '1,12p'
U=$W/unreg; mkdir -p $U
$T consensus generate-signing-key --output $U/signing.key > $U/gen.log 2>&1 || $T consensus generate-signing-key -o $U/signing.key >> $U/gen.log 2>&1
cat $U/gen.log | head -5
$T init --chain $G --datadir $U/data > $W/u.init.log 2>&1
$T node --chain $G --datadir $U/data --consensus.signing-key $U/signing.key \
  --consensus.listen-address 127.0.0.1:9200 --consensus.metrics-address 127.0.0.1:9202 \
  --trusted-peers $PEERS --port 9201 --discovery.port 9201 --discovery.v5.port 9204 --authrpc.port 9203 \
  --http --http.addr 127.0.0.1 --http.port 9205 --http.api eth,net,consensus \
  --consensus.use-local-defaults --consensus.bypass-ip-check --tempo.bootnodes-endpoint none > $W/u.log 2>&1 &
bn() { curl -s -m2 -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' http://127.0.0.1:$1 | sed -n 's/.*"result":"\(0x[0-9a-f]*\)".*/\1/p'; }
for i in $(seq 1 ${SECS:-330}); do
  if [ $((i % 15)) = 0 ]; then
    v=$(bn 8005); f=$(bn 9105); u=$(bn 9205)
    echo "t=$i validator8005=$((${v:-0})) follower9105=$((${f:-0})) unreg9205=$((${u:-0}))"
  fi
  sleep 1
done
echo "--- epoch/dkg lines (validator 8000)"; grep -iE "epoch|ceremony|dkg" $W/8000.log | grep -viE "debug" | sed 's/\x1b\[[0-9;]*m//g' | grep -E "INFO|WARN|ERROR" | cut -c1-260 | awk 'NR<=6 || /entered|enter|conclud|finaliz|success|fail/' | tail -25
echo "--- follower log"; sed 's/\x1b\[[0-9;]*m//g' $W/f.log | grep -E "WARN|ERROR|follow|epoch|finaliz" | cut -c1-260 | head -12; echo ...; sed 's/\x1b\[[0-9;]*m//g' $W/f.log | grep -E "epoch|Canonical|finaliz" | cut -c1-260 | tail -8
echo "--- unreg log"; sed 's/\x1b\[[0-9;]*m//g' $W/u.log | grep -E "WARN|ERROR|peer|epoch" | cut -c1-260 | tail -12
echo "--- consensus_getFinalization on follower"; curl -s -m3 -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"consensus_getFinalization","params":[{"height":240}]}' http://127.0.0.1:9105 | cut -c1-400; echo
curl -s -m3 -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["0xf0",false]}' http://127.0.0.1:9105 | jq -c '.result|{number,hash,extraDataLen:((.extraData|length)/2-1)}'
curl -s -m3 -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["0xf0",false]}' http://127.0.0.1:8005 | jq -c '.result|{number,hash}'
pkill -f "$W/" ; sleep 2; echo DONE
