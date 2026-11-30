#!/bin/sh
# Prepares a fresh Linux box (a boxctl bare-metal box, or any x86-64 Linux
# machine with sudo) for a mainnet replay or live follow with the tempolang
# node. Run it from the repository root (a checkout or the tarball of one:
# seed/, src-tl/, scripts/, tests/crypto/tlc.sh and
# tests/node/vectors/presto_genesis.txt.gz are all it reads):
#   scripts/node-replay/box-setup.sh
# 1. jq and curl, and tempo's release binary (TEMPO_VERSION) as $D/tempo-bin.
# 2. Builds with the seed (tests/crypto/tlc.sh): drivers/node_follow.tl with
#    the full state ($D/bin/node_follow), drivers/node_senders.tl
#    ($D/bin/node_senders) and drivers/node_snapconv.tl ($D/bin/node_snapconv).
# 3. NODE=1: downloads tempo's newest mainnet snapshot with every block's
#    transactions into $D/tempo (tempo download --with-txs; about 5 minutes
#    on a box) and starts tempo node --follow on it, serving eth and debug
#    (debug_getRawBlock) on 127.0.0.1:8545: the replay's block source, with
#    no rate limit (box-run.sh uses it when it answers), and eth over
#    WebSocket on 127.0.0.1:8547 (scripts/node-rpc/bench.sh's newHeads
#    delivery, its TWS). Its log is
#    $D/node.log; $D/download.log times the download.
# Then scripts/node-replay/box-run.sh replays or follows.
# env: D (default /data), TEMPO_VERSION (default 1.18.3), NODE (default 0),
#      SUDO (default sudo when not root)
set -eu
D=${D:-/data}; TV=${TEMPO_VERSION:-1.18.3}; NODE=${NODE:-0}
if [ -z "${SUDO+x}" ]; then SUDO=; [ "$(id -u)" = 0 ] || SUDO=sudo; fi
[ -d "$D" ] || $SUDO mkdir -p "$D"
[ -w "$D" ] || $SUDO chown "$(id -u):$(id -g)" "$D"
mkdir -p "$D/bin"
for t in jq curl; do
  command -v $t > /dev/null || { $SUDO apt-get update -qq && $SUDO apt-get install -y -qq jq curl; } > /dev/null 2>&1
done
if [ ! -x "$D/tempo-bin" ]; then
  curl -sfL "https://github.com/tempoxyz/tempo/releases/download/tempo%2Fv$TV/tempo-v$TV-x86_64-unknown-linux-gnu.tar.gz" | tar xz -C "$D"
  mv "$D/tempo-v$TV-x86_64-unknown-linux-gnu" "$D/tempo-bin"
fi
TLC=$PWD/tests/crypto/tlc.sh
STATE_FILES=full sh scripts/node-follow/build.sh "$TLC" "$D/bin/node_follow" > /dev/null
STATE_FILES=full DRIVER=src-tl/drivers/node_snapconv.tl sh scripts/node-follow/build.sh "$TLC" "$D/bin/node_snapconv" > /dev/null
sh scripts/node-replay/senders.sh build "$TLC" "$D/bin/node_senders"
echo "built $D/bin/node_follow $D/bin/node_senders $D/bin/node_snapconv"
[ "$NODE" = 1 ] || exit 0
mkdir -p "$D/tempo"
echo "download-start $(date +%s)" >> "$D/download.log"
"$D/tempo-bin" download --chain mainnet --datadir "$D/tempo" -y --with-txs >> "$D/download.log" 2>&1
# then the default components into the same datadir: without their recent
# changesets tempo node finds the static files inconsistent and stops (an
# unwind to block 0); this download adds them and then exits 1 on files the
# first one wrote (os error 17), which is expected
"$D/tempo-bin" download --chain mainnet --datadir "$D/tempo" -y >> "$D/download.log" 2>&1 || :
echo "download-done $(date +%s)" >> "$D/download.log"
nohup "$D/tempo-bin" node --chain mainnet --datadir "$D/tempo" --follow --http --http.addr 127.0.0.1 --http.port 8545 \
  --http.api debug,eth --ws --ws.addr 127.0.0.1 --ws.port 8547 --ws.api eth --disable-discovery --max-outbound-peers 0 --max-inbound-peers 0 \
  --rpc.max-response-size 1000 --rpc.max-connections 2000 > "$D/node.log" 2>&1 &
echo "tempo node started (pid $!), serving 127.0.0.1:8545 (ws 8547)"
