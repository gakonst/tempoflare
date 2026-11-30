#!/bin/sh
# Builds tempo-xtask at the release tag the devnet runs and prints the
# generated localnet (genesis.json and per-validator keys) as a base64
# tarball between BEGIN/END markers, for a box that is not on the tailnet.
# usage: genesis-box.sh [tag] [validators] [seed] [hardfork]
# hardfork: the newest fork active at genesis (default T13, the fork mainnet
# runs; later forks stay unscheduled, as on mainnet)
# env: BASE (first validator's consensus port, default 8000; the others at
#      BASE + 100 * i), EPOCH (epoch length in blocks, default the xtask's)
# The local half (scripts/node-devnet/genesis.sh) decodes it; when cargo is
# available locally, genesis.sh runs generate-localnet directly instead.
set -eu
TAG=${1:-tempo/v1.18.3}; NV=${2:-5}; SEED=${3:-1}; HF=${4:-T13}; BASE=${BASE:-8000}; EPOCH=${EPOCH:-}
command -v cargo > /dev/null || { curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal > /dev/null; . "$HOME/.cargo/env"; }
{ command -v cc && command -v clang; } > /dev/null || { apt-get update -qq && apt-get install -y -qq build-essential clang pkg-config libssl-dev > /dev/null; }
W=$(mktemp -d)
mkdir "$W/tempo"
curl -sfL "https://codeload.github.com/tempoxyz/tempo/tar.gz/refs/tags/$TAG" | tar -xz --strip-components 1 -C "$W/tempo"
cd "$W/tempo"
# a source tarball has no .git: give vergen (reth-node-core build.rs) its values
export VERGEN_GIT_SHA=0000000000000000000000000000000000000000 VERGEN_GIT_DESCRIBE=$TAG VERGEN_GIT_DIRTY=false VERGEN_IDEMPOTENT=1
cargo build --release -q -p tempo-xtask
V=""; i=0
while [ "$i" -lt "$NV" ]; do V="$V${V:+,}127.0.0.1:$((BASE + 100 * i))"; i=$((i + 1)); done
./target/release/tempo-xtask generate-localnet -o "$W/localnet" --accounts 10 --validators "$V" --seed "$SEED" --hardfork "$HF" ${EPOCH:+--epoch-length "$EPOCH"} --force
tar -C "$W" -czf "$W/l.tgz" localnet
echo "SIZE $(wc -c < "$W/l.tgz") SHA $(sha256sum "$W/l.tgz" | cut -c1-64)"
echo BEGIN-LOCALNET; base64 -w 120 "$W/l.tgz"; echo END-LOCALNET
