#!/bin/sh
# scripts/mixnet/rpc-only.sh in CI: transactions sent only to a tempolang
# validator's JSON-RPC land in the blocks it builds, and five tempo (Rust)
# validators finalize them. localnet.tar.gz is tempo v1.18.3
# generate-localnet --seed 1 (7 slots on 127.0.0.1:8000 + 100 i, chain
# 1337, 10 funded accounts; test keys, the tempo slots' signing keys
# age-encrypted under the localnet's public passphrase, slots 5 and 6
# plain, as tests/node/tlnet/slots.txt has them). Tempo is the public
# v1.18.3 release, downloaded once into TEMPO_DIR; cast (load.sh signs in
# tempolang but derives the mnemonic keys and hashes with it) is foundry's
# release when none is on PATH.
# usage: tests/node/rpconly/run.sh <tlc>   (from the repository root)
# env: TEMPO_DIR (default ~/.cache/tempo-v1.18.3), RATE (default 10), SECS
#      (default 45), RPCONLY_BIN (a validator already built from this tree)
# Exits 1 on any failure.
set -eu
TLC=$1
D=$(pwd)/tests/node/rpconly
TV=1.18.3
TEMPO_DIR=${TEMPO_DIR:-$HOME/.cache/tempo-v$TV}
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
if [ ! -x "$TEMPO_DIR/tempo" ]; then
  mkdir -p "$TEMPO_DIR"
  curl -sSfL -o "$OUT/tempo.tgz" "https://github.com/tempoxyz/tempo/releases/download/tempo%2Fv$TV/tempo-v$TV-x86_64-unknown-linux-gnu.tar.gz" ||
    { echo "rpconly: cannot download tempo v$TV"; exit 1; }
  tar -xzf "$OUT/tempo.tgz" -C "$OUT"
  mv "$OUT/tempo-v$TV-x86_64-unknown-linux-gnu" "$TEMPO_DIR/tempo"   # the archive holds the binary alone
fi
"$TEMPO_DIR/tempo" --version | head -1
if ! command -v cast > /dev/null; then
  mkdir -p "$OUT/foundry"
  curl -sSfL -o "$OUT/foundry.tgz" https://github.com/foundry-rs/foundry/releases/download/v1.8.7/foundry_v1.8.7_linux_amd64.tar.gz ||
    { echo "rpconly: cannot download foundry"; exit 1; }
  tar -xzf "$OUT/foundry.tgz" -C "$OUT/foundry"
  PATH=$OUT/foundry:$PATH; export PATH
fi
cast --version | head -1
command -v jq > /dev/null || { echo "rpconly: jq missing"; exit 1; }
V=${RPCONLY_BIN:-}
if [ -z "$V" ]; then V=$OUT/val; sh scripts/node-devnet/build-validator.sh "$TLC" "$V"; fi
tar -xzf "$D/localnet.tar.gz" -C "$OUT"
MIXNET=$OUT/net TEMPO_BIN=$TEMPO_DIR/tempo TL_VAL_BIN=$V RATE=${RATE:-10} WAIT=60 \
  bash scripts/mixnet/rpc-only.sh "$OUT/localnet" "${SECS:-45}"
