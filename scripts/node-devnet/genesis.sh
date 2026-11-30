#!/bin/sh
# Puts a generate-localnet directory at DEVNET/localnet and the matching
# tempo release binary at DEVNET/bin/tempo. The localnet comes from, in order:
# an existing directory (LOCALNET=<dir>), the base64 tarball genesis-box.sh
# prints (BOXLOG=<file with its BEGIN/END lines>), or a local tempo-xtask
# build of the release tag (TEMPO_SRC=<tempoxyz/tempo checkout at TAG>).
# usage: scripts/node-devnet/genesis.sh
# env: DEVNET (default ~/devnet), VERSION (default 1.18.3)
set -eu
DEVNET=${DEVNET:-$HOME/devnet}; VERSION=${VERSION:-1.18.3}
D=$(dirname "$0")
mkdir -p "$DEVNET/bin"
if [ ! -x "$DEVNET/bin/tempo" ]; then
  A=tempo-v$VERSION-x86_64-unknown-linux-gnu
  curl -sfL "https://github.com/tempoxyz/tempo/releases/download/tempo%2Fv$VERSION/$A.tar.gz" | tar -xz -C "$DEVNET/bin"
  mv "$DEVNET/bin/$A" "$DEVNET/bin/tempo"
fi
"$DEVNET/bin/tempo" --version | head -2
if [ -n "${LOCALNET:-}" ]; then
  rm -rf "$DEVNET/localnet"; cp -r "$LOCALNET" "$DEVNET/localnet"
elif [ -n "${BOXLOG:-}" ]; then
  rm -rf "$DEVNET/localnet"
  sed -n '/^BEGIN-LOCALNET$/,/^END-LOCALNET$/p' "$BOXLOG" | sed '1d;$d' | base64 -d | tar -xz -C "$DEVNET"
elif [ -n "${TEMPO_SRC:-}" ]; then
  (cd "$TEMPO_SRC" && cargo build --release -q -p tempo-xtask)
  V=127.0.0.1:8000,127.0.0.1:8100,127.0.0.1:8200,127.0.0.1:8300,127.0.0.1:8400
  "$TEMPO_SRC/target/release/tempo-xtask" generate-localnet -o "$DEVNET/localnet" --accounts 10 --validators "$V" --seed 1 --hardfork T13 --force
fi
ls "$DEVNET/localnet"
jq -c '{chainId: .config.chainId, epochLength: .config.epochLength}' "$DEVNET/localnet/genesis.json"
