#!/bin/sh
# Genesis and keys for a mixed (Rust + tempolang) validator devnet.
# Generalizes scripts/node-devnet/genesis-box.sh + genesis.sh: any validator
# count, base port, seed, hardfork and epoch length.
#
# usage:
#   genesis.sh box              build tempo-xtask at TAG (cached in
#                               \$CACHE) and print the localnet as a base64
#                               tarball between BEGIN-LOCALNET/END-LOCALNET
#                               (run this on a boxctl box)
#   genesis.sh gen DIR          run generate-localnet into DIR with an
#                               existing tempo-xtask (XTASK=<binary>)
#   genesis.sh decode LOG DIR   unpack the tarball printed by "box" (LOG holds
#                               the marker lines) into DIR
# env (box and gen):
#   NV=5          validators; validator i listens on 127.0.0.1:BASE+100*i
#                 (slot ports: p consensus, p+1 exec p2p, p+2 metrics,
#                 p+3 authrpc, p+4 discv5, p+5 HTTP RPC: see node-devnet)
#   BASE=8000     first consensus port
#   SEED=1        seed for every signing key, share and enode key
#   HF=T13        newest hardfork active at genesis
#   EPOCH=        epoch length in blocks (empty: xtask default 302400);
#                 written to genesis config.epochLength
#   ACCOUNTS=10   funded mnemonic accounts (validator i's onchain address
#                 is account i, i >= 1; account 0 is the validator admin)
#   GAS_LIMIT=    genesis block gas limit (empty: xtask default
#                 500000000); every later block keeps its parent's, in
#                 tempo (no --builder.gaslimit) and tl alike. The general
#                 (non-payment) limit stays 30M from T1; payments get the
#                 rest. scripts/mixnet/profile.sh sets it on an existing
#                 localnet
#   TAG=tempo/v1.18.3   tempoxyz/tempo tag to build xtask from (box)
#   CACHE=~/xtask-cache       where box keeps the source and build
set -eu
NV=${NV:-5}; BASE=${BASE:-8000}; SEED=${SEED:-1}; HF=${HF:-T13}
EPOCH=${EPOCH:-}; ACCOUNTS=${ACCOUNTS:-10}; TAG=${TAG:-tempo/v1.18.3}
GAS_LIMIT=${GAS_LIMIT:-}; CACHE=${CACHE:-${HOME:-/tmp}/xtask-cache}

validators() {
  v=""; i=0
  while [ "$i" -lt "$NV" ]; do v="$v${v:+,}127.0.0.1:$((BASE + 100 * i))"; i=$((i + 1)); done
  echo "$v"
}

gen() { # gen XTASK DIR
  set -- "$1" "$2" --accounts "$ACCOUNTS" --validators "$(validators)" --seed "$SEED" --hardfork "$HF" --force
  x=$1; o=$2; shift 2
  [ -n "$EPOCH" ] && set -- "$@" --epoch-length "$EPOCH"
  [ -n "$GAS_LIMIT" ] && set -- "$@" --gas-limit "$GAS_LIMIT"
  "$x" generate-localnet -o "$o" "$@" > "$o.cmds" 2>&1 || { cat "$o.cmds" >&2; return 1; }
  if command -v jq > /dev/null; then jq -c "{chainId: .config.chainId, epochLength: .config.epochLength, gasLimit: .gasLimit, extraDataBytes: ((.extraData | length) / 2 - 1)}" "$o/genesis.json"; else grep -m2 -e '"chainId"' -e '"epochLength"' "$o/genesis.json"; fi
}

case ${1:-} in
box)
  command -v cargo > /dev/null || [ -x "$HOME/.cargo/bin/cargo" ] || curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal > /dev/null
  [ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
  SUDO=; [ "$(id -u)" = 0 ] || SUDO="sudo -n"
  { command -v cc && command -v clang; } > /dev/null || { $SUDO apt-get update -qq && $SUDO apt-get install -y -qq build-essential clang pkg-config libssl-dev > /dev/null; }
  S="$CACHE/$(echo "$TAG" | tr / -)"
  if [ ! -x "$S/target/release/tempo-xtask" ]; then
    rm -rf "$S"; mkdir -p "$S"
    curl -sfL "https://codeload.github.com/tempoxyz/tempo/tar.gz/refs/tags/$TAG" | tar -xz --strip-components 1 -C "$S"
    # a source tarball has no .git: give vergen (reth-node-core build.rs) its values
    (cd "$S" && VERGEN_GIT_SHA=0000000000000000000000000000000000000000 VERGEN_GIT_DESCRIBE=$TAG \
      VERGEN_GIT_DIRTY=false VERGEN_IDEMPOTENT=1 cargo build --release -q -p tempo-xtask)
  fi
  W=$(mktemp -d)
  echo "PARAMS TAG=$TAG NV=$NV BASE=$BASE SEED=$SEED HF=$HF EPOCH=${EPOCH:-default} ACCOUNTS=$ACCOUNTS GAS_LIMIT=${GAS_LIMIT:-default}"
  gen "$S/target/release/tempo-xtask" "$W/localnet"
  tar -C "$W" -czf "$W/l.tgz" localnet
  echo "SIZE $(wc -c < "$W/l.tgz") SHA $(sha256sum "$W/l.tgz" | cut -c1-64)"
  echo BEGIN-LOCALNET; base64 -w 120 "$W/l.tgz"; echo END-LOCALNET
  ;;
gen)
  [ -n "${XTASK:-}" ] && [ -n "${2:-}" ] || { echo "usage: XTASK=<tempo-xtask> genesis.sh gen DIR" >&2; exit 2; }
  mkdir -p "$(dirname "$2")"; gen "$XTASK" "$2"
  ;;
decode)
  [ -n "${3:-}" ] || { echo "usage: genesis.sh decode LOG DIR" >&2; exit 2; }
  T=$(mktemp -d)
  sed -n '/^BEGIN-LOCALNET$/,/^END-LOCALNET$/p' "$2" | sed '1d;$d' > "$T/b64"
  base64 -d "$T/b64" > "$T/l.tgz"
  want=$(sed -n 's/^SIZE [0-9]* SHA \([0-9a-f]*\)$/\1/p' "$2" | tail -1)
  got=$(sha256sum "$T/l.tgz" | cut -c1-64)
  [ -z "$want" ] || [ "$want" = "$got" ] || { echo "sha mismatch: log $want, decoded $got" >&2; exit 1; }
  tar -xz -C "$T" -f "$T/l.tgz"
  rm -rf "$3"; mkdir -p "$(dirname "$3")"; mv "$T/localnet" "$3"; rm -rf "$T"
  ls "$3"
  jq -c '{chainId: .config.chainId, epochLength: .config.epochLength, gasLimit: .gasLimit}' "$3/genesis.json"
  ;;
*) sed -n '2,36p' "$0" >&2; exit 2 ;;
esac
