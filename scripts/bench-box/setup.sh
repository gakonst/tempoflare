#!/usr/bin/env bash
# Prepares a fresh box (or Hand) for scripts/bench-box/ab.sh, once:
#   - packages: build tools, jq, curl, git, util-linux (taskset), bc
#   - ~/devnet/bin/tempo (the release the devnet's genesis tool matches),
#     ~/devnet/bin/age (the tl validators decrypt their keys with it),
#     cast (scripts/mixnet/fund.sh and blast.sh derive the mnemonic accounts)
#   - WORK/localnet: a 4-validator generate-localnet (tempo-xtask built from
#     the release tag's source with cargo, or LOCALNET=<dir> copied), its
#     genesis gas limit set to GAS_LIMIT and ACCOUNTS mnemonic accounts from
#     index FIRST funded (scripts/mixnet/fund.sh), so every run of both arms
#     starts from the same genesis
#   - transparent huge pages for shared anonymous memory where the node asks
#     for them (shmem_enabled advise, from the kernel's default never; the
#     node's worker rings, staging and logs, node/hex.tl ND_HUGE); not kept
#     across a reboot
#   - WORK/localnet1: the same with one validator (ab.sh's lone mode;
#     LONE=0 skips it, LOCALNET1=<dir> copies one)
# Everything is skipped when already there; FORCE=1 remakes the localnets.
# usage: scripts/bench-box/setup.sh   (from the repository root)
# env: WORK (default ~/bench-box), LOCALNET, GAS_LIMIT (default 1500000000),
#      ACCOUNTS (default 10000), FIRST (default 10), VALIDATORS (default 4),
#      TAG (default tempo/v1.18.3), HARDFORK (default T13), SEED (default 1)
set -euo pipefail
R=$(cd "$(dirname "$0")/../.." && pwd)
WORK=${WORK:-$HOME/bench-box}; GAS_LIMIT=${GAS_LIMIT:-1500000000}; ACCOUNTS=${ACCOUNTS:-10000}
FIRST=${FIRST:-10}; NV=${VALIDATORS:-4}; TAG=${TAG:-tempo/v1.18.3}; HF=${HARDFORK:-T13}; SEED=${SEED:-1}
VERSION=${TAG#tempo/v}
mkdir -p "$WORK" "$HOME/devnet/bin" "$HOME/.local/bin"
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
SUDO=; [ "$(id -u)" = 0 ] || SUDO=sudo
need=
for c in jq curl git cc clang taskset bc make pkg-config; do command -v "$c" > /dev/null || need=1; done
if [ -n "$need" ]; then
  $SUDO apt-get update -qq
  $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq build-essential clang pkg-config libssl-dev jq curl git util-linux bc > /dev/null
fi
T=/sys/kernel/mm/transparent_hugepage/shmem_enabled
if [ -r "$T" ] && grep -q '\[never\]' "$T"; then echo advise | $SUDO tee "$T" > /dev/null || echo "setup: could not set $T to advise" >&2; fi
if [ ! -x "$HOME/devnet/bin/tempo" ]; then
  a=tempo-v$VERSION-x86_64-unknown-linux-gnu
  curl -sfL "https://github.com/tempoxyz/tempo/releases/download/tempo%2Fv$VERSION/$a.tar.gz" | tar -xz -C "$HOME/devnet/bin"
  mv "$HOME/devnet/bin/$a" "$HOME/devnet/bin/tempo"
fi
if [ ! -x "$HOME/devnet/bin/age" ]; then
  t=$(mktemp -d); curl -sfL https://github.com/FiloSottile/age/releases/download/v1.2.1/age-v1.2.1-linux-amd64.tar.gz | tar -xz -C "$t"
  cp "$t/age/age" "$t/age/age-keygen" "$HOME/devnet/bin/"; cp "$t/age/age" "$HOME/.local/bin/"; rm -rf "$t"
fi
command -v cast > /dev/null || curl -sfL https://github.com/foundry-rs/foundry/releases/download/stable/foundry_stable_linux_amd64.tar.gz | tar -xz -C "$HOME/.local/bin" cast
mkln() { # mkln <dir> <validators> <a localnet to copy, or empty>
L=$1; NV=$2
if [ "${FORCE:-0}" = 1 ] || [ ! -s "$L/funded" ]; then
  rm -rf "$L"
  if [ -n "$3" ]; then cp -r "$3" "$L"
  else
    X=$WORK/tempo-src/target/release/tempo-xtask
    if [ ! -x "$X" ]; then
      command -v cargo > /dev/null || { curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal > /dev/null; . "$HOME/.cargo/env"; }
      rm -rf "$WORK/tempo-src"; mkdir -p "$WORK/tempo-src"
      curl -sfL "https://codeload.github.com/tempoxyz/tempo/tar.gz/refs/tags/$TAG" | tar -xz --strip-components 1 -C "$WORK/tempo-src"
      (cd "$WORK/tempo-src" && VERGEN_GIT_SHA=0000000000000000000000000000000000000000 VERGEN_GIT_DESCRIBE=$TAG VERGEN_GIT_DIRTY=false VERGEN_IDEMPOTENT=1 cargo build --release -q -p tempo-xtask)
    fi
    V=""; i=0; while [ "$i" -lt "$NV" ]; do V="$V${V:+,}127.0.0.1:$((8000 + 100 * i))"; i=$((i + 1)); done
    "$X" generate-localnet -o "$L" --accounts 10 --validators "$V" --seed "$SEED" --hardfork "$HF" --force > /dev/null
  fi
  T=$(mktemp); jq --arg g "$(printf '0x%x' "$GAS_LIMIT")" '.gasLimit = $g' "$L/genesis.json" > "$T" && mv "$T" "$L/genesis.json"
  sh "$R/scripts/mixnet/fund.sh" "$L" "$FIRST" "$ACCOUNTS"
  echo "accounts=$ACCOUNTS first=$FIRST gas_limit=$GAS_LIMIT validators=$NV tag=$TAG hardfork=$HF seed=$SEED" > "$L/funded"
fi
echo "setup: $(cat "$L/funded") genesis=$(sha256sum < "$L/genesis.json" | cut -c1-16) cpus=$(nproc) mem_gb=$(free -g | awk '/^Mem/ { print $2 }')"
}
mkln "$WORK/localnet" "$NV" "${LOCALNET:-}"
# and a one-validator localnet for ab.sh's lone mode (LONE=0: none)
[ "${LONE:-1}" = 0 ] || mkln "$WORK/localnet1" 1 "${LOCALNET1:-}"
