#!/bin/sh
# The tempolang validator (drivers/sx_validator.tl) in one validator slot of a
# devnet: builds it from src-tl/tests/sx_validator.files with the seed (once,
# into MIXNET/bin), decrypts the slot's age-encrypted signing.key with the
# localnet passphrase (age reads it from a terminal, so script(1) gives it
# one), and runs it in the foreground on the slot's consensus port with the
# slot's BLS share, journaling its votes to JOURNAL so a restart never votes
# twice in a view. Prints "F <view> <digest>" per finalized block.
# usage: scripts/mixnet/tl-validator.sh <slot dir ip:port> <genesis.json> [journal]
# env: TL_VALIDATOR_SRC (a tempolang tree to build sx_validator from, default
#      this one; the binary is MIXNET/bin/sx_validator-<its commit>), AGE (default ~/devnet/bin/age), SECRET (the localnet key passphrase),
#      SECONDS_RUN (default 1000000000), TMO_MS, SLOT_LOCK (a file to flock
#      while running, such as ~/devnet/slot4.lock for the shared devnet)
set -eu
SLOT=$1; G=$2
R=$(cd "$(dirname "$0")/../.." && pwd)
MIXNET=${MIXNET:-$HOME/mixnet}
J=${3:-$MIXNET/journal-$(basename "$SLOT")}
AGE=${AGE:-$HOME/devnet/bin/age}; SECRET=${SECRET:-tempo-localnet-signing-key-secret}
SRC=${TL_VALIDATOR_SRC:-$R}
BIN=$MIXNET/bin/sx_validator-$(git -C "$SRC" rev-parse --short HEAD 2> /dev/null || echo local)
if [ ! -x "$BIN" ]; then
  mkdir -p "$MIXNET/bin"
  for x in $(cat "$SRC/src-tl/tests/sx_validator.files"); do cat "$SRC/src-tl/$x"; printf '\n\034'; done |
    nice -n 10 "$R/seed/tlc" build0 > "$BIN.tmp" && chmod +x "$BIN.tmp" && mv "$BIN.tmp" "$BIN"
fi
K=$(mktemp -d); trap 'rm -rf "$K"' EXIT
(sleep 1; printf '%s\n' "$SECRET") | script -qec "$AGE -d -o $K/k $SLOT/signing.key" /dev/null > /dev/null 2>&1
SK=$(od -An -tx1 -v "$K/k" | tr -d ' \n'); rm -rf "$K"
[ ${#SK} = 64 ] || { echo "tl-validator: cannot decrypt $SLOT/signing.key" >&2; exit 1; }
PORT=${SLOT##*:}
# src-tl/net writes with write(2) and does not ignore SIGPIPE, so the first
# write to a peer that went down would kill the validator silently; an
# ignored signal stays ignored across exec, so writes return EPIPE instead.
trap '' PIPE
set -- "$BIN" "$PORT" "$SK" "$SLOT/signing.share" "$G" "${SECONDS_RUN:-1000000000}" "$J"
[ -z "${TMO_MS:-}" ] || set -- "$@" "$TMO_MS"
if [ -n "${SLOT_LOCK:-}" ]; then exec flock "$SLOT_LOCK" nice -n 5 "$@"; fi
exec nice -n 5 "$@"
