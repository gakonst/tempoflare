#!/bin/sh
# Seed bootstrap boundary: --key prints the content key without compiling.
# usage: sh build-launcher.sh <tlc> <out> | sh build-launcher.sh --key
set -eu
R=$(CDPATH= cd -- "$(dirname -- "$(readlink -f -- "$0")")/../.." && pwd -P)
# This is the complete, ordered build0 input boundary. Keep key/build together.
sources() {
  printf '%s\n' rt.tl sys.tl fetch_live/bytes.tl exec/span.tl lib/json.tl launcher/linux.tl launcher/config.tl drivers/validator_launcher.tl
}
if [ "$#" = 1 ] && [ "$1" = --key ]; then
  cd "$R"
  set -- scripts/node-devnet/build-launcher.sh seed/tlc
  for f in $(sources); do set -- "$@" "src-tl/$f"; done
  manifest=$(sha256sum -- "$@") || exit 1
  printf '%s\n' "$manifest" | sha256sum | cut -d ' ' -f 1
  exit
fi
[ "$#" = 2 ] || { echo 'usage: build-launcher.sh <tlc> <out> | --key' >&2; exit 64; }
TLC=$(readlink -f -- "$1"); O=$(readlink -m -- "$2")
D=$(mktemp -d)
cleanup() { rm -rf -- "$D"; rm -f -- "$O.part.$$"; }
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
cd "$R"
for f in $(sources); do
  sed 's|^[[:space:]]*//.*$||' "src-tl/$f"
  printf '\n\034'
done > "$D/launcher.tl"
"$TLC" build0 < "$D/launcher.tl" > "$O.part.$$"
# A failed/empty compiler output must never become a runnable cache entry.
[ -s "$O.part.$$" ]
chmod +x "$O.part.$$"
mv -- "$O.part.$$" "$O"
