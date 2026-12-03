#!/bin/sh
# scripts/cf-val-core.sh [OUT.wasm]: the Validator DO's core: tempolang's
# voting Simplex validator (src-tl/tests/sx_validator.files: the consensus
# validator without execution, consensus/hooks_stub.tl) with
# src-tl/cf/peers_cf.tl in place of net/peers.tl (the host's connections
# instead of sockets), then src-tl/cf/abi.tl, val_step.tl (tf_init, tf_step:
# the main loop as a step machine) and val_wasm.tl (imports, exports,
# syscalls), built by tlc build0 wasm-tf. Default OUT: target/cf/val.wasm.
# CF_MEM_MIB (default 96), CF_ARENA_MIB (default 60), TL0C (default seed/tlc).
# patches/tempolang/*.patch are tempolang changes the core needs that the
# pinned submodule does not have yet (each one a commit proposed upstream):
# each applies to a private copy of the files it touches (never to the
# submodule), and is skipped once the submodule already has it.
set -eu
R=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-$R/target/cf/val.wasm}
case $out in /*) ;; *) out=$PWD/$out ;; esac
mkdir -p "$(dirname "$out")"
if [ -f "$R/scripts/tree.sh" ]; then T=$(sh "$R/scripts/tree.sh"); else T=$R; fi
cd "$T"
P=$(mktemp -d)
trap 'rm -rf "$P"' EXIT
for p in "$R"/patches/tempolang/*.patch; do
  [ -f "$p" ] || continue
  if patch -s -p1 -R --dry-run -d "$T" < "$p" > /dev/null 2>&1; then continue; fi
  for f in $(sed -n 's|^+++ b/||p' "$p"); do mkdir -p "$P/$(dirname "$f")"; cp "$T/$f" "$P/$f"; done
  patch -s -p1 -d "$P" < "$p" || { echo "cf-val-core: $p does not apply" >&2; exit 1; }
done
files=
for x in $(cat src-tl/tests/sx_validator.files); do
  case $x in
    net/peers.tl) files="$files src-tl/cf/abi.tl src-tl/cf/peers_cf.tl" ;;
    *) if [ -f "$P/src-tl/$x" ]; then files="$files $P/src-tl/$x"; else files="$files src-tl/$x"; fi ;;
  esac
done
files="$files src-tl/cf/val_step.tl src-tl/cf/val_wasm.tl"
tmp="$out.tmp.$$"
# shellcheck disable=SC2086
for f in $files; do cat "$f"; printf '\n\034'; done |
  TL_WASM_MEM=${CF_MEM_MIB:-96} TL_WASM_ARENA=${CF_ARENA_MIB:-60} "${TL0C:-seed/tlc}" build0 wasm-tf > "$tmp" || { rm -f "$tmp"; echo "cf-val-core: the compiler rejected the core" >&2; exit 1; }
mv "$tmp" "$out"
echo "cf-val-core: $out $(wc -c < "$out") bytes, memory ${CF_MEM_MIB:-96} MiB" >&2
