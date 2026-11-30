#!/bin/sh
# Builds the tl0 toy core (src-tl/cf/toy.tl) for the Cloudflare host:
# abi.tl + toy.tl + imports_wasm.tl (the host's imports of module "tf" and
# the four exports) through tlc build0 wasm-tf, tl0c's wasm backend.
#
#   TL0C=path/to/tlc scripts/cf-core.sh OUT.wasm [MiB]     (default 64 MiB)
#
# TL0C must have the wasm-tf target (tl0c/wasm.tl; the seed of this branch
# does not yet). Then: TF_CORE=OUT.wasm node tests/cf/e2e.mjs
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
out=$1
mib=${2:-64}
TL0C=${TL0C:?set TL0C to a tlc with build0 wasm-tf}
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
for f in src-tl/cf/abi.tl src-tl/cf/toy.tl src-tl/cf/imports_wasm.tl; do
    cat "$root/$f"
    printf '\n\034'
done > "$tmp"
mkdir -p "$(dirname "$out")"
TL_WASM_MEM=$mib "$TL0C" build0 wasm-tf < "$tmp" > "$out"
echo "cf-core: $out $(wc -c < "$out") bytes, memory $mib MiB" >&2
