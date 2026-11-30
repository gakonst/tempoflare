#!/bin/sh
# The wasm lanes past the differential corpus (TEMPOFLARE.md, "What is
# real"): crypto vectors, the EVM statetests and the Tempo vectors, each
# built by tlc build0 wasm and run under node. Prints one line per lane.
#   sh tests/wasm/t2.sh [lane ...]    lanes: crypto evm tempo (default all)
# TL0C as everywhere (default seed/tlc).
set -u
cd "$(dirname "$0")/../.."
root=$PWD
export TL0C=${TL0C:-$root/seed/tlc}
T=$(mktemp -d /tmp/tlwt2.XXXXXX)
trap 'rm -rf "$T"' EXIT
[ $# -gt 0 ] || set -- crypto evm tempo
fail=0
for lane in "$@"; do
  case $lane in
    crypto)
      for t in secp256k1 p256 webauthn bls eip2537; do
        if sh tests/crypto/$t/run.sh "$root/tests/wasm/tlc.sh" > "$T/$t" 2>&1; then
          echo "PASS crypto/$t: $(grep -v '^ok ' "$T/$t" | tail -1 | cut -c1-160)"
        else
          echo "FAIL crypto/$t: $(tail -3 "$T/$t" | tr '\n' ' ' | cut -c1-240)"; fail=1
        fi
      done ;;
    evm)
      r=$(WASM=1 JOBS=${JOBS:-2} bash tests/evm/run.sh 2>&1 | tail -1)
      case $r in *" 1219/1219 passing"*) echo "PASS evm: $r" ;; *) echo "FAIL evm: $r"; fail=1 ;; esac ;;
    tempo)
      f="$(tests/evm/files.sh src-tl/exec/drivers/tempotest.tl)"
      # shellcheck disable=SC2086
      scripts/build0.sh -o "$T/tt" $f && TL_TARGET=wasm scripts/build0.sh -o "$T/tt.wasm" $f || { echo "FAIL tempo: build"; fail=1; continue; }
      "$T/tt" > "$T/tt.x" 2>&1; node tests/wasm/run.mjs "$T/tt.wasm" > "$T/tt.w" 2>&1
      if cmp -s "$T/tt.x" "$T/tt.w"; then echo "PASS tempo: $(tail -1 "$T/tt.w") (wasm output == x86 output)"; else echo "FAIL tempo: $(tail -1 "$T/tt.w")"; fail=1; fi ;;
  esac
done
exit $fail
