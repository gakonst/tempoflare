#!/usr/bin/env bash
# Crypto vectors under wasm: each crypto lane's driver (the drv_main its
# src-tl/tests/crypto_NAME.tl harness forks, built from crypto_NAME.files
# without the fork harness) compiled for x86-64 and for wasm by the same
# tlc, run on every vector file the harness names (gunzipped when .gz);
# stdout and the exit status must be identical. (The harness itself forks a
# child per check, which wasm cannot: the drivers are what it runs.)
#   bash tests/wasm/crypto.sh [NAME ...]    default: every lane below
# TL0C as everywhere (default seed/tlc).
set -u
cd "$(dirname "$0")/../.."
root=$PWD
TL0C=${TL0C:-$root/seed/tlc}
T=$(mktemp -d /tmp/tlwcr.XXXXXX)
trap 'rm -rf "$T"' EXIT
[ $# -gt 0 ] || set -- keccak sha256 sha512 ripemd160 blake2f blake3 hmac bn254 ed25519 x25519 p256 webauthn secp256k1 sign transcript chacha20poly1305 hooks
pass=0; fail=0
for n in "$@"; do
  h=src-tl/tests/crypto_$n.tl
  [ -f "$h" ] || { echo "FAIL $n: no $h"; fail=$((fail + 1)); continue; }
  mains=$(grep -o '[a-z0-9_]*_drv_main()' "$h" | sort -u)
  files=$(grep -v -e 'ci_lib.tl' -e "^tests/crypto_$n.tl" "src-tl/tests/crypto_$n.files" | sed 's|^|src-tl/|')
  for m in $mains; do
    printf 'fn main() -> u64 { return %s; }\n' "$m" > "$T/main.tl"
    b=$T/$n.${m%%(*}
    # shellcheck disable=SC2086
    if ! { for f in $files "$T/main.tl"; do cat "$f"; printf '\n\034'; done > "$b.src"; }; then echo "FAIL $n: sources"; fail=$((fail + 1)); continue; fi
    "$TL0C" build0 < "$b.src" > "$b.x" 2> "$b.err" && chmod +x "$b.x" || { echo "FAIL $n/$m: x86 build: $(head -c 200 "$b.err")"; fail=$((fail + 1)); continue; }
    "$TL0C" build0 wasm < "$b.src" > "$b.w" 2> "$b.err" || { echo "FAIL $n/$m: wasm build: $(head -c 200 "$b.err")"; fail=$((fail + 1)); continue; }
    for v in $(grep -o '"tests/crypto/[^"]*"' "$h" | tr -d '"'); do
      case $v in */) continue ;; *expected*|*_exp.txt) continue ;; esac
      # the JIT-against-tl differential: no JIT in wasm
      case $v in tests/crypto/bn254/diff.txt) echo "SKIP $n $v (JIT vs tl0: no JIT in wasm)"; continue ;; esac
      [ -f "$v" ] || continue
      case $v in *.gz) gzip -dc "$v" > "$T/in" ;; *) cp "$v" "$T/in" ;; esac
      "$b.x" < "$T/in" > "$T/ox" 2>/dev/null; ex=$?
      node tests/wasm/run.mjs "$b.w" < "$T/in" > "$T/ow" 2>/dev/null; ew=$?
      if [ $n = bn254 ] && [ $ex = 0 ] && [ $ew = 0 ] && grep -Eq '^bn254: ([0-9]+) / \1 vectors$' "$T/ow"; then
        # x86 runs each vector twice (generated code, then tl0), wasm once
        pass=$((pass + 1)); echo "PASS $n/$m $v (exit 0, wasm $(cat "$T/ow"), x86 $(cat "$T/ox"): x86 also runs the JIT pass)"
      elif [ $ex = $ew ] && cmp -s "$T/ox" "$T/ow"; then
        pass=$((pass + 1)); echo "PASS $n/$m $v (exit $ex, $(wc -l < "$T/ox") lines)"
      else
        fail=$((fail + 1)); echo "FAIL $n/$m $v: exit x86 $ex wasm $ew, $(wc -l < "$T/ox") vs $(wc -l < "$T/ow") lines"
      fi
    done
  done
done
echo "crypto: $pass passed, $fail failed"
[ $fail = 0 ]
