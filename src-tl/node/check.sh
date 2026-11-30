#!/bin/sh
# Builds the node drivers with stage0 and runs them over fetched vectors.
# usage: src-tl/node/check.sh <tlc> <contiguous vector files...> [--strided <files...>]
# (the import driver checks parent links, so it runs on contiguous ranges only)
# Crypto comes from src-tl/crypto (keccak, secp256k1 hooks, P256/WebAuthn)
# and tries from src-tl/store. CRYPTO_DIR / STORE_DIR point elsewhere.
# Every summary line printed is a measured count; the run fails on any
# fail, reject, accepted-mutant or sender_bad line.
set -eu
TLC=$1; shift
S=src-tl
OUT=$(mktemp -d)
. "$S/node/sources.sh"
HEAD="$S/rt.tl $S/node/hex.tl"
CODEC="$S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/codec.tl $S/node/tempo.tl $S/node/sig.tl"
V="$S/node/vectors.tl"
b() { n=$1; shift; for t in 1 2 3; do "$TLC" build0 "$@" -o "$OUT/$n" > /dev/null && return 0; sleep 1; done; return 1; }
b replay $HEAD $CRYPTO $CODEC $V $S/node/sighash.tl $S/drivers/node_replay.tl
b canary $HEAD $CRYPTO $CODEC $V $S/node/sighash.tl $S/drivers/node_canary.tl
b sighash $HEAD $CRYPTO $CODEC $V $S/node/sighash.tl $S/node/authhash.tl $S/drivers/node_sighash.tl
b import $HEAD $CRYPTO $CODEC $V $S/node/sighash.tl $S/node/authhash.tl $S/node/iface.tl $HOOKS $TRIE $S/node/import.tl $S/drivers/node_import.tl
bad=0
ds="replay canary import"
for f in "$@"; do
  if [ "$f" = "--strided" ]; then ds="replay canary"; continue; fi
  echo "== $f"
  for d in $ds sighash; do
    "$OUT/$d" < "$f" > "$OUT/log" || { echo "$d exited $?"; bad=1; }
    if grep -qE '^(fail|reject|accepted|sender_bad) ' "$OUT/log"; then grep -E '^(fail|reject|accepted|sender_bad) ' "$OUT/log" | head -5; bad=1; fi
    grep -vE '^(fail|reject|accepted|sender_bad|sighash|feepay|auth|tauth) ' "$OUT/log" || true
  done
done
[ -n "${KEEP:-}" ] && cp "$OUT"/* "$KEEP"/; rm -rf "$OUT"
exit $bad
