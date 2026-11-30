#!/bin/sh
# The recovery worker's bounded classification (node/enc_bnd.tl) against the
# general paths it replaced, byte for byte (src-tl/drivers/node_enc_bnd.tl
# over gen.py's transactions), and its canary: eb_fault 1, 2 and 3 each
# make a difference.
# usage: tests/node/enc_bnd/run.sh <tlc>   (from the repository root)
# env: SEED, N (gen.py's random transactions, beside its fixed ones), KEEP_W
# (a work dir to keep the driver, its input and node_enc_bnd 0 3's
# measurement in reach)
set -eu
TLC=$1
S=src-tl
W=${KEEP_W:-$(mktemp -d)}; [ -n "${KEEP_W:-}" ] || trap 'rm -rf "$W"' EXIT; mkdir -p "$W"
STATE_FILES=full
export STATE_FILES
. "$S/node/sources.sh" > /dev/null
HEAD="$S/rt.tl $S/node/hex.tl"
CODEC="$S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/codec.tl $S/node/tempo.tl $S/node/sig.tl"
"$TLC" build0 $HEAD $CRYPTO $CODEC $S/node/vectors.tl $S/node/sighash.tl $S/node/authhash.tl $S/node/iface.tl $HOOKS $TRIE $S/node/import.tl $S/node/mempool.tl $S/node/voter.tl $S/node/propose.tl $S/node/admok.tl $S/node/pr_lane.tl $S/node/enc_bnd.tl $S/node/pr_hx.tl $S/node/pr_held.tl $S/node/vpx.tl $S/node/vt_cert_none.tl $S/node/val_rpc_none.tl $S/drivers/node_enc_bnd.tl -o "$W/neb" > /dev/null
python3 tests/node/enc_bnd/gen.py ${SEED:-1} ${N:-3000} > "$W/in"
out=$("$W/neb" < "$W/in") || { echo "enc_bnd: FAIL: $out"; exit 1; }
echo "enc_bnd: $out"
for f in 1 2 3; do
  if c=$("$W/neb" $f < "$W/in"); then echo "enc_bnd: FAIL: canary $f made no difference: $c"; exit 1; fi
  echo "enc_bnd: canary $f caught: $(echo "$c" | head -n 1)"
done
echo "enc_bnd: ok"
