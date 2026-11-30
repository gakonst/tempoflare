#!/bin/sh
# Catch-up benchmark: the full-state node anchored at genesis fetches the
# 200 devnet blocks of tests/node/val_full (with test finalizations) from
# PEERS forked tl peers over loopback TCP, each answer DELAY ms after its
# request (src-tl/drivers/sync_bench.tl), once by walking missing parents
# (MODE 0), with the Finalized{h} window (MODE 1) and with the window
# checking only each run's top finalization (MODE 2), the two window modes
# also with peer 1 corrupting the finalizations it serves at heights 5 and
# 7 mod 10 (refused, fetched from another peer, or dropped by the deferred
# check), and MODE 2 with gaps: 28 heights below 200 with no finalization in
# any peer's store (finalized only as ancestors), which the node must fetch
# by digest and commit under the run's checked top, also with peer 1
# corrupting every finalization it serves (tops fail above gap blocks) or
# the blocks it serves by digest, or adding a transaction to every block it
# serves (header and digest kept: refused on arrival by the transactions
# root, body_bad); prints the nine lines and fails when one
# does not reach block 200 within 120 s (or a corrupt run refused none, a
# gap run fetched fewer than 28 gap blocks, an honest run refused a body,
# or the body run refused none).
# usage: tests/node/sync_bench/run.sh <tlc> [DELAY [PEERS [LIMIT]]]   (from the repository root)
set -eu
TLC=$1; DELAY=${2:-20}; PEERS=${3:-4}; LIMIT=${4:-0}
S=src-tl
export STATE_FILES=full
. "$S/node/sources.sh" > /dev/null
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
HEAD="$S/rt.tl $S/world/os.tl $S/sys.tl $S/node/hex.tl"
CODEC="$S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/codec.tl $S/node/tempo.tl $S/node/sig.tl"
NODE="$CRYPTO $CODEC $S/node/vectors.tl $S/node/sighash.tl $S/node/authhash.tl $S/node/iface.tl $HOOKS $TRIE $S/node/import.tl $S/node/mempool.tl $S/node/voter.tl $S/node/propose.tl $S/node/admok.tl $S/node/pr_lane.tl $S/node/enc_bnd.tl $S/node/pr_hx.tl $S/node/pr_held.tl $S/node/vt_cert_none.tl $S/node/val_rpc_none.tl"
NET=""
for x in crypto/sha256.tl crypto/bls12381_consts.tl crypto/bls12381_h2c_consts.tl crypto/bls12381_fp.tl crypto/bls12381_fpmul.tl crypto/jit_map.tl crypto/bls12381_jit.tl crypto/bls12381_tower.tl crypto/bls12381_curve.tl crypto/bls12381_codec.tl crypto/bls12381_pairing.tl crypto/bls12381_h2c.tl crypto/bls12381_fr.tl crypto/keccak_f.tl crypto/keccak.tl crypto/blake3.tl crypto/transcript.tl crypto/sha512.tl crypto/ed25519.tl crypto/x25519.tl crypto/chacha20poly1305.tl net/stream.tl net/sock.tl net/conn.tl net/args.tl net/p2p.tl net/peers.tl net/bstore.tl net/resolver.tl consensus/vote.tl consensus/codec.tl consensus/verify.tl consensus/sign.tl drivers/sync_bench.tl; do
  case " $NODE " in *" $S/$x "*) continue;; esac
  case "$x" in crypto/*) case " $NODE " in *"/$(basename "$x") "*) continue;; esac;; esac
  NET="$NET $S/$x"
done
# as scripts/node-devnet/build-validator.sh: the node's sx_* and np_* names
REN='s/\bsx_\(init\|slot\|n\|gen\)\b/sxv_\1/g; s/\bnp_\(init\|out\)\b/npv_\1/g; s/\b\(nc\|vc\)_init\b/\1v_init/g'
{ for x in $HEAD $NODE; do cat "$x"; printf '\n\034'; done
  for x in $NET; do sed "$REN" "$x"; printf '\n\034'; done; } > "$OUT/all.tl"
"$TLC" build0 < "$OUT/all.tl" > "$OUT/bench"
chmod +x "$OUT/bench"
gzip -dc tests/node/val_full/devnet200.txt.gz > "$OUT/in.txt"
fail=0
for m in "0 0 0" "1 0 0" "1 1 0" "2 0 0" "2 1 0" "2 0 1" "2 1 1" "2 1 2" "2 1 3"; do
  set -- $m
  rm -f "$OUT/sync-bench.blocks" "$OUT/sync-bench-node.blocks"
  if ! timeout 120 "$OUT/bench" $1 "$DELAY" "$PEERS" "$LIMIT" "$OUT" $2 $3 < "$OUT/in.txt" > "$OUT/o" 2> "$OUT/e"; then fail=1; fi
  grep '^sync_bench' "$OUT/o" || { tail -n 5 "$OUT/o" "$OUT/e"; fail=1; }
  # a corrupt finalization is refused: by the run's check (bad), or, below
  # a run's top, by the deferred check (dv_bad)
  if [ $2 = 1 ] && grep -q ' bad 0 .* dv_bad 0 ' "$OUT/o"; then echo "corrupt finalizations not refused"; fail=1; fi
  if [ $1 = 2 ] && [ $2 = 0 ] && ! grep -q ' dv_bad 0 ' "$OUT/o"; then echo "a good deferred finalization refused"; fail=1; fi
  if [ $1 = 2 ] && grep -q ' dv_ok 0 ' "$OUT/o"; then echo "no deferred finalization stored"; fail=1; fi
  # every gap height came by digest (more with peer 1's corrupt blocks refetched)
  g=$(sed -n 's/.* gap \([0-9]*\) .*/\1/p' "$OUT/o")
  if [ $3 != 0 ] && [ "${g:-0}" -lt 28 ]; then echo "gap blocks not fetched"; fail=1; fi
  if [ $3 = 0 ] && ! grep -q ' gap 0 ' "$OUT/o"; then echo "a gap without a gap"; fail=1; fi
  # every block's body matches its header; peer 1's changed ones are refused
  if [ $2 = 0 ] && ! grep -q ' body_bad 0$' "$OUT/o"; then echo "an honest block's body refused"; fail=1; fi
  if [ $3 = 3 ] && grep -q ' body_bad 0$' "$OUT/o"; then echo "changed bodies not refused"; fail=1; fi
done
if [ $fail = 0 ]; then echo "sync_bench: ok"; else echo "sync_bench: FAIL"; exit 1; fi
