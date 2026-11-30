#!/bin/sh
# T15 boundary DKG outcome check (node/dkg.tl dkg_boundary_check = tempo
# crates/evm/src/block.rs check_boundary_outcome) over real boundary blocks.
# usage: tests/node/dkg/run.sh <tlc>        (from the repository root)
# Builds drivers/node_dkg.tl, runs it over tests/node/dkg/*.txt.gz (mainnet
# presto and moderato boundary blocks N with (N + 1) % 21600 == 0 after
# ValidatorConfigV2 was initialized: the header extra data and the V2 slots
# the check reads at N - 1, from fetch.sh), checked as if T15 were active,
# plus canaries on presto_48859199: extra data mutations (epoch + 1, a next
# player dropped, a player's key flipped to the negated point, two players
# swapped, the full-DKG flag flipped, a trailing byte, a truncated byte, a
# public polynomial coefficient changed),
# V2 mutations (the last active validator deactivated, the next rotation
# epoch set to the next epoch, V2 not initialized, initialized at N, one slot
# missing) and a non-boundary number; and parse.txt's SocketAddr / IpAddr
# cases. Compares the summary lines with tests/node/dkg/expected.txt
# (UPDATE=1 rewrites it). KEEP=<dir> keeps the driver as <dir>/dkg.
set -eu
TLC=$1
S=src-tl
C=$S/crypto
D=tests/node/dkg
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
BLS=""
for f in bls12381_consts bls12381_h2c_consts bls12381_fp bls12381_fpmul jit_map bls12381_jit bls12381_tower bls12381_curve bls12381_codec bls12381_pairing bls12381_h2c bls12381_fr; do BLS="$BLS $C/$f.tl"; done
"$TLC" build0 $S/rt.tl $S/node/hex.tl $C/keccak.tl $C/keccak_f.tl $C/sha256.tl $C/sha512.tl $C/ed25519.tl $BLS $S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/iface.tl $S/node/dkg.tl $S/sys.tl $S/drivers/node_dkg.tl -o "$OUT/dkg" > /dev/null
if [ -n "${KEEP:-}" ]; then cp "$OUT/dkg" "$KEEP/dkg"; fi
for gz in $D/*.txt.gz; do gzip -dc "$gz"; done > "$OUT/real.txt"
B=presto_48859199
N=48859199
EL=21600
gzip -dc $D/$B.txt.gz > "$OUT/base.txt"
# case_m <name> [mutation]: the base vector renamed, with an M line.
case_m() { sed "s/^V $B /V $1 /" "$OUT/base.txt"; if [ -n "${2:-}" ]; then echo "M $2"; fi; }
# case_s <name> <awk program over its lines>
case_s() { sed "s/^V $B /V $1 /" "$OUT/base.txt" | awk "$2"; }
Z63=$(printf '%063d' 0)
SL='$1=="S"&&substr($3,3)=='
{
  for m in epoch drop flip swap full trail trunc g2; do case_m "canary_$m" "$m"; done
  case_s canary_deactivated "$SL\"${Z63}6\"{\$4=sprintf(\"0x%064x\", 17)} {print}"
  case_s canary_rotation "$SL\"${Z63}4\"{\$4=sprintf(\"0x%064x\", $((N / EL + 1)))} {print}"
  case_s canary_uninit "$SL\"${Z63}0\"{\$4=substr(\$4,1,24) \"00\" substr(\$4,27)} {print}"
  case_s canary_late_init "$SL\"${Z63}0\"{\$4=substr(\$4,1,8) sprintf(\"%016x\", $N) substr(\$4,25)} {print}"
  case_s canary_missing_slot "$SL\"${Z63}4\"{next} {print}"
  sed "s/^V $B $N /V canary_not_boundary $((N - 1)) /" "$OUT/base.txt"
} > "$OUT/canary.txt"
: > "$OUT/actual"
"$OUT/dkg" < "$OUT/real.txt" | grep -v '^dkg cases' >> "$OUT/actual" || echo "real exited $?" >> "$OUT/actual"
"$OUT/dkg" < "$OUT/canary.txt" | grep -v '^dkg cases' >> "$OUT/actual" || echo "canary exited $?" >> "$OUT/actual"
"$OUT/dkg" < $D/parse.txt >> "$OUT/actual" || echo "parse exited $?" >> "$OUT/actual"

# The check inside the importer: mainnet block 48859199 (import/, fetch.sh
# PRE=1 FROM=1 plus the VCv2 slots above and its proposer's pubkey_to_index
# entry and record at 48859198, which T14's beneficiary check reads first
# (node/import.tl imp_benef_check: the block's beneficiary is that record's
# fee recipient), with K lines scheduling T14 and T15 at 0) through
# drivers/node_import.tl. The real outcome passes
# (dkg_checked=1; the block's gas then differs, since T14/T15 execution rules
# do not apply to a T13 block), and the header and state mutations reject
# with dkg_outcome before any tx runs.
. "$S/node/sources.sh" > /dev/null
"$TLC" build0 $S/rt.tl $S/node/hex.tl $CRYPTO $S/rlp.tl $S/lib/mem.tl $S/lib/layout.tl $S/node/rlp.tl $S/node/codec.tl $S/node/tempo.tl $S/node/sig.tl $S/node/vectors.tl $S/node/sighash.tl $S/node/authhash.tl $S/node/iface.tl $HOOKS $TRIE $S/node/import.tl $S/drivers/node_import.tl -o "$OUT/import" > /dev/null
gzip -dc $D/import/$B.txt.gz > "$OUT/imp.txt"
X=$(awk '$1=="E"{print substr($2,3)}' "$OUT/base.txt")
LAST=$(echo "$X" | sed 's/.*\(..\)$/\1/')
XF=$(echo "$X" | sed 's/..$/01/')                     # is_next_full_dkg 0 -> 1
XE=$(echo "$X" | sed 's/^d6/d7/')                     # epoch varint 2262 -> 2263
imp() { "$OUT/import" < "$2" | grep -E '^(reject|lanes) ' | sed "s/^/dkg_import $1 /" >> "$OUT/actual" || echo "import $1 exited $?" >> "$OUT/actual"; }
imp real "$OUT/imp.txt"
if [ "$LAST" = 00 ]; then sed "/^R /s/$X/$XF/" "$OUT/imp.txt" > "$OUT/imp_full.txt"; imp canary_full "$OUT/imp_full.txt"; fi
sed "/^R /s/$X/$XE/" "$OUT/imp.txt" > "$OUT/imp_epoch.txt"; imp canary_epoch "$OUT/imp_epoch.txt"
awk "$SL\"${Z63}4\"{\$4=sprintf(\"0x%064x\", $((N / EL + 1)))} {print}" "$OUT/imp.txt" > "$OUT/imp_rot.txt"; imp canary_rotation "$OUT/imp_rot.txt"
if [ "${UPDATE:-0}" = 1 ]; then
  cp "$OUT/actual" $D/expected.txt
  echo "updated $D/expected.txt ($(wc -l < $D/expected.txt) lines)"
  exit 0
fi
if diff -u $D/expected.txt "$OUT/actual"; then
  echo "dkg: ok ($(wc -l < $D/expected.txt) lines match)"
else
  echo "dkg: MISMATCH"
  exit 1
fi
