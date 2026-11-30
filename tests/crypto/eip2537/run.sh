#!/bin/sh
# EIP-2537 precompiles and hash_to_G2 (no Python): builds the driver and runs
# the official EIP-2537 vectors (ethereum/EIPs assets/eip-2537/*.json),
# go-ethereum's core/vm/testdata/precompiles/bls*.json (geth-*.json; the big
# MSM sets gzipped), the RFC 9380 J.10.1 vectors (rfc9380_g2.txt) and
# pippenger-msm_G*.json (MSM edge cases and up to 160 points, frozen
# from the Straus-only MSM so the Pippenger path must give the same sums).
# Usage: tests/crypto/eip2537/run.sh [TLC]
set -e
cd "$(dirname "$0")/../../.."
TLC=${1:-$(pwd)/tests/crypto/tlc.sh}
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
S=src-tl/crypto
# drivers/eip2537.tl has no main (src-tl/tests/crypto_eip2537.tl links it
# too); its first input line is the op (0 for the RFC 9380 format)
printf 'fn main() -> u64 { return eip2537_drv_main(); }\n' > "$OUT/main.tl"
$TLC build0 src-tl/rt.tl $S/sha256.tl $S/bls12381_consts.tl $S/bls12381_h2c_consts.tl \
  $S/bls12381_fp.tl $S/bls12381_fpmul.tl $S/jit_map.tl $S/bls12381_jit.tl $S/bls12381_tower.tl $S/bls12381_curve.tl $S/bls12381_codec.tl \
  $S/bls12381_pairing.tl $S/bls12381_h2c.tl $S/bls12381_fr.tl $S/bls12381_h2c_g2_consts.tl \
  $S/bls12381_h2c_g2.tl $S/bls12381_eip2537.tl $S/drivers/eip2537.tl "$OUT/main.tl" -o "$OUT/eip2537" >/dev/null
pass=0
fail=0
for f in tests/crypto/eip2537/*.json tests/crypto/eip2537/*.json.gz tests/crypto/eip2537/rfc9380_g2.txt; do
  b=$(basename "$f")
  case $b in
    *add_G1*|*blsG1Add*) op=11 ;;
    *msm_G1*|*blsG1MultiExp*) op=12 ;;
    *add_G2*|*blsG2Add*) op=13 ;;
    *msm_G2*|*blsG2MultiExp*) op=14 ;;
    *pairing*|*blsPairing*) op=15 ;;
    *map_fp_to_G1*|*blsMapG1*) op=16 ;;
    *map_fp2_to_G2*|*blsMapG2*) op=17 ;;
    rfc9380_g2.txt) op=0 ;;
    *) echo "eip2537: no op for $b"; exit 1 ;;
  esac
  case $b in
    *.gz) r=$({ echo $op; gzip -dc "$f"; } | "$OUT/eip2537") || true ;;
    *) r=$({ echo $op; cat "$f"; } | "$OUT/eip2537") || true ;;
  esac
  echo "$r" | grep '^fail ' | sed "s|^|eip2537: $b: |" || true
  p=$(echo "$r" | sed -n 's/^pass \([0-9]*\) fail \([0-9]*\)$/\1/p')
  q=$(echo "$r" | sed -n 's/^pass \([0-9]*\) fail \([0-9]*\)$/\2/p')
  [ -n "$p" ] || { echo "eip2537: driver crashed on $b"; p=0; q=1; }
  pass=$((pass + p))
  fail=$((fail + q))
done
echo "eip2537 vectors=$((pass + fail)) pass $pass fail $fail"
[ "$fail" = 0 ]
