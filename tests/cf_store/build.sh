#!/bin/sh
# Builds the cf store's DST driver (drivers/cf_store_dst.tl over
# cf/store.tl and cf/pg_sim.tl): sh tests/cf_store/build.sh OUT [CFG]
# (CFG: a store_cfg.tl in place of src-tl/cf/store_cfg.tl, such as
# tests/cf_store/tiny_cfg.tl).
set -eu
cd "$(dirname "$0")/../.."
OUT=$1
CFG=${2:-src-tl/cf/store_cfg.tl}
S=src-tl
sh scripts/build0.sh -o "$OUT" $S/rt.tl $S/sys.tl $S/crypto/keccak.tl $S/crypto/keccak_f.tl $S/rlp.tl $S/lib/mem.tl $S/store/mpt.tl \
  "$CFG" $S/cf/pg_sim.tl $S/cf/store.tl $S/drivers/cf_store_dst.tl
