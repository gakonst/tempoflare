#!/bin/sh
# Builds drivers/cf_replica.tl (a TLSNAP02 import, then TLDIFF01 diffs):
# sh tests/cf_store/build_replica.sh OUT
set -eu
cd "$(dirname "$0")/../.."
S=src-tl
sh scripts/build0.sh -o "$1" $S/rt.tl $S/sys.tl $S/crypto/keccak.tl $S/crypto/keccak_f.tl $S/rlp.tl $S/lib/mem.tl $S/store/mpt.tl \
  $S/cf/store_cfg.tl $S/cf/pg_sim.tl $S/cf/store.tl $S/cf/snap_import.tl $S/drivers/cf_replica.tl
