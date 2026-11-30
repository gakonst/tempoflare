#!/bin/sh
# Shared offline CI/local acceptance body. Local runs require root heavy GO.
# No compiler auto-build, downloads, RPC, imports, benchmark, or scheduler.
set -eu
[ "$#" = 2 ] || { echo "usage: $0 <absolute compiler> <absolute output dir>" >&2; exit 64; }
C=$1; OUT=$2
case "$C:$OUT" in /*:/*) ;; *) echo 'absolute compiler/output paths required' >&2; exit 64;; esac
R=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
cd "$R"
python3 -B tests/mixnet/follow/test_fake_state.py
python3 -B tests/mixnet/follow/policy_static_test.py
mkdir -p "$OUT"
S='src-tl/rt.tl src-tl/sys.tl src-tl/fetch_live/bytes.tl src-tl/mixnet_follow/checked.tl'
P="$S src-tl/mixnet_follow/process.tl src-tl/mixnet_follow/follow.tl src-tl/drivers/mixnet_follow.tl"
E="$S tests/mixnet/follow/edges.tl"
# check0 and build0 see byte-identical newline + FS framing.
for pair in production edges; do
  case $pair in production) files=$P;; edges) files=$E;; esac
  for f in $files; do cat "$f"; printf '\n\034'; done > "$OUT/$pair.tl"
  "$C" check0 < "$OUT/$pair.tl" > "$OUT/$pair.check0" 2>&1
  python3 -B tests/mixnet/follow/check_receipt.py "$pair" "$OUT/$pair.check0"
done
/bin/sh build-mixnet-follow.sh "$C" "$OUT/follow"
TL0C=$C /bin/sh scripts/build0.sh -o "$OUT/edges" $E
"$OUT/edges"
python3 tests/mixnet/follow/differential.py --native "$OUT/follow"
sha256sum "$C" "$OUT/production.tl" "$OUT/edges.tl" "$OUT/follow" "$OUT/edges" > "$OUT/SHA256SUMS"
# No ratchet lowering or new trusted rows is allowed to make this pass.
# MF_METER=0: the caller runs the meter itself (tests/node/mixnet_follow/
# run.sh, after its 180 s budget: meter.sh regenerates every gen0 module,
# minutes on its own since 4707757e).
if [ "${MF_METER:-1}" = 0 ]; then
  echo 'mixnet_follow: check0 scoped36/37, 63 edges, 17 parity'
else
  TL0C=$C /bin/sh scripts/meter.sh --check > "$OUT/meter.log" 2>&1
  echo 'mixnet_follow: check0 scoped36/37, 63 edges, 17 parity, meter passed'
fi
