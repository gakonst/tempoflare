#!/bin/sh
# scripts/gate-preflight.sh GROUPS: what scripts/test.sh's groups need from
# the host beyond the repository, checked before any test runs, so a fresh
# box fails with "needs X" instead of tests failing far from the cause.
# GROUPS is test.sh's GROUP (comma list; empty: the default groups). Prints
# one "needs ..." line per missing piece and exits 1 if any; prints notes
# (no exit) for what only changes how a test runs. PREFLIGHT=0 in test.sh
# skips it.
#   every group      jq, perl, awk, tar, sed, mktemp
#   core, node, disk, xe, store, drivers
#                    python3 (jit_stores, aara/fuzz, enc_bnd, pipe_devnet,
#                    state_disk3, xe_nst run only with it; drivers'
#                    safety runner reads its reports with it)
#   node, disk, xe   xxd, sha256sum (node test scripts hash and dump bytes)
#   evm              curl and bc (tests/evm fetches the fixture tree once
#                    into EVMTESTS, default ~/.cache/tl-exec/evmtests, and
#                    sums with bc)
#   rpconly, tlnet   tempo v1.18.3 at TEMPO_DIR (default
#                    ~/.cache/tempo-v1.18.3/tempo) or curl to fetch it
# A tree without git (an archive) is a note: bugrev copies it with tar.
G=",${1:-},"
miss=0
need() { echo "needs $1: $2"; miss=1; }
has() { command -v "$1" > /dev/null 2>&1; }
in_g() { [ "$G" = ",," ] && [ "${2:-}" != named ] && return 0; for g in $1; do case $G in *",$g,"*) return 0 ;; esac; done; return 1; }
for t in jq perl awk tar sed mktemp; do has $t || need "$t" "every group (apt-get install jq perl gawk tar)"; done
if in_g "core node disk xe store drivers"; then has python3 || need python3 "core, node, disk, xe, store and drivers run python3 checks (apt-get install python3)"; fi
if in_g "node disk xe"; then
  has xxd || need xxd "node test scripts dump bytes with it (apt-get install xxd)"
  has sha256sum || need sha256sum "node test scripts hash files with it (coreutils)"
fi
if in_g "evm" named; then
  has curl || [ -d "${EVMTESTS:-$HOME/.cache/tl-exec/evmtests}/GeneralStateTests" ] || need curl "evm fetches its fixtures into EVMTESTS once (apt-get install curl)"
  has bc || need bc "evm sums with bc (apt-get install bc)"
fi
if in_g "rpconly tlnet" named; then
  [ -x "${TEMPO_DIR:-$HOME/.cache/tempo-v1.18.3}/tempo" ] || has curl || need "tempo v1.18.3" "rpconly and tlnet compare against it: put it at TEMPO_DIR/tempo or install curl to fetch it"
fi
git rev-parse --is-inside-work-tree > /dev/null 2>&1 || echo "note: not a git checkout: bugrev copies the tree with tar (no .git, no target/)"
exit $miss
