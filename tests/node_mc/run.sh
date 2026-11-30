#!/bin/sh
# Builds cons_fuzz and node_mc (src-tl/tests/*.files) with the given tl0c,
# runs cons_fuzz's part D alone (cons_fuzz 0 DIR: P2's end-state checks) and
# then node_mc's check over its output (src-tl/drivers/node_mc.tl: P1
# certify, P2 from that output, P3 proposals durable at every crash point);
# node_mc's output, its exit status. Used by tests/bugrev/mc_*.rev.
# usage: sh tests/node_mc/run.sh <tl0c> [parts: 1 P1, 2 P3, 4 strict, 8 P4] [depth]
set -u
T=${1:-seed/tlc}; P=${2:-15}; D=${3:-5}
case $T in /*) ;; *) T=$PWD/$T ;; esac
W=$(mktemp -d "${TMPDIR:-/tmp}/nodemc.XXXXXX")
for nm in cons_fuzz node_mc; do
  { for f in $(bash scripts/list.sh src-tl/tests/$nm.files); do cat src-tl/$f; printf '\n\034'; done; } | "$T" build0 > "$W/$nm" 2> "$W/$nm.err" || { echo "nodemc: build of $nm failed: $(head -c 200 "$W/$nm.err")"; rm -rf "$W"; exit 1; }
  chmod +x "$W/$nm"
done
"$W/cons_fuzz" 0 "$W" < /dev/null > "$W/cf.out" 2>&1
"$W/node_mc" "$D" 0 "$P" "$W/cf.out" < tests/node_mc/chain3.txt
rc=$?
rm -rf "$W"
exit $rc
