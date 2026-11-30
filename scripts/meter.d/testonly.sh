#!/bin/sh
# meter testonly_linked: test-only files (scripts/testonly.sh: under
# src-tl/tests/, or first line "// @test_only") in the node builds' file
# lists, each counted once: the validator (full, PIPE_PROPOSE=1, xe, disk3,
# disk3 with D3_XE=1) and the follower, each run with
# TL_NODE_LIST so it writes its list and compiles nothing. The builds
# refuse such a file themselves; the ratchet in docs/ARCHITECTURE.md
# ("Testonly ratchet") keeps the count at 0. meter testonly_canaries counts
# the canary knobs (env keys ending CANARY= or CAN=, not SCAN=) still named
# by files the node builds link, which stay in the node until they move
# behind a seam ("Canaries ratchet": it only falls; canary values of a knob
# that is not a canary's, such as TL_D3H_FEED=9, have no key of their own
# and are not counted).
set -eu
. scripts/testonly.sh
W=$(mktemp -d "${METER_DIR:-${TMPDIR:-/tmp}}/testonly.XXXXXX")
trap 'rm -rf "$W"' EXIT INT TERM
lst() {
  n=$1; b=$2; shift 2
  env "$@" CANARIES= TL_NODE_LIST="$W/$n.list" sh "$b" /bin/false "$W/$n.bin" > /dev/null 2>&1 || :
}
V=scripts/node-devnet/build-validator.sh
lst validator $V STATE_FILES=full &
lst validator_pipe $V STATE_FILES=full PIPE_PROPOSE=1 &
lst validator_xe $V STATE_FILES=xe &
lst validator_disk3 $V STATE_FILES=disk3 &
lst validator_disk3_xe $V STATE_FILES=disk3 D3_XE=1 &
lst follow scripts/node-follow/build.sh STATE_FILES= &
wait
for n in validator validator_pipe validator_xe validator_disk3 validator_disk3_xe follow; do
  [ -s "$W/$n.list" ] || { echo "meter testonly: FAIL: the $n build wrote no file list" >&2; exit 1; }
done
: > "$W/bad"
for l in "$W"/*.list; do
  n=$(basename "$l" .list)
  k=0
  while read -r f; do
    if testonly_is "$f"; then echo "$f" >> "$W/bad"; k=$((k + 1)); fi
  done < "$l"
  echo "testonly build $n files $(wc -l < "$l" | tr -d ' ') test-only $k"
done
sort -u "$W"/*.list | grep '\.tl$' > "$W/all"
can=$(xargs grep -ho '"TL_[A-Z0-9_]*CAN\(ARY\)\{0,1\}="' < "$W/all" | sort -u | grep -v "SCAN=" | tr -d '"' | tr '\n' ' ')
echo "testonly canary keys: ${can:-none}"
N=$(sort -u "$W/bad" | wc -l | tr -d ' ')
sort -u "$W/bad" | sed 's/^/testonly linked /'
echo "meter testonly_linked $N files test-only files linked into node builds"
echo "meter testonly_canaries $(echo $can | wc -w | tr -d ' ') keys canary env keys read by files the node builds link"
