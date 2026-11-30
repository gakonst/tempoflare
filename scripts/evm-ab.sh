#!/bin/sh
# A/B of tl0c's code on the EVM: tests/evm/bench.sh from EVMREV (lane
# tl-exec2-perf) with the EVM built by the seed tl0c at OLD and at NEW
# (git revs whose seed/tlc differ), interleaved, best of RUNS, PIN'd.
#
#   [PIN=47] [ITERS=1000000] scripts/evm-ab.sh EVMREV OLD NEW [reps [bench names]]
set -eu
cd "$(dirname "$0")/.."
evm="$1"; old="$2"; new="$3"; reps="${4:-3}"; shift 3; [ $# -gt 0 ] && shift
w=$(pwd)/target/evm-ab
rm -rf "$w"; mkdir -p "$w/evm"
git archive "$evm" src-tl tests/evm | tar -x -C "$w/evm"
for v in old new; do
    rev=$old; [ $v = new ] && rev=$new
    git show "$rev:seed/tlc" > "$w/${v}_tlc"; chmod +x "$w/${v}_tlc"
    {
        echo '#!/bin/sh'
        echo '[ "$1" = build0 ] || exit 2; shift; out=""; files=""'
        echo 'while [ $# -gt 0 ]; do if [ "$1" = -o ]; then out=$2; shift 2; else files="$files $1"; shift; fi; done'
        echo "for f in \$files; do cat \"\$f\"; printf '\\n\\034'; done | \"$w/${v}_tlc\" build0 > \"\$out\" && chmod +x \"\$out\""
    } > "$w/$v.sh"
    chmod +x "$w/$v.sh"
done
pin=""; [ -n "${PIN:-}" ] && pin="taskset -c $PIN"
i=0
while [ $i -lt "$reps" ]; do
    for v in old new; do
        echo "== $v"
        (cd "$w/evm" && TLC="$w/$v.sh" $pin tests/evm/bench.sh "$@")
    done
    i=$((i + 1))
done
