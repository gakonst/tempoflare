#!/bin/sh
# Matched storage scorecard runs (docs/ARCHITECTURE.md, "Storage scorecard"):
# every axis for every implementation on one host, interleaved.
#   scripts/storage/run.sh <dataset> "<axes>" <impl>...
#   ROUNDS=3 scripts/storage/run.sh bloat1g "import disk startup cold" reth zempo tempolang
#   TL_FRONT_BEFORE=... TL_FRONT_AFTER=... scripts/storage/run.sh bloat1g import tempolang@before tempolang@after
# Axes: import (+ writeamp), disk, startup (+ rss), replay, cold (import,
# startup and replay again, cold and capped: scripts/storage/cold.sh; COLD_AXES
# narrows them).
# Each round runs every impl once per axis in turn, in a rotated order
# (round r starts at impl r), so a drift of the host reaches every impl.
# tempolang@<label> is tempolang with TL_FRONT=$TL_FRONT_<LABEL> and
# TL_FOLLOW=$TL_FOLLOW_<LABEL> (a before/after pair of builds: a claim's
# matched rows). The results go to $SD/results/<group>.jsonl, group =
# <dataset>-<utc time>-<host>; scripts/storage/rows.sh turns them into
# docs/scorecard.txt's storage lines (medians over the rounds).
set -eu
cd "$(dirname "$0")/../.."
. scripts/storage/lib.sh; . scripts/storage/impl.sh
ds=$1; axes=$2; shift 2
[ $# -gt 0 ] || sb_die "usage: scripts/storage/run.sh <dataset> \"<axes>\" <impl>..."
ROUNDS=${ROUNDS:-1}
mkdir -p "$SD/results"
group=${GROUP:-$ds-$(date -u +%Y%m%dT%H%M%SZ)-$(sb_field host)}
export SB_OUT=$SD/results/$group.jsonl
SB_RUNLINE="$(sb_runline) group $group"
echo "storage: group $group -> $SB_OUT" >&2
one() { # axis impl
  base=${2%%@*}; label=; case $2 in *@*) label=${2#*@} ;; esac
  # an axis script's status (its output goes through sed, whose status the
  # pipeline returns): the first failure, so "failed" is printed
  st=$SD/results/.one.st; rm -f "$st"
  (
    SB_OUT=; SB_LABEL=$2; export SB_OUT SB_LABEL
    if [ -n "$label" ]; then
      L=$(echo "$label" | tr 'a-z-' 'A-Z_')
      eval "TL_FRONT=\${TL_FRONT_$L:-}; TL_FOLLOW=\${TL_FOLLOW_$L:-}"
      export TL_FRONT TL_FOLLOW
    fi
    case $1 in
    cold)
      for a in ${COLD_AXES:-import startup replay}; do
        case $a:$ds in import:mainnet | replay:bloat*) continue ;; esac
        { sh scripts/storage/cold.sh "$a" "$base" "$ds" || echo $? >> "$st"; } | sed "s/\"impl\":\"$base\"/\"impl\":\"$2\"/"
      done ;;
    import | replay) case $1:$ds in import:mainnet | replay:bloat*) exit 0 ;; esac
      { sh "scripts/storage/$1.sh" "$base" "$ds" || echo $? >> "$st"; } | sed "s/\"impl\":\"$base\"/\"impl\":\"$2\"/" ;;
    *) { sh "scripts/storage/$1.sh" "$base" "$ds" || echo $? >> "$st"; } | sed "s/\"impl\":\"$base\"/\"impl\":\"$2\"/" ;;
    esac
  ) > "$SD/results/.one" || echo x >> "$st"
  [ ! -s "$st" ] || echo "storage: $1 $2 failed (status $(head -n 1 "$st"))" >&2
  rm -f "$st"
  cat "$SD/results/.one" >> "$SB_OUT"; cat "$SD/results/.one"
}
r=0
while [ $r -lt "$ROUNDS" ]; do
  for axis in $axes; do
    n=$#; i=0
    while [ $i -lt $n ]; do
      k=$(( (i + r) % n + 1 )); eval "impl=\${$k}"
      echo "storage: round $((r + 1))/$ROUNDS $axis $impl" >&2
      one "$axis" "$impl"
      i=$((i + 1))
    done
  done
  r=$((r + 1))
done
sh scripts/storage/rows.sh "$SB_OUT"
