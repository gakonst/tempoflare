#!/bin/sh
# The bound walk's self-check over the node (tl0c/cost.tl, tlc build0
# insnsck): in the validator builds, each function's @insns bound is at
# least every cost a reached call adds to it. The only exceptions are calls
# on a path that a call of a function that never returns cuts (that path
# counts nothing). Those are listed, as "function callee" pairs, in
# tests/insns_mono/<build>.allowed. A pair missing from the list fails: a
# bound below a callee's cost (the way a function wrongly taken as never
# returning showed up). A listed pair that is gone is reported, not failed.
# usage: tests/insns_mono/run.sh [TLC]   (from the repository root)
# UPDATE=1 rewrites the lists with the pairs found (after reviewing each:
# the function must never return past the callee).
set -u
tlc=${1:-seed/tlc}
case $tlc in /*) ;; *) tlc=$PWD/$tlc ;; esac
d=$(mktemp -d "${TMPDIR:-/tmp}/insmono.XXXXXX")
trap 'rm -rf "$d"' EXIT INT TERM
# a stand-in compiler: build-validator.sh only writes its program (KEEP_SRC)
printf '#!/bin/sh\ncat > /dev/null\n' > "$d/cat0"
chmod +x "$d/cat0"
fail=0
for b in full disk3 disk3_xe xe; do
  case $b in
    full) env="STATE_FILES=full" ;;
    disk3) env="STATE_FILES=disk3 PIPE_PROPOSE=1" ;;
    disk3_xe) env="STATE_FILES=disk3 D3_XE=1 PIPE_PROPOSE=1" ;;
    xe) env="STATE_FILES=xe" ;;
  esac
  # shellcheck disable=SC2086
  env $env KEEP_SRC="$d/$b.tl" sh scripts/node-devnet/build-validator.sh "$d/cat0" "$d/$b.bin" > /dev/null 2>&1
  if [ ! -s "$d/$b.tl" ]; then echo "insns_mono: $b: no program"; fail=1; continue; fi
  "$tlc" build0 insnsck < "$d/$b.tl" > "$d/$b.out" 2> "$d/$b.err"
  if ! tail -n 1 "$d/$b.out" | grep -q '^insnsck checked'; then
    echo "insns_mono: $b: insnsck failed: $(head -c 200 "$d/$b.err")"; fail=1; continue
  fi
  awk '$1 == "mono" { print $2, $8 }' "$d/$b.out" | sort -u > "$d/$b.got"
  if [ -n "${UPDATE:-}" ]; then cp "$d/$b.got" "tests/insns_mono/$b.allowed"; fi
  sort -u "tests/insns_mono/$b.allowed" > "$d/$b.want"
  new=$(comm -23 "$d/$b.got" "$d/$b.want")
  gone=$(comm -13 "$d/$b.got" "$d/$b.want")
  if [ -n "$new" ]; then
    echo "insns_mono: $b: bound below a reached callee's cost:"
    grep '^mono' "$d/$b.out" | while read -r l; do
      set -- $l
      if echo "$new" | grep -qx "$2 $8"; then echo "  $l"; fi
    done
    fail=1
  fi
  [ -z "$gone" ] || echo "insns_mono: $b: listed but gone (drop from tests/insns_mono/$b.allowed): $(echo $gone)"
  echo "insns_mono: $b: $(tail -n 1 "$d/$b.out")"
done
[ $fail = 0 ] && echo "insns_mono: ok"
exit $fail
