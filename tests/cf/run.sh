#!/bin/sh
# The host DST gate (TEMPOFLARE.md, "The ABI in detail (host branch)"):
#
#   1 the ABI constants of src-tl/cf/abi.tl equal host/worker.js's (every
#     limit, and any other TF_* constant both declare)
#   2 the core alone (abi.tl, toy.tl and tests/cf/core_stub.tl, the
#     imports' stand-in: no rt.tl, no sim) checks with tlc check0 (0
#     violations, @deterministic) and its build runs one init and one TICK
#   3 the DST (src-tl/tests/cf_dst.files: the toy on src-tl/cf/sim.tl)
#     checks the same way and passes every seed of FIRST .. FIRST+SEEDS-1
#   4 a seed replays byte for byte (the trace hash and the steps match)
#   5 every canary (toy.tl's seeded bugs 1..5) fails some seed of the
#     range, and its first failing seed fails again on its own
#
#   sh tests/cf/run.sh                 SEEDS=1000 FIRST=1 by default
#   TL0C=path SEEDS=n FIRST=s sh tests/cf/run.sh
#
# Prints PASS / FAIL lines and a summary; exits 1 when any check failed.
set -u
cd "$(dirname "$0")/../.." || exit 1
ROOT=$PWD
TL0C=${TL0C:-$ROOT/seed/tlc}
SEEDS=${SEEDS:-1000}
FIRST=${FIRST:-1}
T=$(mktemp -d "${TMPDIR:-/tmp}/tfcf.XXXXXX")
trap 'rm -rf "$T"' EXIT INT TERM
pass=0; fail=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
bad() { fail=$((fail + 1)); echo "FAIL $1${2:+: $2}"; }
ms() { echo $(( ($(date +%s%N) - $1) / 1000000 )); }
src() { for f in "$@"; do cat "$f"; printf '\n\034'; done; }

# ---- 1 the ABI constants ----
LIMITS="TF_IN_CAP TF_OUT_CAP TF_TABLES TF_KEY_CAP TF_VAL_CAP TF_URL_CAP TF_ALARM_FLOOR_MS"
abi=src-tl/cf/abi.tl
num_tl() { sed -n "s/^const $1 = \([0-9]*\);.*/\1/p" "$abi" | head -n 1; }
num_js() { sed -n "s/^[[:space:]]*\(export \)\{0,1\}const $1 = \([0-9_]*\);.*/\2/p" host/worker.js | tr -d _ | head -n 1; }
miss=
for n in $LIMITS; do [ -n "$(num_tl $n)" ] || miss="$miss $n"; done
if [ -z "$miss" ]; then ok "abi.tl declares the limits ($(for n in $LIMITS; do printf '%s=%s ' $n $(num_tl $n); done | sed 's/ $//'))"; else bad "abi.tl limits" "missing$miss"; fi
if [ -f host/worker.js ]; then
  diffs=; seen=0
  names=$( { echo $LIMITS | tr ' ' '\n'; sed -n 's/^[[:space:]]*\(export \)\{0,1\}const \(TF_[A-Z0-9_]*\) = [0-9_]*;.*/\2/p' host/worker.js; } | sort -u)
  for n in $names; do
    a=$(num_tl $n); w=$(num_js $n)
    case " $LIMITS " in *" $n "*) req=1 ;; *) req=0 ;; esac
    if [ -z "$a" ] || [ -z "$w" ]; then
      [ $req = 0 ] || diffs="$diffs $n(abi.tl=${a:-none},worker.js=${w:-none})"
      continue
    fi
    seen=$((seen + 1))
    [ "$a" = "$w" ] || diffs="$diffs $n(abi.tl=$a,worker.js=$w)"
  done
  if [ -z "$diffs" ]; then ok "abi.tl and host/worker.js agree on $seen constants"; else bad "abi.tl vs host/worker.js" "$diffs"; fi
else
  echo "NOTE no host/worker.js yet: the constants check against it is skipped"
fi

# ---- check0 of a build: 0 violations, no determinism violation ----
check0() { # name files...
  name=$1; shift
  src "$@" > "$T/$name.src"
  "$TL0C" check0 < "$T/$name.src" > "$T/$name.rep" 2>&1
  v=$(sed -n 's/^summary .* violations \([0-9]*\) .*/\1/p' "$T/$name.rep")
  det=$(grep -c '^det violation' "$T/$name.rep")
  roots=$(sed -n 's/^determinism roots \([0-9]*\) .* seams \([0-9]*\) .*/roots \1 seams \2/p' "$T/$name.rep")
  tot=$(sed -n 's/^summary fns \([0-9]*\) .* total_attr \([0-9]*\) .* unproven \([0-9]*\) .*/fns \1 total \2 unproven \3/p' "$T/$name.rep")
  if [ "${v:-x}" = 0 ] && [ "$det" = 0 ] && [ -n "$roots" ]; then ok "check0 $name ($tot, determinism $roots)"; else bad "check0 $name" "violations ${v:-?} det $det: $(grep -m 3 'violation\|error' "$T/$name.rep" | tr '\n' ' ')"; fi
}
build() { # name files...
  name=$1; shift
  src "$@" > "$T/$name.bsrc"
  if "$TL0C" build0 < "$T/$name.bsrc" > "$T/$name" 2> "$T/$name.err"; then chmod +x "$T/$name"; return 0; fi
  bad "build $name" "$(head -c 300 "$T/$name.err")"; return 1
}

# ---- 2 the core alone ----
CORE="src-tl/cf/abi.tl src-tl/cf/toy.tl tests/cf/core_stub.tl"
check0 core $CORE
if build core $CORE; then
  if "$T/core"; then ok "core alone builds and runs (init, one TICK, one ALARM)"; else bad "core alone runs" "exit $?"; fi
fi

# ---- 3 the DST ----
set --; for f in $(cat src-tl/tests/cf_dst.files); do set -- "$@" "src-tl/$f"; done
check0 cf_dst "$@"
build cf_dst "$@" || { echo "summary: $pass passed, $fail failed"; exit 1; }
B=$T/cf_dst
t0=$(date +%s%N)
nice -n 10 "$B" swarm "$FIRST" "$SEEDS" 0 > "$T/sw0" 2>&1; code=$?
el=$(ms $t0)
sum=$(tail -n 1 "$T/sw0")
case $sum in *" failed=0 "*) if [ $code = 0 ]; then ok "dst seeds $FIRST..$((FIRST + SEEDS - 1)) all pass in ${el} ms: $sum"; else bad dst "exit $code: $sum"; fi ;;
  *) bad "dst seeds $FIRST..$((FIRST + SEEDS - 1))" "$(head -n 3 "$T/sw0" | tr '\n' ' ')" ;; esac

# ---- 4 replay ----
for s in $FIRST $((FIRST + 7)) $((FIRST + 123)); do
  if out=$("$B" replay $s 0 2>&1); then ok "replay seed $s: $(echo "$out" | tail -n 1)"; else bad "replay seed $s" "$(echo "$out" | tail -n 1)"; fi
done

# ---- 5 canaries ----
for c in 1 2 3 4 5; do
  t0=$(date +%s%N)
  nice -n 10 "$B" swarm "$FIRST" "$SEEDS" $c > "$T/sw$c" 2>&1; code=$?
  el=$(ms $t0)
  last=$(tail -n 1 "$T/sw$c")
  first=$(echo "$last" | sed -n 's/.* first=\([0-9]*\).*/\1/p')
  failed=$(echo "$last" | sed -n 's/.* failed=\([0-9]*\).*/\1/p')
  codes=$(grep -o 'result=fail [0-9]*' "$T/sw$c" | sort | uniq -c | awk '{printf "%s%s x%s", sep, $3, $1; sep=", "}')
  if [ $code != 0 ] || [ -z "$first" ]; then bad "canary $c" "not caught in seeds $FIRST..$((FIRST + SEEDS - 1)): $last"; continue; fi
  line=$("$B" seed "$first" $c 2>&1); rc=$?
  if [ $rc = 1 ]; then
    ok "canary $c caught: $failed of $SEEDS seeds fail (codes ${codes}), first seed $first reproduces: $(echo "$line" | sed 's/.*result=/result=/') (${el} ms)"
  else
    bad "canary $c" "first seed $first did not fail again alone (exit $rc): $line"
  fi
done

echo "summary: $pass passed, $fail failed"
[ $fail = 0 ]
