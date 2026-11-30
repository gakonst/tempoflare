#!/usr/bin/env bash
# The wasm differential gate (tests/wasm): every tl0 program of the corpus
# compiled for both targets by the same tlc (TL0C, default seed/tlc), the
# x86-64 ELF run natively and the wasm module under node
# (tests/wasm/run.mjs), with the same arguments and stdin ("// expect:
# args" and "// expect: stdin" headers, as scripts/test.sh reads them);
# stdout and the exit status must be identical, and a program one target
# rejects the other must reject with the same message.
#
#   bash tests/wasm/run.sh [FILE.tl ...]     default: the corpus below
#   JOBS=n    parallel programs (default 2)
#   ONLY=w    only files whose path contains w
#   VERBOSE=1 a differing pair's first lines
#
# A program whose x86 run depends on what wasm's static memory cannot
# give (a multi-GiB arena or mapping, fork, a JIT page, a raw x86 syscall
# the shim has no form of) is listed in tests/wasm/skip.list with its
# reason: it is reported as skip, not run.
set -u
cd "$(dirname "$0")/../.."
ROOT=$PWD
TL0C=${TL0C:-$ROOT/seed/tlc}
JOBS=${JOBS:-2}
T=$(mktemp -d "${TMPDIR:-/tmp}/tlwasm.XXXXXX")
trap 'rm -rf "$T"' EXIT INT TERM
ulimit -c 0 2>/dev/null || :

corpus() {
  ls tests/tl0/*.tl
  ls tests/safety/ok_*.tl 2>/dev/null
  ls tests/units/ok_*.tl 2>/dev/null
}

one() {
  local f=$1 b line args= stdin= cx cw ex ew
  b=$(echo "$f" | tr '/.' '__')
  if grep -q "^$f " tests/wasm/skip.list 2>/dev/null; then echo "SKIP $f"; return; fi
  while IFS= read -r line; do
    case $line in
      "// expect: args "*) args=${line#// expect: args } ;;
      "// expect: stdin "*) stdin=${line#// expect: stdin }; stdin=${stdin#\"}; stdin=${stdin%\"} ;;
    esac
  done < "$f"
  mkdir -p "$T/$b/x" "$T/$b/w"
  { cat "$f"; printf '\n\034'; } > "$T/$b/src"
  "$TL0C" build0 < "$T/$b/src" > "$T/$b/x/p" 2> "$T/$b/x/err"; cx=$?
  "$TL0C" build0 wasm < "$T/$b/src" > "$T/$b/w/p" 2> "$T/$b/w/err"; cw=$?
  if [ $cx != 0 ] || [ $cw != 0 ]; then
    if [ $cx != 0 ] && [ $cw != 0 ] && cmp -s "$T/$b/x/err" "$T/$b/w/err"; then echo "PASS $f (rejected)"; else echo "FAIL $f: build x86 $cx wasm $cw: $(head -c 160 "$T/$b/w/err" | tr '\n' ' ')"; fi
    return
  fi
  chmod +x "$T/$b/x/p"
  printf '%b' "$stdin" > "$T/$b/in"
  # shellcheck disable=SC2086
  (cd "$T/$b/x" && exec ./p $args) < "$T/$b/in" > "$T/$b/x/out" 2> /dev/null; ex=$?
  # shellcheck disable=SC2086
  (cd "$T/$b/w" && exec node "$ROOT/tests/wasm/run.mjs" ./p $args) < "$T/$b/in" > "$T/$b/w/out" 2> "$T/$b/w/stderr"; ew=$?
  if [ $ex != $ew ]; then echo "FAIL $f: exit x86 $ex wasm $ew $( [ -n "${VERBOSE:-}" ] && head -c 300 "$T/$b/w/stderr" | tr '\n' ' ')"; return; fi
  if ! cmp -s "$T/$b/x/out" "$T/$b/w/out"; then
    echo "FAIL $f: stdout differs ($(wc -c < "$T/$b/x/out") vs $(wc -c < "$T/$b/w/out") bytes)"
    return
  fi
  echo "PASS $f (exit $ex, $(wc -c < "$T/$b/x/out") bytes)"
}

if [ $# -gt 0 ]; then files="$*"; else files=$(corpus); fi
n=0
for f in $files; do
  [ -z "${ONLY:-}" ] || case $f in *"$ONLY"*) ;; *) continue ;; esac
  n=$((n + 1))
  one "$f" > "$T/res.$n" &
  while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do wait -n; done
done
wait
cat "$T"/res.* 2>/dev/null | sort > "$T/all"
cat "$T/all"
p=$(grep -c '^PASS' "$T/all"); x=$(grep -c '^FAIL' "$T/all"); s=$(grep -c '^SKIP' "$T/all")
echo "wasm: $p passed, $x failed, $s skipped"
[ "$x" = 0 ]
