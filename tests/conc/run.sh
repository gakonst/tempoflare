#!/bin/sh
# The model checker's cases (src-tl/tests/mc.tl; docs/ARCHITECTURE.md,
# "Concurrency: model checking the real code"). Each case builds a harness
# (src-tl/tests/mc_NAME.tl) over the real protocol files, the ones marked !
# in its list copied through tests/conc/inst.pl (every shared load, store,
# fence and futex call a hook with its own line), and explores every
# schedule up to the case's preemption bound. tests/conc/cases lists them:
#
#   NAME HARNESS SHARDS ARGS...         must pass ("mc: ok ... all")
#   !KIND NAME HARNESS SHARDS ARGS...   a planted bug: must fail with
#                                       "mc: error KIND"
#
# SHARDS explorers split the case's schedules (each takes the first
# deviations that hash to it) and run at once. A failure prints the run's
# last events with file:line (the harness's own accesses are harness:0).
#
#   tests/conc/run.sh [NAME...]     env: TL0C (default seed/tlc), CONC_ONLY,
#                                   JOBS (default nproc), CONC_SHARD=i/n
#                                   (every n-th case, the i-th), CONC_LAX=1
#                                   (an edit may apply nowhere), COV=1 (the futex
#                                   functions the passing cases reached,
#                                   compared with tests/conc/covered.txt;
#                                   UPDATE=1 rewrites it)
#
# Harness lists: tests/conc/HARNESS.files (paths under src-tl/, ! first
# for the instrumented ones; an optional "edit FILE PERL" line applies a
# perl -0pe expression to FILE's copy before instrumenting, for harness
# shims such as a smaller constant).
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd -P)
TL0C=${TL0C:-$ROOT/seed/tlc}
case $TL0C in /*) ;; *) TL0C=$ROOT/$TL0C ;; esac
C=$ROOT/tests/conc
T=$(mktemp -d "${TMPDIR:-/tmp}/tlconc.XXXXXX")
trap 'rm -rf "$T"' EXIT INT TERM
JOBS=${JOBS:-$(nproc 2>/dev/null || echo 2)}
fails=0

# build H: $T/H (the harness) and $T/H.map (fid -> file) from tests/conc/H.files.
build() {
  h=$1
  lst=$C/$h.files
  [ -f "$lst" ] || { echo "conc: no list $lst"; return 1; }
  : > "$T/$h.src"; : > "$T/$h.map"
  fid=0
  while read -r f rest; do
    case $f in ''|'#'*|edit) continue ;; esac
    case $f in
      '!'*)
        f=${f#!}; fid=$((fid + 1))
        cp "$ROOT/src-tl/$f" "$T/$h.$fid.tl"
        grep "^edit $f " "$lst" > "$T/$h.edits"
        while read -r _ _ e; do
          cp "$T/$h.$fid.tl" "$T/$h.prev"
          perl -0pi -e "$e" "$T/$h.$fid.tl"
          # an edit must change the copy, but for a guard ($_ = "message"
          # unless /text/: it replaces the copy when the text is gone)
          # (CONC_LAX=1: it may not apply, for tests/bugrev cases whose own
          # edit of the real file takes the place of the harness's canary)
          case $e in '$_ = "'*) ;; *)
            if cmp -s "$T/$h.prev" "$T/$h.$fid.tl" && [ "${CONC_LAX:-0}" != 1 ]; then echo "conc: $h: an edit did not apply to $f: $e"; return 1; fi ;;
          esac
        done < "$T/$h.edits"
        perl "$C/inst.pl" "$fid" "$T/$h.$fid.tl" > "$T/$h.$fid.i" || return 1
        # the copy keeps every line where it was (reports name the real lines)
        [ "$(wc -l < "$T/$h.$fid.i")" = "$(wc -l < "$T/$h.$fid.tl")" ] || { echo "conc: $h: inst.pl moved lines of $f"; return 1; }
        cat "$T/$h.$fid.i" >> "$T/$h.src"
        echo "$fid $f" >> "$T/$h.map" ;;
      # the other files' determinism roots would reach the hooks too
      *) perl -pe 's/^\@deterministic;[ \t]*$//; s/\@deterministic[ \t]+(?=(?:\@\S.*?\s)?fn\s)//g' "$ROOT/src-tl/$f" >> "$T/$h.src" || return 1 ;;
    esac
    printf '\n\034' >> "$T/$h.src"
  done < "$lst"
  "$TL0C" build0 < "$T/$h.src" > "$T/$h.part" 2> "$T/$h.err" || { echo "conc: $h does not build: $(head -c 300 "$T/$h.err")"; return 1; }
  # a fresh inode for the program: a process that still holds the build's
  # output open for writing (ETXTBSY at exec) holds the old one
  cp "$T/$h.part" "$T/$h.new" && chmod +x "$T/$h.new" && mv -f "$T/$h.new" "$T/$h"
}

# lines FILE H: @F:L -> file:L, @0:L -> harness:L
lines() {
  sed_e=
  while read -r fid f; do sed_e="$sed_e s|@$fid:\([0-9]*\)|$f:\1|g;"; done < "$T/$2.map"
  sed "$sed_e s|@0:\([0-9]*\)|harness:\1|g" "$1"
}

# one NAME KIND H SHARDS ARGS...: run the case's explorers; its verdict.
one() {
  name=$1 kind=$2 h=$3 sh=$4; shift 4
  d=$T/c.$name; mkdir -p "$d"
  # the shard, the shard count and the coverage dump are argv 18, 19, 20
  pad=; k=$#; while [ "$k" -lt 17 ]; do pad="$pad 0"; k=$((k + 1)); done
  i=0
  while [ "$i" -lt "$sh" ]; do
    ( cd "$d" && "$T/$h" "$@" $pad "$i" "$sh" ${COV:+1} > "$d/out.$i" 2>&1; r=$?
      # a concurrent fork elsewhere can briefly hold the fresh binary open
      # for writing (ETXTBSY): run it again once
      if [ "$r" = 126 ] && grep -q 'Text file busy' "$d/out.$i"; then "$T/$h" "$@" $pad "$i" "$sh" ${COV:+1} > "$d/out.$i" 2>&1; r=$?; fi
      echo $r > "$d/rc.$i" ) &
    i=$((i + 1))
  done
  wait
  runs=0; bad=; i=0
  while [ "$i" -lt "$sh" ]; do
    r=$(sed -n 's/^mc: ok runs \([0-9]*\).*/\1/p' "$d/out.$i")
    runs=$((runs + ${r:-0}))
    if [ "$(cat "$d/rc.$i")" != 0 ] && [ -z "$bad" ]; then bad=$i; fi
    i=$((i + 1))
  done
  if [ "$kind" = ok ]; then
    if [ -z "$bad" ] && ! grep -q ' cut' "$d"/out.*; then
      echo "PASS conc/$name (runs $runs, $(sed -n 's/^mc: ok runs [0-9]* \(pb [0-9]*\).*/\1/p' "$d/out.0"), depth $(cat "$d"/out.* | sed -n 's/.* dept \([0-9]*\).*/\1/p' | sort -n | tail -1))"
      [ -z "${COV:-}" ] || cat "$d"/out.* | sed -n 's/^cov //p' >> "$T/cov.$h.$name"
    elif [ -n "$bad" ]; then
      echo "FAIL conc/$name:"; lines "$d/out.$bad" "$h" | head -n 80
      return 1
    else
      echo "FAIL conc/$name: the exploration was cut short (RUNS)"
      return 1
    fi
  else
    if [ -n "$bad" ] && grep -q "^mc: error $kind" "$d/out.$bad"; then
      echo "PASS conc/$name (planted: $(lines "$d/out.$bad" "$h" | grep -m1 '^mc: error' | cut -c1-160))"
    else
      echo "FAIL conc/$name: want mc: error $kind, got: $(cat "$d"/out.* | grep -m1 '^mc:' | cut -c1-200)"
      return 1
    fi
  fi
}

: > "$T/sel"
while read -r a rest; do
  case $a in ''|'#'*) continue ;; esac
  kind=ok
  case $a in '!'*) kind=${a#!}; a=${rest%% *}; rest=${rest#* } ;; esac
  case "conc/$a" in *"${CONC_ONLY:-}"*) ;; *) continue ;; esac
  if [ $# -gt 0 ]; then case " $* " in *" $a "*) ;; *) continue ;; esac; fi
  echo "$a $kind $rest" >> "$T/sel"
done < "$C/cases"
# CONC_SHARD=i/n: every n-th selected case, the i-th, counting from 1 (the
# light gate's conc jobs; shards are disjoint and together every case)
case ${CONC_SHARD:-} in
  */*) awk -v i="${CONC_SHARD%/*}" -v n="${CONC_SHARD#*/}" '(NR - 1) % n == i - 1' "$T/sel" > "$T/sel.s" && mv "$T/sel.s" "$T/sel" ;;
esac
[ -s "$T/sel" ] || { echo "conc: no cases"; exit 1; }
for h in $(awk '{print $3}' "$T/sel" | sort -u); do
  build "$h" || { echo "FAIL conc/build-$h"; exit 1; }
done
# JOBS explorer processes at a time across the cases
running=0
while read -r name kind h sh args; do
  { one "$name" "$kind" "$h" "$sh" $args > "$T/res.$name" 2>&1; } &
  running=$((running + sh))
  if [ "$running" -ge "$JOBS" ]; then wait; running=0; fi
done < "$T/sel"
wait
while read -r name rest; do
  cat "$T/res.$name"
  grep -q '^PASS' "$T/res.$name" || fails=$((fails + 1))
done < "$T/sel"

if [ -n "${COV:-}" ]; then
  # the futex functions the passing cases reached: a line with a futex call
  # (xo_wait, xo_wake, a raw futex syscall or a wrapper of one) that a hook
  # ran, named by the function it is in
  : > "$T/covered"
  for h in $(awk '{print $3}' "$T/sel" | sort -u); do
    cat "$T"/cov."$h".* 2>/dev/null | sort -u | while IFS=: read -r fid l; do
      f=$(awk -v i="$fid" '$1 == i { print $2 }' "$T/$h.map")
      [ -n "$f" ] || continue
      awk -v L="$l" -v F="$f" '
        / fn [a-z_0-9]*\(/ || /^fn [a-z_0-9]*\(/ { s = $0; sub(/^.*fn /, "", s); sub(/\(.*/, "", s); fn = s }
        NR == L { x = $0; sub(/\/\/.*/, "", x); if (x ~ /(^|[^a-z_0-9])(xo_wait|xo_wake|r3s_wait|r3s_wake|imp_px_futex|bs_futex|bs_fx)\(|syscall6\(202,/) if (fn !~ /^(xo_wait|xo_wake|r3s_futex|r3s_wait|r3s_wake|imp_px_futex|bs_fx|bs_futex)$/) print F ":" fn; exit }
      ' "$ROOT/src-tl/$f"
    done >> "$T/covered"
  done
  sort -u "$T/covered" -o "$T/covered"
  if [ -n "${UPDATE:-}" ]; then cp "$T/covered" "$C/covered.txt"; echo "conc: wrote tests/conc/covered.txt ($(wc -l < "$T/covered") functions)"
  elif cmp -s "$T/covered" "$C/covered.txt"; then echo "PASS conc/covered ($(wc -l < "$T/covered") futex functions model-checked)"
  else echo "FAIL conc/covered: tests/conc/covered.txt differs from what the cases reach (< reached, > file):"; diff "$T/covered" "$C/covered.txt"; fails=$((fails + 1)); fi
fi
echo "conc: $fails failed"
[ "$fails" = 0 ]
