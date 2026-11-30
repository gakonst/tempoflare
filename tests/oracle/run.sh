#!/usr/bin/env bash
# The oracle's gate: tempolang's drivers against Tempo's reference, from
# traces of reference sessions checked in under tests/oracle/ (v3 traces,
# gzipped; docs/ARCHITECTURE.md, "Oracle"). No Rust and no cargo: TL0C
# builds every driver, and every replay, comparison and trace mutation is tl.
#
#   - each program's gen0 module (src-tl/gen0.tl, the code the node links;
#     src-tl/node/pc_lg_<name>.tl must be it byte for byte) is linked into a
#     replay of its own (oracle/native_g0.tl), and each trace of traces.txt
#     replays with every op matched on interp.tl and on that module, and its
#     cover line as listed (the programs beyond tip20 replay their first
#     HEAD ops unless TL_HEAVY or the trace holds no more);
#   - the trace mutator's flipped outcome and flipped cell are reported as
#     exactly those two divergences, and HEAD and identity keep a verdict;
#   - every planted bug of mutants.txt is caught: a source edit diverges on
#     its trace (interp.tl alone, oracle/native_off.tl), a flipped condition
#     in an op's gen0 module diverges on the native side alone;
#   - with TL_REF (oracle/target/release/tl-ref, built by cargo in oracle/),
#     the live driver matches the reference and catches the live mutants.
#
#   TL0C=path    the compiler (default seed/tlc, else target/release/tlc)
#   FRONT=dir    the tl0 front end (rt u256 lex parse num prover check interp
#                x86 errs) the drivers are built from (default
#                src-tl); a program the front end rejects is skipped, loudly
#   ONLY=word    run only checks whose name contains word
#   TL_HEAVY=1   replay every trace whole
#   HEAD=n       ops replayed of a non-tip20 trace (default 400)
#   TL_REF=path  tl-ref, for the live checks
#   JOBS=n       traces and mutants checked at once (default: the CPU
#                count); their lines still print in list order
#   SHARD=i/n    only the i-th of n weight-balanced slices of those checks
#                (scripts/weights/oracle.txt)
#   LIST=1       build and run nothing: print each of those checks this
#                shard would run, as "K NAME" (scripts/test.sh checks the
#                shards cover every check once)
set -u
cd "$(dirname "$0")/../.."
ROOT=$PWD
D=$ROOT/tests/oracle
if [ -z "${TL0C:-}" ]; then
  if [ -x seed/tlc ]; then TL0C=$ROOT/seed/tlc; else TL0C=$ROOT/target/release/tlc; fi
fi
[ -n "${LIST:-}" ] || [ -x "$TL0C" ] || { echo "FAIL no compiler: TL0C=$TL0C"; exit 1; }
FRONT=${FRONT:-$ROOT/src-tl}
HEAD=${HEAD:-400}
T=$(mktemp -d "${TMPDIR:-/tmp}/tloracle.XXXXXX")
trap 'rm -rf "$T"' EXIT INT TERM
pass=0; fail=0; skip=0; failed=""
ok() { pass=$((pass + 1)); echo "PASS $1"; }
bad() { fail=$((fail + 1)); failed="$failed $1"; echo "FAIL $1${2:+: $2}"; }
skipped() { skip=$((skip + 1)); echo "SKIP $1: $2"; }
want() { [ -z "${ONLY:-}" ] || case $1 in *"$ONLY"*) return 0 ;; *) return 1 ;; esac; }

# build NAME FILE...: the seed reads the files' concatenation on stdin; the
# Rust stage0 (a TL0C under target/) takes them as arguments.
build() {
  local name=$1 f; shift
  case $TL0C in
    */target/*) "$TL0C" build0 "$@" -o "$T/$name" 2> "$T/$name.err" ;;
    # 0x1c between files: each file's module attributes (@kinds, @legacy,
    # @deterministic) cover that file alone, as in scripts/test.sh's builds
    *) for f in "$@"; do cat "$f"; printf '\n\034'; done > "$T/$name.src" &&
       "$TL0C" build0 < "$T/$name.src" > "$T/$name" 2> "$T/$name.err" ;;
  esac || { bad "build $name" "$(head -c 300 "$T/$name.err")"; return 1; }
  chmod +x "$T/$name"
  ok "build $name"
}

S=$ROOT/src-tl
# The replay with no native side (interp.tl against the reference alone).
CORE="$FRONT/rt.tl $FRONT/u256.tl $FRONT/lex.tl $FRONT/parse.tl $FRONT/num.tl $FRONT/prover.tl $FRONT/check.tl $FRONT/interp.tl $S/sys.tl $S/oracle/trc.tl $S/oracle/native_off.tl $S/oracle/replay.tl"
# The replay with gen0's module as its native side (the module, then
# oracle/native_g0.tl oracle/replay.tl and the driver follow).
CORE_G0="$FRONT/rt.tl $FRONT/u256.tl $FRONT/lex.tl $FRONT/parse.tl $FRONT/num.tl $FRONT/prover.tl $FRONT/check.tl $FRONT/interp.tl $S/sys.tl $FRONT/errs.tl $S/oracle/trc.tl $S/exec/word.tl $S/node/pc_lg.tl"
JOBS=${JOBS:-$(nproc 2>/dev/null || echo 2)}
throttle() { while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do wait -n; done; }
if [ -z "${LIST:-}" ]; then
# shellcheck disable=SC2086
build replay $CORE $S/drivers/oracle_replay.tl > "$T/b.replay" &
build mutate $FRONT/rt.tl $S/sys.tl $S/oracle/trc.tl $S/drivers/oracle_mutate.tl > "$T/b.mutate" &
wait
build gen0 $FRONT/rt.tl $S/sys.tl $FRONT/u256.tl $FRONT/num.tl $FRONT/lex.tl $FRONT/parse.tl $FRONT/prover.tl $FRONT/check.tl $S/flow.tl $FRONT/errs.tl $S/lin.tl $S/aara.tl $S/costw.tl $S/gen0.tl $S/drivers/gen0.tl > "$T/b.gen0"
cat "$T/b.replay" "$T/b.mutate" "$T/b.gen0"
grep -q '^PASS' "$T/b.replay" && grep -q '^PASS' "$T/b.mutate" && grep -q '^PASS' "$T/b.gen0" || exit 1
pass=$((pass + 3))
fi
LIVE_GEN="$S/oracle/live.tl $S/oracle/gen_tip20.tl $S/oracle/gen_fee_manager.tl
  $S/oracle/gen_tip403_registry.tl $S/oracle/gen_nonce.tl $S/oracle/gen_validator_config.tl
  $S/oracle/gen_stablecoin_dex.tl $S/oracle/gen_account_keychain.tl
  $S/oracle/gen_tip20_factory.tl $S/oracle/gen_address_registry.tl
  $S/oracle/gen_receive_policy_guard.tl $S/oracle/gen_configurable_account.tl
  $S/oracle/gen_current_committee.tl $S/oracle/gen_zone_factory.tl $S/oracle/gen_validator_config_v2.tl
  $S/oracle/gen_storage_credits.tl $S/oracle/gen_tip20_channel_reserve.tl
  $S/oracle/gen_signature_verifier.tl $S/oracle/gen_zone_verifier.tl $S/drivers/oracle_live.tl"

# module PROG DIR [OP N]: gen0's module for PROG (prefix g0m, without the
# node bindings: the replay has its own g0m_get and g0m_put) in DIR/mod.tl;
# with OP N (from the program's module when it is built), the N-th (from 0)
# if of op OP's function whose condition compares with == or != has it
# flipped (a backend bug only the native side shows), the line written to
# DIR/flip; exit 3 when there is no such if.
module() {
  local m=$T/p.$(basename "$1" .tl)/mod.tl
  if [ $# = 4 ] && [ -f "$m" ]; then cp "$m" "$2/mod.tl"; else
    "$T/gen0" "$ROOT/$1" g0m > "$2/mod.full" || return 1
    sed '/^\/\/ ---- node bindings (gen0/,/^\/\/ ---- end of node bindings/d' "$2/mod.full" > "$2/mod.tl" || return 1
    rm -f "$2/mod.full"
  fi
  [ $# = 2 ] && return 0
  perl -e 'my ($f, $op, $n, $o) = @ARGV; open my $h, "<", $f or die; my @l = <$h>; close $h; my ($in, $k, $done) = (0, 0, 0);
    for (@l) {
      if (/^fn g0m_\Q$op\E\(/) { $in = 1; next }
      if ($in && /^\}/) { $in = 0; next }
      next unless $in && !$done && /^\s*if .* (==|!=) .*\{$/;
      if ($k++ == $n) { s/^(.*) (==|!=) /"$1 " . ($2 eq "==" ? "!=" : "==") . " "/e; open my $g, ">", $o or die; print $g $_; $done = 1 }
    }
    exit 3 unless $done; open my $w, ">", $f or die; print $w @l;' "$2/mod.tl" "$3" "$4" "$2/flip"
}
# replay_of DIR: build DIR/replay with DIR/mod.tl as its native side.
replay_of() {
  # shellcheck disable=SC2086
  T=$1 build replay $CORE_G0 "$1/mod.tl" $S/oracle/native_g0.tl $S/oracle/replay.tl $S/drivers/oracle_replay.tl
}

# Each program this run replays gets its module and its replay ($T/p.<name>)
# before any check starts; the module the node links
# (src-tl/node/pc_lg_<name>.tl, prefix tlg_<name>) must be gen0's output for
# the program as it stands.
if [ -z "${LIST:-}" ]; then
  LIST=1 bash "$D/run.sh" > "$T/mine" || exit 1
  progs=$( { sed -n 's/^[0-9]* trace //p' "$T/mine" | while read -r n; do awk -v n="$n" '!/^#/ && $1 == n { print $2 }' "$D/traces.txt"; done
    grep -q ' mutator$' "$T/mine" && echo examples/tip20.tl
    } | sort -u)
  for prog in $progs; do
    b=$(basename "$prog" .tl)
    {
      G=$T/p.$b; mkdir -p "$G"
      if ! module "$prog" "$G"; then bad "module $b" "gen0 rejects $prog"
      elif [ -f "$S/node/pc_lg_$b.tl" ] && ! (cd "$ROOT" && "$T/gen0" "$prog" "tlg_$b" | cmp -s - "$S/node/pc_lg_$b.tl"); then
        bad "module $b" "src-tl/node/pc_lg_$b.tl is stale: regenerate it with gen0 $prog tlg_$b"
      elif replay_of "$G" > "$G/b.out"; then ok "module $b"
      else bad "module $b" "build: $(tail -c 300 "$G/b.out")"
      fi
    } > "$T/m.$b" &
    throttle
  done
  wait
  for prog in $progs; do
    b=$(basename "$prog" .tl)
    cat "$T/m.$b"
    if grep -q '^PASS' "$T/m.$b"; then pass=$((pass + 1)); else fail=$((fail + 1)); failed="$failed module_$b"; fi
  done
fi
# rp PROG: RP, the replay of PROG with its module.
rp() { RP=$T/p.$(basename "$1" .tl)/replay; }

# live_of PROG: LV, the live driver with PROG's module (built once); the
# live mutants use $T/live, with no native side.
live_of() {
  local G=$T/p.$(basename "$1" .tl)
  LV=$G/live
  [ -x "$LV" ] && return 0
  # shellcheck disable=SC2086
  T=$G build live $CORE_G0 "$G/mod.tl" $S/oracle/native_g0.tl $S/oracle/replay.tl $LIVE_GEN > "$G/bl.out" && [ -x "$LV" ]
}
if [ -n "${TL_REF:-}" ] && [ -z "${LIST:-}" ]; then
  # shellcheck disable=SC2086
  build live $CORE $LIVE_GEN || exit 1
fi

# The trace NAME unpacked (TRC), and its first HEAD ops (TRC_HEAD).
trace() {
  TRC=$T/$1.trc
  [ -f "$TRC" ] || gzip -dc "$D/$1.trc.gz" > "$TRC" || return 1
}
trace_head() {
  trace "$1" || return 1
  TRC_HEAD=$T/$1-head$HEAD.trc
  [ -f "$TRC_HEAD" ] && return 0
  "$T/mutate" "$TRC" "$TRC_HEAD.tmp" - - - "$HEAD" < /dev/null > "$T/$1.mh.out" &&
    grep -qx "mutate: $HEAD ops written" "$T/$1.mh.out" && mv "$TRC_HEAD.tmp" "$TRC_HEAD"
}

# replay PROGRAM TRACE [ARGS...]: CODE, output in $O. A front end that
# rejects the program (a parse error, exit 1, or check diagnostics, exit 2)
# prints no summary.
# O: the current check's replay output.
O=$T/out
# RP: the replay binary (rp PROG sets it to PROG's; $T/replay has no
# native side).
replay() {
  "$RP" "$@" < /dev/null > "$O" 2>&1
  CODE=$?
}
rejected() { [ $CODE != 0 ] && ! grep -q '^replay: ' "$O" && grep -q '^error \|^diag' "$O"; }
# native_ok N FILE: the native side (the module) matched all N ops of FILE's
# run with no divergence.
native_ok() {
  grep -qx "native: $1 ops, $1 matched, 0 divergences (0 cells)" "$2"
}

clean() { # ops: both sides matched every op
  grep -qx "replay: $1 ops, $1 matched, 0 divergences (0 cells)" "$O" &&
    native_ok "$1" "$O"
}
summary() { grep -E '^(error|cover|replay|native)' "$O" | tr '\n' ' ' | cut -c1-300; }

# The traces, the mutator and the mutants run in the background, JOBS at
# once: job K prints its PASS, FAIL and SKIP lines to $T/r.K (shown and
# counted in order once all are done) and replays into $T/o.K. Each job's
# traces are unpacked before it starts, so no two jobs write one file.
# With SHARD=i/n (as CI's oracle jobs set it), job K runs only on its shard,
# picked by scripts/shard.sh from every check's milliseconds in
# scripts/weights/oracle.txt so the shards take about as long; job NAME
# fails for a check another shard runs, and for every check under LIST,
# after printing the ones this shard runs.
nj=0
declare -A SH=()
case ${SHARD:-} in
  */*) LIST=1 SHARD= bash "$D/run.sh" | sh "$ROOT/scripts/shard.sh" "$ROOT/scripts/weights/oracle.txt" "${SHARD#*/}" > "$T/shard.map" || exit 1
    while read -r k s; do SH[$k]=$s; done < "$T/shard.map" ;;
esac
mine() { case ${SHARD:-} in */*) [ "${SH[$1]:-}" = "${SHARD%/*}" ] ;; esac; }
job() {
  nj=$((nj + 1)); O=$T/o.$nj
  mine $nj || return 1
  [ -z "${LIST:-}" ] || { echo "$nj $1"; return 1; }
}

# ---- the traces ----
while read -r name prog ops cover; do
  case $name in ""|"#"*) continue ;; esac
  want "trace $name" || continue
  full=1
  case $name in tip20-*|v1-tip20-*) ;; *) [ -n "${TL_HEAVY:-}" ] || [ "$ops" -le "$HEAD" ] || full=0 ;; esac
  job "trace $name" || continue
  if ! trace "$name"; then bad "trace $name" "cannot unpack" > "$T/r.$nj"; continue; fi
  if [ $full = 0 ] && ! trace_head "$name"; then bad "trace $name" "head $HEAD: $(cat "$T/$name.mh.out")" > "$T/r.$nj"; continue; fi
  rp "$prog"
  if [ ! -x "$RP" ]; then bad "trace $name" "no replay with $prog's module" > "$T/r.$nj"; continue; fi
  {
  if [ $full = 1 ]; then
    replay "$ROOT/$prog" "$TRC"
    if rejected; then skipped "trace $name" "the front end rejects $prog: $(head -n 1 "$O")"
    elif [ $CODE = 0 ] && clean "$ops" && grep -q "^cover: $cover ops ok and checked" "$O"; then
      ok "trace $name ($ops ops, cover $cover)"
    else
      bad "trace $name" "exit $CODE: $(summary)"
    fi
  else
    replay "$ROOT/$prog" "$TRC_HEAD"
    if rejected; then skipped "trace $name" "the front end rejects $prog: $(head -n 1 "$O")"
    elif [ $CODE = 0 ] && clean "$HEAD"; then ok "trace $name (first $HEAD of $ops ops)"; else bad "trace $name" "exit $CODE: $(summary)"; fi
  fi
  } > "$T/r.$nj" &
  throttle
done < "$D/traces.txt"

# ---- the trace mutator, on tip20-T15-0 ----
if want mutator && job mutator && trace tip20-T15-0; then
  {
  P=$ROOT/examples/tip20.tl
  rp "$P"
  "$T/mutate" "$TRC" "$T/m.trc" 123 201 7 < /dev/null > "$T/m.out"
  fs=$(sed -n 's/^mutate: flip step \([0-9]*\)$/\1/p' "$T/m.out")
  cs=$(sed -n 's/^mutate: cell step \([0-9]*\) index .*/\1/p' "$T/m.out")
  replay "$P" "$T/m.trc"
  n=$(grep -c '^divergence ' "$O")
  if [ $CODE = 1 ] && [ "$n" = 4 ] &&
     grep -qx "replay: 878 ops, 876 matched, 2 divergences (1 cells)" "$O" &&
     grep -qx "native: 878 ops, 876 matched, 2 divergences (1 cells)" "$O" &&
     grep -q "^divergence step $fs op .* outcome tl " "$O" &&
     grep -q "^divergence step $cs op .* cell " "$O"; then
    ok "mutator flip and cell"
  else
    bad "mutator flip and cell" "exit $CODE, $n divergence lines: $(tr '\n' ' ' < "$T/m.out") $(summary)"
  fi
  "$T/mutate" "$TRC" "$T/same.trc" - - - > /dev/null
  if cmp -s "$TRC" "$T/same.trc"; then ok "mutator identity"; else bad "mutator identity" "the copy differs"; fi
  "$T/mutate" "$TRC" "$T/h.trc" - - - 50 > /dev/null
  replay "$P" "$T/h.trc"
  if [ $CODE = 0 ] && clean 50; then ok "mutator head"; else bad "mutator head" "$(summary)"; fi
  } > "$T/r.$nj" &
  throttle
fi

# ---- planted bugs (mutants.txt) ----
# edit PROGRAM FROM TO OUT: PROGRAM with its first line FROM replaced by TO
# (an empty TO leaves an empty line); exit 3 when FROM is not a line of it.
edit() {
  perl -e 'local $/; my ($p, $f, $t) = @ARGV; open my $h, "<", $p or die; my $s = <$h>;
    my $i = index("\n$s", "\n$f\n"); exit 3 if $i < 0; substr($s, $i, length($f) + 1) = "$t\n"; print $s;' \
    "$1" "$2" "$3" > "$4"
}
# unspec IN OUT [NAME...]: IN without its spec clauses (an op's ensures,
# modifies, completes and reverts lines, its step invariants, those with
# old() or when, and the invariants NAME), each one line ending in ';' or
# before the op's '{'. The checker reads them; no op runs them. Other
# invariants stay: the checker's overflow proofs may rest on them.
unspec() {
  local i=$1 o=$2; shift 2
  perl -ne 'BEGIN { %n = map { $_ => 1 } @ARGV; @ARGV = () }
    next if /^\s*(ensures|modifies|completes|reverts)\b/ || /^invariant\b.*(\bold\(|\bwhen\b)/;
    next if /^invariant\s+(\w+)/ && $n{$1};
    print' "$@" < "$i" > "$o"
}
# A nested suffix must not steal a later whole-line mutation. Keep first
# exact-line replacement, deletion, and absent-line behavior under the gate.
if want "mutation edit" && job "mutation edit"; then
  {
  printf '        probe;\n    probe;\n    probe;\n' > "$T/edit.in"
  printf '        probe;\n    changed;\n    probe;\n' > "$T/edit.want"
  if edit "$T/edit.in" '    probe;' '    changed;' "$T/edit.out" &&
     cmp -s "$T/edit.want" "$T/edit.out"; then ok "mutation edit exact first line"; else bad "mutation edit exact first line"; fi
  printf '        probe;\n\n    probe;\n' > "$T/edit.want"
  if edit "$T/edit.in" '    probe;' '' "$T/edit.out" &&
     cmp -s "$T/edit.want" "$T/edit.out"; then ok "mutation edit deletion"; else bad "mutation edit deletion"; fi
  edit "$T/edit.in" 'probe;' '' "$T/edit.out"; code=$?
  if [ "$code" = 3 ]; then ok "mutation edit absent line"; else bad "mutation edit absent line" "exit $code"; fi
  } > "$T/r.$nj"
fi
while IFS='|' read -r kind name prog tr a b; do
  case $kind in source|module) ;; *) continue ;; esac
  want "mutant $name" || continue
  job "mutant $name" || continue
  case $tr in tip20-*) trace "$tr" && t=$TRC ;; *) [ -n "${TL_HEAVY:-}" ] && trace "$tr" && t=$TRC || { trace_head "$tr" && t=$TRC_HEAD; } ;; esac ||
    { bad "mutant $name" "no trace $tr" > "$T/r.$nj"; continue; }
  {
  if [ "$kind" = source ]; then
    edit "$ROOT/$prog" "$a" "$b" "$T/mutant.$nj.tl" || { bad "mutant $name" "line not in $prog: $a"; exit; }
    RP=$T/replay
    replay "$T/mutant.$nj.tl" "$t"
    if rejected; then skipped "mutant $name" "the front end rejects $prog"; exit; fi
    d=$(grep '^replay: ' "$O" | sed -n 's/.* \([0-9]*\) divergences.*/\1/p')
    if [ $CODE = 1 ] && [ "${d:-0}" -gt 0 ]; then ok "mutant $name ($d divergent ops on $tr)"; else bad "mutant $name" "survives $tr: exit $CODE: $(summary)"; fi
  else
    # The program's module with if b of op a flipped.
    G=$T/mm.$nj; mkdir -p "$G"
    module "$prog" "$G" "$a" "$b"; c=$?
    [ $c = 3 ] && { bad "mutant $name" "op $a has no if $b in its module"; exit; }
    [ $c = 0 ] || { bad "mutant $name" "gen0 rejects $prog"; exit; }
    replay_of "$G" > "$G/b.out" || { bad "mutant $name" "build: $(tail -c 300 "$G/b.out")"; exit; }
    RP=$G/replay
    replay "$ROOT/$prog" "$t"
    d=$(grep '^native: .* ops, ' "$O" | sed -n 's/.* \([0-9]*\) divergences.*/\1/p')
    if [ $CODE = 1 ] && grep -q '^replay: .* 0 divergences (0 cells)$' "$O" && [ "${d:-0}" -gt 0 ]; then
      ok "mutant $name ($d divergent ops on $tr, native only: $(sed 's/^ *//' "$G/flip"))"
    else
      bad "mutant $name" "exit $CODE: $(summary)"
    fi
    rm -rf "$G"
  fi
  } > "$T/r.$nj" &
  throttle
done < "$D/mutants.txt"

[ -z "${LIST:-}" ] || exit 0
wait
k=0
while [ $k -lt $nj ]; do
  k=$((k + 1))
  mine $k || continue
  [ -f "$T/r.$k" ] || { bad "job $k" "printed nothing"; continue; }
  while IFS= read -r line; do
    echo "$line"
    case $line in
      PASS*) pass=$((pass + 1)) ;;
      FAIL*) fail=$((fail + 1)); l=${line#FAIL }; failed="$failed ${l%%: *}" ;;
      SKIP*) skip=$((skip + 1)) ;;
    esac
  done < "$T/r.$k"
done
O=$T/out

# ---- canary coverage ----
# Every program of the live gate (and tip20.tl) has planted bugs of each
# kind in mutants.txt: a source edit its trace catches, a flipped condition
# in its gen0 module only the native side shows, and a source edit a live
# session catches.
LIVE_PROGS="fees nonce validator_config tip403_registry stablecoin_dex account_keychain
  tip20_factory address_registry receive_policy_guard configurable_account
  current_committee zone_factory validator_config_v2 storage_credits tip20_channel_reserve
  signature_verifier zone_verifier"
if want "canary coverage" && case ${SHARD:-1/1} in 1/*) true ;; *) false ;; esac; then
  miss=""
  for p in tip20 $LIVE_PROGS; do
    f=examples/precompiles/$p.tl; [ $p = fees ] && f=examples/fees.tl; [ $p = tip20 ] && f=examples/tip20.tl
    for k in source module live; do
      grep -q "^$k|[^|]*|$f|" "$D/mutants.txt" || miss="$miss $p:$k"
    done
  done
  if [ -z "$miss" ]; then ok "canary coverage ($(echo tip20 $LIVE_PROGS | wc -w) programs, source module live)"; else bad "canary coverage" "missing$miss"; fi
fi

# ---- live, against tl-ref ----
if [ -n "${TL_REF:-}" ] && want live; then
  P=$ROOT/examples/tip20.tl
  live_of "$P" || bad "live tip20" "build: $(tail -c 300 "$T/p.tip20/bl.out")"
  for fork in 7 15; do
    "$LV" "$P" "$TL_REF" $fork 0x7e576000 700 1 < /dev/null > "$T/out" 2>&1
    CODE=$?
    last=$(grep '^live: ' "$T/out" | tail -n 1)
    # live: N ops (K ok), M matched, D divergences, P permits (Q ok)
    set -- $(echo "$last" | tr -c '0-9\n' ' ')
    if [ $CODE = 0 ] && [ "${3:-}" = "${1:-x}" ] && [ "${4:-1}" = 0 ] &&
       native_ok "$1" "$T/out"; then
      ok "live tip20 T$fork ($1 ops)"
    else
      bad "live tip20 T$fork" "exit $CODE: $last"
    fi
  done
  while IFS='|' read -r kind name prog tr a b; do
    [ "$kind" = live ] || continue
    # The live driver picks the generator by the program's file name.
    mkdir -p "$T/live-mutant"; m=$T/live-mutant/$(basename "$prog")
    edit "$ROOT/$prog" "$a" "$b" "$m" || { bad "live mutant $name" "line not in $prog"; continue; }
    "$T/live" "$m" "$TL_REF" 15 0x7e577000 1500 < /dev/null > "$T/out" 2>&1
    CODE=$?
    # The program's own spec (an op's ensures, modifies, completes or
    # reverts clause, an invariant: docs/PROPERTIES.md) may reject the
    # planted bug before any session runs. That is caught too, but the
    # canary is the live session's: so the same mutant, without those
    # clauses (they change no behavior), must still diverge from tl-ref.
    k=$(sed -n 's/^diag \(ensures\|modifies\|completes\|invariant\) .*/\1/p' "$T/out" | head -n 1)
    if [ $CODE = 2 ] && [ -n "$k" ]; then
      # shellcheck disable=SC2046
      unspec "$m" "$m.unspec.tl" $(sed -n 's/^diag invariant [0-9]* [^|]*|\([A-Za-z0-9_]*\)|.*/\1/p' "$T/out") &&
        mv "$m.unspec.tl" "$m"
      "$T/live" "$m" "$TL_REF" 15 0x7e577000 1500 < /dev/null > "$T/out" 2>&1
      CODE=$?
      k=" (the spec rejects it: $k)"
    else
      k=
    fi
    if [ $CODE = 1 ]; then ok "live mutant $name$k"; else bad "live mutant $name" "survives$k: exit $CODE: $(tail -n 1 "$T/out")"; fi
  done < "$D/mutants.txt"
  for p in $LIVE_PROGS; do
    f=examples/precompiles/$p.tl; [ $p = fees ] && f=examples/fees.tl
    G=$T/p.$(basename "$f" .tl); mkdir -p "$G"
    [ -f "$G/mod.tl" ] || module "$f" "$G" || { bad "live $p" "gen0 rejects $f"; continue; }
    live_of "$f" || { bad "live $p" "build: $(tail -c 300 "$G/bl.out")"; continue; }
    "$LV" "$ROOT/$f" "$TL_REF" 15 0x7e578000 400 2 < /dev/null > "$T/out" 2>&1
    CODE=$?
    if [ $CODE != 0 ] && ! grep -q '^live: ' "$T/out" && grep -q '^error \|^diag' "$T/out"; then skipped "live $p" "the front end rejects $f"; continue; fi
    last=$(grep '^live: ' "$T/out" | tail -n 1)
    set -- $(echo "$last" | tr -c '0-9\n' ' ')
    if [ $CODE = 0 ] && [ "${3:-}" = "${1:-x}" ] && [ "${4:-1}" = 0 ] &&
       native_ok "$1" "$T/out"; then
      ok "live $p ($1 ops)"
    else
      bad "live $p" "exit $CODE: $(tail -n 1 "$T/out")"
    fi
  done
fi

echo "summary: $pass passed, $fail failed, $skip skipped"
[ $fail = 0 ] || { echo "failed:$failed"; exit 1; }
