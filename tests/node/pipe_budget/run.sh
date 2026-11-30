#!/bin/sh
# The pipelined node's per-block stage budgets (docs/engine/budgets.md;
# scripts/engine/budget.py over the @budget lines on node/pipe.tl's
# session functions, node/pipe_glue.tl and node/val_glue.tl):
#  - every budgeted stage is on its function (select on pp_xbegin, execute on
#    pp_xbuild, post, attach, seal, done on pp_post .. pp_done, glue on
#    vgl_vt_node_propose, broadcast on node_propose, finalize on
#    node_finalized) and the stages' targets sum to at most 10 us per
#    transaction (docs/ENGINE.md section 1's serial chain);
#  - the fixture, trimmed real lines of two bench-box runs (load_d3pk.log:
#    blocks 21-60 of a cadence-kept pipelined load.sh run, box eng-w3-9171,
#    04433a8f; bench_d3pp.log: blocks 1-45 of a pipelined disk3 build bench,
#    box eng-w3-253d, e32d73e0, PP lines without sel_us and F lines without
#    fin_us: the s=/x= fallbacks), is within every ratchet with every stage
#    measured (--strict), and --gap prints the gap to the targets;
#  - canaries: the same lines with execution three times slower (PP exe_us,
#    P x=) fail on execute alone, and with finalization twice slower
#    (F fin_us) on finalize alone, each with exit 1; a malformed @budget, one
#    not directly above a fn, a stage budgeted twice and a field mixing F
#    with P lines are refused (exit 2).
# Lowering a ratchet: replace the fixture with the box run's lines that
# justify it (python3 -I scripts/engine/budget.py --trim --from 21 --to 60
# LOG), as docs/scorecard.txt's caps move only with their evidence.
# usage: tests/node/pipe_budget/run.sh   (from the repository root)
set -eu
D=$(cd "$(dirname "$0")" && pwd)
B="python3 -I scripts/engine/budget.py"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
n=0
pass() { n=$((n + 1)); echo "ok $1"; }
die() { echo "FAIL $1"; [ ! -f "$T/out" ] || cat "$T/out"; exit 1; }

$B --list > "$T/out" || die "list"
for sf in select:pp_xbegin execute:pp_xbuild post:pp_post attach:pp_attach seal:pp_seal done:pp_done \
    glue:vgl_vt_node_propose broadcast:node_propose finalize:node_finalized; do
  s=${sf%%:*}; f=${sf#*:}
  awk -v s="$s" -v f="$f" '$1 == s && $2 == f { k = 1 } END { exit !k }' "$T/out" || die "list: no stage $s on $f"
done
awk '$1 == "total" { t = $NF + 0 } $1 ~ /^total/ && $NF + 0 > 10 { o = 1 } END { exit !(t > 0 && t <= 10 && !o) }' "$T/out" || die "list: a pipeline's stage targets sum over 10 us/tx"
pass "list (every stage on its function, targets <= 10 us/tx)"

$B --strict "$D/load_d3pk.log" "$D/bench_d3pp.log" > "$T/out" 2>&1 || die "fixture over a ratchet"
grep -q '^budget: PASS (15 stages within their ratchets)$' "$T/out" || die "fixture: not every stage measured"
pass "fixture within every ratchet"
$B --gap "$D/load_d3pk.log" "$D/bench_d3pp.log" > "$T/out" 2>&1 || die "gap"
grep -q '^total ' "$T/out" && grep -q '^execute ' "$T/out" || die "gap: no table"
pass "gap"

# canary FACTOR STAGE LINE:key...: the fixture with those fields scaled must fail on STAGE alone
canary() {
  f=$1; k=$2; shift 2
  for x in "$D/load_d3pk.log" "$D/bench_d3pp.log"; do
    awk -v spec="$*" -v f="$f" 'BEGIN { m = split(spec, s, " ") }
      { for (j = 1; j <= m; j++) { split(s[j], q, ":"); if ($1 != q[1]) continue
          for (i = 2; i <= NF; i++) if (index($i, q[2] "=") == 1) $i = q[2] "=" substr($i, length(q[2]) + 2) * f }
        print }' "$x" > "$T/$(basename "$x")"
  done
  set +e; $B "$T/load_d3pk.log" "$T/bench_d3pp.log" > "$T/out" 2>&1; rc=$?; set -e
  [ $rc = 1 ] || die "canary $k: exit $rc, not 1"
  grep -q "^budget: FAIL: over the ratchet: $k\$" "$T/out" || die "canary $k: not $k alone"
  pass "canary $k (x$f)"
}
canary 3 execute PP:exe_us P:x
canary 2 finalize F:fin_us

# refused NAME TEXT REASON: a source tree holding TEXT is refused with REASON
refused() {
  rm -rf "$T/src"; mkdir -p "$T/src/node"; printf '%s\n' "$2" > "$T/src/node/a.tl"
  set +e; $B --list --src "$T/src" > "$T/out" 2>&1; rc=$?; set -e
  [ $rc = 2 ] && grep -q "$3" "$T/out" || die "refused $1: exit $rc"
  pass "refused $1"
}
refused malformed '@budget(stage=x, us_tx=1)
fn x() -> u64 { return 0; }' 'without ratchet='
refused detached '@budget(stage=x, us_tx=1, ratchet=2, field=P.seal_us, per=P.t)
var x: u64;' 'not directly above a fn'
refused twice '@budget(stage=x, us_tx=1, ratchet=2, field=P.seal_us, per=P.t)
@budget(stage=x, us_tx=1, ratchet=2, field=P.root_us, per=P.t)
fn x() -> u64 { return 0; }' 'already budgeted'
refused mixed '@budget(stage=x, us_tx=1, ratchet=2, field=F.fin_us, per=P.t)
fn x() -> u64 { return 0; }' 'mix F'
# the bench reads the budgets of the binary it ran: tlc build0 syms' budget
# lines (scripts/node-devnet/build-validator.sh TL_SYMS=1), here of the
# tl0 test program, list as the source's attributes do
for f in tests/tl0/budget.tl; do cat "$f"; printf '\n\034'; done | ${TL0C:-seed/tlc} build0 syms > "$T/b.syms" || die "syms build"
$B --list --syms "$T/b.syms" > "$T/out" || die "syms list"
awk '$1 == "select.merge" && $2 == "pick" && $NF == "PP.nt" { k = 1 } $1 == "total" && $NF == "1.50" { t = 1 } END { exit !(k && t) }' "$T/out" || die "syms list: not the program's budgets"
pass "syms (budgets from the binary's syms file)"
echo "pipe_budget checks=$n"
