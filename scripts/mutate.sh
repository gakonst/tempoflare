#!/usr/bin/env bash
# Mutation testing with mutant schemata: where is the test suite blind?
#
#   scripts/mutate.sh sites FILE...         every mutation site of FILEs
#   scripts/mutate.sh run AREA [N [SEED]]   N sampled mutants of AREA
#   scripts/mutate.sh areas                 the areas and their files
#   scripts/mutate.sh report OUT            summary of a (stopped) run
#   scripts/mutate.sh ledger [PROGRAM...]   every mutant of the oracle programs (below)
#
# A site is one operator, literal or statement on one line of a function
# body: == != < <= > >= && || + - * / << >> & | swapped (eq ne lt le gt ge
# and or add sub mul div shl shr band bor), a decimal literal N made N+1 or
# N-1 (litp litm), an if's condition made 0 or 1 (if0 if1), a statement
# dropped (del) and return 0 / return 1 swapped (ret). run samples N sites
# (at most one per line, SEED picks them) and rewrites each line into both
# versions, chosen at run time (mutant K: if tlmut == K { mutant } else
# { original }; src-tl/tests/lib/mutsel.tl reads TLMUT from the
# environment), so the area's programs build once for every mutant; a site
# whose rewrite does not compile is dropped (and counted) and the build is
# retried. Then each mutant runs the area's fast tests (the commands
# scripts/test.sh runs for them): KILLED when a test fails or times out,
# SURVIVED when all pass, UNBUILT when no test program compiles the file
# (a survivor without a run). Mutant 0 (the original) must pass first.
#
# Environment: TL0C (default seed/tlc), OUT (results, default
# $TMPDIR/tlmut.AREA: sites.tsv, report.tsv, summary), JOBS (mutants run
# in parallel, default 1), TIMEOUT (seconds per mutant test, default 300),
# SITES=file (run exactly these sites, lines FILE LINE OP K, instead of
# sampling), REV (test the tree of this git revision instead of the
# working tree, the mutated files' lines numbered as there), MUT_ROOT (the
# checkout, default this script's), MUT_FILES (mutate these files instead
# of the area's).
set -u
cd "${MUT_ROOT:-$(dirname "$0")/..}"
ROOT=$PWD
TL0C=${TL0C:-$ROOT/seed/tlc}
JOBS=${JOBS:-1}
TIMEOUT=${TIMEOUT:-300}

exec_list() { sh -c 'for l in src-tl/exec/build.d/*.list; do sed -e "s/#.*//" -e "/^[[:space:]]*$/d" "$l"; done'; }

# area AREA sets MFILES (mutated), PROGS (name=spec built from the mutated
# tree: @exec:DRIVER the exec build list, @tlc seed/FILES, @tests:NAME
# src-tl/tests/NAME.files, else a comma list under src-tl/) and TEST.
area() {
  case $1 in
    exec)
      MFILES="src-tl/exec/evm.tl src-tl/exec/gas.tl src-tl/exec/state.tl src-tl/exec/tx.tl src-tl/exec/precompile.tl src-tl/exec/pc_modexp.tl src-tl/exec/pc_bn.tl"
      PROGS="statetest=@exec:src-tl/exec/drivers/statetest.tl"; TEST=t_evm ;;
    fee)
      MFILES="src-tl/exec/tempo.tl src-tl/exec/tx.tl src-tl/exec/forks.tl"
      PROGS="statetest=@exec:src-tl/exec/drivers/statetest.tl"; TEST=t_evm ;;
    store)
      MFILES="src-tl/store/mpt.tl src-tl/store/state_root.tl"
      PROGS="statetest=@exec:src-tl/exec/drivers/statetest.tl"; TEST=t_evm ;;
    tl0c)
      MFILES="src-tl/tl0c/gen.tl src-tl/tl0c/parse.tl src-tl/tl0c/safety.tl src-tl/tl0c/capck.tl src-tl/tl0c/effects.tl src-tl/tl0c/det.tl src-tl/tl0c/after.tl src-tl/tl0c/lex.tl src-tl/tl0c/scope.tl src-tl/tl0c/enum.tl src-tl/tl0c/compile.tl src-tl/x86.tl src-tl/elf.tl"
      PROGS="tlc=@tlc"; TEST=t_tl0c ;;
    gens)
      # generations, @pure_in memos and stages (tl0c/gens.tl): tests/gens'
      # reject and ok programs, the ok ones run, and the memo fuzz
      MFILES="src-tl/tl0c/gens.tl"
      PROGS="tlc=@tlc"; TEST=t_gens ;;
    modes)
      # modes, zero_alloc, ghosts and refinements (tl0c/modes.tl): tests/modes'
      # reject and ok programs, the ok ones run, and the ghost erasure
      MFILES="src-tl/tl0c/modes.tl"
      PROGS="tlc=@tlc"; TEST=t_modes ;;
    taint)
      # size taint (tl0c/taint.tl): tests/taint's reject and ok programs
      MFILES="src-tl/tl0c/taint.tl"
      PROGS="tlc=@tlc"; TEST=t_taint ;;
    gen0)
      MFILES="src-tl/gen0.tl src-tl/errs.tl"
      PROGS="gen0=rt.tl,sys.tl,u256.tl,num.tl,lex.tl,parse.tl,prover.tl,check.tl,flow.tl,errs.tl,lin.tl,aara.tl,costw.tl,gen0.tl,drivers/gen0.tl tv0=rt.tl,sys.tl,u256.tl,lex.tl,parse.tl,tv0.tl,drivers/tv0.tl dst=@tests:dst"; TEST=t_gen0 ;;
    consensus)
      MFILES="src-tl/proto/simplex.tl src-tl/consensus/simplex.tl src-tl/consensus/codec.tl src-tl/consensus/verify.tl"
      PROGS="simplex_codec=@tests:simplex_codec simplex_dst=@tests:simplex_dst simplex_elect=@tests:simplex_elect proto_dst=@tests:proto_dst proto_mc=@tests:proto_mc proto_mc_sym=@tests:proto_mc_sym proto_ext_dst=@tests:proto_ext_dst"
      TEST=t_tltests ;;
    *) echo "mutate: unknown area $1 (areas: exec fee store tl0c gens modes taint gen0 consensus)" >&2; exit 2 ;;
  esac
}

# The site finder (awk): one line per site, tab-separated:
# FILE LINE OP K SCHEMA, SCHEMA being the rewritten line with @K@ for the
# mutant number.
SITES_AWK='
function rtrim(s) { sub(/[ \t]+$/, "", s); return s }
function nth(s, pat, k,   i, p, off) {
  off = 0
  for (i = 1; i <= k; i++) { p = index(substr(s, off + 1), pat); if (p == 0) return 0; off += p }
  return off
}
function count(s, pat,   n, p) {
  n = 0
  while ((p = index(s, pat)) > 0) { n++; s = substr(s, p + length(pat)) }
  return n
}
function repl(s, pat, rep, k,   p) {
  p = nth(s, pat, k); if (p == 0) return s
  return substr(s, 1, p - 1) rep substr(s, p + length(pat))
}
# decimal literal tokens, not part of an identifier or a hex literal
function lits(s,   i, c, prev, n, st) {
  n = 0; i = 1
  while (i <= length(s)) {
    c = substr(s, i, 1); prev = (i > 1) ? substr(s, i - 1, 1) : " "
    if (c ~ /[0-9]/ && prev !~ /[A-Za-z0-9_]/) {
      st = i; while (i <= length(s) && substr(s, i, 1) ~ /[0-9]/) i++
      if (substr(s, i, 1) !~ /[A-Za-z_x]/ && i - st < 15) { n++; LS[n] = st; LE[n] = i - 1 }
      continue
    }
    i++
  }
  return n
}
function emit(op, k, mut, orig) {
  if (kind == "if") sch = ind pre "if (tlmut == @K@ && (" mut ")) || (tlmut != @K@ && (" orig ")) {"
  else if (kind == "while") sch = ind "while (tlmut == @K@ && (" mut ")) || (tlmut != @K@ && (" orig "))" tail
  else if (kind == "let") sch = ind "let " lname " = 0; if tlmut == @K@ { " lname " = " mut "; } else { " lname " = " orig "; }"
  else sch = ind "if tlmut == @K@ { " mut " } else { " orig " }"
  printf "%s\t%d\t%s\t%d\t%s\n", FILENAME, FNR, op, k, sch
}
function ops(x,   i, n, k, v) {
  for (i = 1; i <= NOP; i++) {
    n = count(x, OPF[i])
    for (k = 1; k <= n; k++) emit(OPN[i], k, repl(x, OPF[i], OPT[i], k), x)
  }
  n = lits(x)
  for (k = 1; k <= n; k++) {
    v = substr(x, LS[k], LE[k] - LS[k] + 1) + 0
    emit("litp", k, substr(x, 1, LS[k] - 1) (v + 1) substr(x, LE[k] + 1), x)
    if (v > 0) emit("litm", k, substr(x, 1, LS[k] - 1) (v - 1) substr(x, LE[k] + 1), x)
  }
}
BEGIN {
  split("eq ne lt le gt ge and or add sub mul div shl shr band bor", OPN, " ")
  split(" == @ != @ < @ <= @ > @ >= @ && @ || @ + @ - @ * @ / @ << @ >> @ & @ | ", OPF, "@")
  split(" != @ == @ <= @ < @ >= @ > @ || @ && @ - @ + @ + @ * @ >> @ << @ | @ & ", OPT, "@")
  NOP = 16
}
FNR == 1 { depth = 0; infn = 0; prevend = "{" }
{
  line = $0
  code = line; p = index(code, "//"); if (p > 0) code = substr(code, 1, p - 1)
  code = rtrim(code)
  if (code == "") next
  t = code; gsub(/'"'"'[{}]'"'"'/, "", t)
  opens = gsub(/\{/, "{", t); closes = gsub(/\}/, "}", t)
  if (depth == 0 && code ~ /(^|[ \t@)])fn [a-z_]/) infn = 1
  boundary = (prevend == "{" || prevend == "}" || prevend == ";")
  if (infn && depth > 0 && boundary && index(line, "\"") == 0 && index(line, "\t") == 0 && index(code, "'"'"'/") == 0) {
    match(code, /^[ ]*/); ind = substr(code, 1, RLENGTH); body = substr(code, RLENGTH + 1)
    kind = ""
    if (body ~ /^(\} else )?if .* \{$/) {
      kind = "if"; pre = ""; b = body
      if (b ~ /^\} else /) { pre = "} else "; b = substr(b, 8) }
      c = substr(b, 4, length(b) - 5)
      ops(c); emit("if0", 1, "0", c); emit("if1", 1, "1", c)
    } else if (body ~ /^while .* fuel [A-Za-z0-9_]+ \{$/) {
      kind = "while"; b = substr(body, 7); q = nth(b, " fuel ", count(b, " fuel "))
      c = substr(b, 1, q - 1); tail = substr(b, q)
      ops(c)
    } else if (body ~ /^let [a-z_][a-z_0-9]* = .*;$/ && opens == 0 && closes == 0) {
      kind = "let"; b = substr(body, 5); q = index(b, " = ")
      lname = substr(b, 1, q - 1); c = substr(b, q + 3); c = substr(c, 1, length(c) - 1)
      ops(c)
    } else if (body ~ /;$/ && body !~ /^(let|\}|const|var) / && opens == 0 && closes == 0) {
      kind = "stmt"
      ops(body)
      if (body !~ /^(return|break|continue)[ ;]/) emit("del", 1, "", body)
      if (body == "return 0;") emit("ret", 1, "return 1;", body)
      if (body == "return 1;") emit("ret", 1, "return 0;", body)
    }
  }
  depth += opens - closes
  if (depth <= 0) { depth = 0; infn = 0 }
  prevend = substr(code, length(code), 1)
}'

sites() { awk "$SITES_AWK" "$@"; }

# Sample N sites, one per (file, line), by a Park-Miller stream on SEED
# (literal sites, the most numerous, at a third of the others' weight).
sample() { # sites.tsv N SEED
  awk -F'\t' -v seed="$3" 'BEGIN { x = seed % 2147483647; if (x <= 0) x = 1 }
    { x = (x * 16807) % 2147483647; if ($3 ~ /^lit/ && x % 3 != 0) next; printf "%d\t%s\n", x, $0 }' "$1" | sort -n -k1,1 |
    cut -f2- | awk -F'\t' -v n="$2" '!seen[$1 ":" $2]++ && c < n { c++; print }'
}

# Build program NAME from LIST (paths relative to the scratch tree) with
# mutsel and tlmut_init(); on a compile error at or below a sampled line of
# the same file, drop that site (restoring the original line) and retry.
build_prog() { # name list...
  local name=$1; shift
  # mutsel opens /proc/self/environ through sys.tl's sys_open.
  case " $* " in *" src-tl/sys.tl "*) ;; *) set -- "$@" src-tl/sys.tl ;; esac
  local f tries=0
  while :; do
    : > "$W/build.$name.src"; : > "$W/build.$name.map"
    local off=0
    for f in src-tl/tests/lib/mutsel.tl "$@"; do
      if grep -q '^fn main() -> u64 {$' "$W/$f"; then
        sed 's/^fn main() -> u64 {$/fn main() -> u64 { tlmut_init();/' "$W/$f" >> "$W/build.$name.src"
      else cat "$W/$f" >> "$W/build.$name.src"; fi
      printf '\n\034' >> "$W/build.$name.src"
      echo "$off $f" >> "$W/build.$name.map"
      off=$((off + $(wc -l < "$W/$f") + 1))
    done
    if "$TL0C" build0 < "$W/build.$name.src" > "$MB/$name" 2> "$W/build.$name.err"; then
      chmod +x "$MB/$name"; return 0
    fi
    tries=$((tries + 1))
    local gl en
    gl=$(sed -n 's/.*error \([0-9]*\) line \([0-9]*\).*/\2/p' "$W/build.$name.err" | head -1)
    en=$(sed -n 's/.*error \([0-9]*\) line.*/\1/p' "$W/build.$name.err" | head -1)
    if [ -z "$gl" ] || [ $tries -ge 60 ]; then echo "mutate: build $name failed: $(head -c 300 "$W/build.$name.err")" >&2; return 1; fi
    local fl file ln id
    fl=$(awk -v g="$gl" '$1 < g { o = $1; f = $2 } END { print f, g - o }' "$W/build.$name.map")
    file=${fl% *}; ln=${fl#* }
    id=$(awk -F'\t' -v f="$file" -v l="$ln" '$2 == f && $3 <= l && $3 + 0 > best { best = $3 + 0; id = $1 } END { print id }' "$OUT/active.tsv")
    if [ -z "$id" ]; then echo "mutate: build $name: error $en at $file:$ln, no sampled site to drop" >&2; return 1; fi
    echo "mutate: build $name: error $en at $file:$ln, dropping mutant $id" >&2
    drop_site "$id" "compile-error-$en"
  done
}

drop_site() { # id why
  local row file line
  row=$(awk -F'\t' -v id="$1" '$1 == id' "$OUT/active.tsv")
  file=$(echo "$row" | cut -f2); line=$(echo "$row" | cut -f3)
  awk -v l="$line" -v src="$OUT/orig/$file" 'BEGIN { while ((getline s < src) > 0) { n++; L[n] = s } }
    FNR == l { print L[l]; next } { print }' "$W/$file" > "$W/$file.tmp" && mv "$W/$file.tmp" "$W/$file"
  awk -F'\t' -v id="$1" '$1 != id' "$OUT/active.tsv" > "$OUT/active.tmp" && mv "$OUT/active.tmp" "$OUT/active.tsv"
  printf '%s\tDROPPED\t%s\n' "$1" "$2" >> "$OUT/dropped.tsv"
}

# Tests: run in the scratch tree with TLMUT set; exit 0 when all pass.
t_evm() {
  local o tot rc t
  for t in $EXTRA; do runlines "$t" "$MB/$t" || return 1; done
  o=$(mktemp -d "$W/evm.XXXXXX")
  PREBUILT=$MB/statetest JOBS=1 TIMEOUT=120 OUT=$o bash tests/evm/run.sh > "$o/log" 2>&1
  tot=$(grep '^TOTAL' "$o/log" | sed 's/ (details.*//')
  echo "evm $tot"
  echo "$tot" | awk '{ split($3, a, "/"); exit !(a[2] > 0 && a[1] == a[2] && NF == 4) }'
  rc=$?; rm -rf "$o"; return $rc
}

# The tl0 programs of tests/tl0 (scripts/test.sh's loop) with compiler $1.
tl0_progs() {
  local C=$1 f d
  d=$(mktemp -d "$W/tl0.XXXXXX")
  for f in tests/tl0/*.tl; do
    local exp_exit=0 exp_out= has_out=0 stdin= args= mode=run line code
    while IFS= read -r line; do
      case $line in
        "// expect: exit "*) exp_exit=${line#// expect: exit } ;;
        "// expect: trap"*) mode=trap ;;
        "// expect: reject"*) mode=reject ;;
        "// expect: args "*) args=${line#// expect: args } ;;
        "// expect: stdout "*) has_out=1; exp_out=${line#// expect: stdout }; exp_out=${exp_out#\"}; exp_out=${exp_out%\"} ;;
        "// expect: stdin "*) stdin=${line#// expect: stdin }; stdin=${stdin#\"}; stdin=${stdin%\"} ;;
      esac
    done < "$f"
    { cat "$f"; printf '\n\034'; } > "$d/p.src"
    if timeout 60 "$C" build0 < "$d/p.src" > "$d/p" 2> /dev/null; then
      [ $mode = reject ] && { echo "tl0 $f: compiled, expected reject"; rm -rf "$d"; return 1; }
    else
      [ $mode = reject ] && continue
      echo "tl0 $f: compile failed"; rm -rf "$d"; return 1
    fi
    chmod +x "$d/p"; printf '%b' "$stdin" > "$d/in"
    # shellcheck disable=SC2086
    (cd "$d" && exec timeout 30 ./p $args) < "$d/in" > "$d/out" 2> /dev/null
    code=$?
    if [ $mode = trap ]; then
      [ $code = 132 ] || { echo "tl0 $f: exit $code, wanted trap"; rm -rf "$d"; return 1; }
      continue
    fi
    [ "$code" = "$exp_exit" ] || { echo "tl0 $f: exit $code"; rm -rf "$d"; return 1; }
    if [ $has_out = 1 ]; then
      printf '%b' "$exp_out" > "$d/exp"
      cmp -s "$d/out" "$d/exp" || { echo "tl0 $f: stdout"; rm -rf "$d"; return 1; }
    fi
  done
  rm -rf "$d"
}

# The lines of src-tl/tests/NAME.run (scripts/test.sh's format) against BIN.
runlines() { # name bin
  local nm=$1 bin=$2 line runs=src-tl/tests/$1.run code
  [ -f "$runs" ] || { timeout 300 "$bin" > /dev/null 2>&1 < /dev/null; return; }
  local B=$MB
  while IFS= read -r line <&3; do
    case $line in "#"*) continue ;; esac
    local want_code=0 args gold inp=/dev/null
    case $line in "!"*) want_code=${line%% *}; want_code=${want_code#!}; line=${line#* } ;; esac
    args=${line%%=>*}; gold=
    [ "$args" = "$line" ] || gold=${line#*=> }
    case $args in *" < "*) inp=$ROOT/$(echo ${args##*< }); args=${args% < *} ;; esac
    eval "set -- $args"
    timeout 300 "$bin" "$@" > "$W/rl.$TLMUT.out" 2> "$W/rl.$TLMUT.err" < "$inp"
    code=$?
    [ $want_code = 0 ] || cat "$W/rl.$TLMUT.err" >> "$W/rl.$TLMUT.out"
    [ $code = $want_code ] || { echo "$nm $args: exit $code"; return 1; }
    case $gold in
      "") ;;
      "sha256 "*) [ "$(sha256sum < "$W/rl.$TLMUT.out" | cut -d' ' -f1)" = "${gold#sha256 }" ] || { echo "$nm $args: sha256"; return 1; } ;;
      *) cmp -s "$W/rl.$TLMUT.out" "$ROOT/$gold" || { echo "$nm $args: stdout"; return 1; } ;;
    esac
  done 3< "$runs"
}

t_tl0c() {
  # the mutant compiler builds tlc from the original sources: equal to seed/tlc
  # (FAST=1: only this)
  timeout 600 "$MB/tlc" build0 < "$W/orig.src" > "$W/stage.$TLMUT" 2> /dev/null || { rm -f "$W/stage.$TLMUT"; echo "fixpoint: build failed"; return 1; }
  cmp -s "$W/stage.$TLMUT" "$ROOT/seed/tlc" || { rm -f "$W/stage.$TLMUT"; echo "fixpoint: differs"; return 1; }
  rm -f "$W/stage.$TLMUT"
  [ "${FAST:-0}" = 0 ] || return 0
  tl0_progs "$MB/tlc" || return 1
  runlines safety "$MB/tlc" || return 1
  runlines tlc "$MB/tlc" || return 1
  runlines flow "$MB/tlc" || return 1
}

# tests/gens against the mutant compiler: its reject programs stop with
# their errors, its ok programs build and run to exit 0, and the memo fuzz
# (tests/gens/fuzz_memo.py: memoised programs against their unannotated
# copies) agrees (FAST=1: the reject and ok builds only).
t_gens() {
  local f
  runlines gens "$MB/tlc" || return 1
  [ "${FAST:-0}" = 0 ] || return 0
  for f in "$ROOT"/tests/gens/ok_*.tl; do
    timeout 60 "$MB/tlc" build0 < "$f" > "$W/gk.$TLMUT" 2> /dev/null && chmod +x "$W/gk.$TLMUT" && timeout 60 "$W/gk.$TLMUT" || { echo "gens run ${f##*/}"; return 1; }
  done
  timeout 600 python3 "$ROOT/tests/gens/fuzz_memo.py" "$MB/tlc" 30 3 > "$W/gf.$TLMUT" 2>&1 || { echo "gens fuzz_memo: $(tail -1 "$W/gf.$TLMUT")"; return 1; }
}

# tests/modes against the mutant compiler: its reject programs stop with
# their errors, its ok programs build and run to exit 0, ok_ghost.tl and
# ghost_plain.tl compile to the same bytes, and the stage axis agrees with
# the seed's gens.tl on random staged programs (tests/modes/fuzz_stage.py)
# (FAST=1: the reject and ok builds only).
t_modes() {
  local f
  runlines modes "$MB/tlc" || return 1
  [ "${FAST:-0}" = 0 ] || return 0
  for f in "$ROOT"/tests/modes/ok_*.tl; do
    timeout 60 "$MB/tlc" build0 < "$f" > "$W/mk.$TLMUT" 2> /dev/null && chmod +x "$W/mk.$TLMUT" && timeout 60 "$W/mk.$TLMUT" || { echo "modes run ${f##*/}"; return 1; }
  done
  timeout 60 "$MB/tlc" build0 < "$ROOT/tests/modes/ok_ghost.tl" > "$W/mg1.$TLMUT" 2> /dev/null && timeout 60 "$MB/tlc" build0 < "$ROOT/tests/modes/ghost_plain.tl" > "$W/mg2.$TLMUT" 2> /dev/null && cmp -s "$W/mg1.$TLMUT" "$W/mg2.$TLMUT" || { echo "modes ghost erasure"; return 1; }
  timeout 600 python3 "$ROOT/tests/modes/fuzz_stage.py" "$MB/tlc" 40 7 > "$W/mf.$TLMUT" 2>&1 || { echo "modes fuzz_stage: $(tail -1 "$W/mf.$TLMUT")"; return 1; }
}

# tests/taint against the mutant compiler: its reject programs stop with
# their errors and its ok programs build and run to exit 0.
t_taint() {
  local f
  runlines taint "$MB/tlc" || return 1
  for f in "$ROOT"/tests/taint/ok_*.tl; do
    timeout 60 "$MB/tlc" build0 < "$f" > "$W/tk.$TLMUT" 2> /dev/null && chmod +x "$W/tk.$TLMUT" && timeout 60 "$W/tk.$TLMUT" || { echo "taint run ${f##*/}"; return 1; }
  done
}

# gen0's modules of the node's programs (src-tl/node/pc_lg_*.tl): the
# mutant gen0 must print each committed module byte for byte, or a module
# tv0 validates against its program; then the DST, which runs gen0's
# modules against the interpreter. FAST=1 runs every 6th module and no DST.
t_gen0() {
  local m prog pre i=0 o=$W/g0.$TLMUT.tl
  for m in "$ROOT"/src-tl/node/pc_lg_*.tl; do
    i=$((i + 1))
    [ "${FAST:-0}" = 0 ] || [ $((i % 6)) = 1 ] || continue
    prog=$(sed -n '1s|^// Generated by gen0 from \([^:]*\):.*|\1|p' "$m")
    [ -n "$prog" ] || continue
    pre=$(sed -n 's/^const \(tlg_[A-Za-z0-9]*\(_[a-z0-9]*\)*\)_E_.*/\1/p' "$m" | head -1)
    [ -n "$pre" ] || pre=tlg_$(basename "$prog" .tl)
    timeout 300 "$MB/gen0" "$ROOT/$prog" "$pre" > "$o" 2> /dev/null || { echo "gen0 $prog: exit $?"; return 1; }
    cmp -s "$o" "$m" && continue
    timeout 300 "$MB/tv0" "$ROOT/$prog" "$o" > "$W/tv0.$TLMUT.out" 2>&1 ||
      { echo "tv0 $prog: $(grep -m 1 ' FAIL' "$W/tv0.$TLMUT.out")"; return 1; }
  done
  [ "${FAST:-0}" = 1 ] || runlines dst "$MB/dst"
}

t_tltests() {
  local p
  for p in $PROGS; do runlines "${p%%=*}" "$MB/${p%%=*}" || return 1; done
}

# report OUT LABEL: report.tsv (every chosen site: status, time, the last
# test line, the site) and the summary, also of an interrupted run.
report() {
  local O=$1 k s u d tot
  sort -n "$O/results.tsv" -o "$O/results.tsv"
  awk -F'\t' 'FILENAME ~ /results/ { st[$1] = $2 "\t" $3 "\t" $4; next }
    FILENAME ~ /dropped/ { st[$1] = "DROPPED\t\t" $3; next }
    { printf "%d\t%s\t%s:%s\t%s#%s\n", FNR, (FNR in st) ? st[FNR] : "NOTRUN\t\t", $1, $2, $3, $4 }' \
    "$O/results.tsv" "$O/dropped.tsv" "$O/chosen.tsv" > "$O/report.tsv"
  k=$(grep -c '	KILLED' "$O/report.tsv"); s=$(grep -c '	SURVIVED' "$O/report.tsv")
  u=$(grep -c '	UNBUILT' "$O/report.tsv"); d=$(grep -c '	DROPPED' "$O/report.tsv")
  tot=$((k + s + u))
  echo "$2: $tot mutants, killed $k, survived $s, unbuilt $u (dropped at compile: $d); kill rate $(( tot ? 100 * k / tot : 0 ))%" | tee "$O/summary"
}

# ---- ledger programs (scripts/mutate.sh ledger) ----
# The precompile programs (examples/tip20.tl, examples/fees.tl and
# examples/precompiles/*.tl, the programs of tests/oracle/traces.txt) are
# tl-ledger, not tl0: the oracle's replay driver reads the program at run
# time, so a ledger mutant is the program with one line rewritten, replayed
# on every recorded trace of that program (whole), with no rebuild. A site
# is one line of an op body: a require, an if, a let or an assignment, with
# the operators above swapped, a literal made N+1 or N-1, a ! dropped (not),
# += and -= swapped (aug), an if made true or false (if1 if0), a require or
# an assignment dropped (del), and a require's error replaced by the next
# error name the program uses (err); witness checks (WitnessMismatch, which
# the reference never returns) are not sites. A mutant is KILLED when a
# trace shows a divergence (interp.tl's: the replay has no native side, a
# module per mutant would cost a build each), REJECTED
# when the checker refuses it (a diagnostic: the prover caught it),
# STILLBORN when it does not parse or type (not counted), else SURVIVED (with TL_REF, a survivor also runs LIVE_SEEDS live
# sessions of LIVE_STEPS steps against tl-ref: LIVE-KILLED on a divergence).
LEDGER_AWK='
function nth(s, pat, k,   i, p, off) {
  off = 0
  for (i = 1; i <= k; i++) { p = index(substr(s, off + 1), pat); if (p == 0) return 0; off += p }
  return off
}
function count(s, pat,   n, p) {
  n = 0
  while ((p = index(s, pat)) > 0) { n++; s = substr(s, p + length(pat)) }
  return n
}
function repl(s, pat, rep, k,   p) {
  p = nth(s, pat, k); if (p == 0) return s
  return substr(s, 1, p - 1) rep substr(s, p + length(pat))
}
function lits(s,   i, c, prev, n, st) {
  n = 0; i = 1
  while (i <= length(s)) {
    c = substr(s, i, 1); prev = (i > 1) ? substr(s, i - 1, 1) : " "
    if (c ~ /[0-9]/ && prev !~ /[A-Za-z0-9_]/) {
      st = i; while (i <= length(s) && substr(s, i, 1) ~ /[0-9]/) i++
      if (substr(s, i, 1) !~ /[A-Za-z_x]/ && i - st < 15) { n++; LS[n] = st; LE[n] = i - 1 }
      continue
    }
    i++
  }
  return n
}
function emit(op, k, line) { printf "%s\t%d\t%s\t%d\t%s\n", FILENAME, FNR, op, k, line }
# every operator, literal and ! site of the text x at [a, b) of line s
function ops(s, a, b,   x, i, n, k, v, p, q, pre, post) {
  pre = substr(s, 1, a - 1); x = substr(s, a, b - a); post = substr(s, b)
  for (i = 1; i <= NOP; i++) {
    n = count(x, OPF[i])
    for (k = 1; k <= n; k++) emit(OPN[i], k, pre repl(x, OPF[i], OPT[i], k) post)
  }
  n = lits(x)
  for (k = 1; k <= n; k++) {
    v = substr(x, LS[k], LE[k] - LS[k] + 1) + 0
    emit("litp", k, pre substr(x, 1, LS[k] - 1) (v + 1) substr(x, LE[k] + 1) post)
    if (v > 0) emit("litm", k, pre substr(x, 1, LS[k] - 1) (v - 1) substr(x, LE[k] + 1) post)
  }
  k = 0; q = 0
  for (p = 1; p <= length(x); p++) if (substr(x, p, 1) == "!" && substr(x, p + 1, 1) != "=") {
    k++; emit("not", k, pre substr(x, 1, p - 1) substr(x, p + 1) post)
  }
}
BEGIN {
  split("eq ne lt le gt ge and or add sub mul div", OPN, " ")
  split(" == @ != @ < @ <= @ > @ >= @ && @ || @ + @ - @ * @ / ", OPF, "@")
  split(" != @ == @ <= @ < @ >= @ > @ || @ && @ - @ + @ + @ * ", OPT, "@")
  NOP = 12
}
FNR == 1 {
  depth = 0; inop = 0; prevend = "{"; nerr = 0; delete ERRS; delete ERRI
  # the error names the program uses, in order of first use
  while ((getline l < FILENAME) > 0) if (match(l, /else [A-Z][A-Za-z0-9]*;/)) {
    e = substr(l, RSTART + 5, RLENGTH - 6); if (e != "WitnessMismatch" && !(e in ERRI)) { nerr++; ERRS[nerr] = e; ERRI[e] = nerr }
  }
  close(FILENAME)
}
{
  line = $0
  code = line; p = index(code, "//"); if (p > 0) code = substr(code, 1, p - 1)
  sub(/[ \t]+$/, "", code)
  if (code == "") next
  t = code; opens = gsub(/\{/, "{", t); closes = gsub(/\}/, "}", t)
  if (depth == 0 && code ~ /^op [a-z_]/) inop = 1
  boundary = (prevend == "{" || prevend == "}" || prevend == ";")
  if (inop && depth > 0 && boundary && index(line, "\"") == 0) {
    match(code, /^[ ]*/); ind = RLENGTH; body = substr(code, ind + 1); L = length(code)
    if (body ~ / else WitnessMismatch;$/) {
      # a witness check: the reference fills witnesses, so it never fails
    } else if (body ~ /^require .* else [A-Z][A-Za-z0-9]*;$/) {
      q = nth(code, " else ", count(code, " else "))
      ops(code, ind + 9, q)
      emit("del", 1, "")
      e = substr(code, q + 6, L - q - 6)
      if (nerr > 1 && (e in ERRI)) emit("err", 1, substr(code, 1, q + 5) ERRS[ERRI[e] % nerr + 1] ";")
    } else if (body ~ /^(\} else )?if .* \{$/) {
      a = index(code, "if ") + 3
      ops(code, a, L - 1)
      emit("if0", 1, substr(code, 1, a - 1) "1 == 0 {")
      emit("if1", 1, substr(code, 1, a - 1) "0 == 0 {")
    } else if (body ~ /^let [a-z_][a-z_0-9]* = .*;$/) {
      ops(code, index(code, " = ") + 3, L)
    } else if (body ~ /^[a-z_][^=;]* (=|[+]=|-=) .*;$/ && opens == 0 && closes == 0) {
      if (index(code, " += ") > 0) { emit("aug", 1, repl(code, " += ", " -= ", 1)); a = index(code, " += ") + 4 }
      else if (index(code, " -= ") > 0) { emit("aug", 1, repl(code, " -= ", " += ", 1)); a = index(code, " -= ") + 4 }
      else a = index(code, " = ") + 3
      ops(code, a, L)
      emit("del", 1, "")
    }
  }
  depth += opens - closes
  if (depth <= 0) { depth = 0; inop = 0 }
  prevend = substr(code, length(code), 1)
}'

ledger_sites() { awk "$LEDGER_AWK" "$@"; }

# ledger_one ID FILE LINE: mutant ID (FILE's LINE replaced by the site's
# text) against FILE's traces; prints ID STATUS DETAIL.
ledger_one() {
  local id=$1 f=$2 ln=$3 d=$OUT/m/$1 tr st=SURVIVED det= code n
  mkdir -p "$d"
  awk -F'\t' -v id="$id" 'NR == id { print $5 }' "$OUT/chosen.tsv" > "$d/line"
  awk -v l="$ln" -v lf="$d/line" 'BEGIN { getline s < lf } FNR == l { print s; next } { print }' "$ROOT/$f" > "$d/$(basename "$f")"
  for tr in $(awk -v p="$f" '$2 == p { print $1 }' "$ROOT/tests/oracle/traces.txt"); do
    timeout "$TIMEOUT" "$MB/replay" "$d/$(basename "$f")" "$OUT/traces/$tr.trc" < /dev/null > "$d/out" 2>&1
    code=$?
    if [ $code != 0 ] && ! grep -q '^replay: ' "$d/out"; then
      if grep -q '^diag' "$d/out"; then st=REJECTED; det=$(grep -m1 '^diag' "$d/out" | cut -c1-80)
      elif grep -q '^error ' "$d/out"; then st=STILLBORN; det=$(grep -m1 '^error ' "$d/out" | cut -c1-80)
      else st=KILLED; det="$tr exit $code"; fi
      break
    fi
    n=$(grep -E '^(replay|native): ' "$d/out" | sed -n 's/.* \([0-9]*\) divergences.*/\1/p' | sort -n | tail -n 1)
    if [ $code != 0 ] || [ "${n:-0}" -gt 0 ]; then st=KILLED; det="$tr ${n:-?} divergent ops"; break; fi
  done
  if [ $st = SURVIVED ] && [ -n "${TL_REF:-}" ]; then
    local s=1
    while [ $s -le "${LIVE_SEEDS:-2}" ]; do
      timeout "$TIMEOUT" "$MB/live" "$d/$(basename "$f")" "$TL_REF" 15 $((0x7e579000 + s)) "${LIVE_STEPS:-1500}" < /dev/null > "$d/out" 2>&1
      [ $? = 1 ] && { st=LIVE-KILLED; det="seed $((0x7e579000 + s))"; break; }
      s=$((s + 1))
    done
  fi
  [ $st = SURVIVED ] || rm -rf "$d"
  printf '%s\t%s\t%s\n' "$id" "$st" "$det"
}

ledger_report() { # OUT
  local O=$1
  sort -n "$O/results.tsv" -o "$O/results.tsv"
  awk -F'\t' 'NR == FNR { st[$1] = $2 "\t" $3; next }
    { printf "%d\t%s\t%s:%s\t%s#%s\t%s\n", FNR, (FNR in st) ? st[FNR] : "NOTRUN\t", $1, $2, $3, $4, $5 }' \
    "$O/results.tsv" "$O/chosen.tsv" > "$O/report.tsv"
  awk -F'\t' '{ split($4, a, ":"); p = a[1]; sub(/.*\//, "", p); sub(/\.tl$/, "", p)
      n[p]++; c[p, $2]++; N++; C[$2]++ }
    END {
      for (p in n) printf "ledger %s: %d mutants, killed %d, rejected %d, live-killed %d, survived %d (stillborn %d)\n", p, n[p] - c[p, "STILLBORN"], c[p, "KILLED"], c[p, "REJECTED"], c[p, "LIVE-KILLED"], c[p, "SURVIVED"], c[p, "STILLBORN"] | "sort"
      close("sort")
      caught = C["KILLED"] + C["REJECTED"] + C["LIVE-KILLED"]; M = N - C["STILLBORN"]
      printf "ledger: %d mutants, killed %d, rejected %d, live-killed %d, survived %d, not run %d (stillborn %d); caught %d%%\n", M, C["KILLED"], C["REJECTED"], C["LIVE-KILLED"], C["SURVIVED"], C["NOTRUN"], C["STILLBORN"], M ? int(100 * caught / M) : 0
    }' "$O/report.tsv" | tee "$O/summary"
}

case ${1:-} in
  sites) shift; sites "$@" ;;
  areas) for a in exec fee store tl0c gens taint gen0 consensus; do area $a; echo "$a: $MFILES"; done
    echo "ledger: the programs of tests/oracle/traces.txt (scripts/mutate.sh ledger)" ;;
  run)
    AREA=${2:?area}; N=${3:-60}; SEED=${4:-1}
    area "$AREA"
    [ -z "${MUT_FILES:-}" ] || MFILES=$MUT_FILES
    OUT=${OUT:-${TMPDIR:-/tmp}/tlmut.$AREA}
    rm -rf "$OUT"; mkdir -p "$OUT"
    W=$OUT/tree; MB=$OUT/bin; mkdir -p "$W" "$MB"
    if [ -n "${REV:-}" ]; then git archive "$REV" | tar -xf - -C "$W"
    else git ls-files -z | tar --null -T - -cf - | tar -xf - -C "$W"; fi
    mkdir -p "$W/src-tl/tests/lib"; cp src-tl/tests/lib/mutsel.tl "$W/src-tl/tests/lib/mutsel.tl"
    for f in $(cat "$W/seed/FILES"); do cat "$W/src-tl/$f"; printf '\n\034'; done > "$W/orig.src"
    # shellcheck disable=SC2086
    (cd "$W" && sites $MFILES) > "$OUT/sites.tsv"
    mkdir -p "$OUT/orig"
    for f in $MFILES; do mkdir -p "$OUT/orig/$(dirname "$f")"; cp "$W/$f" "$OUT/orig/$f"; done
    if [ -n "${SITES:-}" ]; then
      awk -F'\t' 'NR == FNR { want[$1 "\t" $2 "\t" $3 "\t" $4] = 1; next } ($1 "\t" $2 "\t" $3 "\t" $4) in want' \
        <(tr ' ' '\t' < "$SITES") "$OUT/sites.tsv" > "$OUT/chosen.tsv"
    else
      sample "$OUT/sites.tsv" "$N" "$SEED" > "$OUT/chosen.tsv"
    fi
    awk -F'\t' '{ printf "%d\t%s\t%s\t%s\t%s\n", NR, $1, $2, $3, $4 }' "$OUT/chosen.tsv" > "$OUT/active.tsv"
    : > "$OUT/dropped.tsv"
    awk -F'\t' '{ s = $5; gsub(/@K@/, NR, s); print $1 "\t" $2 "\t" s }' "$OUT/chosen.tsv" |
      while IFS=$'\t' read -r f l s; do
        awk -v l="$l" -v s="$s" 'BEGIN { gsub(/\\/, "\\\\", s) } FNR == l { print s; next } { print }' "$W/$f" > "$W/$f.tmp" && mv "$W/$f.tmp" "$W/$f"
      done
    cd "$W"
    # the exec areas also run every src-tl/tests/exec_*.files test of the
    # tree, the store area every store_*.files one too
    EXTRA=
    if [ "$TEST" = t_evm ]; then
      pat="exec_*"; [ "$AREA" = store ] && pat="exec_* store_*"
      for f in $(for g in $pat; do echo src-tl/tests/$g.files; done); do [ -f "$f" ] || continue; f=${f##*/}; EXTRA="$EXTRA ${f%.files}"; PROGS="$PROGS ${f%.files}=@tests:${f%.files}"; done
    fi
    : > "$OUT/built"
    for p in $PROGS; do
      name=${p%%=*}; spec=${p#*=}
      case $spec in
        @exec:*) list=$(exec_list; echo "${spec#@exec:}") ;;
        @tlc) list=$(for f in $(cat seed/FILES); do echo "src-tl/$f"; done) ;;
        @tests:*) list=$(for f in $(bash scripts/list.sh "src-tl/tests/${spec#@tests:}.files"); do echo "src-tl/$f"; done) ;;
        *) list=$(echo "$spec" | tr ',' '\n' | sed 's|^|src-tl/|') ;;
      esac
      echo "$list" >> "$OUT/built"
      # shellcheck disable=SC2086
      build_prog "$name" $list || exit 1
    done
    ROOT=$W
    export -f t_evm t_tl0c t_gens t_taint t_gen0 t_tltests tl0_progs runlines
    export W MB ROOT PROGS TIMEOUT OUT TEST EXTRA
    TLMUT=0 $TEST > "$OUT/base.log" 2>&1 || { echo "mutate: the unmutated build fails $AREA's tests: $(tail -3 "$OUT/base.log")"; exit 1; }
    runone() {
      local id=$1 f=$2 s t0
      if ! grep -qx "$f" "$OUT/built"; then s=UNBUILT
      else
        t0=$(date +%s)
        # the fast subset first; a survivor of it runs the full tests
        if TLMUT=$id FAST=1 timeout "$TIMEOUT" bash -c "$TEST" > "$OUT/m$id.log" 2>&1 &&
           TLMUT=$id FAST=0 timeout "$TIMEOUT" bash -c "$TEST" > "$OUT/m$id.log" 2>&1; then s=SURVIVED; else s=KILLED; fi
        s="$s	$(( $(date +%s) - t0 ))s	$(tail -n 1 "$OUT/m$id.log" | cut -c1-120)"
      fi
      printf '%s\t%s\n' "$id" "$s"
    }
    export -f runone
    : > "$OUT/results.tsv"
    cut -f1,2 "$OUT/active.tsv" | xargs -P "$JOBS" -n 2 bash -c 'runone "$1" "$2" >> "$OUT/results.tsv"' _
    report "$OUT" "area $AREA seed $SEED"
    ;;
  report) report "${2:?OUT}" "${2##*/}" ;;
  ledger-sites) shift; ledger_sites "$@" ;;
  ledger)
    # ledger [PROGRAM...]: every site of the programs (default: those of
    # tests/oracle/traces.txt); N=n samples n of them by SEED.
    shift
    PROGS_L="$*"; [ -n "$PROGS_L" ] || PROGS_L=$(awk '$1 !~ /^#/ && NF >= 2 { print $2 }' tests/oracle/traces.txt | awk '!s[$0]++')
    OUT=${OUT:-${TMPDIR:-/tmp}/tlmut.ledger}
    rm -rf "$OUT"; mkdir -p "$OUT/traces" "$OUT/m"; MB=$OUT/bin; mkdir -p "$MB"
    S=$ROOT/src-tl
    CORE="rt.tl u256.tl lex.tl parse.tl num.tl prover.tl check.tl interp.tl sys.tl oracle/trc.tl oracle/native_off.tl oracle/replay.tl"
    # shellcheck disable=SC2086
    for f in $CORE drivers/oracle_replay.tl; do cat "$S/$f"; echo; done > "$OUT/replay.src"
    "$TL0C" build0 < "$OUT/replay.src" > "$MB/replay" 2> "$OUT/replay.err" || { echo "mutate: build replay: $(head -c 300 "$OUT/replay.err")"; exit 1; }
    chmod +x "$MB/replay"
    if [ -n "${TL_REF:-}" ]; then
      # shellcheck disable=SC2086
      for f in $CORE oracle/live.tl $(cd "$S" && ls oracle/gen_*.tl) drivers/oracle_live.tl; do cat "$S/$f"; echo; done > "$OUT/live.src"
      "$TL0C" build0 < "$OUT/live.src" > "$MB/live" 2> "$OUT/live.err" || { echo "mutate: build live: $(head -c 300 "$OUT/live.err")"; exit 1; }
      chmod +x "$MB/live"
    fi
    for tr in $(awk '$1 !~ /^#/ && NF >= 2 { print $1 }' tests/oracle/traces.txt); do
      gzip -dc "tests/oracle/$tr.trc.gz" > "$OUT/traces/$tr.trc" || exit 1
    done
    # shellcheck disable=SC2086
    ledger_sites $PROGS_L > "$OUT/sites.tsv"
    if [ -n "${N:-}" ]; then sample "$OUT/sites.tsv" "$N" "${SEED:-1}" > "$OUT/chosen.tsv"; else cp "$OUT/sites.tsv" "$OUT/chosen.tsv"; fi
    # the unmutated programs replay clean
    for f in $PROGS_L; do
      for tr in $(awk -v p="$f" '$2 == p { print $1 }' tests/oracle/traces.txt); do
        "$MB/replay" "$f" "$OUT/traces/$tr.trc" < /dev/null > "$OUT/base.out" 2>&1 || { echo "mutate: $f fails on $tr unmutated: $(tail -n 2 "$OUT/base.out")"; exit 1; }
      done
    done
    export -f ledger_one; export OUT MB ROOT TIMEOUT TL_REF LIVE_SEEDS LIVE_STEPS
    : > "$OUT/results.tsv"
    awk -F'\t' '{ print NR, $1, $2 }' "$OUT/chosen.tsv" |
      xargs -P "$JOBS" -n 3 bash -c 'ledger_one "$1" "$2" "$3" >> "$OUT/results.tsv"' _
    ledger_report "$OUT"
    ;;
  ledger-report) ledger_report "${2:?OUT}" ;;
  *) sed -n '2,32p' "$0"; exit 2 ;;
esac
