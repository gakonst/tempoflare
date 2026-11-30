#!/usr/bin/env bash
# The test runner (no Rust, no cargo): builds every src-tl program with the
# seed (seed/tlc build0) and checks the tl drivers against golden outputs
# frozen from the Rust implementation before it was deleted
# (tests/golden/<driver>.tar.gz, scripts/golden.sh; the generator,
# scripts/golden-from-rust.sh with tests/common/golden.rs, ran the Rust
# differentials of main bbe6218 and is in lane/derust3-gold's history), the
# tl0 programs of tests/tl0 against their "// expect:" headers, the
# bootstrap (scripts/bootstrap.sh), the tl test drivers in src-tl/tests
# (goldens in tests/golden-tl) and the DST mutants.
#
#   TL0C=path  the compiler (default seed/tlc)
#   ONLY=word  run only tests whose name contains word
#   VERBOSE=1  show the first differing lines of a failing golden
#   TL_HEAVY=1 also run the longer src-tl/tests/NAME.heavy lists
#   UPDATE=1   rewrite each differing golden case (tests/golden/*.tar.gz)
#              with the tl driver's output; only after a reviewed change to
#              what a driver prints
#   GROUP=a,b  run only these groups (CI runs one per job): core (the
#              programs, goldens, tl0, bootstrap, list lint, mutants), tv,
#              lang2, drivers (src-tl/tests), evm, oracle, node (tests/node
#              and its groups but fee and state_full), fee, state_full,
#              store, disk (the disk3 node against full), xe (the xe
#              engine's drivers, src-tl/tests/xe_*, also in drivers,
#              tests/xe/run.sh when present, tests/xe/fe.sh, tests/xe/fp.sh, tests/xe/in.sh (twice: TL_XE_ADM_PROC=0 too), tests/xe/big.sh, tests/xe/vfy.sh, tests/xe/lat.sh, tests/xe/multi.sh, and xe's block
#              pipeline tests/node/xe_pipe, also in val_full, and the xe
#              validators on tests/node/pipe_devnet: xe_d3, xe_rpc, xe_x4),
#              val_full (and par), sync_bench, fin_follow, conc (the
#              model checker's cases, tests/conc/run.sh), cf (tempoflare's
#              host DST, tests/cf/run.sh); tlnet, bloat, rpconly and lean run only when named
#              (their validators run for minutes; tlnet also runs rpconly,
#              and CI gives them their own job)
#   SHARD=i/n  only the i-th of n slices of src-tl/tests, of the oracle's
#              traces and mutants (tests/oracle/run.sh), both balanced by
#              scripts/weights/, and of store's checks (tests/store/run.sh)
#   BUILD_JOBS=n  parallel builds (default: the CPU count)
set -u
cd "$(dirname "$0")/.."
# No core dumps: many tests end in an intended trap (SIGILL), and GitHub's
# runners pipe cores to systemd-coredump with ulimit -c unlimited, which
# spent ~70 s and gigabytes of disk on each of state_full's four canaries.
ulimit -c 0 2>/dev/null || :
ROOT=$PWD
if [ -z "${TL0C:-}" ]; then
  TL0C=$ROOT/seed/tlc
fi
[ -x "$TL0C" ] || { echo "FAIL no compiler: TL0C=$TL0C"; exit 1; }
T=$(mktemp -d "${TMPDIR:-/tmp}/tltest.XXXXXX")
trap 'rm -rf "$T"' EXIT INT TERM
pass=0; fail=0; failed=""
ok() { pass=$((pass + 1)); echo "PASS $1"; }
bad() { fail=$((fail + 1)); failed="$failed $1"; echo "FAIL $1${2:+: $2}"; }
want() { [ -z "${ONLY:-}" ] || case $1 in *"$ONLY"*) return 0 ;; *) return 1 ;; esac; }
grp() { [ -z "${GROUP:-}" ] || case ",$GROUP," in *",$1,"*) return 0 ;; *) return 1 ;; esac; }
# What the groups need from the host (jq, python3, comparator binaries:
# the node, store and bugrev tests read JSON with jq, and without it fail far
# from the cause):
# scripts/gate-preflight.sh, which stops the run at once with "needs X"
# lines rather than letting tests fail far from the cause. PREFLIGHT=0
# skips it.
if [ "${PREFLIGHT:-1}" != 0 ]; then
  sh scripts/gate-preflight.sh "${GROUP:-}" > "$T/preflight" 2>&1; pre=$?
  cat "$T/preflight"
  [ "$pre" = 0 ] || { echo "FAIL preflight: $(grep '^needs' "$T/preflight" | cut -d: -f1 | tr '\n' ' ')(PREFLIGHT=0 skips)"; echo "summary: 0 passed, 1 failed"; exit 1; }
fi
BUILD_JOBS=${BUILD_JOBS:-$(nproc 2>/dev/null || echo 2)}
throttle() { while [ "$(jobs -rp | wc -l)" -ge "$BUILD_JOBS" ]; do wait -n; done; }
# took NAME: the seconds since the last took, printed at the end.
tsec=$SECONDS; times=
took() { times="$times $1=$((SECONDS - tsec))s"; tsec=$SECONDS; }

# build NAME FILE...: concatenate (each file, a newline and the 0x1c file
# separator that scopes priv items) into tl0c.
build() {
  local name=$1 f; shift
  for f in "$@"; do cat "$f"; printf '\n\034'; done > "$T/$name.src" || return 1
  # Written under another name and moved into place once closed and
  # executable, so no job can exec a program still open for writing.
  "$TL0C" build0 < "$T/$name.src" > "$T/$name.part" 2> "$T/$name.err" || return 1
  chmod +x "$T/$name.part" && mv -f "$T/$name.part" "$T/$name"
}

# Programs and their build lists (src-tl/), as tests/selfhost_tl0c.rs has them.
PROGRAMS='
lexer      rt.tl lex.tl lexer.tl
parse      rt.tl u256.tl lex.tl parse.tl drivers/parse.tl
check      rt.tl u256.tl lex.tl parse.tl num.tl prover.tl check.tl drivers/check.tl
num        rt.tl u256.tl num.tl drivers/num.tl
prover     rt.tl u256.tl num.tl prover.tl drivers/prover.tl
x86_asm    rt.tl x86.tl drivers/x86_asm.tl
x86_elf    rt.tl elf.tl drivers/x86_elf.tl
x86_exe    rt.tl x86.tl elf.tl drivers/x86_exe.tl
interp     rt.tl u256.tl num.tl lex.tl parse.tl interp.tl drivers/interp.tl drivers/interp_main.tl
dst        rt.tl sys.tl u256.tl num.tl lex.tl parse.tl interp.tl errs.tl prover.tl lin.tl aara.tl costw.tl gen0.tl dst/rng.tl dst/store.tl dst/native_g0.tl dst/modes.tl dst/steer2.tl dst/main.tl dst/stdin.tl
tl0c       rt.tl x86.tl elf.tl tl0c/lex.tl tl0c/scope.tl tl0c/enum.tl tl0c/parse.tl x86dec.tl tl0c/target_zen4.tl tl0c/gen.tl tl0c/safety.tl tl0c/region.tl tl0c/units.tl tl0c/session.tl tl0c/gens.tl tl0c/modes.tl tl0c/taint.tl tl0c/capck.tl tl0c/effects.tl tl0c/cost.tl tl0c/mem.tl tl0c/det.tl tl0c/after.tl tl0c/ensures.tl tl0c/specs.tl tl0c/pure.tl tl0c/own.tl tl0c/checked.tl tl0c/infer.tl tl0c/compile.tl tl0c/main.tl
progs      rt.tl tests/lib/progs.tl sys.tl drivers/progs.tl
u256       rt.tl u256.tl ../tests/drivers/u256_limbs.tl
parse_tables rt.tl u256.tl lex.tl parse.tl drivers/parse_tables.tl
oracle_replay rt.tl u256.tl lex.tl parse.tl num.tl prover.tl check.tl interp.tl sys.tl oracle/trc.tl oracle/native_off.tl oracle/replay.tl drivers/oracle_replay.tl
'
# tlc is built from src-tl/tlc.files, as the seed is.
PROGRAMS="$PROGRAMS
tlc        $(tr '\n' ' ' < src-tl/tlc.files)"
if grp core || grp drivers; then
echo "$PROGRAMS" | { while read -r name files; do
  [ -n "$name" ] || continue
  set --; for f in $files; do set -- "$@" "src-tl/$f"; done
  { if build "$name" "$@"; then echo "PASS build $name"; else echo "FAIL build $name: $(head -c 300 "$T/$name.err")"; fi > "$T/$name.res"; } &
  throttle
done; wait; }
echo "$PROGRAMS" | while read -r name files; do [ -z "$name" ] || cat "$T/$name.res"; done > "$T/builds"
# The builds count as tests in core alone: a drivers shard builds the
# programs for its runs ($B/tlc, $B/check), so a summary of several jobs
# adds up to one count of each build. A failed build fails every job.
while read -r line; do
  case $line in
    PASS*) ! grp core || ok "${line#PASS }" ;;
    FAIL*) l=${line#FAIL }; bad "${l%%:*}" "${l#*: }" ;;
  esac
done < "$T/builds"
# tlc_caps: tlc with check.tl's and prover.tl's capacity bounds lowered,
# for the runs of src-tl/tests/tlc_caps.run (each limit diagnostic on a
# small program). Every one of the six "const NAME = N;" edits must apply.
ncaps=0
for f in check prover; do
  CAPS='CK_NT=40 CK_NREC=3 CK_KEYS=1 CK_KST=12 CK_ROWS=24 MAX_ROWS=22' perl -pe 'BEGIN { for (split / /, $ENV{CAPS}) { /(\w+)=(\d+)/; $v{$1} = $2 } } s/^const (\w+) = \d+;/exists $v{$1} ? "const $1 = $v{$1};" : $&/e' "src-tl/$f.tl" > "$T/caps_$f.tl"
  ncaps=$((ncaps + $(diff "src-tl/$f.tl" "$T/caps_$f.tl" | grep -c '^>')))
done
set --; for f in $(cat src-tl/tlc.files); do
  case $f in check.tl|prover.tl) set -- "$@" "$T/caps_$f" ;; *) set -- "$@" "src-tl/$f" ;; esac
done
if [ "$ncaps" != 6 ]; then bad "build tlc_caps" "$ncaps of 6 bound edits applied"
elif build tlc_caps "$@"; then ! grp core || ok "build tlc_caps"
else bad "build tlc_caps" "$(head -c 300 "$T/tlc_caps.err")"; fi
# tlc_pcaps: tlc with parse.tl's and lex.tl's table bounds lowered (each
# parser limit on a small program, src-tl/tests/tlc_caps.run); all nine
# edits must apply.
ncaps=0
for f in parse lex; do
  CAPS='MAX_EXPRS=128 MAX_ATOMS=16 MAX_STMTS=32 MAX_OGS=8 MAX_OPS=4 MAX_INVS=4 MAX_GUARDS=4 MAX_KNODES=4 MAX_TOKS=513' perl -pe 'BEGIN { for (split / /, $ENV{CAPS}) { /(\w+)=(\d+)/; $v{$1} = $2 } } s/^const (\w+) = \d+;/exists $v{$1} ? "const $1 = $v{$1};" : $&/e' "src-tl/$f.tl" > "$T/pcaps_$f.tl"
  ncaps=$((ncaps + $(diff "src-tl/$f.tl" "$T/pcaps_$f.tl" | grep -c '^>')))
done
set --; for f in $(cat src-tl/tlc.files); do
  case $f in parse.tl|lex.tl) set -- "$@" "$T/pcaps_$f" ;; *) set -- "$@" "src-tl/$f" ;; esac
done
if [ "$ncaps" != 9 ]; then bad "build tlc_pcaps" "$ncaps of 9 bound edits applied"
elif build tlc_pcaps "$@"; then ! grp core || ok "build tlc_pcaps"
else bad "build tlc_pcaps" "$(head -c 300 "$T/tlc_pcaps.err")"; fi
# tlc_acap: tlc with x86.tl's ASM_CAP and elf.tl's ELF_CODE_CAP at 4 MiB
# (the real ones are 8 MiB), so fuzz_tlc's t0lim program also checks the
# code limit's message at a second size; both edits must apply.
ncaps=0
for f in x86 elf; do
  CAPS='ASM_CAP=4194304 ELF_CODE_CAP=4194304' perl -pe 'BEGIN { for (split / /, $ENV{CAPS}) { /(\w+)=(\d+)/; $v{$1} = $2 } } s/^const (\w+) = \d+;/exists $v{$1} ? "const $1 = $v{$1};" : $&/e' "src-tl/$f.tl" > "$T/acap_$f.tl"
  ncaps=$((ncaps + $(diff "src-tl/$f.tl" "$T/acap_$f.tl" | grep -c '^>')))
done
set --; for f in $(cat src-tl/tlc.files); do
  case $f in x86.tl|elf.tl) set -- "$@" "$T/acap_$f" ;; *) set -- "$@" "src-tl/$f" ;; esac
done
if [ "$ncaps" != 2 ]; then bad "build tlc_acap" "$ncaps of 2 bound edits applied"
elif build tlc_acap "$@"; then ! grp core || ok "build tlc_acap"
else bad "build tlc_acap" "$(head -c 300 "$T/tlc_acap.err")"; fi
took builds
fi

# tests/jit_stores: the generated code @modifies_assumed functions run
# through call2 stores only through its arguments, its stack and declared
# blocks (python3, Linux /proc/PID/mem).
if grp core && want jit_stores && command -v python3 > /dev/null; then
  if sh tests/jit_stores/run.sh "$T/tlc" > "$T/jit_stores" 2>&1; then
    ok "jit_stores ($(grep -c 'caught as expected' "$T/jit_stores") canaries)"
  else
    bad jit_stores "$(grep 'FAIL' "$T/jit_stores" | head -n 3)"
  fi
  took jit_stores
fi

if grp core && want quotient_bounds; then
  if python3 -B tests/quotient_bounds/check_cases.py "$T/tlc" --out "$T/quotient_bounds"; then
    ok quotient_bounds
  else
    bad quotient_bounds
  fi
  took quotient_bounds
fi

# AARA (tests/aara, docs/HILLCLIMB.md "Implemented: aara"): random ledger
# programs' cost bounds (tlc cost) against the interpreter's real storage
# reads, writes, hashes and logs, and tlc cost's agreement with check.tl's
# worst path over examples/ (the goldens); TL_HEAVY=1 adds the analysis
# mutants, each of which must be caught. Its tlc cost and check goldens run
# as src-tl/tests/aara.run.
if grp core && want aara/fuzz && command -v python3 > /dev/null; then
  if TL0C="$TL0C" sh tests/aara/fuzz.sh 0xaa7a0000 40 > "$T/aara_fuzz" 2>&1 \
    && python3 -B tests/aara/agree.py tests/aara/golden/examples/*.cost.out >> "$T/aara_fuzz" 2>&1; then
    ok "aara/fuzz ($(grep -o '[0-9]* calls' "$T/aara_fuzz" | head -1), $(grep -o '[0-9]* loop-free' "$T/aara_fuzz" | head -1) ops agree)"
  else
    bad aara/fuzz "$(grep -m2 'FAIL' "$T/aara_fuzz" | tr '\n' ' ' | cut -c1-300)"
  fi
  if [ -n "${TL_HEAVY:-}" ]; then
    if TL0C="$TL0C" sh tests/aara/fuzz.sh mutants 40 > "$T/aara_mut" 2>&1; then ok "aara/mutants ($(tail -n 1 "$T/aara_mut"))"; else bad aara/mutants "$(grep -m2 'FAIL' "$T/aara_mut" | tr '\n' ' ' | cut -c1-300)"; fi
  fi
  took aara
fi

if grp core; then

# Golden files: tests/golden/<driver>.tar.gz (scripts/golden.sh) holds
# <driver>/<case>.in, which through the driver must give
# <case>.out (stdout then "exit N"); "#reject-error" means exit 1 with a last
# line starting "error ", "#nonzero" any nonzero exit. A case with
# <case>.args instead runs the driver with those arguments (shell words) in a
# fresh directory holding <case>.in as p.tl, stdin from <case>.stdin or
# /dev/null; its .out is stdout, "--stderr" and stderr, "--out.bin" and the
# hex of out.bin when the run left one, then "exit N".
# Each driver's cases run in chunks of up to 400, BUILD_JOBS chunks at once.
# golden_chunk DRV K CASE...: prints "cases differing first-differing...".
golden_chunk() {
  local drv=$1 k=$2 c n=0 nbad=0 first= code exp sin A try
  local S=$T/gs.$drv.$k got=$T/gs.$drv.$k.got err=$T/gs.$drv.$k.err
  shift 2
  for c in "$@"; do
    n=$((n + 1))
    # Status 126 is bash failing to exec the driver (no case expects it):
    # the run is repeated up to 3 times, and each failure's message kept
    # in $T/exec126 for the summary.
    try=0
    while :; do
      if [ -f "$c.args" ]; then
        rm -rf "$S"; mkdir -p "$S"; cp "$c.in" "$S/p.tl"
        sin=/dev/null; [ -f "$c.stdin" ] && sin=$c.stdin
        read -r -a A < "$c.args"
        (cd "$S" && exec "$T/$drv" "${A[@]}") < "$sin" > "$got" 2> "$err"
        code=$?
      else
        { "$T/$drv" < "$c.in" > "$got"; } 2> "$err"
        code=$?
      fi
      [ $code = 126 ] && [ $try -lt 3 ] || break
      try=$((try + 1))
      echo "$drv/${c##*/}: $(head -c 200 "$err" | tr '\n' ' ')" >> "$T/exec126"
      sleep 1
    done
    if [ -f "$c.args" ]; then
      { echo "--stderr"; cat "$err"
        if [ -f "$S/out.bin" ]; then echo "--out.bin"; od -An -tx1 -v "$S/out.bin" | tr -d ' \n'; echo; fi
      } >> "$got"
    fi
    exp=; IFS= read -r -n 32 exp < "$c.out" || :
    case $exp in
      "#reject-error"*) [ $code = 1 ] && tail -n 1 "$got" | grep -q '^error ' ;;
      "#nonzero"*) [ $code != 0 ] ;;
      *) printf 'exit %s\n' "$code" >> "$got"; cmp -s "$got" "$c.out" ;;
    esac || {
      nbad=$((nbad + 1)); first="$first ${c##*/}"
      [ -z "${VERBOSE:-}" ] || diff "$c.out" "$got" | head -5 >&2
      case $exp in "#"*) ;; *) [ -z "${UPDATE:-}" ] || { cp "$got" "$c.out"; : > "$T/refrozen"; } ;; esac
    }
  done
  echo "$n $nbad$first"
}
sh scripts/golden.sh unpack "$T/golden" || bad golden "unpack failed"
gdrv=
for d in "$T"/golden/*/; do
  [ -d "$d" ] || continue
  drv=${d%/}; drv=${drv##*/}
  [ -x "$T/$drv" ] || { bad "golden $drv" "driver not built"; continue; }
  gdrv="$gdrv $drv"; k=0; set --
  for o in "$d"*.out; do
    c=${o%.out}
    want "golden $drv/${c##*/}" || continue
    set -- "$@" "$c"
    [ $# -lt 400 ] && continue
    golden_chunk "$drv" $k "$@" > "$T/gs.$drv.$k.res" &
    throttle; k=$((k + 1)); set --
  done
  [ $# = 0 ] || golden_chunk "$drv" $k "$@" > "$T/gs.$drv.$k.res" &
  throttle
done
wait
for drv in $gdrv; do
  n=0; nbad=0; first=
  for r in "$T"/gs."$drv".*.res; do
    [ -f "$r" ] || continue
    read -r cn cb cf < "$r"; n=$((n + cn)); nbad=$((nbad + cb)); first="$first ${cf:-}"
  done
  [ $n = 0 ] && continue
  if [ $nbad = 0 ]; then ok "golden $drv ($n cases)"; else bad "golden $drv" "$nbad of $n differ:$(echo $first | cut -c1-300)"; fi
done
if [ -f "$T/refrozen" ]; then
  sh scripts/golden.sh pack "$T/golden" > /dev/null && echo "UPDATE: refroze the differing golden cases from the tl drivers"
fi
if [ -f "$T/exec126" ]; then
  echo "NOTE golden: $(wc -l < "$T/exec126") driver runs did not start (status 126) and were repeated; first: $(head -n 3 "$T/exec126" | cut -c1-200 | paste -sd'|')"
fi
took golden

# tl0 programs: tests/tl0/*.tl with "// expect:" headers (exit N, stdout "..",
# stdin "..", args .., trap, reject, error TEXT: rejected with TEXT in the
# message), BUILD_JOBS at once; tl0_one FILE prints
# its PASS or FAIL line.
tl0_one() {
  local f=$1 name b line code exp_exit=0 exp_out= has_out=0 stdin= args= mode=run exp_err=
  b=${f##*/}; b=tl0_${b%.tl}; name=tl0/${b#tl0_}
  while IFS= read -r line; do
    case $line in
      "// expect: exit "*) exp_exit=${line#// expect: exit } ;;
      "// expect: trap"*) mode=trap ;;
      "// expect: reject"*) mode=reject ;;
      "// expect: error "*) mode=reject; exp_err=${line#// expect: error } ;;
      "// expect: args "*) args=${line#// expect: args } ;;
      "// expect: stdout "*) has_out=1; exp_out=${line#// expect: stdout }; exp_out=${exp_out#\"}; exp_out=${exp_out%\"} ;;
      "// expect: stdin "*) stdin=${line#// expect: stdin }; stdin=${stdin#\"}; stdin=${stdin%\"} ;;
    esac
  done < "$f"
  if build "$b" "$f"; then
    [ $mode = reject ] && { echo "FAIL $name: compiled, expected reject"; return; }
  else
    if [ $mode = reject ]; then
      if [ -n "$exp_err" ] && ! grep -qF -- "$exp_err" "$T/$b.err"; then
        echo "FAIL $name: rejected without \"$exp_err\": $(head -c 200 "$T/$b.err" | tr '\n' ' ')"; return
      fi
      echo "PASS $name"; return
    fi
    echo "FAIL $name: compile failed: $(head -c 200 "$T/$b.err" | tr '\n' ' ')"; return
  fi
  printf '%b' "$stdin" > "$T/$b.stdin"
  # shellcheck disable=SC2086
  { (cd "$T" && exec "./$b" $args) < "$T/$b.stdin" > "$T/$b.out"; } 2> /dev/null
  code=$?
  if [ $mode = trap ]; then
    if [ $code = 132 ]; then echo "PASS $name"; else echo "FAIL $name: exit $code, expected SIGILL (132)"; fi
    return
  fi
  [ "$code" = "$exp_exit" ] || { echo "FAIL $name: exit $code, expected $exp_exit"; return; }
  if [ $has_out = 1 ]; then
    printf '%b' "$exp_out" > "$T/$b.exp"
    cmp -s "$T/$b.out" "$T/$b.exp" || { echo "FAIL $name: stdout differs"; return; }
  fi
  echo "PASS $name"
}
tl0s=
for f in tests/tl0/*.tl; do
  [ -f "$f" ] || continue
  b=${f##*/}; b=${b%.tl}
  want "tl0/$b" || continue
  tl0s="$tl0s $b"
  tl0_one "$f" > "$T/tl0_$b.res" &
  throttle
done
wait
for b in $tl0s; do
  read -r line < "$T/tl0_$b.res"
  case $line in
    PASS*) ok "${line#PASS }" ;;
    *) l=${line#FAIL }; bad "${l%%: *}" "${l#*: }" ;;
  esac
done
took tl0

# Code layout (tl0c/target_zen4.tl, "code layout"): every tests/tl0 program
# that runs builds under TL_ALIGN_FN/TL_ALIGN_LOOP 32 with TL_TEXT_PAD 16
# and under 64 with no pad, and runs with the same exit status and stdout
# as its default build (the first differs from it in bytes: the options
# took effect). Its @insns bounds (tlc build0 insns) are the same under
# TL_ALIGN_FN=64 TL_ALIGN_LOOP=64 TL_TEXT_PAD=48 (cost.tl counts the
# padding as nothing, ic_padnop).
tl0lay_one() {
  local f=$1 b line mode=run stdin= args= c0 c1 L k
  b=lay_${f##*/}; b=${b%.tl}
  while IFS= read -r line; do
    case $line in
      "// expect: trap"*) mode=trap ;;
      "// expect: reject"*|"// expect: error "*) mode=reject ;;
      "// expect: args "*) args=${line#// expect: args } ;;
      "// expect: stdin "*) stdin=${line#// expect: stdin }; stdin=${stdin#\"}; stdin=${stdin%\"} ;;
    esac
  done < "$f"
  [ $mode != reject ] || { echo "SKIP"; return; }
  { cat "$f"; printf '\n\034'; } > "$T/$b.src"
  printf '%b' "$stdin" > "$T/$b.stdin"
  "$TL0C" build0 < "$T/$b.src" > "$T/$b.0" 2> /dev/null || { echo "SKIP"; return; }
  chmod +x "$T/$b.0"
  # shellcheck disable=SC2086
  { (cd "$T" && exec "./$b.0" $args) < "$T/$b.stdin" > "$T/$b.0.out"; } 2> /dev/null
  c0=$?
  k=0
  for L in "TL_ALIGN_FN=32 TL_ALIGN_LOOP=32 TL_TEXT_PAD=16" "TL_ALIGN_FN=64 TL_ALIGN_LOOP=64"; do
    k=$((k + 1))
    # shellcheck disable=SC2086
    env $L "$TL0C" build0 < "$T/$b.src" > "$T/$b.$k" 2> "$T/$b.$k.err" || { echo "FAIL ${f##*/} ($L): compile failed: $(head -c 150 "$T/$b.$k.err" | tr '\n' ' ')"; return; }
    chmod +x "$T/$b.$k"
    # shellcheck disable=SC2086
    { (cd "$T" && exec "./$b.$k" $args) < "$T/$b.stdin" > "$T/$b.$k.out"; } 2> /dev/null
    c1=$?
    [ "$c1" = "$c0" ] || { echo "FAIL ${f##*/} ($L): exit $c1, default $c0"; return; }
    cmp -s "$T/$b.0.out" "$T/$b.$k.out" || { echo "FAIL ${f##*/} ($L): stdout differs"; return; }
    if [ $k = 1 ] && cmp -s "$T/$b.0" "$T/$b.$k"; then echo "FAIL ${f##*/} ($L): same bytes as the default"; return; fi
  done
  "$TL0C" build0 insns < "$T/$b.src" > "$T/$b.i0" 2> /dev/null || { echo "PASS"; return; }
  TL_ALIGN_FN=64 TL_ALIGN_LOOP=64 TL_TEXT_PAD=48 "$TL0C" build0 insns < "$T/$b.src" > "$T/$b.i1" 2> /dev/null
  cmp -s "$T/$b.i0" "$T/$b.i1" || { echo "FAIL ${f##*/}: @insns bounds differ under TL_ALIGN_FN=64 TL_ALIGN_LOOP=64 TL_TEXT_PAD=48"; return; }
  echo "PASS"
}
if want tl0layout; then
  lays=
  for f in tests/tl0/*.tl; do
    [ -f "$f" ] || continue
    b=${f##*/}; b=${b%.tl}
    lays="$lays $b"
    tl0lay_one "$f" > "$T/lay_$b.res" &
    throttle
  done
  wait
  np=0; lbad=
  for b in $lays; do
    read -r line < "$T/lay_$b.res"
    case $line in
      PASS) np=$((np + 1)) ;;
      SKIP) ;;
      *) lbad="$lbad ${line#FAIL };" ;;
    esac
  done
  if [ -z "$lbad" ]; then ok "tl0layout ($np programs x 2 layouts)"; else bad tl0layout "$(echo $lbad | cut -c1-400)"; fi
  took tl0layout
fi

# The @insns bound walk's self-check over the validator builds
# (tests/insns_mono/run.sh, tlc build0 insnsck): no function's bound is
# below a cost a reached call adds to it, but for the listed calls on paths
# a call that never returns cuts.
if [ -f tests/insns_mono/run.sh ] && want insns_mono; then
  if sh tests/insns_mono/run.sh "$TL0C" > "$T/insns_mono.log" 2>&1; then ok "insns_mono"; else bad insns_mono "$(grep -v ': insnsck checked' "$T/insns_mono.log" | head -n 6 | tr '
' ' ' | cut -c1-300)"; fi
  took insns_mono
fi

# Bootstrap: seed builds tl0c, tl0c builds itself, both equal seed/tlc.
if [ -f scripts/bootstrap.sh ] && want bootstrap; then
  if bash scripts/bootstrap.sh > "$T/boot" 2>&1; then ok bootstrap; else bad bootstrap "$(tail -n 3 "$T/boot")"; fi
  took bootstrap
fi

# scripts/autototal.sh on a small tree of its own (tests/autototal/run.sh):
# what --apply marks, AT_EXCL, AT_JOBS and an AT_DIR resume.
if [ -f tests/autototal/run.sh ] && want autototal; then
  if TL0C="$TL0C" sh tests/autototal/run.sh > "$T/autototal" 2>&1; then ok autototal; else bad autototal "$(grep FAIL "$T/autototal" | head -3 | tr '\n' ' ')"; fi
fi

# Build lists (src-tl/tests/*.files, through scripts/list.sh): every path
# exists, and no list repeats tl-exec's list instead of saying @exec.
if want lint/files; then
  bash tests/evm/files.sh > "$T/exec.lst"
  nl=0; lbad=
  for fl in src-tl/tests/*.files; do
    nl=$((nl + 1))
    for f in $(bash scripts/list.sh "$fl"); do [ -f "src-tl/$f" ] || lbad="$lbad $fl:$f"; done
    tr ' ' '\n' < "$fl" | grep . | sed 's|^|src-tl/|' | grep -cxFf "$T/exec.lst" > "$T/n" || :
    [ "$(cat "$T/n")" -lt "$(wc -l < "$T/exec.lst")" ] || lbad="$lbad $fl:inlines-tl-exec's-list(use-@exec)"
  done
  if [ -z "$lbad" ]; then ok "lint/files ($nl lists)"; else bad lint/files "$(echo $lbad | cut -c1-300)"; fi
  took lint
fi

# The harness's RPC hold defaults (scripts/harness/tempo) stay below what the
# pending subpool's byte cap admits (node/rpc_pool.tl PL_CAPB_MB MiB at ~1,040
# accounted bytes a TIP-20 entry, about 64,500): a hold above it never
# engages, and the pool refuses "txpool is full" after decoding and
# recovering every call instead of holding it before decode.
if want lint/hold; then
  mb=$(sed -n 's/^const PL_CAPB_MB = \([0-9]*\);.*/\1/p' src-tl/node/rpc_pool.tl)
  cap=$(( ${mb:-0} * 1048576 / 1040 ))
  hb=; nh=0
  for h in $(sed -n -e 's/^ *hold=\([0-9]*\) pend=.*/\1/p' -e 's/^ *if \[ -n "$tpeers" \]; then hold=\([0-9]*\) .*/\1/p' scripts/harness/tempo); do
    nh=$((nh + 1)); [ "$h" -lt "$cap" ] || hb="$hb $h"
  done
  if [ "$nh" -ge 2 ] && [ -z "$hb" ]; then ok "lint/hold ($nh holds below $cap entries)"; else bad lint/hold "harness hold(s)${hb:- none found} not below the byte cap's $cap entries"; fi
fi

# The checked-lines ratchet (scripts/meter.sh): the checked share of src-tl
# function lines stays at or above ARCHITECTURE.md's ratchet, and its
# trusted table lists every @trusted function.
if want meter; then
  if TL0C="$TL0C" sh scripts/meter.sh --check > "$T/meter" 2>&1; then
    ok "meter ($(sed -n 's/^checked [0-9]* //p' "$T/meter") checked)"
  else
    bad meter "$(grep 'FAIL' "$T/meter" | head -3 | cut -c1-300)"
  fi
fi

# Every np_uns call in the node precompiles (src-tl/node/pc*.tl) says why no
# valid block reaches it: "unreachable" on its line or in the comment lines
# right above it. A reachable NP_UNS would stop the node on a valid block.
if want lint/np_uns; then
  ubad=$(awk '
    FNR == 1 { blk = "" }
    {
      code = $0; c = index(code, "//"); if (c > 0) code = substr(code, 1, c - 1)
      t = $0; sub(/^[ \t]+/, "", t)
      if (code ~ /np_uns[(]/ && code !~ /fn np_uns[(]/) {
        n++
        if (tolower($0 blk) !~ /unreachable/) print FILENAME ":" FNR
      }
      if (substr(t, 1, 2) == "//") blk = blk " " $0; else blk = ""
    }
    END { print "sites=" n }' src-tl/node/pc*.tl)
  nu=$(echo "$ubad" | sed -n 's/^sites=//p'); ubad=$(echo "$ubad" | grep -v '^sites=')
  if [ "${nu:-0}" -gt 0 ] && [ -z "$ubad" ]; then ok "lint/np_uns ($nu sites)"; else bad lint/np_uns "no unreachable comment: $(echo $ubad | cut -c1-300)"; fi
fi
fi

# tlc build0 syms (scripts/prof.sh's function map): the seed's map of tlc
# itself starts with _start at the ELF's entry point, has one line per fn
# in increasing address order inside the code segment, and its names are
# the source's fn names.
if want syms; then
  for f in $(cat seed/FILES); do cat "src-tl/$f"; printf '\n\034'; done > "$T/syms_in"
  "$TL0C" build0 < "$T/syms_in" > "$T/syms_elf" && "$TL0C" build0 syms < "$T/syms_in" > "$T/syms"
  le64() { od -An -tu8 -j"$2" -N8 "$1" | tr -d ' '; }
  entry=$(le64 "$T/syms_elf" 24); codeend=$(( 4194304 + $(le64 "$T/syms_elf" 96) ))
  sed -En 's/^(@[^{]* )?fn ([A-Za-z0-9_]+)\(.*/\2/p' "$T/syms_in" | sort > "$T/syms_fns"
  nfn=$(wc -l < "$T/syms_fns"); nsym=$(( $(wc -l < "$T/syms") - 1 ))
  if [ "$(head -1 "$T/syms" | cut -d' ' -f2)" = _start ] && [ $((0x$(head -1 "$T/syms" | cut -d' ' -f1))) = "$entry" ] && [ "$nsym" = "$nfn" ] \
    && awk -v end="$codeend" 'BEGIN { p = -1 } { a = 0; h = $1; for (i = 1; i <= 16; i++) a = a * 16 + index("0123456789abcdef", substr(h, i, 1)) - 1; if (a <= p || a >= end) exit 1; p = a }' "$T/syms" \
    && [ "$(tail -n +2 "$T/syms" | cut -d' ' -f2 | sort)" = "$(cat "$T/syms_fns")" ]; then
    ok "syms ($nsym functions)"
  else
    bad syms "entry=$entry nfn=$nfn nsym=$nsym"
  fi
  # @budget's metadata (docs/ARCHITECTURE.md, Hot-path budgets): one
  # "budget" line per budget after the functions', with the function's
  # address range and the values as written.
  for f in tests/tl0/budget.tl; do cat "$f"; printf '\n\034'; done > "$T/bsyms_in"
  "$TL0C" build0 syms < "$T/bsyms_in" > "$T/bsyms"
  bl=$(grep '^budget ' "$T/bsyms" | awk '{ $3 = ""; $4 = ""; print }' | tr -s ' ')
  pk=$(awk '$2 == "pick" { print $1 }' "$T/bsyms"); dn=$(awk '$2 == "done" { print $1 }' "$T/bsyms")
  if [ "$bl" = "$(printf 'budget pick stage=select us_tx=0.5 ratchet=16 field=PP.sel_us|P.s*1000 per=PP.nt\nbudget pick stage=select.merge us_tx=0.3 ratchet=12.5 field=P.merge_us per=PP.nt\nbudget done stage=done us_tx=0.0 ratchet=0.05 field=PP.call_us-PP.sel_us+PD.wait_us*2 per=P.t\nbudget fin stage=finalize us_tx=1.0 ratchet=4.8 field=F.fin_us per=F.txs')" ] \
    && grep -q "^budget pick $pk $dn " "$T/bsyms"; then
    ok "syms/budget"
  else
    bad syms/budget "$(echo $bl)"
  fi
fi

# HOOK: tl test drivers in src-tl/tests/. Each src-tl/tests/NAME.files (one
# build list, paths relative to src-tl/) builds NAME; src-tl/tests/NAME.run
# then lists its runs, one per line ("#" lines are comments):
#
#   ARGS                 passes when it exits 0
#   ARGS => FILE         and its stdout equals FILE (relative to the root)
#   ARGS => sha256 HEX   and its stdout's sha256 is HEX
#
# "!N ARGS ..." expects exit N instead of 0, and compares stdout followed by
# stderr. ARGS may end with "< FILE" (relative to the root): FILE on stdin, else
# /dev/null.
# ARGS is shell words, expanded with $ROOT (the checkout) and $B (the
# directory of the programs built above, such as $B/check and $B/tlc).
# Without NAME.run, NAME runs once with no arguments. TL_HEAVY=1 also runs
# the lines of NAME.heavy (longer runs, same format).
# SHARD=i/n splits them by scripts/weights/drivers.txt (scripts/shard.sh):
# a shard runs its drivers one after another, so their seconds add up.
B=$T
drivers=; i=0
if grp drivers || grp xe; then
  for fl in src-tl/tests/*.files; do
    [ -f "$fl" ] || continue
    nm=$(basename "$fl" .files)
    # GROUP=xe alone: only the xe engine's drivers (src-tl/tests/xe_*)
    if ! grp drivers; then case $nm in xe_*) ;; *) continue ;; esac; fi
    want "tests/$nm" || continue
    i=$((i + 1)); echo "$i $nm"
  done > "$T/drivers.all"
  case ${SHARD:-} in
    */*) sh scripts/shard.sh scripts/weights/drivers.txt "${SHARD#*/}" < "$T/drivers.all" > "$T/drivers.map" || exit 1
      drivers=$(awk -v s="${SHARD%/*}" 'NR == FNR { if ($2 == s) m[$1] = 1; next } $1 in m { print $2 }' "$T/drivers.map" "$T/drivers.all") ;;
    *) drivers=$(cut -d' ' -f2 "$T/drivers.all") ;;
  esac
fi
for nm in $drivers; do
  { set --; for f in $(bash scripts/list.sh "src-tl/tests/$nm.files"); do set -- "$@" "src-tl/$f"; done
    build "t_$nm" "$@" || : > "$T/t_$nm.bfail"; } &
  throttle
done; wait
[ -z "$drivers" ] || took driver-builds
for nm in $drivers; do
  if [ -f "$T/t_$nm.bfail" ]; then bad "tests/$nm" "build: $(head -c 200 "$T/t_$nm.err")"; continue; fi
  dsec=$SECONDS
  runs=src-tl/tests/$nm.run
  { if [ -f "$runs" ]; then cat "$runs"; else echo; fi
    if [ -n "${TL_HEAVY:-}" ] && [ -f "src-tl/tests/$nm.heavy" ]; then cat "src-tl/tests/$nm.heavy"; fi
  } > "$T/t_$nm.runs"
  while IFS= read -r line <&3; do
    case $line in "#"*) continue ;; esac
    want_code=0
    case $line in "!"*) want_code=${line%% *}; want_code=${want_code#!}; line=${line#* } ;; esac
    args=${line%%=>*}; gold=
    [ "$args" = "$line" ] || gold=${line#*=> }
    label="tests/$nm${args:+ $(echo $args)}"
    # shellcheck disable=SC2086
    inp=/dev/null
    case $args in *" < "*) inp=$ROOT/$(echo ${args##*< }); args=${args% < *} ;; esac
    eval "set -- $args"
    (cd "$ROOT" && exec "$T/t_$nm" "$@") > "$T/t_$nm.out" 2> "$T/t_$nm.err2" < "$inp"
    code=$?
    [ $want_code = 0 ] || cat "$T/t_$nm.err2" >> "$T/t_$nm.out"
    if [ $code != $want_code ]; then
      bad "$label" "exit $code: $(tail -n 3 "$T/t_$nm.out" "$T/t_$nm.err2" | tr '\n' ' ' | cut -c1-300)"; continue
    fi
    case $gold in
      "") ok "$label" ;;
      "sha256 "*) h=$(sha256sum < "$T/t_$nm.out" | cut -d' ' -f1)
        if [ "$h" = "${gold#sha256 }" ]; then ok "$label"; else bad "$label" "stdout sha256 $h"; fi ;;
      *) if cmp -s "$T/t_$nm.out" "$gold"; then ok "$label"; else
           bad "$label" "stdout differs from $gold"; [ -z "${VERBOSE:-}" ] || diff "$gold" "$T/t_$nm.out" | head -5; fi ;;
    esac
  done 3< "$T/t_$nm.runs"
  echo "$((SECONDS - dsec)) tests/$nm" >> "$T/driver_times"
done
if [ -n "$drivers" ]; then
  took drivers
  echo "slowest drivers (s): $(sort -rn "$T/driver_times" | head -n 12 | tr '\n' ' ')"
fi
# tests/taint (src-tl/tl0c/taint.tl): each ok_X.tl, built by the drivers'
# tlc (t_taint), runs to exit 0: a size from input bounded by a guard, a
# @capacity counter, a callee's @pre or a @span, or not from input at all.
if [ -x "$T/t_taint" ]; then
  for f in tests/taint/ok_*.tl; do
    "$T/t_taint" build0 < "$f" > "$T/taint_ok" 2> "$T/taint_ok.err" && chmod +x "$T/taint_ok" && "$T/taint_ok"
    code=$?
    if [ $code = 0 ]; then ok "tests/taint run ${f##*/}"; else bad "tests/taint run ${f##*/}" "exit $code: $(head -c 200 "$T/taint_ok.err")"; fi
  done
fi
# tests/gens (src-tl/tl0c/gens.tl): each ok_X.tl, built by the drivers' tlc
# (t_gens), runs to exit 0: a memo, a cache the ender empties or a stage
# the compiler got wrong shows here, not only a build.
if [ -x "$T/t_gens" ]; then
  for f in tests/gens/ok_*.tl; do
    "$T/t_gens" build0 < "$f" > "$T/gens_ok" 2> "$T/gens_ok.err" && chmod +x "$T/gens_ok" && "$T/gens_ok"
    code=$?
    if [ $code = 0 ]; then ok "tests/gens run ${f##*/}"; else bad "tests/gens run ${f##*/}" "exit $code: $(head -c 200 "$T/gens_ok.err")"; fi
  done
fi
# tests/modes (src-tl/tl0c/modes.tl): each ok_X.tl, built by the drivers' tlc
# (t_modes), runs to exit 0: a unique parameter's kept loads, an erased
# ghost or a refinement's dropped check that the compiler got wrong shows
# here, not only a build.
if [ -x "$T/t_modes" ]; then
  for f in tests/modes/ok_*.tl; do
    "$T/t_modes" build0 < "$f" > "$T/modes_ok" 2> "$T/modes_ok.err" && chmod +x "$T/modes_ok" && "$T/modes_ok"
    code=$?
    if [ $code = 0 ]; then ok "tests/modes run ${f##*/}"; else bad "tests/modes run ${f##*/}" "exit $code: $(head -c 200 "$T/modes_ok.err")"; fi
  done
  # ghost erasure: ok_ghost.tl and ghost_plain.tl (it without its ghosts)
  # compile to the same bytes
  if "$T/t_modes" build0 < tests/modes/ok_ghost.tl > "$T/modes_g1" 2> /dev/null && "$T/t_modes" build0 < tests/modes/ghost_plain.tl > "$T/modes_g2" 2> /dev/null && cmp -s "$T/modes_g1" "$T/modes_g2"; then ok "tests/modes ghost erasure"; else bad "tests/modes ghost erasure" "ok_ghost.tl and ghost_plain.tl differ"; fi
fi

# tests/sugar (docs/HILLCLIMB.md, "Implemented: sugar"): each X_sugar.tl
# compiles exactly as its hand-desugared X_plain.tl (tl0: build0's ELF and
# check0's output; tl-ledger: check, cost, facts and gen), by the drivers'
# tlc (t_sugar, src-tl/tests/sugar.files); the misuses are sugar.run's.
if [ -x "$T/t_sugar" ]; then
  if sh tests/sugar/run.sh "$T/t_sugar" > "$T/sugar_pairs.log" 2>&1; then ok "tests/sugar pairs ($(grep -c '^PASS' "$T/sugar_pairs.log") checks)"; else bad "tests/sugar pairs" "$(grep '^FAIL' "$T/sugar_pairs.log" | head -n 3 | tr '\n' ' ')"; fi
fi

if grp core; then

# DST mutants: the DST must catch a code generator bug in gen0, whose
# modules it runs. Each builds src-tl/tests/dst.files with gen0.tl edited
# (perl -0pe EXPR) and needs exit 1 with PATTERN in stdout.
mutant() { # name expr args input pattern
  want "mutant/$1" || return 0
  perl -0pe "$2" src-tl/gen0.tl > "$T/gen0_$1.tl"
  cmp -s src-tl/gen0.tl "$T/gen0_$1.tl" && { bad "mutant/$1" "edit did not apply"; return; }
  local nm=$1 args=$3 inp=$4 pat=$5 f
  set --; for f in $(bash scripts/list.sh src-tl/tests/dst.files); do
    if [ "$f" = gen0.tl ]; then set -- "$@" "$T/gen0_$nm.tl"; else set -- "$@" "src-tl/$f"; fi
  done
  build "m_$nm" "$@" || { bad "mutant/$nm" "build: $(head -c 200 "$T/m_$nm.err")"; return; }
  # shellcheck disable=SC2086
  "$T/m_$nm" $args < "$inp" > "$T/m_$nm.out" 2> /dev/null
  local code=$?
  if [ $code = 1 ] && grep -q "$pat" "$T/m_$nm.out"; then ok "mutant/$nm"; else bad "mutant/$nm" "exit $code: $(head -c 200 "$T/m_$nm.out")"; fi
}
if [ -f src-tl/tests/dst.files ]; then
  # Lets declared in a branch not zeroed at the op's entry: a let in a
  # skipped branch reads the word another op or call left there.
  mutant stale 's/        g0_zlets\(o\);\n//' "1 1 5000" tests/dst/stale.tl "cells differ after op f"
  # A literal's top limb dropped (max_u256 loses its high 64 bits).
  mutant limbs 's/        g0_f\(20\);\n        put_num\(limb\[q \* 4 \+ j\]\);/        g0_f(20);\n        if j < 3 {\n            put_num(limb[q * 4 + j]);\n        } else {\n            put_num(0);\n        }/' "0x5eed0001 1 1000" examples/tip20_core.tl "^DST FAILURE seed=0x5eed0001 op#"
fi

took mutants

# Past bugs put back (tests/bugrev/run.sh, docs/BUGS.md): each case
# reintroduces one fixed bug into a copy of src-tl and builds it; tl0c must
# stop with the case's error number on the bug's line (or, for a class with no
# compile rule yet, a test must catch it).
# run.sh filters the cases by ONLY itself (bugrev/NAME).
if [ -f tests/bugrev/run.sh ]; then
  SHARD= LIST= TL0C="$TL0C" ONLY="${ONLY:-}" sh tests/bugrev/run.sh > "$T/bugrev" 2>&1
  while IFS= read -r l; do
    case $l in "PASS "*) ok "${l#PASS }" ;; "FAIL "*) n=${l#FAIL }; bad "${n%%:*}" "${n#*: }" ;; esac
  done < "$T/bugrev"
  # No line at all is a failure only when ONLY left some case to run (so
  # ONLY=bugrev/shards, which names no case, is not one).
  if [ -n "$(SHARD= LIST=1 ONLY="${ONLY:-}" sh tests/bugrev/run.sh)" ]; then
    grep -q '^\(PASS\|FAIL\) ' "$T/bugrev" || bad bugrev "$(tail -n 2 "$T/bugrev" | tr '\n' ' ' | cut -c1-200)"
  fi
fi
took bugrev
# Its shards (the light CI gate, .github/workflows/light-gate.yml, runs
# several, split by tests/bugrev/weights.txt) are disjoint and together
# every case, for 2, 3, 4, 6 and the gate's own count of shards; every
# name in weights.txt is a case.
if [ -f tests/bugrev/run.sh ] && want bugrev/shards; then
  LIST=1 SHARD= ONLY= sh tests/bugrev/run.sh | sort > "$T/bsh.all"
  gn=$(sed -n 's|.*SHARD: .*}}/\([0-9]*\).*|\1|p' .github/workflows/light-gate.yml 2> /dev/null | head -n 1)
  case " 2 3 4 6 " in *" $gn "*) gn= ;; esac
  r=""
  for n in 2 3 4 6 $gn; do
    i=0; : > "$T/bsh.$n"
    while [ $i -lt $n ]; do i=$((i + 1)); LIST=1 SHARD=$i/$n ONLY= sh tests/bugrev/run.sh >> "$T/bsh.$n"; done
    sort "$T/bsh.$n" | cmp -s - "$T/bsh.all" || r="$r $n"
  done
  stw=$( [ -f tests/bugrev/weights.txt ] && awk '$1 !~ /^#/ && NF { print $1 }' tests/bugrev/weights.txt | while read -r w; do [ -f "tests/bugrev/$w.rev" ] || printf ' %s' "$w"; done)
  if [ -s "$T/bsh.all" ] && [ -z "$r" ] && [ -z "$stw" ]; then ok "bugrev/shards ($(wc -l < "$T/bsh.all") cases in 2, 3, 4, 6$([ -n "$gn" ] && echo " and $gn") shards)"
  elif [ -n "$stw" ]; then bad bugrev/shards "tests/bugrev/weights.txt names no case:$stw"
  else bad bugrev/shards "the shards of$r are not every case once"; fi
fi

# The bench harness's refusals (tests/harness/guards.sh, docs/BUGS.md's
# harness rows): a leader that roots inline, a verifier that is the
# producer's build or root engine, tx/s from a chain that did not verify
if want harness/guards; then
  sh tests/harness/guards.sh > "$T/guards" 2>&1 || :
  while IFS= read -r l; do
    case $l in "PASS "*) ok "${l#PASS }" ;; "FAIL "*) n=${l#FAIL }; bad "${n%%:*}" "${n#*: }" ;; esac
  done < "$T/guards"
  grep -q '^PASS ' "$T/guards" || bad harness/guards "$(tail -n 2 "$T/guards" | tr '
' ' ' | cut -c1-200)"
fi
took guards

# The tree's own files (scripts/lint-tree.sh): long docs end with their end
# line (a rewrite from a cut-off copy fails), no merge conflict markers
if want lint/tree; then
  if sh scripts/lint-tree.sh > "$T/lint_tree" 2>&1; then ok "lint/tree (doc ends, merge markers)"; else bad lint/tree "$(grep -v ': ok$' "$T/lint_tree" | head -3 | tr '\n' ' ' | cut -c1-300)"; fi
fi
# Memory bounds against configurations (tests/mem/run.sh, tl0c/mem.tl):
# xe in memory's bound at bloat10gf is over 24 GiB, at bloat1gf within it.
if [ -f tests/mem/run.sh ] && want mem; then
  TL0C="$TL0C" sh tests/mem/run.sh > "$T/mem" 2>&1
  while IFS= read -r l; do
    case $l in "PASS "*) ok "${l#PASS }" ;; "FAIL "*) n=${l#FAIL }; bad "${n%%:*}" "${n#*: }" ;; esac
  done < "$T/mem"
  grep -q '^\(PASS\|FAIL\) ' "$T/mem" || bad mem "$(tail -n 2 "$T/mem" | tr '\n' ' ' | cut -c1-200)"
fi
took mem
fi

# The model checker's cases (tests/conc/run.sh, docs/ARCHITECTURE.md
# "Concurrency: model checking the real code"): the shared-memory protocols'
# real code under every schedule up to each case's preemption bound, the
# planted bugs each must catch, and tests/conc/covered.txt (the futex
# functions the passing cases reach) current.
if grp conc && want conc; then
  cov=; [ -n "${ONLY:-}" ] || cov=1
  TL0C="$TL0C" COV=$cov CONC_ONLY="${ONLY:-}" sh tests/conc/run.sh > "$T/conc" 2>&1
  while IFS= read -r l; do
    case $l in "PASS "*) ok "${l#PASS }" ;; "FAIL "*) n=${l#FAIL }; bad "${n%%:*}" "${n#*: }" ;; esac
  done < "$T/conc"
  grep -q '^\(PASS\|FAIL\) ' "$T/conc" || bad conc "$(tail -n 2 "$T/conc" | tr '\n' ' ' | cut -c1-200)"
  took conc
fi

# tempoflare's host DST (tests/cf/run.sh, TEMPOFLARE.md "The ABI in detail"):
# src-tl/cf/abi.tl's constants against host/worker.js, the core alone and
# the DST checked by check0, 1000 seeds of the toy follower on the
# simulated Cloudflare host, replays, and its five canaries caught.
if [ -f tests/cf/run.sh ] && grp cf && want cf; then
  TL0C="$TL0C" sh tests/cf/run.sh > "$T/cf" 2>&1
  while IFS= read -r l; do
    case $l in "PASS "*) ok "cf: ${l#PASS }" ;; "FAIL "*) n=${l#FAIL }; bad "cf: ${n%%:*}" "${n#*: }" ;; esac
  done < "$T/cf"
  grep -q '^\(PASS\|FAIL\) ' "$T/cf" || bad cf "$(tail -n 2 "$T/cf" | tr '\n' ' ' | cut -c1-200)"
  took cf
fi

# HOOK: translation validation of gen0's modules (scripts/tv0.sh,
# src-tl/tv0.tl: every op of the node's modules and of every program gen0
# accepts against the tl0 interpreter's semantics, and the oracle's module
# mutants each refuted).
if [ -f scripts/tv0.sh ] && grp tv && want tv0; then
  if TL0C="$TL0C" JOBS="$BUILD_JOBS" sh scripts/tv0.sh > "$T/tv0" 2>&1; then
    ok "tv0 ($(grep '^tv0: [0-9]' "$T/tv0" | tail -n 1 | sed 's/^tv0: //; s/ translation-validated.*//'); $(tail -n 1 "$T/tv0"))"
  else
    bad tv0 "$(grep '^FAIL' "$T/tv0" | head -n 3 | tr '\n' ' ') $(tail -n 2 "$T/tv0" | tr '\n' ' ')"
  fi
  took tv0
fi
# HOOK: translation validation of tl0c's x86 (scripts/tvx.sh, src-tl/tvx:
# every function of the full, disk3 and xe validators against its source
# tokens, tests/tvx's expected results, jcc mutants of the disk3
# validator's code and planted tl0c miscompiles each refuted).
if [ -f scripts/tvx.sh ] && [ -f src-tl/tvx/tvx.files ] && grp tv && want tvx; then
  if TL0C="$TL0C" JOBS="$BUILD_JOBS" sh scripts/tvx.sh > "$T/tvx" 2>&1; then
    ok "tvx ($(grep '^tvx: [0-9]*/[0-9]* functions of the validators' "$T/tvx" | sed 's/^tvx: //; s/ functions of the validators validated/ validated/'); $(grep '^tvx mutants refuted' "$T/tvx" | sed 's/ (.*//'); $(tail -n 1 "$T/tvx"))"
  else
    bad tvx "$(grep '^FAIL' "$T/tvx" | head -n 3 | tr '\n' ' ') $(tail -n 2 "$T/tvx" | tr '\n' ' ')"
  fi
  took tvx
fi
# HOOK: equivalence of the fee-spend and SSTORE gas fast paths with their
# references (tests/eqx/run.sh, src-tl/tvx/eq.tl on the xe validator's
# input: hd_spend == xe_spend, hd_ftt_sg == np_sstore and == xe_sst_gas,
# and planted edits of each refuted).
if [ -f tests/eqx/run.sh ] && [ -f src-tl/tvx/eqx.files ] && grp tv && want eqx; then
  if TL0C="$TL0C" sh tests/eqx/run.sh > "$T/eqx" 2>&1; then
    ok "eqx ($(grep '^eqx: hd_spend == xe_spend ok' "$T/eqx" | sed 's/^eqx: //'); $(tail -n 1 "$T/eqx" | sed 's/^eqx: //'))"
  else
    bad eqx "$(grep 'FAIL\|SURVIVES\|does not' "$T/eqx" | head -n 3 | tr '\n' ' ') $(tail -n 2 "$T/eqx" | tr '\n' ' ')"
  fi
  took eqx
fi

# HOOK: the tl-ledger language tests (scripts/lang2-test.sh: tests/lang2
# against tests/golden-tl/lang2; FEES=1 adds the long fees programs).
if [ -f scripts/lang2-test.sh ] && grp lang2 && want lang2; then
  if TL0C="$TL0C" OUT="$T/lang2" bash scripts/lang2-test.sh > "$T/lang2.log" 2>&1; then ok "lang2 ($(tail -n 1 "$T/lang2.log"))"; else bad lang2 "$(grep FAIL "$T/lang2.log" | head -5 | tr '\n' ' ') $(tail -n 1 "$T/lang2.log")"; fi
  took lang2
fi

# tl-exec against the vendored GeneralStateTests subset (tests/evm/run.sh):
# every case must pass.
if [ -f tests/evm/run.sh ] && grp evm && want evm; then
  TL0C="$TL0C" JOBS=2 OUT="$T/evm" bash tests/evm/run.sh > "$T/evm.log" 2>&1
  tot=$(grep '^TOTAL' "$T/evm.log" | sed 's/ (details.*//')
  if echo "$tot" | awk '{ split($3, a, "/"); exit !(a[2] > 0 && a[1] == a[2] && NF == 4) }'; then ok "evm ($tot)"; else bad evm "${tot:-no TOTAL line}: $(grep -m3 '^FAIL' "$T/evm/cases.txt" 2>/dev/null | tr '\n' ' ')"; fi
  took evm
fi

# tl-exec's block importer against the vendored EEST blockchain tests subset
# (tests/evm/blocktest.sh smoke): every test passes and every mutant of its
# last block is rejected (or accepted, for the valid ones).
if [ -f tests/evm/blocktest.sh ] && grp evm && want evm-bc; then
  if TL0C="$TL0C" JOBS=2 OUT="$T/evm-bc" bash tests/evm/blocktest.sh smoke > "$T/evm-bc.log" 2>&1; then ok "evm-bc ($(grep '^EEST-BC TOTAL' "$T/evm-bc.log" | sed 's/^EEST-BC TOTAL //; s/ (details.*//'))"; else bad evm-bc "$(grep -m3 '^FAIL\|^BROKEN\|^no test' "$T/evm-bc.log" | tr '\n' ' ') $(grep '^EEST-BC TOTAL' "$T/evm-bc.log")"; fi
  took evm-bc
fi

# ev_run's fused pairs against unfused runs on random programs at every gas
# limit, and each planted mutant of them caught (tests/evm/fuse.sh).
if [ -f tests/evm/fuse.sh ] && grp evm && want evm-fuse; then
  if TL0C="$TL0C" sh tests/evm/fuse.sh > "$T/evm-fuse.log" 2>&1; then ok "evm-fuse ($(grep -c ': caught' "$T/evm-fuse.log") mutants caught, $(sed -n 's/^evm_fuse ok //p' "$T/evm-fuse.log"))"; else bad evm-fuse "$(grep -v ': caught' "$T/evm-fuse.log" | head -5 | tr '\n' ' ')"; fi
  took evm-fuse
fi

# The oracle's gate (tests/oracle/run.sh): every trace of tests/oracle
# replayed on interp.tl and on native code, the trace mutator and the
# planted bugs of tests/oracle/mutants.txt.
# Its shards (CI runs two) are disjoint and together the whole list, for
# 2 and 3 shards (LIST=1 prints a shard's checks without running them).
if [ -f tests/oracle/run.sh ] && grp oracle && want oracle/shards; then
  LIST=1 SHARD= ONLY= bash tests/oracle/run.sh | sort > "$T/osh.all"
  r=""
  for n in 2 3; do
    i=0; : > "$T/osh.$n"
    while [ $i -lt $n ]; do i=$((i + 1)); LIST=1 SHARD=$i/$n ONLY= bash tests/oracle/run.sh >> "$T/osh.$n"; done
    sort "$T/osh.$n" | cmp -s - "$T/osh.all" || r="$r $n"
  done
  if [ -s "$T/osh.all" ] && [ -z "$r" ]; then ok "oracle/shards ($(wc -l < "$T/osh.all") checks in 2 and 3 shards)"; else bad oracle/shards "the shards of$r are not the whole list once"; fi
  took oracle/shards
fi
# gen0's unit tests (tests/gen0/run.sh): persistent packed field cells run
# over a stub node, and the node declarations gen0 must reject.
if [ -f tests/gen0/run.sh ] && grp oracle && want gen0; then
  if TL0C="$TL0C" sh tests/gen0/run.sh > "$T/gen0" 2>&1; then ok "gen0 ($(grep -c '^PASS' "$T/gen0") checks)"; else bad gen0 "$(grep '^FAIL' "$T/gen0" | head -n 3)"; fi
  took gen0
fi
if [ -f tests/oracle/run.sh ] && grp oracle && want oracle; then
  if TL0C="$TL0C" bash tests/oracle/run.sh > "$T/oracle" 2>&1; then ok "oracle ($(grep -c '^PASS' "$T/oracle") checks${SHARD:+, shard $SHARD})"; else bad oracle "$(grep '^FAIL' "$T/oracle" | head -n 3)"; fi
  # tests/oracle/static.txt: the spec mutants a stated property rejects at
  # compile time must stay rejected (each that this run reached)
  s=""
  for m in $(grep -v '^#' tests/oracle/static.txt 2>/dev/null); do
    grep -q " $m[: ]" "$T/oracle" || continue
    grep -q "^SKIP mutant $m: the front end rejects" "$T/oracle" || s="$s $m"
  done
  if [ -z "$s" ]; then ok "oracle/static (spec mutants tlc check rejects)"; else bad oracle/static "tlc check accepts again:$s"; fi
  took oracle
fi

# The node's offline import checks over the pinned chain vectors
# (tests/node/run.sh; summaries must equal tests/node/expected.txt).
# SHARD=i/3 splits the node group into three jobs of about six minutes each,
# by the times CI reports (par alone takes about four).
nshard() {
  case $1 in
    node|ca|chan|check0|devnet|difffuzz|dkg|fin|ip_fmt_hex|utf8_step|keychain|mempool) echo 1 ;;
    adm_fast|adm_fast_diff|fee_floor|par|mixnet|mixnet_follow|paths|replaybox|rpc|rpc_call) echo 2 ;;
    *) echo 3 ;;
  esac
}
nwant() { case ${SHARD:-} in */3) [ "$(nshard "$1")" = "${SHARD%/*}" ] ;; *) true ;; esac; }

if [ -f tests/node/run.sh ] && grp node && want node && nwant node; then
  if TL0C="$TL0C" sh tests/node/run.sh tests/crypto/tlc.sh > "$T/node.log" 2>&1; then ok "node ($(tail -n 1 "$T/node.log"))"; else bad node "$(tail -n 3 "$T/node.log" | tr '\n' ' ')"; fi
  took node
fi

# The node's groups (tests/node/<group>/run.sh): chain vectors per area, a
# T15 devnet from genesis through the live follower (devnet), the
# TIP-20 precompile against the tl0 interpreter (pc), the DEX precompile
# against chain receipts (pc/dex), P-384 vectors (pc/p384.sh) and
# eth_call / eth_estimateGas, polling filters, the transaction pool and
# WebSocket subscriptions against the Rust node's answers (rpc_call,
# rpc_filter, rpc_pool, rpc_ws), a blast's keep-alive, pipelined batches
# over HTTP all taken into the pool (rpc_intake), a sender whose nonce
# the pool dropped shed whole under small caps (rpc_shed), the follower's
# snapshots, block files
# and chunks (snap), a state dump (plain, or tempo's hashed state with
# changeset preimages) to a follower snapshot (snapconv), and raw
# transactions sent to a validator's RPC built into its proposals
# (val_rpc); tlc check0 over the follower (stub and full state) and validator
# builds, which must report no violations (check0); the mainnet box
# scripts (scripts/node-replay/box-*.sh)
# replaying pinned blocks against a stand-in RPC (replaybox); soak.sh's
# fault scheduler on a virtual clock and fault.sh's connection matcher
# (mixnet); the validator mempool's hash tables against a scan (mempool);
# in-block parallel execution (TL_PAR) against the sequential import (par);
# random transaction streams built by the tl builder and imported
# sequentially and under TL_PAR (difffuzz: 6 seeds, 48 with TL_HEAVY=1);
# the RPC pool's admission fast path against full validation, every
# verdict, message and pooled entry with it on and off (adm_fast), and
# transaction by transaction against the full path under T11..T15 with
# generated adversarial transactions and canaries (adm_fast_diff); T14's
# beneficiary rule: the follower checks every block of the T15 devnet and
# refuses a wrong beneficiary or an unregistered proposer, and each
# proposer path (the default propose, the selector and sealer, xe's kernel
# and xe's pipeline) seals its ValidatorConfigV2 fee recipient (benef); the built-in fork schedules equal Rust's pinned chainspecs (fork_schedule);
# the validator (full, xe and disk3 builds) refuses crafted bodies: a
# transactions or withdrawals root that differs from its header's, any
# withdrawal, and a transactions root that cannot be computed (body_roots).
for g in abi_boundary adm_fast benef body_roots ca chan check0 devnet difffuzz dkg fee fee_floor fetch_blocks fetch_live fetch_witness fin fork_schedule ip_fmt_hex utf8_step keychain launcher load_offer loadgen_accounting mempool keyed mixnet mixnet_follow par parx_recovery paths replaybox rpc rpc_call rpc_filter rpc_front rpc_intake rpc_line_ready rpc_pool rpc_shed rpc_ws rpc_tx senders sig_normalize_v snap snapconv state state_full val_rpc witness_fix pc pc/dex pc/p384 pcvec; do
  case $g in
    fetch_blocks) set -- sh tests/node/fetch_blocks/run.sh --compiler "$TL0C" --out "$T/fetch-blocks" --phase all ;;
    fetch_live) set -- sh tests/node/fetch_live/run.sh "$TL0C" ;;
    fetch_witness) set -- sh tests/node/fetch_witness/run.sh --compiler "$TL0C" --out "$T/fetch-witness" --phase all ;;
    witness_fix) set -- sh tests/node/witness_fix/run.sh "$TL0C" ;;
    launcher) set -- sh tests/node/launcher/run.sh "$TL0C" ;;
    mixnet_follow) set -- sh tests/node/mixnet_follow/run.sh "$TL0C" ;;
    ip_fmt_hex) set -- sh tests/node/ip_fmt_hex/run.sh "$TL0C" ;;
    utf8_step) set -- sh tests/node/utf8_step/run.sh "$TL0C" ;;
    parx_recovery) set -- sh tests/node/parx_recovery/run.sh "$TL0C" "$T/parx-recovery" ;;
    pcvec) set -- sh tests/node/pcvec/run.sh "$TL0C" ;;
    pc) set -- env TLC="$ROOT/tests/crypto/tlc.sh" sh tests/node/pc/run.sh ;;
    pc/p384) set -- sh tests/node/pc/p384.sh "$ROOT/tests/crypto/tlc.sh" ;;
    *) set -- sh "tests/node/$g/run.sh" "$ROOT/tests/crypto/tlc.sh" ;;
  esac
  case $g in state_full|fee) gg=$g ;; *) gg=node ;; esac
  [ -d "tests/node/${g%/p384}" ] && grp $gg && want "node/$g" || continue
  [ "$gg" != node ] || nwant "$g" || continue
  l="$T/node_$(echo "$g" | tr / _).log"
  if TL0C="$TL0C" "$@" > "$l" 2>&1; then ok "node/$g ($(tail -n 1 "$l"))"; else bad "node/$g" "$(tail -n 3 "$l" | tr '\n' ' ')"; fi
  took "node/$g"
done
# The admission fast path against the full path per transaction under
# T11..T15 (adm_fast_diff, the node group's shard 2 with adm_fast).
if [ -d tests/node/adm_fast_diff ] && grp node && want node/adm_fast_diff && nwant adm_fast_diff; then
  l="$T/node_adm_fast_diff.log"
  if TL0C="$TL0C" sh tests/node/adm_fast_diff/run.sh "$ROOT/tests/crypto/tlc.sh" > "$l" 2>&1; then ok "node/adm_fast_diff ($(tail -n 1 "$l"))"; else bad node/adm_fast_diff "$(tail -n 3 "$l" | tr '\n' ' ')"; fi
  took node/adm_fast_diff
fi

# The recovery worker's bounded classification (tests/node/enc_bnd/run.sh,
# node/enc_bnd.tl) against main's general paths, byte for byte, on random
# and adversarial transactions under every fork, and its canaries. In the
# node group.
if [ -f tests/node/enc_bnd/run.sh ] && grp node && want node/enc_bnd && nwant enc_bnd && command -v python3 > /dev/null; then
  if TL0C="$TL0C" sh tests/node/enc_bnd/run.sh "$ROOT/tests/crypto/tlc.sh" > "$T/node_enc_bnd.log" 2>&1; then ok "node/enc_bnd ($(head -n 1 "$T/node_enc_bnd.log" | cut -c 10-120))"; else bad node/enc_bnd "$(tail -n 3 "$T/node_enc_bnd.log" | tr '\n' ' ')"; fi
  took node/enc_bnd
fi

# tl-store (tests/store/run.sh, built by the seed through tests/store/tlc,
# no cargo): the trie, RLP and genesis vectors, the recorded alloy-trie
# roots, the trie and state DSTs, datadir v2 and disk3's checks, with
# their canaries and mutants.
if [ -f tests/store/run.sh ] && grp store && want store; then
  if TL0C="$TL0C" ORACLE=off JOBS=2 SHARD="${SHARD:-}" sh tests/store/run.sh > "$T/store" 2>&1; then
    ok "store ($(grep -c -E ' ok| caught|: ok$|ok$' "$T/store") checks${SHARD:+, shard $SHARD})"
  else
    bad store "$(grep -E 'FAIL|crashed' "$T/store" | head -n 3 | tr '\n' ' ')"
  fi
  took store
fi

# xe's admission (tests/xe/adm.sh): canaries of its property test (each
# mutant of src-tl/xe/xe_adm.tl must fail src-tl/drivers/xe_adm_test.tl,
# whose own runs are src-tl/tests/xe_adm.run) and the bench driver.
if [ -f tests/xe/adm.sh ] && grp xe && want xe_adm; then
  if TL0C="$TL0C" sh tests/xe/adm.sh > "$T/xe_adm.log" 2>&1; then ok "xe_adm ($(grep -c ' caught\|^bench ok' "$T/xe_adm.log") checks)"; else bad xe_adm "$(grep FAIL "$T/xe_adm.log" | head -n 3 | tr '\n' ' ')"; fi
  took xe_adm
fi

# Every crypto suite (tests/crypto/run.sh): the suites beyond the frozen
# vectors of src-tl/tests/crypto_*.tl (ctlint and ctx86, the ChaCha20 JIT,
# x86_crypto.tl and x86_jit.tl against GNU as and tl0 (tests/crypto/x86),
# the secp256k1 checks, the WebAuthn fuzz corpus, the EIP-2537 gzipped MSM
# sets, the BLS bench build) and the globals clash check.
if [ -f tests/crypto/run.sh ] && grp core && want crypto; then
  if sh tests/crypto/run.sh "$ROOT/tests/crypto/tlc.sh" > "$T/crypto.log" 2>&1; then ok "crypto"; else bad crypto "$(grep -E 'FAIL|error|rejected|stale' "$T/crypto.log" | head -n 3 | tr '\n' ' ')"; fi
  took crypto
fi

# The full-state validator offline (tests/node/val_full/run.sh): usage exit,
# catch-up over 200 pinned devnet blocks, its canaries, propose_match and the
# builder over the t15 and mixed devnet runs.
if [ -f tests/node/val_full/run.sh ] && grp val_full && want val_full; then
  if TL0C="$TL0C" sh tests/node/val_full/run.sh "$TL0C" > "$T/val_full.log" 2>&1; then ok "val_full"; else bad val_full "$(tail -n 3 "$T/val_full.log" | tr '\n' ' ')"; fi
  took val_full
fi

# The split full validator's RPC with r3's roots (tests/node/spv_rpc/run.sh:
# tests/node/pipe_devnet, TL_FULL_R3=1): a proof and calls at an older block
# answered (unavailable in the mempool process, which cannot take r3's
# roots, instead of halting it), eth_blockNumber within a second after
# them, and the node stopping when its mempool process dies.
if [ -f tests/node/spv_rpc/run.sh ] && grp val_full && want spv_rpc && command -v python3 > /dev/null; then
  if bash tests/node/spv_rpc/run.sh > "$T/spv_rpc.log" 2>&1; then ok "spv_rpc ($(grep -c '^spv_rpc: ok ' "$T/spv_rpc.log") checks)"; else bad spv_rpc "$(grep FAIL "$T/spv_rpc.log" | head -n 3 | tr '
' ' ')"; fi
  took spv_rpc
fi

# In-block parallel execution (tests/node/par/run.sh): TL_PAR=2 and 3 import
# the mixed devnet run with the same blk lines as the sequential import, the
# unchecked canary breaks the chain, and tests/node/run.sh passes under TL_PAR.
if [ -f tests/node/par/run.sh ] && grp val_full && want par; then
  if TL0C="$TL0C" sh tests/node/par/run.sh "$TL0C" > "$T/par.log" 2>&1; then ok "par"; else bad par "$(tail -n 3 "$T/par.log" | tr '\n' ' ')"; fi
  took par
fi

# The offline block builder bench (tests/node/build_bench/run.sh): 1,800
# pre-signed transfers built into blocks with a sender recovery worker, and
# the built chain imported by the full-state validator, every root checked.
if [ -f tests/node/build_bench/run.sh ] && grp val_full && want build_bench; then
  if sh tests/node/build_bench/run.sh "$TL0C" > "$T/build_bench.log" 2>&1; then
    ok "build_bench"
  else
    # Assertions accumulate across scenarios: the tail can hide the failure.
    cat "$T/build_bench.log"
    bad build_bench "complete scenario log above"
  fi
  took build_bench
fi

# The handler's fast lanes (tests/node/ft/run.sh): blocks the lanes build
# imported by an HD_FT=0 validator (the generic path) with every root
# checked, and difffuzz with an HD_FT=0 follower beside the lanes' own.
if [ -f tests/node/ft/run.sh ] && grp val_full && want ft; then
  if sh tests/node/ft/run.sh "$TL0C" > "$T/ft.log" 2>&1; then ok "ft ($(tail -n 1 "$T/ft.log"))"; else bad ft "$(tail -n 3 "$T/ft.log" | tr '\n' ' ')"; fi
  took ft
fi

# xe over disk3 (docs/engine/state_iface.md section 7): a lone STATE_FILES=xe
# XE_COLD=disk3 validator on a datadir v2 (tests/node/pipe_devnet with
# VAL_STATE=xe_d3, steps 1 and 2): every transfer included through xe's
# pipeline, its chain imported by the full node with every root checked,
# and xe's kernel ran; with TL_XE=1, then on load.sh's fork schedule (T15=1:
# T14 and T15 at genesis) with TL_XE=3's hot segment, whose blocks and
# transactions over its RPC must be the same JSON as REF's (RPC_CMP=1,
# tests/node/pipe_devnet/rpc_cmp.sh: from and feePayer of the hot and the
# general segment's transactions included). Then the bundle's default
# (scripts/harness/tempo: TL_XE=3 TL_XE_SRC=0 TL_V3_PF=4) with every answer
# disk3's nonce-ring tables give x3's ring and seen reads checked against
# the store (TL_D3H_CHECK=1, exit 75 on a difference): the tables are built
# from the store at open, so they hold the ring only after step 4's restart
# (a small record table, TL_V3_RT_MIB=32, prints their counters at each
# sync), whose run must show answers.
if [ -f tests/node/pipe_devnet/run.sh ] && grp xe && want xe_d3 && command -v python3 > /dev/null; then
  xd=0
  VAL_STATE=xe_d3 STEPS="1 2" bash tests/node/pipe_devnet/run.sh > "$T/xe_d3.log" 2>&1 || xd=1
  T15=1 VAL_STATE=xe_d3 VAL_ENV=TL_XE=3 RPC_CMP=1 STEPS="1 2" bash tests/node/pipe_devnet/run.sh > "$T/xe_d3_t15.log" 2>&1 || xd=1
  rm -rf "$T/xe_d3h"
  KEEP=1 W="$T/xe_d3h" VAL_STATE=xe_d3 VAL_ENV="TL_XE=3 TL_XE_SRC=0 TL_V3_PF=4 TL_D3H_CHECK=1 TL_V3_RT_MIB=32 TL_D3H_WAIT=1" STEPS="1 2 4" bash tests/node/pipe_devnet/run.sh > "$T/xe_d3h.log" 2>&1 || xd=1
  # the restarted validator's last counters: its ring, seen and absent answers
  ha=$(grep -h 'answers ring/seen/absent' "$T/xe_d3h/kill.out" 2> /dev/null | tail -n 1 | sed -n 's|.*answers ring/seen/absent \([0-9]*\) \([0-9]*\) \([0-9]*\).*|\1 \2 \3|p')
  if [ -z "$ha" ] || [ "$ha" = "0 0 0" ]; then xd=1; echo "FAIL xe_d3h: no nonce-ring answers checked after the restart (${ha:-none})" >> "$T/xe_d3h.log"; fi
  if [ $xd = 0 ]; then ok "xe_d3 ($(cat "$T/xe_d3.log" "$T/xe_d3_t15.log" "$T/xe_d3h.log" | grep -c '^ok ') checks; nonce-ring answers checked, ring/seen/absent $ha)"; else bad xe_d3 "$(grep -h FAIL "$T/xe_d3.log" "$T/xe_d3_t15.log" "$T/xe_d3h.log" | head -n 3 | tr '\n' ' ')"; fi
  rm -rf "$T/xe_d3h"
  took xe_d3
fi

# TL_XE=3 on the in-memory xe validator with xe's intake (TL_XE_SRC=1), its
# RPC against REF's (tests/node/pipe_devnet VAL_STATE=xe RPC_CMP=1, steps 1
# and 2): every block with transactions, its receipts and each transaction
# and receipt by hash the same JSON as REF's, which replayed its block store
# with every root checked (the hot segment's from and feePayer included).
if [ -f tests/node/pipe_devnet/run.sh ] && grp xe && want xe_rpc && command -v python3 > /dev/null; then
  if VAL_STATE=xe VAL_ENV="TL_XE=3 TL_XE_SRC=1" RPC_CMP=1 STEPS="1 2" bash tests/node/pipe_devnet/run.sh > "$T/xe_rpc.log" 2>&1; then ok "xe_rpc ($(grep -c '^ok ' "$T/xe_rpc.log") checks)"
  else bad xe_rpc "$(grep FAIL "$T/xe_rpc.log" | head -n 3 | tr '\n' ' ' | cut -c1-300)"; fi
  took xe_rpc
fi

# TL_XE=4 (src-tl/xe/xe_x4.tl: the forked sealer Z) at the scoreboard's node
# arguments (scripts/engine/xe_box.sh run: r3 roots, 4 workers, 8 RPC
# workers) on the in-memory xe validator built with FULL_R3=1
# (tests/node/pipe_devnet VAL_STATE=xe_r3, steps 1 and 2; the v0 feed, so
# hot segments): every transfer included, Z sealed blocks, the chain
# imported by REF with every root checked. Z died on its first general
# receipt with a log when L had mapped node/import.tl's bloom cache before
# Z's fork (L halts, exit 91).
if [ -f tests/node/pipe_devnet/run.sh ] && grp xe && want xe_x4 && command -v python3 > /dev/null; then
  if VAL_STATE=xe_r3 VAL_ENV="TL_XE=4 TL_RPCW=8 TL_FULL_R3=1 TL_FULL_R3_W=4 TL_PAR=0 TL_WARM_BUILD=0 TL_BS_W=1" STEPS="1 2" bash tests/node/pipe_devnet/run.sh > "$T/xe_x4.log" 2>&1; then ok "xe_x4 ($(grep -c '^ok ' "$T/xe_x4.log") checks)"
  else bad xe_x4 "$(grep FAIL "$T/xe_x4.log" | head -n 3 | tr '\n' ' ' | cut -c1-300)"; fi
  took xe_x4
fi

# The xe kernel in the offline builder (tests/node/xe_m1/run.sh): with
# TL_XE=1 the builder prints the same chain byte for byte on eight inputs
# (TXG, expiring, a mix with handoffs, all and 55% transferWithMemo, and
# three on a ring that has come round: evictions, the wrap, a full ring),
# the shadow mode agrees per transaction, an HD_FT=0 validator imports the
# xe chain, and the canaries break the comparison.
if [ -f tests/node/xe_m1/run.sh ] && grp val_full && want xe_m1; then
  if sh tests/node/xe_m1/run.sh "$TL0C" > "$T/xe_m1.log" 2>&1; then ok "xe_m1 ($(tail -n 1 "$T/xe_m1.log"))"; else bad xe_m1 "$(tail -n 3 "$T/xe_m1.log" | tr '\n' ' ')"; fi
  took xe_m1
fi

# The fast lanes' execution budget (tests/node/ft_budget/run.sh): the
# offline builder's instructions:u a transaction in execution, roots apart,
# on the expiring and TXG=1 inputs, at most budget.txt's (skips without a
# perf counter).
if [ -f tests/node/ft_budget/run.sh ] && grp val_full && want ft_budget; then
  if sh tests/node/ft_budget/run.sh "$TL0C" > "$T/ft_budget.log" 2>&1; then ok "ft_budget ($(tail -n 3 "$T/ft_budget.log" | head -n 2 | tr '\n' ' '))"; else bad ft_budget "$(tail -n 3 "$T/ft_budget.log" | tr '\n' ' ')"; fi
  took ft_budget
fi

# The pipelined propose on the in-memory node (tests/node/pipe/run.sh,
# node/pipe.tl with node/pipe_st_full.tl): the offline builder with
# PIPE_PROPOSE=1 TL_PIPE=1 builds the same chain byte for byte as without
# it (plain, BLOCKHASH re-execution, store refusals, dropped decoys), each
# pipelined chain imported by the default full validator, every root checked.
if [ -f tests/node/pipe/run.sh ] && grp val_full && want pipe; then
  if sh tests/node/pipe/run.sh "$TL0C" > "$T/pipe.log" 2>&1; then ok "pipe"; else cat "$T/pipe.log"; bad pipe "complete scenario log above"; fi
  took pipe
fi

# xe's block pipeline v0 on the in-memory node (tests/node/xe_pipe/run.sh,
# src-tl/xe/xe_pipe.tl): the offline builder built STATE_FILES=xe builds
# the same chain byte for byte as the default node where the selection is
# arrival order (plain, arrivals block by block, txgen's 0x76 shape, dropped
# decoys, extra data), and every xe chain, a mixed load's too, is imported
# by the default full validator, every root checked. In the xe group and
# val_full.
if [ -f tests/node/xe_pipe/run.sh ] && { grp xe || grp val_full; } && want xe_pipe; then
  if sh tests/node/xe_pipe/run.sh "$TL0C" > "$T/xe_pipe.log" 2>&1; then ok "xe_pipe"; else cat "$T/xe_pipe.log"; bad xe_pipe "complete scenario log above"; fi
  took xe_pipe
fi

# TL_XE=3 on xe's pipeline (tests/node/xe_x3/run.sh, src-tl/xe/xe_x3.tl):
# the leader runs each block's leading hot segment on the xe kernel over the
# selection's records, its arenas a cache of the node state across blocks;
# the offline builder prints the same chain byte for byte with TL_XE unset
# and TL_XE=3 (txgen's shape, a mix of general and hot transactions with
# retried blocks, transferWithMemo, decoys that drop the cache, a gas cut
# inside the hot segment), the full validator imports each TL_XE=3 chain,
# and the canaries (the general segment's invalidation skipped, a balance
# one higher) change the mix's chain. In the xe group and val_full.
if [ -f tests/node/xe_x3/run.sh ] && { grp xe || grp val_full; } && want xe_x3; then
  if sh tests/node/xe_x3/run.sh "$TL0C" > "$T/xe_x3.log" 2>&1; then ok "xe_x3 ($(tail -n 1 "$T/xe_x3.log"))"; else cat "$T/xe_x3.log"; bad xe_x3 "complete scenario log above"; fi
  took xe_x3
fi

# The pipelined node's per-block stage budgets (tests/node/pipe_budget/run.sh,
# scripts/engine/budget.py, docs/engine/budgets.md): every @budget on
# node/pipe.tl's stage functions parses and sits on its function, the
# stages' targets sum to at most 10 us/tx, trimmed bench-box lines are within
# every ratchet, and canaries over a ratchet fail (python3 only, ~1 s).
if [ -f tests/node/pipe_budget/run.sh ] && grp val_full && want pipe_budget; then
  if sh tests/node/pipe_budget/run.sh > "$T/pipe_budget.log" 2>&1; then ok "pipe_budget ($(tail -n 1 "$T/pipe_budget.log"))"; else cat "$T/pipe_budget.log"; bad pipe_budget "complete log above"; fi
  took pipe_budget
fi

# The synthetic replay chain (tests/node/synth/run.sh): scripts/node-replay/
# synth.sh's payments mix at 6 blocks of 1,000 transactions, replayed from
# its snapshot of block 0 with every root checked, and built twice the same.
if [ -f tests/node/synth/run.sh ] && grp val_full && want synth; then
  if sh tests/node/synth/run.sh "$TL0C" > "$T/synth.log" 2>&1; then ok "synth"; else bad synth "$(tail -n 3 "$T/synth.log" | tr '\n' ' ')"; fi
  took synth
fi

# HOOK: the Lean semantics of tl0 against tl0c's native code
# (scripts/lean-diff.sh, lean/README.md): 200 random core programs and
# mutants, no divergence. Only when GROUP names lean: it needs a Lean
# toolchain (elan), which CI does not install; no network at test time.
if [ -f scripts/lean-diff.sh ] && case ",${GROUP:-}," in *,lean,*) true ;; *) false ;; esac && want lean; then
  if TL0C="$TL0C" sh scripts/lean-diff.sh 200 1 "$T/lean" > "$T/lean.log" 2>&1; then
    ok "lean ($(grep '^grammar: ' "$T/lean.log" | sed 's/^grammar: //; s/,.*//'))"
  else
    bad lean "$(grep -E '^DIVERGE|^grammar|^mutants|lean-diff' "$T/lean.log" | head -n 4 | tr '\n' ' ')"
  fi
  took lean
fi

# A network of tempolang validators only (tests/node/tlnet/run.sh): 5 of 7
# from genesis on loopback stall with 4 and resume when the fifth comes
# back, then a reshare adds a sixth and removes one of the five. Then
# tests/node/tlnet/rpc.sh on the same validator: transactions sent over
# JSON-RPC, gossiped between the five and included by another's proposal,
# tests/node/tlnet/p2p.sh: a follower synced from their devp2p alone, and
# tests/node/tlnet/es_fault.sh: early seed partials under faults,
# tests/node/tlnet/pipe_spec.sh: the pipelined build among the five keeps
# its speculative builds, and tests/node/tlnet/bp.sh: block parts on
# channel 6 (TL_BP=2) hit and match every block they precede.
if [ -f tests/node/tlnet/run.sh ] && case ",${GROUP:-}," in *,tlnet,*) true ;; *) false ;; esac && want tlnet; then
  if sh scripts/node-devnet/build-validator.sh "$TL0C" "$T/tlnet_val" > "$T/tlnet_build.log" 2>&1; then
    if TLNET_BIN=$T/tlnet_val sh tests/node/tlnet/run.sh "$TL0C" > "$T/tlnet.log" 2>&1; then ok "tlnet ($(grep -c ': ok$\|of 5$' "$T/tlnet.log") checks)"; else bad tlnet "$(grep FAIL "$T/tlnet.log" | head -n 3 | tr '\n' ' ')"; fi
    took tlnet
    if TLNET_BIN=$T/tlnet_val sh tests/node/tlnet/rpc.sh "$TL0C" > "$T/tlnet_rpc.log" 2>&1; then ok "tlnet_rpc ($(grep -c ': ok$' "$T/tlnet_rpc.log") checks; $(grep '^latency:' "$T/tlnet_rpc.log" | cut -c10-))"; else bad tlnet_rpc "$(grep FAIL "$T/tlnet_rpc.log" | head -n 3 | tr '\n' ' ')"; fi
    took tlnet_rpc
    # tests/node/tlnet/p2p.sh: the follower syncs from the five over devp2p
    # alone (eth/68 blocks, tempo/1 certificates), every block checked
    if TLNET_BIN=$T/tlnet_val sh tests/node/tlnet/p2p.sh "$TL0C" > "$T/tlnet_p2p.log" 2>&1; then ok "tlnet_p2p ($(grep -c ': ok$' "$T/tlnet_p2p.log") checks; $(grep '^sync:' "$T/tlnet_p2p.log" | cut -c7-))"; else bad tlnet_p2p "$(grep FAIL "$T/tlnet_p2p.log" | head -n 3 | tr '\n' ' ')"; fi
    took tlnet_p2p
    # tests/node/tlnet/es_fault.sh: one of the five sends early seed
    # partials that are missing, bad, no point, of another epoch or
    # duplicated; the five finalize and agree, the others recover seeds
    if TLNET_BIN=$T/tlnet_val sh tests/node/tlnet/es_fault.sh "$TL0C" > "$T/tlnet_es.log" 2>&1; then ok "tlnet_es_fault ($(grep -c ': ok$' "$T/tlnet_es.log") checks)"; else bad tlnet_es_fault "$(grep FAIL "$T/tlnet_es.log" | head -n 3 | tr '
' ' ')"; fi
    took tlnet_es_fault
    # tests/node/tlnet/pipe_spec.sh: the pipelined build (PIPE_PROPOSE=1,
    # TL_PIPE=1) among the five, fed transfers: the pipeline idles and they
    # keep main's speculative builds (spec built/used and forks above 0)
    if PIPE_PROPOSE=1 sh scripts/node-devnet/build-validator.sh "$TL0C" "$T/tlnet_pipe" > "$T/tlnet_pipe_build.log" 2>&1; then
      if TLNET_BIN=$T/tlnet_pipe sh tests/node/tlnet/pipe_spec.sh "$TL0C" > "$T/tlnet_pipe.log" 2>&1; then ok "tlnet_pipe_spec ($(grep -c ': ok$' "$T/tlnet_pipe.log") checks; $(grep -o 'spec built/used [0-9]*/[0-9]*, spec forks [0-9]*' "$T/tlnet_pipe.log"))"; else bad tlnet_pipe_spec "$(grep FAIL "$T/tlnet_pipe.log" | head -n 3 | tr '\n' ' ')"; fi
    else
      bad tlnet_pipe_spec "pipelined validator build: $(tail -n 3 "$T/tlnet_pipe_build.log" | tr '\n' ' ')"
    fi
    took tlnet_pipe_spec
    # tests/node/tlnet/verify_net.sh: the five on the disk3 validator with
    # TL_PAR workers (TL_PAR=4), gossip on, each fed its own key: they
    # agree, include every transfer, verify every proposal, and disk3 forks
    # no TL_PAR verify worker (bugrev/d3_vpx_churn); prints the split of a
    # peer block's arrival to verdict
    if VAL_STATE=disk3 sh tests/node/tlnet/verify_net.sh "$TL0C" > "$T/tlnet_vfy.log" 2>&1; then ok "tlnet_verify_net ($(grep -c ': ok$' "$T/tlnet_vfy.log") checks;$(grep -o ' verify (mean.*' "$T/tlnet_vfy.log"))"; else bad tlnet_verify_net "$(grep FAIL "$T/tlnet_vfy.log" | head -n 3 | tr '\n' ' ')"; fi
    took tlnet_verify_net
    # tests/node/tlnet/bp.sh: block parts (TL_BP=1, "I 1") among the five:
    # each proposal built now sends its parts on channel 6 as it executes
    # (node/pr_bp.tl), and every block they preceded is a hit whose
    # transactions, env and digest match (node/val_glue.tl vg_bp_*,
    # net/bparts.tl); tlnet_bp_cut again with TL_BP_CUT=1: streams cut as a
    # retry round cuts them (aborted, or aborted and opened again), every
    # block still verified
    if TLNET_BIN=$T/tlnet_val sh tests/node/tlnet/bp.sh "$TL0C" > "$T/tlnet_bp.log" 2>&1; then ok "tlnet_bp ($(grep -c ': ok$' "$T/tlnet_bp.log") checks; $(grep -o 'hits [0-9]* (misses [0-9]*), matches [0-9]*, mismatches [0-9]*' "$T/tlnet_bp.log"); $(grep -o 'mean p0_us [0-9]* > fin_us [0-9]*' "$T/tlnet_bp.log"))"; else bad tlnet_bp "$(grep FAIL "$T/tlnet_bp.log" | head -n 3 | tr '\n' ' ')"; fi
    took tlnet_bp
    if CUT=1 TLNET_BIN=$T/tlnet_val sh tests/node/tlnet/bp.sh "$TL0C" > "$T/tlnet_bp_cut.log" 2>&1; then ok "tlnet_bp_cut ($(grep -c ': ok$' "$T/tlnet_bp_cut.log") checks; $(grep -o 'cut streams [0-9]* aborted on the wire (peer aborts [0-9]*; [0-9]* left aborted)' "$T/tlnet_bp_cut.log"))"; else bad tlnet_bp_cut "$(grep FAIL "$T/tlnet_bp_cut.log" | head -n 3 | tr '\n' ' ')"; fi
    took tlnet_bp_cut
    # tlnet_bp_spec: the speculative builds in the validator's process (SPEC=1,
    # as disk3 builds them) stream their parts too, and with TL_BP_SPDROP=2
    # every second one is not proposed: its stream aborted after its final
    # part, the view's block built again and verified (node/pr_bp.tl
    # pb_sp_*); tlnet_bp_drop the same with the forked child's builds (the
    # default here: pb_fx_*)
    if SPEC=1 SPDROP=2 TLNET_BIN=$T/tlnet_val sh tests/node/tlnet/bp.sh "$TL0C" > "$T/tlnet_bp_spec.log" 2>&1; then ok "tlnet_bp_spec ($(grep -c ': ok$' "$T/tlnet_bp_spec.log") checks; $(grep -o 'speculative streams: [^:]*' "$T/tlnet_bp_spec.log" | cut -c22-))"; else bad tlnet_bp_spec "$(grep FAIL "$T/tlnet_bp_spec.log" | head -n 3 | tr '\n' ' ')"; fi
    took tlnet_bp_spec
    if SPDROP=2 TLNET_BIN=$T/tlnet_val sh tests/node/tlnet/bp.sh "$TL0C" > "$T/tlnet_bp_drop.log" 2>&1; then ok "tlnet_bp_drop ($(grep -c ': ok$' "$T/tlnet_bp_drop.log") checks; $(grep -o 'speculative streams: [^:]*' "$T/tlnet_bp_drop.log" | cut -c22-))"; else bad tlnet_bp_drop "$(grep FAIL "$T/tlnet_bp_drop.log" | head -n 3 | tr '\n' ' ')"; fi
    took tlnet_bp_drop
  else
    bad tlnet "validator build: $(tail -n 3 "$T/tlnet_build.log" | tr '\n' ' ')"
  fi
fi

# A state-bloat dump loaded into the genesis state (tests/node/bloat/run.sh,
# node input "F <path>"): five validators finalize on alloc + dump with
# tempo's block 0, one with another dump cannot join their quorum, and bad
# dumps stop the validator. With tlnet (its ports, ~1 minute), or alone.
if [ -f tests/node/bloat/run.sh ] && case ",${GROUP:-}," in *,tlnet,*|*,bloat,*) true ;; *) false ;; esac && want bloat; then
  if [ -x "$T/tlnet_val" ] || sh scripts/node-devnet/build-validator.sh "$TL0C" "$T/tlnet_val" > "$T/bloat_build.log" 2>&1; then
    if BLOAT_BIN=$T/tlnet_val sh tests/node/bloat/run.sh "$TL0C" > "$T/bloat.log" 2>&1; then ok "bloat ($(grep -c ': ok$\|of 5$' "$T/bloat.log") checks)"; else bad bloat "$(grep FAIL "$T/bloat.log" | head -n 3 | tr '\n' ' ')"; fi
    took bloat
  else
    bad bloat "validator build: $(tail -n 3 "$T/bloat_build.log" | tr '\n' ' ')"
  fi
fi

# Transactions sent only to a tempolang validator's RPC land in its blocks
# on a devnet of five tempo v1.18.3 validators (tests/node/rpconly/run.sh,
# scripts/mixnet/rpc-only.sh); it downloads the tempo release, so it runs
# only when named, or with tlnet (CI's tlnet job runs both).
if [ -f tests/node/rpconly/run.sh ] && case ",${GROUP:-}," in *,rpconly,*|*,tlnet,*) true ;; *) false ;; esac && want rpconly; then
  if sh tests/node/rpconly/run.sh "$TL0C" > "$T/rpconly.log" 2>&1; then ok "rpconly ($(grep '^rpc-only sent' "$T/rpconly.log"))"; else bad rpconly "$(tail -n 4 "$T/rpconly.log" | tr '\n' ' ')"; fi
  took rpconly
fi

# Catch-up over the resolver (tests/node/sync_bench/run.sh): the node at
# genesis fetches the 200 blocks from 4 loopback tl peers by the parent walk
# and by the Finalized window, then with one peer serving corrupt
# finalizations.
if [ -f tests/node/sync_bench/run.sh ] && grp sync_bench && want sync_bench; then
  if sh tests/node/sync_bench/run.sh "$TL0C" > "$T/sync_bench.log" 2>&1; then ok "sync_bench ($(grep -c '^sync_bench mode' "$T/sync_bench.log") runs)"; else bad sync_bench "$(tail -n 3 "$T/sync_bench.log" | tr '\n' ' ')"; fi
  took sync_bench
fi

# The live follower's finality through a descendant's certificate
# (tests/node/fin/follow.sh): pinned devnet and presto streams with heights
# lacking their own certificate, and its canaries.
if [ -f tests/node/fin/follow.sh ] && grp fin_follow && want fin_follow; then
  if TL0C="$TL0C" BIN= sh tests/node/fin/follow.sh tests/crypto/tlc.sh > "$T/fin_follow.log" 2>&1; then ok "fin_follow"; else bad fin_follow "$(tail -n 3 "$T/fin_follow.log" | tr '\n' ' ')"; fi
  took fin_follow
fi

# The disk node against STATE_FILES=full on the same state: the datadir v2
# node (tests/node/state_disk3/run.sh, STATE_FILES=disk3; disk2 is
# retired): every root and commit of the overlay workload alike, restarts;
# needs bash and python3.
if [ -f tests/node/state_disk3/run.sh ] && grp disk && want state_disk && command -v python3 > /dev/null; then
  if bash tests/node/state_disk3/run.sh 2 300 > "$T/state_disk3.log" 2>&1; then ok "state_disk3 ($(tail -n 1 "$T/state_disk3.log"))"; else bad state_disk3 "$(grep FAIL "$T/state_disk3.log" | head -n 3 | tr '\n' ' ')"; fi
  took disk
fi

# disk3 as xe's cold tier against STATE_FILES=full (tests/node/state_disk3/xe.sh:
# drivers/node_state_xe.tl's write-set blocks, fork switches, commits through
# the stager and key hand-backs, every root and commit alike; canaries).
if [ -f tests/node/state_disk3/xe.sh ] && grp disk && want state_disk3_xe && command -v python3 > /dev/null; then
  if bash tests/node/state_disk3/xe.sh 2 300 > "$T/state_disk3_xe.log" 2>&1; then ok "state_disk3_xe ($(tail -n 1 "$T/state_disk3_xe.log"))"; else bad state_disk3_xe "$(grep FAIL "$T/state_disk3_xe.log" | head -n 3 | tr '\n' ' ')"; fi
  took state_disk3_xe
fi

# xe's node-state journal over disk3 against store/state.tl's
# (tests/node/state_disk3/xe_nst.sh: src-tl/xe/xe_nst_d3.tl's xn_j* list
# every key a block changes, as TL_XE=3's arena invalidation needs).
if [ -f tests/node/state_disk3/xe_nst.sh ] && { grp disk || grp xe; } && want xe_nst && command -v python3 > /dev/null; then
  if bash tests/node/state_disk3/xe_nst.sh 2 200 > "$T/xe_nst.log" 2>&1; then ok "xe_nst ($(tail -n 1 "$T/xe_nst.log"))"; else bad xe_nst "$(grep FAIL "$T/xe_nst.log" | head -n 3 | tr '\n' ' ')"; fi
  took xe_nst
fi

# disk3's admission-side key derivation (src-tl/node/state_disk3_pf.tl)
# against every read the executor makes building txgen tip20 blocks
# (tests/node/v3_pf_keys/run.sh: the offline builder with a tracing state
# front); needs jq for the builder's genesis.
if [ -f tests/node/v3_pf_keys/run.sh ] && grp disk && want v3_pf_keys && command -v jq > /dev/null; then
  if sh tests/node/v3_pf_keys/run.sh > "$T/v3_pf_keys.log" 2>&1; then ok "v3_pf_keys ($(tail -n 1 "$T/v3_pf_keys.log"))"; else bad v3_pf_keys "$(tail -n 3 "$T/v3_pf_keys.log" | tr '\n' ' ' | cut -c1-300)"; fi
  took v3_pf_keys
fi

# The xe engine's node-level checks (tests/xe/run.sh: differential runs of
# the same blocks through the current node's exec and xe), when present.
if [ -f tests/xe/run.sh ] && grp xe && want xe_node; then
  if TL0C="$TL0C" sh tests/xe/run.sh > "$T/xe_node.log" 2>&1; then ok "xe_node ($(tail -n 1 "$T/xe_node.log"))"; else bad xe_node "$(tail -n 3 "$T/xe_node.log" | tr '\n' ' ' | cut -c1-300)"; fi
  took xe_node
fi

# xe's intake front end (tests/xe/fe.sh: src-tl/xe/xe_fe.tl's records and
# answers against the reference decode, recovery, replay hashes and answer).
if [ -f tests/xe/fe.sh ] && grp xe && want xe_fe; then
  if TL0C="$TL0C" sh tests/xe/fe.sh "$ROOT/tests/crypto/tlc.sh" > "$T/xe_fe.log" 2>&1; then ok "xe_fe ($(tail -n 2 "$T/xe_fe.log" | head -n 1 | cut -c1-200))"; else bad xe_fe "$(tail -n 3 "$T/xe_fe.log" | tr '\n' ' ' | cut -c1-300)"; fi
  took xe_fe
fi

# The intake's refinement check (tests/xe/refck_xein.sh: src-tl/tests/
# refck_xein.tl over the STATE_FILES=xe validator's own source, a list a
# NAME.files cannot give; its runs are src-tl/tests/refck_xein.run, and
# refck_xein.heavy with TL_HEAVY=1): the facts the workers stage with, the
# staged, ring and pooled records and admission's verdicts against the
# node's view of each transaction at its head, exhaustive to depth 7.
if [ -f tests/xe/refck_xein.sh ] && { grp xe || grp drivers; } && want refck_xein; then
  if TL0C="$TL0C" sh tests/xe/refck_xein.sh > "$T/refck_xein.log" 2>&1; then ok "refck_xein ($(grep -c '^ok ' "$T/refck_xein.log") runs)"; else bad refck_xein "$(grep '^FAIL' "$T/refck_xein.log" | head -n 3 | tr '\n' ' ' | cut -c1-300)"; fi
  took refck_xein
fi

# TL_XE=3's refinement check (tests/xe/refck_x3.sh: src-tl/tests/refck_x3.tl
# over the offline builder's own source with STATE_FILES=xe XE_PIPE=1, a
# generated list a NAME.files cannot give; its runs are src-tl/tests/
# refck_x3.run, and refck_x3.heavy with TL_HEAVY=1): each block step (the
# hot segment on the kernel, x3_undo, x3_order, the general segment,
# x3_after, the seal) against the node's generic import of the same block,
# the node state, the RPC's receipts and senders and the kernel's cache
# read back after every step, exhaustive to depth 3.
if [ -f tests/xe/refck_x3.sh ] && { grp xe || grp drivers; } && want refck_x3; then
  if TL0C="$TL0C" sh tests/xe/refck_x3.sh > "$T/refck_x3.log" 2>&1; then ok "refck_x3 ($(grep -c '^ok ' "$T/refck_x3.log") runs)"; else bad refck_x3 "$(grep '^FAIL' "$T/refck_x3.log" | head -n 3 | tr '\n' ' ' | cut -c1-300)"; fi
  took refck_x3
fi

# General-tier footprints (tests/xe/fp.sh: admission's footprint slots
# against imp_fp_call, the leader's interning into the key table, the slot
# accounting, and canaries).
if [ -f tests/xe/fp.sh ] && grp xe && want xe_fp; then
  if TL0C="$TL0C" sh tests/xe/fp.sh "$ROOT/tests/crypto/tlc.sh" > "$T/xe_fp.log" 2>&1; then ok "xe_fp ($(grep '^xe_fp ok' "$T/xe_fp.log" | cut -c1-200), $(grep -c ' caught' "$T/xe_fp.log") canaries)"; else bad xe_fp "$(tail -n 3 "$T/xe_fp.log" | tr '\n' ' ' | cut -c1-300)"; fi
  took xe_fp
fi

# xe intake on the node (tests/xe/in.sh: a lone STATE_FILES=xe validator
# taking eth_sendRawTransaction over HTTP through xe_fe and xe_adm, its
# answers against today's path's; tests/node/pipe_devnet step 1 twice).
if [ -f tests/xe/in.sh ] && grp xe && want xe_in; then
  if bash tests/xe/in.sh > "$T/xe_in.log" 2>&1 && grep -q "admission's last stats line: .* ap cpu/" "$T/xe_in.log"; then ok "xe_in ($(tail -n 2 "$T/xe_in.log" | head -n 1 | cut -c1-200))"; else bad xe_in "$(grep FAIL "$T/xe_in.log" | head -n 3 | tr '\n' ' ' | cut -c1-300)"; fi
  took xe_in
fi
# The same with admission in the consensus process (TL_XE_ADM_PROC=0, the
# old path, src-tl/xe/xe_in.tl): the same answers and properties, and no
# admission process ran (no " ap " fields on its stats line).
if [ -f tests/xe/in.sh ] && grp xe && want xe_in_c; then
  if XE_ENV=TL_XE_ADM_PROC=0 bash tests/xe/in.sh > "$T/xe_in_c.log" 2>&1 && grep -q "admission's last stats line" "$T/xe_in_c.log" && ! grep -q "admission's last stats line: .* ap cpu/" "$T/xe_in_c.log"; then ok "xe_in_c ($(tail -n 2 "$T/xe_in_c.log" | head -n 1 | cut -c1-200))"; else bad xe_in_c "$(grep FAIL "$T/xe_in_c.log" | head -n 3 | tr '\n' ' ' | cut -c1-300)"; fi
  took xe_in_c
fi

# Blocks of 30,000+ transactions through xe's intake (tests/xe/big.sh: a
# lone STATE_FILES=xe validator with TL_XE_SRC=1 takes a burst in one block;
# every block and the biggest one's body and receipts read over its RPC and
# compared with the full node's replay of its block store).
if [ -f tests/xe/big.sh ] && grp xe && want xe_big; then
  if bash tests/xe/big.sh > "$T/xe_big.log" 2>&1; then ok "xe_big ($(tail -n 1 "$T/xe_big.log" | cut -c1-200))"; else bad xe_big "$(grep FAIL "$T/xe_big.log" | head -n 3 | tr '\n' ' ' | cut -c1-300)"; fi
  took xe_big
fi

# The verifier's regression test (tests/xe/vfy.sh): an xe chain's block store
# replayed by a STATE_FILES=full FULL_R3=0 validator (xe_box.sh verify's,
# no r3), clean, then with one block's state root corrupted twice: the
# replay stops at that block, the self-consistent copy with E_STATE_ROOT
if [ -f tests/xe/vfy.sh ] && grp xe && want xe_vfy; then
  if bash tests/xe/vfy.sh > "$T/xe_vfy.log" 2>&1; then ok "xe_vfy ($(tail -n 1 "$T/xe_vfy.log" | cut -c1-200))"; else bad xe_vfy "$(grep FAIL "$T/xe_vfy.log" | head -n 3 | tr '\n' ' ' | cut -c1-300)"; fi
  took xe_vfy
fi

# xe on every validator of a four-validator network (tests/xe/multi.sh:
# TL_XE=3 with TL_XE_MULTI on (its default) on each, load fed to two validators' mempools at
# once; the same digests, the same chain over all four RPCs, every validator
# proposing through xe, the full node importing the chain with every root
# checked).
if [ -f tests/xe/multi.sh ] && grp xe && want xe_multi; then
  if bash tests/xe/multi.sh > "$T/xe_multi.log" 2>&1; then ok "xe_multi ($(grep 'xe proposals with' "$T/xe_multi.log" | head -n 1 | cut -c10-200))"; else bad xe_multi "$(grep FAIL "$T/xe_multi.log" | head -n 3 | tr '\n' ' ' | cut -c1-300)"; fi
  took xe_multi
fi
# The same network with TL_XE_VERIFY=1 (tests/xe/multi.sh VERIFY=1: each
# validator verifies the others' blocks through xe's kernel and keeps its
# cache across them; the receipts of the biggest block the same over all
# four RPCs), and NEG=1: one validator's canary block (a balance one
# higher, so a wrong state root) refused by the other three through xe's
# verify path with E_STATE_ROOT.
if [ -f tests/xe/multi.sh ] && grp xe && want xe_multi_verify; then
  if VERIFY=1 bash tests/xe/multi.sh > "$T/xe_multi_verify.log" 2>&1; then ok "xe_multi_verify ($(grep 'xe verify (' "$T/xe_multi_verify.log" | head -n 1 | cut -c10-220))"; else bad xe_multi_verify "$(grep FAIL "$T/xe_multi_verify.log" | head -n 3 | tr '\n' ' ' | cut -c1-300)"; fi
  took xe_multi_verify
fi
if [ -f tests/xe/multi.sh ] && grp xe && want xe_multi_neg; then
  if NEG=1 bash tests/xe/multi.sh > "$T/xe_multi_neg.log" 2>&1; then ok "xe_multi_neg ($(grep 'canary block' "$T/xe_multi_neg.log" | head -n 1 | cut -c20-220))"; else bad xe_multi_neg "$(grep FAIL "$T/xe_multi_neg.log" | head -n 3 | tr '\n' ' ' | cut -c1-300)"; fi
  took xe_multi_neg
fi
# Hot transactions gossiped (tests/xe/multi.sh GOSSIP=1 VERIFY=1: xe's
# intake with TL_XE_GOSSIP=1 on every validator, the hot transfers sent to
# one validator's RPC only; every validator then leads blocks with hot
# transactions, so the other three had them by gossip).
if [ -f tests/xe/multi.sh ] && grp xe && want xe_multi_gossip; then
  if GOSSIP=1 VERIFY=1 bash tests/xe/multi.sh > "$T/xe_multi_gossip.log" 2>&1; then ok "xe_multi_gossip ($(grep 'xe proposals with' "$T/xe_multi_gossip.log" | head -n 1 | cut -c10-200))"; else bad xe_multi_gossip "$(grep FAIL "$T/xe_multi_gossip.log" | head -n 3 | tr '\n' ' ' | cut -c1-300)"; fi
  took xe_multi_gossip
fi

# One keep-alive sender's answer latency through xe's intake (tests/xe/lat.sh:
# a lone xe validator answering requests sent one at a time, every one
# admitted, their mean answer time bounded).
if [ -f tests/xe/lat.sh ] && grp xe && want xe_lat; then
  if bash tests/xe/lat.sh > "$T/xe_lat.log" 2>&1; then ok "xe_lat ($(grep 'requests, one at a time' "$T/xe_lat.log" | head -n 1 | cut -c1-200))"; else bad xe_lat "$(grep FAIL "$T/xe_lat.log" | head -n 3 | tr '
' ' ' | cut -c1-300)"; fi
  took xe_lat
fi

echo "times:$times"
echo "summary: $pass passed, $fail failed"
[ $((pass + fail)) -gt 0 ] || { echo "no tests ran (GROUP=${GROUP:-} SHARD=${SHARD:-} ONLY=${ONLY:-})"; exit 1; }
[ $fail = 0 ] || { echo "failed:$failed"; exit 1; }
