#!/bin/bash
# xe_box.sh: prepare a bench box for scripts/storage/load.sh runs of the
# in-memory node (tempolang@mem: STATE_FILES=full or xe bundles) on bloat1gf,
# and run one load with a /proc sample of every node process
# (docs/engine/xe_intake.md, the end-to-end runs). Run from a checkout's root
# as root (sudo -E), on an m4-metal-large box.
#   sudo -E bash scripts/engine/xe_box.sh setup            governor, loopback NOTRACK,
#                                                          stage100 prep + the bloat1gf data
#   bash scripts/engine/xe_box.sh gate                     the all-core clock on CPUS 0-7
#   STATE_FILES=xe bash scripts/engine/xe_box.sh pack OUT   scripts/harness/pack.sh with syms; STATE_FILES
#                                                          must be xe or full (pack.sh alone builds
#                                                          disk3), and the bundle's line must say
#                                                          that state and root=r3
#   sudo -E bash scripts/engine/xe_box.sh run TAG BUNDLE [VAR=value ...]
#                                                          one cold phase at TPS (150000) offered;
#                                                          fails when a front worker's Private_Dirty
#                                                          passes FWPD_MAX_KB (loadprof/fwpd.py)
#   sudo -E bash scripts/engine/xe_box.sh run-rust TAG [VAR=value ...]
#                                                          the same load on Rust tempo ($SD/bin/tempo-reth,
#                                                          reth's import of DS), same env and defaults; no
#                                                          verify (it is the reference)
#   bash scripts/engine/xe_box.sh show TAG...              tps, block p50/p99, CPU per tx, the clock gate,
#                                                          memory against the cap, import, env; fails on
#                                                          a TAG with a metric twice
# A TAG that has results ($SD/results/TAG.*) is refused: FORCE=1 deletes them
# (and the GROUP's .done list stage100.sh skips by) first.
#   sudo -E bash scripts/engine/xe_box.sh d3run TAG BUNDLE [VAR=value ...]
#                                                          the same over disk3 (tempolang@disk3, BUNDLE a
#                                                          v2 bundle: disk3's or xe over disk3's,
#                                                          scripts/harness/pack.sh) on DS's datadir v2
#                                                          import, then verify as run does (the full
#                                                          validator starts from a tempolang@mem import
#                                                          of the same dataset, made once)
#   sudo -E bash scripts/engine/xe_box.sh verify TAG       the run's block store (kept by load.sh's
#                                                          LOAD_STORE) replayed block by block by Rust
#                                                          tempo (rverify: scripts/verify/rust_replay.sh)
#                                                          and by a STATE_FILES=full validator from the
#                                                          same datadir (VERIFY_TL=0 skips it), every
#                                                          block executed and its roots checked,
#                                                          then every stored block's hash and
#                                                          transaction count checked against the
#                                                          node's chain over RPC (TAG.chain, load.sh's
#                                                          LOAD_CHAIN) and the blocks load_sum.py
#                                                          counted (xe_chain_check.py): all_ok, or
#                                                          the first bad block (its cause named:
#                                                          E_STATE_ROOT, a hash that does not match
#                                                          its stored digest); run and d3run do it
#                                                          after each load
#   bash scripts/engine/xe_box.sh rverify TAG N HASH       Rust's replay of blocks 1..N alone
#   bash scripts/engine/xe_box.sh guard-run BUNDLE [VAR=value ...]
#   bash scripts/engine/xe_box.sh guard-verify PRODUCER ENGINE VERIFIER
#                                                          the checks run and verify make first (below)
# env, the same for every arm (run, run-rust, d3run; VAR=value arguments of
# these names count as env): SD (/data/storage), DS (bloat1gf), TPS (150000),
# DURATION (60), PHASES (cold), COLD (1), CPUS (0-7: the node's), MEM_CAP (24G:
# the scoreboard's; a larger cap is a diagnostic row), REF_BUDGET (1: the
# reference harness's node budget instead, tempo's bench-e2e.nu E2E_A_CPUS and
# E2E_A_MEMORY: CPUS=REF_CPUS (0-7,16-23) and MEM_CAP=REF_MEM_CAP (60G)),
# TXGEN_CPUS (default: the online CPUs outside CPUS and their cores' SMT
# siblings), TXGEN_PIPES (default: one per TXGEN_PIPE_CPUS (8) of TXGEN_CPUS,
# load.sh's ~40-55k tx/s a pipeline on 8 cores; at least 1), TXGEN_WORKERS
# (default: load.sh's, one per CPU of a pipeline's share), TXGEN_SEND_ARGS
# (--max-pending 0); the row's env metric (below) records what a run used.
# VERIFY (1: run verifies
# its load's chain; 0 skips), VERIFY_BUNDLE (the STATE_FILES=full bundle that
# imports it, packed into $SD/bundle-verify-full-COMMIT when absent: keyed by
# this tree's commit, rebuilt every call from a tree with changes under
# src-tl, seed or scripts, so a bundle from another tree is never used),
# VERIFY_PORT (18990: the first free port from it), FWPD_MAX_KB
# (32768: a front worker keeps only its buffers' touched pages; huge pages on
# its per-connection buffers once took 300 MB each), ROOT_INLINE, VERIFY_SELF
# (below).
# What a row may claim (each refused by default, docs/BUGS.md's harness rows):
# - run's leader roots as the bench does: the bundle links r3 (pack.sh's
#   root=r3) and the run sets TL_FULL_R3=1; a bundle packed without
#   FULL_R3=1 roots inline on the leader. ROOT_INLINE=1 measures that on
#   purpose, and the row says root_inline=1.
# - verify's verifier is not the producer: another build (the ELF's hash)
#   rooting with the other engine (mpt_mem for an r3 producer, so a bug in
#   r3 cannot root both chains the same wrong way), and it replays as many
#   blocks as the run finalized (> 0). VERIFY_SELF=1 runs a self-check
#   anyway, and the row says import_self=1. The verifier is still
#   tempolang's own executor: a cross-implementation check is Rust tempo's.
# - verify runs Rust tempo's replay (VERIFY_RETH, $SD/bin/tempo-reth; a
#   tempolang bundle there is refused), writing rust_import_ok, rust_blocks,
#   rust_first_bad, rust_field and verify_n; without a Rust binary it is
#   refused unless VERIFY_TL_ONLY=1, and the row says rust_field=skipped.
# - show prints a row's tx/s as tps=N only when Rust replayed every block
#   the run finalized (rust_import_ok=1, rust_blocks = verify_n > 0), no
#   tempolang import disagreed and the leader rooted with r3; otherwise
# - tempolang's own replay (the second check) roots with the engine vguard
#   chose: a replay to root with mpt_mem (TL_FULL_R3=0) that logs
#   state_full's r3 roots line, or the reverse, fails; its stop names the
#   cause (code 27, E_STATE_ROOT; scripts/engine/bs_tool.py check for a
#   block whose hash does not match its stored digest).
# Every run, run-rust and d3run row also records, before the load, the clock
# gate (the lowest Bzy_MHz on CPUS 0-7 under a spin load, turbostat: metric
# gate_mhz; below GATE_MIN, 3900, valid 0 and show says INVALID(clock)) and
# the node's effective environment (metric env: every TL_*/FULL_R3 variable
# set, the VAR=value arguments and the arm's settings as arm_env resolved
# them, the last of each name winning).
# Memory: MEM_CAP (24G: 24 GiB) is the load cgroup's memory.max (no swap;
# scripts/storage/lib.sh), a hard cap, not memory.high's throttle (none is
# set): at it the kernel reclaims (page cache first) in the node's own
# allocations, and past it the OOM killer runs. show prints the cgroup's
# memory.max and its peak (memory.peak, page cache included) in GiB, and
# memory.events' high, max and oom counts; a row whose cgroup met memory.max
# (max > 0) or ran out (oom > 0, or load's oom) is INVALID(mem). A peak at
# the cap with max 0 is not.
#   tps=UNVERIFIED:N (or SELF:N, INLINE:N), and TL_ONLY:N for a chain only
#   tempolang's own validator imported.
# run's results: $SD/results/TAG.jsonl and TAG.load.tempolang@mem.out, the
# psamp snapshots ($SD/results/TAG.tree.jsonl, for loadprof/breakdown.py) and
# the node log's path in $SD/results/TAG.logname.
set -u
R=$(cd "$(dirname "$0")/../.." && pwd); cd "$R" || exit 1
export SD=${SD:-/data/storage}
DS=${DS:-bloat1gf}
cmd=${1:?usage: xe_box.sh setup|gate|pack|run|run-rust|d3run|show|verify|guard-run|guard-verify}; shift
GATE_MIN=${GATE_MIN:-3900}
# the clock gate: the lowest Bzy_MHz of CPUS 0-7, each spinning (0 when
# turbostat cannot read it)
gate_mhz() {
  local pids= c m
  for c in 0 1 2 3 4 5 6 7; do taskset -c $c sh -c 'while :; do :; done' & pids="$pids $!"; done
  sleep 3
  m=$(turbostat --quiet --show CPU,Bzy_MHz --num_iterations 1 --interval 3 2> /dev/null |
    awk '$1 ~ /^[0-7]$/ && $2 ~ /^[0-9.]+$/ { if (min == "" || $2 + 0 < min) min = $2 + 0 } END { printf "%d", min + 0 }')
  kill $pids 2> /dev/null; wait $pids 2> /dev/null
  echo "${m:-0}"
}
# row_pre TAG VAR=value...: the row's clock gate and environment, added to
# TAG.jsonl now (run, run-rust and d3run start it afresh just before: tag_fresh)
row_pre() {
  local tag=$1 envs mhz valid=1; shift
  envs=$({ env | grep -E '^(TL_[A-Za-z0-9_]*|FULL_R3)=' | sort; printf '%s\n' "$@"; } |
    awk -F= '{ k = $1; if (!(k in v)) o[++n] = k; v[k] = $0 } END { for (i = 1; i <= n; i++) printf "%s%s", (i > 1 ? " " : ""), v[o[i]] }')
  mhz=$(gate_mhz); [ "$mhz" -ge "$GATE_MIN" ] || valid=0
  echo "xe_box: $tag: gate $mhz MHz on CPUS 0-7; env: $envs"
  [ $valid = 1 ] || echo "xe_box: $tag: INVALID: the clock gate read $mhz MHz (at least $GATE_MIN)" >&2
  printf '{"metric":"gate_mhz","value":%s}\n{"metric":"valid","value":%s}\n{"metric":"env","value":"%s"}\n' "$mhz" "$valid" "$envs" >> "$SD/results/$tag.jsonl"
}
# port_busy PORT: 0 when a socket listens at PORT (/proc/net/tcp and tcp6,
# state 0A)
port_busy() {
  local h; h=$(printf '%04X' "$1")
  awk -v h=":$h" '$4 == "0A" && substr($2, length($2) - 4) == h { f = 1 } END { exit !f }' /proc/net/tcp /proc/net/tcp6 2> /dev/null
}
# the default verifier bundle for this tree: keyed by its commit, unique per
# call when the tree has changes
VFULL=$SD/bundle-verify-full-$(git -c safe.directory='*' rev-parse --short=12 HEAD 2> /dev/null || echo nogit)
[ -z "$(git -c safe.directory='*' status --porcelain -- src-tl seed scripts 2> /dev/null)" ] || VFULL=$VFULL-dirty-$$-$(date +%s)
# a bundle's "tempolang-bundle" stub line (scripts/harness/pack.sh): KEY's value
bmeta() { head -c 4096 "$1" 2> /dev/null | sed -n "s/^# tempolang-bundle:.* $2=\([^ ]*\).*/\1/p" | head -1; }
# rguard BUNDLE [VAR=value ...]: the engine run's leader roots with (r3, or
# mpt_mem with ROOT_INLINE=1), else refuse
rguard() {
  b=$1; shift
  r=$(bmeta "$b" root)
  fr=${TL_FULL_R3:-}
  for a in "$@"; do case $a in TL_FULL_R3=*) fr=${a#*=} ;; esac; done
  [ -n "$r" ] || { echo "xe_box: refused: $b has no tempolang-bundle line (packed before pack.sh said its root engine): repack it (xe_box.sh pack)" >&2; return 1; }
  if [ "$r" = r3 ] && [ "$fr" = 1 ]; then echo r3; return 0; fi
  if [ "${ROOT_INLINE:-0}" = 1 ]; then echo mpt_mem; return 0; fi
  if [ "$r" != r3 ]; then
    echo "xe_box: refused: $b roots inline on the leader (root=$r: packed without FULL_R3=1); repack with xe_box.sh pack, or ROOT_INLINE=1 to measure inline roots on purpose" >&2
  else
    echo "xe_box: refused: the run does not set TL_FULL_R3=1, so $b's leader roots inline; pass TL_FULL_R3=1, or ROOT_INLINE=1 to measure inline roots on purpose" >&2
  fi
  return 1
}
# vguard PRODUCER_ELF PRODUCER_ENGINE VERIFIER_ELF VERIFIER_ENGINE: 0 when
# the verifier is another build with another root engine, 2 for a
# self-check VERIFY_SELF=1 asked for, else 1
vguard() {
  why=
  if [ -z "$1" ] || [ -z "$3" ]; then why="a bundle without its tempolang-bundle line (producer elf ${1:-unknown}, verifier ${3:-unknown})"
  elif [ "$1" = "$3" ]; then why="the verifier is the producer's own build (elf $1)"
  elif [ "$2" = "$4" ]; then why="the verifier roots with the producer's engine ($4)"
  fi
  [ -n "$why" ] || return 0
  if [ "${VERIFY_SELF:-0}" = 1 ]; then echo "xe_box: verify: self-check, not a verification: $why" >&2; return 2; fi
  echo "xe_box: verify: refused: $why; verify with another build and root engine (the default VERIFY_BUNDLE), or VERIFY_SELF=1 for a row marked import_self=1" >&2
  return 1
}
# rustguard RETH: 0 when RETH is a Rust tempo-reth for rverify; 2 when it
# is not and VERIFY_TL_ONLY=1 accepts a row only tempolang's own validator
# imported (show: tps=TL_ONLY:N); else 1, refused
rustguard() {
  why=
  if [ ! -x "$1" ]; then why="no Rust tempo-reth at $1 (VERIFY_RETH)"
  elif head -c 4096 "$1" 2> /dev/null | grep -aq '^# tempolang-bundle:'; then why="$1 is a tempolang bundle, not Rust tempo"
  fi
  [ -n "$why" ] || return 0
  if [ "${VERIFY_TL_ONLY:-0}" = 1 ]; then echo "xe_box: verify: Rust's replay skipped (VERIFY_TL_ONLY=1), the row is TL_ONLY: $why" >&2; return 2; fi
  echo "xe_box: verify: refused: $why; Rust tempo's block-by-block replay verifies a row, or VERIFY_TL_ONLY=1 for a row only tempolang's validator imports (tps=TL_ONLY:N)" >&2
  return 1
}
# a taskset list's CPUs, one per line (cpus_list 0-3,8 -> 0 1 2 3 8)
cpus_list() { echo "$1" | tr ',' '\n' | awk -F- 'NF { for (c = $1; c <= ($2 == "" ? $1 : $2); c++) print c }'; }
# the online CPUs outside a taskset list and its cores' SMT siblings, as a list
cpus_off() {
  _x=$(for c in $(cpus_list "$1"); do cat "/sys/devices/system/cpu/cpu$c/topology/thread_siblings_list" 2> /dev/null || echo "$c"; done | tr '\n' ',')
  cpus_list "$(cat /sys/devices/system/cpu/online)" | grep -vxF -f <(cpus_list "$_x"; cpus_list "$1") |
    awk 'NR == 1 { a = b = $1; next } $1 == b + 1 { b = $1; next } { printf "%s%s,", a, (a == b ? "" : "-" b); a = b = $1 } END { if (NR) printf "%s%s\n", a, (a == b ? "" : "-" b) }'
}
# the load's settings, every arm alike (header): VAR=value arguments of the
# harness's own names exported first; arm (VAR=value words) is what the run
# uses, for row_pre's env metric
arm_env() { # tag args...
  _t=$1; shift
  for _a; do case $_a in CPUS=* | MEM_CAP=* | REF_BUDGET=* | REF_CPUS=* | REF_MEM_CAP=* | TPS=* | DURATION=* | PHASES=* | COLD=* | TXGEN_*=*) export "${_a?}" ;; esac; done
  if [ "${REF_BUDGET:-0}" = 1 ]; then CPUS=${REF_CPUS:-0-7,16-23}; MEM_CAP=${REF_MEM_CAP:-60G}; fi
  CPUS=${CPUS:-0-7}; MEM_CAP=${MEM_CAP:-24G}
  TXGEN_CPUS=${TXGEN_CPUS:-$(cpus_off "$CPUS")}
  [ -n "$TXGEN_CPUS" ] || { echo "xe_box: $_t: no CPU left for txgen outside CPUS=$CPUS and its SMT siblings: set TXGEN_CPUS" >&2; exit 1; }
  _n=$(cpus_list "$TXGEN_CPUS" | wc -l); _pc=${TXGEN_PIPE_CPUS:-8}
  TXGEN_PIPES=${TXGEN_PIPES:-$(( _n / _pc > 0 ? _n / _pc : 1 ))}
  export DS CPUS MEM_CAP TXGEN_CPUS TXGEN_PIPES COLD=${COLD:-1} DURATION=${DURATION:-60} PHASES=${PHASES:-cold} TPS=${TPS:-150000} PROFILE=${PROFILE:-0}
  export TXGEN_SEND_ARGS=${TXGEN_SEND_ARGS:---max-pending 0}
  mkdir -p "$SD/results"
  arm=("DS=$DS" "CPUS=$CPUS" "MEM_CAP=$MEM_CAP" "REF_BUDGET=${REF_BUDGET:-0}" "TPS=$TPS" "DURATION=$DURATION" "PHASES=$PHASES" "COLD=$COLD"
    "TXGEN_CPUS=$TXGEN_CPUS" "TXGEN_PIPES=$TXGEN_PIPES" "TXGEN_WORKERS=${TXGEN_WORKERS:-}" "TXGEN_SEND_ARGS=$TXGEN_SEND_ARGS")
}
# a TAG's results must not exist (a rerun appended to them, and stage100.sh's
# GROUP .done list skipped its load): refused, or deleted with FORCE=1
tag_fresh() { # tag
  case $1 in '' | *[!A-Za-z0-9._@+-]*) echo "xe_box: TAG $1: letters, digits and ._@+- only" >&2; exit 2 ;; esac
  _old=$(ls -d "$SD/results/$1".* 2> /dev/null)
  [ -n "$_old" ] || return 0
  [ "${FORCE:-0}" = 1 ] || { echo "xe_box: TAG $1 has results ($(echo "$_old" | wc -l) files: $SD/results/$1.*): another TAG, or FORCE=1 to delete them" >&2; exit 1; }
  echo "xe_box: FORCE=1: deleting $SD/results/$1.* (with its .done list)" >&2
  rm -rf "$SD/results/$1".*
}
case $cmd in
setup)
  for g in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do echo performance > "$g"; done
  # conntrack off on loopback for every arm (box overhead, not node work)
  iptables -t raw -C PREROUTING -i lo -j NOTRACK 2> /dev/null || iptables -t raw -I PREROUTING -i lo -j NOTRACK
  iptables -t raw -C OUTPUT -o lo -j NOTRACK 2> /dev/null || iptables -t raw -I OUTPUT -o lo -j NOTRACK
  # prep packs a disk3 bundle unless TL_FRONT_DISK3 names one: a placeholder
  ph=$SD/xe_box_placeholder; mkdir -p "$SD"; printf '#!/bin/sh\nexit 0\n' > "$ph"; chmod +x "$ph"
  env DS=$DS SIZE_MIB=1024 BLOAT_BALANCE=16777215 TL_FRONT_DISK3=$ph sh scripts/storage/stage100.sh prep &&
    env DS=$DS SIZE_MIB=1024 BLOAT_BALANCE=16777215 sh scripts/storage/stage100.sh data || exit 1
  # prep formats /data as root: hand $SD back to the user sudo ran as, so
  # pack (not root) can write its bundle there
  [ -z "${SUDO_USER:-}" ] || chown "$SUDO_USER:" "$SD" ;;
gate)
  pids=; for c in 0 1 2 3 4 5 6 7; do taskset -c $c sh -c 'while :; do :; done' & pids="$pids $!"; done
  sleep 3; turbostat --quiet --show CPU,Busy%,Bzy_MHz,PkgWatt --num_iterations 1 --interval 3 2>&1 | head -10
  kill $pids ;;
pack)
  # xe's bundles root through r3 (FULL_R3=1), as the bench runs them; a
  # bundle without it roots inline on the leader, which run refuses
  out=${1:?pack OUT}; mkdir -p "$(dirname "$out")" 2> /dev/null
  [ -w "$(dirname "$out")" ] || { echo "xe_box: pack: $(dirname "$out") is not writable by $(id -un) (a root setup's $SD: rerun xe_box.sh setup, or chown it)" >&2; exit 1; }
  case ${STATE_FILES:-} in
  xe | full) export FULL_R3=${FULL_R3:-1} ;;
  *) echo "xe_box: pack: STATE_FILES=${STATE_FILES:-(unset)}: give xe or full (pack.sh without it builds a disk3 bundle)" >&2; exit 2 ;;
  esac
  TL_SYMS=1 sh scripts/harness/pack.sh "$out" || exit 1
  # the bundle says what it is: the state asked for, and r3 unless FULL_R3=0
  bs=$(bmeta "$out" state_files); br=$(bmeta "$out" root)
  [ "$bs" = "$STATE_FILES" ] || { echo "xe_box: pack: $out is state_files=${bs:-unknown}, not $STATE_FILES" >&2; exit 1; }
  [ "$FULL_R3" = 0 ] || [ "$br" = r3 ] || { echo "xe_box: pack: $out roots with ${br:-unknown}, not r3 (FULL_R3=1 did not reach the build)" >&2; exit 1; }
  echo "xe_box: pack $out: state_files=$bs root=$br elf=$(bmeta "$out" elf)" ;;
guard-run)
  rguard "$@" ;;
guard-verify)
  # PRODUCER: a bundle and its leader's engine (r3 or mpt_mem); VERIFIER: a
  # bundle; prints the TL_FULL_R3 the verifier runs with, or refuses
  pb=${1:?guard-verify PRODUCER ENGINE VERIFIER}; pe=${2:?}; vb=${3:?}
  vf=0; [ "$pe" = r3 ] || vf=1; ve=mpt_mem; [ "$vf" = 1 ] && [ "$(bmeta "$vb" root)" = r3 ] && ve=r3
  vguard "$(bmeta "$pb" elf)" "$pe" "$(bmeta "$vb" elf)" "$ve"; rc=$?
  [ $rc = 1 ] || echo "TL_FULL_R3=$vf"
  exit $rc ;;
run | run-rust)
  if [ "$cmd" = run ]; then
    tag=${1:?run TAG BUNDLE}; bundle=${2:?run TAG BUNDLE}; shift 2; impl=tempolang@mem; gi="imp-mem"
  else
    tag=${1:?run-rust TAG}; shift; bundle=; impl=reth; gi="imp-reth"
  fi
  tag_fresh "$tag"
  eng=; [ "$impl" = reth ] || { eng=$(rguard "$bundle" "$@") || exit 1; export TL_FRONT_MEM=$bundle; }
  arm_env "$tag" "$@"
  if [ "$impl" != reth ]; then
    echo "elf=$(bmeta "$bundle" elf) engine=$eng bundle=$bundle" > "$SD/results/$tag.producer"
    [ "$eng" = r3 ] || echo '{"metric":"root_inline","value":1}' >> "$SD/results/$tag.jsonl"
  fi
  # the imported datadir every run copies; a failed import can leave it empty
  imp="$SD/dd/$impl-$DS"
  [ -n "$(ls -A "$imp" 2> /dev/null)" ] || { rm -rf "$imp"; GROUP=$gi AXES=import sh scripts/storage/stage100.sh import "$impl"; }
  [ -n "$(ls -A "$imp" 2> /dev/null)" ] || { echo "xe_box: $impl import of $DS failed ($imp is empty)" >&2; exit 1; }
  row_pre "$tag" "$@" "${arm[@]}"
  sp=; fp=
  if [ "$impl" != reth ]; then
    python3 scripts/engine/loadprof/psamp.py "$SD/results/$tag" 900 0.01 & sp=$!
    python3 scripts/engine/loadprof/fwpd.py "$SD/results/$tag" 900 2 & fp=$!
  fi
  # tempolang: its block store and its chain over RPC (hashes and
  # transaction counts, no raw blocks: verify replays the block store) for
  # verify's check of every stored block
  la=(); [ "$impl" = reth ] || la=(LOAD_STORE="$SD/results/$tag.store" LOAD_CHAIN="$SD/results/$tag.chain" XE_CHAIN_RAW=0)
  env "$@" "${la[@]}" LOAD_LOGFILE="$SD/results/$tag.logname" GROUP="$tag" sh scripts/storage/stage100.sh load "$impl" || echo "xe_box: load $tag failed" >&2
  [ -z "$sp" ] || { kill "$sp"; wait "$sp" 2> /dev/null; }
  [ -z "$fp" ] || { touch "$SD/results/$tag.fwpd.stop"; wait "$fp" 2> /dev/null; }
  # Rust tempo is the reference: no front workers, no verify
  [ "$impl" != reth ] || exit 0
  # a front worker's private memory (loadprof/fwpd.py): its buffers' touched
  # pages only, at most FWPD_MAX_KB (32 MiB)
  fw=$(awk '$1 == "fw_private_dirty_max_kb" { print $2 }' "$SD/results/$tag.fwpd" 2> /dev/null)
  printf '{"metric":"fw_private_dirty_max_kb","value":%s}\n' "${fw:-0}" >> "$SD/results/$tag.jsonl"
  fwfail=0
  if [ "${fw:-0}" -gt "${FWPD_MAX_KB:-32768}" ]; then echo "xe_box: $tag: FAIL: a front worker held ${fw} kB private (over ${FWPD_MAX_KB:-32768})" >&2; fwfail=1; fi
  # every xe row carries its chain's import by a full validator
  vr=0; [ "${VERIFY:-1}" = 0 ] || bash "$0" verify "$tag" || vr=1
  [ "$fwfail" = 0 ] && [ "$vr" = 0 ] ;;
d3run)
  tag=${1:?d3run TAG BUNDLE}; bundle=${2:?d3run TAG BUNDLE}; shift 2
  tag_fresh "$tag"
  export TL_FRONT_DISK3=$bundle
  arm_env "$tag" "$@"
  # disk3 roots through r3 whatever TL_FULL_R3 says
  echo "elf=$(bmeta "$bundle" elf) engine=r3 bundle=$bundle" > "$SD/results/$tag.producer"
  # the datadir v2 import every run copies (stage100.sh's tempolang@disk3)
  imp3="$SD/dd/tempolang@disk3-$DS"
  [ -n "$(ls -A "$imp3" 2> /dev/null)" ] || { rm -rf "$imp3"; GROUP=imp-d3 AXES=import sh scripts/storage/stage100.sh import tempolang@disk3; }
  [ -n "$(ls -A "$imp3" 2> /dev/null)" ] || { echo "xe_box: disk3 import of $DS failed ($imp3 is empty)" >&2; exit 1; }
  # the verifier's state: the same dataset imported for the full validator
  # (a v0 datadir: tempolang@mem with the full bundle), made once
  full=${VERIFY_BUNDLE:-$VFULL}
  if [ "${VERIFY:-1}" != 0 ]; then
    [ -x "$full" ] || STATE_FILES=full sh scripts/harness/pack.sh "$full" > "$SD/results/$tag.verify.pack" 2>&1 ||
      { echo "xe_box: d3run $tag: packing the full bundle failed ($SD/results/$tag.verify.pack)" >&2; exit 1; }
    impm="$SD/dd/tempolang@mem-$DS"
    [ -n "$(ls -A "$impm" 2> /dev/null)" ] || { rm -rf "$impm"; TL_FRONT_MEM=$full GROUP=imp-mem AXES=import sh scripts/storage/stage100.sh import tempolang@mem; }
  fi
  row_pre "$tag" "$@" "${arm[@]}"
  env "$@" LOAD_STORE="$SD/results/$tag.store" LOAD_CHAIN="$SD/results/$tag.chain" XE_CHAIN_RAW=0 LOAD_LOGFILE="$SD/results/$tag.logname" GROUP="$tag" sh scripts/storage/stage100.sh load tempolang@disk3 || echo "xe_box: d3run $tag failed" >&2
  [ "${VERIFY:-1}" = 0 ] || VERIFY_BUNDLE=$full bash "$0" verify "$tag" ;;
verify)
  tag=${1:?verify TAG}
  st=$SD/results/$tag.store
  [ -s "$st" ] || { echo "xe_box: verify $tag: no block store ($st: load.sh's LOAD_STORE)" >&2; exit 1; }
  # Rust tempo's replay is the verifier: refused up front when it cannot run
  # (no tempo-reth, or a tempolang bundle in its place), unless
  # VERIFY_TL_ONLY=1 says only tempolang's validator imports this row
  reth=${VERIFY_RETH:-$SD/bin/tempo-reth}
  rustguard "$reth"; rg=$?
  [ $rg != 1 ] || exit 1
  [ $rg != 2 ] || [ "${VERIFY_TL:-1}" != 0 ] || { echo "xe_box: verify $tag: refused: VERIFY_TL_ONLY=1 with VERIFY_TL=0 leaves no verifier" >&2; exit 1; }
  # a rerun of verify replaces the TAG's import rows (rverify its own)
  sed -i '/"metric":"import_/d' "$SD/results/$tag.jsonl" 2> /dev/null || :
  full=${VERIFY_BUNDLE:-$VFULL}
  # the second check's validator, repacked when it predates pack.sh's bundle line
  [ "${VERIFY_TL:-1}" = 0 ] || { [ -x "$full" ] && [ -n "$(bmeta "$full" elf)" ]; } || [ -n "${VERIFY_BUNDLE:-}" ] || FULL_R3=1 STATE_FILES=full sh scripts/harness/pack.sh "$full" > "$SD/results/$tag.verify.pack" 2>&1 ||
    { echo "xe_box: verify $tag: packing the full bundle failed ($SD/results/$tag.verify.pack)" >&2; exit 1; }
  # the run's last finalized block (its node log's F lines)
  log=$(cat "$SD/results/$tag.logname" 2> /dev/null)
  read -r n h < <(awk '$1 == "F" { for (i = 4; i <= NF; i++) if ($i ~ /^n=/) { n = substr($i, 3) + 0; if (n >= m) { m = n; d = $3 } } } END { print m + 0, d }' "$log" 2> /dev/null)
  [ "${n:-0}" -gt 0 ] || { echo "xe_box: verify $tag: no finalized block in the node log (${log:-none})" >&2; exit 1; }
  # 1. Rust tempo re-executes blocks 1..n block by block (rverify below)
  rr=0; VERIFY_RETH=$reth bash "$0" rverify "$tag" "$n" "$h" || rr=1
  # 2. tempolang's own STATE_FILES=full validator replays the same store: a
  # second check (VERIFY_TL=0 skips it) that names the failing block's
  # tempolang code when the two disagree; it shares exec/, the genesis and
  # the gas tables with the producer, so on its own a row is TL_ONLY
  tlv=0
  [ "${VERIFY_TL:-1}" = 0 ] || (
    # the state the load's node started on: the imported datadir, regenesised
    # onto the dataset's lone devnet (scripts/storage/load.sh)
    imp=$SD/dd/tempolang@mem-$DS; nd=$SD/$DS/node-devnet; vd=$SD/dd/verify-$tag; vo=$SD/results/$tag.verify
    # VERIFY_STATE=disk3: the replaying validator is disk3's own (VERIFY_BUNDLE
    # a disk3 bundle, default $SD/bundle/tl-disk3) on a copy of the run's
    # datadir v2 import: a disk3 run's block 0 is built on that import, whose
    # regenesis (--sync-validator-config-v2) gives another state root than the
    # v0 import's on the bloat datasets, so a full validator cannot take its
    # chain; it re-executes every block through disk3's import path (not x3)
    if [ "${VERIFY_STATE:-full}" = disk3 ]; then
      imp=$SD/dd/tempolang@disk3-$DS; full=${VERIFY_BUNDLE:-$SD/bundle/tl-disk3}
    fi
    [ -n "$(ls -A "$imp" 2> /dev/null)" ] || { echo "xe_box: verify $tag: no imported datadir $imp" >&2; exit 1; }
    # the verifier is not the producer: another build, the other root engine
    # (mpt_mem for an r3 producer: TL_FULL_R3=0), else refused (VERIFY_SELF=1:
    # a self-check, its row import_self=1)
    pel=; pen=
    [ ! -f "$SD/results/$tag.producer" ] || read -r pel pen _ < "$SD/results/$tag.producer"
    pel=${pel#elf=}; pen=${pen#engine=}
    if [ "${VERIFY_STATE:-full}" = disk3 ]; then vfr=; ven=r3
    else vfr=0; ven=mpt_mem; [ "$pen" = r3 ] || { vfr=1; [ "$(bmeta "$full" root)" != r3 ] || ven=r3; }; fi
    self=0; vguard "$pel" "$pen" "$(bmeta "$full" elf)" "$ven" || { [ $? = 2 ] && self=1; } || exit 1
    rm -rf "$vd"; cp -a "$imp" "$vd"
    "$full" regenesis --chain "$nd/genesis.json" --datadir "$vd" --sync-validator-config-v2 > "$vo.regenesis" 2>&1 ||
      { echo "xe_box: verify $tag: regenesis failed ($vo.regenesis)" >&2; rm -rf "$vd"; exit 1; }
    # the harness's node input for that datadir (tempo node --tl.dry-run; no
    # RPC) and its validator, following only (no share), on a copy of the
    # run's block store: it replays every stored block from the genesis, each
    # executed and its roots checked (node/val_glue.tl vg_store_replay; the
    # blocks are read one at a time, whatever the store's size: a node input
    # holds at most IN_CAP, 256 MiB, of them)
    # a free consensus port (from VERIFY_PORT, 18990): a validator a previous
    # replay started may still hold its port for a moment
    vport=${VERIFY_PORT:-18990}; i=0
    while port_busy "$vport" && [ $i -lt 200 ]; do vport=$((vport + 1)); i=$((i + 1)); done
    "$full" node --datadir "$vd" --chain "$nd/genesis.json" --consensus.signing-key "$nd/127.0.0.1:8000/signing.key" \
      --consensus.listen-address 127.0.0.1:$vport --tl.dry-run > "$vo.dry" 2> "$vo.dryerr" || { echo "xe_box: verify $tag: dry run failed ($vo.dryerr)" >&2; exit 1; }
    in=$(sed -n 's/.*node input \([^ ]*\) (.*/\1/p' "$vo.dryerr" | head -1)
    read -r bin port _ _ g _ < "$vo.dry"
    sk=$(tr -d ' \n\r' < "$nd/127.0.0.1:8000/signing.key"); sk=${sk#0x}
    [ -s "$in" ] && [ -x "$bin" ] || { echo "xe_box: verify $tag: no node input or validator from the dry run ($vo.dry)" >&2; exit 1; }
    rm -rf "$vo.vs"; mkdir -p "$vo.vs"; cp "$st" "$vo.vs/journal.blocks"
    t0=$(date +%s)
    # no RPC, second RPC, faucet or metrics listener (H, J, Q, X, Y lines):
    # the replay needs none, and each is a port to collide on
    grep -v '^[HJQXY] ' "$in" > "$vo.in"
    # in its own process group, so every process it forks stops with it
    setsid env ${vfr:+TL_FULL_R3=$vfr} "$bin" "$port" "$sk" - "$g" 60 "$vo.vs/journal" < "$vo.in" > "$vo.out" 2> "$vo.err" & p=$!
    # until it caught up (the replay's end) or exited, VERIFY_TIMEOUT (7200) s at most
    end=$(( $(date +%s) + ${VERIFY_TIMEOUT:-7200} ))
    while ! grep -q '^node: caught up to ' "$vo.out" && kill -0 $p 2> /dev/null && [ "$(date +%s)" -lt $end ]; do sleep 1; done
    kill -9 -- -$p 2> /dev/null; kill -9 $p 2> /dev/null; wait $p 2> /dev/null
    # its port free again before the next replay may take it (60 s at most)
    i=0; while port_busy "$port" && [ $i -lt 300 ]; do sleep 0.2; i=$((i + 1)); done
    rm -rf "$vd" "$vo.vs"
    m=$(sed -n 's/^node: caught up to \([0-9]*\) .*/\1/p' "$vo.out" | tail -n 1)
    mh=$(sed -n 's/^node: caught up to [0-9]* \([0-9a-f]*\).*/\1/p' "$vo.out" | tail -n 1)
    stop=$(sed -n 's/^node: block store replay stopped at \([0-9]*\) code \([0-9]*\).*/\1 \2/p' "$vo.out" | head -n 1)
    die=$(sed -n 's/^sx_validator: fail \([0-9]*\).*/\1/p' "$vo.err" | tail -n 1)
    bad=0; code=0; why=
    # the replay rooted with the engine vguard chose: state_full's r3 line
    # exactly when it roots with r3 (VERIFY_STATE=disk3 roots disk3's way)
    eng=; if [ "${VERIFY_STATE:-full}" != disk3 ]; then
      r3l=0; ! grep -qs '^state_full: r3 roots, workers' "$vo.out" "$vo.err" || r3l=1
      { [ "$ven" = r3 ] && [ $r3l = 0 ]; } && eng="the replay was to root with r3 and did not"
      { [ "$ven" != r3 ] && [ $r3l = 1 ]; } && eng="the replay was to root with $ven but ran r3's roots (state_full: r3 roots)"
    fi
    if [ -z "$eng" ] && [ -n "$m" ] && [ "$m" -ge "$n" ] && [ -z "$stop" ] && grep -q "^node: from the block store $m blocks 1\.\.$m\$" "$vo.out" &&
       { [ "$m" != "$n" ] || [ "$mh" = "${h#0x}" ]; }; then
      ok=1; echo "xe_box: verify $tag: replayed blocks 1..$m (the run finalized $n), every root checked, $ven roots against the producer's $pen: all_ok ($(( $(date +%s) - t0 )) s)$([ $self = 1 ] && echo ', a self-check (VERIFY_SELF=1), not a verification')"
    else
      ok=0
      if [ -n "$stop" ]; then bad=${stop% *}; code=${stop#* }
        # a block the replay did not keep: its header does not hash to its
        # stored digest, or its parent is not the replayed tip
        if grep -q '^node: block store replay stopped at .* unkept' "$vo.out"; then
          case $(python3 -I scripts/engine/bs_tool.py check "$st" "$bad" 2> /dev/null) in
          "hash bad"*) why="the block's hash does not match its stored digest (scripts/engine/bs_tool.py check)" ;;
          *"parent bad") why="its parent hash is not the stored block below it" ;;
          *) why="its parent is not the replayed chain's tip (another genesis or state)" ;;
          esac
        fi
        [ "$code" != 27 ] || why="its state root differs from the one computed (node/import.tl E_STATE_ROOT)"
      elif [ -n "$eng" ]; then bad=$(( ${m:-0} + 1 )); why=$eng
      elif [ "$die" = 8 ] && [ -z "$m" ]; then bad=1; code=$die; why="its consensus port $port was taken (the validator could not listen, exit 8): no block was replayed"
      elif [ -n "$die" ]; then bad=$(( ${m:-0} + 1 )); code=$die
      else bad=$(( ${m:-0} + 1 )); why="the block store ends or does not read there"; fi
      echo "xe_box: verify $tag: FAIL: the replay of 1..$n stopped at block $bad (code $code$([ -n "$die" ] && echo ", validator exit $die")${why:+, $why}; caught up to ${m:-none}): $vo.out $vo.err"
    fi
    printf '{"metric":"import_ok","value":%s}\n{"metric":"import_first_bad","value":%s}\n{"metric":"import_code","value":%s}\n{"metric":"import_blocks","value":%s}\n' "$ok" "$bad" "$code" "${m:-0}" >> "$SD/results/$tag.jsonl"
    echo "{\"metric\":\"import_self\",\"value\":$self}" >> "$SD/results/$tag.jsonl"
    echo "{\"metric\":\"import_roots\",\"value\":\"$ven$([ -n "$vfr" ] && echo " (TL_FULL_R3=$vfr)") against the producer's ${pen:-unknown}\"}" >> "$SD/results/$tag.jsonl"
    [ "$ok" = 1 ]
  ) || tlv=1
  # 3. the run's measurements against the chain the verifiers replayed: each
  # stored block 1..n's hash and transaction count against the node's chain
  # over RPC (TAG.chain) and the blocks load_sum.py counted (the run's
  # blocks-<phase>.jsonl), and the run's last finalized block against the
  # stored one at its height (xe_chain_check.py)
  # A run with neither (no load.sh measurement to tie, such as a replay of a
  # kept store) skips the check: no import_chain_ok row, nothing refused.
  ca=(); [ ! -s "$SD/results/$tag.chain" ] || ca=(--chain "$SD/results/$tag.chain")
  rows=(); for f in "$log".d/blocks-*.jsonl; do [ ! -f "$f" ] || rows+=("$f"); done
  cok=1
  if [ ${#ca[@]} -eq 0 ] && [ ${#rows[@]} -eq 0 ]; then
    echo "xe_box: verify $tag: no chain over RPC ($SD/results/$tag.chain) and no load_sum blocks: the store is not tied to a measurement" >&2
  else
  [ ${#ca[@]} -gt 0 ] || echo "xe_box: verify $tag: no chain over RPC ($SD/results/$tag.chain, load.sh's LOAD_CHAIN): only load_sum's blocks checked" >&2
  vc=$SD/results/$tag.verify.chain
  python3 -I scripts/engine/xe_chain_check.py "$st" "$n" "${ca[@]}" --fin "$n" "$h" "${rows[@]}" > "$vc" 2>&1
  cok=$(sed -n 's/^chain_ok //p' "$vc"); crows=$(sed -n 's/^chain_rows //p' "$vc"); clines=$(sed -n 's/^chain_lines //p' "$vc")
  cbad=$(sed -n 's/^chain_bad //p' "$vc")
  if [ "$cok" = 1 ]; then
    echo "xe_box: verify $tag: blocks 1..$n stored as the node's chain over RPC ($clines blocks) and load_sum's counted blocks ($crows): chain_ok"
  else
    if [ -n "$cbad" ]; then echo "xe_box: verify $tag: FAIL: block ${cbad%% *} of the store does not match what the run measured (${cbad#* }): $vc"
    else echo "xe_box: verify $tag: FAIL: xe_chain_check.py gave no verdict: $vc"; fi
  fi
  printf '{"metric":"import_chain_ok","value":%s}\n{"metric":"import_chain_lines","value":%s}\n{"metric":"import_chain_rows","value":%s}\n' "${cok:-0}" "${clines:-0}" "${crows:-0}" >> "$SD/results/$tag.jsonl"
  fi
  [ $rr = 0 ] && [ $tlv = 0 ] && [ "$cok" = 1 ] ;;
rverify)
  # TAG N HASH: Rust tempo (scripts/verify/rust_replay.sh) re-executes the
  # run's block store, blocks 1..N (the run finalized N, whose hash is
  # HASH), each block on its own; writes rust_import_ok (1 only when Rust
  # accepted all N and its block N is HASH), rust_blocks (the blocks Rust
  # accepted), rust_first_bad, rust_field and verify_n (N) to TAG.jsonl
  tag=${1:?rverify TAG N HASH}; n=${2:?rverify TAG N HASH}; h=${3:?rverify TAG N HASH}
  reth=${VERIFY_RETH:-$SD/bin/tempo-reth}
  rustguard "$reth"; rg=$?
  [ $rg != 1 ] || exit 1
  j=$SD/results/$tag.jsonl; ro=$SD/results/$tag.rust
  wm() { printf '{"metric":"%s","value":%s}\n' "$1" "$2" >> "$j"; }
  [ "$n" -gt 0 ] 2> /dev/null || { echo "xe_box: rverify $tag: refused: no finalized block to replay (N=$n)" >&2; exit 1; }
  mkdir -p "$SD/results"
  # a rerun replaces the TAG's Rust rows
  sed -i '/"metric":"\(rust_[a-z_]*\|verify_n\)"/d' "$j" 2> /dev/null || :
  wm verify_n "$n"
  if [ $rg = 2 ]; then wm rust_import_ok 0; wm rust_blocks 0; wm rust_first_bad 0; wm rust_field '"skipped"'; exit 0; fi
  rm -rf "$ro"
  RETH=$reth RR_BLOCKS=$n bash "${VERIFY_RR:-$R/scripts/verify/rust_replay.sh}" run "$SD/results/$tag.store" "$SD/$DS/node-devnet/genesis.json" "$ro" > "$ro.log" 2>&1
  rc=$?
  all=false; acc=0; blk=0; fb=1; fld=no_result; tip=; wall=0; ver=
  if [ -s "$ro/result.json" ]; then
    IFS=$'\t' read -r all acc blk fb fld tip wall ver < <(jq -r '[.all_ok, .accepted, .blocks, .first_bad, (if .field == "" then "-" else .field end), .chain_tip_hash, .wall_s, .rust_version] | @tsv' "$ro/result.json")
  fi
  ok=0
  if [ "$all" = true ] && [ "$acc" = "$n" ] && [ "$blk" = "$n" ] && [ "${tip#0x}" = "${h#0x}" ] && [ $rc = 0 ]; then ok=1; fb=0; fld=-
  elif [ "$all" = true ] && [ "$blk" != "$n" ]; then fb=$((blk + 1)); fld=short_chain
  elif [ "$all" = true ] && [ "${tip#0x}" != "${h#0x}" ]; then fb=$n; fld=finalized_hash
  elif [ "$all" = true ]; then fb=0; fld=split_checks
  fi
  wm rust_import_ok $ok; wm rust_blocks "${acc:-0}"; wm rust_first_bad "${fb:-0}"; wm rust_field "\"$fld\""; wm rust_wall_s "${wall:-0}"
  if [ $ok = 1 ]; then
    echo "xe_box: verify $tag: Rust ($ver) replayed blocks 1..$n (the run finalized $n, block $n $h), one block a pipeline run, every header, tx root, sender, gas, receipts root, bloom and state root checked: all_ok ($wall s)"
  else
    echo "xe_box: verify $tag: FAIL: Rust's replay of 1..$n accepted ${acc:-0} of the store's ${blk:-0}: first bad block $fb ($fld): $ro.log $ro/summary"
  fi
  [ $ok = 1 ] ;;
show)
  st=0
  for t in "$@"; do
    # an axis's metric twice: a TAG run twice into one file (before tag_fresh)
    dup=$(awk -F'"' '{ a = ""; m = ""; for (i = 2; i < NF; i += 2) { if ($i == "axis") a = $(i + 2); if ($i == "metric") m = $(i + 2) }
      if (m != "") c[a "." m]++ } END { for (k in c) if (c[k] > 1) printf " %s(x%d)", k, c[k] }' "$SD/results/$t.jsonl" 2> /dev/null)
    [ -z "$dup" ] || { echo "xe_box: show $t: metrics more than once in $SD/results/$t.jsonl:$dup" >&2; st=1; continue; }
    printf '%s' "$t"
    # a metric's last value (a rerun verify appends its own)
    mv_() { grep -ho "\"metric\":\"$1\",\"value\":[0-9.]*" "$SD/results/$t.jsonl" 2> /dev/null | tail -n 1 | sed 's/.*://'; }
    # tx/s counts only for a chain Rust tempo replayed block by block, every
    # block the run finalized (rust_blocks = verify_n > 0), from an r3
    # leader; one only tempolang's own validator imported is TL_ONLY
    v=$(mv_ tps); lab=; io=$(mv_ import_ok); vn=$(mv_ verify_n); rok=0
    [ "$(mv_ rust_import_ok)" != 1 ] || [ "${vn:-0}" -le 0 ] 2> /dev/null || [ "$(mv_ rust_blocks)" != "$vn" ] || rok=1
    if [ "$io" = 0 ] || [ "$(mv_ import_chain_ok)" = 0 ] || { [ $rok = 0 ] && [ "$io" != 1 ]; }; then lab=UNVERIFIED
    elif [ $rok = 0 ] && [ "$(mv_ import_self)" = 1 ]; then lab=SELF
    elif [ "$(mv_ root_inline)" = 1 ]; then lab=INLINE
    elif [ $rok = 0 ]; then lab=TL_ONLY; fi
    printf ' tps=%s' "${lab:+$lab:}$v"
    for m in block_p50_ms block_p99_ms blocks cpu_us_tx cpu_cores verify_n rust_import_ok rust_blocks rust_first_bad import_ok import_first_bad import_self import_chain_ok fw_private_dirty_max_kb gate_mhz; do
      printf ' %s=%s' $m "$(mv_ $m)"
    done
    [ "$(mv_ valid)" != 0 ] || printf ' INVALID(clock)'
    awk '$2 ~ /^load\./ { v[substr($2, 6)] = $5 }
      function gib(x) { return x ~ /^[0-9]+$/ ? sprintf("%.2f", x / 1073741824) : "?" }
      END {
        printf " oom=%s peak_rss_gib=%s cgroup_peak_gib=%s mem_max_gib=%s mem_events_high/max/oom=%s/%s/%s", v["oom"], gib(v["peak_rss_bytes"]),
          gib(v["cgroup_peak_bytes"]), gib(v["cgroup_mem_max_bytes"]), v["cgroup_high_events"], v["cgroup_max_events"], v["cgroup_oom_events"]
        if ((v["oom"] != "" && v["oom"] != 0 && v["oom"] != "false") || v["cgroup_max_events"] + 0 > 0 || v["cgroup_oom_events"] + 0 > 0) printf " INVALID(mem)"
      }' "$SD/results/$t".load.*.out 2> /dev/null
    printf ' import_roots="%s"' "$(sed -n 's/.*"metric":"import_roots","value":"\([^"]*\)".*/\1/p' "$SD/results/$t.jsonl" 2> /dev/null | tail -n 1)"
    printf ' env="%s"' "$(sed -n 's/.*"metric":"env","value":"\([^"]*\)".*/\1/p' "$SD/results/$t.jsonl" 2> /dev/null | head -1)"
    # last on the line (tests/harness/guards.sh reads it there)
    printf ' rust_field=%s' "$(grep -ho '"metric":"rust_field","value":"[^"]*"' "$SD/results/$t.jsonl" 2> /dev/null | tail -n 1 | sed 's/.*:"//; s/"$//')"
    echo
  done
  exit $st ;;
*) echo "xe_box.sh: unknown command $cmd" >&2; exit 2 ;;
esac
