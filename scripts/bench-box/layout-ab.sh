#!/usr/bin/env bash
# Code-layout A/B on one box: builds two git refs (or one ref twice with
# different layouts) at K text pads each (TL_TEXT_PAD: the whole program
# moved by that many bytes, scripts/build0.sh) and runs every (arm, pad)
# build interleaved, N rounds, in an order shuffled each round, so what a
# change does is told apart from where the linker happened to put the code.
# Reports, per mode (scripts/bench-box/layout-stats.awk):
#
#   (a) each arm's layout-only spread: its per-pad means, their sd across
#       pads and max - min (what a layout change alone moves);
#   (b) B - A: the paired difference per (round, pad), its mean, and two
#       95% intervals: over rounds (each round's difference averaged over
#       pads, N - 1 df) and with the pad as a random effect (the per-pad
#       mean differences, K - 1 df: an arm whose gain is a layout accident
#       at one pad shows here as a wide interval). The verdict (win, loss,
#       noise) is the random-effect interval's.
#
# Modes (MODES, default "replay xe_kern"):
#   replay   Mgas/s replaying scripts/node-replay/synth.sh's chain into the
#            full-state follower, as scripts/bench-box/ab.sh's replay (the
#            chain built once from arm a's tree; valid when every block's
#            roots, receipts and bloom matched); higher is better
#   xe_kern  ns per transaction of the xe serial kernel
#            (scripts/engine/xe_kern.sh's binary, built per arm and pad, one
#            run per account count XK_ACCTS at XK_PF records prefetched,
#            pinned to CPU, once per parts value XK_PARTS: one mode
#            xe_kern-a<accounts> with the default parts 7, else one mode
#            xe_kern-a<accounts>-p<parts> per value); lower is better
#   xe_sys   scripts/engine/xe_sys.sh with N=1 per run (the build inside it
#            takes the arm's layout), one mode per summary config,
#            ns_med; lower is better. XS_BENCHES (default "probe bal"),
#            LANGS=tl
#
# PERF=1: every replay and xe_kern run under perf stat (PERF_MOD, default
# u: user space), the events this box's perf has from PERF_EVENTS (Zen 4
# names; each probed with perf stat first, the missing ones dropped and
# listed). Summarized per mode, arm and pad (means over rounds), each
# arm's mean over pads and B / A, with IPC, ops per instruction, op cache
# miss rate and frontend share of empty dispatch slots derived. The events
# share the core's counters (multiplexed and scaled by perf).
#
# usage: scripts/bench-box/layout-ab.sh <arm a> <arm b>   (from the repository root)
#   an arm is <ref> (that tree, built by its own seed/tlc) or <ref>@<seed ref>
#   (that tree built by the other ref's seed/tlc: two compilers on one
#   source tree, e.g. fff869b7c@fff869b7c fff869b7c@7adeab03a, when a
#   branch's seed cannot compile newer sources); TL0C_A / TL0C_B (a
#   compiler file) override an arm's compiler the same way
# env: N (rounds, default 8), PADS (default "0 16 32 48"), K and PAD_SEED
#      (K > 0 with PADS unset: 0 and K - 1 random multiples of 16 below
#      4096 from PAD_SEED, default 1), LAYOUT_A / LAYOUT_B (the arm's other
#      layout options, e.g. LAYOUT_B="TL_ALIGN_FN=32 TL_ALIGN_LOOP=32";
#      the same ref twice A/Bs them), ENV_A / ENV_B (run environment, as
#      ab.sh's), WORK (default ~/bench-box), REPLAY_CORES, BLOCKS, TXS,
#      SYNTH_ACCOUNTS (as ab.sh's), CPU (xe_kern's core, default 2), XK_TXS
#      (1000000), XK_ACCTS ("20000"), XK_PF (8), XK_PARTS ("7": xe_kern's
#      parts argument; e.g. "7 0" measures both), XK_HUGE (1: 2 MiB pages
#      when sudo -n can reserve them), BUILD_PAR (parallel builds, default
#      4), BUILD_ONLY=1, SHUFFLE_SEED (default 1), SERVER_ID (the box's
#      id, printed in the header with each run's MHz), ANNOTATE (function
#      names, e.g. "xe_tx xe_batch": after the rounds, one xe_kern run per
#      arm at the first pad under perf record for each of ANN_EVENTS
#      (default cycles:u), and each function's disassembly with its samples
#      per instruction in O/annotate-<arm>-<event>-<fn>.txt, from tlc build0
#      syms' addresses: tl0c's ELF has no symbol table for perf annotate).
#
# A ref whose tlc build0 predates the layout options builds the same bytes
# at every pad; that stops the run (rebase it onto a main that has them, or
# give PADS=0 for a counters-only comparison, which any ref builds).
set -euo pipefail
R=$(cd "$(dirname "$0")/../.." && pwd); cd "$R"
A=${1:?usage: layout-ab.sh <ref a> <ref b>}; B=${2:?usage: layout-ab.sh <ref a> <ref b>}
WORK=${WORK:-$HOME/bench-box}; N=${N:-8}; MODES=${MODES:-replay xe_kern}
P=$(nproc); RC=${REPLAY_CORES:-$([ "$P" -ge 16 ] && echo 16 || echo "$P")}
BLOCKS=${BLOCKS:-200}; TXS=${TXS:-16000}; SACC=${SYNTH_ACCOUNTS:-100000}
LAYOUT_A=${LAYOUT_A:-}; LAYOUT_B=${LAYOUT_B:-}; ENV_A=${ENV_A:-}; ENV_B=${ENV_B:-}
CPU=${CPU:-2}; XK_TXS=${XK_TXS:-1000000}; XK_ACCTS=${XK_ACCTS:-20000}; XK_PF=${XK_PF:-8}; XK_PARTS=${XK_PARTS:-7}; XK_HUGE=${XK_HUGE:-1}
BUILD_PAR=${BUILD_PAR:-4}; SHUFFLE_SEED=${SHUFFLE_SEED:-1}; PERF=${PERF:-0}; PERF_MOD=${PERF_MOD:-u}
PERF_EVENTS=${PERF_EVENTS:-cycles instructions ex_ret_ops op_cache_hit_miss.all_op_cache_accesses op_cache_hit_miss.op_cache_miss ic_tag_hit_miss.all_instruction_cache_accesses ic_tag_hit_miss.instruction_cache_miss ic_fetch_stall.ic_stall_any ic_fetch_stall.ic_stall_back_pressure ic_fetch_stall.ic_stall_dq_empty de_no_dispatch_per_slot.no_ops_from_frontend de_no_dispatch_per_slot.backend_stalls de_no_dispatch_per_slot.smt_contention ls_not_halted_cyc branch-misses ex_ret_brn_misp bp_l1_tlb_miss_l2_tlb_miss}
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
if [ -z "${PADS:-}" ]; then
  if [ "${K:-0}" -gt 0 ]; then
    PADS=$(awk -v k="$K" -v s="${PAD_SEED:-1}" 'BEGIN { srand(s); printf "0"; n = 1; while (n < k) { p = 16 * int(1 + rand() * 255); if (!(p in u)) { u[p] = 1; printf " %d", p; n++ } } }')
  else PADS="0 16 32 48"; fi
fi
for p in $XK_PARTS; do case $p in *[!0-9]*) echo "layout-ab.sh: parts $p is not a number" >&2; exit 2;; esac; done
for p in $PADS; do case $p in *[!0-9]*) echo "layout-ab.sh: pad $p is not a number" >&2; exit 2;; esac; done
lay_of() { if [ "$1" = a ]; then echo "$LAYOUT_A"; else echo "$LAYOUT_B"; fi; }
env_of() { if [ "$1" = a ]; then echo "$ENV_A"; else echo "$ENV_B"; fi; }
key_of() { echo "$1" | tr -c 'A-Za-z0-9=\n' '_' | sed 's/TL_//g; s/^$/default/'; }

# --- the trees, keyed by commit (ab.sh's worktrees) ---
git fetch -q origin '+refs/heads/*:refs/remotes/origin/*' '+refs/pull/*/head:refs/remotes/pr/*' 2> /dev/null || true
SA=$(git rev-parse --verify "${A%%@*}^{commit}"); SB=$(git rev-parse --verify "${B%%@*}^{commit}")
for s in $SA $SB; do [ -d "$WORK/src/$s" ] || git worktree add -q --detach "$WORK/src/$s" "$s" >&2; done
sha_of() { if [ "$1" = a ]; then echo "$SA"; else echo "$SB"; fi; }
# the arm's compiler: TL0C_A / TL0C_B, else <seed ref>'s seed/tlc, else
# empty (the tree's own seed/tlc)
comp_for() { # comp_for <arm spec> <override>
  local seed c
  if [ -n "$2" ]; then [ -x "$2" ] || { echo "layout-ab.sh: no compiler $2" >&2; exit 2; }; echo "$2"; return; fi
  case $1 in *@*) ;; *) return;; esac
  seed=$(git rev-parse --verify "${1#*@}^{commit}"); c=$WORK/tl0c/$seed/tlc
  if [ ! -x "$c" ]; then mkdir -p "${c%/*}"; git show "$seed:seed/tlc" > "$c.tmp" && chmod +x "$c.tmp" && mv "$c.tmp" "$c"; fi
  echo "$c"
}
CA=$(comp_for "$A" "${TL0C_A:-}"); CB=$(comp_for "$B" "${TL0C_B:-}")
comp_of() { if [ "$1" = a ]; then echo "$CA"; else echo "$CB"; fi; }
ckey() { local c; c=$(comp_of "$1"); [ -z "$c" ] || echo "-c$(sha256sum < "$c" | cut -c1-12)"; }
# bin_of <arm> <pad>: the arm's build directory at that pad
bin_of() { echo "$WORK/lbin/$(sha_of "$1")$(ckey "$1")/$(key_of "$(lay_of "$1")")-p$2"; }
# mhz <cpu list>: the mean current clock of those CPUs
mhz() { local c f s=0 n=0; for c in $(echo "$1" | tr ',' '\n' | awk -F- 'NF == 2 { for (i = $1; i <= $2; i++) print i; next } { print $1 }'); do
  f=$(cat /sys/devices/system/cpu/cpu$c/cpufreq/scaling_cur_freq 2> /dev/null || echo 0); s=$((s + f)); n=$((n + 1)); done
  [ "$n" -gt 0 ] && [ "$s" -gt 0 ] && echo $((s / n / 1000)) || awk '/^cpu MHz/ { s += $4; n++ } END { printf "%d", n ? s / n : 0 }' /proc/cpuinfo; }

# --- builds: every (arm, pad), BUILD_PAR at once ---
build_one() { # build_one <arm> <pad>
  local arm=$1 pad=$2 d t files
  d=$(bin_of "$arm" "$pad"); t=$WORK/src/$(sha_of "$arm"); mkdir -p "$d"
  case " $MODES " in *" replay "*)
    if [ ! -x "$d/nf" ]; then
      (cd "$t" && env $(lay_of "$arm") TL0C="$(comp_of "$arm")" TL_TEXT_PAD="$pad" STATE_FILES=full sh scripts/node-follow/build.sh tests/crypto/tlc.sh "$d/nf.tmp" > "$d/nf.log" 2>&1) \
        || { echo "layout-ab.sh: arm $arm pad $pad follower build failed: $(tail -3 "$d/nf.log")" >&2; return 1; }
      mv "$d/nf.tmp" "$d/nf"
    fi;;
  esac
  case " $MODES " in *" xe_kern "*)
    if [ ! -x "$d/xkb" ]; then
      files=$(sed -n 's/^sh scripts\/build0.sh -o "\$T\/xkb" \(.*\) || .*/\1/p' "$t/scripts/engine/xe_kern.sh")
      [ -n "$files" ] || { echo "layout-ab.sh: no xkb build line in $t/scripts/engine/xe_kern.sh" >&2; return 1; }
      (cd "$t" && env $(lay_of "$arm") TL0C="$(comp_of "$arm")" TL_TEXT_PAD="$pad" sh scripts/build0.sh -o "$d/xkb.tmp" $files > "$d/xkb.log" 2>&1 && "$d/xkb.tmp" 1 >> "$d/xkb.log" 2>&1) \
        || { echo "layout-ab.sh: arm $arm pad $pad xe_kern build or check failed: $(tail -3 "$d/xkb.log")" >&2; return 1; }
      mv "$d/xkb.tmp" "$d/xkb"
    fi;;
  esac
}
jobs_=0
for arm in a b; do for pad in $PADS; do
  build_one "$arm" "$pad" & jobs_=$((jobs_ + 1))
  if [ "$jobs_" -ge "$BUILD_PAR" ]; then wait -n || exit 1; jobs_=$((jobs_ - 1)); fi
done; done
while [ "$jobs_" -gt 0 ]; do wait -n || exit 1; jobs_=$((jobs_ - 1)); done
# the layout took effect: each pad's binaries differ from pad 0's, and the
# same ref with the same options is one set of binaries
for arm in a b; do
  p0=$(echo $PADS | cut -d' ' -f1); d0=$(bin_of "$arm" "$p0")
  for pad in $PADS; do
    [ "$pad" != "$p0" ] || continue
    for x in nf xkb; do
      [ -x "$d0/$x" ] || continue
      if cmp -s "$d0/$x" "$(bin_of "$arm" "$pad")/$x"; then
        echo "layout-ab.sh: arm $arm ($(sha_of "$arm" | cut -c1-10)): $x is the same at pads $p0 and $pad: its tlc build0 does not take TL_TEXT_PAD" >&2; exit 1
      fi
    done
  done
done

ID=$(date -u +%Y%m%dT%H%M%SZ)-layout-${SA:0:8}-${SB:0:8}; O=$WORK/runs/$ID; mkdir -p "$O"; RES=$O/results
{
  echo "layout-ab a=$A ($SA)${CA:+ tl0c: $(sha256sum < "$CA" | cut -c1-12)}${LAYOUT_A:+ layout: $LAYOUT_A}${ENV_A:+ env: $ENV_A} b=$B ($SB)${CB:+ tl0c: $(sha256sum < "$CB" | cut -c1-12)}${LAYOUT_B:+ layout: $LAYOUT_B}${ENV_B:+ env: $ENV_B}"
  echo "server id=${SERVER_ID:-unset} mhz_all=$(mhz "0-$((P - 1))") mhz_replay=$(mhz "0-$((RC - 1))") mhz_xe=$(mhz "$CPU") max_mhz=$(( $(cat /sys/devices/system/cpu/cpu$CPU/cpufreq/cpuinfo_max_freq 2> /dev/null || echo 0) / 1000 ))"
  echo "box host=$(hostname) cpus=$P mem_gb=$(free -g | awk '/^Mem/ { print $2 }') cpu=\"$(awk -F': ' '/^model name/ { print $2; exit }' /proc/cpuinfo)\" kernel=$(uname -r) governor=$(cat /sys/devices/system/cpu/cpu$CPU/cpufreq/scaling_governor 2> /dev/null || echo unknown)"
  echo "settings N=$N pads=\"$PADS\" modes=\"$MODES\" replay_cores=$RC synth=${BLOCKS}x$TXS/$SACC xe_kern=cpu$CPU/txs$XK_TXS/accts\"$XK_ACCTS\"/pf$XK_PF$([ "$XK_PARTS" = 7 ] || echo "/parts$(echo $XK_PARTS | tr ' ' ,)")/huge$XK_HUGE perf=$PERF"
} | tee "$O/header"
for arm in a b; do for pad in $PADS; do
  d=$(bin_of "$arm" "$pad"); echo "bin $arm pad=$pad $(for x in nf xkb; do [ -x "$d/$x" ] && printf '%s=%s bytes=%s ' "$x" "$(sha256sum < "$d/$x" | cut -c1-12)" "$(stat -c %s "$d/$x")"; done)"
done; done | tee -a "$O/header"
[ "${BUILD_ONLY:-0}" != 1 ] || exit 0

# --- perf stat: the events this box has ---
EV=
if [ "$PERF" = 1 ]; then
  command -v perf > /dev/null || { echo "layout-ab.sh: PERF=1 and no perf" >&2; exit 2; }
  miss=
  for e in $PERF_EVENTS; do
    if perf stat -x, -e "$e:$PERF_MOD" -- true 2>&1 > /dev/null | grep -q -e 'not supported' -e 'event syntax error' -e 'Unknown event' -e 'invalid or unsupported'; then miss="$miss $e"
    elif perf stat -x, -e "$e:$PERF_MOD" -- true > /dev/null 2>&1; then EV="$EV${EV:+,}$e:$PERF_MOD"
    else miss="$miss $e"; fi
  done
  echo "perf events=$EV${miss:+ missing:$miss}" | tee -a "$O/header"
  [ -n "$EV" ] || { echo "layout-ab.sh: no perf events (kernel.perf_event_paranoid=$(cat /proc/sys/kernel/perf_event_paranoid 2> /dev/null): user-space counting needs 2 or less, e.g. sudo sysctl -w kernel.perf_event_paranoid=1; a VM may have no core counters)" >&2; exit 2; }
fi
# pre <file>: the perf stat prefix into PRE (empty without PERF=1)
pre() { PRE=(); [ "$PERF" != 1 ] || PRE=(perf stat -x, -o "$1" -e "$EV" --); }

# --- replay: the synth chain, built once with arm a's pad-0 tree ---
SY=$WORK/synth-$BLOCKS-$TXS-$SACC
replay_prep() {
  [ -s "$SY/stats.txt" ] && [ -s "$SY/genesis.snap" ] && return 0
  local p0; p0=$(echo $PADS | cut -d' ' -f1)
  (cd "$WORK/src/$SA" && BLOCKS=$BLOCKS TXS=$TXS ACCOUNTS=$SACC CHECK=0 NF="$(bin_of a "$p0")/nf" sh scripts/node-replay/synth.sh "$SY" > "$SY.log" 2>&1) \
    || { echo "layout-ab.sh: synth.sh failed: $(tail -3 "$SY.log")" >&2; exit 1; }
}
replay() { # replay <arm> <pad> <round>
  local arm=$1 pad=$2 r=$3 sm v=1 lg=$O/replay-$1-$2-$3 nb m
  nb=$(sed -n 's/.* blocks=\([0-9]*\) .*/\1/p' "$SY/stats.txt")
  pre "$lg.perf"
  { cat "$SY/base.txt"; echo "Q 1000000000 1"; echo "U $SY/genesis.snap $RC"; echo "Y $SY/chain.rlp 0 $nb"; } \
    | env $(env_of "$arm") TL_PARX=$((RC - 1)) "${PRE[@]}" taskset -c "0-$((RC - 1))" "$(bin_of "$arm" "$pad")/nf" > "$lg.log" 2>&1 || v=0
  sm=$(grep '^summary' "$lg.log" | tail -1 || true)
  g() { echo "$sm" | tr ' ' '\n' | sed -n "s/^$1=//p"; }
  [ "$(g all_ok)" = "$nb" ] && [ "$(g state_ok)" = "$nb" ] && [ "$(g rcpt_ok)" = "$nb" ] && [ "$(g bloom_ok)" = "$nb" ] || v=0
  m=$(awk -v x="$(g mgas_per_s_x100)" 'BEGIN { printf "%.1f", x / 100 }')
  echo "replay $arm $pad $r $m $v all_ok=$(g all_ok)/$nb wall_ms=$(g wall_ms) mhz=$(mhz "0-$((RC - 1))")" | tee -a "$RES"
}

# --- xe_kern: the kernel binary, one run per account count ---
restore=
cleanup() { [ -z "$restore" ] || sudo -n sysctl -q -w vm.nr_hugepages="$restore" > /dev/null 2>&1 || true; }
trap cleanup EXIT
xe_kern_prep() {
  [ "$XK_HUGE" = 1 ] || return 0
  local need=180 free old
  free=$(awk '/HugePages_Free/ { print $2 }' /proc/meminfo); free=${free:-0}
  if [ "$free" -lt "$need" ]; then
    old=$(cat /proc/sys/vm/nr_hugepages 2> /dev/null || echo 0)
    if sudo -n sysctl -q -w vm.nr_hugepages=$((old + need - free)) > /dev/null 2>&1; then restore=$old; fi
  fi
}
xe_kern() { # xe_kern <arm> <pad> <round>
  local arm=$1 pad=$2 r=$3 a pp mo line ns v
  for a in $XK_ACCTS; do for pp in $XK_PARTS; do
    # the mode: xe_kern-a<accounts>, with -p<parts> unless XK_PARTS is the default 7
    v=1; mo=xe_kern-a$a; [ "$XK_PARTS" = 7 ] || mo=$mo-p$pp
    pre "$O/$mo-$arm-$pad-$r.perf"
    line=$(env $(env_of "$arm") "${PRE[@]}" taskset -c "$CPU" "$(bin_of "$arm" "$pad")/xkb" 0 "$XK_TXS" "$a" "$XK_PF" "$pp" "$XK_HUGE" 1 1 1 0 < /dev/null 2>&1 | grep '^xe_kern bench=kernel' | tail -1) || v=0
    ns=$(echo "$line" | tr ' ' '\n' | sed -n 's/^ns_tx=//p'); [ -n "$ns" ] || { ns=0; v=0; }
    echo "$line" | grep -q ' inv=0' || v=0
    echo "$mo $arm $pad $r $ns $v $(echo "$line" | tr ' ' '\n' | grep -E '^(huge|ok|inv)=' | paste -sd' ' -) mhz=$(mhz "$CPU")" | tee -a "$RES"
  done; done
}

# --- xe_sys: the script itself, its build at the arm's layout ---
xe_sys() { # xe_sys <arm> <pad> <round>
  local arm=$1 pad=$2 r=$3 t lg=$O/xe_sys-$1-$2-$3.log
  t=$WORK/src/$(sha_of "$arm")
  (cd "$t" && env $(lay_of "$arm") $(env_of "$arm") TL0C="$(comp_of "$arm")" TL_TEXT_PAD="$pad" N=1 LANGS=tl BENCHES="${XS_BENCHES:-probe bal}" sh scripts/engine/xe_sys.sh > "$lg" 2>&1) || true
  awk -v arm="$arm" -v pad="$pad" -v r="$r" '$1 == "xe_sys" && / lang=tl / && / ns_med=/ {
      k = ""; v = ""
      for (i = 2; i <= NF; i++) { split($i, kv, "="); if (kv[1] == "ns_med") v = kv[2]; else if (kv[1] != "N" && kv[1] != "range" && kv[1] != "lang" && kv[1] !~ /^(got|huge_mb|round)$/) k = k (k == "" ? "" : ":") kv[2] }
      if (v != "") printf "xe_sys:%s %s %s %s %s 1\n", k, arm, pad, r, v
    }' "$lg" | tee -a "$RES"
}

case " $MODES " in *" replay "*) replay_prep;; esac
case " $MODES " in *" xe_kern "*) xe_kern_prep;; esac
for r in $(seq 0 $((N - 1))); do
  # every (arm, pad) once a round, in an order shuffled per round
  order=$(for arm in a b; do for pad in $PADS; do echo "$arm $pad"; done; done | awk -v s=$((SHUFFLE_SEED * 1000 + r)) 'BEGIN { srand(s) } { print rand(), $0 }' | sort -k1,1g | cut -d' ' -f2-)
  for m in $MODES; do
    echo "$order" | while read -r arm pad; do "$m" "$arm" "$pad" "$r"; done
  done
done
# --- annotate: samples per instruction of the named functions ---
annotate() { # annotate <arm>
  local arm=$1 p0 d t c files e ef fn rng lo hi
  p0=$(echo $PADS | cut -d' ' -f1); d=$(bin_of "$arm" "$p0"); t=$WORK/src/$(sha_of "$arm")
  c=$(comp_of "$arm"); [ -n "$c" ] || c=$t/seed/tlc
  files=$(sed -n 's/^sh scripts\/build0.sh -o "\$T\/xkb" \(.*\) || .*/\1/p' "$t/scripts/engine/xe_kern.sh")
  if [ ! -s "$d/xkb.syms" ]; then
    (cd "$t" && for f in $files; do cat "$f"; printf '\n\034'; done | env $(lay_of "$arm") TL_TEXT_PAD="$p0" "$c" build0 syms > "$d/xkb.syms.tmp" 2> /dev/null) && mv "$d/xkb.syms.tmp" "$d/xkb.syms" || true
  fi
  [ -s "$d/xkb.syms" ] || { echo "layout-ab.sh: no syms for arm $arm" >&2; return 0; }
  for e in ${ANN_EVENTS:-cycles:u}; do
    ef=$(echo "$e" | tr -c 'A-Za-z0-9_.\n' '_')
    env $(env_of "$arm") perf record -q -o "$O/annotate-$arm-$ef.data" -e "$e" -- taskset -c "$CPU" "$d/xkb" 0 "$XK_TXS" "$(echo $XK_ACCTS | cut -d' ' -f1)" "$XK_PF" "$(echo $XK_PARTS | cut -d' ' -f1)" "$XK_HUGE" 1 1 1 0 > /dev/null 2>&1 || { echo "layout-ab.sh: perf record $e failed" >&2; continue; }
    perf script -i "$O/annotate-$arm-$ef.data" -F ip 2> /dev/null | awk '{ c[$1]++ } END { for (a in c) print a, c[a] }' > "$O/annotate-$arm-$ef.ips"
    for fn in $ANNOTATE; do
      # [lo, hi): the function's address and the next one's
      rng=$(awk -v f="$fn" '$1 ~ /^[0-9a-f]+$/ && NF == 2 { if (hit && !hi) hi = $1; if ($2 == f) { lo = $1; hit = 1 } } END { if (lo != "") print lo, (hi != "" ? hi : lo) }' "$d/xkb.syms")
      [ -n "$rng" ] || { echo "layout-ab.sh: arm $arm has no function $fn" >&2; continue; }
      lo=$((0x${rng% *})); hi=$((0x${rng#* }))
      objdump -D -b binary -m i386:x86-64 --adjust-vma=0x400000 --start-address=$lo --stop-address=$hi "$d/xkb" 2> /dev/null \
        | awk -v ips="$O/annotate-$arm-$ef.ips" -v fn="$fn" -v ev="$e" -v arm="$arm" '
          BEGIN { while ((getline l < ips) > 0) { split(l, x, " "); a = x[1]; sub(/^0x/, "", a); sub(/^0+/, "", a); c[a] = x[2]; tot += x[2] } }
          /^ *[0-9a-f]+:\t/ { a = $1; sub(/:$/, "", a); sub(/^0+/, "", a); n = c[a] + 0; s += n; line[++k] = sprintf("%8d %6.2f%%  %s", n, (tot ? 100 * n / tot : 0), $0) }
          END { printf "annotate arm=%s fn=%s event=%s samples=%d of %d (%.2f%%)\n", arm, fn, ev, s, tot, (tot ? 100 * s / tot : 0); for (i = 1; i <= k; i++) print line[i] }' \
        > "$O/annotate-$arm-$ef-$fn.txt"
      head -1 "$O/annotate-$arm-$ef-$fn.txt" | tee -a "$O/annotate.summary"
    done
  done
}
if [ -n "${ANNOTATE:-}" ]; then
  command -v perf > /dev/null || { echo "layout-ab.sh: ANNOTATE needs perf" >&2; exit 2; }
  case " $MODES " in *" xe_kern "*) annotate a; annotate b;; *) echo "layout-ab.sh: ANNOTATE needs MODES with xe_kern" >&2;; esac
fi
echo "== summary ($O)" | tee "$O/summary"
awk -f scripts/bench-box/layout-stats.awk "$RES" | tee -a "$O/summary"
[ ! -s "$O/annotate.summary" ] || { echo "== annotate ($O/annotate-*.txt)"; cat "$O/annotate.summary"; } | tee -a "$O/summary"
if [ "$PERF" = 1 ]; then
  echo "== counters (means over rounds; b/a = arm b over arm a, averaged over pads)" | tee -a "$O/summary"
  for f in "$O"/*.perf; do
    [ -s "$f" ] || continue
    b=$(basename "$f" .perf)            # <mode>-<arm>-<pad>-<round>
    awk -F, -v id="$b" '$1 ~ /^[0-9.]+$/ && $3 != "" { e = $3; sub(/:[a-z]+$/, "", e); print id, e, $1 }' "$f"
  done | awk -f scripts/bench-box/layout-stats.awk -v counters=1 | tee -a "$O/summary"
fi
