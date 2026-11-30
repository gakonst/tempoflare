#!/usr/bin/env bash
# Checks tl0c's machine model (tl0c/target_zen4.tl, read by tl0c/cost.tl)
# against the bench box's performance counters on the replay benchmark
# (scripts/bench-box/ab.sh MODES=replay: the synth chain into the full-state
# follower from the genesis snapshot, REPLAY_CORES cores, TL_PARX=cores-1).
#
#   1. builds the follower at <ref> as ab.sh does (STATE_FILES=full
#      scripts/node-follow/build.sh), keeping the program (KEEP_SRC) for
#      tlc build0 syms (function addresses) and tlc build0 insns (each
#      function's static bound and cycle estimate: "fn <name> line L ins N
#      cyc C")
#   2. replays once under perf stat (whole-run counters: cycles:u,
#      instructions:u, branches, branch misses, L1D loads and misses, the
#      events this kernel offers) and once under perf record (cycles:u,
#      instructions:u, branch-misses:u and L1-dcache-load-misses:u sampled
#      HZ times a second each, weighted by their periods)
#   3. classes every sampled instruction (objdump of the ELF) with
#      target_zen4.tl's TZ_K_* class map and prices it with the file's
#      TZ_C_* issue costs, as tz_cost does: the model's cycles for the
#      instructions that actually ran, next to the measured cycles
#
# Prints the top TOP functions by measured cycles (cycles share, millions of
# instructions, IPC, measured CPI, model CPI over the function's sampled mix,
# model/measured, the static path's cyc/ins from build0 insns, branch
# misses and L1D misses per thousand instructions), the same by class
# (instruction share, model and measured cycles; measured cycles land on
# the instruction the sample hit, with non-precise sampling's skid), and
# the overall error: the sum of model cycles over the sum of measured
# cycles. Samples outside the program's code (generated keccak, secp256k1
# and BLS code in mmapped pages) count as [jit] and stay out of the sums.
#
# usage: scripts/bench-box/model-check.sh <ref>   (from the repository root)
# env: WORK (default ~/bench-box), REPLAY_CORES (default min(16, nproc)),
#      BLOCKS / TXS / SYNTH_ACCOUNTS (synth.sh's, as ab.sh: 200 / 16000 /
#      100000), HZ (samples a second per event, default 499), TOP (default
#      30), MD (a machine description to price with, default the ref's
#      src-tl/tl0c/target_zen4.tl), NOSTAT=1 (skip the perf stat run),
#      PERF (default perf, else the newest /usr/lib/linux-tools/*/perf), PP (a
#      modifier for the sampled cycles and instructions, e.g. p for precise)
# Writes WORK/mc/<id>/: header, stat.txt, perf.data, report.txt, fn.tsv and
# class.tsv.
set -euo pipefail
R=$(cd "$(dirname "$0")/../.." && pwd); cd "$R"
REF=${1:?usage: model-check.sh <ref>}
WORK=${WORK:-$HOME/bench-box}; P=$(nproc)
RC=${REPLAY_CORES:-$([ "$P" -ge 16 ] && echo 16 || echo "$P")}
BLOCKS=${BLOCKS:-200}; TXS=${TXS:-16000}; SACC=${SYNTH_ACCOUNTS:-100000}
HZ=${HZ:-499}; TOP=${TOP:-30}
# perf: PERF, else a perf that runs on this kernel, else the newest
# linux-tools one (Ubuntu's perf wrapper refuses a kernel it has no package for)
PERF=${PERF:-}
if [ -z "$PERF" ]; then
  if perf --version > /dev/null 2>&1; then PERF=perf; else PERF=$(ls -d /usr/lib/linux-tools/*/perf 2> /dev/null | sort -V | tail -1); fi
fi
[ -n "$PERF" ] && "$PERF" --version > /dev/null 2>&1 || { echo "model-check: no perf (apt-get install linux-tools-generic)" >&2; exit 2; }
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"

# --- build: the follower, its program, symbols and static bounds ---
git fetch -q origin '+refs/heads/*:refs/remotes/origin/*' 2> /dev/null || true
SHA=$(git rev-parse --verify "$REF^{commit}")
T=$WORK/src/$SHA; [ -d "$T" ] || git worktree add -q --detach "$T" "$SHA"
B=$WORK/mc/bin/$SHA; mkdir -p "$B"
if [ ! -x "$B/nf" ] || [ ! -s "$B/nf.insns" ]; then
  (cd "$T" && KEEP_SRC="$B/nf.src" STATE_FILES=full sh scripts/node-follow/build.sh tests/crypto/tlc.sh "$B/nf.tmp" > "$B/build.log" 2>&1) \
    || { echo "model-check: follower build failed: $(tail -3 "$B/build.log")" >&2; exit 1; }
  "$T/seed/tlc" build0 syms < "$B/nf.src" > "$B/nf.syms" &
  "$T/seed/tlc" build0 insns < "$B/nf.src" > "$B/nf.insns" 2> "$B/insns.err" || true
  wait
  mv "$B/nf.tmp" "$B/nf"
fi
MD=${MD:-$T/src-tl/tl0c/target_zen4.tl}

# --- the synth chain (ab.sh's, shared with it) ---
SY=$WORK/synth-$BLOCKS-$TXS-$SACC
if [ ! -s "$SY/stats.txt" ] || [ ! -s "$SY/genesis.snap" ]; then
  (cd "$T" && BLOCKS=$BLOCKS TXS=$TXS ACCOUNTS=$SACC CHECK=0 NF="$B/nf" sh scripts/node-replay/synth.sh "$SY" > "$SY.log" 2>&1) \
    || { echo "model-check: synth.sh failed: $(tail -3 "$SY.log")" >&2; exit 1; }
fi
NB=$(sed -n 's/.* blocks=\([0-9]*\) .*/\1/p' "$SY/stats.txt")
ID=$(date -u +%Y%m%dT%H%M%SZ)-${SHA:0:8}; O=$WORK/mc/$ID; mkdir -p "$O"
feed() { cat "$SY/base.txt"; echo "Q 1000000000 1"; echo "U $SY/genesis.snap $RC"; echo "Y $SY/chain.rlp 0 $NB"; }
check() { # check <log>: the replay matched every block
  local sm; sm=$(grep '^summary' "$1" | tail -1 || true)
  g() { echo "$sm" | tr ' ' '\n' | sed -n "s/^$1=//p"; }
  [ "$(g all_ok)" = "$NB" ] && [ "$(g state_ok)" = "$NB" ] && [ "$(g rcpt_ok)" = "$NB" ] && [ "$(g bloom_ok)" = "$NB" ] \
    || { echo "model-check: replay did not match ($1): $sm" >&2; exit 1; }
  echo "$(basename "$1") mgas_per_s=$(awk -v x="$(g mgas_per_s_x100)" 'BEGIN { printf "%.1f", x / 100 }') wall_ms=$(g wall_ms) txs=$(g txs_total)"
}
evs=""; for e in cycles:u instructions:u branches:u branch-misses:u L1-dcache-loads:u L1-dcache-load-misses:u L1-icache-load-misses:u stalled-cycles-frontend:u stalled-cycles-backend:u; do
  # counted: a number in the first field (perf stat exits 0 for "<not supported>")
  "$PERF" stat -x, -e "$e" -- true 2>&1 > /dev/null | grep -q '^[0-9]' && evs="$evs${evs:+,}$e"
done
{
  echo "model-check ref=$REF ($SHA) md=$MD"
  echo "box cpus=$P cpu=\"$(awk -F': ' '/^model name/ { print $2; exit }' /proc/cpuinfo)\" kernel=$(uname -r) replay_cores=$RC synth=${BLOCKS}x$TXS/$SACC hz=$HZ"
} | tee "$O/header"
if [ "${NOSTAT:-0}" != 1 ]; then
  feed | TL_PARX=$((RC - 1)) taskset -c "0-$((RC - 1))" "$PERF" stat -x, -o "$O/stat.txt" -e "$evs" -- "$B/nf" > "$O/stat-replay.log" 2>&1
  check "$O/stat-replay.log" | tee -a "$O/header"
fi
rec=cycles:u${PP:-},instructions:u${PP:-}
for e in branch-misses:u L1-dcache-load-misses:u; do case ",$evs," in *",$e,"*) rec="$rec,$e";; esac; done
feed | TL_PARX=$((RC - 1)) taskset -c "0-$((RC - 1))" "$PERF" record -q -F "$HZ" -e "$rec" -o "$O/perf.data" -- "$B/nf" > "$O/rec-replay.log" 2>&1
check "$O/rec-replay.log" | tee -a "$O/header"

# --- per instruction address: each event's count (samples x period) ---
"$PERF" script -i "$O/perf.data" -F event,ip,period 2> /dev/null | awk '
  { ev = ""; ip = ""; p = 0
    for (i = 1; i <= NF; i++) { if ($i ~ /:$/ && ev == "") { ev = $i; sub(/:.*/, "", ev) } else if ($i ~ /^[0-9]+$/ && p == 0 && ip == "") p = $i; else if ($i ~ /^[0-9a-f]+$/) ip = $i }
    if (ev == "" || ip == "") next; c[ip, ev] += p }
  END { for (k in c) { split(k, x, SUBSEP); print x[1], x[2], c[k] } }' > "$O/ips.txt"

# --- the code: objdump of the ELF (no sections; its text is the LOAD at 0x400000) ---
LO=$(awk 'NR == 1 { print $1 }' "$B/nf.syms"); HI=$(awk 'END { print $1 }' "$B/nf.syms")
objdump -D -b binary -m i386:x86-64 --adjust-vma=0x400000 --start-address=0x$LO \
  --stop-address=$(printf '0x%x' $((0x$HI + 0x10000))) "$B/nf" 2> /dev/null > "$O/dis.txt"

awk -v top="$TOP" -v md="$MD" -v syms="$B/nf.syms" -v insns="$B/nf.insns" -v ips="$O/ips.txt" -v out="$O" \
  -f "$R/scripts/bench-box/zen4-model.awk" "$O/dis.txt" | tee "$O/report.txt"
echo "model-check: $O" >&2
