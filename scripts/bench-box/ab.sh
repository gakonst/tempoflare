#!/usr/bin/env bash
# A/B node benchmark on one box: builds two git refs (or one ref twice with
# different environments) and measures them interleaved, N rounds, the
# arms' order alternating each round (a b, b a, ...) so drift on the box
# falls on both. Three modes (MODES, default "landed replay"):
#
#   landed  landed tx/s on a devnet of VALIDATORS full-state tl validators
#           (scripts/mixnet/up.sh VALS="tl tl tl tl" TL_HTTP=1, from
#           scripts/bench-box/setup.sh's funded localnet: the same genesis
#           every run), the validators pinned to VAL_CPUS, the pre-signed
#           blast (scripts/mixnet/blast.sh, open loop at RATE tx/s into every
#           validator's RPC for SECS s, its senders on LOAD_CPUS; expiring
#           nonces are signed again for each run, their valid_before from
#           its clock). The value: transactions in finalized
#           blocks built inside the steady window (the blast's first second
#           + WARM to its last), per second (scripts/mixnet/landed.sh from
#           the validators' logs). The blast's transactions are half
#           EIP-1559 TIP-20 transfers and half 0x76 transfers on expiring
#           nonces (MIX "1 0 0 0 1", valid VALID s ahead), as the real-state
#           load (txgen's tip20 preset, docs/REAL_STATE.md) is all of the
#           second kind: the build path's expiring-nonce lane shows here
#           (before Nov 24 the blast was MIX "1": a separate series).
#           Valid when the validators agree on every
#           finalized view's digest (conflicts=0), none failed a block import
#           (fail=0) and blocks landed.
#   lone    the same as landed for one validator, as docs/REAL_STATE.md's
#           load runs it: WORK/localnet1 (setup.sh), the validator fed only
#           by its RPC (TL_MEMPOOL=0: no mempool file, so no speculative
#           child, and arrivals admitted by its mempool process), on
#           LONE_CPUS (default 0-7, REAL_STATE.md's CPUS), the blast at
#           LONE_RATE (default 50000, txgen's rate there) from LONE_SENDERS
#           senders (default 48) into its one RPC. This is the mode for the
#           build path (selection, execution, roots, seal on the leader's
#           thread); landed stays the no-regression check for the network
#           path (transport, peers' verify).
#   replay  Mgas/s replaying scripts/node-replay/synth.sh's chain (BLOCKS x
#           TXS payments-like transactions, built once by arm a's builder)
#           into each arm's full-state follower from the genesis snapshot,
#           on REPLAY_CORES cores (taskset) with TL_PARX=REPLAY_CORES-1. The
#           value: the follower's summary mgas_per_s. Valid when every
#           block's state root, receipts root, bloom and gas matched
#           (all_ok = state_ok = rcpt_ok = bloom_ok = blocks): arm b's roots
#           equal those of the chain arm a built.
#
# Prints every run's line as it ends, then scripts/bench-box/stats.awk's
# summary: each arm's mean, sd and N, and b - a paired by round with its
# 95% interval and a verdict (win / loss / noise). Everything is kept under
# WORK/runs/<id>/ (results, logs, the summary).
#
# usage: scripts/bench-box/ab.sh <ref a> <ref b>   (from the repository root;
#        refs as git rev-parse takes them, e.g. origin/main, a commit, or a
#        pull request's head as pr/<n>)
# env: N (rounds, default 3), MODES, WORK (default ~/bench-box),
#      ENV_A / ENV_B (extra environment for an arm's validators and
#      follower, e.g. ENV_B="TL_PX_AHEAD=1"; the same ref twice A/Bs a flag),
#      VALIDATORS (default 4), RATE (offered tx/s, default 60000), SECS
#      (default 60), WARM (default 15), SETTLE (default 10), START_S (most
#      seconds for the devnet to finalize its first blocks, default 120),
#      ACCOUNTS / FIRST (the funded senders, setup.sh's), VAL_CPUS /
#      LOAD_CPUS (taskset lists; default the last max(4, nproc/6) CPUs for
#      the load, the rest for the validators), MIX / VALID (the blast's
#      kinds, default "1 0 0 0 1", and the expiring nonces' valid_before
#      in s, default 240: at most 300 ahead from T11), BLAST_ENV (extra blast.sh
#      environment), REPLAY_CORES (default min(16, nproc)), BLOCKS / TXS /
#      SYNTH_ACCOUNTS (synth.sh's, default 200 / 16000 / 100000),
#      BUILD_ONLY=1 (build both arms and stop), PRE_A / PRE_B (a shell
#      command run before each of that arm's runs, for machine settings an
#      environment cannot carry, e.g. PRE_B="echo advise | sudo tee
#      /sys/kernel/mm/transparent_hugepage/shmem_enabled"; give the other
#      arm the setting's old value so every run starts from its own)
set -euo pipefail
R=$(cd "$(dirname "$0")/../.." && pwd); cd "$R"
A=${1:?usage: ab.sh <ref a> <ref b>}; B=${2:?usage: ab.sh <ref a> <ref b>}
WORK=${WORK:-$HOME/bench-box}; N=${N:-3}; MODES=${MODES:-landed replay}
MIX=${MIX:-1 0 0 0 1}; VALID=${VALID:-240}
NV=${VALIDATORS:-4}; RATE=${RATE:-60000}; SECS=${SECS:-60}; WARM=${WARM:-15}; SETTLE=${SETTLE:-10}
START_S=${START_S:-120}; ACCOUNTS=${ACCOUNTS:-10000}; FIRST=${FIRST:-10}
P=$(nproc); NL=$((P / 6)); [ "$NL" -ge 4 ] || NL=4
VAL_CPUS=${VAL_CPUS:-0-$((P - NL - 1))}; LOAD_CPUS=${LOAD_CPUS:-$((P - NL))-$((P - 1))}
RC=${REPLAY_CORES:-$([ "$P" -ge 16 ] && echo 16 || echo "$P")}
BLOCKS=${BLOCKS:-200}; TXS=${TXS:-16000}; SACC=${SYNTH_ACCOUNTS:-100000}
ENV_A=${ENV_A:-}; ENV_B=${ENV_B:-}; BLAST_ENV=${BLAST_ENV:-}
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
L=$WORK/localnet
case " $MODES " in *" landed "*) [ -s "$L/funded" ] || { echo "ab.sh: no funded localnet at $L: run scripts/bench-box/setup.sh first" >&2; exit 2; };; esac
case " $MODES " in *" lone "*) [ -s "$WORK/localnet1/funded" ] || { echo "ab.sh: no funded localnet at $WORK/localnet1: run scripts/bench-box/setup.sh first" >&2; exit 2; };; esac

# --- build each arm in its own worktree, keyed by commit ---
git fetch -q origin '+refs/heads/*:refs/remotes/origin/*' '+refs/pull/*/head:refs/remotes/pr/*' 2> /dev/null || true
build() { # build <arm> <ref>: prints the arm's commit
  local arm=$1 ref=$2 sha t
  sha=$(git rev-parse --verify "$ref^{commit}")
  t=$WORK/src/$sha
  [ -d "$t" ] || git worktree add -q --detach "$t" "$sha" >&2
  mkdir -p "$WORK/bin/$sha"
  if [ ! -x "$WORK/bin/$sha/val" ]; then
    (cd "$t" && sh scripts/node-devnet/build-validator.sh seed/tlc "$WORK/bin/$sha/val.tmp" > "$WORK/bin/$sha/val.log" 2>&1) \
      || { echo "ab.sh: arm $arm ($ref) validator build failed: $(tail -3 "$WORK/bin/$sha/val.log")" >&2; exit 1; }
    mv "$WORK/bin/$sha/val.tmp" "$WORK/bin/$sha/val"
  fi
  if [ ! -x "$WORK/bin/$sha/nf" ]; then
    (cd "$t" && STATE_FILES=full sh scripts/node-follow/build.sh tests/crypto/tlc.sh "$WORK/bin/$sha/nf.tmp" > "$WORK/bin/$sha/nf.log" 2>&1) \
      || { echo "ab.sh: arm $arm ($ref) follower build failed: $(tail -3 "$WORK/bin/$sha/nf.log")" >&2; exit 1; }
    mv "$WORK/bin/$sha/nf.tmp" "$WORK/bin/$sha/nf"
  fi
  echo "$sha"
}
SA=$(build a "$A"); SB=$(build b "$B")
ID=$(date -u +%Y%m%dT%H%M%SZ)-${SA:0:8}-${SB:0:8}; O=$WORK/runs/$ID; mkdir -p "$O"; RES=$O/results
{
  echo "ab a=$A ($SA)${ENV_A:+ env: $ENV_A} b=$B ($SB)${ENV_B:+ env: $ENV_B}"
  echo "box host=$(hostname) cpus=$P mem_gb=$(free -g | awk '/^Mem/ { print $2 }') cpu=\"$(awk -F': ' '/^model name/ { print $2; exit }' /proc/cpuinfo)\" kernel=$(uname -r)"
  echo "settings N=$N modes=\"$MODES\" validators=$NV rate=$RATE mix=\"$MIX\" valid=$VALID secs=$SECS warm=$WARM val_cpus=$VAL_CPUS load_cpus=$LOAD_CPUS lone_cpus=${LONE_CPUS:-0-7} lone_rate=${LONE_RATE:-50000} lone_senders=${LONE_SENDERS:-48} replay_cores=$RC synth=${BLOCKS}x$TXS/$SACC"
  [ -z "${PRE_A:-}${PRE_B:-}" ] || echo "pre a='${PRE_A:-}' b='${PRE_B:-}'"
  [ ! -s "$L/funded" ] || echo "localnet $(cat "$L/funded") genesis=$(sha256sum < "$L/genesis.json" | cut -c1-16)"
} | tee "$O/header"
[ "${BUILD_ONLY:-0}" != 1 ] || exit 0
sha_of() { if [ "$1" = a ]; then echo "$SA"; else echo "$SB"; fi; }
env_of() { if [ "$1" = a ]; then echo "$ENV_A"; else echo "$ENV_B"; fi; }

# --- landed: one devnet run from genesis ---
NET=$WORK/net
lone() { # lone <arm> <round>: landed on one validator (bash's locals reach landed)
  local L=$WORK/localnet1 NV=1 KIND=lone VAL_CPUS=${LONE_CPUS:-0-7} RATE=${LONE_RATE:-50000}
  local LANDED_ENV="TL_MEMPOOL=0" BLAST_ENV="SENDERS=${LONE_SENDERS:-48} $BLAST_ENV"
  landed "$@"
}
landed() { # landed <arm> <round>
  local arm=$1 r=$2 sha rpcs d t0 a0 a1 ll="" tps=0 blocks conf fail pfail bs v=1 ok bl lg=$O/${KIND:-landed}-$arm-$r
  sha=$(sha_of "$arm"); mkdir -p "$lg"
  export MIXNET=$NET
  [ ! -d "$NET/run" ] || sh scripts/mixnet/down.sh > /dev/null 2>&1 || true
  rm -rf "$NET"; mkdir -p "$NET"
  # the validators inherit up.sh's CPU list
  env ${LANDED_ENV:-} $(env_of "$arm") VALS="$(printf 'tl %.0s' $(seq 1 "$NV"))" FOLS="" TL_HTTP=1 TL_VAL_BIN="$WORK/bin/$sha/val" \
    taskset -c "$VAL_CPUS" sh scripts/mixnet/up.sh "$L" > "$lg/up.log" 2>&1 || v=0
  rpcs=$(cat "$NET"/run/v*/http 2> /dev/null | paste -sd, -)
  t0=$(date +%s)
  while [ "$v" = 1 ]; do # every validator finalized a block
    ok=0
    for d in "$NET"/run/v*/; do grep -q '^F .* n=[0-9]' "$d/out" 2> /dev/null && ok=$((ok + 1)); done
    [ "$ok" -ge "$NV" ] && break
    if [ $(( $(date +%s) - t0 )) -ge "$START_S" ]; then echo "ab.sh: arm $arm round $r: devnet did not finalize in ${START_S}s" >&2; v=0; break; fi
    sleep 2
  done
  if [ "$v" = 1 ]; then
    env MIX="$MIX" VALID="$VALID" $BLAST_ENV RATE="$RATE" ACCOUNTS="$ACCOUNTS" FIRST="$FIRST" SETTLE="$SETTLE" BLAST_CPUS="$LOAD_CPUS" \
      BLAST_DIR="$lg/blast" SIGN_DIR="$WORK/sig-${KIND:-landed}-$RATE-$SECS-$ACCOUNTS" \
      bash scripts/mixnet/blast.sh "$rpcs" "$SECS" > "$lg/blast.log" 2>&1 || v=0
    if [ -s "$lg/blast/acc" ]; then
      a0=$(awk 'NR == 1 { print $1 }' "$lg/blast/acc"); a1=$(awk 'END { print $1 }' "$lg/blast/acc")
      ll=$(sh scripts/mixnet/landed.sh "$NET" 0 0 $(( (a0 + WARM) * 1000 )) $(( a1 * 1000 )))
      tps=$(echo "$ll" | sed -n 's/.* tps=\([0-9]*\).*/\1/p'); tps=${tps:-0}
    else v=0; fi
  fi
  sh scripts/mixnet/down.sh > /dev/null 2>&1 || true
  # finalized digests: every validator's F line for a view names the same block
  conf=$(cat "$NET"/run/v*/out 2> /dev/null | awk '$1 == "F" && $2 ~ /^[0-9]+$/ { if (($2 in d) && d[$2] != $3) c++; d[$2] = $3 } END { print c + 0 }')
  fail=$(cat "$NET"/run/v*/out 2> /dev/null | grep -c '^F .* fail=' || true)
  blocks=$(echo "$ll" | sed -n 's/.* blocks=\([0-9]*\) .*/\1/p'); blocks=${blocks:-0}
  [ "$conf" = 0 ] && [ "$fail" = 0 ] && [ "$blocks" -gt 0 ] || v=0
  for d in "$NET"/run/v*/; do cp "$d/out" "$lg/$(basename "$d").log" 2> /dev/null || true; done
  # the built blocks' medians (P lines with transactions): txs, build ms
  # (b=), execution ms (x=); failed proposals (P <view> fail)
  bs=$(cat "$NET"/run/v*/out 2> /dev/null | awk '$1 == "P" && / t=[0-9]/ { for (i = 4; i <= NF; i++) { split($i, kv, "="); if (kv[1] == "t" || kv[1] == "b" || kv[1] == "x") print kv[1], kv[2] } }' \
    | sort -k1,1 -k2,2n | awk '{ v[$1, ++n[$1]] = $2 } END { printf "p50_txs=%d p50_build_ms=%d p50_exec_ms=%d", v["t", int((n["t"] + 1) / 2)], v["b", int((n["b"] + 1) / 2)], v["x", int((n["x"] + 1) / 2)] }')
  pfail=$(cat "$NET"/run/v*/out 2> /dev/null | grep -c '^P [0-9]* fail' || true)
  bl=$(grep '^blast offered=' "$lg/blast.log" 2> /dev/null | tail -1 | tr ' ' '\n' | grep -E '^(offered|ok|err|landed|acc|wait_ms|short)=' | paste -sd' ' - || true)
  echo "${KIND:-landed} $arm $r $tps $v conflicts=$conf fail=$fail pfail=$pfail ${ll#landed_log } $bs $bl" | tee -a "$RES"
}

# --- replay: the synth chain, built once with arm a's tree ---
SY=$WORK/synth-$BLOCKS-$TXS-$SACC
replay_prep() {
  [ -s "$SY/stats.txt" ] && [ -s "$SY/genesis.snap" ] && return 0
  (cd "$WORK/src/$SA" && BLOCKS=$BLOCKS TXS=$TXS ACCOUNTS=$SACC CHECK=0 NF="$WORK/bin/$SA/nf" sh scripts/node-replay/synth.sh "$SY" > "$SY.log" 2>&1) \
    || { echo "ab.sh: synth.sh failed: $(tail -3 "$SY.log")" >&2; exit 1; }
}
replay() { # replay <arm> <round>
  local arm=$1 r=$2 sha sm v=1 lg=$O/replay-$arm-$r.log nb m
  sha=$(sha_of "$arm"); nb=$(sed -n 's/.* blocks=\([0-9]*\) .*/\1/p' "$SY/stats.txt")
  { cat "$SY/base.txt"; echo "Q 1000000000 1"; echo "U $SY/genesis.snap $RC"; echo "Y $SY/chain.rlp 0 $nb"; } \
    | env $(env_of "$arm") TL_PARX=$((RC - 1)) taskset -c "0-$((RC - 1))" "$WORK/bin/$sha/nf" > "$lg" 2>&1 || v=0
  sm=$(grep '^summary' "$lg" | tail -1 || true)
  g() { echo "$sm" | tr ' ' '\n' | sed -n "s/^$1=//p"; }
  [ "$(g all_ok)" = "$nb" ] && [ "$(g state_ok)" = "$nb" ] && [ "$(g rcpt_ok)" = "$nb" ] && [ "$(g bloom_ok)" = "$nb" ] || v=0
  m=$(awk -v x="$(g mgas_per_s_x100)" 'BEGIN { printf "%.1f", x / 100 }')
  echo "replay $arm $r $m $v all_ok=$(g all_ok)/$nb state_ok=$(g state_ok) txs=$(g txs_total) wall_ms=$(g wall_ms)" | tee -a "$RES"
}
case " $MODES " in *" replay "*) replay_prep;; esac
for r in $(seq 0 $((N - 1))); do
  if [ $((r % 2)) = 0 ]; then arms="a b"; else arms="b a"; fi
  for m in $MODES; do for arm in $arms; do
    if [ "$arm" = a ]; then pre=${PRE_A:-}; else pre=${PRE_B:-}; fi
    [ -z "$pre" ] || sh -c "$pre" > /dev/null
    "$m" "$arm" "$r"
  done; done
done
echo "== summary ($O)" | tee "$O/summary"
awk -f scripts/bench-box/stats.awk "$RES" | tee -a "$O/summary"
