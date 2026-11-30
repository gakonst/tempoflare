#!/bin/sh
# Tempo testnet (Moderato, chain 42431) with the tempolang node, in one
# command on a fresh Linux box (x86-64, sudo, ~800 GB free under D for tempo's
# snapshot download; 64+ GB RAM), from the repository root:
#   scripts/node-follow/testnet.sh            setup, then supervise (below)
#   scripts/node-follow/testnet.sh setup      only the setup
#   scripts/node-follow/testnet.sh supervise  only the follower supervisor
#   scripts/node-follow/testnet.sh stats      the follower's live numbers
# setup: jq and curl; tempo's release binary (TEMPO_VERSION) and the
# full-state follower, sender workers and snapshot converter built with the
# seed (scripts/node-replay/box-setup.sh). With MKFS=1 and less than 800 GB
# free under D, every unused NVMe disk (no partitions, no filesystem, not
# mounted) becomes one RAID0 ext4 array mounted at D first.
# supervise: runs scripts/node-replay/box-run.sh NET=moderato START=tempo
# in a loop, in the background (nohup) unless FG=1. The first run downloads
# tempo's newest Moderato snapshot with its state history (tempo download
# --with-state-history, about 180 GB, ~10 min on a box), converts it with
# drivers/node_snapconv.tl into $D/snap.bin (state root checked against the
# block's header: root_ok=ok), loads it (snapshot_root=ok), catches up from
# https://rpc.moderato.tempo.xyz with fetch.sh, then follows its finalized
# blocks live (scripts/node-follow/fetch-live.sh FIN=1: each block's
# finalization certificate verified, fin=ok; or through a descendant's,
# fin=desc), checking every block's state root, receipts root, bloom and gas.
# The follower writes $D/snap.bin every SNAP_EVERY blocks (default 20000: a Moderato snapshot is tens of GB);
# when it dies the supervisor restarts it from there after RESTART_DELAY
# seconds (default 10). Logs: $D/A.log (the current run; earlier ones
# $D/runs/A.<n>.log), $D/supervisor.log (starts, exits and one summary line
# per 100 blocks, the follower's own summary lines).
# stats: blocks followed, verdicts, the first block not all ok, and the
# lag behind each block's timestamp (p50/p90/p99) over the live blk lines
# of every run.
# env: D (default /data), TEMPO_VERSION (default 1.19.1), SNAP_EVERY,
#      SENDERS (default 4), KEEP (snapshots kept in $D/snaps, default 1),
#      MKFS, FG, RESTART_DELAY, MODE (full, default; witness: below),
#      RPC (default https://rpc.moderato.tempo.xyz, MODE=witness)
set -eu
D=${D:-/data}; export D
TEMPO_VERSION=${TEMPO_VERSION:-1.19.1}; export TEMPO_VERSION
cmd=${1:-all}
RPC=${RPC:-https://rpc.moderato.tempo.xyz}
if [ -z "${SUDO+x}" ]; then SUDO=; [ "$(id -u)" = 0 ] || SUDO=sudo; fi

mkfs_data() {
  free=$(df -B1G --output=avail "$(dirname "$D")" 2> /dev/null | tail -1 | tr -d ' ')
  [ ! -d "$D" ] || free=$(df -B1G --output=avail "$D" | tail -1 | tr -d ' ')
  [ "${free:-0}" -lt 800 ] || return 0
  disks=
  for d in /sys/block/nvme*n1; do
    b=${d##*/}; n=/dev/$b
    [ -b "$n" ] || continue
    ls "$d" | grep -q "^${b}p" && continue
    [ -z "$($SUDO blkid -o value -s TYPE "$n" 2> /dev/null)" ] || continue
    grep -q "^$n " /proc/mounts && continue
    disks="$disks $n"
  done
  [ -n "$disks" ] || { echo "testnet: only $free GB free under $D and no unused NVMe disk" >&2; return 0; }
  set -- $disks
  if [ $# -gt 1 ]; then
    $SUDO mdadm --create /dev/md/tldata --level=0 --raid-devices=$# --run "$@"
    dev=/dev/md/tldata
  else dev=$1; fi
  $SUDO mkfs.ext4 -q -F -E lazy_itable_init=1,lazy_journal_init=1,nodiscard "$dev"
  $SUDO mkdir -p "$D"; $SUDO mount -o noatime "$dev" "$D"; $SUDO chown "$(id -u):$(id -g)" "$D"
  echo "testnet: $D on $dev ($disks)" >&2
}

setup() {
  [ "${MKFS:-0}" != 1 ] || mkfs_data
  # jq must be a real program: fetch-live execs it (a shell builtin that
  # only answers command -v leaves it failing: "fetch: jq: not found in PATH")
  /usr/bin/env jq --version > /dev/null 2>&1 && /usr/bin/env curl --version > /dev/null 2>&1 \
    || { $SUDO apt-get update -qq && $SUDO apt-get install -y -qq jq curl; } > /dev/null 2>&1
  sh scripts/node-replay/box-setup.sh
}

supervise() {
  mkdir -p "$D/runs"
  n=$(ls "$D/runs" | sed -n 's/^A\.\([0-9]*\)\.log$/\1/p' | sort -n | tail -1); n=${n:-0}
  while :; do
    n=$((n + 1))
    echo "start run=$n snap=$(sh scripts/node-replay/box-run.sh block "$D/snap.bin" 2> /dev/null || :) $(date -u +%FT%TZ)" >> "$D/supervisor.log"
    # the follower's summary lines (one per 100 live blocks) into supervisor.log
    ( sleep 2; exec tail -n +1 -F "$D/A.log" 2> /dev/null ) | grep --line-buffered '^summary ' | sed -u "s/^/run=$n /" >> "$D/supervisor.log" &
    st=0
    NET=moderato START=tempo SNAP_EVERY=${SNAP_EVERY:-20000} KEEP=${KEEP:-1} SENDERS=${SENDERS:-4} \
      sh scripts/node-replay/box-run.sh head > "$D/box-run.$n.err" 2>&1 || st=$?
    pkill -f "tail -n +1 -F $D/A.log" 2> /dev/null || :
    cp "$D/A.log" "$D/runs/A.$n.log" 2> /dev/null || :
    echo "exit run=$n status=$st snap=$(sh scripts/node-replay/box-run.sh block "$D/snap.bin" 2> /dev/null || :) $(date -u +%FT%TZ): $(grep -v '^summary ' "$D/A.log" | tail -2 | tr '\n' ' ' | cut -c1-400)" >> "$D/supervisor.log"
    [ -s "$D/snap.bin" ] || { echo "no snapshot after run $n; stopping" >> "$D/supervisor.log"; exit 1; }
    sleep "${RESTART_DELAY:-10}"
  done
}

# MODE=witness: the stateless follower instead (no snapshot, little memory):
# each block's parent state is the sparse trie of eth_getProof witnesses at
# N - 1 (fetch-live.sh WITNESS=1), so state= checks the state root wherever
# the witness covers the write-back (state=na code=u_state_root when not);
# exec, gas, receipts, bloom and the certificate are checked on every block.
# Restarts resume after the last blk line any run printed.
supervise_witness() {
  mkdir -p "$D/runs"
  export TLC=$PWD/tests/crypto/tlc.sh
  BW=$D/bin/node_follow_wit
  [ -x "$BW" ] || sh scripts/node-follow/build.sh "$TLC" "$BW" > /dev/null
  n=$(ls "$D/runs" | sed -n 's/^W\.\([0-9]*\)\.log$/\1/p' | sort -n | tail -1); n=${n:-0}
  : >> "$D/proof_miss"
  # mawk reads a pipe in blocks unless interactive: the lines would wait
  AWKI=awk; ! awk -W version 2>&1 | grep -q mawk || AWKI="awk -W interactive"
  while :; do
    n=$((n + 1))
    last=$(cat "$D"/runs/W.*.log 2> /dev/null | awk '/^blk / { if ($2 > m) m = $2 } END { print m + 0 }')
    first=head; [ "$last" = 0 ] || first=$((last + 1))
    # eth_getProof answers only near the head: past WGAP blocks behind
    # (default 300), start again at the head (the gap is logged)
    h=$(curl -sf -m 30 -X POST -H 'content-type: application/json' \
      --data '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' "$RPC" | jq -r .result 2> /dev/null || :)
    if [ "$first" != head ] && [ -n "$h" ] && [ $(( $(printf '%d' "$h") - first )) -gt "${WGAP:-300}" ]; then
      echo "skip run=$n blocks=$first..$(( $(printf '%d' "$h") - 1 )) (past the proof window)" >> "$D/supervisor.log"
      first=head
    fi
    echo "start run=$n mode=witness first=$first $(date -u +%FT%TZ)" >> "$D/supervisor.log"
    st=0
    { { echo "C 42431"; WITNESS=1 FIN=1 PRE=0 BATCH=${BATCH:-20} PROOFS=$D/proof_miss sh scripts/node-follow/fetch-live.sh "$RPC" "$first" 0; } \
      | "$BW" | $AWKI -v F="$D/proof_miss" -v S="$D/supervisor.log" -v n="$n" '
          /^proof_miss / { print >> F; fflush(F) }
          /^summary / { print "run=" n " " $0 >> S; fflush(S) }
          { print; fflush() }' > "$D/runs/W.$n.log"; } 2> "$D/runs/W.$n.err" || st=$?
    echo "exit run=$n status=$st $(date -u +%FT%TZ): $(tail -1 "$D/runs/W.$n.err" | cut -c1-300)" >> "$D/supervisor.log"
    sleep "${RESTART_DELAY:-10}"
  done
}


stats() {
  { ls "$D"/runs/A.*.log "$D"/runs/W.*.log 2> /dev/null; [ ! -e "$D/A.log" ] || echo "$D/A.log"; } | xargs cat | awk '
    /^blk / {
      n++; num = $2; lag = ""; fin = ""
      for (i = 3; i <= NF; i++) {
        split($i, kv, "=")
        if (kv[1] == "lag_ms") lag = kv[2]
        if (kv[1] == "fin") fin = kv[2]
      }
      if ($0 ~ /=bad/) { nb++; if (!fb) fb = $0 }
      f[fin]++
      if (lag != "") L[++nl] = lag + 0
      if (!first || num < first) first = num; if (num > last) last = num
    }
    END {
      printf "blk lines %d (blocks %d..%d), with a bad verdict %d; fin:", n, first, last, nb
      for (k in f) printf " %s=%d", k, f[k]; printf "\n"
      if (fb) print "first bad: " fb
      if (nl) {
        for (gap = int(nl / 2); gap > 0; gap = int(gap / 2))
          for (i = gap + 1; i <= nl; i++) { t = L[i]; for (j = i; j > gap && L[j - gap] > t; j -= gap) L[j] = L[j - gap]; L[j] = t }
        printf "lag_ms behind block timestamp: p50 %d p90 %d p99 %d max %d (n=%d)\n", L[int(nl * 0.5) + 1], L[int(nl * 0.9) + 1], L[int(nl * 0.99) + 1], L[nl], nl
      }
    }'
  grep -h '^summary ' "$D/A.log" 2> /dev/null | tail -1
}

case $cmd in
setup) setup ;;
supervise) if [ "${FG:-0}" = 1 ]; then if [ "${MODE:-full}" = witness ]; then supervise_witness; else supervise; fi; else FG=1 nohup sh "$0" supervise > /dev/null 2>&1 < /dev/null & echo "testnet: supervisor pid $!, log $D/supervisor.log"; fi ;;
stats) stats ;;
all) setup; sh "$0" supervise ;;
*) echo "usage: $0 [setup|supervise|stats]" >&2; exit 64 ;;
esac
